//! The downgrade's hand-back record (SPEC §14.10, `schema/ext-paseo.json`): the
//! record the kernel stores as canonical JSON, and `paseo.swarm.handback.get` /
//! `paseo.swarm.handback.consume`.
//!
//! The stored canonical form is [`HandbackRecordWire`]: the header without
//! `handback_digest` and `consumed`, and the four parts. `handback_digest` is
//! `"sha256:"` + hex(SHA-256) over exactly those bytes, so consumption never changes it.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use swarm_kernel_core::ext_paseo::switch::NativeMode;
use swarm_kernel_core::ids::{
    DeliveryId, HandbackId, IntentId, MemberId, NodeId, OperationId, PoolId, ReplayKey, SwarmId,
    TransitionId,
};
use swarm_kernel_core::lineage::{
    IntentKind, IntentState, LineageState, SettlementReason, TerminationReason,
};
use swarm_kernel_core::traits::QueueLimits;

use crate::canonical::CanonicalError;
use crate::ext_paseo::switch::{SettledCount, SwarmModeGetResult};
use crate::text::{Cursor, Digest, Positive, Str, Uint53, present};
use crate::wire::{
    DriverBinding, GrantWire, MessageIdWire, PolicyGetResult, PolicyWire, SessionRef, StateWire,
    marked, unmarked,
};

// Hand-back caps (SPEC §14.10; Lead rulings #1510, #1516, #1519). They hold by
// construction; the kernel checks them only defensively.
//
// Notation, per Swarm: C = open counted intents, X = open cap-exempt intents (every
// `cleanup`, and the `archive` of a termination), T = C + X, L = non-terminated
// lineage members.
//
// Facts the bounds rest on (audited at every issuance site, P3-10b2 and P3-26):
// - C <= MAX_INTENTS_PER_SWARM (1,024): checked at every counted issuance (spawn,
//   approve, member.reset, placement.change, a policy.commit plan).
// - L <= MAX_LINEAGE (256): checked at every member addition (spawn, approve, the
//   to: kernel import).
// - Every spawn, approval and counted issuance requires X <= EXEMPT_INTENT_GATE - 1
//   (511) before the operation (`exempt_gate_closed`). The import needs no such
//   check: its commit ends every open intent, so T = 0 and L <= 256 after it.
// - Exempt intents arise in exactly two ways. A `cleanup` (termination, removal from
//   the policy, bind supersession, expiry, or a final refusal after an earlier lease
//   that may have run) settles one open create/reset/rebind that may have run
//   (dispatching, uncertain, or pending with `outcome_unknown`) and replaces it: T and L
//   stay the same. An `archive` belongs to a generation terminated in the same write,
//   at most one per generation: T + 1 and L - 1.
// - Everything else settles intents or terminates members: T or L only decreases.
//
// Invariant: T + L <= 1,024 + 511 + 256 = 1,791. While X <= 511, T <= 1,535 and
// L <= 256. An operation that starts there and issues counted intents or adds
// members keeps C <= 1,024 and X <= 511 except for the conversions and archives of
// its own terminations, which keep T + L. While X >= 512 only conversions, archives
// and settlements happen, and none of them raises T + L. Nothing here needs an intent
// to expire, so the bound holds for any lifetime.
//
// Online record (begin to: native, then commit). Entries are F intents frozen at
// begin (F = T_b, all of them, terminal or not by the commit), plus every intent
// issued during the drain: K cleanups and A archives. Admission is closed during the
// drain, so a cleanup can only convert a frozen create/reset/rebind, once (a cleanup
// is not bind-completing): K <= C_b <= 1,024, and the converted intent appears twice
// (the failed original and its cleanup). Archives belong to members live at begin: A <= L_b. So entries <= (T_b + L_b) + C_b <= 1,791 + 1,024 = 2,815.
// This cap rests only on the counted cap and the gate (Lead ruling #1527).
//
// One member can hold several intents that may have run (an `uncertain` one does not
// block the lease of the next), so no smaller maximum follows from its single
// dispatching intent.
//
// Offline record (SPEC §12.5): only the open intents, at most T <= 1,791.
//
// Lineage: the non-terminated members at the commit plus every terminated generation
// an entry references. A drain cleanup references its original's generation; a drain
// archive references a generation live at begin, so L_c + (archive generations) <=
// L_b. Frozen entries add at most F = T_b generations: lineage <= L_b + T_b <= 1,791,
// online and offline.
//
// Size (measured by `the_worst_case_record_fits_the_documented_size`, every field
// at its longest): a lineage record is at most 8,717 canonical bytes (8,192 of them
// grants), an intent 944 and a delivery 476. At the caps the record is at most
// 1,791 * 8,717 + 2,815 * 944 + 4,096 * 476 = 20,219,203 bytes (about 19.3 MiB).
// The online commit holds the items once (they move into the store write), besides the
// Swarm's stored lineage rows and intents it reads to build them.

/// At most this many `intents` in one record (derivation above).
pub const MAX_HANDBACK_INTENTS: usize = 2_815;
/// At most this many `deliveries`: the per-Swarm queue limit, which the kernel
/// configuration may lower but not raise (`QueueLimits::MAX_PER_SWARM`).
pub const MAX_HANDBACK_DELIVERIES: usize = QueueLimits::MAX_PER_SWARM as usize;
/// At most this many `lineage` records (derivation above).
pub const MAX_HANDBACK_LINEAGE: usize = 1_791;
/// At most this many open intents plus live lineage members in a Swarm (T + L,
/// derivation above), hence at most this many open intents in a `to: native`
/// manifest or an offline record. Begin toward `native` checks it defensively.
pub const MAX_OPEN_INTENTS: usize = 1_791;

/// A value before and after the downgrade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeforeAfter<T> {
    pub before: T,
    pub after: T,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackRevisions {
    pub mode_revision: BeforeAfter<Uint53>,
    pub policy_revision: BeforeAfter<Uint53>,
    pub lineage_revision: BeforeAfter<Uint53>,
    pub placement_revision: BeforeAfter<Uint53>,
    pub driver_epoch: BeforeAfter<Uint53>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackConsumedWire {
    pub consumed_at_ms: Uint53,
    pub consumer_operation_id: Str<OperationId>,
}

/// `handback_header`. `handback_digest` and `consumed` are absent from the stored
/// canonical form and added when a page is served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackHeaderWire {
    pub handback_id: Str<HandbackId>,
    pub node_id: Str<NodeId>,
    pub kernel_version: String,
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub transition_id: Option<Str<TransitionId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub operation_id: Option<Str<OperationId>>,
    pub offline: bool,
    pub committed_at_ms: Uint53,
    pub revisions: HandbackRevisions,
    pub settled: Vec<SettledCount>,
    /// The highest number of this kernel's own node in the Swarm, used or taken over
    /// from the host at a switch; 0 for none (SPEC §14.10).
    pub last_origin_seq: Uint53,
    pub policy_digest: Digest,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub handback_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub consumed: Option<HandbackConsumedWire>,
}

/// `lineage_record`: a lineage generation including its termination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageRecordWire {
    pub member_id: Str<MemberId>,
    pub generation: Positive,
    pub parent_member_id: Str<MemberId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pool: Option<Str<PoolId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub grants: Option<Vec<GrantWire>>,
    pub depth: u32,
    pub state: Str<LineageState>,
    pub origin_node: Str<NodeId>,
    pub admitted_at_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub activated_at_ms: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub terminated_at_ms: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub terminated_reason: Option<Str<TerminationReason>>,
}

/// `handback_intent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackIntentWire {
    pub intent_id: Str<IntentId>,
    pub kind: Str<IntentKind>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub generation: Option<Positive>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_session: Option<SessionRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub binding: Option<DriverBinding>,
    pub replay_key: Str<ReplayKey>,
    pub state: BeforeAfter<Str<IntentState>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<Str<SettlementReason>>,
    pub outcome_unknown: bool,
}

/// `handback_delivery`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackDeliveryWire {
    pub delivery_id: Str<DeliveryId>,
    pub message_id: MessageIdWire,
    pub from_member_id: Str<MemberId>,
    pub to_member_id: Str<MemberId>,
    pub state: BeforeAfter<StateWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<Str<SettlementReason>>,
    pub outcome_unknown: bool,
    /// The recipient may have read it, which `state.after` does not say (SPEC §15.9).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub exposed: bool,
}

/// The stored record: what `handback_digest` covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackRecordWire {
    pub header: HandbackHeaderWire,
    pub policy: PolicyWire,
    pub lineage: Vec<LineageRecordWire>,
    pub intents: Vec<HandbackIntentWire>,
    pub deliveries: Vec<HandbackDeliveryWire>,
}

// ------------------------------------------------------------------ digest

/// The canonical JSON (§12.4 `C`) of one hand-back item.
pub fn item_canonical<T: Serialize>(item: &T) -> Result<Vec<u8>, CanonicalError> {
    let value = serde_json::to_value(item).map_err(|_| CanonicalError)?;
    crate::canonical::to_vec(&value)
}

/// `handback_digest` = `"sha256:"` + hex(SHA-256(C(r))), streamed over the canonical
/// items of `r` = {`deliveries`, `header`, `intents`, `lineage`, `policy`} (members in
/// `C` order) without materialising `C(r)`: an object's `C` is its sorted members
/// joined by `,` and an array's its items' `C` joined by `,`, so the bytes hashed are
/// exactly `C(r)` (Lead ruling #1438; a test compares both).
pub fn handback_digest<'a>(
    header: &[u8],
    policy: &[u8],
    lineage: impl IntoIterator<Item = &'a [u8]>,
    intents: impl IntoIterator<Item = &'a [u8]>,
    deliveries: impl IntoIterator<Item = &'a [u8]>,
) -> Digest {
    fn list<'a>(h: &mut Sha256, items: impl IntoIterator<Item = &'a [u8]>) {
        for (i, item) in items.into_iter().enumerate() {
            if i > 0 {
                h.update(b",");
            }
            h.update(item);
        }
    }
    let mut h = Sha256::new();
    h.update(b"{\"deliveries\":[");
    list(&mut h, deliveries);
    h.update(b"],\"header\":");
    h.update(header);
    h.update(b",\"intents\":[");
    list(&mut h, intents);
    h.update(b"],\"lineage\":[");
    list(&mut h, lineage);
    h.update(b"],\"policy\":");
    h.update(policy);
    h.update(b"}");
    let hash: [u8; 32] = h.finalize().into();
    Digest::sha256(&hash)
}

// ---------------------------------------------------------------- swarm.handback.get

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandbackPart {
    Header,
    Policy,
    Lineage,
    Intents,
    Deliveries,
}

impl HandbackPart {
    pub const fn to_core(self) -> swarm_kernel_core::ext_paseo::switch::HandbackPart {
        use swarm_kernel_core::ext_paseo::switch::HandbackPart as P;
        match self {
            Self::Header => P::Header,
            Self::Policy => P::Policy,
            Self::Lineage => P::Lineage,
            Self::Intents => P::Intents,
            Self::Deliveries => P::Deliveries,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmHandbackGetParams {
    pub swarm_id: Str<SwarmId>,
    pub handback_id: Str<HandbackId>,
    pub part: HandbackPart,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<Cursor>,
}

/// One page: `handback_digest` and exactly the named part (a `oneOf` per part).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SwarmHandbackGetResult {
    Header {
        handback_digest: Digest,
        header: Box<HandbackHeaderWire>,
    },
    Policy {
        handback_digest: Digest,
        policy: Box<PolicyWire>,
    },
    Lineage {
        handback_digest: Digest,
        lineage: Vec<LineageRecordWire>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_cursor: Option<Cursor>,
    },
    Intents {
        handback_digest: Digest,
        intents: Vec<HandbackIntentWire>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_cursor: Option<Cursor>,
    },
    Deliveries {
        handback_digest: Digest,
        deliveries: Vec<HandbackDeliveryWire>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_cursor: Option<Cursor>,
    },
}

// ------------------------------------------------------------ swarm.handback.consume

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmHandbackConsumeParams {
    pub swarm_id: Str<SwarmId>,
    pub handback_id: Str<HandbackId>,
    pub handback_digest: Digest,
    pub consumer_operation_id: Str<OperationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmHandbackConsumeResult {
    pub handback_id: Str<HandbackId>,
    pub handback_digest: Digest,
    pub consumed_at_ms: Uint53,
    pub consumer_operation_id: Str<OperationId>,
}

// ---------------------------------------------------- offline downgrade (SPEC §12.5)

/// The `method` of an offline downgrade request file. Not a wire method: only
/// `swarm-kernel swarm downgrade` reads it, and `operator approve` refuses it (no
/// grant exists for it; Lead ruling #1504 item 1).
pub const DOWNGRADE_METHOD: &str = "swarm.downgrade";

/// The `params` of an offline downgrade request file (`schema/ext-paseo.json`
/// `downgrade_request`, "not a wire method").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DowngradeRequest {
    pub swarm_id: Str<SwarmId>,
    pub operation_id: Str<OperationId>,
    pub native_mode: Str<NativeMode>,
    pub expected_mode_revision: Uint53,
    pub expected_policy_revision: Uint53,
    pub expected_lineage_revision: Uint53,
    pub expected_placement_revision: Uint53,
    pub expected_driver_epoch: Uint53,
}

/// What `swarm downgrade`, `swarm receipt show` and `swarm receipt consume` print
/// (`schema/ext-paseo.json` `handback_record`, Lead ruling #1504 item 12): the whole
/// record, its digest and its consumption state (`null` while unconsumed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackRecordOutput {
    /// Always 1.
    pub format: u8,
    pub handback: HandbackRecordWire,
    pub handback_digest: Digest,
    pub consumed: Option<HandbackConsumedWire>,
}

/// What `swarm show` prints (`schema/ext-paseo.json` `swarm_show_record`, P3-39): the
/// `paseo.swarm.mode.get` and `policy.get` results of one Swarm, read from the ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmShowOutput {
    /// Always 1.
    pub format: u8,
    pub mode: SwarmModeGetResult,
    /// `null` when no policy has been committed.
    pub policy: Option<PolicyGetResult>,
}

/// The most bytes `swarm show` prints (SPEC §12.3): a committed policy fits a frame.
pub const MAX_SWARM_SHOW_BYTES: usize = 1_114_112;

/// The most bytes `swarm receipt show` and `swarm receipt consume` print (EXT-PASEO §12.5):
/// the items of §14.10, one policy and the envelope.
pub const MAX_RECEIPT_SHOW_BYTES: usize = 25_165_824;

/// The receipt file `swarm downgrade` writes (SPEC §12.5 step 4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DowngradeReceipt {
    /// Always 1.
    pub format: u8,
    pub receipt_id: Str<HandbackId>,
    pub swarm_id: Str<SwarmId>,
    pub operation_id: Str<OperationId>,
    pub handback_digest: Digest,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";

    /// A small record with every part non-empty and two items per list, so the
    /// separators between items are exercised too.
    fn record() -> HandbackRecordWire {
        let state = |before: &str, after: &str| json!({"before": before, "after": after});
        let rev = |b: u64, a: u64| json!({"before": b, "after": a});
        serde_json::from_value(json!({
            "header": {
                "handback_id": "hbk_0123456789ABCDEFGHJKMNPQRS", "node_id": NODE,
                "kernel_version": "0.1.0", "swarm_id": SWARM,
                "transition_id": "trn_0123456789ABCDEFGHJKMNPQRS", "offline": false,
                "committed_at_ms": 1_700_000_060_001_u64,
                "revisions": {"mode_revision": rev(1, 2), "policy_revision": rev(1, 1),
                    "lineage_revision": rev(1, 1), "placement_revision": rev(0, 0),
                    "driver_epoch": rev(1, 2)},
                "settled": [{"kind": "delivery", "state": "expired",
                    "reason": "switch_abandoned", "count": 2}],
                "last_origin_seq": 2,
                "policy_digest": format!("sha256:{}", "ab".repeat(32))
            },
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator", "grants": [{"capability": "shell"}]}],
                "members": [{"member_id": "lead", "role_id": "orchestrator", "pool": "claude"}],
                "concurrency": {"pools": {"claude": 1}, "expiry_minutes": 30}},
            "lineage": [
                {"member_id": "kid", "generation": 1, "parent_member_id": "lead",
                    "pool": "codex", "grants": [{"capability": "team.message", "scope": "*"}],
                    "depth": 1, "state": "active", "origin_node": NODE,
                    "admitted_at_ms": 1, "activated_at_ms": 2},
                {"member_id": "kid2", "generation": 1, "parent_member_id": "lead",
                    "pool": "codex", "depth": 1, "state": "admitted", "origin_node": NODE,
                    "admitted_at_ms": 3}
            ],
            "intents": [
                {"intent_id": "int_0123456789ABCDEFGHJKMNPQRS", "kind": "create",
                    "member_id": "kid2", "generation": 1, "replay_key": "rk-1",
                    "state": state("pending", "failed"), "reason": "switch_abandoned",
                    "outcome_unknown": false},
                {"intent_id": "int_1123456789ABCDEFGHJKMNPQRS", "kind": "archive",
                    "member_id": "kid", "generation": 1, "replay_key": "rk-2",
                    "state": state("dispatching", "uncertain"), "reason": "switch_abandoned",
                    "outcome_unknown": true}
            ],
            "deliveries": [
                {"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                    "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                    "from_member_id": "lead", "to_member_id": "kid",
                    "state": state("queued", "expired"), "reason": "switch_abandoned",
                    "outcome_unknown": false, "exposed": true},
                {"delivery_id": "dlv_1123456789ABCDEFGHJKMNPQRS",
                    "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
                    "from_member_id": "kid", "to_member_id": "lead",
                    "state": state("queued", "handed_off"), "outcome_unknown": false}
            ]
        }))
        .unwrap()
    }

    /// The streamed digest equals SHA-256 over the fully materialised `C(r)`, so the
    /// two code paths cannot drift (Lead ruling #1438).
    #[test]
    fn streamed_digest_equals_the_materialised_one() {
        let r = record();
        let whole = crate::canonical::to_vec(&serde_json::to_value(&r).unwrap()).unwrap();
        let hash: [u8; 32] = Sha256::digest(&whole).into();
        let materialised = Digest::sha256(&hash);
        let items = |list: &[Vec<u8>]| list.to_vec();
        let lineage: Vec<Vec<u8>> = r
            .lineage
            .iter()
            .map(|i| item_canonical(i).unwrap())
            .collect();
        let intents: Vec<Vec<u8>> = r
            .intents
            .iter()
            .map(|i| item_canonical(i).unwrap())
            .collect();
        let deliveries: Vec<Vec<u8>> = r
            .deliveries
            .iter()
            .map(|i| item_canonical(i).unwrap())
            .collect();
        let streamed = handback_digest(
            &item_canonical(&r.header).unwrap(),
            &item_canonical(&r.policy).unwrap(),
            items(&lineage).iter().map(Vec::as_slice),
            intents.iter().map(Vec::as_slice),
            deliveries.iter().map(Vec::as_slice),
        );
        assert_eq!(streamed, materialised);
        // Empty lists stream as `[]` too.
        let mut empty = r.clone();
        empty.lineage.clear();
        empty.intents.clear();
        empty.deliveries.clear();
        let whole = crate::canonical::to_vec(&serde_json::to_value(&empty).unwrap()).unwrap();
        let hash: [u8; 32] = Sha256::digest(&whole).into();
        let none: [&[u8]; 0] = [];
        assert_eq!(
            handback_digest(
                &item_canonical(&empty.header).unwrap(),
                &item_canonical(&empty.policy).unwrap(),
                none,
                none,
                none,
            ),
            Digest::sha256(&hash)
        );
    }

    /// The largest lineage item fits one page at the minimum `max_frame` (16 KiB)
    /// with room for the envelope and `handback_digest` (Lead ruling #1438): grants
    /// at the 8 KiB cap, every name at its longest, every number at its largest.
    #[test]
    fn the_largest_lineage_item_fits_the_minimum_frame() {
        let name = |c: char| {
            std::iter::once('a')
                .chain(std::iter::repeat_n(c, 63))
                .collect::<String>()
        };
        let mut scope: Vec<String> = Vec::new();
        let grants_at = |scope: &[String]| -> Vec<GrantWire> {
            serde_json::from_value(json!([{"capability": "files.read", "scope": scope}])).unwrap()
        };
        loop {
            scope.push(format!("{:0>100}", scope.len()));
            if !crate::lifecycle::grants_within_bytes(&grants_at(&scope)) {
                scope.pop();
                break;
            }
        }
        let grants = grants_at(&scope);
        let grants_len = item_canonical(&grants).unwrap().len();
        assert!(grants_len > 8_000 && grants_len <= 8_192, "{grants_len}");
        let max = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let item: LineageRecordWire = serde_json::from_value(json!({
            "member_id": name('m'), "generation": max, "parent_member_id": name('p'),
            "pool": name('v'), "grants": grants, "depth": 16, "state": "terminated",
            "origin_node": NODE, "admitted_at_ms": max, "activated_at_ms": max,
            "terminated_at_ms": max, "terminated_reason": "ancestor_terminated"
        }))
        .unwrap();
        let bytes = item_canonical(&item).unwrap().len();
        // RESPONSE_OVERHEAD (512) plus `handback_digest` and the part's key.
        assert!(bytes + 1_024 <= 16_384, "{bytes}");
    }

    fn longest<T: Copy>(all: &[T], text: fn(T) -> &'static str) -> &'static str {
        all.iter()
            .map(|v| text(*v))
            .max_by_key(|t| t.len())
            .unwrap()
    }

    /// The worst-case record size at the caps, from item shapes with every field at
    /// its longest: identifiers at their length limits, strings at their worst
    /// escaping and grants at `MAX_LINEAGE_GRANTS_BYTES`. The bound in the constants
    /// comment (about 21 MiB) must cover it (Lead ruling #1519).
    #[test]
    fn the_worst_case_record_fits_the_documented_size() {
        use swarm_kernel_core::delivery::DeliveryState;
        use swarm_kernel_core::lineage::MAX_LINEAGE_GRANTS_BYTES;
        let max = 9_007_199_254_740_991_u64;
        let member = "m".repeat(64);
        let escaped = "\\".repeat(128);
        let c = |v: serde_json::Value| crate::canonical::to_vec(&v).unwrap().len();
        let lineage = c(
            json!({"member_id": member, "generation": max, "parent_member_id": member,
            "pool": "p".repeat(64), "grants": [], "depth": max, "state":
            longest(LineageState::ALL, LineageState::as_str), "origin_node": NODE,
            "admitted_at_ms": max, "activated_at_ms": max, "terminated_at_ms": max,
            "terminated_reason": longest(TerminationReason::ALL, TerminationReason::as_str)}),
        ) - "[]".len()
            + MAX_LINEAGE_GRANTS_BYTES;
        let state = |all: &[&'static str]| *all.iter().max_by_key(|t| t.len()).unwrap();
        let intent_state = longest(IntentState::ALL, IntentState::as_str);
        let intent = c(json!({"intent_id": "int_0123456789ABCDEFGHJKMNPQRS",
            "kind": longest(IntentKind::ALL, IntentKind::as_str), "member_id": member,
            "generation": max, "expected_session": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS",
                "epoch": max},
            "binding": {"kind": "paseo", "handle": escaped}, "replay_key": escaped,
            "state": {"before": intent_state, "after": intent_state},
            "reason": longest(SettlementReason::ALL, SettlementReason::as_str),
            "outcome_unknown": false}));
        let delivery_state = state(&DeliveryState::ALL.map(DeliveryState::as_str));
        let delivery = c(json!({"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": max},
            "from_member_id": member, "to_member_id": member,
            "state": {"before": delivery_state, "after": delivery_state},
            "reason": longest(SettlementReason::ALL, SettlementReason::as_str),
            "outcome_unknown": false, "exposed": true}));
        // Any one item fits a page at the minimum `max_frame` (P3-23), beside the
        // fields around the items and the 512 bytes kept for the response envelope.
        let around = serde_json::to_vec(&SwarmHandbackGetResult::Deliveries {
            handback_digest: Digest::sha256(&[0; 32]),
            deliveries: Vec::new(),
            // base64url of the cursor's 8-byte tag and 8-byte position.
            next_cursor: Some(Cursor::try_from("A".repeat(22)).unwrap()),
        })
        .unwrap()
        .len();
        for item in [lineage, intent, delivery] {
            assert!(item + around + 512 <= 16_384, "{item} {around}");
        }
        let total = lineage * MAX_HANDBACK_LINEAGE
            + intent * MAX_HANDBACK_INTENTS
            + delivery * MAX_HANDBACK_DELIVERIES;
        println!(
            "worst-case item bytes: lineage {lineage}, intent {intent}, delivery {delivery}; record {total}"
        );
        assert!(
            total <= 21 * 1024 * 1024,
            "{lineage} {intent} {delivery} {total}"
        );
        // What `swarm receipt show` prints: the record, one policy of at most a frame,
        // and 64 KiB for the header and the names around them.
        let printed = total + crate::frame::MAX_FRAME as usize + 65_536;
        assert!(printed <= MAX_RECEIPT_SHOW_BYTES, "{printed}");
    }

    /// `swarm show` adds to a policy of at most a frame less than 64 KiB, with every
    /// other field at its longest.
    #[test]
    fn the_largest_swarm_show_fits_the_documented_size() {
        use swarm_kernel_core::authority::{AuthMethod, Authority};
        use swarm_kernel_core::ext_paseo::switch::TransitionPhase;
        let max = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let opaque = "r".repeat(128);
        let transition = json!({"transition_id": "trn_0123456789ABCDEFGHJKMNPQRS",
            "operation_id": "\\".repeat(128),
            "from": longest(&[Authority::Native, Authority::Kernel], Authority::as_str),
            "to": longest(&[Authority::Native, Authority::Kernel], Authority::as_str),
            "phase": longest(&TransitionPhase::ALL, TransitionPhase::as_str),
            "started_at_ms": max, "drain_deadline_ms": max, "committed_at_ms": max,
            "auth_method": AuthMethod::TokenPassphrase.as_str()});
        let digest = format!("sha256:{}", "ab".repeat(32));
        let kinds: Vec<String> = (0..8).map(|n| format!("k{n}{}", "x".repeat(62))).collect();
        let driver = json!({"driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "attached": false,
            "attach_epoch": max, "worker_generation": max, "binding_kinds": kinds});
        let mut output: SwarmShowOutput = serde_json::from_value(json!({
            "format": 1,
            "mode": {"record": {"authority": "native", "native_mode": "shadow",
                    "mode_revision": max, "driver_epoch": max, "worker_generation": max,
                    "placement_revision": max, "transition": transition,
                    "placement": digest,
                    "paseo_placement": {"project_ref": opaque, "workspace_ref": opaque}},
                "policy_revision": max, "lineage_revision": max, "last_transition": transition,
                "last_handback": {"handback_id": "hbk_0123456789ABCDEFGHJKMNPQRS",
                    "handback_digest": digest},
                "drivers": vec![driver; 16]},
            "policy": {"revision": max, "digest": digest, "policy_digest": digest,
                "policy": record().policy, "committed_at_ms": max}
        }))
        .unwrap();
        let size = |o: &SwarmShowOutput| serde_json::to_vec(o).unwrap().len();
        let policy = serde_json::to_vec(&output.policy).unwrap().len();
        let around = size(&output) - policy;
        let limit = MAX_SWARM_SHOW_BYTES - crate::frame::MAX_FRAME as usize;
        assert_eq!(limit, 65_536);
        assert!(around < limit, "{around}");
        // The answer of `paseo.swarm.mode.get` has to fit the smallest `max_frame`, with the
        // 512 bytes kept for the envelope.
        let mode = serde_json::to_vec(&output.mode).unwrap().len();
        assert!(mode + 512 <= 16_384, "{mode}");
        // `policy` is there, also without one.
        output.policy = None;
        let text = serde_json::to_string(&output).unwrap();
        assert!(text.ends_with(",\"policy\":null}"), "{text}");
    }
}
