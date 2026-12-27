//! The size of one response against `max_frame` (SPEC §7.1): the budget a paged read
//! fills its page from, and the encoded length every response is checked by.

use std::io;

use serde::Serialize;
use swarm_kernel_core::error::KernelError;

use super::driver::RESPONSE_OVERHEAD;

/// The longest text around the result of a response: `{"id":9007199254740991,"result":`
/// and `}`.
pub(crate) const ENVELOPE: usize = 33;

/// The encoded length of `value`, without building the encoding.
pub(crate) fn encoded_len<T: Serialize>(value: &T) -> Result<usize, KernelError> {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(|_| KernelError::Internal)?;
    Ok(count.0)
}

/// The room left for items on one page.
#[derive(Debug)]
pub(crate) struct PageBudget {
    around: usize,
    used: usize,
    max_frame: usize,
    empty: bool,
}

impl PageBudget {
    /// `around` is the result without items, with a `next_cursor` as long as the one
    /// that may follow: everything around the items is counted first.
    pub fn new<T: Serialize>(around: &T, max_frame: usize) -> Result<Self, KernelError> {
        let around = encoded_len(around)?.saturating_add(RESPONSE_OVERHEAD);
        Ok(Self {
            around,
            used: around,
            max_frame,
            empty: true,
        })
    }

    /// Whether an item of `len` encoded bytes fits on a page of its own.
    pub fn fits_alone(&self, len: usize) -> bool {
        self.around.saturating_add(len).saturating_add(1) <= self.max_frame
    }

    /// Whether an item of `len` encoded bytes goes on this page, counting it if so.
    /// The first one always does (a page returns at least one item).
    pub fn take(&mut self, len: usize) -> bool {
        // One separator per item.
        let after = self.used.saturating_add(len).saturating_add(1);
        if !self.empty && after > self.max_frame {
            return false;
        }
        self.used = after;
        self.empty = false;
        true
    }
}

/// The room for the encoded `items` of one page under the `max_bytes` of a request.
#[derive(Debug)]
pub(crate) struct ItemsBudget {
    used: usize,
    max_bytes: usize,
}

impl ItemsBudget {
    /// The brackets of the array.
    const EMPTY: usize = 2;

    pub fn new(max_bytes: Option<u64>) -> Self {
        Self {
            used: Self::EMPTY,
            max_bytes: max_bytes.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX)),
        }
    }

    /// Whether an item of `len` encoded bytes goes on this page, counting it if so. The
    /// first one always does.
    pub fn take(&mut self, len: usize) -> bool {
        let first = self.used == Self::EMPTY;
        // A comma before every item but the first.
        let after = self
            .used
            .saturating_add(len)
            .saturating_add(usize::from(!first));
        if !first && after > self.max_bytes {
            return false;
        }
        self.used = after;
        true
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn counts_the_encoded_bytes() {
        for v in [
            json!({}),
            json!({"a": "\u{1}\"é\\", "b": [1, null, {"c": true}]}),
            json!("\u{1f600}\n"),
        ] {
            assert_eq!(
                encoded_len(&v).unwrap(),
                serde_json::to_vec(&v).unwrap().len()
            );
        }
    }

    #[test]
    fn the_envelope_is_the_longest() {
        let id = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let empty = swarm_kernel_proto::envelope::encode_response(id, &json!({})).unwrap();
        assert_eq!(empty.len(), ENVELOPE.saturating_add("{}".len()));
    }

    /// The reads that count only their items reserve more than the fields around them
    /// take at their longest.
    #[test]
    fn the_reserves_cover_the_fields_around_the_items() {
        use swarm_kernel_proto::ext_paseo::shadow::ShadowStagesResult;
        use swarm_kernel_proto::lifecycle::{AsOf, DriverIntentsResult};
        use swarm_kernel_proto::text::{Cursor, Uint53};
        use swarm_kernel_proto::wire::{DriverLeaseResult, MessageListResult};

        let max = Uint53::try_from(swarm_kernel_core::ids::MAX_SAFE_INTEGER).unwrap();
        let as_of = AsOf {
            attach_epoch: Some(max),
            mode_revision: Some(max),
            policy_revision: max,
            lineage_revision: max,
            placement_revision: max,
            driver_epoch: max,
            read_at_ms: max,
        };
        let position = |bytes: &[u8]| Some(crate::cursor::encode_position([0; 8], bytes).unwrap());
        let message_cursor = Cursor::try_from("A".repeat(43)).unwrap();
        let messages = |as_of| MessageListResult {
            messages: Vec::new(),
            // base64url of 32 bytes: tag, origin node and sequence number.
            next_cursor: Some(message_cursor.clone()),
            as_of,
        };
        let stages = ShadowStagesResult {
            stages: Vec::new(),
            next_cursor: position(&[0; 8]),
        };
        let with_as_of = RESPONSE_OVERHEAD.saturating_add(super::super::messages::AS_OF_RESERVE);
        for (name, around, reserve) in [
            (
                "message.list with as_of",
                encoded_len(&messages(Some(as_of))),
                with_as_of,
            ),
            (
                "message.list",
                encoded_len(&messages(None)),
                RESPONSE_OVERHEAD,
            ),
            (
                "driver.lease",
                encoded_len(&DriverLeaseResult { leases: Vec::new() }),
                RESPONSE_OVERHEAD,
            ),
            (
                "driver.intents",
                encoded_len(&DriverIntentsResult {
                    intents: Vec::new(),
                }),
                RESPONSE_OVERHEAD,
            ),
            (
                "paseo.shadow.stages",
                encoded_len(&stages),
                RESPONSE_OVERHEAD,
            ),
        ] {
            let longest = around.unwrap().saturating_add(ENVELOPE);
            println!("{name}: {longest} of {reserve} bytes");
            assert!(longest <= reserve, "{name}: {longest} of {reserve} bytes");
        }
    }

    /// `message.send` admits what fits a lease (SPEC §15.9). The fields that an inbox puts
    /// around the same record are fewer.
    #[test]
    fn what_fits_a_lease_fits_an_inbox() {
        use swarm_kernel_proto::inbox::MessageInboxResult;

        let max = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let result: MessageInboxResult = serde_json::from_value(json!({
            "items": [{"message": {
                    "message_id": {"swarm_id": "swarm_0123456789ABCDEFGHJKMNPQRS",
                        "origin_node": "node_0123456789ABCDEFGHJKMNPQRS", "origin_seq": 1},
                    "from_member_id": "a", "to_member_id": "b", "thread_id": "t",
                    "summary": "s", "body": "b", "admitted_at_ms": 1,
                    "delivery": {"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                        "state": "dispatching", "outcome_unknown": false,
                        "expires_at_ms": 1},
                    "sender_auth": "session",
                    "credential_id": "cred_0123456789ABCDEFGHJKMNPQRS"},
                "delivery_state": "dispatching", "expires_at_ms": max}],
            "next_cursor": "A".repeat(43),
            "as_of": {"mode_revision": max, "policy_revision": max, "lineage_revision": max,
                "placement_revision": max, "driver_epoch": max, "attach_epoch": max, "read_at_ms": max}}))
        .unwrap();
        // Counted with the shortest record in it, which is more than the text around it.
        let whole = encoded_len(&result).unwrap();
        assert!(whole <= super::super::messages::LEASE_WRAPPER);

        // The cursor and the envelope have their own reserve.
        let mut empty = result;
        empty.items.clear();
        let longest = encoded_len(&empty).unwrap().saturating_add(ENVELOPE);
        empty.next_cursor = None;
        let counted = encoded_len(&empty).unwrap();
        assert!(longest <= counted.saturating_add(RESPONSE_OVERHEAD));
    }

    /// A window record with every field at its longest.
    fn largest_window(captures: usize) -> swarm_kernel_proto::ext_paseo::shadow::WindowRecord {
        let max = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let id = |prefix: &str| format!("{prefix}0123456789ABCDEFGHJKMNPQRS");
        let (name, key, opaque) = ("m".repeat(64), "\\".repeat(128), "r".repeat(128));
        let place = json!({"project_ref": opaque, "workspace_ref": opaque});
        let capture = json!({"run_id": key, "count": max, "min_ordinal": max,
            "max_ordinal": max, "ordinal_gaps": max, "ordinal_duplicates": max});
        let captures = vec![capture; captures];
        serde_json::from_value(json!({"window_id": id("win_"), "opened_at": max,
            "closed_at": max, "policy_revision": max, "control_revision": max,
            "mode_revision": max, "trust": {"host": "sandboxed",
                "operator_approved_baseline": false, "members_sandboxed": false},
            "comparator_version": name, "baseline_trusted": false, "control_rollback": false,
            "observer": id("obs_"), "state": "discarded", "discarded_at": max,
            "observed_from": max, "scope": place, "open_operation_id": key,
            "close_operation_id": key, "discard_operation_id": key, "captures": captures,
            "captures_truncated": false, "auth_method": "token+passphrase"}))
        .unwrap()
    }

    /// `paseo.shadow.report` has no pages. SPEC §4 gives two bounds, checked here with every
    /// other field at its longest: an empty window's report, and one full to every cap,
    /// which must fit the largest frame so that some `max_frame` lets an operator read it.
    #[test]
    fn shadow_reports_stay_under_the_documented_bounds() {
        use swarm_kernel_proto::ext_paseo::shadow::{Operation, ShadowReportResult};

        use crate::ext_paseo::shadow::{REPORT_CAPTURES, REPORT_CODES, REPORT_GAPS};

        let max = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let report = |count: u64, codes: usize, gaps: usize, captures: usize| {
            let by_code: serde_json::Map<String, serde_json::Value> = (0..codes)
                .map(|i| (format!("c{i:0>63}"), json!(count)))
                .collect();
            let counts = json!({"match": count, "expected_difference": count,
                "mismatch": count, "incomplete": count, "recorded_only": count,
                "missing": count, "late": count, "expired": count, "dropped": count,
                "by_code": by_code, "no_evidence": false, "codes_truncated": false});
            let rows: Vec<_> = Operation::ALL
                .iter()
                .flat_map(|op| {
                    let counts = &counts;
                    let stages = crate::ext_paseo::comparison::flow::stages(*op).iter();
                    stages.map(move |s| json!({"operation": op, "stage": s, "counts": counts}))
                })
                .collect();
            let gap = json!({"source": "observer", "reason": "r".repeat(64), "count": max,
                "from": max, "to": max});
            let report = json!({"window": largest_window(captures), "rows": rows,
                "gaps": vec![gap; gaps], "gaps_truncated": false});
            let report: ShadowReportResult = serde_json::from_value(report).unwrap();
            encoded_len(&report).unwrap().saturating_add(ENVELOPE)
        };
        let empty = report(0, 0, 0, 0);
        println!("shadow.report: {empty} bytes for an empty window");
        let longest = report(max, REPORT_CODES, REPORT_GAPS, REPORT_CAPTURES);
        println!("shadow.report: {longest} bytes at every cap");
        assert!(empty < 10_000, "{empty} bytes");
        assert!(longest < 800_000, "{longest} bytes");
    }

    /// No single item of the four reads is too large for a page at the smallest frame,
    /// so "at least one item" always fits: every field at its longest.
    #[test]
    fn the_largest_list_items_fit_the_minimum_frame() {
        use swarm_kernel_core::lineage::{
            IntentKind, IntentOrigin, IntentState, MAX_LINEAGE_GRANTS_BYTES, ProposalState,
            SettlementReason, SpawnReason,
        };
        use swarm_kernel_proto::authority::SwarmListEntry;
        use swarm_kernel_proto::lifecycle::{IntentWire, ProposalWire};

        fn longest<T: Copy>(all: &[T], text: fn(T) -> &'static str) -> &'static str {
            all.iter()
                .map(|v| text(*v))
                .max_by_key(|t| t.len())
                .unwrap()
        }
        let max = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let id = |prefix: &str| format!("{prefix}0123456789ABCDEFGHJKMNPQRS");
        let digest = format!("sha256:{}", "a".repeat(64));
        // A name, a key at its worst escaping, an opaque reference and a title.
        let (name, key) = ("m".repeat(64), "\\".repeat(128));
        let (opaque, title) = ("r".repeat(128), "\\".repeat(240));
        let place = json!({"project_ref": opaque, "workspace_ref": opaque});
        let reasons: Vec<&str> = SpawnReason::ALL.iter().map(|r| r.as_str()).collect();

        let swarm = json!({"swarm_id": id("swarm_"), "project_id": id("proj_"),
            "team_id": name, "origin": "registered", "registration": {"project_ref": opaque, "workspace_ref": opaque,
                "team_title": title},
            "registration_revision": max, "registered_at_ms": max, "authority": "native",
            "native_mode": "shadow", "mode_revision": max, "policy_revision": max,
            "lineage_revision": max});
        let proposal = json!({"proposal_id": id("prop_"), "parent_member_id": name,
            "member_id": name, "binding_kind": "paseo", "pool": name, "grants": [], "depth": 16,
            "request_digest": digest, "launch_digest": digest, "prompt_digest": digest,
            "replay_key": key, "reasons": reasons, "proposal_digest": digest,
            "state": longest(ProposalState::ALL, ProposalState::as_str), "created_at_ms": max,
            "expires_at_ms": max, "decided_at_ms": max, "decided_by": id("op_"),
            "decision_auth_method": "token+passphrase"});
        let intent = json!({"intent_id": id("int_"), "swarm_id": id("swarm_"),
            "kind": longest(IntentKind::ALL, IntentKind::as_str), "member_id": name,
            "generation": max, "origin": longest(IntentOrigin::ALL, IntentOrigin::as_str),
            "expected_session": {"session_id": id("sess_"), "epoch": max},
            "binding": {"kind": "k".repeat(64), "handle": key}, "launch_digest": digest,
            "prompt_digest": digest, "placement": digest, "paseo_placement": place, "project_ref": opaque,
            "publication_digest": digest, "depends_on": [id("int_"), id("int_")],
            "replay_key": key, "state": longest(IntentState::ALL, IntentState::as_str),
            "lease_epoch": max, "attach_epoch": max, "binding_kind": "k".repeat(64),
            "outcome_unknown": false, "issued_at_ms": max,
            "expires_at_ms": max, "settled_at_ms": max,
            "reason": longest(SettlementReason::ALL, SettlementReason::as_str)});
        // The typed form: a misspelt field or a value over its limit would not decode.
        let swarm: SwarmListEntry = serde_json::from_value(swarm).unwrap();
        let proposal: ProposalWire = serde_json::from_value(proposal).unwrap();
        let intent: IntentWire = serde_json::from_value(intent).unwrap();
        let window = largest_window(crate::ext_paseo::shadow::REPORT_CAPTURES);
        for (read, len) in [
            ("swarm.list", encoded_len(&swarm)),
            (
                "member.proposals",
                encoded_len(&proposal).map(|n| n.saturating_add(MAX_LINEAGE_GRANTS_BYTES)),
            ),
            ("intent.list", encoded_len(&intent)),
            ("paseo.shadow.windows", encoded_len(&window)),
        ] {
            let len = len.unwrap();
            println!("{read}: largest item {len} bytes");
            // 512 more for the list key, the cursor and `as_of`.
            let page = len.saturating_add(RESPONSE_OVERHEAD).saturating_add(512);
            assert!(page <= 16_384, "{read}: {len} bytes");
        }
    }

    #[test]
    fn takes_the_first_item_and_then_only_what_fits() {
        // `{}` and the reserve leave 10 bytes.
        let frame = RESPONSE_OVERHEAD.saturating_add(12);
        let mut budget = PageBudget::new(&json!({}), frame).unwrap();
        assert!(budget.take(4));
        assert!(!budget.take(5));
        assert!(budget.take(4));
        assert!(!budget.take(0));
        let mut budget = PageBudget::new(&json!({}), frame).unwrap();
        assert!(budget.take(1_000));
        assert!(!budget.take(0));
    }
}
