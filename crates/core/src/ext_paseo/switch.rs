//! The switch of a Swarm between an orchestrator's own messaging (`native`) and the
//! kernel (SPEC §14.9), its settlements, the hand-back record and the registration and
//! placement refs that the migration extension stores. Pure.

use super::other_events::OTHER_EVENTS;
use crate::authority::{AuthMethod, Authority, PlacementOrigin, UnknownName, text_enum};
use crate::ids::{
    HandbackId, MAX_SAFE_INTEGER, NodeId, OperationId, OperatorId, SwarmId, TransitionId,
};
use crate::operator::GrantId;
use crate::traits::{StoreError, WallMs};

/// The native mode last recorded by a switch; informational (SPEC §14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NativeMode {
    Off,
    Shadow,
}

impl NativeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            NativeMode::Off => "off",
            NativeMode::Shadow => "shadow",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [NativeMode::Off, NativeMode::Shadow]
            .into_iter()
            .find(|m| m.as_str() == text)
    }
}

/// Phase of a switch (SPEC §14.9). `fencing_in` (to `kernel`) and `draining_out`
/// (to `native`) are open; `committed` and `aborted` are closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransitionPhase {
    FencingIn,
    DrainingOut,
    Committed,
    Aborted,
}

impl TransitionPhase {
    pub const ALL: [TransitionPhase; 4] = [
        TransitionPhase::FencingIn,
        TransitionPhase::DrainingOut,
        TransitionPhase::Committed,
        TransitionPhase::Aborted,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            TransitionPhase::FencingIn => "fencing_in",
            TransitionPhase::DrainingOut => "draining_out",
            TransitionPhase::Committed => "committed",
            TransitionPhase::Aborted => "aborted",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == text)
    }

    pub const fn is_open(self) -> bool {
        matches!(
            self,
            TransitionPhase::FencingIn | TransitionPhase::DrainingOut
        )
    }
}

/// A switch record (SPEC §14.9; written by P3-10, read here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionRecord {
    pub transition_id: TransitionId,
    pub operation_id: OperationId,
    pub from: Authority,
    pub to: Authority,
    pub phase: TransitionPhase,
    pub started_at: WallMs,
    pub drain_deadline: WallMs,
    pub committed_at: Option<WallMs>,
    pub auth_method: Option<AuthMethod>,
}

/// What the extension keeps with the authority record of a Swarm (SPEC §14.2, §15.12). A
/// Swarm that it never touched, one made by `swarm.create` included, has the default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchState {
    pub native_mode: NativeMode,
    /// 0 for a Swarm that was never switched; above 0 marks a managed Swarm.
    pub mode_revision: u64,
    pub placement: Option<Placement>,
    /// Who set the placement; there is one exactly if there is a placement.
    pub placed_by: Option<PlacementOrigin>,
    /// The open switch, if any; a closed one is never stored here.
    pub transition: Option<TransitionRecord>,
    pub registration: Option<Registration>,
    pub registration_revision: u64,
}

impl Default for SwitchState {
    fn default() -> Self {
        Self::registered(None)
    }
}

impl SwitchState {
    /// Of a newly registered Swarm. Refs, when given, start at registration revision 1.
    pub fn registered(registration: Option<Registration>) -> Self {
        Self {
            native_mode: NativeMode::Off,
            mode_revision: 0,
            placement: None,
            placed_by: None,
            transition: None,
            registration_revision: u64::from(registration.is_some()),
            registration,
        }
    }

    /// Whether a switch was ever committed. An aborted one leaves the revision as it is.
    pub fn was_switched(&self) -> bool {
        self.mode_revision > 0
    }

    /// The phase of the open switch, if any.
    pub fn open_phase(&self) -> Option<TransitionPhase> {
        self.transition
            .as_ref()
            .map(|t| t.phase)
            .filter(|p| p.is_open())
    }

    /// Whether the stored values are within the protocol's ranges and no closed switch is
    /// stored as the open one.
    pub fn is_sound(&self) -> bool {
        self.mode_revision <= MAX_SAFE_INTEGER
            && self.registration_revision <= MAX_SAFE_INTEGER
            && self.transition.as_ref().is_none_or(|t| t.phase.is_open())
            && self.placed_by.is_some() == self.placement.is_some()
    }
}

macro_rules! closed_enum {
    ($(#[$doc:meta])* $name:ident { $($variant:ident => $text:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            pub fn parse(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == text)
            }
        }
    };
}

closed_enum!(
    /// A settlement item's kind (SPEC §14.9 `paseo.swarm.mode.settle`).
    SettlementKind {
        Message => "message",
        SpawnProposal => "spawn_proposal",
        SpawnReservation => "spawn_reservation",
        ArchiveBatch => "archive_batch",
        SessionReservation => "session_reservation",
        Other => "other",
        Intent => "intent",
    }
);

closed_enum!(
    /// How the host settled an old-path item (SPEC §14.9, ADR §6.3).
    Disposition {
        Delivered => "delivered",
        Abandoned => "abandoned",
        LeftNative => "left_native",
        Uncertain => "uncertain",
        Superseded => "superseded",
        Cleaned => "cleaned",
    }
);

closed_enum!(
    /// The closed set of §13.5 expected-difference codes a human may confirm at
    /// `paseo.swarm.mode.begin` (SPEC §14.9). Adding one needs a SPEC change.
    ConfirmedDifference {
        MemberLevelLeaseAuthorization => "member_level_lease_authorization",
        LabelRoutingRecovery => "label_routing_recovery",
        ManualApprovalPending => "manual_approval_pending",
        RoundRobinOrder => "round_robin_order",
        NativeProviderBlock => "native_provider_block",
    }
);

/// The revisions a switch compares at begin and again at commit (SPEC §14.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revisions {
    pub mode: u64,
    pub policy: u64,
    pub lineage: u64,
    pub placement: u64,
}

/// What `paseo.swarm.mode.begin` stored about a switch, beyond its [`TransitionRecord`]:
/// who began it (only that operator may settle, commit or abort, SPEC §14.9), the
/// grant that authorized it, and the begin params as canonical JSON, which bind the
/// commit to what the human approved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionDetail {
    pub swarm: SwarmId,
    pub record: TransitionRecord,
    pub principal: OperatorId,
    pub grant: Option<GrantId>,
    pub begin_params: Vec<u8>,
    /// The revisions at begin; commit requires them unchanged.
    pub revisions: Revisions,
    /// The plugin definition digest of the committed policy at a `to: native` begin;
    /// that commit requires it unchanged (Lead ruling #1434). `None` toward `kernel`.
    pub policy_digest: Option<String>,
    pub closed_at: Option<WallMs>,
    pub abort_reason: Option<String>,
}

/// One old-path item the host settled (SPEC §14.9 `paseo.swarm.mode.settle`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementRecord {
    pub item_ref: String,
    pub kind: SettlementKind,
    pub disposition: Disposition,
    pub recorded_at: WallMs,
}

/// One item of the manifest the kernel froze when a `to: native` switch began
/// (SPEC §14.9): a non-terminal delivery (`message`) or intent (`intent`), with its
/// state then, which the hand-back record reports as `before`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestItem {
    pub item_ref: String,
    pub kind: SettlementKind,
    pub state: String,
    pub outcome_unknown: bool,
}

/// A part of a hand-back record (SPEC §14.10 `paseo.swarm.handback.get` `part`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HandbackPart {
    Header,
    Policy,
    Lineage,
    Intents,
    Deliveries,
}

impl HandbackPart {
    pub const ALL: [Self; 5] = [
        Self::Header,
        Self::Policy,
        Self::Lineage,
        Self::Intents,
        Self::Deliveries,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Policy => "policy",
            Self::Lineage => "lineage",
            Self::Intents => "intents",
            Self::Deliveries => "deliveries",
        }
    }
}

/// A downgrade's immutable hand-back record as written once (SPEC §14.10): the
/// canonical JSON of every item, one row each, and the digest over the canonical
/// record they make up (Lead ruling #1438). Consumption is kept apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandbackRecord {
    pub meta: HandbackMeta,
    /// The header without `handback_digest` and `consumed`.
    pub header: Vec<u8>,
    pub policy: Vec<u8>,
    pub lineage: Vec<Vec<u8>>,
    pub intents: Vec<Vec<u8>>,
    pub deliveries: Vec<Vec<u8>>,
}

/// A stored hand-back record without its items.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandbackMeta {
    pub handback_id: crate::ids::HandbackId,
    pub swarm: SwarmId,
    pub transition: Option<TransitionId>,
    /// `"sha256:"` + hex of SHA-256 over the canonical record.
    pub digest: String,
    pub created_at: WallMs,
    pub consumed: Option<HandbackConsumption>,
    /// Item counts of the paged parts.
    pub lineage: u64,
    pub intents: u64,
    pub deliveries: u64,
}

/// Who consumed a hand-back record, once (SPEC §14.10 `paseo.swarm.handback.consume`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandbackConsumption {
    pub at: WallMs,
    pub consumer_operation_id: String,
    /// The consuming principal, as audited.
    pub principal: String,
}

/// Marks a hand-back record consumed, with its audit event;
/// [`StoreError::Conflict`] if it is already consumed or its digest
/// differs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandbackConsume {
    pub swarm: SwarmId,
    pub handback_id: crate::ids::HandbackId,
    pub digest: String,
    pub consumption: HandbackConsumption,
    pub audit: Vec<crate::traits::AuditEvent>,
}

/// The authority change of a switch commit (SPEC §14.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeChange {
    pub authority: Authority,
    pub native_mode: NativeMode,
    pub mode_revision: u64,
    /// The advanced epoch: every attachment and lease of the earlier one is revoked.
    pub driver_epoch: u64,
}

/// One step of a switch, written in one store transaction with its audit events
/// and operation record.
#[derive(Debug, PartialEq, Eq)]
pub enum SwitchStep {
    /// Inserts the open transition. The Swarm's stored revisions and `driver_epoch`
    /// must equal `detail.revisions` and `expected_driver_epoch`, its authority
    /// `detail.record.from`, and no transition may be open. With `to: native` it also
    /// stores the frozen `manifest` and commits `lifecycle` (pending proposals
    /// superseded; no operation record of its own).
    Begin {
        detail: Box<TransitionDetail>,
        expected_driver_epoch: u64,
        manifest: Vec<ManifestItem>,
        lifecycle: Option<Box<crate::lineage::LifecycleWrite>>,
    },
    /// Inserts settlement rows; none may exist yet for the same `item_ref`.
    Settle {
        transition: TransitionId,
        items: Vec<SettlementRecord>,
    },
    /// Closes the open transition as `aborted`.
    Abort {
        transition: TransitionId,
        reason: String,
    },
    /// Closes the open transition as `committed`, after the revision compare-and-set,
    /// with the lifecycle write (policy, lineage, deliveries, placement), the bound
    /// sessions, the authority change and the closing of any open shadow window.
    Commit(Box<SwitchCommit>),
    /// The offline downgrade (SPEC §12.5): no transition record of its own.
    Offline(Box<OfflineDowngrade>),
    /// The offline adoption (SPEC §12.6): a new operator, the same authority.
    Adopt(Box<Adoption>),
}

/// The kinds of stored rows that a hand-back leaves, as the log names them. Damage of one is
/// damage of the hand-back and not of its Swarm (SPEC §15.11).
pub fn damages_a_record_only(kind: &str) -> bool {
    matches!(kind, "handback" | "handback item" | "handback number")
}

/// What the last switch of a Swarm to `native` left beside its record, so that the number is
/// known when the record is lost (SPEC §14.2). The store writes it with the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandedBack {
    pub handback_id: HandbackId,
    /// The Swarm's one after the switch.
    pub mode_revision: u64,
    /// The kernel's own node.
    pub node: NodeId,
    pub last_origin_seq: u64,
}

/// The audit reason of a `draining_out` transition the offline downgrade closes
/// (SPEC §12.5, Lead ruling #1504 item 5).
pub const OFFLINE_ABORT_REASON: &str = "offline_downgrade";

/// The offline downgrade's write (SPEC §12.5). In one transaction the store checks
/// that the Swarm is `kernel` at `expected` and `expected_driver_epoch`, that its
/// open transition is exactly `abort` (an open `draining_out` one, or none), and
/// that `operator` is not revoked and still at `operator_epoch`. It then closes
/// `abort` as `aborted` with [`OFFLINE_ABORT_REASON`], applies `lifecycle`
/// (settlements, superseded proposals, its audit and the operation record), sets the
/// authority change and inserts the hand-back record (no `transition`). Any mismatch
/// is [`StoreError::Conflict`] and changes nothing.
#[derive(Debug, PartialEq, Eq)]
pub struct OfflineDowngrade {
    pub operator: OperatorId,
    pub operator_epoch: u64,
    /// The passphrase that approved this. The operator must still have it.
    pub by: crate::operator::Verified,
    pub expected: Revisions,
    pub expected_driver_epoch: u64,
    pub abort: Option<TransitionId>,
    pub change: ModeChange,
    pub lifecycle: crate::lineage::LifecycleWrite,
    pub handback: HandbackRecord,
    /// Kept, and reported by the hand-back.
    pub counter: OwnCounter,
}

/// The audit reason of an open transition the offline adoption closes (SPEC §12.6).
pub const ADOPTED_ABORT_REASON: &str = "operator_adopted";

/// The audit event of an adoption. Its detail starts with `operator <op_id>`, which
/// [`operator_given`] reads back.
pub const ADOPTED_EVENT: &str = "swarm.adopted";

/// The audit events that give a Swarm to an operator. The last one of a Swarm says who had
/// it last ([`operator_given`]).
pub const GIVEN_EVENTS: [&str; 3] = ["swarm.created", "swarm.registered", ADOPTED_EVENT];

/// The operator that an event of [`GIVEN_EVENTS`] gave the Swarm: an offline command writes
/// the adoption, so its detail names the operator, and the others have it as their actor.
pub fn operator_given(kind: &str, actor: &str, detail: &str) -> Option<OperatorId> {
    if kind == ADOPTED_EVENT {
        let rest = detail.strip_prefix("operator ")?;
        return rest.split(' ').next()?.parse().ok();
    }
    actor.parse().ok()
}

/// What an audit event says about who has a Swarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handover {
    /// Nothing: it is of another Swarm, or of a kind that gives none.
    No,
    /// It gave the Swarm to somebody ([`operator_given`]).
    Yes,
    /// It may have: its kind is none of the kernel, or cannot be read, or it does not say of
    /// which Swarm it is.
    Doubt,
}

/// What the event of `kind` about the Swarm `of` says about `swarm`. `None` is what cannot be
/// read.
pub fn gave(swarm: &SwarmId, of: Option<SwarmId>, kind: Option<&str>) -> Handover {
    if kind.is_some_and(|k| OTHER_EVENTS.contains(&k)) || of.is_some_and(|of| of != *swarm) {
        Handover::No
    } else if of.is_some() && kind.is_some_and(|k| GIVEN_EVENTS.contains(&k)) {
        Handover::Yes
    } else {
        Handover::Doubt
    }
}

/// The offline adoption's write (SPEC §12.6). In one transaction the store checks
/// that the Swarm's authority, revisions, `driver_epoch` and open transition are the
/// ones given, that `operator` is not revoked and still at `operator_epoch`, that no
/// live operator has the Swarm in its scopes, and that `granted` is exactly the set of
/// live drivers and observers under `operator`. It then adds the Swarm to the scopes
/// of `operator` and `granted`, closes `open` as `aborted` with
/// [`ADOPTED_ABORT_REASON`]. Any mismatch is [`StoreError::Conflict`] and changes nothing.
#[derive(Debug, PartialEq, Eq)]
pub struct Adoption {
    pub operator: OperatorId,
    pub operator_epoch: u64,
    /// The passphrase that approved this. The operator must still have it.
    pub by: crate::operator::Verified,
    pub authority: Authority,
    pub expected: Revisions,
    pub expected_driver_epoch: u64,
    pub open: Option<(TransitionId, TransitionPhase)>,
    pub granted: std::collections::BTreeSet<crate::traits::PrincipalRef>,
}

/// The Swarm's message counter of the kernel's own node at a switch (SPEC §14.9
/// message numbers). In the step's transaction the store checks that the counter is
/// `before` (0 for a node without one) and raises it to `after`; a different value,
/// or `after` below `before`, is [`StoreError::Conflict`] and changes
/// nothing. Other nodes' counters are never read or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnCounter {
    pub node: NodeId,
    pub before: u64,
    pub after: u64,
}

impl OwnCounter {
    /// Toward `kernel`: continue after the host's highest number, never below the
    /// kernel's own.
    pub fn take_over(node: NodeId, own: u64, last_native: u64) -> Self {
        Self {
            node,
            before: own,
            after: own.max(last_native),
        }
    }

    /// Toward `native`: the number the hand-back reports, unchanged.
    pub fn keep(node: NodeId, own: u64) -> Self {
        Self {
            node,
            before: own,
            after: own,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchCommit {
    pub transition: TransitionId,
    pub expected: Revisions,
    pub change: ModeChange,
    /// Its `operation` is the commit's operation record.
    pub lifecycle: crate::lineage::LifecycleWrite,
    /// New sessions, each at the member's current epoch + 1.
    pub sessions: Vec<crate::traits::SessionRecord>,
    /// Closes the Swarm's open shadow window, recording this operation ID.
    pub close_window: Option<String>,
    /// `to: native`: the hand-back record, inserted unconsumed.
    pub handback: Option<HandbackRecord>,
    /// Raised toward `kernel`, kept and reported toward `native`.
    pub counter: OwnCounter,
}

/// A switch step for `swarm` at `at`. `operation` is `None` only for a commit or an
/// offline downgrade, whose operation travels in its lifecycle write, and for an
/// adoption, which has none.
#[derive(Debug, PartialEq, Eq)]
pub struct SwitchWrite {
    pub swarm: SwarmId,
    pub at: WallMs,
    pub step: SwitchStep,
    pub audit: Vec<crate::traits::AuditEvent>,
    pub operation: Option<crate::traits::OperationRecord>,
}

/// A Swarm's Project and Workspace placement (SPEC §14.8): opaque references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub project_ref: String,
    pub workspace_ref: String,
}

/// Registration refs recorded with a Swarm and never interpreted (SPEC §14.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub project_ref: String,
    pub workspace_ref: String,
    pub team_title: String,
}

text_enum!(
    NativeMode,
    TransitionPhase,
    SettlementKind,
    Disposition,
    ConfirmedDifference
);

/// What the ledger says twice about the manifest of an open drain.
#[derive(Clone, Debug)]
pub struct DrainAtStart {
    pub swarm: SwarmId,
    pub transition: TransitionId,
    /// `item_ref` and kind of every stored item, as text: the row may be damaged.
    pub items: Vec<(String, String)>,
    /// The stored answers to `paseo.swarm.mode.begin` that name this switch or that the switch
    /// names as its own, with whether it does.
    pub answers: Vec<(bool, Vec<u8>)>,
}

/// What the store keeps for the switch of a registered Swarm (SPEC §14.9, §12.5).
pub trait SwitchStore {
    /// Whether a `native` Swarm can go to the kernel (SPEC §14.9). [`StoreError::Corrupt`] when
    /// it was never there and has rows or numbers of such a time, or when a message that is not
    /// over names no stored Swarm, and [`StoreError::OpenDeliveries`] when messages from before the hand-back are open. A
    /// commit toward `kernel` asks again in its transaction.
    fn may_leave_native(&self, swarm: &SwarmId) -> Result<(), StoreError>;
    /// The last committed switch of the Swarm, if any: the one with the highest
    /// `mode_revision` at begin, never by wall-clock time. Rows without that revision
    /// come last, by commit time.
    fn last_transition(&self, swarm: &SwarmId) -> Result<Option<TransitionRecord>, StoreError>;
    /// A switch, open or closed, with the Swarm it belongs to (SPEC §14.9).
    fn transition_detail(&self, id: &TransitionId) -> Result<Option<TransitionDetail>, StoreError>;
    /// The settlement rows recorded for a switch, by `item_ref`.
    fn settlements(&self, id: &TransitionId) -> Result<Vec<SettlementRecord>, StoreError>;
    /// Writes one switch step in one transaction; [`StoreError::Conflict`] when a
    /// compared value changed or the transition is not open.
    fn switch(&mut self, write: SwitchWrite) -> Result<(), StoreError>;
    /// Who got the Swarm last (SPEC §12.6), by the last of its [`GIVEN_EVENTS`]. `None` when
    /// there is none, when it names no operator, and when a later event may be one
    /// ([`Handover::Doubt`]).
    fn previous_operator(&self, swarm: &SwarmId) -> Result<Option<OperatorId>, StoreError>;
    /// What the last hand-back of `swarm` left, when it is certain that `last_origin_seq` is the
    /// highest number of its node: the row can be read, the node's counter is the same (no
    /// counter is 0), and no stored message of the node has a higher one. Otherwise `None`,
    /// and no damage is recorded: nothing else rests on it while the Swarm is `native`.
    fn handed_back(&self, swarm: &SwarmId) -> Result<Option<HandedBack>, StoreError>;
    /// The counter of `node` in `swarm`: the number that the next message follows, 0 when none
    /// was taken. One below a number that a stored message, a committed switch or the last
    /// hand-back names is damage, and so is none beside such a number. The audit is not asked:
    /// it has no bound.
    fn message_counter(&self, swarm: &SwarmId, node: &NodeId) -> Result<u64, StoreError>;
    /// The manifest a `to: native` switch froze at begin, by `item_ref`.
    fn manifest(&self, id: &TransitionId) -> Result<Vec<ManifestItem>, StoreError>;
    /// At most `limit` manifest rows of `id` whose `item_ref` is bytewise greater
    /// than `after` (all from the start when `None`), by `item_ref` (SPEC §14.9
    /// `paseo.swarm.mode.manifest`, P3-17): one range read on the primary key.
    fn manifest_page(
        &self,
        id: &TransitionId,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ManifestItem>, StoreError>;
    /// As [`Self::manifest_page`], over the settlement rows a `to: kernel` host
    /// recorded.
    fn settlements_page(
        &self,
        id: &TransitionId,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SettlementRecord>, StoreError>;
    /// The number of settlement rows recorded for `id` (at most 16,384, §14.9).
    fn settlement_count(&self, id: &TransitionId) -> Result<u64, StoreError>;
    /// A hand-back record of `swarm` without its items; `None` if unknown there.
    fn handback(
        &self,
        swarm: &SwarmId,
        id: &HandbackId,
    ) -> Result<Option<HandbackMeta>, StoreError>;
    /// The hand-back records of `swarm`. A store may return the newest first to keep
    /// the search short, but no caller relies on the order.
    fn handbacks_of(&self, swarm: &SwarmId) -> Result<Vec<HandbackId>, StoreError>;
    /// Whether a committed switch or a hand-back of `swarm` is stored. Then its
    /// `mode_revision` is not 0, whatever its authority record says.
    fn was_switched(&self, swarm: &SwarmId) -> Result<bool, StoreError>;
    /// Whether the authority record of `swarm` is from before a switch or a hand-back that the
    /// store still knows of (SPEC §15.11). Then somebody else can have the Swarm.
    fn authority_is_older(&self, _swarm: &SwarmId) -> Result<bool, StoreError> {
        Ok(false)
    }
    /// Every readable open switch to `native`, for the check of a start (SPEC §15.11).
    fn drains_at_start(&self) -> Result<Vec<DrainAtStart>, StoreError>;
    /// Every readable hand-back record, for the check of a start (SPEC §15.11).
    fn handbacks_at_start(&self) -> Result<Vec<HandbackMeta>, StoreError>;
    /// Up to `limit` canonical items of `part` of record `id` from position `from`,
    /// in order (`header` and `policy` have exactly one, at 0).
    fn handback_items(
        &self,
        id: &HandbackId,
        part: HandbackPart,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError>;
    /// Marks a hand-back record consumed in one transaction with its audit.
    fn consume_handback(&mut self, consume: HandbackConsume) -> Result<(), StoreError>;
}
