//! The per-Swarm authority record and the Driver attachment rules (SPEC §14.2).
//!
//! Pure: the store persists [`AuthorityRecord`]s, the server keeps the single
//! attached connection per Swarm, and [`decide_attach`] / [`admission`] decide.

use crate::error::Reason;
use crate::ids::{
    BindingKind, MAX_SAFE_INTEGER, NodeId, OperationId, OperatorId, SwarmId, TransitionId,
};
use crate::operator::GrantId;
use crate::traits::WallMs;

/// Who decides for a Swarm (SPEC §14.2 `authority`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Authority {
    /// Paseo decides (the plugin's `off` or `shadow`).
    Native,
    /// The kernel decides (`kernel_primary`).
    Kernel,
}

impl Authority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Authority::Native => "native",
            Authority::Kernel => "kernel",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Authority::Native, Authority::Kernel]
            .into_iter()
            .find(|a| a.as_str() == text)
    }
}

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

/// How the operator authenticated a gated operation (SPEC §12.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthMethod {
    Token,
    TokenPassphrase,
}

impl AuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Token => "token",
            AuthMethod::TokenPassphrase => "token+passphrase",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [AuthMethod::Token, AuthMethod::TokenPassphrase]
            .into_iter()
            .find(|m| m.as_str() == text)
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
    /// A settlement item's kind (SPEC §14.9 `swarm.mode.settle`).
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
    /// `swarm.mode.begin` (SPEC §14.9). Adding one needs a SPEC change.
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

/// What `swarm.mode.begin` stored about a switch, beyond its [`TransitionRecord`]:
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

/// One old-path item the host settled (SPEC §14.9 `swarm.mode.settle`).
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

/// A part of a hand-back record (SPEC §14.10 `swarm.handback.get` `part`).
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

/// Who consumed a hand-back record, once (SPEC §14.10 `swarm.handback.consume`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandbackConsumption {
    pub at: WallMs,
    pub consumer_operation_id: String,
    /// The consuming principal, as audited.
    pub principal: String,
}

/// Marks a hand-back record consumed, with its audit event;
/// [`crate::traits::StoreError::Conflict`] if it is already consumed or its digest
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
#[derive(Clone, Debug, PartialEq, Eq)]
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

/// The audit reason of a `draining_out` transition the offline downgrade closes
/// (SPEC §12.5, Lead ruling #1504 item 5).
pub const OFFLINE_ABORT_REASON: &str = "offline_downgrade";

/// The offline downgrade's write (SPEC §12.5). In one transaction the store checks
/// that the Swarm is `kernel` at `expected` and `expected_driver_epoch`, that its
/// open transition is exactly `abort` (an open `draining_out` one, or none), and
/// that `operator` is not revoked and still at `operator_epoch`. It then closes
/// `abort` as `aborted` with [`OFFLINE_ABORT_REASON`], resets the passphrase attempt
/// counter, applies `lifecycle` (settlements, superseded proposals, its audit and
/// the operation record), sets the authority change and inserts the hand-back
/// record (no `transition`). Any mismatch is
/// [`crate::traits::StoreError::Conflict`] and changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineDowngrade {
    pub operator: OperatorId,
    pub operator_epoch: u64,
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
/// [`adopter_in`] reads back.
pub const ADOPTED_EVENT: &str = "swarm.adopted";

/// The adopter an [`ADOPTED_EVENT`] detail names.
pub fn adopter_in(detail: &str) -> Option<OperatorId> {
    let rest = detail.strip_prefix("operator ")?;
    rest.split(' ').next()?.parse().ok()
}

/// The offline adoption's write (SPEC §12.6). In one transaction the store checks
/// that the Swarm's authority, revisions, `driver_epoch` and open transition are the
/// ones given, that `operator` is not revoked and still at `operator_epoch`, that no
/// live operator has the Swarm in its scopes, and that `granted` is exactly the set of
/// live drivers and observers under `operator`. It then adds the Swarm to the scopes
/// of `operator` and `granted`, closes `open` as `aborted` with
/// [`ADOPTED_ABORT_REASON`] and resets the passphrase attempt counter. Any mismatch
/// is [`crate::traits::StoreError::Conflict`] and changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adoption {
    pub operator: OperatorId,
    pub operator_epoch: u64,
    pub authority: Authority,
    pub expected: Revisions,
    pub expected_driver_epoch: u64,
    pub open: Option<(TransitionId, TransitionPhase)>,
    pub granted: std::collections::BTreeSet<crate::traits::PrincipalRef>,
}

/// The Swarm's message counter of the kernel's own node at a switch (SPEC §14.9
/// message numbers). In the step's transaction the store checks that the counter is
/// `before` (0 for a node without one) and raises it to `after`; a different value,
/// or `after` below `before`, is [`crate::traits::StoreError::Conflict`] and changes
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
#[derive(Clone, Debug, PartialEq, Eq)]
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

macro_rules! text_enum {
    ($($name:ident),*) => {$(
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl std::str::FromStr for $name {
            type Err = UnknownName;
            fn from_str(text: &str) -> Result<Self, UnknownName> {
                Self::parse(text).ok_or(UnknownName)
            }
        }
    )*};
}

/// A name outside a closed enumeration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown name")]
pub struct UnknownName;

text_enum!(
    Authority,
    NativeMode,
    TransitionPhase,
    AuthMethod,
    SettlementKind,
    Disposition,
    ConfirmedDifference
);

/// The persisted authority record of one registered Swarm (SPEC §14.2), with the
/// registration refs and revisions `swarm.list` serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityRecord {
    pub swarm: SwarmId,
    /// How the Swarm came to exist (SPEC §15.5, §15.12).
    pub origin: SwarmOrigin,
    pub authority: Authority,
    pub native_mode: NativeMode,
    /// 0 for a Swarm that was never switched; above 0 marks a managed Swarm.
    pub mode_revision: u64,
    /// Advanced by every accepted `driver.attach`, switch commit and downgrade.
    pub driver_epoch: u64,
    /// The highest `worker_generation` accepted by `driver.attach`.
    pub worker_generation: u64,
    pub placement_revision: u64,
    pub placement: Option<Placement>,
    /// The open switch, if any; a closed one is never stored here.
    pub transition: Option<TransitionRecord>,
    pub registration: Option<Registration>,
    pub registration_revision: u64,
    pub registered_at: WallMs,
    /// Raised by lineage changes (P3-9); 0 until then.
    pub lineage_revision: u64,
}

/// How a Swarm came to exist (SPEC §15.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SwarmOrigin {
    /// By `swarm.register` (`paseo.swarm.register` in 0.4): born `native`.
    #[default]
    Registered,
    /// By `swarm.create`: `kernel` from birth.
    Created(CreatedRegistration),
}

impl SwarmOrigin {
    /// The `swarm.list` `origin` value (SPEC §15.5).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::Created(_) => "created",
        }
    }
}

/// The data a `swarm.create` registration records besides its natural key: the
/// title and the Project location, both opaque to the kernel (SPEC §15.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreatedRegistration {
    pub title: Option<String>,
    pub placement: Option<String>,
}

impl AuthorityRecord {
    /// The record of a newly registered Swarm, and of every Swarm registered before
    /// protocol 0.3: `native`, `off`, revision 0 (SPEC §14.2). Registration refs, when
    /// given, start at registration revision 1.
    pub fn registered(
        swarm: SwarmId,
        registered_at: WallMs,
        registration: Option<Registration>,
    ) -> Self {
        let registration_revision = u64::from(registration.is_some());
        Self {
            swarm,
            origin: SwarmOrigin::Registered,
            authority: Authority::Native,
            native_mode: NativeMode::Off,
            mode_revision: 0,
            driver_epoch: 0,
            worker_generation: 0,
            placement_revision: 0,
            placement: None,
            transition: None,
            registration,
            registration_revision,
            registered_at,
            lineage_revision: 0,
        }
    }

    /// The record of a Swarm made by `swarm.create` (SPEC §15.5): `kernel` from
    /// birth with `mode_revision` 0, never switched; `placement_revision` 1 when a
    /// placement is recorded, else 0.
    pub fn created(swarm: SwarmId, created_at: WallMs, created: CreatedRegistration) -> Self {
        let placement_revision = u64::from(created.placement.is_some());
        Self {
            swarm,
            origin: SwarmOrigin::Created(created),
            authority: Authority::Kernel,
            native_mode: NativeMode::Off,
            mode_revision: 0,
            driver_epoch: 0,
            worker_generation: 0,
            placement_revision,
            placement: None,
            transition: None,
            registration: None,
            registration_revision: 0,
            registered_at: created_at,
            lineage_revision: 0,
        }
    }

    pub fn is_kernel(&self) -> bool {
        self.authority == Authority::Kernel
    }

    /// Made by `swarm.create`: the extension's methods refuse it (SPEC §15.12).
    pub fn is_created(&self) -> bool {
        matches!(self.origin, SwarmOrigin::Created(_))
    }

    /// `native` after a downgrade (SPEC §14.2 managed native Swarm).
    pub fn is_managed_native(&self) -> bool {
        self.authority == Authority::Native && self.mode_revision > 0
    }

    /// The phase of the open switch, if any.
    pub fn open_phase(&self) -> Option<TransitionPhase> {
        self.transition
            .as_ref()
            .map(|t| t.phase)
            .filter(|p| p.is_open())
    }

    /// Whether the stored values are within the protocol's ranges. A record that
    /// is not is treated as corrupt (refuse, never guess).
    pub fn is_consistent(&self) -> bool {
        let ranged = [
            self.mode_revision,
            self.driver_epoch,
            self.worker_generation,
            self.placement_revision,
            self.registration_revision,
            self.lineage_revision,
        ]
        .iter()
        .all(|v| *v <= MAX_SAFE_INTEGER);
        // A registered kernel Swarm got there through a committed switch.
        let kernel_switched = self.authority == Authority::Native || self.mode_revision > 0;
        let transition_open = self.transition.as_ref().is_none_or(|t| t.phase.is_open());
        let origin = match &self.origin {
            SwarmOrigin::Registered => kernel_switched,
            // Kernel from birth and never switched: no switch, no Paseo refs.
            SwarmOrigin::Created(c) => {
                self.authority == Authority::Kernel
                    && self.native_mode == NativeMode::Off
                    && self.mode_revision == 0
                    && self.transition.is_none()
                    && self.placement.is_none()
                    && self.registration.is_none()
                    && self.registration_revision == 0
                    && (self.placement_revision == 0) == c.placement.is_none()
            }
        };
        ranged && origin && transition_open
    }
}

/// The admission gate of SPEC §14.2 for the §14.6–§14.8 admissions that a 0.3
/// session may call on a Swarm, given its record: `not_kernel_primary` while
/// `native`, `transition_in_progress` while a switch is open.
pub fn admission(record: &AuthorityRecord) -> Result<(), Reason> {
    if record.open_phase().is_some() {
        return Err(Reason::TransitionInProgress);
    }
    if !record.is_kernel() {
        return Err(Reason::NotKernelPrimary);
    }
    Ok(())
}

/// What an accepted `driver.attach` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attach {
    /// The new `driver_epoch` (previous + 1).
    pub driver_epoch: u64,
    /// The Swarm's highest accepted `worker_generation` after this attach.
    pub worker_generation: u64,
    /// The same worker reattached (equal generation) rather than a new one.
    pub reattach: bool,
}

/// Why `driver.attach` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachRefusal {
    /// `conflict` with this reason. `StaleWorker` also writes an audit event.
    Conflict(Reason),
    /// The epoch cannot advance within the protocol's integer range.
    Exhausted,
}

/// The `driver.attach` rules of SPEC §14.2, in check order: a `fencing_in` switch
/// (`transition_in_progress`), a `native` Swarm (`not_kernel_primary`), the mode
/// revision (`revision_mismatch`), then the worker generation (`stale_worker` when
/// lower; equal reattaches; higher supersedes). A `draining_out` switch does not
/// refuse: the frozen manifest stays with the transition.
pub fn decide_attach(
    record: &AuthorityRecord,
    worker_generation: u64,
    expected_mode_revision: u64,
) -> Result<Attach, AttachRefusal> {
    use AttachRefusal::Conflict;
    if record.open_phase() == Some(TransitionPhase::FencingIn) {
        return Err(Conflict(Reason::TransitionInProgress));
    }
    if !record.is_kernel() {
        return Err(Conflict(Reason::NotKernelPrimary));
    }
    if record.mode_revision != expected_mode_revision {
        return Err(Conflict(Reason::RevisionMismatch));
    }
    if worker_generation < record.worker_generation {
        return Err(Conflict(Reason::StaleWorker));
    }
    let driver_epoch = record
        .driver_epoch
        .checked_add(1)
        .filter(|e| *e <= MAX_SAFE_INTEGER)
        .ok_or(AttachRefusal::Exhausted)?;
    Ok(Attach {
        driver_epoch,
        worker_generation,
        reattach: worker_generation == record.worker_generation,
    })
}

/// At most this many attachment records per Swarm, one per driver principal, attached
/// or not (SPEC §15.4, Lead #160).
pub const MAX_ATTACHMENTS: usize = 16;
/// At most this many binding kinds per attachment (SPEC §15.4).
pub const MAX_BINDING_KINDS: usize = 8;

/// What the store keeps about one driver principal's attachment to a Swarm (SPEC
/// §15.4). It survives restarts so that `attach_epoch` only ever rises; the
/// connection that holds it lives in memory only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentRecord {
    /// Rises with each accepted attach of this principal; never reused.
    pub attach_epoch: u64,
    /// The principal's highest accepted `worker_generation` in this Swarm.
    pub worker_generation: u64,
    /// The kinds the current (or last) attachment declared.
    pub kinds: Vec<BindingKind>,
}

/// What an accepted 0.4 `driver.attach` writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverAttach {
    /// The Swarm-level fields: `driver_epoch` rises with every accepted attach of any
    /// driver (§15.4); `worker_generation` keeps the Swarm's highest.
    pub swarm: Attach,
    /// The principal's new record.
    pub attachment: AttachmentRecord,
    /// The same worker of the same principal reattached (equal generation).
    pub reattach: bool,
}

/// Why the declared kinds are not acceptable (`invalid_params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KindsError {
    /// Not 1–8 kinds.
    Count,
    /// A kind appears twice.
    Duplicate,
    /// `none` is reserved for pull-only sessions.
    ReservedNone,
}

/// The `binding_kinds` shape of SPEC §15.4: 1–8 distinct kinds, none of them `none`.
pub fn validate_binding_kinds(kinds: &[BindingKind]) -> Result<(), KindsError> {
    if kinds.is_empty() || kinds.len() > MAX_BINDING_KINDS {
        return Err(KindsError::Count);
    }
    if kinds.iter().any(BindingKind::is_none) {
        return Err(KindsError::ReservedNone);
    }
    let mut seen = std::collections::BTreeSet::new();
    if !kinds.iter().all(|kind| seen.insert(kind)) {
        return Err(KindsError::Duplicate);
    }
    Ok(())
}

/// Why a 0.4 `driver.attach` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverAttachRefusal {
    /// `conflict` with this reason.
    Conflict(Reason),
    /// `busy`: the Swarm already has [`MAX_ATTACHMENTS`] attachment records and the
    /// principal has none.
    Full,
    /// An epoch cannot advance within the protocol's integer range.
    Exhausted,
}

/// The `driver.attach` rules of SPEC §15.4 for one driver principal, in check order:
/// the Swarm-level checks of §14.2 (`fencing_in`, `native`, mode revision), the
/// principal's own worker generation (`stale_worker` when lower; equal reattaches;
/// higher supersedes), then the attachment limit. `own` is the principal's stored
/// record, if it ever attached; `records` counts the Swarm's stored attachment
/// records, attached or not (Lead #160). A principal with a record always fits; a
/// new one beyond [`MAX_ATTACHMENTS`] records is `busy`. An attach supersedes only
/// the same principal's attachment.
/// The kinds' shape is checked before ([`validate_binding_kinds`]).
/// `expected_mode_revision` is the 0.3 parameter; the 0.4 attach has none (`None`).
pub fn decide_driver_attach(
    record: &AuthorityRecord,
    own: Option<&AttachmentRecord>,
    records: usize,
    worker_generation: u64,
    kinds: &[BindingKind],
    expected_mode_revision: Option<u64>,
) -> Result<DriverAttach, DriverAttachRefusal> {
    use DriverAttachRefusal::Conflict;
    if record.open_phase() == Some(TransitionPhase::FencingIn) {
        return Err(Conflict(Reason::TransitionInProgress));
    }
    if !record.is_kernel() {
        return Err(Conflict(Reason::NotKernelPrimary));
    }
    if expected_mode_revision.is_some_and(|r| r != record.mode_revision) {
        return Err(Conflict(Reason::RevisionMismatch));
    }
    if own.is_some_and(|a| worker_generation < a.worker_generation) {
        return Err(Conflict(Reason::StaleWorker));
    }
    if own.is_none() && records >= MAX_ATTACHMENTS {
        return Err(DriverAttachRefusal::Full);
    }
    let bump = |e: u64| {
        e.checked_add(1)
            .filter(|e| *e <= MAX_SAFE_INTEGER)
            .ok_or(DriverAttachRefusal::Exhausted)
    };
    let driver_epoch = bump(record.driver_epoch)?;
    let attach_epoch = bump(own.map_or(0, |a| a.attach_epoch))?;
    Ok(DriverAttach {
        swarm: Attach {
            driver_epoch,
            worker_generation: record.worker_generation.max(worker_generation),
            reattach: own.is_some_and(|a| a.worker_generation == worker_generation),
        },
        attachment: AttachmentRecord {
            attach_epoch,
            worker_generation,
            kinds: kinds.to_vec(),
        },
        reattach: own.is_some_and(|a| a.worker_generation == worker_generation),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel(revision: u64, epoch: u64, generation: u64) -> AuthorityRecord {
        let mut r = AuthorityRecord::registered(SwarmId::from_u128(1), WallMs(1), None);
        r.authority = Authority::Kernel;
        r.mode_revision = revision;
        r.driver_epoch = epoch;
        r.worker_generation = generation;
        r
    }

    fn transition(phase: TransitionPhase) -> TransitionRecord {
        TransitionRecord {
            transition_id: TransitionId::from_u128(1),
            operation_id: OperationId::parse("op-1").unwrap(),
            from: Authority::Kernel,
            to: Authority::Native,
            phase,
            started_at: WallMs(1),
            drain_deadline: WallMs(2),
            committed_at: None,
            auth_method: None,
        }
    }

    #[test]
    fn registered_swarms_start_native_off_revision_zero() {
        let r = AuthorityRecord::registered(SwarmId::from_u128(1), WallMs(5), None);
        assert_eq!(
            (
                r.authority,
                r.native_mode,
                r.mode_revision,
                r.registration_revision
            ),
            (Authority::Native, NativeMode::Off, 0, 0)
        );
        assert!(!r.is_managed_native() && r.is_consistent());
        assert_eq!(admission(&r), Err(Reason::NotKernelPrimary));
    }

    fn kinds(names: &[&str]) -> Vec<BindingKind> {
        names
            .iter()
            .map(|n| BindingKind::parse(n).unwrap())
            .collect()
    }

    fn own(epoch: u64, generation: u64) -> AttachmentRecord {
        AttachmentRecord {
            attach_epoch: epoch,
            worker_generation: generation,
            kinds: kinds(&["paseo"]),
        }
    }

    #[test]
    fn binding_kinds_are_one_to_eight_distinct_and_never_none() {
        assert_eq!(validate_binding_kinds(&kinds(&["paseo"])), Ok(()));
        assert_eq!(
            validate_binding_kinds(&kinds(&["a", "b", "c", "d", "e", "f", "g", "h"])),
            Ok(())
        );
        assert_eq!(validate_binding_kinds(&[]), Err(KindsError::Count));
        assert_eq!(
            validate_binding_kinds(&kinds(&["a", "b", "c", "d", "e", "f", "g", "h", "i"])),
            Err(KindsError::Count)
        );
        assert_eq!(
            validate_binding_kinds(&kinds(&["paseo", "paseo"])),
            Err(KindsError::Duplicate)
        );
        assert_eq!(
            validate_binding_kinds(&kinds(&["paseo", "none"])),
            Err(KindsError::ReservedNone)
        );
    }

    #[test]
    fn a_first_attach_starts_its_own_epoch_at_one() {
        let r = kernel(1, 4, 7);
        let a = decide_driver_attach(&r, None, 3, 0, &kinds(&["opencode"]), Some(1)).unwrap();
        assert_eq!(a.attachment.attach_epoch, 1);
        assert_eq!(a.attachment.worker_generation, 0);
        assert_eq!(a.attachment.kinds, kinds(&["opencode"]));
        // The Swarm-level epoch rises with every attach; the Swarm keeps its highest
        // generation.
        assert_eq!(a.swarm.driver_epoch, 5);
        assert_eq!(a.swarm.worker_generation, 7);
        assert!(!a.reattach);
    }

    #[test]
    fn generations_are_per_principal() {
        let r = kernel(1, 4, 9);
        // Another principal's higher generation does not make this one stale.
        let a =
            decide_driver_attach(&r, Some(&own(3, 2)), 0, 2, &kinds(&["paseo"]), Some(1)).unwrap();
        assert!(a.reattach);
        assert_eq!(a.attachment.attach_epoch, 4);
        let a =
            decide_driver_attach(&r, Some(&own(3, 2)), 0, 5, &kinds(&["paseo"]), Some(1)).unwrap();
        assert!(!a.reattach);
        assert_eq!(a.attachment.worker_generation, 5);
        assert_eq!(
            decide_driver_attach(&r, Some(&own(3, 2)), 0, 1, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Conflict(Reason::StaleWorker))
        );
    }

    #[test]
    fn a_seventeenth_record_is_refused_but_a_reattach_is_not() {
        let r = kernel(1, 4, 0);
        assert_eq!(
            decide_driver_attach(&r, None, MAX_ATTACHMENTS, 0, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Full)
        );
        // A principal that already has one of the 16 records always fits.
        assert!(
            decide_driver_attach(
                &r,
                Some(&own(1, 0)),
                MAX_ATTACHMENTS,
                0,
                &kinds(&["paseo"]),
                Some(1)
            )
            .is_ok()
        );
    }

    #[test]
    fn driver_attach_keeps_the_swarm_level_checks_and_never_wraps() {
        let mut r = kernel(1, 4, 0);
        assert_eq!(
            decide_driver_attach(&r, None, 0, 0, &kinds(&["paseo"]), Some(2)),
            Err(DriverAttachRefusal::Conflict(Reason::RevisionMismatch))
        );
        r.authority = Authority::Native;
        assert_eq!(
            decide_driver_attach(&r, None, 0, 0, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Conflict(Reason::NotKernelPrimary))
        );
        // The 0.4 attach has no mode revision to compare.
        assert!(
            decide_driver_attach(&kernel(1, 4, 0), None, 0, 0, &kinds(&["paseo"]), None).is_ok()
        );
        let r = kernel(1, 4, 0);
        assert_eq!(
            decide_driver_attach(
                &r,
                Some(&own(MAX_SAFE_INTEGER, 0)),
                0,
                0,
                &kinds(&["paseo"]),
                Some(1)
            ),
            Err(DriverAttachRefusal::Exhausted)
        );
        let r = kernel(1, MAX_SAFE_INTEGER, 0);
        assert_eq!(
            decide_driver_attach(&r, None, 0, 0, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Exhausted)
        );
    }

    #[test]
    fn attach_generations() {
        let r = kernel(1, 4, 7);
        assert_eq!(
            decide_attach(&r, 6, 1),
            Err(AttachRefusal::Conflict(Reason::StaleWorker))
        );
        assert_eq!(
            decide_attach(&r, 7, 1),
            Ok(Attach {
                driver_epoch: 5,
                worker_generation: 7,
                reattach: true
            })
        );
        assert_eq!(
            decide_attach(&r, 9, 1),
            Ok(Attach {
                driver_epoch: 5,
                worker_generation: 9,
                reattach: false
            })
        );
        assert_eq!(
            decide_attach(&r, 9, 2),
            Err(AttachRefusal::Conflict(Reason::RevisionMismatch))
        );
        assert_eq!(
            decide_attach(&kernel(1, MAX_SAFE_INTEGER, 0), 0, 1),
            Err(AttachRefusal::Exhausted)
        );
    }

    #[test]
    fn attach_gates() {
        let mut native = kernel(2, 0, 0);
        native.authority = Authority::Native;
        assert!(native.is_managed_native());
        assert_eq!(
            decide_attach(&native, 0, 2),
            Err(AttachRefusal::Conflict(Reason::NotKernelPrimary))
        );
        native.transition = Some(transition(TransitionPhase::FencingIn));
        assert_eq!(
            decide_attach(&native, 0, 2),
            Err(AttachRefusal::Conflict(Reason::TransitionInProgress))
        );
        let mut draining = kernel(1, 0, 0);
        draining.transition = Some(transition(TransitionPhase::DrainingOut));
        assert!(decide_attach(&draining, 0, 1).is_ok());
        assert_eq!(admission(&draining), Err(Reason::TransitionInProgress));
        assert_eq!(admission(&kernel(1, 0, 0)), Ok(()));
    }

    #[test]
    fn inconsistent_records_are_detected() {
        let mut r = kernel(0, 0, 0);
        assert!(!r.is_consistent(), "kernel at revision 0");
        r.mode_revision = 1;
        r.transition = Some(transition(TransitionPhase::Committed));
        assert!(!r.is_consistent(), "closed transition stored as open");
        r.transition = None;
        r.driver_epoch = MAX_SAFE_INTEGER.saturating_add(1);
        assert!(!r.is_consistent());
    }
}
