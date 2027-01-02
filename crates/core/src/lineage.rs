//! Kernel-owned member lifecycle (SPEC §14.3–§14.7): lineage members, `spawn_policy`
//! routing, spawn proposals, lifecycle intents and the effective membership that
//! authorization reads on a `kernel`-authority Swarm.
//!
//! Everything here is pure: the store persists these records and the service decides
//! with them. Records carry grants as the canonical JSON of their wire form
//! (`grants_json`), which the service parses with the policy grant schema.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::asked::AskedBy;
use crate::authority::{AuthMethod, PlacementOrigin, PlacementRecord};
use crate::authz::{Entry, Membership};

use crate::ext_paseo::switch::Placement;
use crate::ids::{
    BindingKind, DriverId, IntentId, MemberId, NodeId, OperatorId, PoolId, ProposalId, ReplayKey,
    SessionId, SwarmId,
};
use crate::operator::GrantId;
use crate::policy::{Grant, Policy};
use crate::traits::WallMs;

// ------------------------------------------------------------------ limits (§14.4)

/// Non-terminated lineage members per Swarm.
pub const MAX_LINEAGE: usize = 256;
/// Policy members plus non-terminated lineage members per Swarm.
pub const MAX_EFFECTIVE: usize = 512;
/// Pending proposals per Swarm.
pub const MAX_PENDING_PROPOSALS: usize = 64;
/// Pending proposals per parent member.
pub const MAX_PENDING_PER_PARENT: usize = 8;
/// Proposal lifetime: 24 h.
pub const PROPOSAL_LIFETIME_MS: u64 = 86_400_000;
/// Admission deadline: an `admitted` member not bound within 15 min is `never_bound`.
pub const ADMISSION_DEADLINE_MS: u64 = 900_000;
/// Spawn history rows older than 1,440 min are pruned.
pub const SPAWN_HISTORY_MS: u64 = 86_400_000;
/// Terminated lineage records and decided proposals are kept 30 days.
pub const LINEAGE_RETENTION_MS: u64 = 2_592_000_000;
/// Grants of one lineage member.
pub const MAX_LINEAGE_GRANTS: usize = 32;
/// Canonical JSON bytes of one lineage member's grants (Lead ruling #1438): every
/// hand-back lineage record must fit one page at the minimum 16 KiB `max_frame`.
pub const MAX_LINEAGE_GRANTS_BYTES: usize = 8_192;
/// The deepest lineage member (§14.4 hard cap, approvals included; the schema
/// maximum of `spawn_policy.max_depth`). Deeper gets `conflict` / `depth_exceeded`.
pub const MAX_LINEAGE_DEPTH: u32 = 16;
/// Non-terminal intents per member (termination cleanup and archive exempt, §14.7).
pub const MAX_INTENTS_PER_MEMBER: usize = 8;
/// Non-terminal intents per Swarm (same exemption).
pub const MAX_INTENTS_PER_SWARM: usize = 1024;
/// Open cap-exempt intents (every `cleanup`, and the `archive` of a termination, in any
/// non-terminal state) at which every spawn, approval and counted issuance answers
/// `busy` (Lead rulings #1510, #1516). Terminations, binds, reports, resolutions, the
/// drain and a switch to `kernel` stay unrefusable. The bounds this gate gives are
/// derived next to `MAX_HANDBACK_INTENTS` in `swarm_kernel_proto::ext_paseo::handback`.
pub const EXEMPT_INTENT_GATE: usize = 512;

/// Whether the open cap-exempt intents among `intents` reached [`EXEMPT_INTENT_GATE`].
pub fn exempt_gate_closed(intents: &[Intent]) -> bool {
    intents.iter().filter(|i| i.is_open() && i.exempt).count() >= EXEMPT_INTENT_GATE
}
/// Lifetime of a `pending` intent other than the `create` of a lineage member (its
/// admission deadline) and the kinds of [`ENDING_INTENT_TTL_MS`].
pub const INTENT_TTL_MS: u64 = 900_000;
/// Lifetime of a `pending` `archive` or `cleanup`: 30 days, as long as a terminated
/// lineage record is kept. Nothing else ends the native session they name, so they
/// outlive a Driver that stays away (Lead ruling #2548).
pub const ENDING_INTENT_TTL_MS: u64 = LINEAGE_RETENTION_MS;
/// Default and maximum `driver.intents` batch.
pub const DEFAULT_INTENT_BATCH: usize = 16;
pub const MAX_INTENT_BATCH: usize = 64;
/// Terminated members listed by one `member.terminate` result.
pub const MAX_TERMINATED: usize = 256;

macro_rules! wire_enum {
    ($(#[$doc:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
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

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl std::str::FromStr for $name {
            type Err = ();
            fn from_str(text: &str) -> Result<Self, ()> {
                Self::parse(text).ok_or(())
            }
        }
    };
}

pub(crate) use wire_enum;

wire_enum!(
    /// `lineage_state` (§14.4): `admitted` → `active` → `terminated`;
    /// `admitted` → `terminated`. `terminated` is final.
    LineageState {
        Admitted => "admitted",
        Active => "active",
        Terminated => "terminated",
    }
);

wire_enum!(
    /// Why a lineage member was terminated (§14.4, §14.6, §14.8). `switch_retired`:
    /// a generation of an earlier kernel period retired by a switch to `kernel`
    /// (§14.9), so no stale session becomes live again.
    TerminationReason {
        Terminated => "terminated",
        Removed => "removed",
        StopAll => "stop_all",
        AncestorTerminated => "ancestor_terminated",
        NeverBound => "never_bound",
        ParentRemoved => "parent_removed",
        SwitchRetired => "switch_retired",
    }
);

wire_enum!(
    /// Why a spawn is outside `spawn_policy` (§14.5), in wire order. `Pool`: the
    /// child's pool is not in `allowed_pools`, or it has none.
    /// These words are also stored and part of `proposal_digest`: there they stay.
    SpawnReason {
        Disabled => "disabled",
        Count => "count",
        Depth => "depth",
        Pool => "pool",
        Rate => "rate",
    }
);

wire_enum!(
    /// `pending` → `approved` | `rejected` | `expired` | `superseded`.
    ProposalState {
        Pending => "pending",
        Approved => "approved",
        Rejected => "rejected",
        Expired => "expired",
        Superseded => "superseded",
    }
);

wire_enum!(
    /// `intent_kind` (§14.7).
    IntentKind {
        Create => "create",
        Reset => "reset",
        Rebind => "rebind",
        Archive => "archive",
        Cleanup => "cleanup",
        Publish => "publish",
        Workspace => "workspace",
    }
);

wire_enum!(
    /// `intent_state` (§14.7). `done`, `failed` and `cancelled` are terminal.
    IntentState {
        Pending => "pending",
        Dispatching => "dispatching",
        Done => "done",
        Failed => "failed",
        Uncertain => "uncertain",
        Cancelled => "cancelled",
    }
);

wire_enum!(
    /// Why an intent was issued (§14.7 `origin`).
    IntentOrigin {
        Spawn => "spawn",
        Approve => "approve",
        Apply => "apply",
        Restore => "restore",
        Reset => "reset",
        Placement => "placement",
        Terminate => "terminate",
        Remove => "remove",
        StopAll => "stop_all",
        ParentRemoved => "parent_removed",
        NeverBound => "never_bound",
        Superseded => "superseded",
    }
);

wire_enum!(
    /// `settlement_reason` (§14.13): why the kernel ended an intent. `abandoned` is a gated
    /// `abandon` (§15.8).
    SettlementReason {
        SwitchAbandoned => "switch_abandoned",
        Downgraded => "downgraded",
        Superseded => "superseded",
        Expired => "expired",
        DependencyFailed => "dependency_failed",
        Abandoned => "abandoned",
    }
);

wire_enum!(
    /// `member.terminate` scopes (§14.6).
    TerminateScope {
        One => "one",
        Remove => "remove",
        StopAll => "stop_all",
    }
);

impl IntentState {
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            IntentState::Done | IntentState::Failed | IntentState::Cancelled
        )
    }
}

impl IntentKind {
    /// Work that only the migration extension gives (SPEC §15.12). The rules of the kernel
    /// ask this and never name one of these kinds.
    pub const fn is_extension(self) -> bool {
        matches!(
            self,
            IntentKind::Rebind | IntentKind::Publish | IntentKind::Workspace
        )
    }

    /// Kinds that complete only through the `session.bind` naming them (§14.3).
    pub const fn completes_by_bind(self) -> bool {
        matches!(
            self,
            IntentKind::Create | IntentKind::Reset | IntentKind::Rebind
        )
    }

    /// How long an intent of this kind may stay `pending` after its issue (§14.7).
    pub const fn ttl_ms(self) -> u64 {
        match self {
            IntentKind::Archive | IntentKind::Cleanup => ENDING_INTENT_TTL_MS,
            _ => INTENT_TTL_MS,
        }
    }
}

impl TerminateScope {
    /// The reason recorded for the target itself (descendants get
    /// `ancestor_terminated`, every member of `stop_all` gets `stop_all`).
    pub const fn reason(self) -> TerminationReason {
        match self {
            TerminateScope::One => TerminationReason::Terminated,
            TerminateScope::Remove => TerminationReason::Removed,
            TerminateScope::StopAll => TerminationReason::StopAll,
        }
    }

    pub const fn origin(self) -> IntentOrigin {
        match self {
            TerminateScope::One => IntentOrigin::Terminate,
            TerminateScope::Remove => IntentOrigin::Remove,
            TerminateScope::StopAll => IntentOrigin::StopAll,
        }
    }
}

// ------------------------------------------------------------------ records

/// A session reference as an intent pins it (`expected_session`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPin {
    pub session_id: SessionId,
    pub epoch: u64,
}

/// One lineage record: a generation of a generated member (§14.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageMember {
    pub swarm: SwarmId,
    pub member_id: MemberId,
    pub generation: u64,
    pub parent: MemberId,
    /// Absent is uncapped (SPEC §15.6).
    pub pool: Option<PoolId>,
    /// Canonical JSON array of the wire grants (policy grant format). `None` means
    /// the default rules (a member imported from a Role without `grants`); spawned
    /// members always carry an explicit list.
    pub grants_json: Option<Vec<u8>>,
    pub depth: u32,
    pub state: LineageState,
    pub origin_node: NodeId,
    pub admitted_at: WallMs,
    pub activated_at: Option<WallMs>,
    /// The session epoch whose bind activated this generation: only sessions at or
    /// above it belong to the generation (§14.3).
    pub activated_epoch: Option<u64>,
    pub terminated_at: Option<WallMs>,
    pub terminated_reason: Option<TerminationReason>,
    /// The principal or rule that terminated it (`never_bound` and cascades name the
    /// kernel), for the audit trail and the hand-back record.
    pub terminated_by: Option<String>,
}

impl LineageMember {
    pub fn is_terminated(&self) -> bool {
        self.state == LineageState::Terminated
    }

    /// Whether `epoch` is a session of this generation.
    pub fn owns_epoch(&self, epoch: u64) -> bool {
        self.state == LineageState::Active && self.activated_epoch.is_some_and(|e| epoch >= e)
    }
}

/// The digests a `create` or `reset` intent may launch with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchDigests {
    pub launch: [u8; 32],
    pub prompt: [u8; 32],
}

/// A spawn proposal (§14.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub proposal_id: ProposalId,
    pub swarm: SwarmId,
    pub parent: MemberId,
    pub member_id: MemberId,
    /// Absent is uncapped (SPEC §15.6).
    pub pool: Option<PoolId>,
    /// The kind that its `create` gets (SPEC §15.8).
    pub binding_kind: BindingKind,
    pub grants_json: Vec<u8>,
    pub depth: u32,
    pub request_digest: [u8; 32],
    pub launch: LaunchDigests,
    pub replay_key: ReplayKey,
    pub reasons: Vec<SpawnReason>,
    pub proposal_digest: [u8; 32],
    pub state: ProposalState,
    pub created_at: WallMs,
    pub expires_at: WallMs,
    pub decided_at: Option<WallMs>,
    pub decided_by: Option<OperatorId>,
    pub decision_auth: Option<AuthMethod>,
    pub decision_grant: Option<GrantId>,
    /// The drivers that asked for it, or for any member above it at that time. Of a pending one
    /// that is written, the store adds those above. Not a part of the request, so no digest has it.
    pub asked_by: AskedBy,
}

impl Proposal {
    /// Whether a repeated spawn carries the same content (§14.6 rule 4).
    pub fn same_request(
        &self,
        parent: &MemberId,
        (pool, binding_kind): (Option<&PoolId>, &BindingKind),
        grants_json: &[u8],
        request_digest: &[u8; 32],
        launch: &LaunchDigests,
        replay_key: &ReplayKey,
    ) -> bool {
        &self.parent == parent
            && self.pool.as_ref() == pool
            && &self.binding_kind == binding_kind
            && self.grants_json == grants_json
            && &self.request_digest == request_digest
            && &self.launch == launch
            && &self.replay_key == replay_key
    }
}

/// What a lease records about the leasing attachment (§14.7 `driver.intents`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentLease {
    pub driver_epoch: u64,
    pub idempotent: bool,
    /// The leasing principal and its `attach_epoch` (SPEC §15.4, §15.8).
    pub principal: DriverId,
    pub attach_epoch: u64,
}

/// A lifecycle intent (§14.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub intent_id: IntentId,
    pub swarm: SwarmId,
    /// Issue order within the Swarm: leases follow it.
    pub seq: u64,
    pub kind: IntentKind,
    pub member: Option<MemberId>,
    pub generation: Option<u64>,
    pub origin: IntentOrigin,
    pub expected_session: Option<SessionPin>,
    /// `archive`/`cleanup`: the native handle, canonical JSON of the driver binding.
    pub binding: Option<Vec<u8>>,
    pub launch: Option<LaunchDigests>,
    /// The Swarm's placement at issue (SPEC §15.8). `None` also for one from a ledger
    /// that did not keep it.
    pub placement: Option<PlacementRecord>,
    /// The part of the extension, empty for work of the kernel.
    pub ext: crate::ext_paseo::plan::IntentPart,
    pub depends_on: Vec<IntentId>,
    pub replay_key: ReplayKey,
    pub state: IntentState,
    pub lease_epoch: u64,
    pub outcome_unknown: bool,
    pub lease: Option<IntentLease>,
    /// The kind it may be leased to (SPEC §15.8).
    pub binding_kind: BindingKind,
    /// The effect domain while it may have run (SPEC §15.8). An intent that may have
    /// run without a recorded pin (issued before store version 14) is pinned to an
    /// unknown domain: nothing but `abandon` or expiry ends it.
    pub pin: Option<crate::binding::EffectDomain>,
    pub issued_at: WallMs,
    pub expires_at: WallMs,
    pub settled_at: Option<WallMs>,
    pub reason: Option<SettlementReason>,
    /// Exempt from the intent caps (archive/cleanup issued by a termination).
    pub exempt: bool,
}

fn is_extension_work(kind: IntentKind, origin: IntentOrigin) -> bool {
    kind.is_extension() || origin == IntentOrigin::Placement
}

/// The origin of the `cleanup` for work with this kind and origin: `wanted`, but what follows
/// from the extension's work carries its mark.
pub fn cleanup_origin(
    kind: IntentKind,
    origin: IntentOrigin,
    wanted: IntentOrigin,
) -> IntentOrigin {
    if is_extension_work(kind, origin) {
        IntentOrigin::Placement
    } else {
        wanted
    }
}

impl Intent {
    /// Whether this is work of the extension, which only a connection with the
    /// `ext.paseo` echo sees and leases (SPEC §15.12). The one place that decides it. The
    /// kind alone does not tell: the `cleanup` of a `rebind` has a kind of the kernel. Its
    /// origin `placement` marks it, which only the extension's work has.
    pub fn is_extension(&self) -> bool {
        is_extension_work(self.kind, self.origin)
    }

    pub fn is_open(&self) -> bool {
        !self.state.is_terminal()
    }
}

// ------------------------------------------------------------------ spawn_policy

wire_enum!(
    /// `spawn_policy.out_of_policy` (§14.5): what happens to an authorized spawn
    /// that has at least one [`SpawnReason`]. Absent means `refuse`.
    OutOfPolicy {
        Refuse => "refuse",
        Propose => "propose",
    }
);

/// `rate` (§14.5): automatic admissions in a sliding window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnRate {
    pub window_minutes: u32,
    pub max_spawns: u32,
}

impl SpawnRate {
    pub fn window_ms(&self) -> u64 {
        u64::from(self.window_minutes).saturating_mul(60_000)
    }
}

/// `policy.spawn_policy` (§14.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnPolicy {
    pub auto_approve: bool,
    pub max_generated_members: u32,
    pub max_depth: u32,
    pub allowed_pools: BTreeSet<PoolId>,
    pub rate: Option<SpawnRate>,
    pub out_of_policy: OutOfPolicy,
}

impl Default for SpawnPolicy {
    /// Absent `spawn_policy`: `auto_approve: false`, 6, 2, `[]`, no rate, `refuse`.
    fn default() -> Self {
        Self {
            auto_approve: false,
            max_generated_members: 6,
            max_depth: 2,
            allowed_pools: BTreeSet::new(),
            rate: None,
            out_of_policy: OutOfPolicy::Refuse,
        }
    }
}

impl SpawnPolicy {
    /// Every reason a spawn is outside the policy (`spawnPolicyReasons` in the
    /// plugin), in the order of [`SpawnReason::ALL`]. Empty: automatic admission.
    /// [`Self::out_of_policy`] decides what a reason leads to.
    /// `pool` is the child's pool; `None` (format 2 lets a spawn omit it, SPEC §15.6)
    /// is never in `allowed_pools`, so an omitted pool cannot sidestep the allowlist.
    pub fn reasons(
        &self,
        pool: Option<&PoolId>,
        depth: u32,
        non_terminated: usize,
        recent_spawns: usize,
    ) -> Vec<SpawnReason> {
        let mut out = Vec::new();
        if !self.auto_approve {
            out.push(SpawnReason::Disabled);
        }
        if non_terminated >= usize::try_from(self.max_generated_members).unwrap_or(usize::MAX) {
            out.push(SpawnReason::Count);
        }
        if depth > self.max_depth {
            out.push(SpawnReason::Depth);
        }
        if !pool.is_some_and(|p| self.allowed_pools.contains(p)) {
            out.push(SpawnReason::Pool);
        }
        if let Some(rate) = self.rate
            && recent_spawns >= usize::try_from(rate.max_spawns).unwrap_or(usize::MAX)
        {
            out.push(SpawnReason::Rate);
        }
        out
    }
}

// ------------------------------------------------------------------ membership

/// One lineage member as authorization sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageEntry {
    pub parent: MemberId,
    /// `None` means the default rules, as for a Role without `grants`.
    pub grants: Option<Vec<Grant>>,
    pub state: LineageState,
    pub depth: u32,
    pub generation: u64,
}

/// Effective membership (§14.3): the committed policy together with the
/// non-terminated lineage members, as one snapshot. The policy never gains
/// synthetic Roles; a lineage member's own grants are its stored grants.
#[derive(Clone, Debug)]
pub struct Effective<'a> {
    policy: &'a Policy,
    lineage: BTreeMap<MemberId, LineageEntry>,
}

impl<'a> Effective<'a> {
    /// `lineage` holds the non-terminated generations; IDs already in the policy are
    /// ignored (spawn never admits them, so such a row is not authoritative).
    pub fn new(policy: &'a Policy, lineage: BTreeMap<MemberId, LineageEntry>) -> Self {
        let lineage = lineage
            .into_iter()
            .filter(|(id, e)| policy.member(id).is_none() && e.state != LineageState::Terminated)
            .collect();
        Self { policy, lineage }
    }

    pub fn policy(&self) -> &Policy {
        self.policy
    }

    pub fn lineage(&self, id: &MemberId) -> Option<&LineageEntry> {
        self.lineage.get(id)
    }

    pub fn lineage_members(&self) -> impl Iterator<Item = (&MemberId, &LineageEntry)> {
        self.lineage.iter()
    }

    pub fn is_policy_member(&self, id: &MemberId) -> bool {
        self.policy.member(id).is_some()
    }

    /// A policy member or an `active` lineage member (§14.3 recipients and senders).
    pub fn is_reachable(&self, id: &MemberId) -> bool {
        self.is_policy_member(id)
            || self
                .lineage
                .get(id)
                .is_some_and(|e| e.state == LineageState::Active)
    }

    /// Depth of a member: 0 for policy members, the stored depth for lineage.
    pub fn depth(&self, id: &MemberId) -> Option<u32> {
        if self.is_policy_member(id) {
            Some(0)
        } else {
            self.lineage.get(id).map(|e| e.depth)
        }
    }

    /// The non-terminated lineage descendants of `root` (excluded), deepest first,
    /// ties by member ID.
    pub fn descendants(&self, root: &MemberId) -> Vec<MemberId> {
        self.descendants_not_through(root, |_| false)
    }

    /// As [`Self::descendants`], without the members for which `kept` holds and
    /// without the ones reached only through them (§14.8: a member that the new policy
    /// adopts stays, and so does everything below it).
    pub fn descendants_not_through(
        &self,
        root: &MemberId,
        kept: impl Fn(&MemberId) -> bool,
    ) -> Vec<MemberId> {
        let mut found: Vec<(u32, MemberId)> = Vec::new();
        let mut frontier = vec![root.clone()];
        let mut seen = BTreeSet::new();
        seen.insert(root.clone());
        while let Some(current) = frontier.pop() {
            for (id, e) in &self.lineage {
                if e.parent == current && !kept(id) && seen.insert(id.clone()) {
                    found.push((e.depth, id.clone()));
                    frontier.push(id.clone());
                }
            }
        }
        found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        found.into_iter().map(|(_, id)| id).collect()
    }

    /// Every non-terminated lineage member, deepest first, ties by member ID.
    pub fn all_lineage_deepest_first(&self) -> Vec<MemberId> {
        let mut all: Vec<(u32, MemberId)> = self
            .lineage
            .iter()
            .map(|(id, e)| (e.depth, id.clone()))
            .collect();
        all.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        all.into_iter().map(|(_, id)| id).collect()
    }
}

impl Membership for Effective<'_> {
    fn is_contact(&self, id: &MemberId) -> bool {
        self.policy.contact_members().contains(id)
    }

    fn entry(&self, id: &MemberId) -> Option<Entry<'_>> {
        if let Some(entry) = self.policy.entry(id) {
            return Some(entry);
        }
        self.lineage.get_key_value(id).map(|(id, e)| Entry {
            id,
            parent: Some(&e.parent),
            generated: true,
            grants: e.grants.as_deref(),
        })
    }
}

// ------------------------------------------------------------------ store

/// One automatic admission, for the `rate` window (§14.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnHistoryRow {
    pub swarm: SwarmId,
    pub member_id: MemberId,
    pub at: WallMs,
}

/// An intent row to write: `expected` is the stored (state, lease epoch) an update
/// requires, `None` for a new row (which must not exist).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentUpsert {
    pub intent: Intent,
    pub expected: Option<(IntentState, u64)>,
}

impl IntentUpsert {
    /// The session that a new intent replaces. The store requires that it is still current,
    /// inside the transaction: `principal revoke` can end it in another process after the
    /// plan, and settles only the intents that it finds (SPEC §15.4).
    #[must_use]
    pub fn needs_session(&self) -> Option<SessionPin> {
        let replaces = matches!(self.intent.kind, IntentKind::Reset | IntentKind::Rebind);
        let new = self.expected.is_none() && replaces;
        self.intent.expected_session.filter(|_| new)
    }
}

/// The approved launch of a member generation (§14.8 `member.reset`, §15.8): the
/// digests and the `binding_kind` of its last completed `create` or `reset`.
/// Configured members use generation 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedLaunch {
    pub swarm: SwarmId,
    pub member_id: MemberId,
    pub generation: u64,
    pub launch: LaunchDigests,
    pub binding_kind: BindingKind,
}

/// A placement change inside a lifecycle transaction (§14.7 `workspace` done,
/// §14.8 `paseo.placement.change`): the stored `placement_revision` must equal `expected`;
/// it becomes `expected + 1` with `placement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementWrite {
    pub expected: u64,
    pub placement: Placement,
    pub by: PlacementOrigin,
}

/// One lifecycle transaction (§14.4–§14.7). Everything commits together or not at
/// all; the stored `lineage_revision` must equal `expected_lineage_revision`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleWrite {
    pub swarm: SwarmId,
    pub at: WallMs,
    /// `swarm.create`: the Swarm this write makes, applied before everything else
    /// (SPEC §15.5); `swarm` names it and `expected_lineage_revision` is 0.
    pub create: Option<Box<crate::traits::NewSwarm>>,
    pub expected_lineage_revision: u64,
    /// The new revision: `expected + 1` when lineage state changes, else unchanged.
    pub lineage_revision: u64,
    /// Upserts keyed by (`member_id`, `generation`).
    pub lineage: Vec<LineageMember>,
    /// Who asked for each member that `lineage` admits. The store adds those of its parent.
    pub asked: BTreeMap<MemberId, AskedBy>,
    /// Members of the policy that get a new agent here with a launch of the operator
    /// ([`crate::asked::Used::restored`]).
    pub restored: BTreeSet<MemberId>,
    /// Upserts keyed by `proposal_id`.
    pub proposals: Vec<Proposal>,
    pub spawn_history: Vec<SpawnHistoryRow>,
    pub intents: Vec<IntentUpsert>,
    /// Delivery settlements, with the compare-and-set rules of `apply`.
    pub deliveries: Vec<crate::traits::TransitionWrite>,
    /// A `session.bind` completing an intent: the epoch must be the member's latest
    /// epoch + 1 (1 if none).
    pub session: Option<crate::traits::SessionRecord>,
    /// The agent of `session` is the one of the session that it replaces (`rebind`), so it
    /// stays suspended when that one is, with the same number. The store reads that in the
    /// transaction: a rotation can come between this plan and its commit.
    pub same_agent: bool,
    /// The first credential of `session` (`session.open`, SPEC §15.4), stored right
    /// after it under the rules of `CredentialStore::issue_credential`. Its own
    /// `operation` is unused: the write has one.
    pub credential: Option<Box<crate::credential::NewCredential>>,
    /// Sessions that end without a new bind (SPEC §15.4), each a compare-and-set:
    /// the named session is its member's latest and has not ended. Applied before
    /// `session`.
    pub ended_sessions: Vec<SessionEnd>,
    /// Sessions that end although their rows cannot be read (SPEC §15.4 "Damaged
    /// records"), each as the store returned it: it must still be unreadable and open.
    /// The store writes their audit events.
    pub damaged_ends: Vec<DamagedEnd>,
    /// Members whose `active` generation an operator ends here. They have no session after the
    /// write, whether or not one of theirs was found (SPEC §15.9).
    pub sessionless: Vec<MemberId>,
    /// A policy revision (`stop_all`): must be the current revision + 1.
    pub policy: Option<crate::traits::PolicyRecord>,
    /// Keep the committer of the current revision for `policy`. Stop All runs with the
    /// token alone, so its revision must not count as one its caller approved (§14.6).
    pub keep_policy_committer: bool,
    pub launch: Option<ApprovedLaunch>,
    pub placement: Option<PlacementWrite>,
    /// Changes of availability records this write causes (§14.15).
    pub availability: Vec<crate::availability::AvailabilityWrite>,
    pub audit: Vec<crate::traits::AuditEvent>,
    /// The events of what had ended before the call, which only finds that out. Their actor is
    /// the kernel, whoever calls (SPEC §8 "Audit").
    pub found: Vec<crate::traits::AuditEvent>,
    pub operation: Option<crate::traits::OperationRecord>,
    /// The Swarm's records are damaged, so nothing could be planned from them (Lead
    /// #380). Only `ended_sessions` and `audit` apply, without the lineage
    /// compare-and-set, and only [`PrincipalStore::revoke_principal`] accepts it.
    ///
    /// [`PrincipalStore::revoke_principal`]: crate::traits::PrincipalStore::revoke_principal
    pub sessions_only: bool,
}

/// The audit event of a revocation that ended `sessions` sessions of a Swarm and could
/// settle nothing else there (SPEC §15.4 "Damaged records").
pub fn lifecycle_unsettled(sessions: usize) -> crate::traits::AuditEvent {
    crate::traits::AuditEvent {
        kind: "revocation.lifecycle_unsettled",
        detail: format!("sessions {sessions}"),
    }
}

impl LifecycleWrite {
    /// Whether this write ends sessions or members, or belongs to a request that found
    /// nothing left to end, and gives nobody anything. Damage of others does not stop it
    /// (SPEC §15.11).
    pub fn only_removes_power(&self) -> bool {
        let ends =
            self.operation.is_some() || !self.ended_sessions.is_empty() || !self.lineage.is_empty();
        ends && self.create.is_none()
            && self.session.is_none()
            && self.credential.is_none()
            && self.launch.is_none()
            && self.placement.is_none()
            // Only Stop All writes a policy that gives nobody anything.
            && (self.policy.is_none() || self.keep_policy_committer)
            && self.spawn_history.is_empty()
            && self
                .lineage
                .iter()
                .all(|m| m.state == LineageState::Terminated)
            && self
                .proposals
                .iter()
                .all(|p| !matches!(p.state, ProposalState::Pending | ProposalState::Approved))
            && self.intents.iter().all(|i| {
                !i.intent.is_open()
                    || matches!(i.intent.kind, IntentKind::Archive | IntentKind::Cleanup)
            })
    }

    pub fn new(swarm: SwarmId, at: WallMs, lineage_revision: u64) -> Self {
        Self {
            swarm,
            at,
            create: None,
            expected_lineage_revision: lineage_revision,
            lineage_revision,
            lineage: Vec::new(),
            asked: BTreeMap::new(),
            restored: BTreeSet::new(),
            proposals: Vec::new(),
            spawn_history: Vec::new(),
            intents: Vec::new(),
            deliveries: Vec::new(),
            session: None,
            same_agent: false,
            credential: None,
            ended_sessions: Vec::new(),
            damaged_ends: Vec::new(),
            sessionless: Vec::new(),
            policy: None,
            keep_policy_committer: false,
            launch: None,
            placement: None,
            availability: Vec::new(),
            audit: Vec::new(),
            found: Vec::new(),
            operation: None,
            sessions_only: false,
        }
    }

    /// What is left of this write in a Swarm whose damaged records stop the rest
    /// (Lead #380, #399): the session ends with their audit events, and one more event
    /// that says so.
    pub fn sessions_alone(&self) -> Self {
        let mut bare = Self::new(self.swarm, self.at, 0);
        bare.sessions_only = true;
        bare.ended_sessions.clone_from(&self.ended_sessions);
        let ended = self.audit.iter().filter(|e| e.kind == "session.ended");
        bare.audit = ended.cloned().collect();
        bare.audit
            .push(lifecycle_unsettled(self.ended_sessions.len()));
        bare
    }

    /// Raises `lineage_revision` once (idempotent within one write).
    pub fn raise_lineage(&mut self) -> Result<u64, crate::traits::StoreError> {
        if self.lineage_revision == self.expected_lineage_revision {
            self.lineage_revision = self
                .expected_lineage_revision
                .checked_add(1)
                .ok_or(crate::traits::StoreError::Exhausted)?;
        }
        Ok(self.lineage_revision)
    }

    pub fn is_empty(&self) -> bool {
        self.lineage.is_empty()
            && self.proposals.is_empty()
            && self.spawn_history.is_empty()
            && self.intents.is_empty()
            && self.deliveries.is_empty()
            && self.session.is_none()
            && self.ended_sessions.is_empty()
            && self.damaged_ends.is_empty()
            && self.policy.is_none()
            && self.launch.is_none()
            && self.placement.is_none()
            && self.audit.is_empty()
            && self.found.is_empty()
            && self.operation.is_none()
    }
}

/// One session with an unreadable row ending in a [`LifecycleWrite`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamagedEnd {
    pub session: crate::traits::DamagedSession,
    pub reason: crate::binding::SessionEndReason,
}

/// One session ending in a [`LifecycleWrite`] (SPEC §15.4 "A session ends").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionEnd {
    pub session_id: crate::ids::SessionId,
    pub swarm: SwarmId,
    pub member: MemberId,
    pub epoch: crate::ids::Epoch,
    pub reason: crate::binding::SessionEndReason,
}

/// The `intent.list` filter of [`LifecycleStore::intents_page`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentFilter {
    pub state: Option<IntentState>,
    pub member: Option<MemberId>,
    /// Leaves out the intents of the migration extension (SPEC §15.12).
    pub kernel_only: bool,
    /// Only intents with a lower sequence number (the page cursor).
    pub before: Option<u64>,
    /// Ascending walk, starting after this sequence number. Exclusive with `before`.
    pub after: Option<u64>,
}

/// Whether `detail` of a `member.terminate` event is that of a Stop All. One that is damaged
/// counts as one: what is lost gives no power.
pub fn is_stop_all(detail: Option<&str>) -> bool {
    let of_one = |d: &str| d.starts_with("scope one ") || d.starts_with("scope remove ");
    !detail.is_some_and(of_one)
}

/// The proposal that the `detail` of a `member.spawn` event says it made.
pub fn proposed_in(detail: &str) -> Option<ProposalId> {
    let (_, rest) = detail.split_once(" outcome pending proposal ")?;
    rest.split(' ').next()?.parse().ok()
}

/// Lineage, proposals, spawn history and intents (§14.4–§14.7). Reads see only
/// committed writes; [`LifecycleStore::commit_lifecycle`] is one transaction.
///
/// Every read is bounded independently of retained history (P3-10b3, Lead task
/// #1543): terminated generations, decided proposals and settled intents stay for
/// 30 days, so no read returns all of them.
pub trait LifecycleStore {
    /// The non-terminated lineage records of the Swarm (at most one per member, its
    /// latest generation; at most `MAX_LINEAGE`), by member.
    fn live_lineage(
        &self,
        swarm: &SwarmId,
    ) -> Result<Vec<LineageMember>, crate::traits::StoreError>;
    /// Whether `swarm` has ever had each of `members`, as a policy member or a generated one, in
    /// their order. Every write of a policy or a lineage row records it, and nothing deletes the
    /// record. The policy, the lineage and the sessions are asked too, so this one answer is
    /// enough. All of them share one read of the records.
    fn used_ids(
        &self,
        swarm: &SwarmId,
        members: &[&MemberId],
    ) -> Result<Vec<crate::traits::UsedId>, crate::traits::StoreError>;
    /// [`Self::used_ids`] for one member.
    fn used_id(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<crate::traits::UsedId, crate::traits::StoreError> {
        let mut used = self.used_ids(swarm, &[member])?;
        used.pop().ok_or(crate::traits::StoreError::Unavailable)
    }
    /// Whether a start would accept what waits in `swarm`: its unsettled rows, by the checks
    /// of the start itself. It marks nothing. A store without unreadable rows has none.
    fn open_rows(
        &self,
        _swarm: &SwarmId,
    ) -> Result<crate::traits::OpenRows, crate::traits::StoreError> {
        Ok(crate::traits::OpenRows::Sound)
    }
    /// The latest generation of `member`, terminated or not.
    fn latest_lineage(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<LineageMember>, crate::traits::StoreError>;
    /// The current sessions of the Swarm whose owner is revoked, or whose own generation, the
    /// last one that was activated at their epoch or before, was terminated, other than by a
    /// switch or before one. An end leaves one only when it could not read the row, so there
    /// are none in a sound ledger. Only the start of a kernel may call it (SPEC §15.11 "After
    /// the repair"): it is an exception to the no-whole-Swarm-session-read rule (P3-10b3,
    /// Lead #1546; approved in Lead #784). It reads the table, so that no index can hide one.
    fn sessions_left_over(
        &self,
        swarm: &SwarmId,
    ) -> Result<Vec<crate::traits::SessionRecord>, crate::traits::StoreError>;
    /// The lineage records of exactly these (member, generation) pairs that exist.
    fn lineage_generations(
        &self,
        swarm: &SwarmId,
        pairs: &[(MemberId, u64)],
    ) -> Result<Vec<LineageMember>, crate::traits::StoreError>;
    /// The `pending` proposals of the Swarm (at most `MAX_PENDING_PROPOSALS`).
    fn pending_proposals(
        &self,
        swarm: &SwarmId,
    ) -> Result<Vec<Proposal>, crate::traits::StoreError>;
    /// Every pending proposal of every Swarm, for the check of a start; a row that does not
    /// decode is recorded as damage and passed over (SPEC §15.11). It reads no index.
    fn proposals_at_start(&self) -> Result<Vec<Proposal>, crate::traits::StoreError>;
    /// For each Swarm that had a Stop All, the proposals that were made after the last one: by the
    /// order of the audit trail and not by the time, which can go back between two runs. A
    /// proposal without its event is not among them. A damaged event counts as a Stop All or
    /// names no proposal, and one that does not say of which Swarm it is counts for none. It reads
    /// no index.
    fn proposed_since_stop(
        &self,
    ) -> Result<
        std::collections::BTreeMap<SwarmId, std::collections::BTreeSet<ProposalId>>,
        crate::traits::StoreError,
    >;
    /// At most `limit` proposals of the Swarm, newest first (`created_at`, then
    /// proposal ID text, both descending), strictly after `before` in that order
    /// when given, filtered by state when given (`member.proposals`).
    fn proposals_page(
        &self,
        swarm: &SwarmId,
        state: Option<ProposalState>,
        before: Option<(WallMs, &str)>,
        limit: usize,
    ) -> Result<Vec<Proposal>, crate::traits::StoreError>;
    fn proposal(&self, id: &ProposalId) -> Result<Option<Proposal>, crate::traits::StoreError>;
    /// Automatic admissions at or after `since`.
    fn spawns_since(
        &self,
        swarm: &SwarmId,
        since: WallMs,
    ) -> Result<usize, crate::traits::StoreError>;
    /// The time of the automatic admission at or after `since` that has exactly
    /// `older` earlier ones in that range.
    fn spawn_since_at(
        &self,
        swarm: &SwarmId,
        since: WallMs,
        older: usize,
    ) -> Result<Option<WallMs>, crate::traits::StoreError>;
    /// The non-terminal intents of the Swarm, in issue order (bounded by the §14.7
    /// caps and the exempt-intent gate: at most `MAX_OPEN_INTENTS`).
    fn open_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, crate::traits::StoreError>;
    /// The highest issue sequence number of the Swarm, if it has any intent.
    fn intent_max_seq(&self, swarm: &SwarmId) -> Result<Option<u64>, crate::traits::StoreError>;
    /// At most `limit` intents of the Swarm, newest first, below sequence `before`
    /// when given, filtered by state and member when given (`intent.list`).
    fn intents_page(
        &self,
        swarm: &SwarmId,
        filter: &IntentFilter,
        limit: usize,
    ) -> Result<Vec<Intent>, crate::traits::StoreError>;
    fn intent(&self, id: &IntentId) -> Result<Option<Intent>, crate::traits::StoreError>;
    fn approved_launch(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        generation: u64,
    ) -> Result<Option<ApprovedLaunch>, crate::traits::StoreError>;
    fn commit_lifecycle(&mut self, write: LifecycleWrite) -> Result<(), crate::traits::StoreError>;
    /// Removes, in one bounded pass of at most `max` rows, terminated lineage
    /// records and decided proposals older than `before`, settled intents older
    /// than `before`, and spawn history older than `history_before`. Returns the
    /// number of rows removed.
    fn prune_lifecycle(
        &mut self,
        before: WallMs,
        history_before: WallMs,
        max: usize,
    ) -> Result<usize, crate::traits::StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(s: &str) -> PoolId {
        s.parse().unwrap()
    }

    #[test]
    fn absent_spawn_policy_refuses_every_spawn() {
        let p = SpawnPolicy::default();
        assert_eq!(p.out_of_policy, OutOfPolicy::Refuse);
        assert_eq!(
            p.reasons(Some(&pool("claude")), 1, 0, 0),
            vec![SpawnReason::Disabled, SpawnReason::Pool]
        );
    }

    #[test]
    fn reasons_follow_the_plugin_order_and_limits() {
        let mut p = SpawnPolicy {
            auto_approve: true,
            max_generated_members: 2,
            max_depth: 1,
            allowed_pools: [pool("codex")].into_iter().collect(),
            rate: Some(SpawnRate {
                window_minutes: 10,
                max_spawns: 1,
            }),
            out_of_policy: OutOfPolicy::Refuse,
        };
        assert!(p.reasons(Some(&pool("codex")), 1, 1, 0).is_empty());
        assert_eq!(
            p.reasons(Some(&pool("claude")), 2, 2, 1),
            vec![
                SpawnReason::Count,
                SpawnReason::Depth,
                SpawnReason::Pool,
                SpawnReason::Rate
            ]
        );
        p.rate = Some(SpawnRate {
            window_minutes: 10,
            max_spawns: 0,
        });
        assert_eq!(
            p.reasons(Some(&pool("codex")), 1, 0, 0),
            vec![SpawnReason::Rate]
        );
    }

    /// SPEC §15.6: a spawn that omits its pool never sidesteps `allowed_pools`, and
    /// an empty allowlist refuses every pool.
    #[test]
    fn an_omitted_pool_is_never_allowed() {
        let mut p = SpawnPolicy {
            auto_approve: true,
            allowed_pools: [pool("p1")].into(),
            ..SpawnPolicy::default()
        };
        assert!(p.reasons(Some(&pool("p1")), 1, 0, 0).is_empty());
        assert_eq!(
            p.reasons(Some(&pool("p2")), 1, 0, 0),
            vec![SpawnReason::Pool]
        );
        assert_eq!(p.reasons(None, 1, 0, 0), vec![SpawnReason::Pool]);
        p.allowed_pools.clear();
        assert_eq!(
            p.reasons(Some(&pool("p1")), 1, 0, 0),
            vec![SpawnReason::Pool]
        );
        assert_eq!(p.reasons(None, 1, 0, 0), vec![SpawnReason::Pool]);
    }

    #[test]
    fn enums_round_trip() {
        for s in IntentOrigin::ALL {
            assert_eq!(IntentOrigin::parse(s.as_str()), Some(*s));
        }
        for s in SettlementReason::ALL {
            assert_eq!(SettlementReason::parse(s.as_str()), Some(*s));
        }
        assert!(IntentState::Cancelled.is_terminal() && !IntentState::Uncertain.is_terminal());
        assert!(IntentKind::Rebind.completes_by_bind() && !IntentKind::Archive.completes_by_bind());
    }
}
