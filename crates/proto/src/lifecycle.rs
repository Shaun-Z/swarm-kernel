//! Wire types of the member-lifecycle methods (SPEC §14.4–§14.7,
//! `schema/lifecycle.json`): `member.spawn`, `member.approve`, `member.reject`,
//! `member.terminate`, `lineage.get`, `member.proposals`, `driver.intents`,
//! `driver.intent_report`, `intent.resolve`, `intent.list`, `member.reset` and
//! `paseo.placement.change`, the Apply plan of `policy.commit`, with the lineage member,
//! proposal and intent views and `as_of` (`common.json`).

use serde::{Deserialize, Serialize};
use swarm_kernel_core::authority::AuthMethod;
use swarm_kernel_core::ids::{
    BindingKind, IntentId, MemberId, NodeId, OperationId, OperatorId, PoolId, ProposalId,
    ReplayKey, SessionId, SwarmId,
};
use swarm_kernel_core::lineage::{
    IntentKind, IntentOrigin, IntentState, LineageState, ProposalState, SettlementReason,
    SpawnReason, TerminateScope, TerminationReason,
};

use crate::ext_paseo::switch::PlacementWire;
use crate::text::OpaqueRef;
use crate::text::{Cursor, Digest, Positive, Reason, Str, Uint53, present};
use crate::wire::{DriverBinding, GrantWire, Limits, SessionRef};

/// `as_of` (SPEC §14.11): what a read is based on, read in its transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsOf {
    /// Only with the `ext.paseo` echo (SPEC §15.12).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode_revision: Option<Uint53>,
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
    pub placement_revision: Uint53,
    pub driver_epoch: Uint53,
    /// Of the caller's own attachment, for an attached driver (SPEC §15.4).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub attach_epoch: Option<Uint53>,
    pub read_at_ms: Uint53,
}

/// `lineage_member`: every §14.4 field except `terminated_*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageMemberWire {
    pub member_id: Str<MemberId>,
    pub generation: Positive,
    pub parent_member_id: Str<MemberId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pool: Option<Str<PoolId>>,
    /// Absent means the default rules (an imported member whose Role has no
    /// `grants`); spawned members always carry an explicit list.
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
}

/// `proposal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalWire {
    pub proposal_id: Str<ProposalId>,
    pub parent_member_id: Str<MemberId>,
    pub member_id: Str<MemberId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pool: Option<Str<PoolId>>,
    pub binding_kind: Str<BindingKind>,
    pub grants: Vec<GrantWire>,
    pub depth: u32,
    pub request_digest: Digest,
    pub launch_digest: Digest,
    pub prompt_digest: Digest,
    /// Absent in what a driver reads with `member.proposals` (SPEC §14.7).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub replay_key: Option<Str<ReplayKey>>,
    pub reasons: Vec<Str<SpawnReason>>,
    pub proposal_digest: Digest,
    pub state: Str<ProposalState>,
    pub created_at_ms: Uint53,
    pub expires_at_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub decided_at_ms: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub decided_by: Option<Str<OperatorId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub decision_auth_method: Option<Str<AuthMethod>>,
}

/// The object `proposal_digest` is computed over (SPEC §14.6): `swarm_id` and every
/// proposal field from `proposal_id` to `reasons`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProposalDigestInput<'a> {
    pub swarm_id: Str<SwarmId>,
    pub proposal_id: Str<ProposalId>,
    pub parent_member_id: &'a Str<MemberId>,
    pub member_id: &'a Str<MemberId>,
    /// Left out when the proposal has none, so that "no pool" has a digest of its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<&'a Str<PoolId>>,
    pub binding_kind: &'a Str<BindingKind>,
    pub grants: &'a [GrantWire],
    pub depth: u32,
    pub request_digest: &'a Digest,
    pub launch_digest: &'a Digest,
    pub prompt_digest: &'a Digest,
    pub replay_key: &'a Str<ReplayKey>,
    pub reasons: &'a [Str<SpawnReason>],
}

/// `intent`: identifiers, digests, states and reasons; never prompt text or launch
/// details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentWire {
    pub intent_id: Str<IntentId>,
    pub swarm_id: Str<SwarmId>,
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
    pub origin: Str<IntentOrigin>,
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
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub launch_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub prompt_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub placement: Option<OpaqueRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub paseo_placement: Option<PlacementWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_ref: Option<OpaqueRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub publication_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<Str<IntentId>>,
    /// In `intent.list` only for an operator, and for the driver that has or last had the
    /// lease: under it a driver finds the native object.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub replay_key: Option<Str<ReplayKey>>,
    pub state: Str<IntentState>,
    pub lease_epoch: Uint53,
    /// The attachment that has the lease (SPEC §15.4).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub attach_epoch: Option<Uint53>,
    /// The kind that an attachment declares to get it (SPEC §15.8).
    pub binding_kind: Str<BindingKind>,
    pub outcome_unknown: bool,
    pub issued_at_ms: Uint53,
    pub expires_at_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub settled_at_ms: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<Str<SettlementReason>>,
}

// ------------------------------------------------------------------ member.spawn

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberSpawnParams {
    pub swarm_id: Str<SwarmId>,
    pub parent: SessionRef,
    pub member_id: Str<MemberId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pool: Option<Str<PoolId>>,
    pub binding_kind: Str<BindingKind>,
    pub grants: Vec<GrantWire>,
    pub request_digest: Digest,
    pub launch_digest: Digest,
    pub prompt_digest: Digest,
    pub replay_key: Str<ReplayKey>,
    pub operation_id: Str<OperationId>,
}

impl Limits for MemberSpawnParams {
    fn within_limits(&self) -> bool {
        // No driver creates a pull-only session (SPEC §15.4).
        !self.binding_kind.0.is_none()
            && self.grants.len() <= swarm_kernel_core::lineage::MAX_LINEAGE_GRANTS
            && grants_within_bytes(&self.grants)
    }
}

/// Whether the canonical JSON (§12.4 `C`) of `grants` is at most
/// [`MAX_LINEAGE_GRANTS_BYTES`](swarm_kernel_core::lineage::MAX_LINEAGE_GRANTS_BYTES).
pub fn grants_within_bytes(grants: &[GrantWire]) -> bool {
    serde_json::to_value(grants)
        .ok()
        .and_then(|v| crate::canonical::to_vec(&v).ok())
        .is_some_and(|c| c.len() <= swarm_kernel_core::lineage::MAX_LINEAGE_GRANTS_BYTES)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemberSpawnResult {
    Admitted {
        member: LineageMemberWire,
        intent_id: Str<IntentId>,
        lineage_revision: Uint53,
    },
    Pending {
        proposal: ProposalWire,
    },
}

// ------------------------------------------------------------------ approve / reject

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberApproveParams {
    pub swarm_id: Str<SwarmId>,
    pub proposal_id: Str<ProposalId>,
    pub proposal_digest: Digest,
    pub operation_id: Str<OperationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberApproveResult {
    pub member: LineageMemberWire,
    pub intent_id: Str<IntentId>,
    pub lineage_revision: Uint53,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberRejectParams {
    pub swarm_id: Str<SwarmId>,
    pub proposal_id: Str<ProposalId>,
    pub operation_id: Str<OperationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberRejectResult {
    pub proposal: ProposalWire,
}

// ------------------------------------------------------------------ terminate

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberTerminateParams {
    pub swarm_id: Str<SwarmId>,
    pub scope: Str<TerminateScope>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub actor: Option<SessionRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_member_id: Option<Str<MemberId>>,
    pub operation_id: Str<OperationId>,
}

impl Limits for MemberTerminateParams {
    /// The schema's `allOf`: `one` needs `actor` and `target_member_id`; only `one`
    /// takes `actor`; `remove` needs a target; `stop_all` takes none.
    fn within_limits(&self) -> bool {
        match self.scope.0 {
            TerminateScope::One => self.actor.is_some() && self.target_member_id.is_some(),
            TerminateScope::Remove => self.actor.is_none() && self.target_member_id.is_some(),
            TerminateScope::StopAll => self.actor.is_none() && self.target_member_id.is_none(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminatedWire {
    pub member_id: Str<MemberId>,
    pub generation: Positive,
    pub reason: Str<TerminationReason>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberTerminateResult {
    pub terminated: Vec<TerminatedWire>,
    pub intents: Vec<Str<IntentId>>,
    pub lineage_revision: Uint53,
    pub policy_revision: Uint53,
    /// 0.4: terminated members whose native session may still run, because their damaged
    /// session row left no way to issue the `archive` intent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unarchived_members: Vec<Str<MemberId>>,
}

// ------------------------------------------------------------------ reads

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageGetParams {
    pub swarm_id: Str<SwarmId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageGetResult {
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
    pub members: Vec<LineageMemberWire>,
    pub as_of: AsOf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberProposalsParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<Str<ProposalState>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<Cursor>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<u8>,
}

impl MemberProposalsParams {
    pub const DEFAULT_LIMIT: u8 = 50;
    pub const MAX_LIMIT: u8 = 200;
}

impl Limits for MemberProposalsParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|l| (1..=Self::MAX_LIMIT).contains(&l))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberProposalsResult {
    pub proposals: Vec<ProposalWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
}

// ------------------------------------------------------------------ driver.intents

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverIntentsParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max: Option<u8>,
}

impl Limits for DriverIntentsParams {
    fn within_limits(&self) -> bool {
        self.max.is_none_or(|m| {
            (1..=swarm_kernel_core::lineage::MAX_INTENT_BATCH).contains(&usize::from(m))
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverIntentsResult {
    pub intents: Vec<IntentWire>,
}

// ------------------------------------------------------------------ driver.intent_report

/// `intent_outcome` (SPEC §14.7 `driver.intent_report`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntentOutcomeWire {
    Done {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        placement: Option<PlacementWire>,
    },
    Refused {
        retryable: bool,
        reason: Reason,
    },
    Uncertain {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverIntentReportParams {
    pub intent_id: Str<IntentId>,
    pub lease_epoch: Positive,
    pub outcome: IntentOutcomeWire,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentStateResult {
    pub state: Str<IntentState>,
}

/// `driver.reconcile` `intents[]` evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentEvidence {
    Done,
    Refused,
    NotAttempted,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentEvidenceWire {
    pub intent_id: Str<IntentId>,
    pub lease_epoch: Positive,
    pub evidence: IntentEvidence,
}

// ------------------------------------------------------------------ intent.resolve / list

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveAction {
    Abandon,
    Retry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentResolveParams {
    pub intent_id: Str<IntentId>,
    pub action: ResolveAction,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub accept_duplicate: Option<bool>,
    pub operation_id: Str<OperationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentListParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<Str<IntentState>>,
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
    pub cursor: Option<Cursor>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<u8>,
}

impl IntentListParams {
    pub const DEFAULT_LIMIT: u8 = 50;
    pub const MAX_LIMIT: u8 = 200;
}

impl Limits for IntentListParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|l| (1..=Self::MAX_LIMIT).contains(&l))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentListResult {
    pub intents: Vec<IntentWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
    pub as_of: AsOf,
}

// ------------------------------------------------------------------ Apply plan

/// `plan`, `rebind` and the result `intents` caps (SPEC §14.13).
pub const MAX_PLAN_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanAction {
    Create,
    Reset,
    Archive,
}

/// `plan_entry` (SPEC §14.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanEntryWire {
    pub action: PlanAction,
    pub member_id: Str<MemberId>,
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
    pub launch_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub prompt_digest: Option<Digest>,
    /// The kind of the new session of a `create` or `reset` (SPEC §15.8).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub binding_kind: Option<Str<BindingKind>>,
    pub replay_key: Str<ReplayKey>,
}

impl PlanEntryWire {
    /// The schema's `allOf`: `create` and `reset` need both digests, `archive` takes
    /// none; `reset` and `archive` need `expected_session`, `create` takes none. A
    /// `binding_kind` names the kind of a new session: `create` and `reset` need it, and it is
    /// never the pull-only `none` (no attachment declares it, SPEC §15.4).
    pub fn is_well_formed(&self) -> bool {
        let kind = match &self.binding_kind {
            None => self.action == PlanAction::Archive,
            Some(k) => self.action != PlanAction::Archive && !k.0.is_none(),
        };
        if !kind {
            return false;
        }
        let digests = match (&self.launch_digest, &self.prompt_digest) {
            (Some(_), Some(_)) => Some(true),
            (None, None) => Some(false),
            _ => None,
        };
        match self.action {
            PlanAction::Create => digests == Some(true) && self.expected_session.is_none(),
            PlanAction::Reset => digests == Some(true) && self.expected_session.is_some(),
            PlanAction::Archive => digests == Some(false) && self.expected_session.is_some(),
        }
    }
}

/// `{member_id, intent_id}` of the `policy.commit` and `paseo.placement.change` results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberIntentWire {
    pub member_id: Str<MemberId>,
    pub intent_id: Str<IntentId>,
}

// ------------------------------------------------------------------ member.reset

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberResetParams {
    pub swarm_id: Str<SwarmId>,
    pub member_id: Str<MemberId>,
    pub expected_session: SessionRef,
    pub replay_key: Str<ReplayKey>,
    pub operation_id: Str<OperationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberResetResult {
    pub intent_id: Str<IntentId>,
}

// ------------------------------------------------------------------ placement.change

/// A session reference from a stored pin.
/// `proposal_digest` (SPEC §14.6): SHA-256 of `C(o)` (§12.4) with `o` the object of
/// `swarm_id` and every proposal field from `proposal_id` to `reasons`. `None` if the
/// stored grants do not decode.
pub fn proposal_digest(
    swarm: SwarmId,
    p: &swarm_kernel_core::lineage::Proposal,
) -> Option<[u8; 32]> {
    use sha2::Digest as _;
    let parent = Str(p.parent.clone());
    let member = Str(p.member_id.clone());
    let pool = p.pool.clone().map(Str);
    let kind = Str(p.binding_kind.clone());
    let grants: Vec<GrantWire> = serde_json::from_slice(&p.grants_json).ok()?;
    let request = Digest::sha256(&p.request_digest);
    let launch = Digest::sha256(&p.launch.launch);
    let prompt = Digest::sha256(&p.launch.prompt);
    let replay = Str(p.replay_key.clone());
    let reasons: Vec<Str<SpawnReason>> = p.reasons.iter().map(|r| Str(*r)).collect();
    let input = ProposalDigestInput {
        swarm_id: Str(swarm),
        proposal_id: Str(p.proposal_id),
        parent_member_id: &parent,
        member_id: &member,
        pool: pool.as_ref(),
        binding_kind: &kind,
        grants: &grants,
        depth: p.depth,
        request_digest: &request,
        launch_digest: &launch,
        prompt_digest: &prompt,
        replay_key: &replay,
        reasons: &reasons,
    };
    let value = serde_json::to_value(&input).ok()?;
    let bytes = crate::canonical::to_vec(&value).ok()?;
    Some(sha2::Sha256::digest(&bytes).into())
}

pub fn session_ref(session_id: SessionId, epoch: u64) -> Option<SessionRef> {
    Some(SessionRef {
        session_id: Str(session_id),
        epoch: Positive::try_from(epoch).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const SESS: &str = "sess_0123456789ABCDEFGHJKMNPQRS";

    #[test]
    fn terminate_scopes_follow_the_schema() {
        let parse = |v: serde_json::Value| {
            let p: MemberTerminateParams = serde_json::from_value(v).unwrap();
            p.within_limits()
        };
        let actor = json!({"session_id": SESS, "epoch": 1});
        assert!(parse(
            json!({"swarm_id": SWARM, "scope": "one", "actor": actor,
            "target_member_id": "kid", "operation_id": "t"})
        ));
        assert!(!parse(
            json!({"swarm_id": SWARM, "scope": "one", "target_member_id": "kid", "operation_id": "t"})
        ));
        assert!(!parse(
            json!({"swarm_id": SWARM, "scope": "remove", "actor": actor,
            "target_member_id": "kid", "operation_id": "t"})
        ));
        assert!(parse(
            json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "t"})
        ));
        assert!(!parse(
            json!({"swarm_id": SWARM, "scope": "stop_all", "target_member_id": "kid", "operation_id": "t"})
        ));
    }

    /// The digest of a stored proposal never changes: the kernel compares it at every start
    /// (SPEC §15.11). The reasons keep the names they had when it was made, whatever a later
    /// wire calls them. The values were calculated apart from
    /// this code.
    #[test]
    fn a_proposal_digest_is_the_same_for_good() {
        use swarm_kernel_core::lineage::{LaunchDigests, Proposal, ProposalState};
        use swarm_kernel_core::traits::WallMs;
        let mut p = Proposal {
            proposal_id: "prop_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
            swarm: SWARM.parse().unwrap(),
            parent: "alice".parse().unwrap(),
            member_id: "kid".parse().unwrap(),
            pool: Some("codex".parse().unwrap()),
            binding_kind: "acme.chat".parse().unwrap(),
            grants_json:
                br#"[{"capability":"team.message","scope":"*"},{"capability":"swarm.spawn"}]"#
                    .to_vec(),
            depth: 1,
            request_digest: [0xaa; 32],
            launch: LaunchDigests {
                launch: [0xbb; 32],
                prompt: [0xcc; 32],
            },
            replay_key: "rk".parse().unwrap(),
            reasons: SpawnReason::ALL.to_vec(),
            proposal_digest: [0; 32],
            state: ProposalState::Pending,
            created_at: WallMs(1),
            expires_at: WallMs(2),
            decided_at: None,
            decided_by: None,
            decision_auth: None,
            decision_grant: None,
            asked_by: None,
        };
        let digest = |p: &Proposal| {
            let made = proposal_digest(p.swarm, p).unwrap();
            Digest::sha256(&made).as_str().to_owned()
        };
        assert_eq!(
            digest(&p),
            "sha256:78f38bcb2078cfcf6046c4eb4dda10aca09219bd91c1cde045e3b65cf1625e76"
        );
        // "No pool" has a digest of its own (SPEC §15.8).
        p.pool = None;
        assert_eq!(
            digest(&p),
            "sha256:c45dc1f37d12984dcccda10e3a5c362b691140eaeb1e962dda4137f1cf736262"
        );
    }

    #[test]
    fn spawn_result_is_tagged_by_outcome() {
        let v = json!({"outcome": "pending", "proposal": {}});
        assert!(serde_json::from_value::<MemberSpawnResult>(v).is_err());
        let digest = Digest::sha256(&[1; 32]);
        assert_eq!(digest.to_bytes(), Some([1; 32]));
    }
}
