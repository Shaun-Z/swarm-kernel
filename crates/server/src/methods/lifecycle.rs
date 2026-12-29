//! Kernel-owned member lifecycle (SPEC §14.3–§14.7; P3-9a): `member.spawn`,
//! `member.approve`, `member.reject`, `member.terminate`, `lineage.get`,
//! `member.proposals`, `driver.intents`, the intent-completing `session.bind` of a
//! `kernel` Swarm, the `policy.commit` lineage rules and the lifecycle tick.
//!
//! Every method here runs only on a `kernel`-authority Swarm; the authority gate
//! refuses the others with `conflict` / `not_kernel_authority` first.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::{AuthorityRecord, PlacementRecord};
use swarm_kernel_core::authz::{Action, Decision, DenyReason, authorize};
use swarm_kernel_core::availability::AvailableCause;
use swarm_kernel_core::binding::{EffectDomain, SessionEndReason, SessionOwner};
use swarm_kernel_core::delivery::{DeliveryState, LossReason};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ext_paseo::plan::IntentPart;
use swarm_kernel_core::ids::{
    BindingKind, DeliveryId, DriverId, Epoch, IntentId, MemberId, PoolId, ProposalId, ReplayKey,
    SessionId, SwarmId,
};
use swarm_kernel_core::lineage::{
    ADMISSION_DEADLINE_MS, ApprovedLaunch, DEFAULT_INTENT_BATCH, Intent, IntentKind, IntentLease,
    IntentOrigin, IntentState, IntentUpsert, LINEAGE_RETENTION_MS, LaunchDigests, LifecycleWrite,
    LineageMember, LineageState, MAX_EFFECTIVE, MAX_INTENT_BATCH, MAX_INTENTS_PER_MEMBER,
    MAX_INTENTS_PER_SWARM, MAX_LINEAGE, MAX_LINEAGE_DEPTH, MAX_LINEAGE_GRANTS_BYTES,
    MAX_PENDING_PER_PARENT, MAX_PENDING_PROPOSALS, OutOfPolicy, PROPOSAL_LIFETIME_MS, Proposal,
    ProposalState, SPAWN_HISTORY_MS, SessionPin, SettlementReason, SpawnHistoryRow, SpawnPolicy,
    SpawnReason, TerminateScope, TerminationReason, exempt_gate_closed,
};
use swarm_kernel_core::policy::{Grant, Policy};
use swarm_kernel_core::traits::{
    BoundSession, OpenRows, PolicyRecord, SessionRecord, SessionsOf, UsedId, WallMs, policy_digest,
};
use swarm_kernel_proto::canonical;
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::ext_paseo::switch::placement_shown;
use swarm_kernel_proto::lifecycle::{
    AsOf, DriverIntentsParams, DriverIntentsResult, IntentWire, LineageGetParams, LineageGetResult,
    LineageMemberWire, MemberApproveParams, MemberApproveResult, MemberProposalsParams,
    MemberProposalsResult, MemberRejectParams, MemberRejectResult, MemberSpawnParams,
    MemberSpawnResult, MemberTerminateParams, MemberTerminateResult, ProposalWire, TerminatedWire,
    session_ref,
};
use swarm_kernel_proto::text::{Digest, Positive, Str, Uint53};
use swarm_kernel_proto::wire::{
    DriverBinding, GrantWire, PolicyWire, SessionBindParams, SessionBindResult, SessionRef,
    grant_to_core,
};

use super::Outcome;
use super::intents::{archiving, bump, intent_kind, pin, settle, upsert};
use super::left_over::{orphans, with_everybody_below};
use super::page::{PageBudget, encoded_len};
use crate::caller::Caller;
use crate::cursor;
use crate::damage::{Unreadable, unreadable};
use crate::event::Event;
use crate::ext_paseo::visible::KnownSeen;
use crate::members::{Members, lineage_grants};
use crate::methods::driver::RESPONSE_OVERHEAD;
use crate::pass::Timer;
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

// ------------------------------------------------------------------ helpers

pub(crate) fn refused(reason: Reason) -> KernelError {
    KernelError::Refused(reason)
}

pub(super) fn internal<E>(_: E) -> KernelError {
    KernelError::Internal
}

/// A number the kernel counts or read before. The store refuses a stored one above the
/// limit, so this is never damage.
pub(crate) fn uint(value: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(value).map_err(internal)
}

/// A number of a stored row on its way to the wire.
pub(crate) fn stored_uint(value: u64) -> Result<Uint53, Unreadable> {
    Uint53::try_from(value).map_err(unreadable)
}

/// As [`stored_uint`], for a number that starts at 1.
pub(crate) fn stored_positive(value: u64) -> Result<Positive, Unreadable> {
    Positive::try_from(value).map_err(unreadable)
}

pub(crate) fn digest_bytes(d: &Digest) -> Result<[u8; 32], KernelError> {
    d.to_bytes().ok_or_else(|| invalid("a digest is not valid"))
}

/// The wire error of an authorization denial (SPEC §14.6 rule 3, `member.terminate`
/// rules 2–3).
fn denied(reason: DenyReason) -> KernelError {
    match reason {
        DenyReason::NotLive(_) | DenyReason::UnknownPrincipal => refused(Reason::NotLive),
        DenyReason::InvalidChain => refused(Reason::InvalidChain),
        DenyReason::NotGranted => refused(Reason::NotGranted),
        DenyReason::DelegationExceeds => refused(Reason::DelegationExceeds),
        DenyReason::NotAncestor => refused(Reason::NotAncestor),
        DenyReason::ConfiguredTarget => refused(Reason::ConfiguredTarget),
        DenyReason::SelfTarget => refused(Reason::SelfTarget),
        DenyReason::UnknownTarget => not_found(),
    }
}

pub(super) fn check(decision: Decision) -> Result<(), KernelError> {
    match decision {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(denied(reason)),
    }
}

/// Canonical JSON (§12.4 `C`) of a grant list, as stored with lineage records and
/// proposals.
fn grants_json(grants: &[GrantWire]) -> Result<Vec<u8>, KernelError> {
    let value = serde_json::to_value(grants).map_err(internal)?;
    canonical::to_vec(&value).map_err(internal)
}

pub(crate) fn grants_wire(json: &[u8]) -> Result<Vec<GrantWire>, Unreadable> {
    serde_json::from_slice(json).map_err(unreadable)
}

fn core_grants(grants: &[GrantWire]) -> Result<Vec<Grant>, KernelError> {
    grants
        .iter()
        .map(grant_to_core)
        .collect::<Result<_, _>>()
        .map_err(|_| invalid("grants are not valid"))
}

/// A proposal still awaiting a decision at `now` (the tick records the expiry).
fn is_pending(p: &Proposal, now: WallMs) -> bool {
    p.state == ProposalState::Pending && now.0 < p.expires_at.0
}

/// The next intent sequence number after the Swarm's highest (`intent_max_seq`,
/// one indexed read; settled intents keep their numbers until pruned).
pub(crate) fn next_seq(max: Option<u64>) -> Result<u64, KernelError> {
    match max {
        None => Ok(1),
        Some(seq) => seq.checked_add(1).ok_or(KernelError::Internal),
    }
}

pub(crate) fn replay_in_use(intents: &[Intent], key: &ReplayKey) -> bool {
    intents.iter().any(|i| i.is_open() && i.replay_key == *key)
}

pub(super) fn after(now: WallMs, ms: u64) -> WallMs {
    WallMs(now.0.saturating_add(ms))
}

pub(crate) fn session_wire(id: SessionId, epoch: u64) -> Result<SessionRef, KernelError> {
    session_ref(id, epoch).ok_or(KernelError::Internal)
}

/// `proposal_digest` (SPEC §14.6).
fn proposal_digest(swarm: SwarmId, p: &Proposal) -> Result<[u8; 32], KernelError> {
    swarm_kernel_proto::lifecycle::proposal_digest(swarm, p).ok_or(KernelError::Internal)
}

// ------------------------------------------------------------------ views

pub(crate) fn lineage_wire(m: &LineageMember) -> Result<LineageMemberWire, Unreadable> {
    Ok(LineageMemberWire {
        member_id: Str(m.member_id.clone()),
        generation: stored_positive(m.generation)?,
        parent_member_id: Str(m.parent.clone()),
        pool: m.pool.clone().map(Str),
        grants: m.grants_json.as_deref().map(grants_wire).transpose()?,
        depth: m.depth,
        state: Str(m.state),
        origin_node: Str(m.origin_node),
        admitted_at_ms: stored_uint(m.admitted_at.0)?,
        activated_at_ms: m.activated_at.map(|t| stored_uint(t.0)).transpose()?,
    })
}

pub(crate) fn proposal_wire(p: &Proposal) -> Result<ProposalWire, Unreadable> {
    Ok(ProposalWire {
        proposal_id: Str(p.proposal_id),
        parent_member_id: Str(p.parent.clone()),
        member_id: Str(p.member_id.clone()),
        pool: p.pool.clone().map(Str),
        binding_kind: Str(p.binding_kind.clone()),
        grants: grants_wire(&p.grants_json)?,
        depth: p.depth,
        request_digest: Digest::sha256(&p.request_digest),
        launch_digest: Digest::sha256(&p.launch.launch),
        prompt_digest: Digest::sha256(&p.launch.prompt),
        replay_key: Some(Str(p.replay_key.clone())),
        reasons: p.reasons.iter().map(|r| Str(*r)).collect(),
        proposal_digest: Digest::sha256(&p.proposal_digest),
        state: Str(p.state),
        created_at_ms: stored_uint(p.created_at.0)?,
        expires_at_ms: stored_uint(p.expires_at.0)?,
        decided_at_ms: p.decided_at.map(|t| stored_uint(t.0)).transpose()?,
        decided_by: p.decided_by.map(Str),
        decision_auth_method: p.decision_auth.map(Str),
    })
}

pub(crate) fn intent_wire(i: &Intent) -> Result<IntentWire, Unreadable> {
    let (placement, paseo_placement) = placement_shown(i.placement.as_ref()).map_err(unreadable)?;
    Ok(IntentWire {
        intent_id: Str(i.intent_id),
        swarm_id: Str(i.swarm),
        kind: Str(i.kind),
        member_id: i.member.clone().map(Str),
        generation: i.generation.map(stored_positive).transpose()?,
        origin: Str(i.origin),
        expected_session: i
            .expected_session
            .map(|pin| session_ref(pin.session_id, pin.epoch).ok_or(Unreadable))
            .transpose()?,
        binding: i
            .binding
            .as_ref()
            .map(|b| serde_json::from_slice(b).map_err(unreadable))
            .transpose()?,
        launch_digest: i.launch.map(|l| Digest::sha256(&l.launch)),
        prompt_digest: i.launch.map(|l| Digest::sha256(&l.prompt)),
        placement,
        paseo_placement,
        project_ref: i
            .ext
            .project_ref
            .clone()
            .map(|r| r.try_into().map_err(unreadable))
            .transpose()?,
        publication_digest: i.ext.publication_digest.map(|d| Digest::sha256(&d)),
        depends_on: i.depends_on.iter().map(|d| Str(*d)).collect(),
        replay_key: Some(Str(i.replay_key.clone())),
        state: Str(i.state),
        lease_epoch: stored_uint(i.lease_epoch)?,
        attach_epoch: i
            .lease
            .as_ref()
            .filter(|_| i.state == IntentState::Dispatching)
            .map(|l| stored_uint(l.attach_epoch))
            .transpose()?,
        binding_kind: Str(i.binding_kind.clone()),
        outcome_unknown: i.outcome_unknown,
        issued_at_ms: stored_uint(i.issued_at.0)?,
        expires_at_ms: stored_uint(i.expires_at.0)?,
        settled_at_ms: i.settled_at.map(|t| stored_uint(t.0)).transpose()?,
        reason: i.reason.map(Str),
    })
}

fn names(members: &[MemberId]) -> String {
    let ids: Vec<&str> = members.iter().map(MemberId::as_str).collect();
    ids.join(",")
}

/// What `stop_all` does with the stored policy.
enum StopAllPolicy {
    /// There is none.
    Absent,
    Replaced(PolicyRecord),
    /// It is not the one of its digest, so it stays as it is (SPEC §15.11).
    Damaged,
}

/// What a termination settled, for the result and the audit trail.
#[derive(Default)]
pub(super) struct Settled {
    terminated: Vec<TerminatedWire>,
    intents: Vec<IntentId>,
    /// Members whose native session may still run, because no `archive` could be issued
    /// for a session whose row cannot be read or is not found.
    unarchived: Vec<MemberId>,
}

/// See [`Service::is_ready`].
struct Readiness {
    now: WallMs,
    /// A `draining_out` transition leases only its frozen manifest (SPEC §14.9):
    /// termination intents issued during the drain wait for the commit.
    frozen: Option<BTreeSet<String>>,
    open: BTreeSet<IntentId>,
    /// Intents that are not open, each read by its ID once: whether it is `done`.
    done: BTreeMap<IntentId, bool>,
    /// The members that an intent runs for.
    busy: BTreeSet<MemberId>,
}

/// The open session rows that do not say readably whose they are.
struct LostRows {
    /// One of the Swarm names no member.
    of_nobody: bool,
    /// The members named by rows that name no Swarm, and whether something native may be
    /// behind them.
    without_swarm: BTreeMap<MemberId, bool>,
}

/// Whether no proposal stays pending under `policy` (SPEC §14.6).
pub(crate) fn refuses_proposals(policy: &Policy) -> bool {
    policy
        .spawn_policy()
        .is_none_or(|p| p.out_of_policy == OutOfPolicy::Refuse)
}

/// The configured members that `next` removes.
fn removed_by<'a>(members: &'a Members, next: &Policy) -> BTreeSet<&'a MemberId> {
    let removed = members.policy.members().map(|m| &m.id);
    removed.filter(|id| next.member(id).is_none()).collect()
}

/// The live generated members below the configured ones that `next` removes, deepest first.
/// The operator named an adopted member in the policy: it stays, and the cascade does not go
/// through it (SPEC §14.8).
pub(crate) fn below_removed(members: &Members, next: &Policy) -> Vec<MemberId> {
    let effective = members.effective();
    let adopted = |id: &MemberId| next.member(id).is_some();
    let mut found: BTreeMap<MemberId, u32> = BTreeMap::new();
    for removed in members.policy.members().filter(|m| !adopted(&m.id)) {
        for id in effective.descendants_not_through(&removed.id, adopted) {
            let depth = effective.depth(&id).unwrap_or(0);
            found.insert(id, depth);
        }
    }
    let mut found: Vec<(MemberId, u32)> = found.into_iter().collect();
    // By member ID already.
    found.sort_by_key(|(_, depth)| std::cmp::Reverse(*depth));
    found.into_iter().map(|(id, _)| id).collect()
}

impl<S: Store> Service<S> {
    pub(crate) fn busy(&self) -> KernelError {
        KernelError::Busy {
            retry_after_ms: self.config.busy_retry_after_ms,
        }
    }

    /// The authority record of a `kernel` Swarm (re-checked inside the method; the
    /// gate already refused the others).
    pub(crate) fn kernel_record(&self, swarm: &SwarmId) -> Result<AuthorityRecord, KernelError> {
        let record = self.authority_of(swarm)?;
        if record.is_kernel() {
            Ok(record)
        } else {
            Err(refused(Reason::NotKernelAuthority))
        }
    }

    /// A `parent` or `actor` session attested by the calling Driver: current and
    /// owned by a policy member or an `active` lineage member, else `forbidden` /
    /// `not_live`. A session the caller never bound in this Swarm stays `not_found`
    /// (§7.1: it is not revealed).
    pub(super) fn attest_live(
        &mut self,
        caller: &Caller,
        swarm: &SwarmId,
        reference: &SessionRef,
        members: &Members,
    ) -> Result<MemberId, KernelError> {
        let session = match self.attested_session(caller, swarm, reference) {
            Ok(s) => s,
            Err(KernelError::Conflict(_)) => return Err(refused(Reason::NotLive)),
            Err(e) => return Err(e),
        };
        if members.reachable(&session.member) {
            Ok(session.member)
        } else {
            Err(refused(Reason::NotLive))
        }
    }

    /// The §14.4 hard caps for admitting one more lineage member at `depth`.
    fn hard_caps(&self, members: &Members, depth: u32) -> Result<(), KernelError> {
        let lineage = members.entries.len();
        let total = members.policy.members().count().saturating_add(lineage);
        // Depth never frees up: a retry cannot help (Lead ruling #1189).
        if depth > MAX_LINEAGE_DEPTH {
            return Err(refused(Reason::DepthExceeded));
        }
        if lineage >= MAX_LINEAGE || total >= MAX_EFFECTIVE {
            return Err(self.busy());
        }
        Ok(())
    }

    /// The §14.7 intent caps for one more intent (for `member`, when named).
    pub(crate) fn intent_caps(
        &self,
        intents: &[Intent],
        member: Option<&MemberId>,
    ) -> Result<(), KernelError> {
        let open: Vec<&Intent> = intents
            .iter()
            .filter(|i| i.is_open() && !i.exempt)
            .collect();
        let per_member = member.map_or(0, |m| {
            open.iter().filter(|i| i.member.as_ref() == Some(m)).count()
        });
        if open.len() >= MAX_INTENTS_PER_SWARM
            || per_member >= MAX_INTENTS_PER_MEMBER
            || exempt_gate_closed(intents)
        {
            return Err(self.busy());
        }
        Ok(())
    }

    /// A new generation of `member_id` in state `admitted`.
    #[allow(clippy::too_many_arguments)]
    fn new_lineage(
        &self,
        members: &Members,
        swarm: SwarmId,
        member_id: MemberId,
        parent: MemberId,
        pool: Option<PoolId>,
        grants_json: Vec<u8>,
        depth: u32,
        now: WallMs,
    ) -> Result<LineageMember, KernelError> {
        // The latest generation, terminated or not (one indexed read, P3-10b3).
        // As before, a policy member's ID has no lineage generation to follow.
        let latest = match members.latest.get(&member_id) {
            Some(m) => Some(m.clone()),
            None if members.kernel && members.policy.member(&member_id).is_none() => {
                self.latest_lineage(&swarm, &member_id)?
            }
            None => None,
        };
        let generation = match latest {
            None => 1,
            Some(m) => m.generation.checked_add(1).ok_or(KernelError::Internal)?,
        };
        Ok(LineageMember {
            swarm,
            member_id,
            generation,
            parent,
            pool,
            grants_json: Some(grants_json),
            depth,
            state: LineageState::Admitted,
            origin_node: self.config.node_id,
            admitted_at: now,
            activated_at: None,
            activated_epoch: None,
            terminated_at: None,
            terminated_reason: None,
            terminated_by: None,
        })
    }

    pub(super) fn new_intent_id(&self) -> Result<IntentId, KernelError> {
        IntentId::generate(self.random.as_ref()).map_err(internal)
    }

    /// The `create` intent of an admitted lineage member: it expires with the
    /// member's admission deadline (§14.7).
    fn create_intent(
        &self,
        m: &LineageMember,
        origin: IntentOrigin,
        (launch, binding_kind): (LaunchDigests, BindingKind),
        placement: Option<PlacementRecord>,
        replay_key: ReplayKey,
        seq: u64,
    ) -> Result<Intent, KernelError> {
        Ok(Intent {
            intent_id: self.new_intent_id()?,
            swarm: m.swarm,
            seq,
            kind: IntentKind::Create,
            member: Some(m.member_id.clone()),
            generation: Some(m.generation),
            origin,
            expected_session: None,
            binding: None,
            launch: Some(launch),
            placement,
            ext: IntentPart::default(),
            depends_on: Vec::new(),
            replay_key,
            state: IntentState::Pending,
            lease_epoch: 0,
            outcome_unknown: false,
            lease: None,
            binding_kind,
            pin: None,
            issued_at: m.admitted_at,
            expires_at: after(m.admitted_at, ADMISSION_DEADLINE_MS),
            settled_at: None,
            reason: None,
            exempt: false,
        })
    }

    // ------------------------------------------------------------ member.spawn

    /// Every reason the spawn is outside `spawn_policy` (SPEC §14.5), from kernel
    /// state, and with `rate` the time at which the window has room again.
    fn spawn_reasons(
        &self,
        swarm: &SwarmId,
        policy: &SpawnPolicy,
        pool: Option<&PoolId>,
        depth: u32,
        members: &Members,
        now: WallMs,
    ) -> Result<(Vec<SpawnReason>, Option<WallMs>), KernelError> {
        let mut recent = 0;
        let mut room_at = None;
        if let Some(rate) = policy.rate {
            // An admission leaves the window when it is exactly one window old.
            let since = WallMs(now.0.saturating_sub(rate.window_ms()).saturating_add(1));
            recent = self.store.spawns_since(swarm, since)?;
            let max = usize::try_from(rate.max_spawns).unwrap_or(usize::MAX);
            if max > 0
                && let Some(older) = recent.checked_sub(max)
            {
                // There is room once every admission up to this one has left.
                room_at = self
                    .store
                    .spawn_since_at(swarm, since, older)?
                    .map(|at| after(at, rate.window_ms()));
            }
        }
        let reasons = policy.reasons(pool, depth, members.entries.len(), recent);
        Ok((reasons, room_at))
    }

    pub(crate) fn member_spawn(&mut self, caller: &Caller, p: MemberSpawnParams) -> Outcome {
        self.once_more(|s| s.spawn_once(caller, &p))
    }

    fn spawn_once(&mut self, caller: &Caller, p: &MemberSpawnParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        caller.driver_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::MemberSpawn, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        // 1. The parent session is current and its member live.
        let parent = self.attest_live(caller, &swarm, &p.parent, &members)?;
        // 2. The member ID was never used in this Swarm (ADR 261222-212328).
        let member_id = p.member_id.0.clone();
        if self.is_used(&swarm, &member_id)? {
            return Err(refused(Reason::MemberExists));
        }
        // 3. Chain authorization and delegation.
        let grants = core_grants(&p.grants)?;
        let live = self.live(&swarm)?;
        check(authorize(
            &members.effective(),
            &live,
            &parent,
            Action::MemberSpawn { grants: &grants },
        ))?;
        self.rely_on(&live, &parent);
        let grants_json = grants_json(&p.grants)?;
        let launch = LaunchDigests {
            launch: digest_bytes(&p.launch_digest)?,
            prompt: digest_bytes(&p.prompt_digest)?,
        };
        let request_digest = digest_bytes(&p.request_digest)?;
        let replay_key = p.replay_key.0.clone();
        let pool = p.pool.as_ref().map(|p| p.0.clone());
        let binding_kind = p.binding_kind.0.clone();
        let asker = caller.driver_id().ok_or(KernelError::Forbidden)?;
        let asker = BTreeSet::from([asker]);
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let depth = members
            .effective()
            .depth(&parent)
            .ok_or(KernelError::Internal)?
            .saturating_add(1);
        let spawn_policy = members.policy.spawn_policy().cloned().unwrap_or_default();
        let (reasons, next_available_at) =
            self.spawn_reasons(&swarm, &spawn_policy, pool.as_ref(), depth, &members, now)?;
        // `refuse`: every reason at once, before the hard caps. Nothing but the audit
        // event is stored, so the same `operation_id` is evaluated afresh.
        if !reasons.is_empty() && spawn_policy.out_of_policy == OutOfPolicy::Refuse {
            let policy_revision = self.store.policy(&swarm)?.map_or(0, |r| r.revision);
            let names: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            write.audit.push(audit(
                "member.spawn",
                format!(
                    "parent {parent} member {member_id} outcome refused reasons {} policy_revision {policy_revision} lineage_revision {}",
                    names.join(","),
                    record.lineage_revision
                ),
            ));
            self.commit_lifecycle_write(write)?;
            return Err(KernelError::SpawnRefused {
                reasons,
                next_available_at,
            });
        }
        // 4. An identical pending proposal is returned unchanged.
        let proposals = self.store.pending_proposals(&swarm)?;
        let pending: Vec<&Proposal> = proposals.iter().filter(|x| is_pending(x, now)).collect();
        if let Some(existing) = pending.iter().find(|x| x.member_id == member_id) {
            if !existing.same_request(
                &parent,
                (pool.as_ref(), &binding_kind),
                &grants_json,
                &request_digest,
                &launch,
                &replay_key,
            ) {
                return Err(refused(Reason::ProposalExists));
            }
            let result = to_object(&MemberSpawnResult::Pending {
                proposal: self.decoded(&swarm, "proposal", proposal_wire(existing))?,
            })?;
            let mut both = Proposal::clone(existing);
            both.asked_by = both.asked_by.map(|by| &by | &asker);
            if both != **existing {
                write.proposals.push(both);
            }
            write.audit.push(audit(
                "member.spawn",
                format!(
                    "parent {parent} member {member_id} outcome pending (repeat of {}) lineage_revision {}",
                    existing.proposal_id, record.lineage_revision
                ),
            ));
            let result = self.store_result(caller, key, digest, &mut write, result)?;
            self.commit_lifecycle_write(write)?;
            return Ok((result, Vec::new()));
        }
        // 5. Hard caps.
        self.hard_caps(&members, depth)?;
        // 6. No reason: admitted. Otherwise (`propose`) a proposal.
        let result = if reasons.is_empty() {
            let intents = self.store.open_intents(&swarm)?;
            self.intent_caps(&intents, None)?;
            if replay_in_use(&intents, &replay_key) {
                return Err(refused(Reason::ReplayKeyInUse));
            }
            let member = self.new_lineage(
                &members,
                swarm,
                member_id.clone(),
                parent.clone(),
                pool,
                grants_json,
                depth,
                now,
            )?;
            let intent = self.create_intent(
                &member,
                IntentOrigin::Spawn,
                (launch, binding_kind),
                record.placement(),
                replay_key,
                next_seq(self.store.intent_max_seq(&swarm)?)?,
            )?;
            let revision = write.raise_lineage()?;
            let result = to_object(&MemberSpawnResult::Admitted {
                member: lineage_wire(&member).map_err(internal)?,
                intent_id: Str(intent.intent_id),
                lineage_revision: uint(revision)?,
            })?;
            write.audit.push(audit(
                "member.spawn",
                format!(
                    "parent {parent} member {member_id} generation {} outcome admitted intent {} lineage_revision {revision}",
                    member.generation, intent.intent_id
                ),
            ));
            write.spawn_history.push(SpawnHistoryRow {
                swarm,
                member_id,
                at: now,
            });
            write.asked.insert(member.member_id.clone(), Some(asker));
            write.lineage.push(member);
            write.intents.push(IntentUpsert {
                intent,
                expected: None,
            });
            result
        } else {
            let per_parent = pending.iter().filter(|x| x.parent == parent).count();
            if pending.len() >= MAX_PENDING_PROPOSALS || per_parent >= MAX_PENDING_PER_PARENT {
                return Err(self.busy());
            }
            let mut proposal = Proposal {
                proposal_id: ProposalId::generate(self.random.as_ref()).map_err(internal)?,
                swarm,
                parent: parent.clone(),
                member_id: member_id.clone(),
                pool,
                binding_kind,
                grants_json,
                depth,
                request_digest,
                launch,
                replay_key,
                reasons,
                proposal_digest: [0; 32],
                state: ProposalState::Pending,
                created_at: now,
                expires_at: after(now, PROPOSAL_LIFETIME_MS),
                decided_at: None,
                decided_by: None,
                decision_auth: None,
                decision_grant: None,
                asked_by: Some(asker),
            };
            proposal.proposal_digest = proposal_digest(swarm, &proposal)?;
            let reasons: Vec<&str> = proposal.reasons.iter().map(|r| r.as_str()).collect();
            write.audit.push(audit(
                "member.spawn",
                format!(
                    "parent {parent} member {member_id} outcome pending proposal {} reasons {} lineage_revision {}",
                    proposal.proposal_id,
                    reasons.join(","),
                    record.lineage_revision
                ),
            ));
            let result = to_object(&MemberSpawnResult::Pending {
                proposal: proposal_wire(&proposal).map_err(internal)?,
            })?;
            write.proposals.push(proposal);
            result
        };
        let result = self.store_result(caller, key, digest, &mut write, result)?;
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    /// A pending proposal is still what its digest was made of. Otherwise the row is
    /// damaged, and an approval would admit something that nobody reviewed.
    fn check_proposal(&self, p: &Proposal) -> Result<(), KernelError> {
        let made = proposal_digest(p.swarm, p).ok().ok_or(());
        let same = made.and_then(|d| (d == p.proposal_digest).then_some(()).ok_or(()));
        self.decoded(&p.swarm, "proposal", same)
    }

    /// The pending proposals of the ledger at the start (SPEC §15.11).
    pub(crate) fn check_proposals(&mut self) {
        match self.store.proposals_at_start() {
            Ok(pending) => {
                for p in pending {
                    // Its Swarm is recorded and marked below.
                    let _ = self.check_proposal(&p);
                }
            }
            // `member.approve` checks the proposal again.
            Err(e) => self.notes.push(format!(
                "the check of the stored proposals failed ({})",
                KernelError::from(e).code().as_str()
            )),
        }
        self.contain_damage();
    }

    // ------------------------------------------------------------ member.approve

    pub(crate) fn member_approve(&mut self, caller: &Caller, p: MemberApproveParams) -> Outcome {
        self.once_more(|s| s.approve_once(caller, &p))
    }

    fn approve_once(&mut self, caller: &Caller, p: &MemberApproveParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::MemberApprove, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        // 1. Exists and pending.
        let proposal = self
            .store
            .proposal(&p.proposal_id.0)?
            .filter(|x| x.swarm == swarm)
            .ok_or_else(not_found)?;
        if !is_pending(&proposal, now) {
            return Err(refused(Reason::ProposalClosed));
        }
        // Proposals admitted before the cap (unreleased stores only) are refused.
        if proposal.grants_json.len() > MAX_LINEAGE_GRANTS_BYTES {
            return Err(KernelError::InvalidParams(format!(
                "proposal {} grants exceed {MAX_LINEAGE_GRANTS_BYTES} bytes",
                proposal.proposal_id
            )));
        }
        // 2. The digest the operator reviewed, of the proposal as it is stored now.
        self.check_proposal(&proposal)?;
        if p.proposal_digest.to_bytes() != Some(proposal.proposal_digest) {
            return Err(refused(Reason::DigestDiffers));
        }
        // 3. Re-authorization against current state.
        if !members.reachable(&proposal.parent) {
            return Err(refused(Reason::NotLive));
        }
        let grants = self.decoded(&swarm, "proposal", lineage_grants(&proposal.grants_json))?;
        let live = self.live(&swarm)?;
        check(authorize(
            &members.effective(),
            &live,
            &proposal.parent,
            Action::MemberSpawn { grants: &grants },
        ))?;
        self.rely_on(&live, &proposal.parent);
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        // 4. The member ID is still unused; otherwise the proposal is superseded.
        let member_id = proposal.member_id.clone();
        if self.is_used(&swarm, &member_id)? {
            let mut closed = proposal.clone();
            closed.state = ProposalState::Superseded;
            closed.decided_at = Some(now);
            write.found.push(audit(
                "member.proposal_superseded",
                format!(
                    "proposal {} member {member_id} admitted another way",
                    proposal.proposal_id
                ),
            ));
            write.proposals.push(closed);
            self.store.commit_lifecycle(write)?;
            return Err(refused(Reason::MemberExists));
        }
        // 5. Hard caps (spawn_policy reasons do not apply).
        let depth = members
            .effective()
            .depth(&proposal.parent)
            .ok_or(KernelError::Internal)?
            .saturating_add(1);
        self.hard_caps(&members, depth)?;
        let intents = self.store.open_intents(&swarm)?;
        self.intent_caps(&intents, None)?;
        if replay_in_use(&intents, &proposal.replay_key) {
            return Err(refused(Reason::ReplayKeyInUse));
        }
        // 6. Admit, with the proposal's pinned digests and replay key.
        let member = self.new_lineage(
            &members,
            swarm,
            member_id.clone(),
            proposal.parent.clone(),
            proposal.pool.clone(),
            proposal.grants_json.clone(),
            depth,
            now,
        )?;
        let intent = self.create_intent(
            &member,
            IntentOrigin::Approve,
            (proposal.launch, proposal.binding_kind.clone()),
            record.placement(),
            proposal.replay_key.clone(),
            next_seq(self.store.intent_max_seq(&swarm)?)?,
        )?;
        let revision = write.raise_lineage()?;
        let result = to_object(&MemberApproveResult {
            member: lineage_wire(&member).map_err(internal)?,
            intent_id: Str(intent.intent_id),
            lineage_revision: uint(revision)?,
        })?;
        let mut approved = proposal.clone();
        approved.state = ProposalState::Approved;
        approved.decided_at = Some(now);
        approved.decided_by = Some(operator);
        approved.decision_auth = self.auth.map(|a| a.method);
        approved.decision_grant = self.auth.and_then(|a| a.grant);
        write.audit.push(audit(
            "member.approve",
            format!(
                "proposal {} member {member_id} generation {} intent {} by {operator} lineage_revision {revision}{}",
                proposal.proposal_id, member.generation, intent.intent_id, self.authorized()
            ),
        ));
        write.asked.insert(member_id, approved.asked_by.clone());
        write.proposals.push(approved);
        write.lineage.push(member);
        write.intents.push(IntentUpsert {
            intent,
            expected: None,
        });
        let result = self.store_result(caller, key, digest, &mut write, result)?;
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ member.reject

    pub(crate) fn member_reject(&mut self, caller: &Caller, p: MemberRejectParams) -> Outcome {
        self.once_more(|s| s.reject_once(caller, &p))
    }

    fn reject_once(&mut self, caller: &Caller, p: &MemberRejectParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::MemberReject, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let proposal = self
            .store
            .proposal(&p.proposal_id.0)?
            .filter(|x| x.swarm == swarm)
            .ok_or_else(not_found)?;
        if !is_pending(&proposal, now) {
            return Err(refused(Reason::ProposalClosed));
        }
        let mut rejected = proposal;
        rejected.state = ProposalState::Rejected;
        rejected.decided_at = Some(now);
        rejected.decided_by = Some(operator);
        let result = to_object(&MemberRejectResult {
            proposal: self.decoded(&swarm, "proposal", proposal_wire(&rejected))?,
        })?;
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        write.audit.push(audit(
            "member.reject",
            format!(
                "proposal {} member {} by {operator}",
                rejected.proposal_id, rejected.member_id
            ),
        ));
        write.proposals.push(rejected);
        write.operation = Some(self.operation(key, digest, &result)?);
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ member.terminate

    pub(crate) fn member_terminate(
        &mut self,
        caller: &Caller,
        p: MemberTerminateParams,
    ) -> Outcome {
        self.once_more(|s| s.terminate_once(caller, &p))
    }

    /// Runs `request`, and once more when the store refused its write because what it rests on
    /// changed after its checks (`principal revoke` in another process). The second run answers
    /// for the state that it finds, so a caller sees `conflict` for its own stale revision only,
    /// and is asked to try again when that happens twice. A refused write stores nothing.
    pub(crate) fn once_more(&mut self, mut request: impl FnMut(&mut Self) -> Outcome) -> Outcome {
        let first = request(self);
        if !matches!(&first, Err(e) if e.is_lost_race()) {
            return first;
        }
        match request(self) {
            Err(e) if e.is_lost_race() => Err(self.busy()),
            other => other,
        }
    }

    fn terminate_once(&mut self, caller: &Caller, p: &MemberTerminateParams) -> Outcome {
        let swarm = p.swarm_id.0;
        let scope = p.scope.0;
        // The operator's scopes only remove power; `one` is a driver's call.
        if scope == TerminateScope::One {
            self.in_scope(caller, &swarm)?;
        } else {
            self.in_scope_to_end(caller, &swarm)?;
        }
        // Role per scope (the authority gate checks it first as well).
        if (scope == TerminateScope::One) != caller.driver_id().is_some() {
            return Err(KernelError::Forbidden);
        }
        let key = Self::op_key(caller, Method::MemberTerminate, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        // 1. The actor is current.
        let actor = match (scope, &p.actor) {
            (TerminateScope::One, Some(r)) => Some(self.attest_live(caller, &swarm, r, &members)?),
            (TerminateScope::One, None) => return Err(invalid("scope one requires actor")),
            _ => None,
        };
        let targets: Vec<(MemberId, TerminationReason)> = match scope {
            TerminateScope::StopAll => members
                .effective()
                .all_lineage_deepest_first()
                .into_iter()
                .map(|id| (id, TerminationReason::StopAll))
                .collect(),
            TerminateScope::One | TerminateScope::Remove => {
                let target = p
                    .target_member_id
                    .as_ref()
                    .ok_or_else(|| invalid("target_member_id is required"))?
                    .0
                    .clone();
                // 2. A non-terminated lineage member other than the actor's own.
                if members.policy.member(&target).is_some() {
                    return Err(refused(Reason::ConfiguredTarget));
                }
                if !members.entries.contains_key(&target) {
                    return Err(not_found());
                }
                if actor.as_ref() == Some(&target) {
                    return Err(refused(Reason::SelfTarget));
                }
                // 3. The actor is the Orchestrator or a granted ancestor.
                if let Some(actor) = &actor {
                    let live = self.live(&swarm)?;
                    check(authorize(
                        &members.effective(),
                        &live,
                        actor,
                        Action::MemberTerminate { target: &target },
                    ))?;
                    self.rely_on(&live, actor);
                }
                let mut out: Vec<(MemberId, TerminationReason)> = members
                    .effective()
                    .descendants(&target)
                    .into_iter()
                    .map(|id| (id, TerminationReason::AncestorTerminated))
                    .collect();
                out.push((target, scope.reason()));
                out
            }
        };
        // 4. One transaction.
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let by = Self::who(caller);
        let settled =
            self.settle_terminations(&mut write, &members, &targets, scope.origin(), &by, now)?;
        // They say what happened, so they wait for the commit.
        let mut notes: Vec<String> = Vec::new();
        let mut policy_revision = self.store.policy(&swarm)?.map_or(0, |r| r.revision);
        if scope == TerminateScope::StopAll {
            // Whoever asked before the stop asks again (SPEC §14.6). An approval that is on its
            // way must not bring in a member after it.
            let closed: BTreeSet<ProposalId> =
                write.proposals.iter().map(|p| p.proposal_id).collect();
            for proposal in self.store.pending_proposals(&swarm)? {
                if proposal.state == ProposalState::Pending
                    && !closed.contains(&proposal.proposal_id)
                {
                    Self::supersede_stopped(&mut write, proposal);
                }
            }
            match self.stop_all_policy(&swarm, now)? {
                StopAllPolicy::Absent => {}
                StopAllPolicy::Replaced(policy) => {
                    policy_revision = policy.revision;
                    write.policy = Some(policy);
                    write.keep_policy_committer = true;
                }
                StopAllPolicy::Damaged => {
                    write.audit.push(audit(
                        "policy.kept",
                        format!("revision {policy_revision}, it does not match its digest"),
                    ));
                    notes.push(format!(
                        "swarm {swarm}: every generated member ended, but the policy does not \
                         match its digest and was left as it is; repeat the call with a new \
                         operation_id after the repair, which turns auto_approve off"
                    ));
                }
            }
        }
        let result = to_object(&MemberTerminateResult {
            terminated: settled.terminated,
            intents: settled.intents.iter().map(|i| Str(*i)).collect(),
            lineage_revision: uint(write.lineage_revision)?,
            policy_revision: uint(policy_revision)?,
            unarchived_members: settled.unarchived.iter().cloned().map(Str).collect(),
        })?;
        if !settled.unarchived.is_empty() {
            write.audit.push(audit(
                "member.unarchived",
                format!("members {}", names(&settled.unarchived)),
            ));
            notes.push(format!(
                "swarm {swarm}: {} terminated with a damaged or missing session row; no archive intent \
                 could be issued, so a native session may still run",
                names(&settled.unarchived)
            ));
        }
        write.audit.push(audit(
            "member.terminate",
            format!(
                "scope {scope} target {} terminated {} by {by} auth_method {} \
                 lineage_revision {} policy_revision {policy_revision}",
                p.target_member_id
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), |t| t.0.to_string()),
                targets.len(),
                self.auth.map_or("-", |a| a.method.as_str()),
                write.lineage_revision
            ),
        ));
        let result = self.store_result(caller, key, digest, &mut write, result)?;
        let deliveries = write.deliveries.clone();
        self.commit_lifecycle_write(write)?;
        self.notes.append(&mut notes);
        let events = self.committed_events(&deliveries);
        Ok((result, events))
    }

    /// Settles, inside `write`, the open deliveries to and from the members that `ended`
    /// names (SPEC §14.6 "Deliveries of a terminated member"): `queued` → `expired` (`uncertain`
    /// with an unknown outcome), `dispatching` → `uncertain`. What stays or becomes
    /// `uncertain` and was sent by one of them is stranded. Returns how many of each member
    /// were `queued` or `dispatching`.
    pub(super) fn settle_ended_deliveries(
        &self,
        write: &mut LifecycleWrite,
        ended: &dyn Fn(&MemberId) -> bool,
        past_damage: bool,
    ) -> Result<BTreeMap<MemberId, (u64, u64)>, KernelError> {
        let mut counts: BTreeMap<MemberId, (u64, u64)> = BTreeMap::new();
        // One delivery can join two ended members that are settled one after the other.
        let settled: BTreeSet<DeliveryId> =
            write.deliveries.iter().map(|w| w.delivery_id).collect();
        let open = [
            DeliveryState::Queued,
            DeliveryState::Dispatching,
            DeliveryState::Uncertain,
        ];
        let open = self.store.deliveries_in(&write.swarm, &open)?;
        for d in &open {
            if d.status.state == DeliveryState::Uncertain
                || settled.contains(&d.delivery_id)
                || !(ended(&d.sender) || ended(&d.recipient))
            {
                continue;
            }
            let note = audit(
                "delivery.member_terminated",
                format!("{} reason member_terminated", d.delivery_id),
            );
            let Some(w) = self.plan_loss(d, LossReason::MemberTerminated, note, past_damage)?
            else {
                continue;
            };
            for member in [&d.sender, &d.recipient] {
                if ended(member) {
                    let c = counts.entry(member.clone()).or_default();
                    if d.status.state == DeliveryState::Queued {
                        c.0 = c.0.saturating_add(1);
                    } else {
                        c.1 = c.1.saturating_add(1);
                    }
                }
            }
            write.deliveries.push(w);
        }
        self.strand_sent_by(write, &open, ended)?;
        Ok(counts)
    }

    /// Whether the Swarm holds an open session whose row does not say readably whose it is.
    /// It may be the one of a member that has no other (Lead #733). Nothing native exists
    /// behind a pull-only one. `known` keeps the answer for the other members of a request.
    fn unnamed(&self, swarm: &SwarmId, known: &mut Option<bool>) -> Result<bool, KernelError> {
        if let Some(found) = *known {
            return Ok(found);
        }
        let rows = self.store.damaged_sessions(swarm, SessionsOf::Nobody)?;
        let found = rows
            .iter()
            .any(|s| !matches!(s.owner, Some(SessionOwner::Operator(_))));
        *known = Some(found);
        Ok(found)
    }

    /// Refuses the end of `id`, which has no open session, while the row of one may be its
    /// own. `known` keeps what the table says for the other members of a request.
    fn not_lost(
        &self,
        swarm: &SwarmId,
        id: &MemberId,
        known: &mut Option<LostRows>,
    ) -> Result<(), KernelError> {
        // With an epoch that cannot be read, the open one is not the latest of the member: an
        // older one that has ended is.
        let own = self.store.damaged_sessions(swarm, SessionsOf::Member(id))?;
        if !own.is_empty() {
            return Err(self.damaged(swarm, "session"));
        }
        let rows = self.lost_rows(swarm, known)?;
        if rows.of_nobody {
            return Err(self.damaged(swarm, "session"));
        }
        // Nothing says that the row is of this Swarm, so it marks none.
        if rows.without_swarm.contains_key(id) {
            return Err(self.damaged_unnamed("session"));
        }
        Ok(())
    }

    /// Whether an open session row names `id` and no Swarm, and something native may be behind
    /// it. The member ends all the same, so the Swarm is marked, also for a pull-only one: no
    /// policy may take the name over before the repair.
    fn without_swarm(
        &self,
        swarm: &SwarmId,
        id: &MemberId,
        known: &mut Option<LostRows>,
    ) -> Result<bool, KernelError> {
        let Some(native) = self.lost_rows(swarm, known)?.without_swarm.get(id).copied() else {
            return Ok(false);
        };
        // Only the mark: this request goes on.
        let _ = self.damaged(swarm, "session");
        Ok(native)
    }

    fn lost_rows<'a>(
        &self,
        swarm: &SwarmId,
        known: &'a mut Option<LostRows>,
    ) -> Result<&'a LostRows, KernelError> {
        if known.is_none() {
            let of_nobody = self.store.damaged_sessions(swarm, SessionsOf::Nobody)?;
            *known = Some(LostRows {
                of_nobody: !of_nobody.is_empty(),
                without_swarm: self.store.sessions_without_swarm()?,
            });
        }
        known.as_ref().ok_or(KernelError::Internal)
    }

    /// Whether the `active` member `m`, which ends now, had a session that no row names any
    /// more, ended or not. An `active` generation was bound, by the write that made it
    /// `active`, and no session is ever deleted. So the Swarm is marked, and the row stays as
    /// it is: nothing says which one it was (Lead #727).
    fn lost_session(&self, swarm: &SwarmId, m: &LineageMember) -> Result<bool, KernelError> {
        let Some(bound) = m.activated_epoch else {
            return Ok(false);
        };
        match self.store.latest_session(swarm, &m.member_id) {
            Ok(Some(s)) if s.epoch.get() >= bound => return Ok(false),
            Ok(_) | Err(swarm_kernel_core::traits::StoreError::Corrupt(_)) => {}
            Err(e) => return Err(e.into()),
        }
        // Only the mark: this request goes on.
        let _ = self.damaged(swarm, "session");
        Ok(true)
    }

    /// Terminates `targets` (deepest first) inside `write` (SPEC §14.6 rule 4,
    /// §14.7 revocation): lineage records, deliveries in both directions, open
    /// intents, archive intents for current sessions and the proposals of
    /// terminated parents. A pending `create` of a member that ends as `never_bound` is
    /// `failed` / `expired` instead of `cancelled` / `superseded`.
    pub(super) fn settle_terminations(
        &mut self,
        write: &mut LifecycleWrite,
        members: &Members,
        targets: &[(MemberId, TerminationReason)],
        origin: IntentOrigin,
        by: &str,
        now: WallMs,
    ) -> Result<Settled, KernelError> {
        let mut settled = Settled::default();
        if targets.is_empty() {
            return Ok(settled);
        }
        let swarm = write.swarm;
        write.raise_lineage()?;
        let set: BTreeSet<&MemberId> = targets.iter().map(|(id, _)| id).collect();
        // An operator's `remove` or Stop All goes on past a session that it cannot read
        // (SPEC §15.11).
        let past_damage = matches!(origin, IntentOrigin::Remove | IntentOrigin::StopAll);
        let counts = self.settle_ended_deliveries(write, &|m| set.contains(m), past_damage)?;
        // The targets' current sessions only, one point read each (P3-10b3).
        let ids = targets.iter().map(|(id, _)| id);
        let sessions: Vec<SessionRecord> = if past_damage {
            self.readable_sessions_of(&swarm, ids)?
        } else {
            self.current_sessions_of(&swarm, ids)?
        }
        .into_values()
        .collect();
        let intents = self.store.open_intents(&swarm)?;
        let mut seq = next_seq(self.store.intent_max_seq(&swarm)?)?;
        let mut unnamed = None;
        let mut lost = None;
        let mut over = Vec::new();
        for (id, reason) in targets {
            let m = members.latest.get(id).ok_or(KernelError::Internal)?;
            let mut ended = m.clone();
            ended.state = LineageState::Terminated;
            ended.terminated_at = Some(now);
            ended.terminated_reason = Some(*reason);
            ended.terminated_by = Some(by.to_owned());
            // Open intents of this generation.
            let mine = intents.iter().filter(|i| {
                i.is_open() && i.member.as_ref() == Some(id) && i.generation == Some(m.generation)
            });
            for i in mine {
                // An archive or a cleanup is still wanted: it ends a native session that
                // the termination leaves without another owner.
                if !i.kind.completes_by_bind() {
                    continue;
                }
                let expired = *reason == TerminationReason::NeverBound
                    && i.state == IntentState::Pending
                    && i.kind == IntentKind::Create;
                let reason = if expired {
                    SettlementReason::Expired
                } else {
                    SettlementReason::Superseded
                };
                if let Some(id) = self.end_with_cleanup(write, i, reason, origin, &mut seq)? {
                    settled.intents.push(id);
                    continue;
                }
                let state = if expired {
                    IntentState::Failed
                } else {
                    IntentState::Cancelled
                };
                write
                    .intents
                    .push(upsert(settle(i, state, Some(reason), now), i));
            }
            // End the generation's current session in this write (Lead #224 B2): its
            // bound deliveries strand here, and no later member with this ID inherits
            // it. Its binding stays readable, so the archive below still goes to the
            // owner. Then archive it, unless an archive of it is already open. The
            // current session of an active generation is its own, so an epoch that it does
            // not cover is damage, and the session ends all the same. An admitted generation
            // never bound: what is found under its name is the session of an earlier holder,
            // which the native host may have had since a hand-back (SPEC §14.9).
            let own = |s: &&SessionRecord| {
                s.member == *id && (members.owns(s) || m.state == LineageState::Active)
            };
            if let Some(session) = sessions.iter().find(own) {
                self.end_session(write, session, SessionEndReason::Terminated, None, &mut seq)?;
                let pin = pin(session);
                // Nothing native exists behind a pull-only session (§15.4).
                if session.owner.driver().is_some() && !archiving(write, &intents, pin) {
                    let generation = Some(m.generation);
                    let archive =
                        self.archive_of(session, generation, origin, bump(&mut seq)?, now)?;
                    settled.intents.push(archive.intent_id);
                    write.intents.push(IntentUpsert {
                        intent: archive,
                        expected: None,
                    });
                }
            }
            // Any other end refuses past a lost session: after a repair it would have its power
            // back when a policy has taken the name over (SPEC §15.11, Lead #814).
            if !past_damage && m.state == LineageState::Active && !sessions.iter().any(|s| own(&s))
            {
                if self.lost_session(&swarm, m)? {
                    return Err(self.already_met());
                }
                self.not_lost(&swarm, id, &mut lost)?;
            }
            // An `admitted` generation never bound, so a damaged session under its name is that
            // of an earlier holder too: it stays, and nobody is told to end it.
            if past_damage && m.state == LineageState::Active {
                write.sessionless.push(id.clone());
                let before = write.damaged_ends.len();
                let mut found = self
                    .store
                    .damaged_sessions(&swarm, SessionsOf::Member(id))?;
                // One that reads as older than the activation is that of an earlier holder
                // (Lead #750). The epochs of a name have no gaps.
                found.retain(|s| {
                    s.epoch
                        .zip(m.activated_epoch)
                        .is_none_or(|(epoch, bound)| epoch.get() >= bound)
                });
                Self::add_damaged(write, found, SessionEndReason::Terminated);
                // Nothing native exists behind a pull-only session. An owner that cannot be
                // read may be a driver.
                let native = write.damaged_ends.iter().skip(before).any(|e| {
                    let s = &e.session;
                    let pin = s
                        .session_id
                        .zip(s.epoch)
                        .map(|(session_id, epoch)| SessionPin {
                            session_id,
                            epoch: epoch.get(),
                        });
                    !matches!(s.owner, Some(SessionOwner::Operator(_)))
                        && !pin.is_some_and(|p| archiving(write, &intents, p))
                });
                let none = write.damaged_ends.len() == before && !sessions.iter().any(|s| own(&s));
                if native
                    || none
                        && (self.lost_session(&swarm, m)?
                            || self.unnamed(&swarm, &mut unnamed)?
                            || self.without_swarm(&swarm, id, &mut lost)?)
                {
                    settled.unarchived.push(id.clone());
                }
            }
            let (expired, uncertain) = counts.get(id).copied().unwrap_or_default();
            write.audit.push(audit(
                "member.terminated",
                format!(
                    "member {id} generation {} reason {reason} by {by} deliveries from_queued {expired} from_dispatching {uncertain}",
                    m.generation
                ),
            ));
            settled.terminated.push(TerminatedWire {
                member_id: Str(id.clone()),
                generation: self.decoded(
                    &swarm,
                    "lineage member",
                    stored_positive(m.generation),
                )?,
                reason: Str(*reason),
            });
            write.lineage.push(ended);
            over.push(id);
        }
        (write.availability).extend(self.availability_ends(
            &swarm,
            over,
            AvailableCause::Terminated,
        )?);
        // Proposals of terminated parents.
        for proposal in self.store.pending_proposals(&swarm)? {
            if proposal.state == ProposalState::Pending && set.contains(&proposal.parent) {
                Self::supersede_proposal(write, proposal);
            }
        }
        Ok(settled)
    }

    /// Closes the pending `proposal`, whose parent has ended (SPEC §14.6).
    pub(super) fn supersede_proposal(write: &mut LifecycleWrite, proposal: Proposal) {
        let why = format!("parent {} terminated", proposal.parent);
        Self::supersede(write, proposal, &why);
    }

    /// Closes the pending `proposal`, which was made before a Stop All (SPEC §14.6).
    pub(super) fn supersede_stopped(write: &mut LifecycleWrite, proposal: Proposal) {
        let why = format!("member {} stop_all", proposal.member_id);
        Self::supersede(write, proposal, &why);
    }

    fn supersede(write: &mut LifecycleWrite, proposal: Proposal, why: &str) {
        let mut closed = proposal;
        closed.state = ProposalState::Superseded;
        closed.decided_at = Some(write.at);
        write.audit.push(audit(
            "member.proposal_superseded",
            format!("proposal {} {why}", closed.proposal_id),
        ));
        write.proposals.push(closed);
    }

    /// `stop_all`: the current policy with `spawn_policy.auto_approve: false` as the
    /// next revision (SPEC §14.6); `out_of_policy` stays. It is a new revision also when nothing
    /// changes, so that a `policy.commit` from before the stop does not turn spawning on after
    /// it. The plugin's definition digest is carried over unchanged. A policy that is not the
    /// one of its digest gets no new revision.
    fn stop_all_policy(&self, swarm: &SwarmId, now: WallMs) -> Result<StopAllPolicy, KernelError> {
        let Some(current) = self.store.policy(swarm)? else {
            return Ok(StopAllPolicy::Absent);
        };
        // A new revision of it would get a digest of its own, and the damage would hold.
        if policy_digest(&current.policy) != current.policy_digest {
            let _ = self.damaged(swarm, "policy");
            return Ok(StopAllPolicy::Damaged);
        }
        let mut wire: PolicyWire =
            self.decoded(swarm, "policy", serde_json::from_slice(&current.policy))?;
        let on = wire.spawn_policy.as_mut().filter(|s| s.auto_approve);
        let (policy_digest, policy) = match on {
            Some(spawn) => {
                spawn.auto_approve = false;
                let digest = wire.digest().map_err(internal)?;
                let canonical = serde_json::to_vec(&serde_json::to_value(&wire).map_err(internal)?)
                    .map_err(internal)?;
                (digest.as_str().to_owned(), canonical)
            }
            None => (current.policy_digest, current.policy),
        };
        Ok(StopAllPolicy::Replaced(PolicyRecord {
            swarm: *swarm,
            revision: current
                .revision
                .checked_add(1)
                .ok_or(KernelError::Internal)?,
            digest: current.digest,
            policy_digest,
            policy,
            committed_at: now,
        }))
    }

    // ------------------------------------------------------------ policy.commit

    /// A policy that refuses out-of-policy spawns leaves no proposal pending (SPEC
    /// §14.6): the rest, at most [`MAX_PENDING_PROPOSALS`], become `superseded`.
    fn close_refused_proposals(
        &self,
        write: &mut LifecycleWrite,
        next: &Policy,
    ) -> Result<(), KernelError> {
        if !refuses_proposals(next) {
            return Ok(());
        }
        // Those of terminated parents are already closed in this write.
        let closed: BTreeSet<ProposalId> = write.proposals.iter().map(|p| p.proposal_id).collect();
        for mut proposal in self.store.pending_proposals(&write.swarm)? {
            if proposal.state != ProposalState::Pending || closed.contains(&proposal.proposal_id) {
                continue;
            }
            proposal.state = ProposalState::Superseded;
            proposal.decided_at = Some(write.at);
            write.audit.push(audit(
                "member.proposal_superseded",
                format!(
                    "proposal {} member {} out_of_policy refuse",
                    proposal.proposal_id, proposal.member_id
                ),
            ));
            write.proposals.push(proposal);
        }
        Ok(())
    }

    /// The lineage rules of `policy.commit` on a `kernel` Swarm (SPEC §14.5, design
    /// §4.4): no generated members in the policy, and the non-terminated lineage
    /// descendants of removed configured members are terminated (`parent_removed`)
    /// in the commit's transaction. The open deliveries of a removed member are settled
    /// there too, as after a termination. Returns the write to commit with the policy, or
    /// `None` on other Swarms.
    pub(crate) fn kernel_policy_commit(
        &mut self,
        record: &AuthorityRecord,
        next: &Policy,
        p: &swarm_kernel_proto::wire::PolicyCommitParams,
        caller: &Caller,
    ) -> Result<Option<super::intents::KernelCommit>, KernelError> {
        let swarm = &record.swarm;
        if !record.is_kernel() {
            // The plan exists only on `kernel` Swarms (§14.8).
            if p.has_plan_fields() {
                return Err(invalid("plan is refused on a native Swarm"));
            }
            return Ok(None);
        }
        let by = &Self::who(caller);
        if next.has_generated_members() {
            return Err(refused(Reason::GeneratedMemberInPolicy));
        }
        let now = self.now();
        let mut write = LifecycleWrite::new(*swarm, now, record.lineage_revision);
        let members = self.members(swarm)?;
        if let Some(members) = &members {
            self.removed_are_known(swarm, members, next)?;
            let removed = members.policy.members().map(|m| &m.id);
            write.availability.extend(self.availability_ends(
                swarm,
                removed.filter(|id| next.member(id).is_none()),
                AvailableCause::Removed,
            )?);
            // A lineage member whose ID the new policy adopts stays in the lineage
            // until terminated; it is shadowed by the policy member (§14.3). It ends
            // with that policy member (`end_adopted_generations`).
            let targets: Vec<(MemberId, TerminationReason)> = below_removed(members, next)
                .into_iter()
                .map(|id| (id, TerminationReason::ParentRemoved))
                .collect();
            self.settle_terminations(
                &mut write,
                members,
                &targets,
                IntentOrigin::ParentRemoved,
                by,
                now,
            )?;
            // A later member with the ID of a removed one gets nothing that was sent to
            // it or by it (SPEC §15.4 "Removal and termination").
            let removed = removed_by(members, next);
            if !removed.is_empty() {
                self.settle_removed_deliveries(&mut write, &removed)?;
                self.end_adopted_generations(&mut write, &removed, by)?;
            }
        }
        self.close_refused_proposals(&mut write, next)?;
        self.apply_plan(&mut write, members.as_ref(), next, p.into())?;
        if let Some(members) = &members {
            self.end_removed_sessions(&mut write, &removed_by(members, next))?;
        }
        let deliveries = write.deliveries.clone();
        let intents = super::intents::member_intents(&write);
        Ok(Some(super::intents::KernelCommit {
            write,
            deliveries,
            intents,
        }))
    }

    /// The live generation that the policy member `member` had before the policy adopted it.
    pub(crate) fn adopted(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<LineageMember>, KernelError> {
        Ok(self
            .latest_lineage(swarm, member)?
            .filter(|m| !m.is_terminated()))
    }

    /// Whether an agent may not give `member` to somebody new: a used ID names the same
    /// member for good (SPEC §14.3).
    fn is_used(&self, swarm: &SwarmId, member: &MemberId) -> Result<bool, KernelError> {
        Ok(self.used_among(swarm, &[member])?.contains(&true))
    }

    /// Which of `members` are used IDs of `swarm` (SPEC §14.3). An ID whose record is lost, or
    /// may be the one of a damaged record, is damage of the Swarm: the request is refused, and
    /// nothing writes the record again.
    pub(crate) fn used_among(
        &self,
        swarm: &SwarmId,
        members: &[&MemberId],
    ) -> Result<Vec<bool>, KernelError> {
        const KIND: &str = "used member ID";
        let used = self.store.used_ids(swarm, members)?;
        (used.into_iter())
            .map(|used| match used {
                UsedId::Yes => Ok(true),
                UsedId::No => Ok(false),
                UsedId::Lost | UsedId::Unreadable => Err(self.damaged(swarm, KIND)),
                UsedId::WithoutSwarm => Err(self.damaged_unnamed(KIND)),
            })
            .collect()
    }

    /// Refuses a policy that gives a used member ID again, to a member that comes back or to a
    /// live generated one that it adopts, while an unsettled row is damaged: what the row
    /// hides could take effect for that member after the repair. The checks are those of a
    /// start, so the commit is refused exactly when a start would not serve the Swarm for one
    /// of these rows (SPEC §15.11).
    pub(super) fn given_again(
        &mut self,
        swarm: &SwarmId,
        next: &Policy,
    ) -> Result<(), KernelError> {
        let Some(members) = self.members(swarm)? else {
            return Ok(());
        };
        // The members that stay are asked for too: the commit refuses one without a record.
        let ids: Vec<&MemberId> = next.members().map(|m| &m.id).collect();
        let used = self.used_among(swarm, &ids)?;
        let mut new = ids
            .iter()
            .zip(used)
            .filter(|(m, _)| members.policy.member(m).is_none());
        if new.all(|(_, used)| !used) {
            return Ok(());
        }
        self.open_rows_are_sound(swarm)?;
        for p in self.store.pending_proposals(swarm)? {
            self.check_proposal(&p)?;
        }
        self.check_messages_of(swarm)
    }

    pub(crate) fn open_rows_are_sound(&self, swarm: &SwarmId) -> Result<(), KernelError> {
        match self.store.open_rows(swarm)? {
            OpenRows::Sound => Ok(()),
            OpenRows::Damaged(kind) => Err(self.damaged(swarm, kind)),
            OpenRows::WithoutSwarm(kind) => Err(self.damaged_unnamed(kind)),
        }
    }

    /// Refuses to remove a configured member for whom no open session is found while the
    /// row of one does not say whose it is: after a repair that session would have its power
    /// back as soon as a policy uses the name again (SPEC §15.11, Lead #797). A pull-only
    /// session counts too, because it is the power that comes back and not an agent.
    fn removed_are_known(
        &self,
        swarm: &SwarmId,
        members: &Members,
        next: &Policy,
    ) -> Result<(), KernelError> {
        let removed = members.policy.members().map(|m| &m.id);
        let mut lost = None;
        for id in removed.filter(|id| next.member(id).is_none()) {
            if self.store.current_session(swarm, id)?.is_none() {
                self.not_lost(swarm, id, &mut lost)?;
            }
        }
        Ok(())
    }

    /// Terminates the live lineage generation of every removed policy member that was
    /// once adopted (SPEC §14.8). Otherwise the generation would no longer be shadowed
    /// after the commit, and the member would be back as `active`. Everything below it
    /// is among the commit's targets already; its deliveries, session and intents end
    /// as those of every removed policy member.
    fn end_adopted_generations(
        &self,
        write: &mut LifecycleWrite,
        removed: &BTreeSet<&MemberId>,
        by: &str,
    ) -> Result<(), KernelError> {
        let reason = TerminationReason::Removed;
        for mut m in self.store.live_lineage(&write.swarm)? {
            if !removed.contains(&m.member_id) {
                continue;
            }
            m.state = LineageState::Terminated;
            m.terminated_at = Some(write.at);
            m.terminated_reason = Some(reason);
            m.terminated_by = Some(by.to_owned());
            write.raise_lineage()?;
            write.audit.push(audit(
                "member.terminated",
                format!(
                    "member {} generation {} reason {reason} by {by} adopted by the policy before",
                    m.member_id, m.generation
                ),
            ));
            write.lineage.push(m);
        }
        Ok(())
    }

    /// The write with what the members lose that `next` removes from a `native` Swarm: the open
    /// deliveries, the current sessions and their credentials, as on a `kernel` one. In a sound
    /// ledger they have none. Without it a member that comes back under the ID would find the
    /// session and the messages of the earlier one as its own (SPEC §15.4). The generated
    /// members below them stay: they are the host's, and the next switch retires them
    /// (SPEC §14.8).
    pub(crate) fn ends_of_removed(
        &mut self,
        record: &AuthorityRecord,
        next: &Policy,
    ) -> Result<LifecycleWrite, KernelError> {
        let swarm = &record.swarm;
        let mut write = LifecycleWrite::new(*swarm, self.now(), record.lineage_revision);
        let Some(members) = self.members(swarm)? else {
            return Ok(write);
        };
        self.removed_are_known(swarm, &members, next)?;
        let removed = removed_by(&members, next);
        self.settle_removed_deliveries(&mut write, &removed)?;
        self.end_removed_sessions(&mut write, &removed)?;
        Ok(write)
    }

    /// Settles, in the commit's write, the open deliveries of the members the new policy
    /// removes ([`Self::settle_ended_deliveries`]).
    fn settle_removed_deliveries(
        &self,
        write: &mut LifecycleWrite,
        removed: &BTreeSet<&MemberId>,
    ) -> Result<(), KernelError> {
        self.settle_ended_deliveries(write, &|m| removed.contains(m), false)?;
        Ok(())
    }

    /// Ends, in the commit's write, the current session of every configured member
    /// the new policy removes (Lead #224 B2), with end reason `terminated`: a later
    /// policy that reuses the member ID starts without a session instead of
    /// inheriting the old epoch. The plan's `archive` of it (§14.8 step 3) stays
    /// open and still routes to the owner through the historical binding.
    fn end_removed_sessions(
        &self,
        write: &mut LifecycleWrite,
        removed: &BTreeSet<&MemberId>,
    ) -> Result<(), KernelError> {
        if removed.is_empty() {
            return Ok(());
        }
        let removed: Vec<MemberId> = removed.iter().map(|id| (*id).clone()).collect();
        let mut seq = self.next_free_seq(write)?;
        for session in self
            .current_sessions_of(&write.swarm, &removed)?
            .into_values()
        {
            let ended = write
                .ended_sessions
                .iter()
                .any(|e| e.session_id == session.session_id);
            if !ended {
                self.end_session(
                    write,
                    &session,
                    SessionEndReason::Terminated,
                    None,
                    &mut seq,
                )?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ reads

    pub(super) fn as_of(
        &self,
        caller: &Caller,
        record: &AuthorityRecord,
        policy_revision: u64,
        now: WallMs,
    ) -> Result<AsOf, KernelError> {
        Ok(caller.shown(AsOf {
            mode_revision: Some(uint(record.ext.mode_revision)?),
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(record.lineage_revision)?,
            placement_revision: uint(record.placement_revision)?,
            driver_epoch: uint(record.driver_epoch)?,
            attach_epoch: self
                .attach_epoch_of(caller, &record.swarm)
                .map(uint)
                .transpose()?,
            read_at_ms: uint(now.0)?,
        }))
    }

    /// `as_of` for a read on any Swarm (SPEC §14.11).
    pub(crate) fn as_of_for(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
        now: WallMs,
    ) -> Result<AsOf, KernelError> {
        let record = self.authority_of(swarm)?;
        let policy_revision = self.store.policy(swarm)?.map_or(0, |r| r.revision);
        self.as_of(caller, &record, policy_revision, now)
    }

    pub(crate) fn lineage_get(&mut self, caller: &Caller, p: LineageGetParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let policy_revision = self.store.policy(&swarm)?.map_or(0, |r| r.revision);
        let members = self.members(&swarm)?;
        let mut out = Vec::new();
        if let Some(members) = &members {
            for id in members.entries.keys() {
                let m = members.latest.get(id).ok_or(KernelError::Internal)?;
                out.push(self.decoded(&swarm, "lineage member", lineage_wire(m))?);
            }
        }
        let result = to_object(&LineageGetResult {
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(record.lineage_revision)?,
            members: out,
            as_of: self.as_of(caller, &record, policy_revision, now)?,
        })?;
        Ok((result, Vec::new()))
    }

    pub(crate) fn member_proposals(
        &mut self,
        caller: &Caller,
        p: MemberProposalsParams,
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        self.kernel_record(&swarm)?;
        let limit = usize::from(p.limit.unwrap_or(MemberProposalsParams::DEFAULT_LIMIT));
        if !(1..=usize::from(MemberProposalsParams::MAX_LIMIT)).contains(&limit) {
            return Err(invalid("limit must be 1-200"));
        }
        let mut unbound = p.clone();
        unbound.cursor = None;
        let tag = cursor::params_tag(
            b"swarm-kernel/member-proposals-cursor/2",
            &caller.principal,
            &unbound,
        )?;
        let start: Option<(u64, String)> = match &p.cursor {
            None => None,
            Some(c) => {
                let position = cursor::decode_position(c, tag)?;
                let (at, id) = position
                    .split_at_checked(8)
                    .ok_or_else(|| invalid("cursor is not valid for these params"))?;
                let at = <[u8; 8]>::try_from(at)
                    .map_err(|_| invalid("cursor is not valid for these params"))?;
                let id = String::from_utf8(id.to_vec())
                    .map_err(|_| invalid("cursor is not valid for these params"))?;
                Some((u64::from_be_bytes(at), id))
            }
        };
        // Newest first; ties by proposal ID, descending. One row past the page shows
        // whether another follows (P3-10b3: the store reads one page, not history).
        let rows: Vec<Proposal> = self.store.proposals_page(
            &swarm,
            p.state.as_ref().map(|s| s.0),
            start.as_ref().map(|(at, id)| (WallMs(*at), id.as_str())),
            limit.saturating_add(1),
        )?;
        let cursor_at = |row: &Proposal| {
            let mut position = row.created_at.0.to_be_bytes().to_vec();
            position.extend_from_slice(row.proposal_id.to_string().as_bytes());
            cursor::encode_position(tag, &position)
        };
        let mut result = MemberProposalsResult {
            proposals: Vec::new(),
            next_cursor: rows.first().map(cursor_at).transpose()?,
        };
        // Fewer proposals than asked when the result would not fit in `max_frame`.
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        let mut last: Option<&Proposal> = None;
        let mut more = false;
        for row in &rows {
            if result.proposals.len() >= limit {
                more = true;
                break;
            }
            let mut wire = self.decoded(&swarm, "proposal", proposal_wire(row))?;
            // It names a native object (SPEC §14.7). The driver that asked chose it, and no
            // other driver has a use for it.
            if caller.operator_id().is_none() {
                wire.replay_key = None;
            }
            if !budget.take(encoded_len(&wire)?) {
                more = true;
                break;
            }
            result.proposals.push(wire);
            last = Some(row);
        }
        result.next_cursor = last.filter(|_| more).map(cursor_at).transpose()?;
        Ok((to_object(&result)?, Vec::new()))
    }

    // ------------------------------------------------------------ driver.intents

    pub(crate) fn driver_intents(&mut self, caller: &Caller, p: DriverIntentsParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        caller.driver_id().ok_or(KernelError::Forbidden)?;
        if !caller.lifecycle {
            return Err(KernelError::Forbidden);
        }
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let epoch = self.check_attached(caller, &record)?;
        let attach_epoch = self
            .attach_epoch_of(caller, &swarm)
            .ok_or(KernelError::Internal)?;
        let max = p.max.map_or(DEFAULT_INTENT_BATCH, usize::from);
        if !(1..=MAX_INTENT_BATCH).contains(&max) {
            return Err(invalid("max must be 1-64"));
        }
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        let mut leased: Vec<IntentWire> = Vec::new();
        let intents = self.store.open_intents(&swarm)?;
        let mut ready = self.readiness(&record, &intents, now)?;
        let mut known = KnownSeen::new();
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let mut in_use: Option<Vec<(BoundSession, DriverBinding)>> = None;
        let mut used = RESPONSE_OVERHEAD;
        let mut ids = Vec::new();
        for i in &intents {
            if leased.len() >= max {
                break;
            }
            if !caller.sees(i) || !self.is_ready(&mut ready, &driver, i)? {
                continue;
            }
            // An `archive` never ends what a current session uses (SPEC §14.7). Here the
            // sessions of every Swarm count: a native object can be bound in several.
            if i.kind == IntentKind::Archive {
                let sessions = match &in_use {
                    Some(known) => known,
                    None => in_use.insert(self.in_use_by(&driver)?),
                };
                let binding = self.archived(&swarm, i)?;
                let named = i.expected_session.map(|s| s.session_id);
                let other = |(s, b): &&(BoundSession, DriverBinding)| {
                    Some(s.session) != named && Some(b) == binding.as_ref()
                };
                if let Some((user, _)) = sessions.iter().find(other) {
                    // The audit of a Swarm names nothing of another one.
                    let by = match user.swarm {
                        Some(s) if s == swarm => format!("session {}", user.session),
                        Some(_) => "in another swarm".to_owned(),
                        None => "another session".to_owned(),
                    };
                    write.found.push(audit(
                        "intent.superseded",
                        format!(
                            "intent {} kind {} reason binding_in_use {by}",
                            i.intent_id, i.kind
                        ),
                    ));
                    let superseded = Some(SettlementReason::Superseded);
                    write.intents.push(upsert(
                        settle(i, IntentState::Cancelled, superseded, now),
                        i,
                    ));
                    continue;
                }
            }
            let mut next = i.clone();
            next.state = IntentState::Dispatching;
            // The lease may run it: it is pinned to this effect domain (§15.8). A
            // pinned intent's domain is the same one.
            next.pin = caller.driver_id().map(|principal| EffectDomain {
                principal,
                kind: intent_kind(i),
            });
            next.lease_epoch = i.lease_epoch.checked_add(1).ok_or(KernelError::Internal)?;
            next.lease = Some(IntentLease {
                driver_epoch: epoch,
                idempotent: caller.idempotent_lifecycle,
                principal: caller.driver_id().ok_or(KernelError::Internal)?,
                attach_epoch,
            });
            let wire = self.intent_shown(caller, &next, &mut known)?;
            let size = serde_json::to_vec(&wire)
                .map_err(internal)?
                .len()
                .saturating_add(1);
            if !leased.is_empty() && used.saturating_add(size) > self.config.max_frame {
                break;
            }
            used = used.saturating_add(size);
            if let Some(member) = &i.member {
                ready.busy.insert(member.clone());
            }
            ids.push(i.intent_id.to_string());
            leased.push(wire);
            write.intents.push(IntentUpsert {
                intent: next,
                expected: Some((i.state, i.lease_epoch)),
            });
        }
        if !write.intents.is_empty() {
            if !ids.is_empty() {
                write.audit.push(audit(
                    "intent.leased",
                    format!("attach_epoch {attach_epoch} intents {}", ids.join(",")),
                ));
            }
            let timers: Vec<(IntentId, u64)> = write
                .intents
                .iter()
                .filter(|u| u.intent.state == IntentState::Dispatching)
                .map(|u| (u.intent.intent_id, u.intent.lease_epoch))
                .collect();
            self.store.commit_lifecycle(write)?;
            // Lease TTL as §8: a lease that ends without a report lapses.
            let deadline = swarm_kernel_core::traits::MonoMs(
                self.mono().0.saturating_add(self.config.lease_ttl_ms),
            );
            for (id, lease_epoch) in timers {
                let timer = Timer {
                    epoch: lease_epoch,
                    ends: deadline,
                    swarm,
                };
                self.intent_leases.insert(id, timer);
            }
            self.committed()?;
        }
        Ok((
            to_object(&DriverIntentsResult { intents: leased })?,
            Vec::new(),
        ))
    }

    /// What [`Self::is_ready`] needs to know about all open intents of a Swarm.
    fn readiness(
        &self,
        record: &AuthorityRecord,
        intents: &[Intent],
        now: WallMs,
    ) -> Result<Readiness, KernelError> {
        let running = intents
            .iter()
            .filter(|i| i.state == IntentState::Dispatching);
        Ok(Readiness {
            now,
            frozen: self.drain_manifest(record)?,
            open: intents.iter().map(|i| i.intent_id).collect(),
            done: BTreeMap::new(),
            busy: running.filter_map(|i| i.member.clone()).collect(),
        })
    }

    /// Whether `driver` may lease the open intent `i` now: `pending`, all it depends on is
    /// done, no other intent of its member runs, and it goes to this driver.
    fn is_ready(
        &self,
        r: &mut Readiness,
        driver: &DriverId,
        i: &Intent,
    ) -> Result<bool, KernelError> {
        if i.state != IntentState::Pending || r.now.0 >= i.expires_at.0 {
            return Ok(false);
        }
        let frozen_out = |f: &BTreeSet<String>| !f.contains(&i.intent_id.to_string());
        if r.frozen.as_ref().is_some_and(frozen_out) {
            return Ok(false);
        }
        for d in &i.depends_on {
            let is_done = if r.open.contains(d) {
                false
            } else if let Some(known) = r.done.get(d) {
                *known
            } else {
                let known = self
                    .store
                    .intent(d)?
                    .is_some_and(|x| x.swarm == i.swarm && x.state == IntentState::Done);
                r.done.insert(*d, known);
                known
            };
            if !is_done {
                return Ok(false);
            }
        }
        if i.member.as_ref().is_some_and(|m| r.busy.contains(m)) {
            return Ok(false);
        }
        // Kind, owner and pin routing (SPEC §15.8).
        self.may_lease_intent(driver, i)
    }

    /// Whether `driver` could lease an intent of the kernel in `swarm` now.
    pub(crate) fn has_kernel_work(
        &self,
        driver: &DriverId,
        swarm: &SwarmId,
    ) -> Result<bool, KernelError> {
        let record = self.authority_of(swarm)?;
        let intents = self.store.open_intents(swarm)?;
        let mut ready = self.readiness(&record, &intents, self.wall_now())?;
        for i in intents.iter().filter(|i| !i.is_extension()) {
            if self.is_ready(&mut ready, driver, i)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The current sessions of `driver` in every Swarm, with what each is bound to.
    fn in_use_by(
        &self,
        driver: &DriverId,
    ) -> Result<Vec<(BoundSession, DriverBinding)>, KernelError> {
        let rows = self.store.bindings_of(driver)?.into_iter();
        // One that cannot be read says nothing, as in the store.
        Ok(rows
            .filter_map(|s| {
                let binding = serde_json::from_slice(&s.binding).ok()?;
                Some((s, binding))
            })
            .collect())
    }

    /// The native object that the `archive` `i` is to end.
    fn archived(&self, swarm: &SwarmId, i: &Intent) -> Result<Option<DriverBinding>, KernelError> {
        i.binding
            .as_ref()
            .map(|b| {
                self.decoded(
                    swarm,
                    "intent",
                    serde_json::from_slice(b).map_err(unreadable),
                )
            })
            .transpose()
    }

    /// Cancels in `write`, which binds a session of `driver` to `binding`, every `pending`
    /// `archive` that would end that native object (SPEC §14.7), whichever member it names.
    fn supersede_archives(
        &self,
        write: &mut LifecycleWrite,
        driver: DriverId,
        binding: &DriverBinding,
    ) -> Result<(), KernelError> {
        let swarm = write.swarm;
        for i in &self.store.open_intents(&swarm)? {
            let settled = write.intents.iter();
            if i.kind != IntentKind::Archive
                || i.state != IntentState::Pending
                || settled.clone().any(|u| u.intent.intent_id == i.intent_id)
                || self.archived(&swarm, i)?.as_ref() != Some(binding)
            {
                continue;
            }
            // A `(kind, handle)` names an object within its owner's domain.
            let Some(named) = i.expected_session else {
                continue;
            };
            let session = self.store.session(&named.session_id)?;
            if !session.is_some_and(|s| s.swarm == swarm && s.owner.is_driver(driver)) {
                continue;
            }
            let superseded = Some(SettlementReason::Superseded);
            write.intents.push(upsert(
                settle(i, IntentState::Cancelled, superseded, write.at),
                i,
            ));
            write.audit.push(audit(
                "intent.superseded",
                format!(
                    "intent {} kind {} session {} reason bound_again",
                    i.intent_id, i.kind, named.session_id
                ),
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------ session.bind

    /// `session.bind` on a `kernel` Swarm (SPEC §14.3): completes the named
    /// `dispatching` `create`, `reset` or `rebind` intent leased at the current
    /// `driver_epoch`, activates an `admitted` lineage member, raises
    /// `lineage_revision`, and records the new epoch, in one transaction.
    pub(crate) fn kernel_session_bind(
        &mut self,
        caller: &Caller,
        p: &SessionBindParams,
        record: AuthorityRecord,
        key: swarm_kernel_core::traits::OperationKey,
        digest: [u8; 32],
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        // The caller's attachment must declare the binding's kind (SPEC §15.4).
        if !self
            .attachments
            .get(&swarm, &driver)
            .is_some_and(|a| a.kinds.contains(&p.binding.kind.0))
        {
            return Err(refused(Reason::BindingKindUndeclared));
        }
        let intent_id = p
            .intent_id
            .as_ref()
            .ok_or_else(|| refused(Reason::IntentRequired))?
            .0;
        let now = self.now();
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let member = p.member_id.0.clone();
        // A policy member, with the live generation it had before the policy adopted it, or a
        // non-terminated lineage member.
        let configured = members.policy.member(&member).is_some();
        let lineage = if configured {
            self.adopted(&swarm, &member)?
        } else {
            Some(
                members
                    .latest
                    .get(&member)
                    .filter(|m| !m.is_terminated())
                    .ok_or_else(not_found)?
                    .clone(),
            )
        };
        // Intents issued since the adoption name no generation; earlier ones stay valid.
        let live = lineage.as_ref().map(|m| m.generation);
        let its_own = |g: Option<u64>| g == live || (configured && g.is_none());
        let intent = self
            .intent_for(caller, &intent_id)?
            .filter(|i| i.swarm == swarm)
            .ok_or_else(|| refused(Reason::IntentStale))?;
        // During a drain only a manifest intent may complete (ruling #1387 Q5).
        if self
            .drain_manifest(&record)?
            .is_some_and(|f| !f.contains(&intent_id.to_string()))
        {
            return Err(refused(Reason::TransitionInProgress));
        }
        // A session of an earlier holder of the name is not the member's (SPEC §15.4).
        let replaced = self.store.current_session(&swarm, &member)?;
        let previous = replaced.clone().filter(|s| members.owns(s));
        let pinned = match intent.expected_session {
            None => true,
            Some(pin) => previous
                .as_ref()
                .is_some_and(|s| s.session_id == pin.session_id && s.epoch.get() == pin.epoch),
        };
        let current = intent.kind.completes_by_bind()
            && intent.state == IntentState::Dispatching
            && intent.member.as_ref() == Some(&member)
            && its_own(intent.generation)
            && intent.lease.is_some_and(|l| {
                self.issued_to_caller(caller, &swarm, l.principal, l.attach_epoch)
            })
            // The bind uses the intent's kind, from its pinned domain (SPEC §15.8).
            && intent_kind(&intent) == p.binding.kind.0
            && self.may_act_pinned(caller, &intent)
            && pinned;
        if !current {
            return Err(refused(Reason::IntentStale));
        }
        // A `create` binds only into absence (SPEC §15.8, R2 item 3): a member that has
        // gained a session since the issue ends the intent by the one rule of §14.7
        // (it is `dispatching`, so it may have run: `failed` / `superseded` with a
        // pinned `cleanup`), and the bind is refused.
        // A terminated generation's epochs are revoked (§14.3): its last session is
        // not a current session of the member.
        if intent.kind == IntentKind::Create && previous.is_some() {
            let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
            let issued = self.store.intent_max_seq(&swarm)?;
            let mut seq = next_seq(issued)?;
            let superseded = SettlementReason::Superseded;
            if self
                .end_with_cleanup(
                    &mut write,
                    &intent,
                    superseded,
                    IntentOrigin::Superseded,
                    &mut seq,
                )?
                .is_none()
            {
                write.intents.push(upsert(
                    settle(&intent, IntentState::Cancelled, Some(superseded), now),
                    &intent,
                ));
            }
            write.found.push(audit(
                "intent.superseded",
                format!("intent {intent_id} kind create member {member} reason member_has_session"),
            ));
            self.commit_lifecycle_write(write)?;
            self.intent_leases.remove(&intent_id);
            return Err(refused(Reason::IntentStale));
        }
        // A `(kind, handle)` is the current binding of at most one session per (Swarm,
        // owner) (SPEC §15.4). The member's own current session is the one replaced.
        let others = members
            .policy
            .members()
            .map(|m| m.id.clone())
            .chain(members.latest.keys().cloned())
            .filter(|id| *id != member)
            .collect::<BTreeSet<MemberId>>();
        for s in self.current_sessions_of(&swarm, &others)?.values() {
            if s.owner.is_driver(driver) && members.owns(s) {
                let bound: DriverBinding =
                    self.decoded(&swarm, "session", serde_json::from_slice(&s.binding))?;
                if bound == p.binding {
                    return Err(refused(Reason::BindingInUse));
                }
            }
        }
        // The next epoch follows the latest session, also an ended one (SPEC §15.4).
        let epoch = match self.store.latest_session(&swarm, &member)? {
            None => Epoch::FIRST,
            Some(prev) => prev.epoch.next().ok_or(KernelError::Internal)?,
        };
        let session_id = SessionId::generate(self.random.as_ref()).map_err(internal)?;
        let result = to_object(&SessionBindResult {
            session: session_wire(session_id, epoch.get())?,
            revoked: previous
                .as_ref()
                .map(|prev| session_wire(prev.session_id, prev.epoch.get()))
                .transpose()?,
        })?;
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        if let Some(m) = &lineage
            && m.state == LineageState::Admitted
        {
            let mut active = m.clone();
            active.state = LineageState::Active;
            active.activated_at = Some(now);
            active.activated_epoch = Some(epoch.get());
            write.raise_lineage()?;
            write.lineage.push(active);
        }
        // The approved launch (§14.8 `member.reset`, §15.8): the digests and kind of
        // the member's last completed `create` or `reset`, under the generation that the
        // intent names; configured members use 0 (`Service::launch_of`). The bind's kind
        // equals the intent's (checked above).
        if matches!(intent.kind, IntentKind::Create | IntentKind::Reset)
            && let Some(launch) = intent.launch
        {
            write.launch = Some(ApprovedLaunch {
                swarm,
                member_id: member.clone(),
                generation: intent.generation.unwrap_or(0),
                launch,
                binding_kind: intent.binding_kind.clone(),
            });
        }
        // The replaced session's other pinned intents are revoked (§14.7).
        let generation = live.filter(|_| !configured);
        if let Some(prev) = &replaced {
            // Parsed, not bytes: an encoding difference must not archive a live session.
            let old: DriverBinding =
                self.decoded(&swarm, "session", serde_json::from_slice(&prev.binding))?;
            let mut seq = next_seq(self.store.intent_max_seq(&swarm)?)?;
            // The same native object only under the same owner (Lead #224 N2): a
            // `(kind, handle)` names an object within its owner's domain.
            let same = prev.owner.is_driver(driver) && old == p.binding;
            self.supersede_pinned(&mut write, prev, same, Some(&intent_id), &mut seq, now)?;
            // A new owner: the old owner archives the old session, unless an archive
            // of it is already open (SPEC §15.4 "Binds", §15.8).
            // A pull-only session has no native object: replacing it issues no
            // archive (SPEC §15.4).
            // One of an earlier holder is not this member's to archive.
            if previous.is_some() && prev.owner.driver().is_some_and(|old| old != driver) {
                let old_pin = pin(prev);
                let stored = self.store.open_intents(&swarm)?;
                if !archiving(&write, &stored, old_pin) {
                    let archive = self.archive_of(
                        prev,
                        generation,
                        IntentOrigin::Superseded,
                        bump(&mut seq)?,
                        now,
                    )?;
                    write.audit.push(audit(
                        "intent.issued",
                        format!(
                            "intent {} kind archive member {member} session {} owner {} reason owner_changed",
                            archive.intent_id, prev.session_id, prev.owner
                        ),
                    ));
                    write.intents.push(IntentUpsert {
                        intent: archive,
                        expected: None,
                    });
                }
            }
        }
        self.supersede_archives(&mut write, driver, &p.binding)?;
        let mut done = intent.clone();
        done.state = IntentState::Done;
        done.settled_at = Some(now);
        write.intents.push(IntentUpsert {
            intent: done,
            expected: Some((IntentState::Dispatching, intent.lease_epoch)),
        });
        write.audit.push(audit(
            "intent.done",
            format!(
                "intent {intent_id} kind {} member {member} epoch {} lineage_revision {}",
                intent.kind,
                epoch.get(),
                write.lineage_revision
            ),
        ));
        write
            .availability
            .extend(self.availability_after_bind(&swarm, &member, epoch.get())?);
        write.session = Some(SessionRecord {
            session_id,
            swarm,
            member,
            epoch,
            owner: SessionOwner::Driver(driver),
            binding: serde_json::to_vec(&p.binding).map_err(internal)?,
            ended: None,
            suspended: None,
        });
        write.same_agent = intent.kind == IntentKind::Rebind;
        write.operation = Some(self.operation(key, digest, &result)?);
        self.commit_lifecycle_write(write)?;
        self.mark_available_for(driver, &swarm);
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ tick

    /// Lifecycle timers of a Swarm (SPEC §14.4, §14.7) when it is a `kernel` one: admission
    /// deadlines (`never_bound`), proposal and intent expiry. Everything is re-derived from
    /// the store. `None` when it did not succeed: the Swarm is in the next pass again. `by`
    /// says what is over, and `now` is the time that is written.
    pub(crate) fn lifecycle_over(
        &mut self,
        s: &SwarmId,
        now: WallMs,
        by: WallMs,
    ) -> Option<Vec<Event>> {
        if self.is_damaged(s) {
            return Some(Vec::new());
        }
        let done = match self.store.authority(s) {
            Ok(Some(r)) if r.is_kernel() => self.expire_lifecycle(s, now, by),
            Ok(_) => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        };
        self.contain_damage();
        done.ok()
    }

    /// The bounded lifecycle retention pass.
    pub(crate) fn lifecycle_prune(&mut self, now: WallMs) {
        let mono = self.mono();
        let due = self
            .last_lifecycle_prune
            .is_none_or(|last| mono.0 >= last.0.saturating_add(self.config.retention_interval_ms));
        if due {
            let before = WallMs(now.0.saturating_sub(LINEAGE_RETENTION_MS));
            let history = WallMs(now.0.saturating_sub(SPAWN_HISTORY_MS));
            let max = usize::try_from(self.config.retention_batch).unwrap_or(usize::MAX);
            match self.store.prune_lifecycle(before, history, max) {
                // A full batch leaves more: the next tick runs another pass.
                Ok(n) if n >= max => self.last_lifecycle_prune = None,
                Ok(_) => self.last_lifecycle_prune = Some(mono),
                Err(_) => {}
            }
        }
    }

    fn expire_lifecycle(
        &mut self,
        swarm: &SwarmId,
        now: WallMs,
        by: WallMs,
    ) -> Result<Vec<Event>, KernelError> {
        let record = self.kernel_record(swarm)?;
        let Some(members) = self.members(swarm)? else {
            return Ok(Vec::new());
        };
        // As at a start: whoever lost its parent ends too. Nobody has, on almost every pass.
        let mut roots = orphans(&members);
        if !roots.is_empty() {
            self.parents_known(&members)?;
        }
        let never = members
            .latest
            .values()
            .filter(|m| {
                m.state == LineageState::Admitted
                    && by.0 >= m.admitted_at.0.saturating_add(ADMISSION_DEADLINE_MS)
            })
            .map(|m| (m.member_id.clone(), TerminationReason::NeverBound));
        roots.extend(never);
        let over = with_everybody_below(&members, &roots);
        let gone: BTreeSet<&MemberId> = over.iter().map(|(id, _)| id).collect();
        // Those of a parent that ends here are superseded with it.
        let proposals: Vec<Proposal> = self
            .store
            .pending_proposals(swarm)?
            .into_iter()
            .filter(|p| p.state == ProposalState::Pending && by.0 >= p.expires_at.0)
            .filter(|p| !gone.contains(&p.parent))
            .collect();
        let open = self.store.open_intents(swarm)?;
        // Left over where a revocation met damaged records (SPEC §15.4).
        let ended = self.replaced_by_nothing(&open)?;
        let intents: Vec<Intent> = open
            .into_iter()
            .filter(|i| {
                i.state == IntentState::Pending
                    && by.0 >= i.expires_at.0
                    && i.member.as_ref().is_none_or(|m| !gone.contains(m))
            })
            .collect();
        if over.is_empty() && proposals.is_empty() && intents.is_empty() && ended.is_empty() {
            return Ok(Vec::new());
        }
        let mut write = LifecycleWrite::new(*swarm, now, record.lineage_revision);
        let origin = if over
            .iter()
            .any(|(_, r)| *r == TerminationReason::NeverBound)
        {
            IntentOrigin::NeverBound
        } else {
            IntentOrigin::Terminate
        };
        self.settle_terminations(&mut write, &members, &over, origin, "kernel", now)?;
        for p in proposals {
            let mut expired = p;
            expired.state = ProposalState::Expired;
            expired.decided_at = Some(now);
            write.audit.push(audit(
                "member.proposal_expired",
                format!(
                    "proposal {} member {}",
                    expired.proposal_id, expired.member_id
                ),
            ));
            write.proposals.push(expired);
        }
        // After the cleanups and archives the terminations above issued.
        let issued = write.intents.iter().map(|u| u.intent.seq).max();
        let mut seq = next_seq(self.store.intent_max_seq(swarm)?.max(issued))?;
        for i in &intents {
            // An expired lineage create terminates its member (handled above); every
            // other intent only fails, with a cleanup when it may have run.
            let expired = SettlementReason::Expired;
            let origin = IntentOrigin::Superseded;
            if self
                .end_with_cleanup(&mut write, i, expired, origin, &mut seq)?
                .is_none()
            {
                write.intents.push(upsert(
                    settle(i, IntentState::Failed, Some(expired), now),
                    i,
                ));
            }
            write.audit.push(audit(
                "intent.expired",
                format!("intent {} kind {}", i.intent_id, i.kind),
            ));
        }
        for s in &ended {
            self.supersede_pinned(&mut write, s, false, None, &mut seq, now)?;
        }
        let deliveries = write.deliveries.clone();
        self.commit_intents(write)?;
        Ok(self.committed_events(&deliveries))
    }
}
