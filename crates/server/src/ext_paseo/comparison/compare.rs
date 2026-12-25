//! The comparator (SPEC §13.5): the kernel's own decision for one stage, computed
//! with the core rules against the window's policy snapshot and the facts that
//! precede the stage in capture order, and the classification against the native
//! decision. It never reads or writes delivery state.

use swarm_kernel_core::authz::{Action, Decision as CoreDecision, DenyReason, Liveness, authorize};
use swarm_kernel_core::ext_paseo::shadow::{CapturePoint, WindowScope};
use swarm_kernel_core::ext_paseo::{GuideAction, authorize_guide};
use swarm_kernel_core::ids::MemberId;
use swarm_kernel_core::lineage::OutOfPolicy;
use swarm_kernel_core::policy::{Grant, Policy};
use swarm_kernel_proto::ext_paseo::shadow::{
    Apply, Check, Classification, Code, Drain, DrainBlock, DrainPriorState, EndpointBinding,
    Expiry, ExpiryTrigger, FactKind, KernelOutcome, ModelGuide, ModelGuideAction, NativeOutcome,
    Operation, PlacementChange, Projection, SendSubmit, Spawn, SpawnApproval, StageData, StageName,
    StageObservation, Terminate, TerminateScope,
};
use swarm_kernel_proto::wire::{PolicyWire, grant_to_core};

use crate::ext_paseo::comparison::lineage::Overlay;

/// Identifies the evaluation code; stored with every comparison so a later
/// comparator can re-classify without new input (SPEC §13.5).
pub const COMPARATOR_VERSION: &str = "kernel-0.2.0/3";

/// What the comparator knows about a member from facts before the stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberFacts {
    /// `Some(true)` bound and live, `Some(false)` archived or retired, `None` unknown.
    pub live: Option<bool>,
    pub agent_ref: Option<String>,
    /// The agent of the latest occupancy fact.
    pub occupancy_agent_ref: Option<String>,
    /// The latest occupancy fact is `running` or `awaiting_permission` (the native
    /// `running` test, `server/team-messenger.ts` `sessionActivity`).
    pub in_run: Option<bool>,
}

impl MemberFacts {
    /// Whether the latest occupancy fact belongs to the bound, live session:
    /// `None` when the occupancy or the placement is unknown.
    fn occupancy_bound(&self) -> Option<bool> {
        self.in_run?;
        match (self.live, &self.agent_ref) {
            (Some(true), Some(agent)) => Some(self.occupancy_agent_ref.as_ref() == Some(agent)),
            (Some(false), _) => Some(false),
            _ => None,
        }
    }

    /// The recipient is in a run the native queue joins without a slot.
    /// An occupancy fact that is not in a run decides without the placement.
    fn bound_in_run(&self) -> Option<bool> {
        match self.in_run? {
            false => Some(false),
            true => self.occupancy_bound(),
        }
    }
}

/// Fact lookups in capture order, provided by the method over the store.
pub trait Facts {
    fn member(&self, member: &str, before: &CapturePoint) -> MemberFacts;
    /// Whether a spawn left `proposal_ref` pending at a capture point before `before`.
    fn proposal_pending(&self, proposal_ref: &str, before: &CapturePoint) -> bool;
    /// The committed policy digest of `revision`, if the kernel still has it.
    fn committed_digest(&self, revision: u64) -> Option<String>;
    /// The operator-supplied window scope (SPEC §13.3), if the window has one.
    fn window_scope(&self) -> Option<WindowScope>;
    /// Whether a `reconnect` or `restore` with Workspace scope was recorded at a
    /// capture point before `before`.
    fn scope_changed(&self, before: &CapturePoint) -> bool;
    /// Every member a placement fact (`session_bound` or a snapshot) before
    /// `before` names, in or out of the policy; `None` if it cannot be listed.
    fn placed_members(&self, before: &CapturePoint) -> Option<Vec<String>>;
    /// The window's generated-lineage overlay (SPEC §13.5); `None` without one.
    fn lineage(&self) -> Option<&Overlay> {
        None
    }
    /// The capture point and provider of the latest `session_bound` fact for
    /// `member` before `before`.
    fn bound(&self, _member: &str, _before: &CapturePoint) -> Option<(CapturePoint, String)> {
        None
    }
}

/// The kernel's decision for a stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub outcome: KernelOutcome,
    pub cause: Option<Code>,
}

/// A stage's evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub kernel: Decision,
    pub classification: Classification,
}

fn code(text: &'static str) -> Code {
    Code::from_static(text)
}

/// Liveness from facts, for [`authorize`].
struct FactLiveness<'a> {
    facts: &'a dyn Facts,
    before: &'a CapturePoint,
    unknown: std::cell::RefCell<Vec<String>>,
}

impl Liveness for FactLiveness<'_> {
    fn is_live(&self, member: &MemberId) -> bool {
        match self.facts.member(member.as_str(), self.before).live {
            Some(live) => live,
            None => {
                self.unknown.borrow_mut().push(member.as_str().to_owned());
                false
            }
        }
    }
}

fn kernel_of(outcome: NativeOutcome) -> KernelOutcome {
    match outcome {
        NativeOutcome::Allow => KernelOutcome::Allow,
        NativeOutcome::Deny => KernelOutcome::Deny,
        NativeOutcome::Queued => KernelOutcome::Queued,
        NativeOutcome::Expired => KernelOutcome::Expired,
        NativeOutcome::Uncertain => KernelOutcome::Uncertain,
        NativeOutcome::HandedOff => KernelOutcome::HandedOff,
        NativeOutcome::Error => KernelOutcome::Error,
    }
}

/// An evaluation in progress: the decision plus inputs found missing.
struct Draft {
    outcome: KernelOutcome,
    cause: Option<&'static str>,
    missing: Vec<&'static str>,
    /// A difference found beyond the decision (status provider counts): the stage
    /// is a mismatch with this code even when both outcomes agree.
    differs: Option<&'static str>,
}

impl Draft {
    fn decided(outcome: KernelOutcome, cause: Option<&'static str>) -> Self {
        Self {
            outcome,
            cause,
            missing: Vec::new(),
            differs: None,
        }
    }

    fn unavailable(missing: &'static str) -> Self {
        Self {
            outcome: KernelOutcome::Unavailable,
            cause: None,
            missing: vec![missing],
            differs: None,
        }
    }
}

fn authz(
    policy: &Policy,
    facts: &dyn Facts,
    before: &CapturePoint,
    actor: &str,
    action: Action<'_>,
) -> Draft {
    decide_with(facts, before, actor, |live, actor| {
        authorize(policy, live, actor, action)
    })
}

/// The shared frame of [`authz`] and the guide rules: liveness from the facts, and
/// `facts_missing` when one was unknown.
fn decide_with(
    facts: &dyn Facts,
    before: &CapturePoint,
    actor: &str,
    decide: impl FnOnce(&dyn Liveness, &MemberId) -> CoreDecision,
) -> Draft {
    let Ok(actor) = MemberId::parse(actor) else {
        return Draft::unavailable("facts_missing");
    };
    let live = FactLiveness {
        facts,
        before,
        unknown: std::cell::RefCell::new(Vec::new()),
    };
    let decision = decide(&live, &actor);
    let unknown = !live.unknown.borrow().is_empty();
    let mut draft = if decision.is_allowed() {
        Draft::decided(KernelOutcome::Allow, None)
    } else {
        let cause = match decision {
            CoreDecision::Deny(DenyReason::NotLive(_)) => "not_live",
            _ => "not_authorized",
        };
        Draft::decided(KernelOutcome::Deny, Some(cause))
    };
    if unknown {
        draft.missing.push("facts_missing");
    }
    draft
}

fn member(text: &Option<swarm_kernel_proto::text::Str<MemberId>>) -> Option<&MemberId> {
    text.as_ref().map(|m| &m.0)
}

fn send_submit(policy: &Policy, facts: &dyn Facts, at: &CapturePoint, d: &SendSubmit) -> Draft {
    let (Some(from), Some(to)) = (member(&d.from_member_id), member(&d.to_member_id)) else {
        return Draft::unavailable("endpoints_missing");
    };
    authz(policy, facts, at, from.as_str(), Action::MessageSend { to })
}

/// Drain eligibility with the core rules (SPEC §7.1, f5aedfd): authorization; a
/// `sending` retry is allowed; a recipient whose latest bound occupancy is `running`
/// or `awaiting_permission` joins its run with no cap or FIFO check; any other
/// recipient needs the provider below its cap, then FIFO position.
fn drain(policy: &Policy, facts: &dyn Facts, at: &CapturePoint, d: &Drain) -> Draft {
    let (Some(from), Some(to)) = (member(&d.from_member_id), member(&d.to_member_id)) else {
        return Draft::unavailable("endpoints_missing");
    };
    let mut draft = authz(policy, facts, at, from.as_str(), Action::MessageSend { to });
    if draft.outcome != KernelOutcome::Allow {
        return draft;
    }
    // A `sending` retry keeps the slot its dispatching lease holds (§7, bbfb317).
    if d.prior_state == DrainPriorState::Sending {
        return draft;
    }
    // A recipient in a run bypasses both the cap and the provider FIFO block
    // (native `!target.running && (blocked || cap)`, provider-queue.ts).
    let in_run = facts.member(to.as_str(), at).bound_in_run();
    match in_run {
        Some(true) => return draft,
        Some(false) => {}
        None => draft.missing.push("facts_missing"),
    }
    if let (Some(cap), Some(running), Some(reserved)) = (d.cap, d.running, d.reserved)
        && running.get().saturating_add(reserved.get()) >= cap.get()
    {
        draft.outcome = KernelOutcome::Queued;
        draft.cause = Some("cap");
        return draft;
    }
    if d.position.is_some_and(|p| p.get() > 0) {
        draft.outcome = KernelOutcome::Queued;
        draft.cause = Some("fifo");
    }
    draft
}

/// A deadline passed: `expired`, or `uncertain` when the item may have been handed
/// off (SPEC §8 deadline rule for a dispatching delivery).
fn expiry(d: &Expiry) -> Draft {
    if d.now_ms.get() < d.deadline_ms.get() {
        return Draft::decided(KernelOutcome::Queued, Some("deadline_not_reached"));
    }
    match d.was_handed_off {
        Some(Check::Passed) => Draft::decided(KernelOutcome::Uncertain, None),
        // Only a known "not handed off" confirms `expired`; an unknown handoff
        // could be `uncertain`, so the comparison is incomplete.
        Some(Check::Failed | Check::NotApplicable) => Draft::decided(KernelOutcome::Expired, None),
        Some(Check::Unavailable | Check::Unchecked) | None => Draft::unavailable("was_handed_off"),
    }
}

fn grants(list: &Option<Vec<swarm_kernel_proto::wire::GrantWire>>) -> Option<Vec<Grant>> {
    list.as_ref()?
        .iter()
        .map(|g| grant_to_core(g).ok())
        .collect()
}

fn spawn(policy: &Policy, facts: &dyn Facts, at: &CapturePoint, d: &Spawn) -> Draft {
    let Some(requested) = grants(&d.requested_grants) else {
        return Draft::unavailable("requested_grants");
    };
    let parent = &d.parent_member_id.0;
    let mut draft = authz(
        policy,
        facts,
        at,
        parent.as_str(),
        Action::MemberSpawn { grants: &requested },
    );
    if draft.outcome != KernelOutcome::Allow {
        return draft;
    }
    match spawn_limits(policy, parent, d) {
        Ok(None) => {}
        Ok(Some(reason)) => {
            draft.outcome = KernelOutcome::Deny;
            draft.cause = Some(reason);
        }
        // Authorized, but the limits cannot be checked: the decision stays `allow`,
        // so the window keeps following the lineage, and the comparison is incomplete.
        Err(missing) => draft.missing.push(missing),
    }
    draft
}

/// The `spawn_policy` limits of an authorized spawn (SPEC §13.5, §14.5): the first
/// reason when the policy refuses, or the input that is missing to decide.
fn spawn_limits(
    policy: &Policy,
    parent: &MemberId,
    d: &Spawn,
) -> Result<Option<&'static str>, &'static str> {
    let Some(limits) = policy.spawn_policy() else {
        return Err("spawn_policy_missing");
    };
    if limits.out_of_policy == OutOfPolicy::Propose {
        return Ok(None);
    }
    // An identical request re-opens the member natively, any other is refused; the
    // stage does not say which it was.
    if member(&d.new_member_id)
        .and_then(|id| policy.member(id))
        .is_some_and(|m| m.parent() == Some(parent))
    {
        return Err("spawn_request_unknown");
    }
    let provider = d.provider.as_ref().ok_or("provider")?;
    let recent = match (limits.rate, d.spawned_in_window) {
        (None, _) => 0,
        (Some(_), Some(n)) => usize::try_from(n.get()).unwrap_or(usize::MAX),
        (Some(_), None) => return Err("spawned_in_window"),
    };
    // The kernel's own chain and count, never the stage's `depth`.
    let generated = policy.members().filter(|m| m.is_generated()).count();
    let mut depth: u32 = 1;
    let mut at = policy.member(parent);
    while let Some(next) = at.and_then(|m| m.parent()) {
        depth = depth.saturating_add(1);
        if usize::try_from(depth).unwrap_or(usize::MAX) > generated.saturating_add(1) {
            return Err("lineage_unknown");
        }
        at = policy.member(next);
    }
    Ok(limits
        .reasons(Some(&provider.0), depth, generated, recent)
        .first()
        .map(|r| r.as_str()))
}

fn spawn_approval(facts: &dyn Facts, at: &CapturePoint, d: &SpawnApproval) -> Draft {
    if facts.proposal_pending(d.proposal_ref.as_str(), at) {
        Draft::decided(KernelOutcome::Allow, None)
    } else {
        Draft::unavailable("proposal_missing")
    }
}

fn terminate(policy: &Policy, facts: &dyn Facts, at: &CapturePoint, d: &Terminate) -> Draft {
    match d.scope {
        // Remove and Stop All are operator actions: no member authorization.
        TerminateScope::Remove | TerminateScope::StopAll => {
            Draft::decided(KernelOutcome::Allow, None)
        }
        TerminateScope::One => {
            let (Some(actor), Some(target)) =
                (member(&d.actor_member_id), member(&d.target_member_id))
            else {
                return Draft::unavailable("endpoints_missing");
            };
            authz(
                policy,
                facts,
                at,
                actor.as_str(),
                Action::MemberTerminate { target },
            )
        }
    }
}

fn model_guide(policy: &Policy, facts: &dyn Facts, at: &CapturePoint, d: &ModelGuide) -> Draft {
    let Some(actor) = member(&d.actor_member_id) else {
        return Draft::unavailable("member_missing");
    };
    let action = match d.action {
        ModelGuideAction::Read | ModelGuideAction::List => GuideAction::Read,
        ModelGuideAction::Propose | ModelGuideAction::Review => GuideAction::Propose,
    };
    decide_with(facts, at, actor.as_str(), |live, actor| {
        authorize_guide(policy, live, actor, action)
    })
}

fn apply(facts: &dyn Facts, stage: StageName, d: &Apply) -> Draft {
    match stage {
        StageName::Outcome => {
            let Some(revision) = d.committed_revision else {
                return Draft::unavailable("committed_revision");
            };
            match facts.committed_digest(revision.get()) {
                Some(digest) if digest == d.candidate_digest.as_str() => {
                    Draft::decided(KernelOutcome::Allow, None)
                }
                Some(_) => Draft::decided(KernelOutcome::Deny, Some("digest_differs")),
                None => Draft::unavailable("snapshot_drift"),
            }
        }
        _ => {
            let Some(candidate) = &d.candidate else {
                return Draft::unavailable("candidate_missing");
            };
            let valid = PolicyWire::to_core(candidate).is_ok();
            let digest_ok = candidate
                .digest()
                .is_ok_and(|digest| digest.as_str() == d.candidate_digest.as_str());
            match (valid, digest_ok) {
                (true, true) => Draft::decided(KernelOutcome::Allow, None),
                (true, false) => Draft::decided(KernelOutcome::Deny, Some("digest_differs")),
                (false, _) => Draft::decided(KernelOutcome::Deny, Some("validation_failed")),
            }
        }
    }
}

/// `reset`/`reconnect`/`restore`: the member exists in the policy and the change is
/// consistent with the recorded placement.
fn placement(
    policy: &Policy,
    facts: &dyn Facts,
    at: &CapturePoint,
    changes: &[PlacementChange],
) -> Draft {
    let mut draft = Draft::decided(KernelOutcome::Allow, None);
    for change in changes {
        if policy.member(&change.member_id.0).is_none() {
            return Draft::decided(KernelOutcome::Deny, Some("unknown_member"));
        }
        let current = facts.member(change.member_id.0.as_str(), at);
        match (&change.old_agent_ref, current.agent_ref) {
            (Some(old), Some(known)) if old.as_str() != known => {
                return Draft::decided(KernelOutcome::Deny, Some("placement_inconsistent"));
            }
            (Some(_), None) => draft.missing.push("facts_missing"),
            _ => {}
        }
    }
    draft
}

/// `feed` and `status` outcomes (SPEC §13.5): the requested references against the
/// window `scope`, the member against the policy and, for `status`, the provider
/// counts against the policy and the occupancy facts. `rows`, `source`, wake,
/// `queued` and the plugin's `placement` report are observed effects.
fn projection(
    policy: &Policy,
    facts: &dyn Facts,
    at: &CapturePoint,
    operation: Operation,
    d: &Projection,
) -> Draft {
    let Some(scope) = facts.window_scope() else {
        return Draft::unavailable("scope_baseline_missing");
    };
    let mut missing = Vec::new();
    if d.project_ref.is_none() {
        missing.push("project_ref");
    }
    if d.workspace_ref.is_none() {
        missing.push("workspace_ref");
    }
    if facts.scope_changed(at) {
        missing.push("scope_changed");
    }
    if !missing.is_empty() {
        return Draft {
            outcome: KernelOutcome::Unavailable,
            cause: None,
            missing,
            differs: None,
        };
    }
    let same = d
        .project_ref
        .as_ref()
        .is_some_and(|r| r.as_str() == scope.project_ref)
        && d.workspace_ref
            .as_ref()
            .is_some_and(|r| r.as_str() == scope.workspace_ref);
    if !same {
        return Draft::decided(KernelOutcome::Deny, Some("scope_mismatch"));
    }
    if let Some(m) = &d.member_id
        && policy.member(&m.0).is_none()
    {
        return Draft::decided(KernelOutcome::Deny, Some("unknown_member"));
    }
    let mut draft = Draft::decided(KernelOutcome::Allow, None);
    if operation == Operation::Status {
        match &d.provider_counts {
            Some(counts) => provider_counts(policy, facts, at, counts, &mut draft),
            None => draft.missing.push("provider_counts"),
        }
    }
    draft
}

/// The status provider counts (SPEC §13.5, a3d3ac2): a live member outside the
/// window's policy makes the stage `incomplete` / `policy_stale`; then the provider
/// set (per_provider keys and the providers of live-bound policy members, as the
/// native set counts only live sessions; an extra queued-only row is accepted and
/// ignored, SPEC 66d1814), each cap, then the running members (bound
/// occupancy `running` or `awaiting_permission`, the native `running` count). A
/// live-bound member without an occupancy fact makes the whole stage `incomplete`,
/// never a partial pairing.
fn provider_counts(
    policy: &Policy,
    facts: &dyn Facts,
    at: &CapturePoint,
    counts: &[swarm_kernel_proto::ext_paseo::shadow::ProviderCount],
    draft: &mut Draft,
) {
    use std::collections::{BTreeMap, BTreeSet};
    let Some(placed) = facts.placed_members(at) else {
        draft.missing.push("facts_missing");
        return;
    };
    // At most `placed_members`' bound (1024) member lookups per status stage.
    let stale = placed.iter().any(|m| {
        let in_policy = MemberId::parse(m).is_ok_and(|id| policy.member(&id).is_some());
        !in_policy && facts.member(m, at).live == Some(true)
    });
    if stale {
        draft.missing.push("policy_stale");
        return;
    }
    let live: Vec<(&swarm_kernel_core::policy::Member, MemberFacts)> = policy
        .members()
        .map(|m| (m, facts.member(m.id.as_str(), at)))
        .filter(|(_, f)| f.live == Some(true))
        .collect();
    // Shadow comparison runs on format-1 policies, whose members all have a pool
    // (their provider); `pools` is the extension's `provider_counts` key set.
    let per_provider = &policy.concurrency().pools;
    let mut expected: BTreeSet<&str> = per_provider.keys().map(|p| p.as_str()).collect();
    expected.extend(
        live.iter()
            .filter_map(|(m, _)| m.pool.as_ref().map(|p| p.as_str())),
    );
    // A provider outside the expected set is accepted only as a queued-only row
    // (running 0, queued > 0, no cap): native waiting items name their provider
    // even after its sessions ended (SPEC 66d1814, P2-9 #632). Such a row takes no
    // further part in the comparison; any other extra row, or a missing expected
    // provider, is a set difference.
    let (counts, extra): (Vec<_>, Vec<_>) = counts
        .iter()
        .partition(|c| expected.contains(c.provider.0.as_str()));
    let extra_ok = extra
        .iter()
        .all(|c| c.running.get() == 0 && c.queued.get() > 0 && c.cap.is_none());
    let reported: BTreeSet<&str> = counts.iter().map(|c| c.provider.0.as_str()).collect();
    if !extra_ok || reported != expected {
        draft.differs = Some("provider_set_differs");
        return;
    }
    // Both directions: a policy cap native omits differs as much as a cap the
    // policy does not have.
    let cap_differs = counts
        .iter()
        .any(|c| c.cap.map(|v| v.get()) != per_provider.get(&c.provider.0).map(|v| u64::from(*v)));
    if cap_differs {
        draft.differs = Some("cap_differs");
        return;
    }
    let mut running: BTreeMap<&str, u64> = BTreeMap::new();
    for (m, f) in &live {
        let Some(in_run) = f.in_run else {
            draft.missing.push("facts_missing");
            return;
        };
        // An occupancy fact of a replaced session does not count.
        if in_run
            && f.occupancy_bound() == Some(true)
            && let Some(pool) = &m.pool
        {
            let n = running.entry(pool.as_str()).or_insert(0);
            *n = n.saturating_add(1);
        }
    }
    let running_differs = counts
        .iter()
        .any(|c| running.get(c.provider.0.as_str()).copied().unwrap_or(0) != c.running.get());
    if running_differs {
        draft.differs = Some("running_differs");
    }
}

/// The members a stage names as actor, sender, recipient, parent, target or
/// subject (SPEC §13.5 generated lineage).
fn endpoints(data: &StageData) -> Vec<&MemberId> {
    let named: Vec<Option<&MemberId>> = match data {
        StageData::SendSubmit(d) => vec![member(&d.from_member_id), member(&d.to_member_id)],
        StageData::Drain(d) => vec![member(&d.from_member_id), member(&d.to_member_id)],
        StageData::Spawn(d) => vec![Some(&d.parent_member_id.0)],
        StageData::SpawnApproval(d) => vec![member(&d.parent_member_id)],
        StageData::Terminate(d) => vec![member(&d.actor_member_id), member(&d.target_member_id)],
        StageData::ModelGuide(d) => vec![member(&d.actor_member_id)],
        StageData::PlacementChange(d) => vec![Some(&d.member_id.0)],
        StageData::PlacementChanges(d) => d.changes.iter().map(|c| Some(&c.member_id.0)).collect(),
        StageData::Projection(d) => vec![member(&d.member_id)],
        _ => Vec::new(),
    };
    named.into_iter().flatten().collect()
}

/// An endpoint outside policy ∪ overlay with a live `session_bound` placement, or,
/// when the overlay may miss a removal, any generated endpoint: the lineage is
/// unknown and the stage is never paired (SPEC §13.5).
fn lineage_unknown(
    policy: &Policy,
    facts: &dyn Facts,
    at: &CapturePoint,
    data: &StageData,
    overlay_incomplete: bool,
) -> bool {
    endpoints(data).into_iter().any(|m| match policy.member(m) {
        Some(known) => overlay_incomplete && known.is_generated(),
        None => facts.member(m.as_str(), at).live == Some(true),
    })
}

fn decide(
    policy: &Policy,
    facts: &dyn Facts,
    at: &CapturePoint,
    stage: &StageObservation,
) -> Draft {
    use Operation as O;
    match (&stage.data, stage.operation, stage.stage) {
        (StageData::SendSubmit(d), _, _) => send_submit(policy, facts, at, d),
        // Admission always queues in the kernel.
        (StageData::SendEnqueue(_), _, _) => Draft::decided(KernelOutcome::Queued, None),
        (StageData::Drain(d), _, _) => drain(policy, facts, at, d),
        (StageData::Expiry(d), _, _) => expiry(d),
        (StageData::Spawn(d), O::Spawn, StageName::Submit) => spawn(policy, facts, at, d),
        (StageData::SpawnApproval(d), _, StageName::Submit) => spawn_approval(facts, at, d),
        (StageData::Terminate(d), _, StageName::Submit) => terminate(policy, facts, at, d),
        (StageData::ModelGuide(d), _, StageName::Submit) => model_guide(policy, facts, at, d),
        (StageData::Apply(d), _, s) => apply(facts, s, d),
        (StageData::PlacementChange(d), _, StageName::Submit) => {
            placement(policy, facts, at, std::slice::from_ref(d))
        }
        (StageData::PlacementChanges(d), _, StageName::Submit) => {
            placement(policy, facts, at, &d.changes)
        }
        (StageData::Projection(d), op @ (O::Feed | O::Status), StageName::Outcome) => {
            projection(policy, facts, at, op, d)
        }
        _ => Draft::unavailable("evaluator_unavailable"),
    }
}

/// A binding state that native code checks at drain time and the kernel does not
/// (rebinding, SPEC §7.1).
fn rebinding(binding: Option<EndpointBinding>) -> bool {
    matches!(
        binding,
        Some(EndpointBinding::Missing | EndpointBinding::Foreign | EndpointBinding::Mismatch)
    )
}

/// Registered expected differences (SPEC §13.5). Each applies only in its stated
/// direction and reason; any other difference is a mismatch.
fn expected_difference(stage: &StageObservation, kernel: &Draft) -> Option<&'static str> {
    let native = stage.native.outcome;
    match &stage.data {
        StageData::SendSubmit(d)
            if stage.operation == Operation::DirectSend
                && d.label_routing == Some(true)
                && native == NativeOutcome::Allow
                && kernel.outcome == KernelOutcome::Deny
                && (d.sender_binding == Some(EndpointBinding::Missing)
                    || d.recipient_binding == Some(EndpointBinding::Missing)) =>
        {
            Some("label_routing_recovery")
        }
        StageData::Spawn(_)
            if stage.operation == Operation::Spawn
                && native == NativeOutcome::Queued
                && kernel.outcome == KernelOutcome::Allow =>
        {
            Some("manual_approval_pending")
        }
        StageData::Drain(d)
            if stage.operation == Operation::Drain || stage.stage == StageName::Drain =>
        {
            match (native, kernel.outcome) {
                (NativeOutcome::Deny | NativeOutcome::Expired, KernelOutcome::Allow)
                    if rebinding(d.sender_binding)
                        || rebinding(d.recipient_binding)
                        || d.block == Some(DrainBlock::PlacementMissing)
                        || d.checks
                            .as_ref()
                            .is_some_and(|c| c.live_sender == Check::Failed) =>
                {
                    Some("member_level_lease_authorization")
                }
                (NativeOutcome::Queued, KernelOutcome::Allow) => match d.block {
                    Some(DrainBlock::Fifo) => Some("round_robin_order"),
                    Some(DrainBlock::Cap) => Some("native_provider_block"),
                    _ => None,
                },
                _ => None,
            }
        }
        _ => None,
    }
}

/// Stages that only report a native effect (SPEC §13.5 `recorded_only`, 04cbb97):
/// every `handoff` and `outcome`, the outcome of agent open, turn and archive
/// included, and an `expiry` triggered by a failed authorization re-check (paired
/// at its drain stage). Two outcome stages are paired instead: `apply` compares the
/// committed digest there, and `feed`/`status` compare against the window scope and
/// the policy.
fn recorded_only(stage: &StageObservation) -> bool {
    match &stage.data {
        StageData::Apply(_) | StageData::Projection(_) => false,
        // A drain's failed authorization re-check expires the item early; that
        // decision is paired at the drain stage (SPEC §13.5, d05dfa5).
        StageData::Expiry(d) if d.trigger == ExpiryTrigger::Authorization => true,
        _ => matches!(stage.stage, StageName::Handoff | StageName::Outcome),
    }
}

/// `incomplete` / `lineage_unknown` (SPEC §13.5): never a deny or a mismatch.
fn lineage_gap() -> Evaluation {
    Evaluation {
        kernel: Decision {
            outcome: KernelOutcome::Unavailable,
            cause: None,
        },
        classification: Classification::incomplete([code("lineage_unknown")]),
    }
}

/// Evaluates `stage`. `drift` is true when the stage names a revision other than
/// the window's; the decision is then not computed.
pub fn evaluate(
    policy: &Policy,
    facts: &dyn Facts,
    at: &CapturePoint,
    stage: &StageObservation,
    drift: bool,
) -> Evaluation {
    if recorded_only(stage) {
        return Evaluation {
            kernel: Decision {
                outcome: KernelOutcome::Unavailable,
                cause: None,
            },
            classification: Classification::RecordedOnly,
        };
    }
    if drift {
        return Evaluation {
            kernel: Decision {
                outcome: KernelOutcome::Unavailable,
                cause: None,
            },
            classification: Classification::incomplete([code("snapshot_drift")]),
        };
    }
    // The policy together with the window's lineage overlay at this stage.
    let effective;
    let (policy, overlay_incomplete) = match facts.lineage() {
        Some(overlay) => {
            let bound = |m: &str, before: &CapturePoint| facts.bound(m, before);
            match overlay.effective(policy, at, &bound) {
                Some(p) => {
                    effective = p;
                    (&effective, overlay.incomplete())
                }
                None => return lineage_gap(),
            }
        }
        None => (policy, false),
    };
    if lineage_unknown(policy, facts, at, &stage.data, overlay_incomplete) {
        return lineage_gap();
    }
    let draft = decide(policy, facts, at, stage);
    let kernel = Decision {
        outcome: draft.outcome,
        cause: draft.cause.map(code),
    };
    let mut missing: Vec<Code> = stage.data.unavailable().to_vec();
    for m in &draft.missing {
        let m = code(m);
        if !missing.contains(&m) {
            missing.push(m);
        }
    }
    let classification = if !missing.is_empty() || draft.outcome == KernelOutcome::Unavailable {
        if missing.is_empty() {
            missing.push(code("evaluator_unavailable"));
        }
        Classification::incomplete(missing)
    } else if stage.native.outcome == NativeOutcome::Error && draft.outcome != KernelOutcome::Error
    {
        Classification::incomplete([code("native_error")])
    } else if kernel_of(stage.native.outcome) == draft.outcome {
        match draft.differs {
            Some(c) => Classification::Mismatch { code: code(c) },
            None => Classification::Match,
        }
    } else if let Some(c) = expected_difference(stage, &draft) {
        Classification::ExpectedDifference { code: code(c) }
    } else {
        // Feed and status name their own mismatch (SPEC §13.5: `scope_mismatch`,
        // `unknown_member`); other operations report `decision_differs`.
        let c = match (&stage.data, draft.cause) {
            (StageData::Projection(_), Some(cause)) => cause,
            _ => "decision_differs",
        };
        Classification::Mismatch { code: code(c) }
    };
    Evaluation {
        kernel,
        classification,
    }
}

/// The fact kinds that place a member (bound, archived, retired, snapshot).
pub const PLACEMENT_FACTS: [FactKind; 4] = [
    FactKind::SessionBound,
    FactKind::Archive,
    FactKind::PlacementRetired,
    FactKind::Snapshot,
];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use swarm_kernel_proto::ext_paseo::shadow::Observation;

    fn stage(op: &str, stage: &str, native: &str, mut data: Value) -> StageObservation {
        // `prior_state` is required on drain data; these cases are fresh items.
        if stage == "drain" && data.get("prior_state").is_none() {
            data["prior_state"] = json!("queued");
        }
        // `trigger` is required on expiry data; these cases are deadline expiries.
        if stage == "expiry" && data.get("trigger").is_none() {
            data["trigger"] = json!("deadline");
        }
        let v = json!({"observation_id": "o-1", "observed_at": 1_000,
            "capture": {"run_id": "run-1", "ordinal": 1}, "kind": "stage",
            "attempt_id": "a-1", "operation": op, "stage": stage, "policy_revision": 1,
            "native": {"outcome": native}, "data": data});
        match Observation::decode(v) {
            Some(Observation::Stage(s)) => *s,
            other => panic!("not a stage: {other:?}"),
        }
    }

    fn kernel(outcome: KernelOutcome) -> Draft {
        Draft::decided(outcome, None)
    }

    /// Every member is bound and live; the overlay is the given one.
    struct LiveFacts(Overlay);

    impl Facts for LiveFacts {
        fn member(&self, _: &str, _: &CapturePoint) -> MemberFacts {
            MemberFacts {
                live: Some(true),
                agent_ref: Some("agent".into()),
                occupancy_agent_ref: None,
                in_run: None,
            }
        }
        fn proposal_pending(&self, _: &str, _: &CapturePoint) -> bool {
            false
        }
        fn committed_digest(&self, _: u64) -> Option<String> {
            None
        }
        fn window_scope(&self) -> Option<WindowScope> {
            None
        }
        fn scope_changed(&self, _: &CapturePoint) -> bool {
            false
        }
        fn placed_members(&self, _: &CapturePoint) -> Option<Vec<String>> {
            None
        }
        fn lineage(&self) -> Option<&Overlay> {
            Some(&self.0)
        }
    }

    #[test]
    fn an_incomplete_overlay_makes_every_generated_endpoint_lineage_unknown() {
        let policy: Policy = serde_json::from_value::<PolicyWire>(json!({
            "format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "r"}],
            "members": [
                {"member_id": "lead", "role_id": "r", "provider": "codex"},
                {"member_id": "bob", "role_id": "r", "provider": "codex"},
                {"member_id": "g0", "role_id": "r", "provider": "codex", "parent_member_id": "lead"}],
            "concurrency": {"per_provider": {}, "expiry_minutes": 30}}))
        .unwrap()
        .to_core()
        .unwrap();
        let corrupt = vec![swarm_kernel_core::ext_paseo::shadow::LineageRow {
            key: "member:x".into(),
            at: CapturePoint {
                run_id: "run-1".into(),
                ordinal: 0,
                observed_at: swarm_kernel_core::traits::WallMs(0),
            },
            data: b"{}".to_vec(),
        }];
        let at = CapturePoint {
            run_id: "run-1".into(),
            ordinal: 5,
            observed_at: swarm_kernel_core::traits::WallMs(1_000),
        };
        let send = |from: &str, to: &str| {
            stage(
                "direct_send",
                "submit",
                "allow",
                json!({"from_member_id": from, "to_member_id": to, "target_count": "one",
                    "thread_id": "t", "body_bytes": 1, "summary_bytes": 1}),
            )
        };
        let unknown = Classification::incomplete([code("lineage_unknown")]);
        let facts = LiveFacts(Overlay::from_rows(corrupt));
        assert_eq!(
            evaluate(&policy, &facts, &at, &send("g0", "bob"), false).classification,
            unknown
        );
        assert_eq!(
            evaluate(&policy, &facts, &at, &send("bob", "g0"), false).classification,
            unknown
        );
        // Configured endpoints are evaluated as usual.
        assert_eq!(
            evaluate(&policy, &facts, &at, &send("bob", "lead"), false).classification,
            Classification::Match
        );
        // A complete overlay leaves the baseline generated member authorized.
        let facts = LiveFacts(Overlay::default());
        assert_eq!(
            evaluate(&policy, &facts, &at, &send("g0", "bob"), false).classification,
            Classification::Match
        );
    }

    #[test]
    fn only_a_known_missing_handoff_confirms_expiry() {
        let d = |handed: &str| {
            let s = stage(
                "expiry",
                "expiry",
                "expired",
                json!({"delivery_ref": "d-1",
                "deadline_ms": 1, "now_ms": 2, "was_handed_off": handed}),
            );
            match s.data {
                StageData::Expiry(e) => expiry(&e),
                _ => panic!("not an expiry"),
            }
        };
        assert_eq!(d("failed").outcome, KernelOutcome::Expired);
        assert_eq!(d("not_applicable").outcome, KernelOutcome::Expired);
        assert_eq!(d("passed").outcome, KernelOutcome::Uncertain);
        for unknown in ["unchecked", "unavailable"] {
            let draft = d(unknown);
            assert_eq!(draft.outcome, KernelOutcome::Unavailable, "{unknown}");
            assert_eq!(draft.missing, vec!["was_handed_off"], "{unknown}");
        }
    }

    #[test]
    fn member_level_lease_authorization_needs_native_deny_and_a_rebinding_reason() {
        let rebinding = json!({"delivery_ref": "d-1", "sender_binding": "mismatch"});
        let not_live = json!({"delivery_ref": "d-1", "checks": {"live_sender": "failed",
            "grants": "passed", "ancestry": "passed", "project": "passed", "workspace": "passed"}});
        for (native, data) in [("deny", &rebinding), ("expired", &not_live)] {
            let s = stage("drain", "drain", native, data.clone());
            assert_eq!(
                expected_difference(&s, &kernel(KernelOutcome::Allow)),
                Some("member_level_lease_authorization"),
                "{native}"
            );
        }
        // The reverse direction, or a denial without such a reason, is a mismatch.
        let s = stage("drain", "drain", "allow", rebinding.clone());
        assert_eq!(expected_difference(&s, &kernel(KernelOutcome::Deny)), None);
        let s = stage("drain", "drain", "deny", json!({"delivery_ref": "d-1"}));
        assert_eq!(expected_difference(&s, &kernel(KernelOutcome::Allow)), None);
    }

    #[test]
    fn drain_ordering_and_provider_block_apply_only_to_a_native_queue() {
        let fifo = stage(
            "drain",
            "drain",
            "queued",
            json!({"delivery_ref": "d-1", "block": "fifo"}),
        );
        let cap = stage(
            "drain",
            "drain",
            "queued",
            json!({"delivery_ref": "d-1", "block": "cap"}),
        );
        let other = stage(
            "drain",
            "drain",
            "queued",
            json!({"delivery_ref": "d-1", "block": "unknown"}),
        );
        let allow = kernel(KernelOutcome::Allow);
        assert_eq!(
            expected_difference(&fifo, &allow),
            Some("round_robin_order")
        );
        assert_eq!(
            expected_difference(&cap, &allow),
            Some("native_provider_block")
        );
        assert_eq!(expected_difference(&other, &allow), None);
        assert_eq!(
            expected_difference(&fifo, &kernel(KernelOutcome::Deny)),
            None
        );
    }

    #[test]
    fn label_routing_recovery_needs_a_native_allow_and_a_missing_binding() {
        let data = |binding: &str| {
            json!({"from_member_id": "alice", "to_member_id": "bob",
                "label_routing": true, "sender_binding": binding})
        };
        let s = stage("direct_send", "submit", "allow", data("missing"));
        let deny = kernel(KernelOutcome::Deny);
        assert_eq!(
            expected_difference(&s, &deny),
            Some("label_routing_recovery")
        );
        let s = stage("direct_send", "submit", "allow", data("matched"));
        assert_eq!(expected_difference(&s, &deny), None);
        let s = stage("direct_send", "submit", "deny", data("missing"));
        assert_eq!(expected_difference(&s, &kernel(KernelOutcome::Allow)), None);
        let s = stage("capped_send", "submit", "allow", data("missing"));
        assert_eq!(expected_difference(&s, &deny), None);
    }

    #[test]
    fn manual_approval_pending_is_a_native_queue_the_kernel_allows() {
        let s = stage(
            "spawn",
            "submit",
            "queued",
            json!({"parent_member_id": "lead"}),
        );
        assert_eq!(
            expected_difference(&s, &kernel(KernelOutcome::Allow)),
            Some("manual_approval_pending")
        );
        assert_eq!(expected_difference(&s, &kernel(KernelOutcome::Deny)), None);
        let s = stage(
            "spawn",
            "submit",
            "allow",
            json!({"parent_member_id": "lead"}),
        );
        assert_eq!(
            expected_difference(&s, &kernel(KernelOutcome::Queued)),
            None
        );
    }

    #[test]
    fn a_spawn_is_checked_against_the_windows_spawn_policy() {
        // lead → g0 (generated, may spawn).
        let policy = |spawn_policy: Option<serde_json::Value>| -> Policy {
            let mut p = json!({
                "format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "r", "grants": [{"capability": "swarm.spawn"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "r", "provider": "codex"},
                    {"member_id": "g0", "role_id": "r", "provider": "codex",
                        "parent_member_id": "lead"}],
                "concurrency": {"per_provider": {}, "expiry_minutes": 30}});
            if let Some(s) = spawn_policy {
                p["spawn_policy"] = s;
            }
            serde_json::from_value::<PolicyWire>(p)
                .unwrap()
                .to_core()
                .unwrap()
        };
        let limits = |change: serde_json::Value| {
            let mut s = json!({"auto_approve": true, "max_generated_members": 2, "max_depth": 2,
                "allowed_providers": ["codex"]});
            for (k, v) in change.as_object().unwrap() {
                s[k] = v.clone();
            }
            Some(s)
        };
        let at = CapturePoint {
            run_id: "run-1".into(),
            ordinal: 5,
            observed_at: swarm_kernel_core::traits::WallMs(1_000),
        };
        let facts = LiveFacts(Overlay::default());
        let check = |policy: &Policy, native: &str, change: serde_json::Value| {
            let mut data = json!({"parent_member_id": "lead", "new_member_id": "m1",
                "provider": "codex", "requested_grants": []});
            for (k, v) in change.as_object().unwrap() {
                if v.is_null() {
                    data.as_object_mut().unwrap().remove(k);
                } else {
                    data[k] = v.clone();
                }
            }
            evaluate(
                policy,
                &facts,
                &at,
                &stage("spawn", "submit", native, data),
                false,
            )
        };
        let denied = |e: &Evaluation, cause: &'static str| {
            assert_eq!(e.kernel.outcome, KernelOutcome::Deny);
            assert_eq!(e.kernel.cause, Some(code(cause)));
            assert_eq!(e.classification, Classification::Match, "{cause}");
        };
        let incomplete = |e: &Evaluation, missing: &'static str| {
            assert_eq!(e.kernel.outcome, KernelOutcome::Allow, "{missing}");
            assert_eq!(
                e.classification,
                Classification::incomplete([code(missing)])
            );
        };
        let inside = policy(limits(json!({})));
        assert_eq!(
            check(&inside, "allow", json!({})).classification,
            Classification::Match
        );
        for (change, data, cause) in [
            (json!({"auto_approve": false}), json!({}), "disabled"),
            (json!({"max_generated_members": 1}), json!({}), "count"),
            // The kernel's own chain decides, whatever `depth` the stage names.
            (
                json!({"max_depth": 1}),
                json!({"parent_member_id": "g0", "depth": 1}),
                "depth",
            ),
            (json!({}), json!({"provider": "claude"}), "provider"),
            (
                json!({"rate": {"window_minutes": 10, "max_spawns": 1}}),
                json!({"spawned_in_window": 1}),
                "rate",
            ),
            // Several reasons: the first in order is the cause.
            (
                json!({"max_depth": 0, "allowed_providers": []}),
                json!({}),
                "depth",
            ),
        ] {
            denied(&check(&policy(limits(change)), "deny", data), cause);
        }
        // Missing inputs, and a repeat for a live child of the same parent.
        incomplete(
            &check(&policy(None), "allow", json!({})),
            "spawn_policy_missing",
        );
        incomplete(
            &check(&inside, "allow", json!({"provider": null})),
            "provider",
        );
        incomplete(
            &check(&inside, "allow", json!({"new_member_id": "g0"})),
            "spawn_request_unknown",
        );
        let rated = policy(limits(
            json!({"rate": {"window_minutes": 10, "max_spawns": 1}}),
        ));
        incomplete(&check(&rated, "allow", json!({})), "spawned_in_window");
        // Authorization comes first, also without a spawn_policy.
        let e = check(
            &policy(None),
            "deny",
            json!({"requested_grants": [{"capability": "team.message", "scope": "*"}]}),
        );
        assert_eq!(e.kernel.outcome, KernelOutcome::Deny);
        assert_eq!(e.classification, Classification::Match);
        // `propose` keeps the decision of an authorized spawn, whatever the limits say.
        let propose = policy(limits(
            json!({"auto_approve": false, "out_of_policy": "propose"}),
        ));
        assert_eq!(
            check(&propose, "queued", json!({})).classification,
            Classification::ExpectedDifference {
                code: code("manual_approval_pending")
            }
        );
    }

    #[test]
    fn effect_only_stages_are_recorded_only() {
        let handoff = json!({"delivery_ref": "d-1", "paseo_attempted": true});
        for s in [
            stage("direct_send", "handoff", "handed_off", handoff.clone()),
            stage("drain", "handoff", "handed_off", handoff),
            stage(
                "direct_send",
                "outcome",
                "handed_off",
                json!({"ledger_marker": "written"}),
            ),
            stage(
                "drain",
                "outcome",
                "handed_off",
                json!({"delivery_ref": "d-1"}),
            ),
            stage(
                "spawn",
                "outcome",
                "allow",
                json!({"parent_member_id": "lead"}),
            ),
            stage(
                "agent_turn",
                "outcome",
                "allow",
                json!({"agent_ref": "a", "wake_source": "turn"}),
            ),
        ] {
            assert!(recorded_only(&s), "{:?} {:?}", s.operation, s.stage);
        }
        for s in [
            stage("direct_send", "submit", "allow", json!({})),
            stage("feed", "outcome", "allow", json!({"source": "available"})),
            stage(
                "spawn",
                "submit",
                "allow",
                json!({"parent_member_id": "lead"}),
            ),
        ] {
            assert!(!recorded_only(&s), "{:?} {:?}", s.operation, s.stage);
        }
    }
}
