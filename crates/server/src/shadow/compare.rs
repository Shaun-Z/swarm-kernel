//! The comparator (SPEC §13.5): the kernel's own decision for one stage, computed
//! with the core rules against the window's policy snapshot and the facts that
//! precede the stage in capture order, and the classification against the native
//! decision. It never reads or writes delivery state.

use swarm_kernel_core::authz::{Action, Decision as CoreDecision, DenyReason, Liveness, authorize};
use swarm_kernel_core::ids::MemberId;
use swarm_kernel_core::policy::{Grant, Policy};
use swarm_kernel_core::shadow::CapturePoint;
use swarm_kernel_proto::shadow::{
    Apply, Check, Classification, Code, Drain, DrainBlock, EndpointBinding, Expiry, FactKind,
    KernelOutcome, ModelGuide, ModelGuideAction, NativeOutcome, Operation, PlacementChange,
    SendSubmit, Spawn, SpawnApproval, StageData, StageName, StageObservation, Terminate,
    TerminateScope,
};
use swarm_kernel_proto::wire::{PolicyWire, grant_to_core};

/// Identifies the evaluation code; stored with every comparison so a later
/// comparator can re-classify without new input (SPEC §13.5).
pub const COMPARATOR_VERSION: &str = "kernel-0.2.0/1";

/// What the comparator knows about a member from facts before the stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberFacts {
    /// `Some(true)` bound and live, `Some(false)` archived or retired, `None` unknown.
    pub live: Option<bool>,
    pub agent_ref: Option<String>,
    /// Occupancy busy (`running`, `awaiting_permission`, `initializing`).
    pub busy: Option<bool>,
    pub reserved: Option<bool>,
}

/// Fact lookups in capture order, provided by the method over the store.
pub trait Facts {
    fn member(&self, member: &str, before: &CapturePoint) -> MemberFacts;
    /// Whether a recorded spawn stage of this window queued `proposal_ref`.
    fn proposal_pending(&self, proposal_ref: &str) -> bool;
    /// The committed policy digest of `revision`, if the kernel still has it.
    fn committed_digest(&self, revision: u64) -> Option<String>;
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
}

impl Draft {
    fn decided(outcome: KernelOutcome, cause: Option<&'static str>) -> Self {
        Self {
            outcome,
            cause,
            missing: Vec::new(),
        }
    }

    fn unavailable(missing: &'static str) -> Self {
        Self {
            outcome: KernelOutcome::Unavailable,
            cause: None,
            missing: vec![missing],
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
    let Ok(actor) = MemberId::parse(actor) else {
        return Draft::unavailable("facts_missing");
    };
    let live = FactLiveness {
        facts,
        before,
        unknown: std::cell::RefCell::new(Vec::new()),
    };
    let decision = authorize(policy, &live, &actor, action);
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

/// Drain eligibility with the core rules: authorization, then the provider cap, the
/// recipient's occupancy, and FIFO position.
fn drain(policy: &Policy, facts: &dyn Facts, at: &CapturePoint, d: &Drain) -> Draft {
    let (Some(from), Some(to)) = (member(&d.from_member_id), member(&d.to_member_id)) else {
        return Draft::unavailable("endpoints_missing");
    };
    let mut draft = authz(policy, facts, at, from.as_str(), Action::MessageSend { to });
    if draft.outcome != KernelOutcome::Allow {
        return draft;
    }
    if let (Some(cap), Some(running), Some(reserved)) = (d.cap, d.running, d.reserved)
        && running.get().saturating_add(reserved.get()) >= cap.get()
    {
        draft.outcome = KernelOutcome::Queued;
        draft.cause = Some("cap");
        return draft;
    }
    let recipient = facts.member(to.as_str(), at);
    match recipient.busy {
        Some(true) => {
            draft.outcome = KernelOutcome::Queued;
            draft.cause = Some("recipient_busy");
            return draft;
        }
        Some(false) => {}
        None => draft.missing.push("facts_missing"),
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
    authz(
        policy,
        facts,
        at,
        d.parent_member_id.0.as_str(),
        Action::MemberSpawn { grants: &requested },
    )
}

fn spawn_approval(facts: &dyn Facts, d: &SpawnApproval) -> Draft {
    if facts.proposal_pending(d.proposal_ref.as_str()) {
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
        ModelGuideAction::Read | ModelGuideAction::List => Action::GuideRead,
        ModelGuideAction::Propose | ModelGuideAction::Review => Action::GuidePropose,
    };
    authz(policy, facts, at, actor.as_str(), action)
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
        (StageData::SpawnApproval(d), _, StageName::Submit) => spawn_approval(facts, d),
        (StageData::Terminate(d), _, StageName::Submit) => terminate(policy, facts, at, d),
        (StageData::ModelGuide(d), _, StageName::Submit) => model_guide(policy, facts, at, d),
        (StageData::Apply(d), _, s) => apply(facts, s, d),
        (StageData::PlacementChange(d), _, StageName::Submit) => {
            placement(policy, facts, at, std::slice::from_ref(d))
        }
        (StageData::PlacementChanges(d), _, StageName::Submit) => {
            placement(policy, facts, at, &d.changes)
        }
        (StageData::Projection(_), _, _) => Draft::unavailable("evaluator_unavailable"),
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
/// included. Two outcome stages keep their own rule: `apply` compares the committed
/// digest there, and `feed`/`status` stay `incomplete` / `evaluator_unavailable`
/// until their evaluators exist.
fn recorded_only(stage: &StageObservation) -> bool {
    match stage.data {
        StageData::Apply(_) | StageData::Projection(_) => false,
        _ => matches!(stage.stage, StageName::Handoff | StageName::Outcome),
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
        Classification::Match
    } else if let Some(c) = expected_difference(stage, &draft) {
        Classification::ExpectedDifference { code: code(c) }
    } else {
        Classification::Mismatch {
            code: code("decision_differs"),
        }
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
    use swarm_kernel_proto::shadow::Observation;

    fn stage(op: &str, stage: &str, native: &str, data: Value) -> StageObservation {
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
