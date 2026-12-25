//! Rules of the Paseo migration extension (SPEC §15.12) that read policy grants.
//!
//! This is the only core module that names Paseo. The kernel never interprets an
//! extension capability in format 2 (SPEC §15.6): there the guide answers are the
//! presence of `paseo:read` and `paseo:swarm.propose`. Format 1 (0.3, removed in
//! H1-7) keeps the plugin's guide rules (`canReadModelGuide`, `canProposeModelGuide`):
//! the Orchestrator's default rules include guide access, and `paseo.read` or
//! `swarm.propose` grant guide reading.

pub mod plan;
pub mod shadow;
pub mod switch;

use crate::authz::{Decision, DenyReason, Liveness, Membership, actor_chain, holds};
use crate::ids::MemberId;
use crate::operator::GateKind;
use crate::policy::{Grant, PolicyFormat};
use crate::traits::PrincipalRef;

/// `paseo:read`: format 1's `paseo.read`, whose scope strings are the plugin's tool
/// names.
pub const READ: &str = "paseo:read";
/// `paseo:swarm.propose`: format 1's `swarm.propose`.
pub const PROPOSE: &str = "paseo:swarm.propose";

/// Methods of the extension that a read grant covers (SPEC §12.4).
pub const READ_METHODS: [&str; 3] = [
    "paseo.shadow.report",
    "paseo.shadow.windows",
    "paseo.shadow.stages",
];

/// The methods of the extension that §12.4 gates, with their grant kind.
pub fn gate_kind(method: &str) -> Option<GateKind> {
    match method {
        "paseo.swarm.register"
        | "paseo.shadow.window.open"
        | "paseo.shadow.window.close"
        | "paseo.shadow.window.discard" => Some(GateKind::Operation),
        m if switches(m) || changes_placement(m) => Some(GateKind::Operation),
        m if READ_METHODS.contains(&m) => Some(GateKind::Read),
        _ => None,
    }
}

/// Every switch needs a grant, in both directions and by every operator (SPEC §12.4).
pub fn switches(method: &str) -> bool {
    method == "paseo.swarm.mode.begin"
}

/// Gated as `policy.commit` is (SPEC §12.4).
pub fn changes_placement(method: &str) -> bool {
    method == "paseo.placement.change"
}

/// The 0.4 name of a format-1 capability name: `paseo.read` and `swarm.propose`
/// become extension capabilities; every other name is unchanged.
pub fn format1_capability(name: &str) -> &str {
    match name {
        "paseo.read" => READ,
        "swarm.propose" => PROPOSE,
        other => other,
    }
}

/// The two guide questions of the plugin's model guide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuideAction {
    Read,
    Propose,
}

/// May `principal` read or propose the model guide? Every link of the actor chain
/// must allow it.
pub fn authorize_guide(
    policy: &dyn Membership,
    liveness: &dyn Liveness,
    principal: &MemberId,
    action: GuideAction,
) -> Decision {
    let format = policy.format();
    let chain = match actor_chain(policy, liveness, principal) {
        Ok(chain) => chain,
        Err(reason) => return Decision::Deny(reason),
    };
    let allowed = chain.iter().all(|link| match format {
        PolicyFormat::V2 => match action {
            GuideAction::Read => holds(link.grants, format, READ, None),
            GuideAction::Propose => holds(link.grants, format, PROPOSE, None),
        },
        PolicyFormat::V1 => {
            let orchestrator = policy.orchestrator() == Some(link.member);
            match action {
                GuideAction::Read => can_read_guide(link.grants, orchestrator),
                GuideAction::Propose => can_propose_guide(link.grants, orchestrator),
            }
        }
    });
    if allowed {
        Decision::Allow
    } else {
        Decision::Deny(DenyReason::NotGranted)
    }
}

/// `canProposeModelGuide` (rule 1: the Orchestrator's default includes guide access).
fn can_propose_guide(grants: Option<&[Grant]>, is_orchestrator: bool) -> bool {
    (is_orchestrator || grants.is_some()) && holds(grants, PolicyFormat::V1, PROPOSE, None)
}

/// `canReadModelGuide` (rule 2: `paseo.read` also grants `guide.read`).
fn can_read_guide(grants: Option<&[Grant]>, is_orchestrator: bool) -> bool {
    can_propose_guide(grants, is_orchestrator)
        || ((is_orchestrator || grants.is_some()) && holds(grants, PolicyFormat::V1, READ, None))
}

/// Who set the placement of a Swarm with the audited event `kind`: the operator of a change
/// or of a switch to `kernel`, or the driver whose `workspace` intent was done. `None`: the
/// event sets none. `Some(None)`: it does not say who.
pub fn placed_by(kind: &str, detail: &str) -> Option<Option<PrincipalRef>> {
    let who = match kind {
        "placement.change" => detail.rsplit_once(" by ").map(|(_, who)| who),
        "swarm.mode.commit" => {
            let (_, after) = detail.split_once(" to kernel by ")?;
            after.split(' ').next()
        }
        "intent.done" if detail.contains(" kind workspace ") => {
            detail.rsplit_once(" by ").map(|(_, who)| who)
        }
        _ => return None,
    };
    Some(who.and_then(|who| {
        let operator = who.parse().map(PrincipalRef::Operator);
        operator
            .or_else(|_| who.parse().map(PrincipalRef::Driver))
            .ok()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::tests::{all_live, ext, id, sample};
    use crate::ids::RoleId;
    use crate::policy::{Concurrency, Member, MemberOrigin, Policy, PolicyParts, Role};

    /// The texts are those that the audit writes.
    #[test]
    fn the_audit_says_who_set_the_placement() {
        let op = "op_0123456789ABCDEFGHJKMNPQRS";
        let drv = "drv_0123456789ABCDEFGHJKMNPQRS";
        let int = "int_0123456789ABCDEFGHJKMNPQRS";
        let by = |id: &str| {
            let op = id.parse().map(PrincipalRef::Operator);
            op.or_else(|_| id.parse().map(PrincipalRef::Driver)).ok()
        };
        for (kind, detail, want) in [
            (
                "placement.change",
                format!("placement_revision 3 rebind 2 by {op}"),
                Some(by(op)),
            ),
            (
                "swarm.mode.commit",
                format!("transition t to kernel by {op} auth_method - grant - mode_revision 2"),
                Some(by(op)),
            ),
            (
                "intent.done",
                format!("intent {int} kind workspace lease_epoch 1 by {drv}"),
                Some(by(drv)),
            ),
            // Nobody that can be read: the human has to look.
            (
                "placement.change",
                "placement_revision 3 rebind 2 by x".into(),
                Some(None),
            ),
            ("placement.change", String::new(), Some(None)),
            (
                "swarm.mode.commit",
                "transition t to kernel by ".into(),
                Some(None),
            ),
            (
                "intent.done",
                format!("intent {int} kind workspace "),
                Some(None),
            ),
            // What sets none.
            (
                "swarm.mode.commit",
                format!("transition t to native native_mode off by {op} auth_method -"),
                None,
            ),
            (
                "intent.done",
                format!("intent {int} kind publish lease_epoch 1 by {drv}"),
                None,
            ),
            (
                "intent.failed",
                format!("intent {int} kind workspace lease_epoch 1 by {drv}"),
                None,
            ),
        ] {
            assert_eq!(placed_by(kind, &detail), want, "{kind} {detail}");
        }
    }

    fn guide(p: &Policy, who: &str, action: GuideAction) -> bool {
        authorize_guide(p, &all_live(p), &id(who), action).is_allowed()
    }

    #[test]
    fn format1_orchestrator_default_includes_guide_access_and_others_do_not() {
        let p = sample();
        assert!(guide(&p, "lead", GuideAction::Read));
        assert!(guide(&p, "lead", GuideAction::Propose));
        assert!(!guide(&p, "dev", GuideAction::Read));
        assert!(!guide(&p, "dev", GuideAction::Propose));
        assert!(!guide(&p, "mute", GuideAction::Read));
    }

    #[test]
    fn format1_paseo_read_grants_guide_read_only() {
        let p = sample();
        assert!(guide(&p, "reader", GuideAction::Read));
        assert!(!guide(&p, "reader", GuideAction::Propose));
        assert!(guide(&p, "proposer", GuideAction::Read));
        assert!(guide(&p, "proposer", GuideAction::Propose));
    }

    #[test]
    fn format1_names_map_to_extension_capabilities() {
        assert_eq!(format1_capability("paseo.read"), READ);
        assert_eq!(format1_capability("swarm.propose"), PROPOSE);
        assert_eq!(format1_capability("files.read"), "files.read");
    }

    /// Format 2: presence only; the Orchestrator and default rules give nothing.
    #[test]
    fn format2_guide_answers_are_presence_only() {
        let member = |name: &str, role: &str| Member {
            id: id(name),
            role: RoleId::parse(role).unwrap(),
            pool: None,
            origin: MemberOrigin::Configured,
        };
        let role = |name: &str, grants: Option<Vec<Grant>>| Role {
            id: RoleId::parse(name).unwrap(),
            grants,
        };
        let p = Policy::new(PolicyParts {
            format: PolicyFormat::V2,
            orchestrator: Some(id("lead")),
            roles: vec![
                role("default", None),
                role("reader", Some(vec![ext(READ, Some(&["list_models"]))])),
                role("proposer", Some(vec![ext(PROPOSE, None)])),
            ],
            members: vec![
                member("lead", "default"),
                member("reader", "reader"),
                member("proposer", "proposer"),
            ],
            concurrency: Concurrency {
                pools: Default::default(),
                expiry_minutes: 30,
            },
            spawn_policy: None,
            contact_members: vec![],
        })
        .unwrap();
        assert!(!guide(&p, "lead", GuideAction::Read));
        assert!(!guide(&p, "lead", GuideAction::Propose));
        assert!(guide(&p, "reader", GuideAction::Read));
        assert!(!guide(&p, "reader", GuideAction::Propose));
        // Proposing does not imply reading in format 2.
        assert!(!guide(&p, "proposer", GuideAction::Read));
        assert!(guide(&p, "proposer", GuideAction::Propose));
    }
}
