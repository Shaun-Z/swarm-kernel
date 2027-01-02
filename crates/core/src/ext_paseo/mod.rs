//! Rules of the Paseo migration extension (SPEC §15.12) that read policy grants.
//!
//! This is the only core module that names Paseo. The kernel never interprets an
//! extension capability (SPEC §15.6): whether a member may read or propose the model
//! guide is the presence of `paseo:read` or `paseo:swarm.propose`.

pub mod other_events;
pub mod plan;
pub mod shadow;
pub mod switch;

use crate::operator::GateKind;

/// Reading the model guide; its scope strings are the plugin's tool names.
pub const READ: &str = "paseo:read";
/// Proposing a change of the model guide.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::tests::{all_live, id, sample};
    use crate::authz::{Action, authorize};

    /// Presence only: neither the Orchestrator nor the default rules give anything, and
    /// proposing does not imply reading.
    #[test]
    fn guide_answers_are_presence_only() {
        let p = sample();
        for (who, read, propose) in [
            ("lead", false, false),
            ("dev", false, false),
            ("mute", false, false),
            ("reader", true, false),
            ("proposer", false, true),
        ] {
            let can = |kind: &str| {
                let action = Action::Capability { kind, scope: None };
                authorize(&p, &all_live(&p), &id(who), action).is_allowed()
            };
            assert_eq!((can(READ), can(PROPOSE)), (read, propose), "{who}");
        }
    }
}
