//! Every way in which a row that a start compares with the log ends, and the event that says so
//! (SPEC §15.11). The harness holds each call of each test to these two lists, so a new way
//! without an entry fails. `older_rows.rs` of the store goes each way, puts the older row back
//! and starts.

use std::fmt::Write as _;

use swarm_kernel_store::{Ends, Giving};

use crate::backend::FixtureStore;

/// The table, and the event by which a start knows an older row of it.
pub const NAMED: &[(&str, &str)] = &[
    ("credentials", "credential.expired"),
    ("credentials", "credential.revoked"),
    ("deliveries", "delivery.authorization_lost"),
    ("deliveries", "delivery.deadline"),
    ("deliveries", "delivery.downgraded"),
    ("deliveries", "delivery.lapsed"),
    ("deliveries", "delivery.leaked"),
    ("deliveries", "delivery.leased"),
    ("deliveries", "delivery.member_terminated"),
    ("deliveries", "delivery.resolved"),
    ("deliveries", "delivery.stranded"),
    ("deliveries", "delivery.switch_abandoned"),
    ("deliveries", "driver.reconcile"),
    ("deliveries", "driver.report"),
    ("deliveries", "message.consumed"),
    ("grants", "driver.attached"),
    ("intents", "intent.abandoned"),
    ("intents", "intent.dependency_failed"),
    ("intents", "intent.done"),
    ("intents", "intent.expired"),
    ("intents", "intent.leased"),
    ("intents", "intent.reconcile"),
    ("intents", "intent.refused"),
    ("intents", "intent.superseded"),
    ("lineage", "member.terminated"),
    ("operator_passphrase", "operator.passphrase.changed"),
    ("operator_passphrase", "operator.passphrase.set"),
    ("operator_passphrase", "principal.rotated"),
    ("paseo_handbacks", "swarm.handback.consumed"),
    ("paseo_swarm_transitions", "swarm.mode.abort"),
    ("paseo_swarm_transitions", "swarm.mode.commit"),
    ("paseo_swarms", "swarm.mode.commit"),
    ("policies", "policy.committed"),
    ("principals", "principal.revoked"),
    ("principals", "principal.rotated"),
    ("proposals", "member.approve"),
    ("proposals", "member.proposal_expired"),
    ("proposals", "member.proposal_superseded"),
    ("proposals", "member.reject"),
    ("sessions", "session.bound"),
    ("sessions", "session.ended"),
    ("sessions", "session.opened"),
    ("sessions", "session.suspended"),
];

/// A row that ends without an event that a start could know it by.
#[derive(Debug)]
pub struct Quiet {
    pub table: &'static str,
    /// The state of a delivery before.
    pub from: &'static str,
    /// An event of the same call. For a delivery it names the delivery.
    pub beside: &'static str,
    /// Why the older row gives nothing back without an operator.
    pub why: &'static str,
}

pub const QUIET: &[Quiet] = &[
    Quiet {
        table: "intents",
        from: "",
        beside: "member.terminated",
        why: "the member is over, so the start ends its open intents again",
    },
    Quiet {
        table: "deliveries",
        from: "uncertain",
        beside: "delivery.deadline",
        why: "its deadline has passed, so the next pass of the timer ends it again",
    },
    Quiet {
        table: "deliveries",
        from: "uncertain",
        beside: "driver.report",
        why: "nobody leases it; an operator can requeue it (K-WRITE-COMPARE)",
    },
    Quiet {
        table: "deliveries",
        from: "uncertain",
        beside: "driver.reconcile",
        why: "nobody leases it; an operator can requeue it (K-WRITE-COMPARE)",
    },
];

/// What gives something now, for [`check`] after the call.
pub fn before<S: FixtureStore>(store: &S) -> Option<Giving> {
    store.giving()
}

/// Holds what `call` ended to the two lists.
pub fn check<S: FixtureStore>(store: &S, call: &str, before: Option<Giving>) {
    let Some(before) = before else {
        return;
    };
    let new = unknown(&store.ends_since(before));
    assert!(new.is_empty(), "{call} ends rows in a new way:\n{new}");
}

fn unknown(ends: &Ends) -> String {
    let mut out = String::new();
    for (table, event) in &ends.named {
        if !NAMED.contains(&(*table, event.as_str())) {
            writeln!(out, "{table} by {event}: no entry in NAMED").ok();
        }
    }
    for s in &ends.silent {
        let known =
            |q: &Quiet| q.table == s.table && q.from == s.from && s.events.contains(q.beside);
        if !QUIET.iter().any(known) {
            writeln!(out, "no event names the end of {s:?}").ok();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use swarm_kernel_store::Silent;

    /// What the guard lets through, and what it stops.
    #[test]
    fn only_a_listed_end_is_known() {
        let quiet = |from: &str, event: &str| Ends {
            named: BTreeSet::new(),
            silent: vec![Silent {
                table: "deliveries",
                from: from.to_owned(),
                row: "x".to_owned(),
                events: BTreeSet::from([event.to_owned()]),
            }],
        };
        let named = |table: &'static str, event: &str| Ends {
            named: BTreeSet::from([(table, event.to_owned())]),
            silent: Vec::new(),
        };
        assert_eq!(unknown(&Ends::default()), "");
        assert_eq!(unknown(&named("grants", "driver.attached")), "");
        assert_eq!(unknown(&quiet("uncertain", "delivery.deadline")), "");
        for new in [
            named("grants", "session.ended"),
            named("intents", "driver.attached"),
            quiet("queued", "delivery.deadline"),
            quiet("uncertain", "delivery.leased"),
        ] {
            assert_eq!(unknown(&new).lines().count(), 1, "{new:?}");
        }
    }
}
