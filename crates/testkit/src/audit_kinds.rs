//! Every kind of audit event with who the event names (SPEC §8 "Audit"). A kind that can name
//! either has all its details here. The harness refuses a kind or a detail that is not here,
//! and `vector_runner.rs` compares the table with the sources of the kernel. It is written by
//! hand and not taken from the code that it checks.

/// Who an event of a kind names when a call of somebody wrote it. The timers and the start of
/// the kernel name the kernel in every event.
#[derive(Clone, Copy, Debug)]
pub enum Cause {
    /// The caller.
    Call,
    /// The kernel: the call was only the first to notice it.
    Kernel,
    /// Either, by the detail: every one that the kernel writes, `*` for a word that varies,
    /// and whether it is the kernel's.
    Both(&'static [(&'static str, bool)]),
}

use Cause::{Both, Call, Kernel};

const KERNEL: bool = true;
const CALL: bool = false;

pub const AUDIT_KINDS: &[(&str, Cause)] = &[
    ("capability.checked", Call),
    ("credential.ended", Call),
    ("credential.expired", Kernel),
    ("credential.issued", Call),
    ("credential.revoked", Call),
    ("delivery.authorization_lost", Kernel),
    ("delivery.deadline", Kernel),
    ("delivery.downgraded", Call),
    // The first is a lease whose time ran out. A lapse can strand the delivery as well.
    (
        "delivery.lapsed",
        Both(&[
            ("*", KERNEL),
            ("* attachment * attach_epoch * gone", KERNEL),
            ("* attachment * attach_epoch * revoked", CALL),
            ("* stranded reason owner_changed", KERNEL),
            (
                "* attachment * attach_epoch * gone stranded reason owner_changed",
                KERNEL,
            ),
            (
                "* attachment * attach_epoch * revoked stranded reason owner_changed",
                CALL,
            ),
            ("* stranded reason owner_changed session unreadable", KERNEL),
            (
                "* attachment * attach_epoch * gone stranded reason owner_changed session unreadable",
                KERNEL,
            ),
            (
                "* attachment * attach_epoch * revoked stranded reason owner_changed session unreadable",
                CALL,
            ),
        ]),
    ),
    ("delivery.leaked", Call),
    ("delivery.leased", Call),
    ("delivery.member_terminated", Call),
    ("delivery.resolved", Call),
    (
        "delivery.stranded",
        Both(&[
            (
                "* member * after authority_change reason owner_changed",
                CALL,
            ),
            ("* member * after lease reason owner_changed", KERNEL),
            ("* member * after left_over reason owner_changed", KERNEL),
            ("* member * after session_change reason owner_changed", CALL),
            ("* member * after member_end reason member_terminated", CALL),
        ]),
    ),
    ("delivery.switch_abandoned", Call),
    ("driver.attach.stale_worker", Call),
    ("driver.attached", Call),
    ("driver.detached", Call),
    ("driver.reconcile", Call),
    ("driver.report", Call),
    ("driver.report.conflict", Call),
    ("intent.abandoned", Call),
    ("intent.dependency_failed", Call),
    ("intent.done", Call),
    ("intent.expired", Kernel),
    ("intent.issued", Call),
    (
        "intent.lapsed",
        Both(&[
            ("intent * lease_epoch * attachment_gone state *", KERNEL),
            ("intent * lease_epoch * attachment_revoked state *", CALL),
            ("intent * lease_epoch * lease_ttl state *", KERNEL),
        ]),
    ),
    ("intent.leased", Call),
    ("intent.reconcile", Call),
    ("intent.reconcile.ignored", Call),
    ("intent.refused", Call),
    ("intent.refused.cleanup", Call),
    ("intent.report_after_abandon", Call),
    ("intent.resolve", Call),
    (
        "intent.superseded",
        Both(&[
            ("intent * kind * after leaked cleanup *", CALL),
            ("intent * kind * member * generation *", KERNEL),
            ("intent * kind * member * reason session_open", CALL),
            ("intent * kind * member removed", CALL),
            (
                "intent * kind * reason binding_in_use another session",
                KERNEL,
            ),
            (
                "intent * kind * reason binding_in_use in another swarm",
                KERNEL,
            ),
            ("intent * kind * reason binding_in_use session *", KERNEL),
            ("intent * kind * reason downgraded", CALL),
            ("intent * kind * reason switch_abandoned", CALL),
            ("intent * kind * session *", CALL),
            ("intent * kind * session * reason bound_again", CALL),
            (
                "intent * kind create member * reason member_has_session",
                KERNEL,
            ),
        ]),
    ),
    ("intent.uncertain", Call),
    ("member.approve", Call),
    ("member.available", Call),
    ("member.imported", Call),
    ("member.probing", Call),
    ("member.proposal_expired", Kernel),
    (
        "member.proposal_superseded",
        Both(&[
            ("proposal * member * admitted another way", KERNEL),
            ("proposal * member * offline downgrade", CALL),
            ("proposal * member * out_of_policy refuse", CALL),
            ("proposal * member * stop_all", CALL),
            ("proposal * member * switch to native", CALL),
            ("proposal * parent * terminated", CALL),
        ]),
    ),
    ("member.reject", Call),
    ("member.reset", Call),
    ("member.spawn", Call),
    ("member.terminate", Call),
    ("member.terminated", Call),
    ("member.unarchived", Call),
    ("member.unavailable", Call),
    ("message.admitted", Call),
    ("message.consumed", Call),
    ("message.exposed", Call),
    ("operator.grant.consumed", Call),
    ("operator.grant.deleted", Call),
    ("operator.grant.issued", Call),
    ("operator.grant.purged", Kernel),
    ("operator.passphrase.attempt", Call),
    ("operator.passphrase.changed", Call),
    ("operator.passphrase.failed", Call),
    ("operator.passphrase.nobodys_deleted", Kernel),
    ("operator.passphrase.recovered", Call),
    ("operator.passphrase.set", Call),
    ("placement.change", Call),
    ("policy.committed", Call),
    ("policy.kept", Call),
    ("policy.plan", Call),
    ("principal.created", Call),
    ("principal.leaked", Call),
    ("principal.revoked", Call),
    ("principal.rotated", Call),
    ("retention.pruned", Kernel),
    ("revocation.lifecycle_unsettled", Call),
    ("session.accepted", Call),
    ("session.bound", Call),
    ("session.ended", Call),
    ("session.lifecycle_unsettled", Call),
    ("session.opened", Call),
    ("session.suspended", Call),
    ("shadow.window.closed", Call),
    ("shadow.window.discarded", Call),
    ("shadow.window.opened", Call),
    ("swarm.adopted", Call),
    ("swarm.created", Call),
    ("swarm.handback.consumed", Call),
    ("swarm.left_over_settled", Kernel),
    ("swarm.mode.abort", Call),
    ("swarm.mode.begin", Call),
    ("swarm.mode.commit", Call),
    ("swarm.mode.settle", Call),
    ("swarm.registered", Call),
];

/// Whether an event that a call wrote names the kernel. `None`: the table does not have the
/// kind, or not this detail of a kind with both causes.
pub fn is_the_kernels(kind: &str, detail: &str) -> Option<bool> {
    let cause = AUDIT_KINDS.iter().find(|(k, _)| *k == kind)?.1;
    match cause {
        Call => Some(false),
        Kernel => Some(true),
        Both(details) => {
            let mut of = details.iter().filter(|(d, _)| fits(d, detail));
            // Two that fit would leave it open whose the event is.
            of.next().filter(|_| of.next().is_none()).map(|(_, k)| *k)
        }
    }
}

/// Whether `detail` has the words of `pattern`, any word for a `*`.
fn fits(pattern: &str, detail: &str) -> bool {
    let (mut want, mut have) = (pattern.split(' '), detail.split(' '));
    loop {
        match (want.next(), have.next()) {
            (None, None) => return true,
            (Some("*"), Some(word)) if !word.is_empty() => {}
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_listed_detail_says_whose_a_kind_with_both_causes_is() {
        use super::is_the_kernels as of;

        assert_eq!(of("delivery.lapsed", "dlv_1"), Some(true));
        let lapsed = "dlv_1 attachment drv_1 attach_epoch 2";
        assert_eq!(of("delivery.lapsed", &format!("{lapsed} gone")), Some(true));
        assert_eq!(
            of("delivery.lapsed", &format!("{lapsed} revoked")),
            Some(false)
        );
        for new in ["", "dlv_1 x", lapsed, &format!("{lapsed} lost")] {
            assert_eq!(of("delivery.lapsed", new), None, "{new:?}");
        }
        assert_eq!(of("delivery.new", "dlv_1"), None);
    }

    #[test]
    fn no_detail_fits_two_entries() {
        for (kind, cause) in AUDIT_KINDS {
            let Both(details) = cause else { continue };
            for (detail, kernels) in *details {
                let one = detail.replace('*', "x");
                assert_eq!(is_the_kernels(kind, &one), Some(*kernels), "{kind}: {one}");
            }
        }
    }
}
