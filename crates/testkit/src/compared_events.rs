//! The form of every audit event that a start compares with the rows (SPEC §15.11), up to the
//! last field that the comparison reads. The harness refuses an event of these kinds that has
//! another form, and a unit test of the store fills each form with the most hostile values and
//! reads the same facts back. It is written by hand and not taken from the code that it checks.
//!
//! A form is made of words. `<…>` stands for a value, `…` at the end for anything or nothing:
//!
//! - `<id>`, `<principal>`: an ID that the kernel gave, `<n>`: a number or `unreadable`,
//! - `<member>`: a name that somebody chose, which has no space (SPEC §7.1), and `<word>`:
//!   another word,
//! - `<text>`: any printable text that somebody chose, also with spaces. What follows it has to
//!   be read from its last place in the detail.

pub const COMPARED_EVENTS: &[(&str, &[&str])] = &[
    ("credential.expired", &["credential <id> …"]),
    ("credential.revoked", &["credential <id> …"]),
    (
        "delivery.authorization_lost",
        &["<id>", "<id> stranded reason owner_changed"],
    ),
    (
        "delivery.deadline",
        &["<id>", "<id> stranded reason owner_changed"],
    ),
    (
        "delivery.downgraded",
        &[
            "<id> reason downgraded",
            "<id> reason downgraded stranded reason owner_changed",
        ],
    ),
    (
        "delivery.lapsed",
        &[
            "<id>",
            "<id> stranded reason owner_changed",
            "<id> attachment <principal> attach_epoch <n> revoked",
            "<id> attachment <principal> attach_epoch <n> revoked stranded reason owner_changed",
            "<id> attachment <principal> attach_epoch <n> gone",
            "<id> attachment <principal> attach_epoch <n> gone stranded reason owner_changed",
        ],
    ),
    ("delivery.leased", &["<principal> epoch <n>"]),
    (
        "delivery.member_terminated",
        &[
            "<id> reason member_terminated",
            "<id> reason member_terminated stranded reason owner_changed",
            "<id> reason member_terminated stranded reason owner_changed session unreadable",
        ],
    ),
    (
        "delivery.resolved",
        &[
            "<principal> Requeue …",
            "<principal> Abandon …",
            "<principal> Cancel …",
        ],
    ),
    (
        "delivery.stranded",
        &["<id> member <member> after <word> reason <word>"],
    ),
    (
        "delivery.switch_abandoned",
        &[
            "<id> reason switch_abandoned",
            "<id> reason switch_abandoned stranded reason owner_changed",
        ],
    ),
    (
        "driver.attached",
        &["<principal> worker_generation <n> driver_epoch <n> attach_epoch <n> …"],
    ),
    (
        "driver.reconcile",
        &[
            "<principal> epoch <n> state queued",
            "<principal> epoch <n> state uncertain",
            "<principal> epoch <n> state uncertain stranded reason owner_changed",
            "<principal> epoch <n> state handed_off",
            "<principal> epoch <n> state failed",
        ],
    ),
    (
        "driver.report",
        &[
            "<principal> epoch <n> state queued",
            "<principal> epoch <n> state uncertain",
            "<principal> epoch <n> state uncertain stranded reason owner_changed",
            "<principal> epoch <n> state handed_off",
            "<principal> epoch <n> state failed",
        ],
    ),
    ("intent.abandoned", &["intent <id> …"]),
    ("intent.dependency_failed", &["intent <id> …"]),
    ("intent.done", &["intent <id> …"]),
    ("intent.expired", &["intent <id> …"]),
    ("intent.leased", &["attach_epoch <n> intents <id>"]),
    (
        "intent.reconcile",
        &["intent <id> kind <word> lease_epoch <n> state <word> …"],
    ),
    (
        "intent.refused",
        &["intent <id> kind <word> lease_epoch <n> by <principal> retryable <word> …"],
    ),
    ("intent.superseded", &["intent <id> …"]),
    (
        "member.approve",
        &["proposal <id> member <member> generation <n> …"],
    ),
    ("member.imported", &["member <member> generation <n> …"]),
    ("member.proposal_expired", &["proposal <id> …"]),
    ("member.proposal_superseded", &["proposal <id> …"]),
    ("member.reject", &["proposal <id> …"]),
    (
        "member.spawn",
        &[
            "parent <member> member <member> generation <n> outcome admitted …",
            "parent <member> member <member> outcome refused …",
            "parent <member> member <member> outcome pending …",
        ],
    ),
    ("member.terminated", &["member <member> generation <n> …"]),
    (
        "operator.passphrase.changed",
        &["principal_id <principal> …"],
    ),
    (
        "operator.passphrase.recovered",
        &["principal_id <principal> …"],
    ),
    ("operator.passphrase.set", &["principal_id <principal> …"]),
    ("policy.committed", &["<id> revision <n> digest <word> …"]),
    ("principal.revoked", &["<principal>"]),
    ("principal.rotated", &["<principal>"]),
    ("session.accepted", &["session <id> …"]),
    (
        "session.bound",
        &["session <id> member <member> epoch <n> …"],
    ),
    ("session.ended", &["session <id> …"]),
    ("session.opened", &["member <member> session <id>/<n> …"]),
    ("session.suspended", &["session <id> …"]),
    ("swarm.handback.consumed", &["handback <id> …"]),
    ("swarm.mode.abort", &["transition <id> …"]),
    (
        "swarm.mode.commit",
        &[
            "transition <id> to kernel by <principal> auth_method <word> grant <word> \
             mode_revision <n> …",
            "transition <id> to native native_mode <word> by <principal> auth_method <word> \
             grant <word> mode_revision <n> …",
            "operation <text> to native native_mode <word> by <principal> auth_method <word> \
             grant - offline true mode_revision <n> …",
        ],
    ),
];

/// Whether an event of `kind` can be read whatever somebody chose in it: its detail has one of
/// the forms, or nothing compares the kind.
#[must_use]
pub fn has_its_form(kind: &str, detail: &str) -> bool {
    let of = COMPARED_EVENTS.iter().find(|(k, _)| *k == kind);
    of.is_none_or(|(_, forms)| forms.iter().any(|form| fits(form, detail)))
}

fn fits(form: &str, detail: &str) -> bool {
    if let Some((before, after)) = form.split_once("<text>") {
        let fixed = after.split('<').next().unwrap_or_default();
        return detail
            .strip_prefix(before)
            .and_then(|rest| Some(rest.split_at(rest.rfind(fixed)?).1))
            .is_some_and(|rest| fits(after, rest));
    }
    let mut have = detail.split(' ');
    for want in form.split(' ') {
        if want == "…" {
            return true;
        }
        let Some(word) = have.next() else {
            return false;
        };
        let good = match want {
            "<id>" => word.split(',').all(is_id),
            "<principal>" => is_id(word),
            "<n>" => is_number(word),
            "<id>/<n>" => word
                .split_once('/')
                .is_some_and(|(id, n)| is_id(id) && is_number(n)),
            "<member>" | "<word>" => !word.is_empty(),
            fixed => word == fixed,
        };
        if !good {
            return false;
        }
    }
    have.next().is_none()
}

/// `drv_…`: a short name of lower-case letters and what the kernel drew.
fn is_id(word: &str) -> bool {
    word.split_once('_').is_some_and(|(kind, rest)| {
        !kind.is_empty()
            && kind.bytes().all(|b| b.is_ascii_lowercase())
            && rest.len() >= 26
            && rest.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn is_number(word: &str) -> bool {
    word == "unreadable" || word.parse::<u64>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "drv_0123456789ABCDEFGHJKMNPQRS";

    #[test]
    fn an_event_with_another_form_is_refused() {
        let attached = format!("{ID} worker_generation 1 driver_epoch 2 attach_epoch 3");
        let offline = "native_mode off by op_0123456789ABCDEFGHJKMNPQRS auth_method token \
                       grant - offline true mode_revision 4 driver_epoch 1";
        for (kind, detail, good) in [
            ("principal.rotated", ID.to_owned(), true),
            ("principal.rotated", format!("{ID} x"), false),
            ("principal.rotated", "a name".to_owned(), false),
            ("driver.attached", attached.clone(), true),
            ("driver.attached", format!("{attached} kinds a,b"), true),
            ("driver.attached", format!("{attached}x"), false),
            ("driver.attached", format!("by me {attached}"), false),
            ("member.terminated", "member to generation 1 x".into(), true),
            ("member.terminated", "generation 1".into(), false),
            ("member.terminated", "member a b generation 1".into(), false),
            (
                "swarm.mode.commit",
                format!("operation a to native b to native {offline}"),
                true,
            ),
            (
                "swarm.mode.commit",
                format!("operation a by b {offline}"),
                false,
            ),
            // Nothing compares it.
            ("swarm.registered", "whatever".into(), true),
        ] {
            assert_eq!(has_its_form(kind, &detail), good, "{kind}: {detail}");
        }
    }
}
