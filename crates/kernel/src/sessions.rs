//! `swarm-kernel session list` and `session accept` (SPEC §12.3): what a human sees of the
//! current sessions of a Swarm, and the end of the suspension that
//! `principal rotate --leaked` left on them (SPEC §12.2). Every handle was chosen by
//! whoever bound the session, so none reaches a terminal as it is.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use swarm_kernel_core::binding::SessionOwner;
use swarm_kernel_core::ids::{MemberId, OperatorId, SwarmId};
use swarm_kernel_core::leaked::Origin;
use swarm_kernel_core::operator::{Acceptance, OperatorStore, SeenSession};
use swarm_kernel_core::traits::{ControlStore, PrincipalRef, StoreError, WallMs};
use swarm_kernel_server::{Forms, Service};
use swarm_kernel_store::{ShownSession, SqliteStore};

use crate::operator::{self, Secret, live_operator};
use crate::os::OsRandom;
use crate::summary::{fitted, quoted, shown};
use crate::terminal::Terminal;

/// The command name recorded by a failed passphrase (`operator.passphrase.failed`).
pub const COMMAND: &str = "session accept";

/// Which sessions `session accept` is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Which {
    Members(BTreeSet<MemberId>),
    /// Every suspended one.
    All,
}

/// What stands behind a session: its kind and its handle in the harness.
fn binding(s: &ShownSession) -> (Option<String>, Option<String>) {
    let read =
        || -> Option<Map<String, Value>> { serde_json::from_slice(s.binding.as_deref()?).ok() };
    let Some(parts) = read() else {
        return (None, None);
    };
    let text = |name: &str| parts.get(name).and_then(Value::as_str).map(str::to_owned);
    // A binding that 0.3 wrote names its handle otherwise.
    (text("kind"), text("handle").or_else(|| text("agent_id")))
}

fn unreadable(e: &StoreError) -> String {
    format!("the ledger cannot be read: {e}")
}

/// Where the generated members of the Swarm come from.
type Origins = BTreeMap<MemberId, Origin>;

/// One entry of `session list`.
fn entry(s: &ShownSession, origins: &Origins) -> Value {
    let mut out = Map::new();
    let mut damaged = Vec::new();
    let (kind, handle) = binding(s);
    for (name, value) in [
        ("swarm_id", s.swarm.map(|v| json!(v.to_string()))),
        ("member_id", s.member.as_ref().map(|v| json!(v.to_string()))),
        ("session_id", s.session.map(|v| json!(v.to_string()))),
        ("epoch", s.epoch.map(|v| json!(v.get()))),
        ("owner", s.owner.map(|v| json!(v.to_string()))),
        ("kind", kind.map(Value::String)),
        ("handle", handle.map(Value::String)),
        ("suspended", s.suspended.map(|n| json!(n.is_some()))),
    ] {
        match value {
            Some(v) => {
                out.insert(name.to_owned(), v);
            }
            None => damaged.push(name),
        }
    }
    if let Some(o) = s.member.as_ref().and_then(|m| origins.get(m)) {
        let texts = |by: &BTreeSet<_>| by.iter().map(ToString::to_string).collect::<Vec<_>>();
        let generated = json!({"parent_member_id": o.parent.as_ref().map(MemberId::as_str),
            "asked_by": o.asked_by.as_ref().map(texts),
            "imported": o.asked_by.as_ref().is_some_and(BTreeSet::is_empty),
            "new_agent": o.new_agent, "ends_with_parent": o.ends_with_parent});
        out.insert("generated".to_owned(), generated);
    }
    if !s.sound {
        // The fields read, but not together: a handle that is not one of its owner, or a
        // latest session that another one replaced.
        if damaged.is_empty() {
            damaged.push("session");
        }
        out.insert("damaged".to_owned(), json!(damaged));
    }
    Value::Object(out)
}

/// `session list`: changes nothing.
pub fn list(store: &SqliteStore, swarm: &SwarmId) -> Result<Value, String> {
    let known = match store.swarm(swarm) {
        Ok(found) => found.is_some(),
        // An unreadable record still says that the Swarm exists.
        Err(StoreError::Corrupt(_)) => true,
        Err(e) => return Err(unreadable(&e)),
    };
    if !known {
        return Err(format!("not_found: this ledger has no Swarm {swarm}"));
    }
    let rows = store.show_sessions(swarm).map_err(|e| unreadable(&e))?;
    let origins = store
        .show_origins(swarm, &Forms(&OsRandom))
        .map_err(|e| unreadable(&e))?;
    let entries: Vec<Value> = rows.iter().map(|s| entry(s, &origins)).collect();
    Ok(json!({ "sessions": entries }))
}

/// A suspended session that a human can compare.
struct Offered {
    seen: SeenSession,
    owner: SessionOwner,
    kind: String,
    handle: String,
}

fn offered(s: &ShownSession) -> Option<Offered> {
    let (kind, handle) = binding(s);
    if !s.sound {
        return None;
    }
    Some(Offered {
        seen: SeenSession {
            member: s.member.clone()?,
            session: s.session?,
            epoch: s.epoch?,
            suspended: s.suspended??,
        },
        owner: s.owner?,
        kind: kind?,
        handle: handle?,
    })
}

fn names<'a>(members: impl IntoIterator<Item = &'a MemberId>) -> String {
    let names: Vec<&str> = members.into_iter().map(MemberId::as_str).collect();
    names.join(", ")
}

/// The sessions that `which` names. Each named one has to be there. One whose member the
/// kernel is about to end is not accepted.
fn chosen(
    rows: &[ShownSession],
    origins: &Origins,
    swarm: &SwarmId,
    which: &Which,
) -> Result<Vec<Offered>, String> {
    let ends = |m: &MemberId| origins.get(m).is_some_and(|o| o.ends_with_parent);
    let mut all: Vec<Offered> = rows.iter().filter_map(offered).collect();
    let Which::Members(members) = which else {
        all.retain(|o| !ends(&o.seen.member));
        return Ok(all);
    };
    let ending: Vec<&MemberId> = members.iter().filter(|m| ends(m)).collect();
    if !ending.is_empty() {
        return Err(format!(
            "a member above it has ended: {}. None is accepted. The kernel ends such a member \
             with its next timer pass or start. To keep one, bring the member above it back \
             first, with a create in the plan of a policy.commit",
            names(ending)
        ));
    }
    let there: BTreeSet<&MemberId> = all.iter().map(|o| &o.seen.member).collect();
    let missing: Vec<&MemberId> = members.iter().filter(|m| !there.contains(m)).collect();
    if !missing.is_empty() {
        return Err(format!(
            "no suspended session: {}. None is accepted. Look at them: swarm-kernel session \
             list --swarm {swarm}",
            names(missing)
        ));
    }
    all.retain(|o| members.contains(&o.seen.member));
    Ok(all)
}

/// The lines that say who asked for a generated member.
fn asked_by(o: &Origin) -> Vec<String> {
    let mut lines = match &o.asked_by {
        None => vec!["  asked by:  nobody can say".to_owned()],
        Some(by) if by.is_empty() => {
            vec!["  asked by:  no driver, imported by a switch".to_owned()]
        }
        Some(by) => {
            let line = |by| format!("  asked by:  {by} (for it or for a member above it)");
            by.iter().map(line).collect()
        }
    };
    if o.new_agent {
        lines.push("  new agent: an operator has started one for it since".to_owned());
    }
    lines
}

/// The lines that say that `member` is a generated one, and who stands above it.
fn generated(member: &MemberId, origins: &Origins) -> Vec<String> {
    let parent = |o: &Origin| {
        let parent = o.parent.as_ref();
        parent.map_or_else(|| "unreadable".to_owned(), |p| quoted(p.as_str()))
    };
    let Some(own) = origins.get(member) else {
        return Vec::new();
    };
    let mut lines = vec![format!("  generated: below {}", parent(own))];
    lines.extend(asked_by(own));
    let mut seen = BTreeSet::from([member]);
    let mut at = own.parent.as_ref();
    while let Some((name, above)) = at.and_then(|name| Some((name, origins.get(name)?))) {
        if !seen.insert(name) {
            break;
        }
        lines.push(format!("  above it:  {}", quoted(name.as_str())));
        lines.push(format!("  generated: below {}", parent(above)));
        lines.extend(asked_by(above));
        at = above.parent.as_ref();
    }
    lines
}

fn summary(swarm: &SwarmId, sessions: &[Offered], origins: &Origins) -> String {
    let mut lines = vec![
        "Let these sessions act and get messages again?".to_owned(),
        format!("  swarm_id: {swarm}"),
        "They are suspended because the token of a driver was reported as stolen: it is the one \
         of their owner, or the one that asked for the generated member, or nobody can say."
            .to_owned(),
        "Whoever had it may have chosen member, kind and handle. Compare all three TOGETHER with \
         what runs in the harness of the owner."
            .to_owned(),
    ];
    for o in sessions {
        lines.extend([
            String::new(),
            format!("  member:  {}", quoted(o.seen.member.as_str())),
            format!("  session: {} epoch {}", o.seen.session, o.seen.epoch.get()),
            format!("  owner:   {}", o.owner),
            format!("  kind:    {}", quoted(&o.kind)),
            format!("  handle:  {}", quoted(&o.handle)),
        ]);
        lines.extend(generated(&o.seen.member, origins));
    }
    lines.push(String::new());
    lines.push(String::new());
    shown(&lines)
}

/// `session accept`: shows the sessions, asks for the passphrase and ends the suspension of
/// exactly those that were shown, all or none.
pub fn accept<T: Terminal>(
    service: &mut Service<SqliteStore>,
    open: impl FnOnce() -> Result<T, String>,
    operator: OperatorId,
    swarm: &SwarmId,
    which: &Which,
    now: &dyn Fn() -> WallMs,
) -> Result<Value, String> {
    let epoch = live_operator(service.store(), &operator)?;
    let granted = service
        .store()
        .granted_swarms(PrincipalRef::Operator(operator))
        .map_err(|e| unreadable(&e))?;
    if !granted.contains(swarm) {
        return Err(format!("not_found: {operator} has no Swarm {swarm}"));
    }
    if !service.serves(swarm) {
        return Err(format!(
            "corrupt_store: records of {swarm} are damaged, so what is shown could be wrong. \
             Repair the ledger while the kernel is stopped"
        ));
    }
    let rows = service
        .store()
        .show_sessions(swarm)
        .map_err(|e| unreadable(&e))?;
    let origins = service
        .store()
        .show_origins(swarm, &Forms(&OsRandom))
        .map_err(|e| unreadable(&e))?;
    let sessions = chosen(&rows, &origins, swarm, which)?;
    let mut accepted = Vec::new();
    let mut left = rows.iter().filter(|s| s.suspended != Some(None)).count() as u64;
    if !sessions.is_empty() {
        let mut t = open()?;
        let text = fitted(&summary(swarm, &sessions, &origins), t.columns())?;
        t.show(&text).map_err(|e| e.to_string())?;
        let store = service.store_mut();
        let by = operator::verify(store, &mut t, &operator, Secret::Passphrase, COMMAND, now)?;
        let seen: Vec<SeenSession> = sessions.into_iter().map(|o| o.seen).collect();
        let done = store
            .accept_sessions(&operator, epoch, &by, swarm, &seen, now())
            .map_err(|e| match e {
                StoreError::Conflict => {
                    "no session is accepted: the operator changed meanwhile".to_owned()
                }
                e => operator::approved(
                    &e,
                    &format!("no session is accepted: the store refused the change: {e}"),
                ),
            })?;
        match done {
            Acceptance::Done { still_suspended } => left = still_suspended,
            Acceptance::Changed(changed) => {
                return Err(format!(
                    "no session is accepted: {} changed after it was shown. Look at them again: \
                 swarm-kernel session list --swarm {swarm}",
                    names(&changed)
                ));
            }
        }
        accepted = seen;
    }
    let accepted: Vec<Value> = accepted
        .iter()
        .map(|s| {
            json!({"member_id": s.member.as_str(), "session_id": s.session.to_string(),
                "epoch": s.epoch.get()})
        })
        .collect();
    Ok(json!({"swarm_id": swarm.to_string(), "accepted": accepted, "still_suspended": left}))
}
