//! `swarm-kernel session list` and `session accept` (SPEC §12.3): what a human sees of the
//! current sessions of a Swarm, and the end of the suspension that
//! `principal rotate --leaked` left on them (SPEC §12.2). Every handle was chosen by
//! whoever bound the session, so none reaches a terminal as it is.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use swarm_kernel_core::binding::SessionOwner;
use swarm_kernel_core::ids::{MemberId, OperatorId, SwarmId};
use swarm_kernel_core::operator::{Acceptance, OperatorStore, SeenSession};
use swarm_kernel_core::traits::{ControlStore, PrincipalRef, StoreError, WallMs};
use swarm_kernel_server::Service;
use swarm_kernel_store::{ShownSession, SqliteStore};

use crate::operator::{self, Secret, live_operator};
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

/// One entry of `session list`.
fn entry(s: &ShownSession) -> Value {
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
    let entries: Vec<Value> = rows.iter().map(entry).collect();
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

/// The sessions that `which` names. Each named one has to be there.
fn chosen(rows: &[ShownSession], swarm: &SwarmId, which: &Which) -> Result<Vec<Offered>, String> {
    let mut all: Vec<Offered> = rows.iter().filter_map(offered).collect();
    let Which::Members(members) = which else {
        return Ok(all);
    };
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

fn summary(swarm: &SwarmId, sessions: &[Offered]) -> String {
    let mut lines = vec![
        "Let these sessions act and get messages again?".to_owned(),
        format!("  swarm_id: {swarm}"),
        "They are suspended because the token of their driver was reported as stolen.".to_owned(),
        "Whoever had it chose member, kind and handle. Compare all three TOGETHER with what \
         runs in the driver's harness."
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
    let sessions = chosen(&rows, swarm, which)?;
    let mut accepted = Vec::new();
    let mut left = rows.iter().filter(|s| s.suspended != Some(None)).count() as u64;
    if !sessions.is_empty() {
        let mut t = open()?;
        let text = fitted(&summary(swarm, &sessions), t.columns())?;
        t.show(&text).map_err(|e| e.to_string())?;
        let store = service.store_mut();
        operator::verify(store, &mut t, &operator, Secret::Passphrase, COMMAND, now())?;
        let seen: Vec<SeenSession> = sessions.into_iter().map(|o| o.seen).collect();
        let done = store
            .accept_sessions(&operator, epoch, swarm, &seen, now())
            .map_err(|e| match e {
                StoreError::Conflict => {
                    "no session is accepted: the operator changed meanwhile".to_owned()
                }
                e => format!("no session is accepted: the store refused the change: {e}"),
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
