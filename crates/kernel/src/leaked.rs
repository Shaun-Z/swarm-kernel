//! What the commands for a stolen token print (SPEC §12.2 "A leaked token", §12.3):
//! `principal rotate --leaked` and `credential list`. No token and no hash of one is here,
//! and no stored value that does not read as what it should be.

use serde_json::{Map, Value, json};
use swarm_kernel_core::credential::{CredentialState, Ended, Leaked};
use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::lineage::LineageState;
use swarm_kernel_core::traits::PrincipalRef;
use swarm_kernel_proto::wire::GrantWire;
use swarm_kernel_store::{ShownCredential, SqliteStore};

use swarm_kernel_server::Service;

/// What the rotation of a driver ended, by the names of the output.
fn counts(e: &Ended) -> Map<String, Value> {
    [
        ("messages_ended", e.messages_ended),
        ("messages_withdrawn", e.messages_withdrawn),
        ("sessions_suspended", e.sessions_suspended),
        ("sessions_ended", e.sessions_ended),
        ("work_ended", e.work_ended),
        ("members_terminated", e.members_terminated),
        ("proposals_rejected", e.proposals_rejected),
    ]
    .into_iter()
    .map(|(name, n)| (name.to_owned(), json!(n)))
    .collect()
}

/// A member as the output names it; an ID that cannot be read is null.
fn member(swarm: Option<&SwarmId>, member: Option<&MemberId>) -> Map<String, Value> {
    let swarm = swarm.map(ToString::to_string);
    let mut out = Map::new();
    out.insert("swarm_id".into(), json!(swarm));
    out.insert("member_id".into(), json!(member.map(MemberId::as_str)));
    out
}

/// The fields that `--leaked` adds to the output of the rotation.
pub fn fields(id: &PrincipalRef, done: &Leaked) -> Map<String, Value> {
    let mut out = Map::new();
    let swarms: Vec<Value> = done
        .swarms
        .iter()
        .map(|s| {
            let mut one = json!({"swarm_id": s.swarm.map(|s| s.to_string()), "ended": s.ended,
                "sessions": s.sessions});
            if let (PrincipalRef::Driver(_), Some(one)) = (id, one.as_object_mut()) {
                one.extend(counts(&s.also));
            }
            one
        })
        .collect();
    out.insert("credentials_ended".into(), json!(done.issued));
    out.insert("unreadable_issuer_ended".into(), json!(done.unknown_issuer));
    out.insert("swarm_count".into(), json!(done.swarm_count));
    out.insert("swarms".into(), json!(swarms));
    if let PrincipalRef::Driver(_) = id {
        out.insert("session_credentials_ended".into(), json!(done.for_sessions));
        out.extend(counts(&done.total));
        let without = done.members_without_session.iter();
        let without: Vec<_> = without
            .map(|(s, m)| member(s.as_ref(), m.as_ref()))
            .collect();
        out.insert("members_without_session".into(), json!(without));
        let spawned = done.spawned.iter();
        let spawned: Vec<_> = spawned
            .map(|(s, m, state)| {
                let mut one = member(s.as_ref(), m.as_ref());
                let state = state.map(LineageState::as_str);
                one.insert("state".into(), json!(state));
                one
            })
            .collect();
        out.insert("spawned_count".into(), json!(done.spawned_count));
        out.insert("spawned".into(), json!(spawned));
        let adopted = done.adopted_ended.iter();
        let adopted: Vec<_> = adopted.map(|(s, m)| member(Some(s), Some(m))).collect();
        out.insert("adopted_ended".into(), json!(adopted));
    }
    if let PrincipalRef::Operator(_) = id {
        let others: Vec<Value> = done
            .not_covered
            .iter()
            .map(|p| {
                json!({"principal_id": p.principal.map(|p| p.to_string()),
                    "kind": p.principal.as_ref().map(PrincipalRef::kind),
                    "operator_known": p.operator_known,
                    "live_credentials": p.live_credentials})
            })
            .collect();
        out.insert("not_covered_count".into(), json!(done.not_covered_count));
        out.insert("not_covered".into(), json!(others));
    }
    out
}

/// What the human has to know and to do next, one line each.
pub fn advice(id: &PrincipalRef, done: &Leaked) -> Vec<String> {
    let mut out = vec![format!(
        "{} credential(s) that {id} issued are ended, in {} Swarm(s).",
        done.issued, done.swarm_count
    )];
    if done.unknown_issuer > 0 {
        out.push(format!(
            "{} more are ended because nobody can say who issued them. The kernel refused them \
             already.",
            done.unknown_issuer
        ));
    }
    if done.unreadable_swarm {
        out.push(
            "Some of them name a Swarm that cannot be read (\"swarm_id\": null). They are ended \
             too."
                .to_owned(),
        );
    }
    if done.not_covered_count > 0 {
        let mut names: Vec<String> = done
            .not_covered
            .iter()
            .filter_map(|p| p.principal)
            .map(|p| p.to_string())
            .collect();
        let named = u64::try_from(names.len()).unwrap_or(u64::MAX);
        let more = done.not_covered_count.saturating_sub(named);
        if more > 0 {
            names.push(format!(
                "{more} more that the output lists without an ID or not at all"
            ));
        }
        out.push(format!(
            "NOT covered: the drivers and observers under {id}, and what they issued: {}. If the \
             token of one may have leaked too, run for it: swarm-kernel principal rotate --leaked \
             --id <principal_id>",
            names.join(", ")
        ));
    }
    if done.unreadable_principals {
        out.push(
            "The ID or the operator of at least one of them cannot be read or is not stored \
             (\"principal_id\": null or \"operator_known\": false), so the list may name too many. \
             Repair the table principals while the kernel is stopped."
                .to_owned(),
        );
    }
    match id {
        PrincipalRef::Driver(_) => for_driver(done, &mut out),
        PrincipalRef::Operator(_) => out.push(
            "The tools of this operator need the new token now. Any session that the holder of the \
             old token opened is still there. Look at swarm.status and end what you do not know: \
             session.end."
                .to_owned(),
        ),
        // A session is no principal of the command.
        PrincipalRef::Observer(_) | PrincipalRef::Session(_) => out.push(
            "An observer issues no credentials, opens no sessions and spawns nobody: there is \
             nothing else to end."
                .to_owned(),
        ),
    }
    let ended = [done.issued, done.unknown_issuer, done.for_sessions];
    if ended.iter().any(|n| *n > 0) {
        out.push(
            "Then the sessions whose credentials ended need new ones: a driver issues them with \
             its new token, and for a pull-only session its operator does \
             (session.credential.issue, approved)."
                .to_owned(),
        );
    }
    if matches!(id, PrincipalRef::Driver(_) | PrincipalRef::Operator(_)) {
        out.push(
            "SPEC 12.2 \"A leaked token\" says what else the holder can have done. What is left: \
             swarm-kernel credential list"
                .to_owned(),
        );
    }
    out
}

/// What was ended beside the credentials, and the steps that are left to a human, in the
/// order of SPEC §12.2.
fn for_driver(done: &Leaked, out: &mut Vec<String>) {
    let t = &done.total;
    if done.for_sessions > 0 {
        out.push(format!(
            "{} credential(s) that others issued for its sessions are ended too.",
            done.for_sessions
        ));
    }
    if t.messages_ended > 0 || t.messages_withdrawn > 0 {
        out.push(format!(
            "{} message(s) that it vouched for and that were not settled are expired, and {} that \
             it had handed off left the inbox of the recipient. The honest ones too: send again \
             what is missing.",
            t.messages_ended, t.messages_withdrawn
        ));
    }
    if t.work_ended > 0 || t.members_terminated > 0 || t.proposals_rejected > 0 {
        out.push(format!(
            "Ended as well: {} open create, reset or rebind and what waited for them, {} \
             generated member(s) without a session, {} pending proposal(s).",
            t.work_ended, t.members_terminated, t.proposals_rejected
        ));
    }
    out.push(
        "1. Give the driver its new token. If somebody else can still start agents in the \
         driver's harness, end that access first."
            .to_owned(),
    );
    if t.sessions_ended > 0 {
        out.push(format!(
            "{} session(s) in native Swarms are ended (\"members_without_session\"). Each member \
             gets nothing until its own driver binds it again.",
            t.sessions_ended
        ));
    }
    if t.sessions_suspended > 0 {
        out.push(format!(
            "2. {} session(s) are suspended: they get no messages and cannot act. Look at them \
             soon, because waiting messages keep their deadline: swarm-kernel session list --swarm \
             <swarm_id>. Compare member, kind and handle TOGETHER with what runs in the driver's \
             harness. Accept those that you know: swarm-kernel session accept --operator <op_id> \
             --swarm <swarm_id> --member <member_id>. Replace the others: member.reset.",
            t.sessions_suspended
        ));
    }
    if done.spawned_count > 0 {
        out.push(format!(
            "3. {} generated member(s) that it asked for are still there (\"spawned\"). End each one \
             that you do not know: member.terminate with scope remove.",
            done.spawned_count
        ));
    }
    if t.work_ended > 0 || !done.adopted_ended.is_empty() {
        out.push(
            "4. A member of the policy whose create was ended, and each one in \"adopted_ended\", \
             starts only with a new create in the plan of a policy.commit. While the cleanup \
             of the ended work is open, that gets member_busy: let the driver carry it out first."
                .to_owned(),
        );
    }
}

/// One entry of `credential list`.
pub fn entry(service: &Service<SqliteStore>, c: ShownCredential) -> Value {
    let mut damaged = c.damaged;
    let mut out = Map::new();
    let mut put = |name: &str, value: Option<Value>| {
        if let Some(v) = value {
            out.insert(name.to_owned(), v);
        }
    };
    let text = |v: Option<String>| v.map(Value::String);
    put(
        "credential_id",
        text(c.credential_id.map(|v| v.to_string())),
    );
    put("swarm_id", text(c.swarm.map(|v| v.to_string())));
    put("member_id", text(c.member.map(|v| v.to_string())));
    let mut session = Map::new();
    if let Some(s) = c.session {
        session.insert("session_id".into(), json!(s.to_string()));
    }
    if let Some(e) = c.epoch {
        session.insert("epoch".into(), json!(e.get()));
    }
    put("session", Some(Value::Object(session)));
    put("issued_by", text(c.issued_by.map(|v| v.to_string())));
    if c.issuer_unknown {
        put("issuer_stored", Some(json!(false)));
    }
    if let Some(stored) = &c.ceiling {
        match serde_json::from_slice::<Vec<GrantWire>>(stored) {
            Ok(list) => put("ceiling", serde_json::to_value(list).ok()),
            Err(_) => damaged.push("ceiling"),
        }
    }
    put("issued_at_ms", c.issued_at.map(|v| json!(v.0)));
    put("expires_at_ms", c.expires_at.map(|v| json!(v.0)));
    if let Some(state) = c.state {
        put("state", Some(json!(state.as_str())));
        match state {
            CredentialState::Live => {}
            CredentialState::Revoked { at, cause } => {
                put("ended_at_ms", Some(json!(at.0)));
                put("cause", Some(json!(cause.as_str())));
            }
            CredentialState::Expired { at } => put("ended_at_ms", Some(json!(at.0))),
        }
    }
    let usable = match (c.swarm, c.credential_id) {
        (Some(swarm), Some(id)) if damaged.is_empty() => service.credential_usable(&swarm, &id),
        _ => false,
    };
    put("usable", Some(json!(usable)));
    if !damaged.is_empty() {
        put("damaged", Some(json!(damaged)));
    }
    Value::Object(out)
}
