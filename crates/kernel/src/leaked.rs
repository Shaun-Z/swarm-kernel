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
        let mail = done.mail_of.iter();
        let mail: Vec<_> = mail.map(|(s, m)| member(s.as_ref(), m.as_ref())).collect();
        out.insert("messages_of_count".into(), json!(done.mail_of_count));
        out.insert("messages_of".into(), json!(mail));
        let spawned = done.spawned.iter();
        let spawned: Vec<_> = spawned
            .map(|m| {
                let mut one = member(m.swarm.as_ref(), m.member.as_ref());
                let state = m.state.map(LineageState::as_str);
                one.insert("state".into(), json!(state));
                one.insert("adopted".into(), json!(m.adopted));
                one
            })
            .collect();
        out.insert("spawned_count".into(), json!(done.spawned_count));
        out.insert("spawned".into(), json!(spawned));
        let adopted = done.adopted_ended.iter();
        let adopted: Vec<_> = adopted.map(|(s, m)| member(Some(s), Some(m))).collect();
        out.insert("adopted_ended".into(), json!(adopted));
        let again = done.spawn_again.iter();
        let again: Vec<_> = again.map(|(s, m)| member(Some(s), Some(m))).collect();
        out.insert("spawn_again".into(), json!(again));
        let ends = done.ends_with_parent.iter();
        let ends: Vec<_> = ends.map(|(s, m)| member(Some(s), Some(m))).collect();
        out.insert("ends_with_parent".into(), json!(ends));
        let archives = done.open_archives.iter();
        let archives: Vec<_> = archives
            .map(|(s, n)| json!({"swarm_id": s.map(|s| s.to_string()), "count": n}))
            .collect();
        out.insert("open_archives".into(), json!(archives));
        let placed: Vec<_> = done.placements.iter().map(ToString::to_string).collect();
        out.insert("placement_to_check".into(), json!(placed));
        let native = done.native_suspended.iter();
        let native: Vec<_> = native.map(ToString::to_string).collect();
        out.insert("native_suspended".into(), json!(native));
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
    steps(id, done, false)
}

/// As [`advice`], after `principal revoke --leaked`: there is no new token.
pub fn advice_revoked(id: &PrincipalRef, done: &Leaked) -> Vec<String> {
    steps(id, done, true)
}

fn steps(id: &PrincipalRef, done: &Leaked, revoked: bool) -> Vec<String> {
    // The revocation has just ended those that it could name, and this counts the rest.
    let mut out = vec![if revoked {
        format!(
            "The revocation ended the credentials that {id} issued. {} more that were left are \
             ended now.",
            done.issued
        )
    } else {
        format!(
            "{} credential(s) that {id} issued are ended, in {} Swarm(s).",
            done.issued, done.swarm_count
        )
    }];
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
        // Those of a revoked operator are revoked too, and the rotation refuses them.
        let command = if revoked { "revoke" } else { "rotate" };
        out.push(format!(
            "NOT covered: the drivers and observers under {id}, and what they issued: {}. If the \
             token of one may have leaked too, run for it: swarm-kernel principal {command} \
             --leaked --id <principal_id>",
            names.join(", ")
        ));
        if revoked {
            out.push(
                "These are all that are stored under it, also those that were revoked before it: \
                 the ledger does not keep when."
                    .to_owned(),
            );
        }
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
        PrincipalRef::Driver(_) => for_driver(done, revoked, &mut out),
        PrincipalRef::Operator(_) if revoked => out.push(
            "The pull-only sessions of this operator ended with its revocation, and its Swarms \
             need another one (swarm-kernel swarm adopt)."
                .to_owned(),
        ),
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
            if revoked {
                "Then the sessions whose credentials ended need new ones, from the driver that \
                 owns the session, or for a pull-only session from its operator \
                 (session.credential.issue, approved)."
            } else {
                "Then the sessions whose credentials ended need new ones: a driver issues them \
                 with its new token, and for a pull-only session its operator does \
                 (session.credential.issue, approved)."
            }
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
fn for_driver(done: &Leaked, revoked: bool, out: &mut Vec<String>) {
    let t = &done.total;
    if done.for_sessions > 0 {
        out.push(format!(
            "{} credential(s) that others issued for its sessions are ended too.",
            done.for_sessions
        ));
    }
    if t.messages_ended > 0 || t.messages_withdrawn > 0 {
        out.push(format!(
            "{} message(s) that it vouched for, or that its generated members sent, were not \
             settled and are expired, and {} that had already been handed over left the inbox. \
             Their recipients have probably read them. {} member(s) sent them \
             (\"messages_of\"). The honest ones ended too: ask these members to send again what is \
             missing.",
            t.messages_ended, t.messages_withdrawn, done.mail_of_count
        ));
    }
    if t.work_ended > 0 || t.members_terminated > 0 || t.proposals_rejected > 0 {
        out.push(format!(
            "Ended as well: {} open create, reset or rebind (it leased them, they go to a \
             placement that it reported, they waited for its work, or they start one of its \
             generated members again), {} generated member(s) without a session, {} pending \
             proposal(s).",
            t.work_ended, t.members_terminated, t.proposals_rejected
        ));
    }
    if !done.ends_with_parent.is_empty() {
        out.push(format!(
            "{} generated member(s) stand below one that has ended (\"ends_with_parent\"), also \
             some that others asked for. Their sessions are suspended. The kernel ends these \
             members, with their messages and sessions: a running one with its next timer pass, \
             else at its next start, and in a damaged Swarm after the repair. Their sessions \
             cannot be accepted. One stays only when the member above it is back before that, \
             with a create in the plan of a policy.commit.",
            done.ends_with_parent.len()
        ));
    }
    let archives = done.open_archives.iter();
    let archives = archives.fold(0u64, |n, (_, more)| n.saturating_add(*more));
    if archives > 0 && revoked {
        out.push(format!(
            "1. {archives} open archive(s) (\"open_archives\") are offered to nobody any more. \
             Look at them: intent.list. End each one (intent.resolve, abandon), and close its \
             agent in the harness yourself when it has to go."
        ));
    } else if archives > 0 {
        out.push(format!(
            "1. BEFORE the driver gets its new token: it will be offered {archives} open \
             archive(s) (\"open_archives\") and close these agents. The holder can have caused \
             them. Look at them: intent.list. End each one that you did not cause (intent.resolve, \
             abandon) and save the work of its agent. Another driver can have an open archive \
             too: intent.list shows all."
        ));
    }
    if !done.placements.is_empty() {
        out.push(format!(
            "1. In {} Swarm(s) this driver reported the current placement, or nobody can say who \
             set it (\"placement_to_check\"). The open work that goes there is ended. For later \
             work check it, and set it (paseo.placement.change) before you issue a create, also \
             when it stays the same. Look at the agents that were started since, too.",
            done.placements.len()
        ));
    }
    out.push(
        if revoked {
            "2. This driver gets no new token, and its sessions ended with the revocation. A \
             member of the policy that it ran starts at another driver with a create in the plan \
             of a policy.commit. If somebody else can still start agents in the harness of this \
             driver, end that access."
        } else {
            "2. Give the driver its new token. If somebody else can still start agents in the \
             driver's harness, end that access first."
        }
        .to_owned(),
    );
    if done.spawned_count > 0 {
        let mut text = format!(
            "3. {} generated member(s) that it asked for, or that such a member asked for, or of \
             which nobody can say who asked, are still there (\"spawned\"). End each one that you do not know: member.terminate with \
             scope remove. Do this before you accept or replace a session: a member acts again \
             when its own session and those above it do.",
            done.spawned_count
        );
        if done.spawned_adopted > 0 {
            text.push_str(&format!(
                " {} of them are in the policy too (\"adopted\"): such a one ends with a \
                 policy.commit without it.",
                done.spawned_adopted
            ));
        }
        out.push(text);
    }
    if t.sessions_suspended > 0 {
        out.push(format!(
            "4. {} session(s) are suspended, also those of its generated members at other \
             drivers: they get no messages and cannot act. Look at them soon, because waiting \
             messages keep their deadline: swarm-kernel session list --swarm <swarm_id>. Compare \
             member, kind and handle TOGETHER with what runs in the harness of the owner. Accept \
             those that you know: swarm-kernel session accept --operator <op_id> --swarm \
             <swarm_id> --member <member_id>. Replace the others: member.reset, but not a \
             generated member that you do not know: the new agent gets the launch and the prompt \
             that the holder chose. End that one (3.). When the driver does not declare the kind of a session, nobody is offered the reset: let the driver \
             end it (session.end) and issue a new create.",
            t.sessions_suspended
        ));
    }
    if !done.native_suspended.is_empty() {
        let swarms = done.native_suspended.iter().take(20);
        let swarms: Vec<String> = swarms.map(ToString::to_string).collect();
        out.push(format!(
            "4. {} of the Swarms with a suspended session are native (\"native_suspended\"): {}. A sound ledger has no \
             open session there. Either somebody changed the ledger, or a session row was \
             repaired after the Swarm went back to its host. Accept none of these sessions \
             before somebody has looked at the ledger. The next switch of the Swarm to the \
             kernel ends them.",
            done.native_suspended.len(),
            swarms.join(", ")
        ));
    }
    if t.work_ended > 0 || !done.adopted_ended.is_empty() {
        let first = if revoked {
            "A cleanup of this driver is offered to nobody, so end it as the next sentence says."
        } else {
            "Let the driver carry it out first."
        };
        out.push(format!(
            "5. A member of the policy whose create was ended, and each one in \"adopted_ended\", \
             starts only with a new create in the plan of a policy.commit. While the cleanup \
             of the ended work is open, that gets member_busy. {first} \
             When the driver does not declare the kind of a cleanup, nobody is offered it: end it \
             (intent.resolve, abandon) and remove its object in the harness yourself."
        ));
    }
    if !done.spawn_again.is_empty() {
        out.push(format!(
            "{} generated member(s) of other drivers lost their create (\"spawn_again\") and end by \
             themselves. Spawn each one again under another ID.",
            done.spawn_again.len()
        ));
    }
}

/// What to do when the rotation did not happen. A revocation costs more than a rotation, so it
/// is the last way.
pub fn not_done(id: &PrincipalRef) -> String {
    let left = match id {
        PrincipalRef::Driver(_) => {
            "The driver then needs a new identity, and its members in the policy start again at \
             another driver"
        }
        PrincipalRef::Operator(_) => {
            "It also revokes every driver and observer under it, and its Swarms have no operator \
             until another one adopts them"
        }
        PrincipalRef::Observer(_) | PrincipalRef::Session(_) => "Whoever used it needs a new one",
    };
    format!(
        "Nothing is changed: the old token still works. Correct this and run the command again. \
         Only if that is impossible: swarm-kernel principal revoke --leaked --id {id} stops \
         whoever has the token, also when it cannot end the rest at once. {left}"
    )
}

/// Why `principal rotate --leaked` refuses a revoked principal, and what does the same for it.
pub fn revoked_already(id: &PrincipalRef) -> String {
    format!(
        "{id} is revoked, so it gets no new token, and nothing is changed. To end what the holder \
         of its token set in motion, run: swarm-kernel principal revoke --leaked --id {id}"
    )
}

/// What a plain revocation of a driver leaves, said after each one: whoever revokes a stolen
/// token must not think that this was enough.
pub fn goes_on(id: &PrincipalRef) -> String {
    format!(
        "The generated members that {id} asked for, the messages that it sent, its open work and \
         its proposals go on. If its token may have leaked, run: swarm-kernel principal revoke \
         --leaked --id {id}"
    )
}

/// The token is dead, and [`crate::leaked`] could not end the rest.
pub fn not_ended(id: &PrincipalRef) -> String {
    let left = match id {
        PrincipalRef::Driver(_) => {
            "the generated members that it asked for, the messages that it sent, its open work \
             and its proposals go on"
        }
        _ => "a credential that names no readable issuer can still be there",
    };
    format!(
        "{id} is revoked and its token is dead. Nothing else is ended: {left}. Correct this and \
         run the same command again"
    )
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
