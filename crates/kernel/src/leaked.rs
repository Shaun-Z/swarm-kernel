//! What the commands for a stolen token print (SPEC §12.2 "A leaked token", §12.3):
//! `principal rotate --leaked` and `credential list`. No token and no hash of one is here,
//! and no stored value that does not read as what it should be.

use serde_json::{Map, Value, json};
use swarm_kernel_core::credential::{CredentialState, Leaked};
use swarm_kernel_core::traits::PrincipalRef;
use swarm_kernel_proto::wire::GrantWire;
use swarm_kernel_store::{ShownCredential, SqliteStore};

use swarm_kernel_server::Service;

/// The fields that `--leaked` adds to the output of the rotation.
pub fn fields(id: &PrincipalRef, done: &Leaked) -> Map<String, Value> {
    let mut out = Map::new();
    let swarms: Vec<Value> = done
        .swarms
        .iter()
        .map(|s| {
            json!({"swarm_id": s.swarm.map(|s| s.to_string()), "ended": s.ended,
                "sessions": s.sessions})
        })
        .collect();
    out.insert("credentials_ended".into(), json!(done.issued));
    out.insert("unreadable_issuer_ended".into(), json!(done.unknown_issuer));
    out.insert("swarm_count".into(), json!(done.swarm_count));
    out.insert("swarms".into(), json!(swarms));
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
        PrincipalRef::Driver(_) => out.push(
            "Do NOT give the driver its new token yet: it attaches by itself and then delivers and \
             starts what the holder of the old token left. Do this first, as its operator, in \
             every Swarm of the driver: 1. stop the messages that the holder queued, at \
             once: policy.commit with grants [] in every Role and no contact_members. A native Swarm needs this step \
             before the token too, and only this one; 2. end what \
             you do not know: generated members (lineage.get, member.terminate with scope remove), \
             proposals (member.proposals, member.reject), open work (intent.list, intent.resolve \
             abandon); 3. member.reset for each session that you do not know (swarm.status). Then \
             give the driver its token, and last give the grants back. SPEC 12.2 \"A leaked \
             token\" says how each step works."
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
    if done.issued.saturating_add(done.unknown_issuer) > 0 {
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
