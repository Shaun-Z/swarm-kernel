//! Independent test of the ceiling of a session credential (LEAKED-TOKEN part E, SPEC §15.3
//! check 8, §15.6, §15.7) through the service, without Paseo. What each member may name is
//! written down here by hand from the SPEC; the sends have to agree with it.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const NAMES: [&str; 6] = ["lead", "alice", "bob", "kid", "grandkid", "mute"];

    fn session(member: &str) -> String {
        let n = NAMES.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn message(scope: &Value) -> Value {
        json!([{"capability": "team.message", "scope": scope}])
    }

    fn policy(format: u64, contacts: &[&str]) -> Value {
        let mut p = json!({"format": format, "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "boss", "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}]},
                {"role_id": "narrow", "grants": message(&json!(["lead"]))}],
            "members": [{"member_id": "lead", "role_id": "boss"},
                {"member_id": "alice", "role_id": "narrow"},
                {"member_id": "bob", "role_id": "boss"}]});
        if format == 2 {
            p["concurrency"] = json!({"pools": {}, "expiry_minutes": 30});
            p["contact_members"] = json!(contacts);
            p["spawn_policy"] = json!({"auto_approve": true, "max_generated_members": 9,
                "max_depth": 3, "allowed_pools": ["codex"]});
        } else {
            p["concurrency"] = json!({"per_provider": {}, "expiry_minutes": 30});
            for m in p["members"].as_array_mut().unwrap() {
                m["provider"] = json!("codex");
            }
        }
        p
    }

    /// lead started kid and mute, kid started grandkid. kid and grandkid may write to alice, mute
    /// to nobody.
    fn world<S: FixtureStore>(format: u64, grants: Value) -> Harness<S> {
        let born = |member: &str, parent: &str, depth: u64, grants: Value| {
            json!({"member_id": member, "parent_member_id": parent, "provider": "codex",
                "depth": depth, "state": "active", "activated_epoch": 1, "grants": grants})
        };
        let to_alice = message(&json!(["alice"]));
        // kid may start members too.
        let mut kid = to_alice.clone();
        kid.as_array_mut()
            .unwrap()
            .push(json!({"capability": "swarm.spawn"}));
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(format, &["bob"]),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": NAMES.map(|m| json!({"session_id": session(m), "member_id": m,
                "driver_id": DRV, "epoch": 1})),
            "lineage": [born("kid", "lead", 1, kid),
                born("grandkid", "kid", 2, to_alice), born("mute", "lead", 1, json!([]))],
            "passphrases": ["operator"],
            "grants": grants
        }))
        .unwrap();
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        let r = call(&mut h, "driver", "driver.attach", &attach);
        assert!(r.ok().is_some(), "{r:?}");
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call_at(&c, Version::V0_3, method, p)
    }

    fn json_of(r: &Response) -> Value {
        serde_json::from_slice(&r.raw).unwrap()
    }

    /// Issues a credential of `member` under `ceiling`.
    fn issue<S: FixtureStore>(
        h: &mut Harness<S>,
        member: &str,
        ceiling: &Value,
    ) -> Result<Caller, Value> {
        let p = json!({"swarm_id": SWARM, "ceiling": ceiling,
            "session": {"session_id": session(member), "epoch": 1}});
        let v = json_of(&call(h, "driver", "session.credential.issue", &p));
        let Some(id) = v["result"]["credential_id"].as_str() else {
            return Err(v["error"].clone());
        };
        let id: CredentialId = id.parse().unwrap();
        let mut c = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(2));
        c.credential_epoch = Some(1);
        Ok(c)
    }

    fn drop_it<S: FixtureStore>(h: &mut Harness<S>, member: &str) {
        let p = json!({"swarm_id": SWARM,
            "session": {"session_id": session(member), "epoch": 1}});
        let r = call(h, "driver", "session.credential.revoke", &p);
        assert!(r.ok().is_some(), "{r:?}");
    }

    fn sends<S: FixtureStore>(h: &mut Harness<S>, c: &Caller, to: &str, key: &str) -> bool {
        let p = json!({"to": to, "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": key});
        h.call_at(c, Version::V0_3, "message.send", &p)
            .ok()
            .is_some()
    }

    /// Whom `member` reaches, from the SPEC: its own grants within those above it, and for a
    /// generated member with a `team.message` grant of its own its parent and the contacts
    /// (format 2) or the Orchestrator (format 1).
    fn reached(format: u64, member: &str) -> Vec<&'static str> {
        match (member, format) {
            ("lead", _) => vec!["alice", "bob", "kid", "grandkid", "mute"],
            ("bob", _) => vec!["lead", "alice", "kid", "grandkid", "mute"],
            ("alice", _) => vec!["lead"],
            ("kid", 2) => vec!["lead", "alice", "bob"],
            ("kid", _) => vec!["lead", "alice"],
            ("grandkid", 2) => vec!["alice", "bob", "kid"],
            ("grandkid", _) => vec!["lead", "alice", "kid"],
            _ => vec![],
        }
    }

    fn names_whom_it_reaches<S: FixtureStore>() {
        for format in [1, 2] {
            let mut h = world::<S>(format, json!([]));
            for member in NAMES {
                let reached = reached(format, member);
                for to in NAMES {
                    // A member with every right may name anybody, itself too: no send follows.
                    if to == member {
                        continue;
                    }
                    let case = format!("{format} {member} -> {to}");
                    let r = issue(&mut h, member, &message(&json!([to])));
                    if !reached.contains(&to) {
                        assert_eq!(
                            r.unwrap_err()["data"]["reason"],
                            "ceiling_exceeds",
                            "{case}"
                        );
                        continue;
                    }
                    let c = r.unwrap_or_else(|e| panic!("{case}: {e}"));
                    for other in NAMES.iter().filter(|o| **o != member) {
                        let key = format!("{format}-{member}-{to}-{other}");
                        let sent = sends(&mut h, &c, other, &key);
                        assert_eq!(sent, *other == to, "{case}, sent to {other}");
                    }
                    drop_it(&mut h, member);
                }
                if !matches!(member, "lead" | "bob") {
                    for scope in [json!("*"), json!(["nobody"])] {
                        let r = issue(&mut h, member, &message(&scope));
                        assert!(r.is_err(), "{format} {member} {scope}");
                    }
                    let r = issue(&mut h, member, &json!([{"capability": "team.message"}]));
                    assert!(r.is_err(), "{format} {member} without a scope");
                    // One that is not reached spoils the list.
                    let mut all = reached.clone();
                    if !all.is_empty() {
                        assert!(issue(&mut h, member, &message(&json!(all))).is_ok());
                        drop_it(&mut h, member);
                    }
                    all.push("mute");
                    if member != "mute" {
                        assert!(issue(&mut h, member, &message(&json!(all))).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn a_ceiling_names_exactly_whom_the_member_reaches() {
        names_whom_it_reaches::<MemoryStore>();
        names_whom_it_reaches::<SqliteStore>();
    }

    /// The exception is the member's own: it cannot hand it to a child.
    #[test]
    fn a_child_never_gets_the_exception() {
        for (scope, admitted) in [("alice", true), ("lead", false), ("bob", false)] {
            let mut h = world::<SqliteStore>(2, json!([]));
            let d = |c: &str| format!("sha256:{}", c.repeat(64));
            let spawn = json!({"swarm_id": SWARM,
                "parent": {"session_id": session("kid"), "epoch": 1}, "member_id": "new",
                "provider": "codex", "grants": message(&json!([scope])),
                "request_digest": d("a"), "launch_digest": d("b"), "prompt_digest": d("c"),
                "replay_key": "rk", "operation_id": "spawn"});
            let v = json_of(&call(&mut h, "driver", "member.spawn", &spawn));
            if admitted {
                assert_eq!(v["result"]["outcome"], "admitted", "{v}");
            } else {
                assert_eq!(
                    v["error"]["data"]["reason"], "delegation_exceeds",
                    "{scope}: {v}"
                );
            }
        }
    }

    /// A contact that leaves the policy is refused at the next send although the ceiling still
    /// names it; the parent is not.
    #[test]
    fn a_contact_that_left_is_refused_at_the_next_send() {
        let commit = json!({"swarm_id": SWARM, "expected_revision": 1,
            "digest": format!("sha256:{}", "d".repeat(64)), "policy": policy(2, &[]),
            "plan": [], "operation_id": "commit"});
        let grant = json!([{"operator": "operator", "kind": "operation",
            "method": "policy.commit", "swarm_id": SWARM, "operation_id": "commit",
            "request": {"method": "policy.commit", "params": commit}}]);
        let mut h = world::<SqliteStore>(2, grant);
        let c = issue(&mut h, "kid", &message(&json!(["lead", "bob"]))).unwrap();
        assert!(sends(&mut h, &c, "bob", "1") && sends(&mut h, &c, "lead", "2"));
        let r = call(&mut h, "operator", "policy.commit", &commit);
        assert!(r.ok().is_some(), "{r:?}");
        assert!(!sends(&mut h, &c, "bob", "3"));
        assert!(sends(&mut h, &c, "lead", "4"));
    }
}
