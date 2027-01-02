//! SPEC-TABLES (kernel-dev): what the table of the methods says in brackets about their callers
//! (SPEC §7), and which requests of an operator need an approval (SPEC §12.4).
//!
//! The texts of the cells are fixed here, so a new condition fails until a call stands for it.

#[cfg(test)]
mod spec;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::ClientRole;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_testkit::harness::SWARM;

    use super::spec::{ALICE, BOB, LEASE, OP, World, codes, said, table};

    const INTENT: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const REFUSED: &str = "forbidden/approval_required";

    fn digest() -> String {
        format!("sha256:{}", "aa".repeat(32))
    }

    fn pin(session_id: &str) -> Value {
        json!({"session_id": session_id, "epoch": 1})
    }

    /// `carol` waits for the session of an open `create`, and a second driver is attached on
    /// connection 2, which owns no session.
    fn world() -> World {
        let mut w = World::new(
            &["ack", "lifecycle"],
            &json!({
                "intents": [{"intent_id": INTENT, "kind": "create", "member_id": "carol",
                    "origin": "apply", "replay_key": "k"}],
                "principals": {"other": {"kind": "driver", "id": "drv_1123456789ABCDEFGHJKMNPQRS",
                    "scopes": [SWARM], "operator": OP, "capabilities": ["ack", "lifecycle"]}},
            }),
        );
        w.attach_as("other", 2);
        w
    }

    /// The session of `alice` with a credential, on connection 9.
    fn alice(w: &mut World) -> Caller {
        let p = json!({"swarm_id": SWARM, "session": pin(ALICE)});
        let issued = w.done("driver", 1, "session.credential.issue", &p);
        let id = issued["credential_id"].as_str().expect("an ID");
        let id = id.parse().expect("a credential");
        let mut c = Caller::session(id, SWARM.parse().expect("a Swarm")).on(ConnectionId(9));
        c.credential_epoch = Some(1);
        c
    }

    fn send(w: &mut World, from: &Value) -> Value {
        let mut p = json!({"swarm_id": SWARM, "from": from, "to": "bob", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": w.op()});
        if from.is_null() {
            p.as_object_mut().expect("an object").remove("from");
        }
        p
    }

    #[test]
    fn the_conditions_are_the_ones_with_a_call() {
        let rows = table("| Method | Caller | Purpose | Schema family | Rules |", 35);
        let found: BTreeSet<(String, &str)> = (rows.iter())
            .filter(|r| r[1].contains('(') || r[1].contains(" for "))
            .map(|r| (codes(r[0]).join(", "), r[1]))
            .collect();
        let known = [
            (
                "session.bind",
                "driver (attached, kind declared, with the lease of the intent)",
            ),
            ("session.end", "driver; operator for its pull-only sessions"),
            (
                "message.send",
                "driver (attesting the session in `from`), session",
            ),
            (
                "message.get, message.list",
                "operator, driver (attesting the session in `viewer`), session",
            ),
            ("member.spawn", "driver (attesting the session in `parent`)"),
            (
                "member.terminate",
                "driver (scope `one`), operator (scopes `remove`, `stop_all`)",
            ),
            (
                "capability.check",
                "driver (attesting the session in `actor`), session",
            ),
        ];
        assert_eq!(found, known.map(|(m, c)| (m.to_owned(), c)).into());
    }

    #[test]
    fn who_binds_a_session() {
        let mut w = world();
        let bind = |w: &mut World, connection: u64, kind: &str| {
            let p = json!({"swarm_id": SWARM, "member_id": "carol", "intent_id": INTENT,
                "binding": {"kind": kind, "handle": "object-carol"}, "operation_id": w.op()});
            said(&w.ask("driver", connection, "session.bind", &p))
        };
        assert_eq!(
            bind(&mut w, 1, "paseo"),
            "conflict/intent_stale",
            "no lease"
        );
        let leased = w.done("driver", 1, "driver.intents", &json!({"swarm_id": SWARM}));
        assert_eq!(leased["intents"].as_array().map(Vec::len), Some(1));
        assert_eq!(bind(&mut w, 7, "paseo"), "conflict/not_attached");
        assert_eq!(bind(&mut w, 1, "acp"), "forbidden/binding_kind_undeclared");
        assert_eq!(bind(&mut w, 1, "paseo"), "ok");
    }

    #[test]
    fn who_ends_a_session() {
        let mut w = world();
        let end = |w: &mut World, who: &str, connection: u64, session: &Value| {
            let p = json!({"swarm_id": SWARM, "session": session, "reason": "exited",
                "operation_id": w.op()});
            said(&w.ask(who, connection, "session.end", &p))
        };
        assert_eq!(end(&mut w, "operator", 3, &pin(ALICE)), "not_found");
        assert_eq!(end(&mut w, "other", 2, &pin(ALICE)), "not_found");
        assert_eq!(end(&mut w, "driver", 1, &pin(ALICE)), "ok");

        let p = json!({"intent_id": INTENT, "action": "abandon"});
        w.operator("intent.resolve", p);
        let p = json!({"swarm_id": SWARM, "member_id": "carol", "expected_session": null});
        let own = w.operator("session.open", p)["session"].clone();
        assert_eq!(end(&mut w, "driver", 1, &own), "not_found");
        assert_eq!(end(&mut w, "plain", 4, &own), "not_found");
        assert_eq!(end(&mut w, "operator", 3, &own), "ok");
    }

    /// The driver that owns the session speaks for it. No other driver does, and nobody for a
    /// session that is over. A session names itself by its credential only.
    #[test]
    fn who_speaks_for_a_session() {
        let mut w = world();
        let p = send(&mut w, &pin(ALICE));
        let message = w.done("driver", 1, "message.send", &p)["message_id"].clone();
        let me = alice(&mut w);
        let over = json!({"session_id": ALICE, "epoch": 2});
        for (method, field, stale, own) in [
            ("message.send", "from", "conflict", "ok"),
            ("message.get", "viewer", "conflict", "ok"),
            ("message.list", "viewer", "conflict", "ok"),
            ("member.spawn", "parent", "forbidden/not_live", "forbidden"),
            ("capability.check", "actor", "forbidden/not_live", "ok"),
        ] {
            let params = |w: &mut World, who: &Value| {
                let mut p = match method {
                    "message.send" => send(w, &Value::Null),
                    "message.get" => json!({"message_id": message}),
                    "message.list" => json!({"swarm_id": SWARM}),
                    "member.spawn" => json!({"swarm_id": SWARM, "member_id": "kid",
                        "binding_kind": "paseo", "pool": "p", "grants": [],
                        "request_digest": digest(), "launch_digest": digest(),
                        "prompt_digest": digest(), "replay_key": "kid",
                        "operation_id": w.op()}),
                    _ => json!({"swarm_id": SWARM, "capability": "web.search", "purpose": "p"}),
                };
                if !who.is_null() {
                    p[field] = who.clone();
                }
                p
            };
            for (who, connection, session, want) in [
                ("driver", 1, Value::Null, "invalid_params"),
                ("other", 2, pin(ALICE), "not_found"),
                ("driver", 1, over.clone(), stale),
                ("driver", 7, pin(ALICE), "conflict/not_attached"),
                ("driver", 1, pin(ALICE), "ok"),
            ] {
                let p = params(&mut w, &session);
                let r = said(&w.ask(who, connection, method, &p));
                assert_eq!(r, want, "{method} of {who} on {connection} for {session}");
            }
            // The session itself. Two methods take no Swarm from it (SPEC §15.3).
            let refused = if own == "ok" { "invalid_params" } else { own };
            for (session, want) in [
                (pin(ALICE), refused),
                (pin(BOB), refused),
                (Value::Null, own),
            ] {
                let mut p = params(&mut w, &session);
                if matches!(method, "message.send" | "capability.check") {
                    p.as_object_mut().expect("an object").remove("swarm_id");
                }
                let r = said(&w.h.call(&me, method, &p));
                assert_eq!(r, want, "{method} of the session, for {session}");
            }
        }
    }

    #[test]
    fn who_ends_members() {
        for (who, connection, scope, want) in [
            ("driver", 1, "one", "ok"),
            ("driver", 1, "remove", "forbidden"),
            ("driver", 1, "stop_all", "forbidden"),
            ("operator", 3, "one", "forbidden"),
            ("operator", 3, "remove", "ok"),
            ("operator", 3, "stop_all", "ok"),
        ] {
            let mut w = world();
            let mut p = json!({"swarm_id": SWARM, "parent": pin(ALICE), "member_id": "kid",
                "binding_kind": "paseo", "pool": "p", "grants": [], "request_digest": digest(),
                "launch_digest": digest(), "prompt_digest": digest(), "replay_key": "kid",
                "operation_id": w.op()});
            w.done("driver", 1, "member.spawn", &p);
            p = json!({"swarm_id": SWARM, "scope": scope, "operation_id": w.op()});
            if scope != "stop_all" {
                p["target_member_id"] = json!("kid");
            }
            if scope == "one" {
                p["actor"] = pin(ALICE);
            }
            let r = said(&w.ask(who, connection, "member.terminate", &p));
            assert_eq!(r, want, "{who} {scope}");
        }
    }

    // ---------------------------------------------------------------- §12.4

    /// What there is for every request of an operator: a delivery that is `uncertain`, one that
    /// waits, an intent and a proposal.
    struct Asked {
        w: World,
        uncertain: String,
        queued: String,
        proposal: Value,
    }

    impl Asked {
        fn new() -> Self {
            let mut w = World::new(
                &["ack", "lifecycle"],
                &json!({"intents": [{"intent_id": INTENT, "kind": "create",
                    "member_id": "carol", "origin": "apply", "replay_key": "k"}]}),
            );
            let mut policy =
                w.done("operator", 3, "policy.get", &json!({"swarm_id": SWARM}))["policy"].clone();
            policy["spawn_policy"]["out_of_policy"] = json!("propose");
            let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest(),
                "policy": policy, "plan": []});
            w.operator("policy.commit", p);
            let p = json!({"swarm_id": SWARM, "parent": pin(ALICE), "member_id": "kid",
                "binding_kind": "paseo", "grants": [], "request_digest": digest(),
                "launch_digest": digest(), "prompt_digest": digest(), "replay_key": "kid",
                "operation_id": w.op()});
            let proposal = w.done("driver", 1, "member.spawn", &p)["proposal"].clone();
            let p = send(&mut w, &pin(ALICE));
            w.done("driver", 1, "message.send", &p);
            let all = w.done("driver", 1, "driver.lease", &json!({"max": 1}));
            let one = all["leases"][0]["delivery_id"].as_str();
            let uncertain = one.expect("a delivery").to_owned();
            w.after(LEASE);
            let p = send(&mut w, &pin(ALICE));
            let sent = w.done("driver", 1, "message.send", &p);
            let seen = json!({"message_id": sent["message_id"]});
            let seen = w.done("operator", 3, "message.get", &seen);
            let queued = seen["message"]["delivery"]["delivery_id"].as_str();
            let queued = queued.expect("a delivery").to_owned();
            Self {
                w,
                uncertain,
                queued,
                proposal,
            }
        }

        /// Requests of `method` that an operator can make, each with the word that tells it from
        /// the others.
        fn requests(&self, method: &str) -> Vec<(&'static str, Value)> {
            let one = |p: Value| vec![("", p)];
            let sw = json!({"swarm_id": SWARM});
            match method {
                "swarm.create" => one(json!({"registration": {"locator": "l", "team_id": "t"},
                    "policy": {"format": 2, "roles": [{"role_id": "r"}],
                        "members": [{"member_id": "m", "role_id": "r"}],
                        "concurrency": {"pools": {}, "expiry_minutes": 30}}})),
                "swarm.list" => one(json!({})),
                "swarm.status" | "policy.get" | "lineage.get" | "member.proposals"
                | "intent.list" | "approval.list" | "audit.list" | "credential.list"
                | "message.list" => one(sw),
                "policy.commit" => one(json!({"swarm_id": SWARM, "expected_revision": 2,
                    "digest": digest(), "plan": [{"action": "archive", "member_id": "bob", "replay_key": "k-3",
 "expected_session": pin(BOB)}],
                    "policy": {"format": 2, "roles": [{"role_id": "boss"}],
                        "members": [{"member_id": "alice", "role_id": "boss"},
 {"member_id": "carol", "role_id": "boss"}],
                        "concurrency": {"pools": {}, "expiry_minutes": 30}}})),
                "operation.lookup" => {
                    one(json!({"method": "policy.commit", "operation_id": "none"}))
                }
                "session.open" => one(json!({"swarm_id": SWARM, "member_id": "alice",
                    "expected_session": pin(ALICE)})),
                "session.end" => one(json!({"swarm_id": SWARM, "session": pin(ALICE),
                    "reason": "lost"})),
                "session.credential.issue" => {
                    one(json!({"swarm_id": SWARM, "session": pin(ALICE)}))
                }
                "session.credential.revoke" => one(json!({"swarm_id": SWARM,
                    "credential_id": "cred_0123456789ABCDEFGHJKMNPQRS"})),
                "message.get" => one(json!({"message_id": {"swarm_id": SWARM,
                    "origin_node": self.w.h.node.to_string(), "origin_seq": 1}})),
                "delivery.resolve" => vec![
                    (
                        "abandon",
                        json!({"swarm_id": SWARM, "delivery_id": self.uncertain,
                        "action": "abandon"}),
                    ),
                    (
                        "requeue",
                        json!({"swarm_id": SWARM, "delivery_id": self.uncertain,
                        "action": "requeue", "accept_duplicate": true}),
                    ),
                    (
                        "cancel",
                        json!({"swarm_id": SWARM, "delivery_id": self.queued,
                        "action": "cancel"}),
                    ),
                ],
                "member.approve" => one(json!({"swarm_id": SWARM,
                    "proposal_id": self.proposal["proposal_id"],
                    "proposal_digest": self.proposal["proposal_digest"]})),
                "member.reject" => one(json!({"swarm_id": SWARM,
                    "proposal_id": self.proposal["proposal_id"]})),
                "member.terminate" => vec![
                    (
                        "remove",
                        json!({"swarm_id": SWARM, "scope": "remove",
                        "target_member_id": "bob"}),
                    ),
                    ("stop_all", json!({"swarm_id": SWARM, "scope": "stop_all"})),
                ],
                "member.reset" => one(json!({"swarm_id": SWARM, "member_id": "alice",
                    "expected_session": pin(ALICE), "replay_key": "k-2"})),
                "member.release" => one(json!({"swarm_id": SWARM, "member_id": "alice"})),
                "intent.resolve" => one(json!({"intent_id": INTENT, "action": "abandon"})),
                "capability.check" => one(json!({"swarm_id": SWARM, "actor": pin(ALICE),
                    "capability": "web.search", "purpose": "p"})),
                other => panic!("no request for {other}"),
            }
        }
    }

    #[test]
    fn the_table_of_approvals_is_what_an_operator_needs() {
        let rows = table(
            "| Swarm authority (§14.2) | Gated methods | Applies to |",
            2,
        );
        assert_eq!([rows[0][0], rows[1][0]], ["None yet", "`kernel`"]);
        assert_eq!(rows[0][2], "As for `kernel`");
        assert_eq!(
            rows[1][2],
            "Every operator, with or without a passphrase. An operator without a passphrase \
             cannot perform them. `delivery.resolve` with `cancel` is never gated: it only takes \
             something away"
        );
        let gated: BTreeSet<&str> = rows.iter().flat_map(|r| codes(r[1])).collect();
        let never = [("delivery.resolve", "cancel")];

        let methods = Method::ALL.into_iter();
        let methods = methods.filter(|m| !m.is_extension() && m.allowed(ClientRole::Operator));
        let methods: Vec<&str> = methods.map(Method::as_str).collect();
        assert!(gated.iter().all(|m| methods.contains(m)), "{gated:?}");
        for method in methods {
            for n in 0..Asked::new().requests(method).len() {
                let mut a = Asked::new();
                let (word, mut p) = a.requests(method).swap_remove(n);
                let needs = gated.contains(method) && !never.contains(&(method, word));
                let writes = !matches!(
                    method,
                    "swarm.list"
                        | "swarm.status"
                        | "policy.get"
                        | "lineage.get"
                        | "member.proposals"
                        | "intent.list"
                        | "approval.list"
                        | "audit.list"
                        | "credential.list"
                        | "message.list"
                        | "message.get"
                        | "operation.lookup"
                        | "capability.check"
                        | "session.credential.revoke"
                );
                for (who, connection) in [("operator", 3), ("plain", 4)] {
                    if writes {
                        p["operation_id"] = json!(a.w.op());
                    }
                    let r = said(&a.w.ask(who, connection, method, &p));
                    assert_eq!(r == REFUSED, needs, "{method} {word} of {who}: {r}");
                    assert_ne!(r, "invalid_params", "{method} {word}");
                }
                if needs {
                    p["operation_id"] = json!(a.w.op());
                    a.w.h.approve("operator", method, &p).expect("approve");
                    // The approval of one operator is none for another.
                    let r = said(&a.w.ask("plain", 4, method, &p));
                    assert_eq!(r, REFUSED, "{method} {word}");
                    let r = said(&a.w.ask("operator", 3, method, &p));
                    assert_eq!(r, "ok", "{method} {word}");
                }
            }
        }
    }
}
