//! A policy commit that removes a configured member settles its open deliveries like a
//! termination (SPEC §14.6, H1-REREAD-FIX part A): a later member with the same ID gets
//! nothing of them.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// Every backend runs `$body`.
    macro_rules! both {
        ($($name:ident),+ $(,)?) => {$(
            #[test]
            fn $name() {
                bodies::$name::<MemoryStore>();
                bodies::$name::<SqliteStore>();
            }
        )+};
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy(members: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "boss", "provider": "codex"}))
            .collect();
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_providers": ["codex"]}})
    }

    /// `driver` owns the sessions of lead and alice.
    fn harness<S: FixtureStore>(authority: &str) -> Harness<S> {
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(&["lead", "alice", "bob"]),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": authority, "native_mode": "off",
                "mode_revision": u8::from(authority == "kernel")}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1}],
            "grants": []
        }))
        .expect("harness");
        if authority == "kernel" {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "att"});
            ok(&call(&mut h, "driver", "driver.attach", &p));
        }
        h
    }

    fn caller<S: FixtureStore>(h: &Harness<S>, who: &str) -> Caller {
        h.caller(who).expect("caller").on(ConnectionId(1))
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = caller(h, who);
        h.call_at(&c, "0.3".parse().expect("version"), method, p)
    }

    /// Approved and called by the operator.
    fn approved<S: FixtureStore>(h: &mut Harness<S>, method: &str, p: &Value, n: u8) -> Response {
        let grant = Grant {
            grant_id: GrantId::from_bytes([n; 32]),
            principal: caller(h, "operator").operator_id().expect("operator"),
            node: h.node,
            instance: h.service.config().kernel_instance.expect("instance"),
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: Some(h.swarm),
            operation_id: Some(p["operation_id"].as_str().expect("op").parse().expect("id")),
            request_digest: Some(
                swarm_kernel_proto::canonical::request_digest_bytes(
                    method,
                    p.as_object().expect("params"),
                )
                .expect("digest"),
            ),
            issued_at: h.clock.wall(),
            expires_at: WallMs(h.clock.wall().0.saturating_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).expect("grant");
        call(h, "operator", method, p)
    }

    fn ok(r: &Response) -> Value {
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    /// Sends from the member of `session` and returns the delivery.
    fn send<S: FixtureStore>(h: &mut Harness<S>, session: &str, to: &str, key: &str) -> String {
        let p = json!({"swarm_id": SWARM, "from": {"session_id": session, "epoch": 1},
            "to": to, "thread_id": "t", "summary": "s", "body": key, "idempotency_key": key});
        let r = ok(&call(h, "driver", "message.send", &p));
        r["delivery_id"].as_str().expect("delivery").to_owned()
    }

    fn commit<S: FixtureStore>(h: &mut Harness<S>, revision: u64, members: &[&str]) -> Response {
        let n = u8::try_from(revision).expect("small");
        let archive = json!({"action": "archive", "member_id": "alice", "replay_key": "rk",
            "expected_session": {"session_id": ALICE, "epoch": 1}});
        let plan = if members.contains(&"alice") {
            vec![]
        } else {
            vec![archive]
        };
        let mut p = json!({"swarm_id": SWARM, "expected_revision": revision,
            "digest": digest("dd"), "policy": policy(members), "plan": plan,
            "operation_id": format!("commit-{revision}")});
        if !h
            .service
            .store()
            .authority(&h.swarm)
            .expect("read")
            .expect("row")
            .is_kernel()
        {
            p.as_object_mut().expect("params").remove("plan");
        }
        approved(h, "policy.commit", &p, n)
    }

    /// A generated member with a session.
    fn spawn<S: FixtureStore>(h: &mut Harness<S>, parent: &str, member: &str) {
        let p = json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
            "member_id": member, "provider": "codex",
            "grants": [{"capability": "team.message", "scope": "*"}],
            "request_digest": digest("aa"), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "replay_key": format!("rk-{member}"),
            "operation_id": format!("spawn-{member}")});
        ok(&call(h, "driver", "member.spawn", &p));
        let r = ok(&call(
            h,
            "driver",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        ));
        let intents = r["intents"].as_array().expect("intents");
        let create = intents
            .iter()
            .find(|i| i["kind"] == "create")
            .expect("create");
        let p = json!({"swarm_id": SWARM, "member_id": member,
            "operation_id": format!("bind-{member}"), "intent_id": create["intent_id"],
            "binding": {"kind": "paseo", "agent_id": format!("again-{member}")}});
        ok(&call(h, "driver", "session.bind", &p));
    }

    /// Every delivery by the body of its message: its state and the unknown outcome.
    fn states<S: FixtureStore>(h: &mut Harness<S>) -> Vec<(String, String, bool)> {
        let r = ok(&call(
            h,
            "operator",
            "message.list",
            &json!({"swarm_id": SWARM}),
        ));
        let mut all: Vec<_> = r["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .map(|m| {
                let d = &m["delivery"];
                let state = d["state"].as_str().expect("state").to_owned();
                let unknown = d["outcome_unknown"].as_bool().expect("flag");
                (m["body"].as_str().expect("body").to_owned(), state, unknown)
            })
            .collect();
        all.sort();
        all
    }

    /// One delivery in every open state to or from alice, and two that are not hers.
    fn waiting<S: FixtureStore>(authority: &str) -> Harness<S> {
        let mut h = harness::<S>(authority);
        let lease = |h: &mut Harness<S>, id: &str| {
            let r = ok(&call(h, "driver", "driver.lease", &json!({"max": 1})));
            assert_eq!(r["leases"][0]["delivery_id"], *id, "{r}");
        };
        let unknown = send(&mut h, LEAD, "alice", "to-unknown");
        lease(&mut h, &unknown);
        let p = json!({"delivery_id": unknown, "lease_epoch": 1,
            "outcome": {"kind": "uncertain"}});
        ok(&call(&mut h, "driver", "driver.report", &p));
        let leased = send(&mut h, ALICE, "lead", "from-dispatching");
        lease(&mut h, &leased);
        let p = json!({"swarm_id": SWARM, "delivery_id": unknown, "action": "requeue",
            "accept_duplicate": true, "operation_id": "requeue"});
        ok(&approved(&mut h, "delivery.resolve", &p, 90));
        send(&mut h, LEAD, "alice", "to-queued");
        send(&mut h, ALICE, "bob", "from-queued");
        send(&mut h, LEAD, "bob", "other");
        if authority == "kernel" {
            spawn(&mut h, LEAD, "kid");
            send(&mut h, LEAD, "kid", "other-kid");
        }
        h
    }

    fn row(body: &str, state: &str, unknown: bool) -> (String, String, bool) {
        (body.to_owned(), state.to_owned(), unknown)
    }

    mod bodies {
        use super::*;

        pub fn a_removed_member_leaves_nothing_open<S: FixtureStore>() {
            let mut h = waiting::<S>("kernel");
            let before = states(&mut h);
            let open = [
                row("from-dispatching", "dispatching", false),
                row("from-queued", "queued", false),
                row("other", "queued", false),
                row("other-kid", "queued", false),
                row("to-queued", "queued", false),
                row("to-unknown", "queued", true),
            ];
            assert_eq!(before, open);
            let r = commit(&mut h, 1, &["lead", "bob"]);
            ok(&r);
            let settled = [
                row("from-dispatching", "uncertain", true),
                row("from-queued", "expired", false),
                row("other", "queued", false),
                row("other-kid", "queued", false),
                row("to-queued", "expired", false),
                row("to-unknown", "uncertain", true),
            ];
            assert_eq!(states(&mut h), settled);
            // As after a termination: an event for each change, and an audit event.
            let sent = r
                .events
                .iter()
                .filter(|e| matches!(e, Event::MessageState { .. }));
            assert_eq!(sent.count(), 4, "{:?}", r.events);
            let audits = h.service.store().audit_details();
            let settled_by = audits
                .iter()
                .filter(|(k, _)| k == "delivery.member_terminated");
            assert_eq!(settled_by.count(), 4);

            // The driver ends the old session of alice, and lead spawns a new alice. It gets
            // nothing of the old one, and nothing goes out in its name; the same when the
            // policy adopts it.
            let r = ok(&call(
                &mut h,
                "driver",
                "driver.intents",
                &json!({"swarm_id": SWARM}),
            ));
            let p = json!({"intent_id": r["intents"][0]["intent_id"], "lease_epoch": 1,
                "outcome": {"kind": "done"}});
            ok(&call(&mut h, "driver", "driver.intent_report", &p));
            spawn(&mut h, LEAD, "alice");
            for again in [false, true] {
                if again {
                    ok(&commit(&mut h, 2, &["lead", "alice", "bob"]));
                }
                let r = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 64})));
                let leased = r["leases"].as_array().expect("leases").iter();
                let leased: Vec<&Value> = leased.map(|l| &l["message"]["body"]).collect();
                // Only what waited for kid all the time.
                let kid = if again { vec![] } else { vec!["other-kid"] };
                assert_eq!(leased, kid);
                let of_alice = |s: &(String, String, bool)| !s.0.starts_with("other");
                let now: Vec<_> = states(&mut h).into_iter().filter(of_alice).collect();
                let then: Vec<_> = settled.iter().filter(|s| of_alice(s)).cloned().collect();
                assert_eq!(now, then);
            }
        }

        /// A generated member whose ID the new policy takes over is not removed.
        pub fn an_adopted_member_keeps_its_deliveries<S: FixtureStore>() {
            let mut h = waiting::<S>("kernel");
            let before = states(&mut h);
            ok(&commit(&mut h, 1, &["lead", "alice", "bob", "kid"]));
            assert_eq!(states(&mut h), before);
        }

        /// A delivery between a removed member and its generated child is settled once.
        pub fn a_removed_parent_and_its_child<S: FixtureStore>() {
            let mut h = harness::<S>("kernel");
            spawn(&mut h, ALICE, "child");
            send(&mut h, ALICE, "child", "between");
            ok(&commit(&mut h, 1, &["lead", "bob"]));
            assert_eq!(states(&mut h), [row("between", "expired", false)]);
        }

        pub fn a_native_swarm_settles_nothing_at_the_commit<S: FixtureStore>() {
            let mut h = waiting::<S>("native");
            let before = states(&mut h);
            ok(&commit(&mut h, 1, &["lead", "bob"]));
            assert_eq!(states(&mut h), before);
        }
    }

    both!(
        a_removed_member_leaves_nothing_open,
        an_adopted_member_keeps_its_deliveries,
        a_removed_parent_and_its_child,
        a_native_swarm_settles_nothing_at_the_commit,
    );

    /// A commit that fails, at whichever step, changes no delivery.
    #[test]
    fn a_failed_commit_settles_nothing() {
        for point in [
            points::POLICY_AFTER_CAS,
            points::LIFECYCLE_AFTER_ROWS,
            points::LIFECYCLE_AFTER_DELIVERIES,
            points::LIFECYCLE_COMMIT,
        ] {
            let mut h = waiting::<SqliteStore>("kernel");
            let before = states(&mut h);
            h.faults.arm(point, 1);
            let r = commit(&mut h, 1, &["lead", "bob"]);
            assert!(r.ok().is_none(), "{point}");
            assert!(r.events.is_empty(), "{point}: {:?}", r.events);
            assert_eq!(states(&mut h), before, "{point}");
        }
        // A policy that somebody else committed in between.
        let mut h = waiting::<SqliteStore>("kernel");
        let before = states(&mut h);
        assert_eq!(commit(&mut h, 2, &["lead", "bob"]).code(), Some("conflict"));
        assert_eq!(states(&mut h), before);
    }
}
