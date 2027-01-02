//! Verifier: `driver.reconcile` with an answer that does not fit into one frame (SPEC §14.2,
//! §15.4). No request brings that answer back, so the kernel refuses the call before it writes
//! anything: no delivery, no intent, no audit event and no report about a session. The limit is
//! exact to one byte. Runs on both stores and without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const UNTIL: u64 = 1_700_003_600_000;
    /// The longest text around a result: `{"id":9007199254740991,"result":` and `}`.
    const AROUND: usize = 33;
    const DELIVERIES: u64 = 170;

    /// Everything a store holds, as text.
    trait Whole {
        fn whole(&self) -> String;
    }

    impl Whole for MemoryStore {
        fn whole(&self) -> String {
            format!("{:?}", self.snapshot())
        }
    }

    impl Whole for SqliteStore {
        fn whole(&self) -> String {
            self.snapshot().unwrap()
        }
    }

    fn dlv(n: u64) -> String {
        format!("dlv_1{n:025}")
    }

    /// Bob has `DELIVERIES` uncertain deliveries that carry both marks, and the member
    /// alice has an open intent.
    fn fixture(max_frame: Option<usize>) -> Value {
        let seq = |n: u64| json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n});
        let messages = (1..=DELIVERIES).map(|n| {
            json!({"message_id": seq(n), "from_member_id": "alice", "to_member_id": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW})
        });
        let deliveries = (1..=DELIVERIES).map(|n| {
            json!({"message_id": seq(n), "delivery_id": dlv(n), "state": "uncertain",
                "outcome_unknown": true, "exposed": true, "lease_epoch": 1,
                "lease_open": true, "lease_holder": "driver",
                "expires_at_utc_ms": UNTIL})
        });
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "codex"});
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("alice"), member("bob")],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1}],
            "messages": messages.collect::<Vec<_>>(),
            "deliveries": deliveries.collect::<Vec<_>>(),
            "intents": [{"intent_id": INTENT, "kind": "archive", "origin": "apply",
                "replay_key": "rk", "member_id": "alice", "state": "uncertain",
                "outcome_unknown": true, "lease_epoch": 1, "driver_epoch": 1,
                "expected_session": {"session_id": ALICE, "epoch": 1}}],
            "grants": []
        });
        if let Some(m) = max_frame {
            f["config"] = json!({"max_frame": m});
        }
        f
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let on = ConnectionId(u64::from(who == "driver"));
        let c = h.caller(who).unwrap().on(on);
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    /// A kernel whose driver is attached and has reported that bob's session runs.
    fn harness<S: FixtureStore>(max_frame: Option<usize>) -> Harness<S> {
        let mut h = authority_harness::<S>(&fixture(max_frame)).unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        let p = json!({"sessions": [
            {"session": {"session_id": BOB, "epoch": 1}, "state": "running"}]});
        ok(&call(&mut h, "driver", "driver.occupancy", &p));
        assert_eq!(occupied(&mut h), 1);
        h
    }

    /// How many sessions the kernel counts as occupied. It holds that in memory only.
    fn occupied<S: FixtureStore>(h: &mut Harness<S>) -> u64 {
        let r = ok(&call(
            h,
            "operator",
            "swarm.status",
            &json!({"swarm_id": SWARM}),
        ));
        r["pools"][0]["occupied"].as_u64().unwrap()
    }

    /// Evidence for the deliveries of `range`, that the intent is done and that bob is idle.
    fn evidence(range: std::ops::RangeInclusive<u64>) -> Value {
        let of = |n| json!({"delivery_id": dlv(n), "lease_epoch": 1, "evidence": "refused"});
        json!({
            "sessions": [{"session": {"session_id": BOB, "epoch": 1}, "state": "idle"}],
            "deliveries": range.map(of).collect::<Vec<_>>(),
            "intents": [{"intent_id": INTENT, "lease_epoch": 1, "evidence": "done"}]})
    }

    fn audited<S: FixtureStore>(h: &Harness<S>, kind: &str) -> usize {
        let all = h.service.store().audit_view();
        all.iter().filter(|a| a.3 == kind).count()
    }

    fn a_refused_answer_writes_nothing<S: FixtureStore + Whole>() {
        // How long the answer is, from a kernel with room for it.
        let mut wide = harness::<S>(None);
        let r = call(
            &mut wide,
            "driver",
            "driver.reconcile",
            &evidence(1..=DELIVERIES),
        );
        let answer = ok(&r);
        for entry in answer["resolved"].as_array().unwrap() {
            assert_eq!(
                (&entry["outcome_unknown"], &entry["exposed"]),
                (&json!(true), &json!(true)),
                "{entry}"
            );
        }
        let longest = answer.to_string().len().saturating_add(AROUND);
        assert!(
            evidence(1..=DELIVERIES).to_string().len() < longest.saturating_sub(1_000),
            "the request fits where its answer does not"
        );

        // One byte too few: refused, and the store and the counts are as they were.
        let mut h = harness::<S>(Some(longest.saturating_sub(1)));
        let before = h.service.store().whole();
        for _ in 0..2 {
            let r = call(
                &mut h,
                "driver",
                "driver.reconcile",
                &evidence(1..=DELIVERIES),
            );
            assert_eq!((r.code(), r.events.len()), (Some("invalid_params"), 0));
            assert!(
                h.service.store().whole() == before,
                "the refused call wrote into the store"
            );
            assert_eq!(occupied(&mut h), 1, "the refused call reported a session");
        }
        // The timer brings nothing of it later.
        let events = h.tick().unwrap();
        assert_eq!(events.len(), 0);
        assert!(h.service.store().whole() == before);

        // In two calls, as the error says, everything arrives.
        for (part, count) in [(1..=100, 100), (101..=DELIVERIES, 70)] {
            let r = call(&mut h, "driver", "driver.reconcile", &evidence(part));
            assert_eq!(ok(&r)["resolved"].as_array().unwrap().len(), count);
        }
        assert_eq!(occupied(&mut h), 0);
        assert_eq!(audited(&h, "driver.reconcile"), 170);
        assert_eq!(audited(&h, "intent.reconcile"), 1);

        // With that byte the same call is answered, and the frame keeps the limit.
        let mut h = harness::<S>(Some(longest));
        let r = call(
            &mut h,
            "driver",
            "driver.reconcile",
            &evidence(1..=DELIVERIES),
        );
        assert_eq!(ok(&r), answer);
        assert!(r.raw.len() <= longest);
        assert_eq!(audited(&h, "driver.reconcile"), 170);
        assert_eq!(audited(&h, "intent.reconcile"), 1);
        assert_eq!(occupied(&mut h), 0);
    }

    #[test]
    fn a_refused_answer_writes_nothing_memory() {
        a_refused_answer_writes_nothing::<MemoryStore>();
    }

    #[test]
    fn a_refused_answer_writes_nothing_sqlite() {
        a_refused_answer_writes_nothing::<SqliteStore>();
    }
}
