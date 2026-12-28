//! H1-LIMITS: one pass takes a limited number of each kind of timer, and of each Swarm in turn:
//! leases, deadlines (see `timer_slices.rs`), waits and intent leases.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_7123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    /// Of each kind for one pass.
    const OF_PASS: usize = 256;
    /// Of each Swarm. A pass has no room for one timer of each member of both.
    const MEMBERS: usize = 200;

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 1_000 + member)
    }

    /// Two Swarms with one driver. `more` is added to the fixture.
    fn world(more: Value) -> H {
        let ids = [SWARM, OTHER];
        let mut sessions = Vec::new();
        for (n, swarm) in ids.iter().enumerate() {
            for m in 0..MEMBERS {
                sessions.push(
                    json!({"session_id": session(n, m), "member_id": format!("m{m}"),
                    "swarm_id": swarm, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{m}-{n}")}}),
                );
            }
        }
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let members: Vec<Value> = (0..MEMBERS)
            .map(|m| json!({"member_id": format!("m{m}"), "role_id": "w"}))
            .collect();
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": ids},
                "driver": {"kind": "driver", "id": DRV, "scopes": ids, "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability", "idempotent_deliver",
                        "idempotent_lifecycle"]}},
            "authority": {SWARM: kernel.clone(), OTHER: kernel},
            "sessions": sessions
        });
        let Value::Object(more) = more else {
            panic!("no object")
        };
        f.as_object_mut().expect("object").extend(more);
        let mut h = authority_harness::<SqliteStore>(&f).expect("harness");
        let sql = format!(
            "INSERT INTO policies SELECT '{OTHER}', revision, digest, policy_digest, policy,
                 committed_at, committed_by FROM policies WHERE swarm_id = '{SWARM}'"
        );
        assert_eq!(ledger(&h).execute(&sql, []), Ok(1));
        for (n, swarm) in ids.iter().enumerate() {
            let p = json!({"swarm_id": swarm, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": format!("att{n}")});
            call(&mut h, "driver.attach", &p);
        }
        h
    }

    fn ledger(h: &H) -> Connection {
        let dir = h.service.store().dir().expect("dir");
        Connection::open(dir.join("ledger.sqlite3")).expect("open")
    }

    fn call(h: &mut H, method: &str, p: &Value) -> Value {
        let caller = h.caller("driver").expect("caller").on(ConnectionId(1));
        let r = h.call(&caller, method, p);
        let done = r.ok().cloned();
        Value::Object(done.unwrap_or_else(|| panic!("{method} {p}: {r:?}")))
    }

    fn count(h: &H, what: &str) -> usize {
        let sql = format!("SELECT count(*) FROM {what}");
        let n: i64 = ledger(h).query_row(&sql, [], |r| r.get(0)).expect("count");
        usize::try_from(n).expect("count")
    }

    fn pass(h: &mut H) -> Next {
        for _ in 1..1_000 {
            let next = h.service.slice().1;
            if next != Next::GoOn {
                return next;
            }
        }
        panic!("the pass never ends");
    }

    #[test]
    fn waits_that_end_together_are_for_two_passes() {
        let waiting = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": MINUTE, "wait_end_ms": NOW + MINUTE});
        let all: serde_json::Map<_, _> = [SWARM, OTHER]
            .iter()
            .flat_map(|s| (0..MEMBERS).map(move |m| format!("{s}/m{m}")))
            .map(|m| (m, waiting.clone()))
            .collect();
        let mut h = world(json!({"availability": all}));
        let of = |swarm: &str| {
            format!("availability WHERE wait_end IS NOT NULL AND swarm_id = '{swarm}'")
        };
        h.clock.advance(MINUTE);
        h.faults.arm(points::AVAILABILITY, u32::MAX);
        assert_eq!(pass(&mut h), Next::Later, "nothing can be written");
        h.faults.disarm(points::AVAILABILITY);
        assert_eq!(pass(&mut h), Next::Again);
        for swarm in [SWARM, OTHER] {
            assert_eq!(count(&h, &of(swarm)), MEMBERS - OF_PASS / 2, "{swarm}");
        }
        assert_eq!(pass(&mut h), Next::Later);
        assert_eq!(count(&h, "availability WHERE wait_end IS NOT NULL"), 0);
    }

    /// The lifecycle of a Swarm comes after all of its intent leases, also when they need two
    /// passes.
    #[test]
    fn intent_leases_that_end_together_are_for_two_passes() {
        let digest = &format!("sha256:{}", "b".repeat(64));
        let intents: Vec<Value> = [SWARM, OTHER]
            .iter()
            .zip(0..)
            .flat_map(|(s, n)| (0..MEMBERS).map(move |m| (s, n, m)))
            .map(|(s, n, m)| {
                json!({"intent_id": format!("int_0{n}{m:024}"), "kind": "create", "swarm_id": s,
                    "member_id": format!("m{m}"), "state": "pending", "origin": "apply",
                    "replay_key": format!("new-{m}"), "expires_at_ms": NOW + MINUTE,
                    "launch_digest": digest, "prompt_digest": digest})
            })
            .collect();
        let mut h = world(json!({"intents": intents}));
        for swarm in [SWARM, OTHER] {
            let p = json!({"swarm_id": swarm, "max": 64});
            while !call(&mut h, "driver.intents", &p)["intents"]
                .as_array()
                .expect("intents")
                .is_empty()
            {}
        }
        let before = count(&h, "intents WHERE state = 'dispatching'");
        assert_eq!(before, 2 * MEMBERS);
        h.clock.advance(5 * MINUTE);
        assert_eq!(pass(&mut h), Next::Again);
        let left = count(&h, "intents WHERE state = 'dispatching'");
        assert_eq!(left, 2 * MEMBERS - OF_PASS);
        let of = |state: &str| format!("intents WHERE kind = 'create' AND state = '{state}'");
        // Their time is over too, but the lifecycle waits for all leases.
        assert_eq!(count(&h, &of("pending")), OF_PASS);
        assert_eq!(pass(&mut h), Next::Later);
        assert_eq!(count(&h, &of("dispatching")), 0);
        assert_eq!(count(&h, &of("pending")), 0);
    }

    /// A lease that was left out keeps its deadline: at the same instant the lease ends first.
    #[test]
    fn a_lease_that_is_left_out_keeps_its_deadline() {
        let mut h = world(json!({}));
        for (swarm, n) in [SWARM, OTHER].iter().zip(0..) {
            for m in 1..MEMBERS {
                // Nobody sends or gets more than 256.
                let p = json!({"swarm_id": swarm, "to": format!("m{m}"), "thread_id": "t",
                    "from": {"session_id": session(n, 0), "epoch": 1}, "summary": "s", "body": "x",
                    "idempotency_key": format!("k{m}")});
                call(&mut h, "message.send", &p);
            }
        }
        let all = 2 * (MEMBERS - 1);
        h.clock.advance(29 * MINUTE);
        while !call(&mut h, "driver.lease", &json!({"max": 64}))["leases"]
            .as_array()
            .expect("leases")
            .is_empty()
        {}
        let of = |state: &str| format!("deliveries WHERE state = '{state}'");
        assert_eq!(count(&h, &of("dispatching")), all);
        h.clock.advance(5 * MINUTE);
        assert_eq!(pass(&mut h), Next::Again);
        assert_eq!(count(&h, &of("dispatching")), all - OF_PASS);
        assert_eq!(count(&h, &of("queued")), OF_PASS);
        assert_eq!(count(&h, &of("uncertain")), 0);
        while pass(&mut h) != Next::Later {}
        // The deadlines of the leases that ended last.
        pass(&mut h);
        assert_eq!(count(&h, &of("uncertain")), all);
    }
}
