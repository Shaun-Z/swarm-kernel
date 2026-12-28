//! By the verifier (H1-LIMITS part 2a): a request between two slices of the timer gives out again
//! what the pass has listed as over. The new lease and the new wait keep their own time: they do
//! not end with the old one, and they do end when their own time has come.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{Actor, Clock, MonoMs, PrincipalStore as _, WallMs};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const MINUTE: u64 = 60_000;

    fn session(member: usize) -> String {
        format!("sess_00{member:024}")
    }

    /// A clock that is 30 ms further at each look, so that a slice has one item.
    struct Steps(Arc<dyn Clock>, AtomicU64);

    impl Clock for Steps {
        fn wall(&self) -> WallMs {
            self.0.wall()
        }
        fn monotonic(&self) -> MonoMs {
            let more = self.1.fetch_add(30, Ordering::Relaxed);
            MonoMs(self.0.monotonic().0 + more)
        }
    }

    /// One Swarm of four members with one driver, and an `archive` for m1 and one for m2.
    fn world() -> H {
        let archive = |m: usize| {
            json!({"intent_id": format!("int_{m}123456789ABCDEFGHJKMNPQRS"), "kind": "archive",
                "member_id": format!("m{m}"), "origin": "apply", "replay_key": format!("rk{m}"),
                "expected_session": {"session_id": session(m), "epoch": 1}})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": (0..4).map(|m| json!({"member_id": format!("m{m}"),
                    "role_id": "w"})).collect::<Vec<_>>(),
                "concurrency": {"pools": {}, "expiry_minutes": 300}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": (0..4).map(|m| json!({"session_id": session(m),
                "member_id": format!("m{m}"), "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "paseo", "handle": format!("a{m}")}})).collect::<Vec<_>>(),
            "intents": [archive(1), archive(2)]
        }))
        .expect("harness");
        let dir = h.service.store().dir().expect("dir").to_owned();
        let mut store = SqliteStore::open(&dir, h.faults.clone()).expect("open");
        store.act_as(Actor::Kernel);
        let clock = Arc::new(Steps(h.clock.clone(), AtomicU64::new(0)));
        let random = Arc::new(SeededRandom::new(1));
        h.service = (h.service).copy_over(store, clock, random, h.faults.clone());
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "att"});
        call(&mut h, "driver.attach", &p);
        h
    }

    fn call(h: &mut H, method: &str, p: &Value) -> Value {
        let caller = h.caller("driver").expect("caller").on(ConnectionId(1));
        let r = h.call(&caller, method, p);
        let done = r.ok().cloned();
        Value::Object(done.unwrap_or_else(|| panic!("{method} {p}: {r:?}")))
    }

    /// The rows of `sql`, each as text.
    fn rows(h: &H, sql: &str) -> Vec<String> {
        let dir = h.service.store().dir().expect("dir");
        let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
        let mut stmt = db.prepare(sql).expect("sql");
        stmt.query_map([], |r| r.get::<_, String>(0))
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("row")
    }

    /// Runs slices until `one` is no longer in what `sql` lists, and the pass has more to do.
    fn until_first(h: &mut H, sql: &str) -> String {
        let before = rows(h, sql);
        assert_eq!(before.len(), 2, "{before:?}");
        for _ in 0..100 {
            assert_eq!(h.service.slice().1, Next::GoOn);
            let after = rows(h, sql);
            if after.len() == 1 {
                return after[0].clone();
            }
            assert_eq!(after.len(), 2, "one item for each slice");
        }
        panic!("nothing ended");
    }

    fn whole_pass(h: &mut H) {
        for _ in 0..200 {
            if h.service.slice().1 != Next::GoOn {
                return;
            }
        }
        panic!("the pass never ends");
    }

    #[test]
    fn a_message_leased_again_between_two_slices_keeps_its_own_time() {
        let mut h = world();
        for m in 1..3 {
            let p = json!({"swarm_id": SWARM, "to": "m3", "thread_id": "t", "summary": "s",
                "from": {"session_id": session(m), "epoch": 1}, "body": "x",
                "idempotency_key": format!("k{m}")});
            call(&mut h, "message.send", &p);
        }
        let first = call(&mut h, "driver.lease", &json!({"max": 2}));
        assert_eq!(first["leases"].as_array().map(Vec::len), Some(2));
        let ttl = first["leases"][0]["lease_ttl_ms"].as_u64().expect("ttl");
        h.clock.advance(ttl);
        let sql = "SELECT delivery_id FROM deliveries WHERE state = 'dispatching'";
        let id = until_first(&mut h, sql);
        let p = json!({"delivery_id": id, "lease_epoch": 1,
            "outcome": {"kind": "refused", "retryable": true, "reason": "r"}});
        call(&mut h, "driver.report", &p);
        let again = call(&mut h, "driver.lease", &json!({"max": 2}));
        assert_eq!(again["leases"][0]["delivery_id"], json!(id));
        assert_eq!(again["leases"][0]["lease_epoch"], json!(2));
        whole_pass(&mut h);
        assert_eq!(rows(&h, sql), [id], "it does not end with the old lease");
        h.clock.advance(ttl);
        whole_pass(&mut h);
        assert_eq!(rows(&h, sql), [""; 0], "its own time has come");
    }

    #[test]
    fn an_intent_leased_again_between_two_slices_keeps_its_own_time() {
        let mut h = world();
        let first = call(&mut h, "driver.intents", &json!({"swarm_id": SWARM}));
        assert_eq!(first["intents"].as_array().map(Vec::len), Some(2));
        let ttl = h.service.config().lease_ttl_ms;
        h.clock.advance(ttl);
        let sql = "SELECT intent_id FROM intents WHERE state = 'dispatching'";
        let id = until_first(&mut h, sql);
        let p = json!({"intent_id": id, "lease_epoch": 1,
            "outcome": {"kind": "refused", "retryable": true, "reason": "r"}});
        call(&mut h, "driver.intent_report", &p);
        let again = call(&mut h, "driver.intents", &json!({"swarm_id": SWARM}));
        assert_eq!(again["intents"][0]["intent_id"], json!(id), "{again}");
        assert_eq!(again["intents"][0]["lease_epoch"], json!(2));
        whole_pass(&mut h);
        assert_eq!(rows(&h, sql), [id], "it does not end with the old lease");
        h.clock.advance(ttl);
        whole_pass(&mut h);
        assert_eq!(rows(&h, sql), [""; 0], "its own time has come");
    }

    #[test]
    fn a_wait_reported_again_between_two_slices_keeps_its_own_time() {
        let mut h = world();
        let report = |h: &mut H, m: usize, id: &str| {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": session(m), "epoch": 1},
                "state": "unavailable", "report_id": id, "reason": "overloaded",
                "retry_after_ms": 30 * MINUTE});
            call(h, "driver.availability", &p);
        };
        report(&mut h, 1, "a");
        report(&mut h, 2, "a");
        h.clock.advance(30 * MINUTE);
        let sql = "SELECT member_id FROM availability WHERE state = 'unavailable'";
        let member = until_first(&mut h, sql);
        let m = member[1..].parse().expect("number");
        report(&mut h, m, "b");
        whole_pass(&mut h);
        assert_eq!(rows(&h, sql), [member], "it does not end with the old wait");
        h.clock.advance(30 * MINUTE);
        whole_pass(&mut h);
        assert_eq!(rows(&h, sql), [""; 0], "its own time has come");
    }

    /// SPEC §15.11: nothing settles a delivery of a damaged Swarm, also when the pass has listed it
    /// before a request met the damage.
    #[test]
    fn a_message_listed_before_the_damage_was_met_stays_as_it_is() {
        for damaged in [false, true] {
            let mut h = world();
            for m in 1..3 {
                let p = json!({"swarm_id": SWARM, "to": "m3", "thread_id": "t", "summary": "s",
                    "from": {"session_id": session(m), "epoch": 1}, "body": "x",
                    "idempotency_key": format!("k{m}")});
                call(&mut h, "message.send", &p);
            }
            h.clock.advance(300 * MINUTE);
            let sql = "SELECT delivery_id FROM deliveries WHERE state = 'queued'";
            let id = until_first(&mut h, sql);
            if damaged {
                let sql = "UPDATE grants SET kinds = 'no kind' WHERE attach_epoch > 0";
                assert_eq!(h.service.store_mut().change_silently(sql), Ok(1));
            }
            let who = h.caller("operator").expect("caller");
            let r = h.call(&who, "swarm.status", &json!({"swarm_id": SWARM}));
            assert_eq!(r.code(), damaged.then_some("corrupt_store"));
            whole_pass(&mut h);
            whole_pass(&mut h);
            let left = if damaged { vec![id] } else { vec![] };
            assert_eq!(rows(&h, sql), left);
        }
    }
}
