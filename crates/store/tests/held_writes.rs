//! H1-GROWTH-3 (#2603): writes that are held are one transaction. Whatever fails between the
//! first read and the commit, a call that answers has stored everything, and a call with an
//! error has stored nothing. A read counts as much as a write here.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use rusqlite::Connection;
    use serde_json::{Map, Value, json};
    use swarm_kernel_core::traits::{
        ControlStore as _, PrincipalRef, PrincipalStore as _, StoreError, WallMs,
    };
    use swarm_kernel_proto::envelope::{Method, parse_params};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, Prepared, Response};
    use swarm_kernel_testkit::vectors::authority_harness;

    const ONE: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const TWO: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const D1: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const I1: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const I2: &str = "int_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// The delivery and the intent of each Swarm, before the call and after it.
    const NOTHING: [&str; 3] = ["uncertain", "uncertain", "uncertain"];
    const ALL: [&str; 3] = ["handed_off", "done", "done"];

    /// Two Swarms with an intent each, and a message to `bob` in the first. All three are of
    /// leases that are over, so only the driver knows what became of them.
    fn ledger() -> Prepared {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let intent = |id: &str, swarm: &str| {
            json!({"intent_id": id, "swarm_id": swarm, "kind": "cleanup", "origin": "apply",
                "member_id": "alice", "replay_key": id, "state": "uncertain", "lease_epoch": 1,
                "driver_epoch": 1, "outcome_unknown": true})
        };
        let message = json!({"swarm_id": ONE, "origin_node": NODE, "origin_seq": 1});
        let fixture = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "roles": [{"role_id": "r"}],
                "members": [{"member_id": "alice", "role_id": "r"},
                    {"member_id": "bob", "role_id": "r"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {ONE: kernel, TWO: kernel},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [ONE, TWO]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [ONE, TWO], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "sessions": [{"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1}],
            "intents": [intent(I1, ONE), intent(I2, TWO)],
            "messages": [{"message_id": message, "from_member_id": "alice",
                "to_member_id": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "admitted_at_utc_ms": NOW}],
            "deliveries": [{"delivery_id": D1, "message_id": message, "state": "uncertain",
                "outcome_unknown": true, "lease_epoch": 1, "lease_open": true,
                "lease_holder": "driver", "expires_at_utc_ms": NOW + 1_800_000}]
        });
        let h = authority_harness::<SqliteStore>(&fixture).unwrap();
        // The fixture gives the policy to the first Swarm only.
        let copy = format!(
            "CREATE TEMP TABLE p AS SELECT * FROM policies;
             UPDATE p SET swarm_id = '{TWO}'; INSERT INTO policies SELECT * FROM p"
        );
        file(&h).execute_batch(&copy).unwrap();
        h.prepared().unwrap()
    }

    /// The ledger as another process sees it.
    fn file(h: &Harness<SqliteStore>) -> Connection {
        let dir = h.service.store().dir().unwrap().to_owned();
        Connection::open(dir.join("ledger.sqlite3")).unwrap()
    }

    fn attached(ledger: &Prepared) -> (Harness<SqliteStore>, Caller) {
        let mut h = ledger.copy().unwrap();
        let driver = h.caller("driver").unwrap().on(ConnectionId(1));
        for swarm in [ONE, TWO] {
            let p = json!({"swarm_id": swarm, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": swarm});
            assert!(h.call(&driver, "driver.attach", &p).ok().is_some());
        }
        (h, driver)
    }

    fn evidence() -> Map<String, Value> {
        let intent = |id| json!({"intent_id": id, "lease_epoch": 1, "evidence": "done"});
        let p = json!({"sessions": [{"session": {"session_id": BOB, "epoch": 1}, "state": "idle"}],
            "deliveries": [{"delivery_id": D1, "lease_epoch": 1, "evidence": "handed_off"}],
            "intents": [intent(I1), intent(I2)]});
        p.as_object().unwrap().clone()
    }

    fn reconcile(h: &mut Harness<SqliteStore>, driver: &Caller) -> Response {
        h.call(driver, "driver.reconcile", &Value::Object(evidence()))
    }

    fn stored(h: &Harness<SqliteStore>) -> [String; 3] {
        let db = file(h);
        [
            ("deliveries", "delivery_id", D1),
            ("intents", "intent_id", I1),
            ("intents", "intent_id", I2),
        ]
        .map(|(table, column, id)| {
            let sql = format!("SELECT state FROM {table} WHERE {column} = ?1");
            db.query_row(&sql, [id], |r| r.get(0)).unwrap()
        })
    }

    /// The whole answer: it names the delivery, and no session as gone.
    fn whole() -> Value {
        json!({"resolved": [{"delivery_id": D1, "state": "handed_off", "outcome_unknown": true}],
            "stale_sessions": []})
    }

    /// Whether the call answered. What it answered has to be what the ledger says.
    fn check(at: &str, h: &Harness<SqliteStore>, r: &Response) -> bool {
        if let Some(answer) = r.ok() {
            assert_eq!(Value::Object(answer.clone()), whole(), "{at}");
            assert_eq!(stored(h), ALL, "{at}");
            return true;
        }
        assert_eq!(r.code(), Some("internal"), "{at}");
        assert_eq!(stored(h), NOTHING, "{at}");
        false
    }

    /// Runs `one` for each number of `at` on a few threads.
    fn each(at: impl Iterator<Item = u64> + Send, one: impl Fn(u64) + Sync) {
        let at = Mutex::new(at);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    loop {
                        let next = at.lock().unwrap().next();
                        let Some(n) = next else { return };
                        one(n);
                    }
                });
            }
        });
    }

    /// One statement is stopped, at each step of SQLite in turn: often it is a read. A write
    /// that is stopped rolls the whole transaction back, which SQLite does by itself.
    #[test]
    fn a_statement_that_is_stopped_leaves_all_or_nothing() {
        stopped_at_each_step(1);
    }

    /// As above, but from that step on nothing works until the call has its error (#2634). So the
    /// ROLLBACK fails too, and the repeat must not take what is still open for stored.
    #[test]
    fn a_rollback_that_fails_leaves_all_or_nothing() {
        stopped_at_each_step(u64::MAX);
    }

    /// Stops `length` steps in a row, from each step on.
    fn stopped_at_each_step(length: u64) {
        let ledger = ledger();
        let steps = {
            let (mut h, driver) = attached(&ledger);
            let count = h.service.store_mut().count_steps().unwrap();
            let r = reconcile(&mut h, &driver);
            assert!(check("nothing stopped", &h, &r));
            count.load(Ordering::Relaxed)
        };
        let [answered, failed, committed] = [const { AtomicU64::new(0) }; 3];
        each(1..=steps, |at| {
            let (mut h, driver) = attached(&ledger);
            // 0 is before the call and after it.
            let step = Arc::new(AtomicU64::new(0));
            let here = Arc::clone(&step);
            let handler = move || {
                let n = here.load(Ordering::Relaxed);
                if n > 0 {
                    here.store(n + 1, Ordering::Relaxed);
                }
                n >= at && n - at < length
            };
            h.service.store_mut().at_each_step(handler).unwrap();
            step.store(1, Ordering::Relaxed);
            let r = reconcile(&mut h, &driver);
            step.store(0, Ordering::Relaxed);
            // The commit itself can have done its work before it is stopped (SPEC §7.1).
            if r.ok().is_none() && stored(&h) == ALL {
                assert!(reconcile(&mut h, &driver).ok().is_some());
                committed.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if check(&format!("step {at} of {steps}"), &h, &r) {
                answered.fetch_add(1, Ordering::Relaxed);
                return;
            }
            failed.fetch_add(1, Ordering::Relaxed);
            let again = reconcile(&mut h, &driver);
            assert!(check("the repeat", &h, &again), "step {at}: {again:?}");
        });
        // Steps after the commit fail nothing; the others do. The commit has very few.
        assert!(failed.load(Ordering::Relaxed) > steps / 2);
        assert!(committed.load(Ordering::Relaxed) <= 2, "{committed:?}");
        println!(
            "{steps} steps, answered {answered:?}, failed {failed:?}, in the commit {committed:?}"
        );
    }

    /// Each read fails in turn, and the transaction is gone with it.
    #[test]
    fn a_read_that_ends_the_transaction_ends_the_call() {
        let ledger = ledger();
        let reads = {
            let (mut h, driver) = attached(&ledger);
            let before = h.faults.hits(points::HELD_READ);
            assert!(reconcile(&mut h, &driver).ok().is_some());
            h.faults.hits(points::HELD_READ) - before
        };
        assert!(reads > 5, "{reads}");
        each(1..=reads, |nth| {
            let (mut h, driver) = attached(&ledger);
            h.faults.arm_at(points::HELD_READ, nth);
            let r = reconcile(&mut h, &driver);
            let at = format!("read {nth} of {reads}");
            assert!(!check(&at, &h, &r), "{at}: {r:?}");
            let again = reconcile(&mut h, &driver);
            assert!(check("the repeat", &h, &again), "{at}: {again:?}");
        });
    }

    /// An entry of a Swarm that this driver may not act in, or that is damaged, is ignored (SPEC
    /// §14.2, §15.11). It keeps nothing from the entries of the other Swarm.
    #[test]
    fn an_entry_that_is_ignored_keeps_nothing_from_the_others() {
        let ledger = ledger();
        for change in ["authority = 'native'", "authority = 'garbage'"] {
            for swarm in [ONE, TWO] {
                let (mut h, driver) = attached(&ledger);
                let sql = format!("UPDATE swarm_authority SET {change} WHERE swarm_id = '{swarm}'");
                assert_eq!(h.service.store_mut().change_silently(&sql), Ok(1));
                // Past the harness, which compares rows that no longer agree.
                let params = parse_params(Method::DriverReconcile, evidence()).unwrap();
                let r = h.service.handle(&driver, Method::DriverReconcile, params);
                let answer = Value::Object(r.result.unwrap());
                if swarm == TWO {
                    assert_eq!(answer, whole(), "{change}");
                    assert_eq!(stored(&h), ["handed_off", "done", "uncertain"], "{change}");
                } else {
                    let bob = json!([{"session_id": BOB, "epoch": 1}]);
                    assert_eq!(answer, json!({"resolved": [], "stale_sessions": bob}));
                    assert_eq!(stored(&h), ["uncertain", "uncertain", "done"], "{change}");
                }
            }
        }
    }

    /// `principal revoke` holds its writes too, from the first read to the commit. Whichever read
    /// loses the transaction, the driver is not revoked, and nothing of it has ended.
    #[test]
    fn a_revocation_that_loses_its_transaction_changes_nothing() {
        let ledger = ledger();
        let id = PrincipalRef::Driver(DRV.parse().unwrap());
        let written = |h: &Harness<SqliteStore>| {
            [
                "SELECT COUNT(*) FROM principals WHERE revoked = 1",
                "SELECT COUNT(*) FROM past_sessions WHERE ended_at IS NOT NULL",
                "SELECT COUNT(*) FROM grants WHERE attach_epoch > 0",
                "SELECT COUNT(*) FROM audit",
            ]
            .map(|sql| file(h).query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap())
        };
        let reads = {
            let (mut h, _) = attached(&ledger);
            let before = h.faults.hits(points::HELD_READ);
            h.service.revoke_principal(&id).unwrap();
            h.faults.hits(points::HELD_READ) - before
        };
        assert!(reads > 5, "{reads}");
        each(1..=reads, |nth| {
            let (mut h, _) = attached(&ledger);
            let before = written(&h);
            h.faults.arm_at(points::HELD_READ, nth);
            assert!(h.service.revoke_principal(&id).is_err(), "read {nth}");
            assert_eq!(written(&h), before, "read {nth}");
            h.service.revoke_principal(&id).unwrap();
            assert_eq!(written(&h)[0], 1, "read {nth}");
        });
    }

    /// Without its transaction the store reads and writes nothing more, does not say that it
    /// committed, and works again after the release.
    #[test]
    fn held_writes_that_are_gone_are_refused_until_the_release() {
        for commit in [true, false] {
            let mut h = ledger().copy().unwrap();
            let one = ONE.parse().unwrap();
            let store = h.service.store_mut();
            store.hold_writes().unwrap();
            store.swarm(&one).unwrap();
            h.faults.arm_at(points::HELD_READ, 1);
            let store = h.service.store_mut();
            assert!(store.swarm(&one).is_err());
            assert_eq!(store.swarm(&one).err(), Some(StoreError::Unavailable));
            let id = PrincipalRef::Driver(DRV.parse().unwrap());
            let revoked = store.revoke_principal(&id, WallMs(NOW), &[]);
            assert_eq!(revoked.err(), Some(StoreError::Unavailable));
            let released = store.release_writes(commit);
            assert_eq!(released.is_err(), commit);
            assert!(!store.principal(&id).unwrap().unwrap().revoked);
            assert!(store.swarm(&one).unwrap().is_some());
            h.service.revoke_principal(&id).unwrap();
            let store = h.service.store();
            assert!(store.principal(&id).unwrap().unwrap().revoked);
        }
    }
}
