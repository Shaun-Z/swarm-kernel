//! H1-4, verifier (Lead #381, #391): `principal revoke` runs beside a working kernel
//! while one Swarm's rows are damaged. The revoked driver holds an open delivery lease
//! and a leased reset at that moment. The kernel keeps ticking while the damage lasts
//! and serves the healthy Swarm; after the repair another driver takes over without the
//! operator having to end anything, and nothing the first driver may have handed off is
//! handed off again. A failure that is no damage still fails the whole call, also on
//! this path. SQLite, two connections, without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::traits::{FaultInjector, NoFaults, PrincipalRef, PrincipalStore};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::{Failpoints, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const HEALTHY: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const LEAD2: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const BOB2: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const ALICE2: &str = "sess_5123456789ABCDEFGHJKMNPQRS";
    const RESET: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                {"member_id": "bob", "role_id": "worker", "pool": "codex"}],
            "concurrency": {"pools": {"claude": 4, "codex": 4}, "expiry_minutes": 30}})
    }

    fn recovery() -> Value {
        json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
            "policy": policy(), "plan": [{"action": "create", "binding_kind": "paseo", "member_id": "alice",
                "launch_digest": d("bb"), "prompt_digest": d("cc"), "replay_key": "rk-new"}],
            "operation_id": "op-recover"})
    }

    /// `driver_a` owns alice's session in both Swarms, `driver_b` all the others.
    fn harness() -> H {
        let scopes = json!([SWARM, HEALTHY]);
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": scopes, "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let session = |id: &str, member: &str, driver: &str, swarm: &str| {
            json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1,
                "swarm_id": swarm})
        };
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": scopes},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B)},
            "passphrases": ["operator"],
            "authority": {SWARM: kernel, HEALTHY: kernel},
            "sessions": [session(LEAD, "lead", DRV_B, SWARM),
                session(ALICE, "alice", DRV_A, SWARM), session(BOB, "bob", DRV_B, SWARM),
                session(LEAD2, "lead", DRV_B, HEALTHY), session(BOB2, "bob", DRV_B, HEALTHY),
                session(ALICE2, "alice", DRV_A, HEALTHY)],
            "lineage": [{"member_id": "gone", "parent_member_id": "alice", "pool": "codex",
                "depth": 1, "state": "terminated", "activated_epoch": 1, "grants": []}],
            "intents": [{"intent_id": RESET, "kind": "reset", "member_id": "alice",
                "origin": "apply", "replay_key": "rk-old", "launch_digest": d("bb"),
                "prompt_digest": d("cc"),
                "expected_session": {"session_id": ALICE, "epoch": 1}}],
            "grants": [{"operator": "operator", "kind": "operation", "method": "policy.commit",
                "swarm_id": SWARM, "operation_id": "op-recover",
                "request": {"method": "policy.commit", "params": recovery()}}]
        }))
        .unwrap();
        // The fixture gives only `SWARM` a policy.
        let mut policy =
            swarm_kernel_core::traits::ControlStore::policy(h.service.store(), &h.swarm)
                .unwrap()
                .unwrap();
        policy.swarm = HEALTHY.parse().unwrap();
        FixtureStore::seed_policy(h.service.store_mut(), policy).unwrap();
        for (who, swarm) in [
            ("driver_a", SWARM),
            ("driver_a", HEALTHY),
            ("driver_b", SWARM),
            ("driver_b", HEALTHY),
        ] {
            let p = json!({"swarm_id": swarm, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("{who}-{swarm}")});
            call(&mut h, who, "driver.attach", &p).unwrap();
        }
        h
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, Value> {
        let connection = ConnectionId(if who == "driver_a" { 1 } else { 2 });
        let c = h.caller(who).unwrap().on(connection);
        let r = h.call(&c, method, p);
        r.ok()
            .map(|m| Value::Object(m.clone()))
            .ok_or_else(|| serde_json::from_slice::<Value>(&r.raw).unwrap()["error"].clone())
    }

    fn send(h: &mut H, swarm: &str, from: &str, to: &str, key: &str) -> String {
        let p = json!({"swarm_id": swarm, "from": {"session_id": from, "epoch": 1}, "to": to,
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
        let r = call(h, "driver_b", "message.send", &p).unwrap();
        r["delivery_id"].as_str().unwrap().to_owned()
    }

    fn lease(h: &mut H, who: &str) -> Result<Vec<String>, Value> {
        let r = call(h, who, "driver.lease", &json!({"max": 8}))?;
        let mut out = Vec::new();
        for l in r["leases"].as_array().unwrap() {
            out.push(l["delivery_id"].as_str().unwrap().to_owned());
            if who == "driver_b" {
                let p = json!({"delivery_id": l["delivery_id"],
                    "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}});
                call(h, who, "driver.report", &p).unwrap();
            }
        }
        out.sort();
        Ok(out)
    }

    fn raw(h: &H) -> Connection {
        Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap()
    }

    fn other_process(h: &H, faults: Arc<dyn FaultInjector>) -> Service<SqliteStore> {
        let dir = h.service.store().dir().unwrap();
        let store = SqliteStore::open(dir, faults.clone()).unwrap();
        store.set_busy_timeout_ms(1).unwrap();
        let random = Arc::new(SeededRandom::new(7));
        Service::new(store, h.clock.clone(), random, faults, Config::new(h.node)).unwrap()
    }

    fn driver_a() -> PrincipalRef {
        PrincipalRef::Driver(DRV_A.parse().unwrap())
    }

    /// One column of every row of the Swarm set to a value no kernel writes. The rows
    /// keep their other columns, so work done meanwhile survives the repair.
    #[derive(Clone, Copy, Debug)]
    struct Damage {
        table: &'static str,
        column: &'static str,
        value: &'static str,
        /// The ending there cannot be planned, so the Swarm is reported.
        unsettled: bool,
    }

    const fn damage(
        table: &'static str,
        column: &'static str,
        value: &'static str,
        unsettled: bool,
    ) -> Damage {
        Damage {
            table,
            column,
            value,
            unsettled,
        }
    }

    impl Damage {
        fn key(&self) -> &'static str {
            if self.table == "deliveries" {
                "swarm"
            } else {
                "swarm_id"
            }
        }

        fn apply(&self, db: &Connection) {
            let (t, c, key) = (self.table, self.column, self.key());
            db.execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 CREATE TEMP TABLE kept AS SELECT rowid AS r, {c} AS v FROM {t}
                     WHERE {key} = '{SWARM}';
                 UPDATE {t} SET {c} = {} WHERE {key} = '{SWARM}';",
                self.value
            ))
            .unwrap();
            let rows: i64 = db
                .query_row("SELECT COUNT(*) FROM kept", [], |r| r.get(0))
                .unwrap();
            assert!(rows > 0, "{self:?} damages something");
        }

        /// Puts back what is still damaged.
        fn repair(&self, db: &Connection) {
            let (t, c) = (self.table, self.column);
            db.execute_batch(&format!(
                "UPDATE {t} SET {c} = (SELECT v FROM kept WHERE r = {t}.rowid)
                     WHERE rowid IN (SELECT r FROM kept) AND {c} IS {};",
                self.value
            ))
            .unwrap();
        }
    }

    const DAMAGES: &[Damage] = &[
        damage("policies", "policy", "x'7b'", false),
        damage("swarm_authority", "authority", "'garbage'", true),
        damage("swarm_authority", "lineage_revision", "-1", true),
        damage("lineage", "state", "'garbage'", false),
        damage("intents", "state", "'garbage'", true),
        damage("intents", "kind", "'garbage'", true),
        damage("intents", "expected_session", "'garbage'", true),
        damage("deliveries", "sender", "''", true),
        damage("deliveries", "expires_at", "-1", true),
        damage("deliveries", "holder", "'garbage'", true),
    ];

    fn ticks(h: &mut H) {
        for _ in 0..3 {
            h.clock.advance(60_000);
            // A failed tick is tried again by `serve`; it must not stop it.
            let _ = h.tick();
        }
    }

    fn live(damage: Option<&Damage>) {
        let mut h = harness();
        let handed = send(&mut h, SWARM, LEAD, "alice", "k1");
        let first = lease(&mut h, "driver_a").unwrap();
        assert_eq!(first, std::slice::from_ref(&handed));
        let behind = send(&mut h, SWARM, LEAD, "alice", "k2");
        let there = json!({"swarm_id": SWARM});
        let work = call(&mut h, "driver_a", "driver.intents", &there).unwrap();
        assert_eq!(work["intents"].as_array().unwrap().len(), 1);

        let db = raw(&h);
        // A service reads the deliveries when it starts and does not start over a
        // damaged one, so here the other process starts before the damage.
        // `revocation_damage.rs` starts it afterwards.
        let mut other = other_process(&h, Arc::new(NoFaults));
        if let Some(d) = damage {
            d.apply(&db);
        }
        let (done, _) = other.revoke_principal(&driver_a()).unwrap();
        let damaged: SwarmId = SWARM.parse().unwrap();
        let expected: &[SwarmId] = if damage.is_some_and(|d| d.unsettled) {
            &[damaged]
        } else {
            &[]
        };
        assert_eq!(done.unsettled, expected, "{damage:?}");
        let open: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE driver = ?1 AND ended_at IS NULL",
                [DRV_A],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(open, 0, "{damage:?}");

        // While it lasts: the kernel goes on, and the other driver gets neither the
        // reset nor a delivery of alice's.
        ticks(&mut h);
        if let Ok(work) = call(&mut h, "driver_b", "driver.intents", &there) {
            assert_eq!(work["intents"], json!([]), "{damage:?}");
        }
        let healthy = send(&mut h, HEALTHY, LEAD2, "bob", "k3");
        // Damage of one Swarm keeps nothing from another (SPEC §15.11).
        let leased = lease(&mut h, "driver_b");
        assert_eq!(leased, Ok(vec![healthy]), "{damage:?}");
        let marked = !h.service.is_served(&damaged);

        if let Some(d) = damage {
            d.repair(&db);
            // The mark lasts until a restart, whatever the row holds now.
            h.tick().unwrap();
            let asked = call(&mut h, "driver_b", "driver.intents", &there);
            assert_eq!(asked.is_err(), marked, "{damage:?}: {asked:?}");
            // A Swarm whose damage was met is served again only after a restart
            // (DAMAGE-CONTAIN, Lead #420). The same instance keeps the grants.
            let instance = h.service.config().kernel_instance;
            h = h.restart_with(|c| c.kernel_instance = instance).unwrap();
            for swarm in [SWARM, HEALTHY] {
                let p = json!({"swarm_id": swarm, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("again-{swarm}")});
                call(&mut h, "driver_b", "driver.attach", &p).unwrap();
            }
        }
        h.tick().unwrap();
        let work = call(&mut h, "driver_b", "driver.intents", &there).unwrap();
        assert_eq!(work["intents"], json!([]), "{damage:?}");
        assert_eq!(lease(&mut h, "driver_a").unwrap_or_default(), [""; 0]);
        let mut arrived = lease(&mut h, "driver_b").unwrap();
        assert_eq!(arrived, [""; 0], "{damage:?}");
        // The reset was leased, so it may have run: its `cleanup` stays with the revoked
        // driver, and the operator ends it before the plan (SPEC §15.8).
        let left: Vec<(String, String)> = db
            .prepare("SELECT kind, state FROM intents WHERE member_id = 'alice' ORDER BY seq")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let as_healthy = [("reset", "failed"), ("cleanup", "pending")]
            .map(|(k, s)| (k.to_owned(), s.to_owned()));
        assert_eq!(left, as_healthy, "{damage:?}");
        db.execute(
            "UPDATE intents SET state = 'cancelled', settled_at = 1 WHERE kind = 'cleanup'",
            [],
        )
        .unwrap();

        call(&mut h, "operator", "policy.commit", &recovery())
            .unwrap_or_else(|e| panic!("{damage:?} {e}"));
        let work = call(&mut h, "driver_b", "driver.intents", &there).unwrap();
        let p = json!({"swarm_id": SWARM, "member_id": "alice",
            "binding": {"kind": "paseo", "handle": "new"}, "operation_id": "bind",
            "intent_id": work["intents"][0]["intent_id"]});
        call(&mut h, "driver_b", "session.bind", &p).unwrap();
        for _ in 0..3 {
            arrived.extend(lease(&mut h, "driver_b").unwrap());
            ticks(&mut h);
        }
        assert_eq!(arrived, [behind], "{damage:?}");
        let state = h.record(&handed.parse().unwrap()).unwrap();
        assert!(state.status.outcome_unknown, "{damage:?} {state:?}");
    }

    #[test]
    fn a_healthy_takeover_is_the_control() {
        live(None);
    }

    #[test]
    fn damage_during_a_live_revocation_brings_nothing_back() {
        let failed: Vec<String> = DAMAGES
            .iter()
            .filter_map(|d| {
                std::panic::catch_unwind(|| live(Some(d))).err().map(|e| {
                    let text = e.downcast_ref::<String>().cloned();
                    format!("{}.{}: {}", d.table, d.column, text.unwrap_or_default())
                })
            })
            .collect();
        assert!(
            failed.is_empty(),
            "{}:\n{}",
            failed.len(),
            failed.join("\n")
        );
    }

    /// Every column of the Swarm's intents and deliveries.
    fn work(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
        let mut out = Vec::new();
        for (table, key) in [("intents", "swarm_id"), ("deliveries", "swarm")] {
            let sql = format!("SELECT * FROM {table} WHERE {key} = '{SWARM}' ORDER BY rowid");
            let mut stmt = db.prepare(&sql).unwrap();
            let n = stmt.column_count();
            let rows = stmt.query_map([], |r| (0..n).map(|i| r.get(i)).collect());
            out.extend(rows.unwrap().map(Result::unwrap));
        }
        out
    }

    /// The ending of the Swarm can be planned but not written to its end: no number is
    /// left for the `cleanup` of the leased reset. What was written of it is undone, so
    /// the Swarm's work is as it was; the sessions end all the same.
    #[test]
    fn an_ending_that_fails_half_way_leaves_the_work_as_it_was() {
        let mut h = harness();
        send(&mut h, SWARM, LEAD, "alice", "k1");
        lease(&mut h, "driver_a").unwrap();
        send(&mut h, SWARM, LEAD, "alice", "k2");
        let there = json!({"swarm_id": SWARM});
        call(&mut h, "driver_a", "driver.intents", &there).unwrap();
        let db = raw(&h);
        let last = "UPDATE intents SET seq = 9223372036854775807";
        assert_eq!(db.execute(last, []).unwrap(), 1);
        let before = work(&db);
        assert_eq!(before.len(), 3);
        let (done, _) = other_process(&h, Arc::new(NoFaults))
            .revoke_principal(&driver_a())
            .unwrap();
        assert_eq!(done.unsettled, [SWARM.parse().unwrap()]);
        assert_eq!(work(&db), before);
        let ended = "SELECT COUNT(*) FROM sessions WHERE end_reason = 'revoked'";
        let n: i64 = db.query_row(ended, [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2, "alice's in both Swarms");
    }

    /// Everything a revocation writes.
    fn written(db: &Connection) -> Vec<i64> {
        [
            "SELECT COUNT(*) FROM principals WHERE revoked = 1",
            "SELECT COUNT(*) FROM sessions WHERE ended_at IS NOT NULL",
            "SELECT COUNT(*) FROM audit",
            "SELECT COUNT(*) FROM grants WHERE attach_epoch > 0",
        ]
        .iter()
        .map(|sql| db.query_row(sql, [], |r| r.get(0)).unwrap())
        .collect()
    }

    /// On the path for damaged records, a store that is busy or fails at any point of
    /// the write revokes nothing, and the same call works afterwards.
    #[test]
    fn a_failure_that_is_no_damage_changes_nothing() {
        for point in [
            None,
            Some(points::REVOKE_AFTER_ATTACHMENTS),
            Some(points::PRINCIPAL),
            Some(points::PRINCIPAL_COMMIT),
        ] {
            let h = harness();
            let db = raw(&h);
            damage("swarm_authority", "authority", "'garbage'", true).apply(&db);
            let before = written(&db);
            let faults = Arc::new(Failpoints::new());
            let mut other = other_process(&h, faults.clone());
            if let Some(point) = point {
                faults.arm(point, 1);
            } else {
                db.execute_batch("BEGIN IMMEDIATE").unwrap();
            }
            let failed = other.revoke_principal(&driver_a());
            if point.is_none() {
                db.execute_batch("ROLLBACK").unwrap();
            }
            assert!(failed.is_err(), "{point:?}");
            assert_eq!(written(&db), before, "{point:?}");
            let live = other.store().principal(&driver_a()).unwrap().unwrap();
            assert!(!live.revoked, "{point:?}");
            let (done, _) = other.revoke_principal(&driver_a()).unwrap();
            assert_eq!(done.unsettled.len(), 1, "{point:?}");
        }
    }
}
