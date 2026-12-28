//! K-SWITCH-ROWS (EXT-PASEO §14.9): the switch to the kernel is refused beside exactly those
//! driver rows with which a driver could not attach after it. Without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MODE: &str = "paseo.swarm.mode.get";
    const BEGIN: &str = "paseo.swarm.mode.begin";
    const COMMIT: &str = "paseo.swarm.mode.commit";

    fn drv(n: usize) -> String {
        format!("drv_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn policy() -> Value {
        json!({"format": 2, "roles": [{"role_id": "r", "grants": []}],
            "members": [{"member_id": "a", "role_id": "r"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}})
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "worker-1",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    struct World {
        h: Harness<SqliteStore>,
    }

    impl World {
        /// A Swarm that was under the kernel and is `native` now. The drivers 0 and 1 have
        /// attached, the driver 2 has a grant and has never attached.
        fn new() -> Self {
            let caps = json!(["ack", "lifecycle", "ext.paseo"]);
            let driver = |n| {
                json!({"kind": "driver", "id": drv(n), "scopes": [SWARM], "operator": OP,
                    "capabilities": caps})
            };
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(),
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo"]},
                    "d0": driver(0), "d1": driver(1), "d2": driver(2)},
                "passphrases": ["operator"],
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}}});
            let h = authority_harness::<SqliteStore>(&f).unwrap();
            let mut w = Self { h };
            assert_eq!(w.attach(0, 5), None);
            assert_eq!(w.attach(1, 5), None);
            let away = json!({"swarm_id": SWARM, "operation_id": "away", "to": "native",
                "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
                "drain_timeout_ms": 600_000, "host": host()});
            let open = w.begin(&away).unwrap();
            let p = json!({"operation_id": "away-2", "transition_id": open});
            assert!(w.ask("operator", COMMIT, &p).ok().is_some());
            w
        }

        fn ask(&mut self, who: &str, method: &str, p: &Value) -> Response {
            let on = who.strip_prefix('d').and_then(|n| n.parse::<u64>().ok());
            let c = self.h.caller(who).unwrap();
            let c = c.on(ConnectionId(on.map_or(100, |n| n.saturating_add(1))));
            self.h.call(&c, method, p)
        }

        /// What `driver.attach` was refused with.
        fn attach(&mut self, n: usize, worker: u64) -> Option<String> {
            let p = json!({"swarm_id": SWARM, "worker_generation": worker,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{n}-{worker}")});
            let r = self.ask(&format!("d{n}"), "driver.attach", &p);
            r.code().map(str::to_owned)
        }

        /// The transition, or what the begin was refused with.
        fn begin(&mut self, p: &Value) -> Result<Value, String> {
            self.h.approve("operator", BEGIN, p).unwrap();
            let r = self.ask("operator", BEGIN, p);
            match r.ok() {
                Some(done) => Ok(done["transition_id"].clone()),
                None => Err(r.code().unwrap_or("no code").to_owned()),
            }
        }

        /// The switch back, from the record before any damage.
        fn back(&mut self) -> Value {
            let r = self.ask("operator", MODE, &json!({"swarm_id": SWARM}));
            let r = Value::Object(r.ok().unwrap().clone());
            let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
            json!({"swarm_id": SWARM, "operation_id": "back", "to": "kernel",
                "expected_mode_revision": 2, "expected_policy_revision": r["policy_revision"],
                "expected_lineage_revision": r["lineage_revision"],
                "expected_placement_revision": r["record"]["placement_revision"],
                "expected_driver_epoch": r["record"]["driver_epoch"],
                "drain_timeout_ms": 600_000, "host": host(),
                "manifest_digest": manifest_digest([]).unwrap(), "manifest_count": 0,
                "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
                "import": [], "parentless_generated": [], "confirmed_differences": [],
                "resulting_policy_digest": wire.digest().unwrap().as_str(),
                "drivers": [drv(0)], "last_native_seq": 0})
        }

        fn commit(&mut self, transition: &Value) -> Option<String> {
            let p = json!({"operation_id": "back-2", "transition_id": transition,
                "bindings": []});
            self.ask("operator", COMMIT, &p).code().map(str::to_owned)
        }

        /// Damage of the file: the stored schema takes every value for a moment.
        fn change(&self, n: usize, change: &str) {
            let dir = self.h.service.store().dir().unwrap();
            let c = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
            let set = |from: &str, to: &str| {
                c.execute_batch(&format!(
                    "PRAGMA writable_schema = ON;
                     UPDATE sqlite_schema SET sql = replace(sql, '{from}', '{to}')
                     WHERE type = 'table' AND name = 'grants';
                     PRAGMA writable_schema = RESET;"
                ))
                .unwrap();
            };
            c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;")
                .unwrap();
            set("NOT NULL", "/*n n*/");
            let sql = format!("UPDATE grants SET {change} WHERE principal = '{}'", drv(n));
            assert_eq!(c.execute(&sql, []).unwrap(), 1, "{sql}");
            set("/*n n*/", "NOT NULL");
        }
    }

    /// Asks everything about one row. `None` when the answers agree, and else what they are.
    fn answers(n: usize, change: &str) -> (bool, Option<String>) {
        let of = json!({"swarm_id": SWARM});

        // What the refusal is for: somebody attaches after a switch that nobody refused.
        let mut w = World::new();
        let p = w.back();
        let open = w.begin(&p).unwrap();
        assert_eq!(w.commit(&open), None);
        w.change(n, change);
        let own = w.attach(n, 20);
        let mut other = World::new();
        let open = other.begin(&p).unwrap();
        assert_eq!(other.commit(&open), None);
        other.change(n, change);
        let other = other.attach(0, 21);
        let stops = [&own, &other].contains(&&Some("corrupt_store".to_owned()));

        let mut w = World::new();
        w.change(n, change);
        let r = w.ask("operator", MODE, &of);
        let r = r.ok().unwrap();
        let said = r.get("drivers_damaged") == Some(&json!(true));
        let begin = w.begin(&p).err();

        let mut w = World::new();
        let open = w.begin(&p).unwrap();
        w.change(n, change);
        let commit = w.commit(&open);

        let want = stops.then(|| "corrupt_store".to_owned());
        let agree = said == stops && begin == want && commit == want;
        let all = format!(
            "driver {n}, {change}: attaches {own:?}, another one {other:?}; \
             said {said}, begin {begin:?}, commit {commit:?}"
        );
        (stops, (!agree).then_some(all))
    }

    fn compare(n: usize, changes: &[String]) {
        let mut wrong = Vec::new();
        let mut stopping = 0_usize;
        for change in changes {
            let (stops, differs) = answers(n, change);
            stopping = stopping.saturating_add(usize::from(stops));
            wrong.extend(differs);
        }
        println!("{} rows, {stopping} of them stop an attach", changes.len());
        assert!(stopping > 0 && stopping < changes.len());
        assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    }

    fn changes(epochs: &[&str], workers: &[&str], kinds: &[&str]) -> Vec<String> {
        let mut all = Vec::new();
        for e in epochs {
            for w in workers {
                for k in kinds {
                    all.push(format!(
                        "attach_epoch = {e}, worker_generation = {w}, kinds = {k}"
                    ));
                }
            }
        }
        all
    }

    #[test]
    fn the_switch_is_refused_beside_exactly_the_rows_that_stop_an_attach() {
        let nine = format!(
            "'{}'",
            ["a", "b", "c", "d", "e", "f", "g", "h", "i"].join(",")
        );
        let rows = changes(
            &["0", "1", "-1", "9007199254740992"],
            &["0", "9", "-1"],
            &[
                "''",
                "'paseo'",
                "'no kind'",
                "'paseo,paseo'",
                "'none'",
                &nine,
            ],
        );
        compare(1, &rows);
    }

    /// A NULL beside numbers that say "never attached" is damage too.
    #[test]
    fn a_missing_value_in_the_row_stops_the_switch_too() {
        let mut rows = changes(
            &["0", "1", "NULL"],
            &["0", "NULL"],
            &["''", "'paseo'", "NULL"],
        );
        rows.retain(|r| r.contains("NULL"));
        rows.push("attach_epoch = 0, worker_generation = 0, kinds = ''".to_owned());
        compare(1, &rows);
        compare(2, &rows);
    }
}
