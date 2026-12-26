//! What the migration extension keeps beside a Swarm and an intent (SPEC §15.12) is there
//! exactly if the row of the kernel says so. Everything that reads the two compares them: the
//! running kernel at each call, and the start. SQLite only, without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    /// Made by `swarm.create`. `SWARM` was registered.
    const CREATED: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const PLACE: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const PLAIN: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// `SWARM` has an intent with a part and one without.
    fn world() -> H {
        let digest = format!("sha256:{}", "bb".repeat(32));
        let all = json!([SWARM, CREATED, OTHER]);
        let switched = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "provider": "p"}],
                "concurrency": {"per_provider": {"p": 1}, "expiry_minutes": 30}},
            "authority": {SWARM: switched, OTHER: switched,
                CREATED: {"origin": "created", "authority": "kernel", "native_mode": "off"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": all,
                    "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": all, "operator": OP,
                    "capabilities": ["lifecycle", "ext.paseo"]}},
        }))
        .unwrap();
        h.seed_intents(&json!({"intents": [
                {"intent_id": PLACE, "kind": "workspace", "origin": "restore",
                    "replay_key": "place", "project_ref": "project-1", "binding_kind": "paseo"},
                {"intent_id": PLAIN, "kind": "create", "member_id": "lead", "origin": "apply",
                    "replay_key": "plain", "launch_digest": digest, "prompt_digest": digest,
                    "binding_kind": "paseo"}]}))
            .unwrap();
        // The policy of `SWARM` for the others.
        for swarm in [CREATED, OTHER] {
            for table in ["policies", "used_members"] {
                let db = db(&h);
                let sql = format!("SELECT group_concat(name) FROM pragma_table_info('{table}')");
                let to: String = db.query_row(&sql, [], |r| r.get(0)).unwrap();
                let from = to.replace("swarm_id", &format!("'{swarm}'"));
                let sql = format!(
                    "INSERT INTO {table} ({to}) SELECT {from} FROM {table}
                    WHERE swarm_id = '{SWARM}'"
                );
                assert_eq!(db.execute(&sql, []), Ok(1), "{table}");
            }
        }
        for swarm in [SWARM, CREATED, OTHER] {
            let attach = json!({"swarm_id": swarm, "worker_generation": 1,
                "operation_id": swarm, "binding_kinds": ["paseo"]});
            assert_eq!(code(&mut h, "driver", "driver.attach", &attach), None);
        }
        h
    }

    fn code(h: &mut H, who: &str, method: &str, p: &Value) -> Option<String> {
        let c = h.caller(who).unwrap().on(ConnectionId(4));
        let c = c.at(Version::V0_3).with_extension(true);
        h.call(&c, method, p).code().map(str::to_owned)
    }

    fn db(h: &H) -> Connection {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        db.execute_batch("PRAGMA ignore_check_constraints = 1; PRAGMA foreign_keys = 0")
            .unwrap();
        db
    }

    fn served(h: &H) -> Vec<&'static str> {
        let all = [SWARM, CREATED, OTHER].into_iter();
        all.filter(|s| h.service.is_served(&s.parse().unwrap()))
            .collect()
    }

    /// SQL that changes one row, the calls that meet it (who, the method, the Swarm), and the
    /// Swarms that a start still serves.
    type Damage = (
        String,
        Vec<(&'static str, &'static str, &'static str)>,
        Vec<&'static str>,
    );

    fn damages() -> Vec<Damage> {
        let state = |swarm| {
            let mut all = vec![
                ("operator", "swarm.status", swarm),
                ("operator", "lineage.get", swarm),
            ];
            // It refuses a created Swarm.
            if swarm != CREATED {
                all.push(("operator", "paseo.swarm.mode.get", swarm));
            }
            all
        };
        let work = || {
            vec![
                ("operator", "intent.list", SWARM),
                ("driver", "driver.intents", SWARM),
            ]
        };
        let rest = vec![CREATED, OTHER];
        vec![
            // A registered Swarm without its row, and a created one with a row.
            (
                format!("DELETE FROM paseo_swarms WHERE swarm_id = '{SWARM}'"),
                state(SWARM),
                rest.clone(),
            ),
            (
                format!(
                    "INSERT INTO paseo_swarms SELECT '{CREATED}', native_mode, 0, '', '', '',
                         '', '', '', 0 FROM paseo_swarms WHERE swarm_id = '{SWARM}'"
                ),
                state(CREATED),
                vec![SWARM, OTHER],
            ),
            (
                format!("UPDATE paseo_swarms SET swarm_id = 'x' WHERE swarm_id = '{SWARM}'"),
                state(SWARM),
                vec![],
            ),
            // An intent that has lost its part, or the word that it has one.
            (
                format!("DELETE FROM paseo_intents WHERE intent_id = '{PLACE}'"),
                work(),
                rest.clone(),
            ),
            (
                format!("UPDATE intents SET has_part = 0 WHERE intent_id = '{PLACE}'"),
                work(),
                rest.clone(),
            ),
            (
                format!("UPDATE intents SET has_part = 1 WHERE intent_id = '{PLAIN}'"),
                work(),
                rest.clone(),
            ),
            (
                format!("UPDATE paseo_intents SET intent_id = '{PLAIN}'"),
                work(),
                rest.clone(),
            ),
            (
                "UPDATE paseo_intents SET project_ref = ''".to_owned(),
                work(),
                rest.clone(),
            ),
            // A part beside an intent that says it has none.
            (
                format!(
                    "INSERT INTO paseo_intents
                     VALUES ('{PLAIN}', '{SWARM}', '', '', '', 'p', x'')"
                ),
                work(),
                rest.clone(),
            ),
            // A part that names another Swarm says something about both.
            (
                format!("UPDATE paseo_intents SET swarm_id = '{OTHER}'"),
                work(),
                vec![CREATED],
            ),
            // A part of no intent. Nothing reads it.
            (
                format!(
                    "INSERT INTO paseo_intents
                     VALUES ('int_2123456789ABCDEFGHJKMNPQRS', '{OTHER}', '', '', '', 'p', x'')"
                ),
                vec![],
                vec![SWARM, CREATED],
            ),
        ]
    }

    /// Each call alone meets the damage, before anything else has marked the Swarm.
    #[test]
    fn a_running_kernel_compares_at_every_read() {
        for (sql, calls, _) in damages() {
            for (who, method, swarm) in calls {
                let mut h = world();
                let p = json!({"swarm_id": swarm});
                assert_eq!(
                    code(&mut h, who, method, &p),
                    None,
                    "{method} {swarm} {sql}"
                );
                assert_eq!(db(&h).execute(&sql, []), Ok(1), "{sql}");
                let got = code(&mut h, who, method, &p);
                assert_eq!(got.as_deref(), Some("corrupt_store"), "{method} {sql}");
                let left: Vec<_> = served(&h).into_iter().filter(|s| *s == swarm).collect();
                assert!(left.is_empty(), "{method} {sql}");
                assert_eq!(served(&h).len(), 2, "{method} {sql}");
            }
        }
    }

    #[test]
    fn a_start_compares_every_row() {
        assert_eq!(served(&world().restart().unwrap()).len(), 3);
        for (sql, _, sound) in damages() {
            let h = world();
            assert_eq!(db(&h).execute(&sql, []), Ok(1), "{sql}");
            match h.restart() {
                Ok(h) => assert_eq!(served(&h), sound, "{sql}"),
                // A row that names no Swarm refuses the whole start.
                Err(_) => assert!(sound.is_empty(), "{sql}"),
            }
        }
    }

    /// Retention takes the part with its intent, and only that one.
    #[test]
    fn a_part_goes_with_its_intent() {
        let mut h = world();
        let parts = |h: &H| -> Vec<String> {
            let db = db(h);
            let mut stmt = db.prepare("SELECT intent_id FROM paseo_intents").unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        };
        assert_eq!(parts(&h), [PLACE]);
        let sql = format!(
            "UPDATE intents SET state = 'cancelled', settled_at = {NOW} WHERE intent_id = '{PLACE}'"
        );
        assert_eq!(db(&h).execute(&sql, []), Ok(1));
        h.tick().unwrap();
        assert_eq!(parts(&h), [PLACE]);
        h.clock.advance(400 * 86_400_000);
        h.tick().unwrap();
        let left = "SELECT count(*) FROM intents WHERE intent_id = ?1";
        let left: i64 = db(&h).query_row(left, [PLACE], |r| r.get(0)).unwrap();
        assert_eq!((left, parts(&h).len()), (0, 0));
        assert_eq!(served(&h.restart().unwrap()).len(), 3);
    }

    /// The two repairs that need no copy of the ledger (SPEC §15.11).
    #[test]
    fn a_lost_part_of_ended_work_is_repaired_by_hand() {
        let h = world();
        let run = |h: &H, sql: String| assert_eq!(db(h).execute(&sql, []), Ok(1), "{sql}");
        run(
            &h,
            format!(
                "UPDATE intents SET state = 'cancelled', settled_at = {NOW}
                 WHERE intent_id = '{PLACE}'"
            ),
        );
        run(
            &h,
            "UPDATE paseo_intents SET intent_id = 'int_2123456789ABCDEFGHJKMNPQRS'".to_owned(),
        );
        let h = h.restart().unwrap();
        assert_eq!(served(&h), [CREATED, OTHER]);
        run(
            &h,
            format!("UPDATE intents SET has_part = 0 WHERE intent_id = '{PLACE}'"),
        );
        run(
            &h,
            "DELETE FROM paseo_intents WHERE intent_id NOT IN (SELECT intent_id FROM intents)"
                .to_owned(),
        );
        let h = h.restart().unwrap();
        assert_eq!(served(&h).len(), 3);
        // Nothing but the start reads ended work, and it finds a part that nobody announced.
        run(
            &h,
            format!(
                "INSERT INTO paseo_intents VALUES ('{PLACE}', '{SWARM}', '', '', '', 'p', x'')"
            ),
        );
        assert_eq!(served(&h.restart().unwrap()), [CREATED, OTHER]);
    }
}
