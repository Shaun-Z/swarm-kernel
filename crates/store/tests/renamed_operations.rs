//! H1-6 part 2: schema 20 gives the stored operations of the migration extension their new
//! method names (SPEC §15.12). Each of them really ran here, on Swarms with their switches
//! and shadow windows. Then the ledger goes back to what schema 19 kept, and upgrades again.
//! SQLite only, without Paseo.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::traits::NoFaults;
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{OpenError, SqliteStore};
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// The nine names that a ledger of schema 19 can hold and schema 20 changes.
    const OLD: [&str; 9] = [
        "placement.change",
        "shadow.window.close",
        "shadow.window.discard",
        "shadow.window.open",
        "swarm.mode.abort",
        "swarm.mode.begin",
        "swarm.mode.commit",
        "swarm.mode.settle",
        "swarm.register",
    ];

    /// A request that committed, and its answer.
    struct Done {
        method: String,
        params: Value,
        answer: Value,
    }

    struct World {
        h: Harness<SqliteStore>,
        done: Vec<Done>,
    }

    fn answer(r: &Response) -> Value {
        let mut body: Value = serde_json::from_slice(&r.raw).unwrap();
        body.as_object_mut().unwrap().remove("id").unwrap();
        body
    }

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss",
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [{"member_id": "lead", "role_id": "boss", "provider": "p"}],
            "concurrency": {"per_provider": {"p": 1}, "expiry_minutes": 30}})
    }

    fn host() -> Value {
        json!({"control_revision": 1, "worker_ref": "w",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    impl World {
        fn call(&mut self, method: &str, p: &Value) -> Response {
            let c = self.h.caller("operator").unwrap();
            let c = c.on(ConnectionId(3)).at(Version::V0_3);
            self.h.call(&c, method, p)
        }

        /// Calls `method`, with an approval if it asks for one, and keeps what it answered.
        fn run(&mut self, method: &str, p: Value) -> Value {
            let mut r = self.call(method, &p);
            if answer(&r)["error"]["data"]["reason"] == "approval_required" {
                self.h.approve("operator", method, &p).unwrap();
                r = self.call(method, &p);
            }
            assert!(r.ok().is_some(), "{method} {p}: {r:?}");
            let answer = answer(&r);
            self.done.push(Done {
                method: method.to_owned(),
                params: p,
                answer: answer.clone(),
            });
            answer["result"].clone()
        }

        fn begin(&mut self, id: &str, more: &Value) -> Value {
            let r = self.call("paseo.swarm.mode.get", &json!({"swarm_id": SWARM}));
            let now = Value::Object(r.ok().unwrap().clone());
            let mut p = json!({"swarm_id": SWARM, "operation_id": id,
                "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "expected_lineage_revision": now["lineage_revision"],
                "expected_placement_revision": now["record"]["placement_revision"],
                "expected_driver_epoch": now["record"]["driver_epoch"],
                "drain_timeout_ms": 60_000, "host": host()});
            let more = more.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            if p["to"] == "native" {
                // Members and drivers change both, so the request does not name them.
                let fields = p.as_object_mut().unwrap();
                fields.remove("expected_lineage_revision");
                fields.remove("expected_placement_revision");
                fields.remove("expected_driver_epoch");
            }
            self.run("paseo.swarm.mode.begin", p)["transition_id"].clone()
        }

        fn open_window(&mut self, id: &str) -> Value {
            let p = json!({"swarm_id": SWARM, "observer": OBS, "operation_id": id,
                "policy_revision": 1, "control_revision": 0, "mode_revision": 2,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true},
                "scope": {"project_ref": "p", "workspace_ref": "w"}});
            self.run("paseo.shadow.window.open", p)["window_id"].clone()
        }

        /// The two methods of a Swarm that is still `kernel`.
        fn kernel() -> Self {
            let ext = json!(["ext.paseo"]);
            let h = authority_harness::<SqliteStore>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(),
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ext},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP},
                    "observer": {"kind": "observer", "id": OBS, "scopes": [SWARM],
                        "operator": OP, "capabilities": ext}},
                "passphrases": ["operator"]}))
            .unwrap();
            let mut w = Self {
                h,
                done: Vec::new(),
            };
            w.run(
                "paseo.swarm.register",
                json!({"locator": "loc-9", "team_id": "team-z", "operation_id": "same"}),
            );
            w.run(
                "paseo.placement.change",
                json!({"swarm_id": SWARM, "operation_id": "same",
                    "expected_placement_revision": 0,
                    "placement": {"project_ref": "p", "workspace_ref": "w"}, "rebind": []}),
            );
            w
        }

        /// Every method once or more. At the end the Swarm is `native` with an open switch
        /// toward the kernel, a closed window and an emptied one.
        fn new() -> Self {
            let mut w = Self::kernel();
            let back = json!({"to": "native", "native_mode": "shadow"});
            let t = w.begin("same", &back);
            w.run(
                "paseo.swarm.mode.abort",
                json!({"transition_id": t, "operation_id": "same", "reason": "r"}),
            );
            let t = w.begin("b2", &back);
            w.h.clock.advance(60_000);
            w.run(
                "paseo.swarm.mode.commit",
                json!({"transition_id": t, "operation_id": "same"}),
            );
            let first = w.open_window("same");
            let close = |id: &str, window: &Value| json!({"window_id": window, "operation_id": id, "reason": "r"});
            w.run("paseo.shadow.window.close", close("same", &first));
            let second = w.open_window("w2");
            w.run("paseo.shadow.window.close", close("c2", &second));
            w.run(
                "paseo.shadow.window.discard",
                json!({"window_id": second, "operation_id": "same"}),
            );
            let item = [("m1", SettlementKind::Message)];
            let resulting: PolicyWire = serde_json::from_value(policy()).unwrap();
            let t = w.begin(
                "b3",
                &json!({"to": "kernel", "manifest_count": 1,
                    "manifest_digest": manifest_digest(item).unwrap().as_str(),
                    "import": [], "parentless_generated": [],
                    "placement": {"project_ref": "p", "workspace_ref": "w"},
                    "resulting_policy_digest": resulting.digest().unwrap().as_str(),
                    "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0}),
            );
            w.run(
                "paseo.swarm.mode.settle",
                json!({"transition_id": t, "operation_id": "same", "items": [
                    {"item_ref": "m1", "kind": "message", "disposition": "delivered"}]}),
            );
            // Every start deletes the approvals of the earlier ones.
            w.restart()
        }

        fn file(&self) -> PathBuf {
            self.h.service.store().dir().unwrap().join("ledger.sqlite3")
        }

        fn sql(&self, sql: &str) {
            let db = Connection::open(self.file()).unwrap();
            db.execute_batch(sql).unwrap();
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = Connection::open(self.file()).unwrap();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// Every row of every table, and the schema, without the event that each start
        /// writes (SPEC §12.4).
        /// Without `placed_by` and `asked_by`: an upgrade can prove no more of them than the
        /// older ledger kept.
        fn dump(&self) -> Vec<String> {
            let mut all = self.rows("SELECT coalesce(sql, name) FROM sqlite_schema ORDER BY name");
            for t in self.rows("SELECT name FROM sqlite_schema WHERE type = 'table' AND name <> 'sqlite_sequence' ORDER BY 1") {
                let columns = self.rows(&format!(
                    "SELECT 'quote(' || name || ')' FROM pragma_table_info('{t}')
                     WHERE name NOT IN ('placed_by', 'asked_by')"
                ));
                let sql = format!(
                    "SELECT '{t} ' || concat_ws(' ', {}) FROM {t}",
                    columns.join(", ")
                );
                let mut rows = self.rows(&sql);
                rows.retain(|r| !r.contains("'operator.grant.purged'"));
                rows.sort();
                all.extend(rows);
            }
            all
        }

        /// What a start says in the log.
        fn notes(&self) -> Vec<String> {
            let dir = self.h.service.store().dir().unwrap();
            let store = SqliteStore::open_to_serve(dir, Arc::new(NoFaults));
            store.unwrap().take_start_notes()
        }

        fn methods(&self) -> Vec<String> {
            self.rows("SELECT DISTINCT method FROM operations ORDER BY 1")
        }

        /// What schema 19 kept: it differs in these names and in the columns of schemas
        /// 21 and 22.
        fn back_to_19(&self) {
            self.sql(
                "BEGIN; UPDATE operations SET method = substr(method, 7) WHERE method GLOB 'paseo.*';
                 ALTER TABLE sessions DROP COLUMN suspended; DROP INDEX deliveries_open; ALTER TABLE deliveries DROP COLUMN withdrawn;
                 ALTER TABLE used_members DROP COLUMN asked_by; ALTER TABLE used_members DROP COLUMN restored; ALTER TABLE proposals DROP COLUMN asked_by; ALTER TABLE swarm_authority DROP COLUMN placed_by; ALTER TABLE intents DROP COLUMN placed_by;
                 ALTER TABLE intents DROP COLUMN placement; PRAGMA user_version = 19; COMMIT",
            );
        }

        fn restart(self) -> Self {
            Self {
                h: self.h.restart().unwrap(),
                done: self.done,
            }
        }
    }

    /// The rows that only one of the two dumps has.
    fn apart(a: &[String], b: &[String]) -> Vec<String> {
        let only = |a: &[String], b: &[String]| -> Vec<String> {
            a.iter().filter(|r| !b.contains(r)).cloned().collect()
        };
        [only(a, b), only(b, a)].concat()
    }

    /// Only the names change. Every repeat gets the stored answer and writes nothing. The
    /// events of the audit keep their kinds, and the start marks no Swarm.
    #[test]
    fn a_repeat_finds_every_operation_under_its_new_name() {
        let w = World::new();
        let new = w.dump();
        w.back_to_19();
        assert_eq!(w.methods(), OLD);
        let old = w.dump();
        let changed = old.iter().filter(|r| !new.contains(r)).count();
        // And the tables that got a column: `intents`, `sessions`, `deliveries`,
        // `swarm_authority`, `proposals` and `used_members`; and the row of the one member,
        // whose list the upgrade proves again.
        assert_eq!(changed, w.done.len().saturating_add(7));
        let mut w = w.restart();
        assert_eq!(w.notes(), Vec::<String>::new());
        assert!(w.h.service.is_served(&SWARM.parse().unwrap()));
        let after = w.dump();
        assert_eq!(apart(&after, &new), Vec::<String>::new());
        for n in 0..w.done.len() {
            let (method, params) = (w.done[n].method.clone(), w.done[n].params.clone());
            if method == "paseo.placement.change" {
                continue; // refused before the replay, now that the Swarm is `native`
            }
            let r = w.call(&method, &params);
            assert_eq!(answer(&r), w.done[n].answer, "{method} {params}");
            // The digest of the params still decides.
            let mut other = params;
            other["reason"] = json!("another");
            if ["paseo.swarm.mode.abort", "paseo.shadow.window.close"].contains(&&*method) {
                let r = w.call(&method, &other);
                assert_eq!(r.code(), Some("conflict"), "{method}: {r:?}");
            }
        }
        assert_eq!(apart(&w.dump(), &after), Vec::<String>::new());
        let kinds = w.rows("SELECT DISTINCT kind FROM audit WHERE kind GLOB 'paseo.*'");
        assert_eq!(kinds, Vec::<String>::new());
    }

    /// The same for `placement.change`, which only a `kernel` Swarm answers.
    #[test]
    fn a_repeated_placement_change_gets_its_stored_answer() {
        let w = World::kernel();
        w.back_to_19();
        let mut w = w.restart();
        let before = w.dump();
        for d in std::mem::take(&mut w.done) {
            let r = w.call(&d.method, &d.params);
            assert_eq!(answer(&r), d.answer, "{}", d.method);
        }
        assert_eq!(apart(&w.dump(), &before), Vec::<String>::new());
    }

    /// The code of a missing field was `provider_counts` before the field was renamed. What
    /// is stored keeps it: the open window goes on, and each code counts for itself.
    #[test]
    fn a_window_from_before_goes_on_with_both_codes_of_the_missing_counts() {
        let status = |id: &str, n: u64, more: Value| {
            let mut data = json!({"source": "available", "rows": 3, "project_ref": "p",
                "workspace_ref": "w", "placement": "matched"});
            data.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            json!({"observation_id": id, "observed_at": NOW + 60_000, "kind": "stage",
                "capture": {"run_id": "r", "ordinal": n}, "attempt_id": id,
                "operation": "status", "stage": "outcome", "policy_revision": 1,
                "native": {"outcome": "allow"}, "data": data})
        };
        let mut w = World::kernel();
        let t = w.begin("b", &json!({"to": "native", "native_mode": "shadow"}));
        w.h.clock.advance(60_000);
        let commit = json!({"transition_id": t, "operation_id": "c"});
        w.run("paseo.swarm.mode.commit", commit);
        let window = w.open_window("w");
        let submit = |w: &mut World, items: &[Value]| {
            let c = w.h.caller("observer").unwrap();
            let c = c.on(ConnectionId(4)).at(Version::V0_3);
            let p = json!({"window_id": window, "observations": items});
            let r = w.h.call(&c, "paseo.shadow.submit", &p);
            answer(&r)["result"]["results"].clone()
        };
        let got = submit(&mut w, &[status("s-1", 1, json!({}))]);
        assert_eq!(got[0]["status"], "recorded", "{got}");
        let codes = |w: &World| {
            w.rows(
                "SELECT CAST(n AS TEXT) || ' ' || code FROM shadow_aggregates
                    WHERE code GLOB '*_counts' ORDER BY code",
            )
        };
        assert_eq!(codes(&w), ["1 pool_counts"]);
        w.sql("UPDATE shadow_aggregates SET code = 'provider_counts' WHERE code = 'pool_counts';
               UPDATE shadow_observations SET
                   codes = replace(codes, 'pool_counts', 'provider_counts'),
                   body = CAST(replace(CAST(body AS TEXT), 'pool_counts', 'provider_counts') AS BLOB)");
        w.back_to_19();
        let mut w = w.restart();
        assert_eq!(w.notes(), Vec::<String>::new());
        assert!(w.h.service.is_served(&SWARM.parse().unwrap()));
        let changed = status("s-1", 1, json!({"pool_counts": []}));
        let got = submit(
            &mut w,
            &[
                changed,
                status("s-1", 1, json!({})),
                status("s-2", 2, json!({})),
            ],
        );
        let statuses: Vec<&Value> = (0..3).map(|n| &got[n]["status"]).collect();
        assert_eq!(statuses, ["refused", "duplicate", "recorded"], "{got}");
        assert_eq!(got[0]["reason"], "observation_conflict", "{got}");
        assert_eq!(codes(&w), ["1 pool_counts", "1 provider_counts"]);
        // Reads of the shadow need no approval without a passphrase.
        w.sql("DELETE FROM operator_passphrase");
        for (code, want) in [("pool_counts", "s-2"), ("provider_counts", "s-1")] {
            let p = json!({"swarm_id": SWARM, "window_id": window, "code": code});
            let r = answer(&w.call("paseo.shadow.stages", &p));
            let stages = r["result"]["stages"].as_array();
            let stages = stages.unwrap_or_else(|| panic!("{code}: {r}"));
            assert_eq!(stages.len(), 1, "{code}: {r}");
            assert_eq!(stages[0]["attempt_id"], want);
        }
        let r = w.call("paseo.shadow.report", &json!({"swarm_id": SWARM}));
        assert!(r.ok().is_some(), "{r:?}");
        let close = json!({"window_id": window, "operation_id": "x", "reason": "r"});
        w.run("paseo.shadow.window.close", close);
    }

    /// An approval names the method, and its digest covers it: one for an old name approves
    /// nothing under the new one. No start keeps an older approval, so this one is made here.
    #[test]
    fn an_approval_for_an_old_name_does_not_open_the_new_one() {
        let mut w = World::new();
        let t = w.done.last().unwrap().params["transition_id"].clone();
        w.run(
            "paseo.swarm.mode.abort",
            json!({"transition_id": t, "operation_id": "a9", "reason": "r"}),
        );
        let new = "paseo.swarm.mode.begin";
        let last = w.done.iter().rfind(|d| d.method == new).unwrap();
        let mut p = last.params.clone();
        p["operation_id"] = json!("b9");
        let old = request_digest_bytes("swarm.mode.begin", p.as_object().unwrap()).unwrap();
        let old: String = old.iter().map(|b| format!("{b:02X}")).collect();
        let open = "SELECT method FROM operator_grants WHERE consumed_at IS NULL";
        // The name, the digest, and both, as an older kernel wrote them.
        for (set, name) in [
            ("method = 'swarm.mode.begin'".to_owned(), "swarm.mode.begin"),
            (format!("request_digest = X'{old}'"), new),
            (
                format!("method = 'swarm.mode.begin', request_digest = X'{old}'"),
                "swarm.mode.begin",
            ),
        ] {
            w.h.approve("operator", new, &p).unwrap();
            w.sql(&format!(
                "UPDATE operator_grants SET {set} WHERE consumed_at IS NULL"
            ));
            let r = w.call(new, &p);
            let reason = &answer(&r)["error"]["data"]["reason"];
            assert_eq!(reason, "approval_required", "{set}: {r:?}");
            assert_eq!(w.rows(open), [name]);
            w.sql("DELETE FROM operator_grants WHERE consumed_at IS NULL");
        }
        w.run(new, p);
    }

    /// On a created Swarm `not_extension_swarm` stands before the replay: not even an answer
    /// that is stored for exactly this request is given out (SPEC §15.12).
    #[test]
    fn a_created_swarm_gives_out_no_stored_answer() {
        let mut w = World::new();
        let created = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(),
            "authority": {SWARM: {"origin": "created", "authority": "kernel",
                "native_mode": "off"}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                "capabilities": ["ext.paseo"]}}}))
        .unwrap();
        let from = w.file();
        let old = std::mem::replace(&mut w.h, created);
        w.sql(&format!(
            "ATTACH '{}' AS old; INSERT INTO operations SELECT * FROM old.operations",
            from.display()
        ));
        drop(old);
        for d in std::mem::take(&mut w.done) {
            if d.params["swarm_id"].is_null() {
                continue;
            }
            let r = w.call(&d.method, &d.params);
            let reason = &answer(&r)["error"]["data"]["reason"];
            assert_eq!(reason, "not_extension_swarm", "{}: {r:?}", d.method);
        }
    }

    /// A name that is none stays as it is: one line in the log, and every Swarm is served.
    /// So does one whose new name is taken, which only damage leaves.
    #[test]
    fn a_damaged_name_stays_and_stops_nothing() {
        for (damage, left) in [
            (
                "UPDATE operations SET method = 'swarm.mode.settlf' WHERE method = 'swarm.mode.settle'",
                "swarm.mode.settlf",
            ),
            (
                "INSERT INTO operations SELECT principal, 'paseo.' || method, operation_id,
                params_digest, result, at, request_digest, auth_method, grant_id
                FROM operations WHERE method = 'swarm.register'",
                "swarm.register",
            ),
        ] {
            let w = World::new();
            w.back_to_19();
            w.sql(damage);
            let mut w = w.restart();
            let notes = w.notes();
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(notes[0].contains("operation"), "{notes:?}");
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()));
            let other: Vec<String> = w
                .methods()
                .into_iter()
                .filter(|m| !m.starts_with("paseo."))
                .collect();
            assert_eq!(other, [left]);
            let d = w
                .done
                .iter()
                .find(|d| d.method == "paseo.shadow.window.open")
                .unwrap();
            let (method, params, want) = (d.method.clone(), d.params.clone(), d.answer.clone());
            assert_eq!(answer(&w.call(&method, &params)), want);
        }
    }

    /// The step is one transaction: one that fails in the middle leaves schema 19 whole, and
    /// the next start does it.
    #[test]
    fn a_failed_upgrade_leaves_the_old_ledger_and_the_next_start_ends_it() {
        for stop in OLD {
            let w = World::new();
            let new = w.dump();
            w.back_to_19();
            let old = w.dump();
            w.sql(&format!(
                "CREATE TRIGGER stop BEFORE UPDATE ON operations WHEN old.method = '{stop}'
                 BEGIN SELECT RAISE(ROLLBACK, 'stop'); END"
            ));
            let dir = w.h.service.store().dir().unwrap().to_owned();
            let failed = SqliteStore::open(&dir, Arc::new(NoFaults)).err();
            assert!(failed.is_some(), "{stop}");
            w.sql("DROP TRIGGER stop");
            assert_eq!(apart(&w.dump(), &old), Vec::<String>::new(), "{stop}");
            assert_eq!(
                SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
                Some(OpenError::NeedsMigration(19)),
                "{stop}"
            );
            let w = w.restart();
            assert_eq!(apart(&w.dump(), &new), Vec::<String>::new(), "{stop}");
        }
    }
}
