//! H1-6 part 4: what schema 21 does with the intents of an older ledger (SPEC §15.8, §15.12).
//! A `cleanup` of the migration extension gets the origin that hides it, and no intent gets
//! a placement that nobody recorded. SQLite only, without Paseo.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const CREATED: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const SECOND: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";

    /// Name, kind, `replay_key`, and the Swarm.
    const INTENTS: [(&str, &str, &str, &str); 16] = [
        ("moved", "rebind", "k-move", SWARM),
        ("after-move", "cleanup", "k-move", SWARM),
        ("made", "reset", "k-made", SWARM),
        ("after-reset", "cleanup", "k-made", SWARM),
        // Retention deleted the intent that had the key.
        ("orphan-1", "cleanup", "k-gone-1", SWARM),
        ("orphan-2", "cleanup", "k-gone-2", SWARM),
        // The key was used by both.
        ("both-move", "rebind", "k-both", SWARM),
        ("both-made", "reset", "k-both", SWARM),
        ("after-both", "cleanup", "k-both", SWARM),
        // The key of a move in another Swarm says nothing here.
        ("far-move", "rebind", "k-far", SECOND),
        ("near-made", "reset", "k-far", SWARM),
        ("after-near", "cleanup", "k-far", SWARM),
        ("ended", "archive", "k-gone-3", SWARM),
        // A Swarm that the kernel made never had work of the extension.
        ("created-orphan", "cleanup", "k-gone-4", CREATED),
        ("created-made", "create", "k-created", CREATED),
        ("second-made", "create", "k-second", SECOND),
    ];

    fn id(n: usize) -> String {
        format!("int_{n:0>26}")
    }

    fn id_of(name: &str) -> String {
        id(INTENTS.iter().position(|i| i.0 == name).unwrap())
    }

    struct World {
        h: Harness<SqliteStore>,
    }

    impl World {
        /// The ledger as schema 20 kept it.
        fn older() -> Self {
            let digest = format!("sha256:{}", "bb".repeat(32));
            let intents: Vec<Value> = INTENTS
                .iter()
                .enumerate()
                .map(|(n, (_, kind, key, _))| {
                    let mut i = json!({"intent_id": id(n), "kind": kind, "replay_key": key,
                        "member_id": "bob", "origin": "superseded", "state": "pending"});
                    if matches!(*kind, "create" | "reset") {
                        i["origin"] = json!("reset");
                        i["launch_digest"] = json!(digest);
                        i["prompt_digest"] = json!(digest);
                    }
                    if matches!(*kind, "reset" | "rebind" | "archive") {
                        i["expected_session"] =
                            json!({"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1});
                    }
                    if *kind == "rebind" {
                        i["origin"] = json!("placement");
                    }
                    if !matches!(*kind, "cleanup" | "archive") {
                        i["state"] = json!("failed");
                    }
                    i
                })
                .collect();
            let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1,
                "placement": {"project_ref": "p", "workspace_ref": "w"}});
            let all = json!([SWARM, CREATED, SECOND]);
            let h = authority_harness::<SqliteStore>(&json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": {"format": 1, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "boss",
                        "grants": [{"capability": "team.message", "scope": "*"}]}],
                    "members": [{"member_id": "lead", "role_id": "boss", "provider": "p"},
                        {"member_id": "bob", "role_id": "boss", "provider": "p"}],
                    "concurrency": {"per_provider": {"p": 1}, "expiry_minutes": 30}},
                "authority": {SWARM: kernel, SECOND: kernel,
                    CREATED: {"origin": "created", "authority": "kernel", "native_mode": "off"}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": all,
                        "capabilities": ["ext.paseo"]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": all, "operator": OP}},
                "sessions": [{"session_id": "sess_1123456789ABCDEFGHJKMNPQRS",
                    "member_id": "bob", "driver_id": DRV, "epoch": 1}],
                "intents": intents}))
            .unwrap();
            let w = Self { h };
            for (n, (_, _, _, swarm)) in INTENTS.iter().enumerate() {
                w.sql(&format!(
                    "UPDATE intents SET swarm_id = '{swarm}' WHERE intent_id = '{}'",
                    id(n)
                ));
            }
            w.back();
            w
        }

        fn file(&self) -> PathBuf {
            let dir = self.h.service.store().dir().unwrap();
            dir.join("ledger.sqlite3")
        }

        fn sql(&self, sql: &str) {
            let db = Connection::open(self.file()).unwrap();
            db.execute_batch(sql).unwrap();
        }

        fn back(&self) {
            self.sql(
                "BEGIN; ALTER TABLE intents DROP COLUMN placement; PRAGMA user_version = 20; COMMIT",
            );
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = Connection::open(self.file()).unwrap();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// Every value of every intent, except the new column.
        fn intents(&self) -> Vec<String> {
            let columns = self.rows(
                "SELECT 'quote(' || name || ')' FROM pragma_table_info('intents')
                 WHERE name <> 'placement'",
            );
            self.rows(&format!(
                "SELECT concat_ws(' ', {}) FROM intents ORDER BY intent_id",
                columns.join(", ")
            ))
        }

        fn origin(&self, name: &str) -> String {
            let sql = "SELECT origin FROM intents WHERE intent_id = '@'";
            self.rows(&sql.replace('@', &id_of(name))).remove(0)
        }

        fn restart(self) -> Self {
            Self {
                h: self.h.restart().unwrap(),
            }
        }

        fn listed(&mut self, swarm: &str, echo: bool) -> Vec<Value> {
            let c = self.h.caller("operator").unwrap().on(ConnectionId(3));
            let c = c.at(Version::V0_3).with_extension(echo);
            let r = self
                .h
                .call(&c, "intent.list", &json!({"swarm_id": swarm, "limit": 50}));
            let all = r.ok().unwrap_or_else(|| panic!("{r:?}"))["intents"].clone();
            all.as_array().unwrap().clone()
        }
    }

    const HIDDEN: [&str; 4] = ["after-move", "orphan-1", "orphan-2", "after-both"];

    /// The upgrade changes the origin of these four and nothing else.
    #[test]
    fn an_older_cleanup_of_the_extension_is_hidden() {
        let w = World::older();
        let old = w.intents();
        let mut w = w.restart();
        for (name, kind, _, _) in INTENTS {
            let want = match kind {
                _ if HIDDEN.contains(&name) => "placement",
                "rebind" => "placement",
                "create" | "reset" => "reset",
                _ => "superseded",
            };
            assert_eq!(w.origin(name), want, "{name}");
        }
        let new = w.intents();
        let changed = old.iter().filter(|r| !new.contains(r)).count();
        assert_eq!((changed, old.len()), (HIDDEN.len(), new.len()));
        let events =
            w.rows("SELECT swarm || ' ' || detail FROM audit WHERE kind = 'intent.cleanup.hidden'");
        let said = format!("{SWARM} cleanups 2 of unknown origin, shown only with ext.paseo");
        assert_eq!(events, [said]);

        let has = |all: &[Value], name: &str| all.iter().any(|i| i["intent_id"] == id_of(name));
        let (bare, echo) = (w.listed(SWARM, false), w.listed(SWARM, true));
        for name in HIDDEN {
            assert!(!has(&bare, name) && has(&echo, name), "{name}");
        }
        for name in ["after-reset", "after-near", "ended"] {
            assert!(has(&bare, name), "{name}");
        }
        assert!(has(&w.listed(CREATED, false), "created-orphan"));
    }

    /// Nothing recorded where an older intent was issued, so it has no placement, though its
    /// Swarm has one.
    #[test]
    fn an_older_intent_has_no_placement() {
        let mut w = World::older().restart();
        for swarm in [SWARM, CREATED, SECOND] {
            for echo in [false, true] {
                for i in w.listed(swarm, echo) {
                    assert!(i.get("placement").is_none(), "{i}");
                    assert!(i.get("paseo_placement").is_none(), "{i}");
                }
            }
        }
    }

    /// A value that cannot be read stays as it is, and the other rows are upgraded.
    #[test]
    fn a_damaged_row_stops_nothing() {
        for (name, damage, still_known) in [
            ("moved", "kind = 'rebin'", false),
            ("moved", "replay_key = 'k-mov'", false),
            ("moved", "state = 'gone'", true),
            ("after-move", "origin = 'super'", true),
            ("after-move", "state = 'gone'", true),
        ] {
            let w = World::older();
            w.sql(&format!(
                "UPDATE intents SET {damage} WHERE intent_id = '{}'",
                id_of(name)
            ));
            let old = w.intents();
            let w = w.restart();
            for name in HIDDEN {
                assert_eq!(w.origin(name), "placement", "{damage}: {name}");
            }
            assert_eq!(w.origin("after-reset"), "superseded", "{damage}");
            let new = w.intents();
            let changed = old.iter().filter(|r| !new.contains(r)).count();
            assert_eq!(changed, HIDDEN.len(), "{damage}");
            let events = w.rows("SELECT detail FROM audit WHERE kind = 'intent.cleanup.hidden'");
            let count = if still_known {
                "cleanups 2 "
            } else {
                "cleanups 3 "
            };
            assert!(events[0].starts_with(count), "{damage}: {events:?}");
        }
    }
}
