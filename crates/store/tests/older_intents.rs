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
    const INTENTS: [(&str, &str, &str, &str); 23] = [
        ("moved", "rebind", "k-move", SWARM),
        ("after-move", "cleanup", "k-move", SWARM),
        ("made", "reset", "k-made", SWARM),
        ("after-reset", "cleanup", "k-made", SWARM),
        // Retention deleted the intent that had the key.
        ("orphan-1", "cleanup", "k-gone-1", SWARM),
        ("orphan-2", "cleanup", "k-gone-2", SWARM),
        // The key was used again: a `cleanup` belongs to the last one before it.
        ("both-move", "rebind", "k-both", SWARM),
        ("both-made", "reset", "k-both", SWARM),
        ("after-both", "cleanup", "k-both", SWARM),
        ("other-made", "reset", "k-other", SWARM),
        ("other-move", "rebind", "k-other", SWARM),
        ("after-other", "cleanup", "k-other", SWARM),
        // Each of two has its own.
        ("two-move", "rebind", "k-two", SWARM),
        ("after-two-move", "cleanup", "k-two", SWARM),
        ("two-made", "reset", "k-two", SWARM),
        ("after-two-made", "cleanup", "k-two", SWARM),
        // The key of a move in another Swarm says nothing here.
        ("near-made", "reset", "k-far", SWARM),
        ("far-move", "rebind", "k-far", SECOND),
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

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "boss",
                        "grants": [{"capability": "team.message", "scope": "*"}]}],
                    "members": [{"member_id": "lead", "role_id": "boss", "provider": "p"},
                        {"member_id": "bob", "role_id": "boss", "provider": "p"}],
                    "concurrency": {"per_provider": {"p": 1}, "expiry_minutes": 30}})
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
                "policy": policy(),
                "authority": {SWARM: kernel, SECOND: kernel,
                    CREATED: {"origin": "created", "authority": "kernel", "native_mode": "off"}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": all,
                        "capabilities": ["ext.paseo"]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": all, "operator": OP,
                        "capabilities": ["lifecycle"]}},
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
                "BEGIN; ALTER TABLE sessions DROP COLUMN suspended; DROP INDEX deliveries_open; ALTER TABLE deliveries DROP COLUMN withdrawn;
                 ALTER TABLE used_members DROP COLUMN asked_by; ALTER TABLE used_members DROP COLUMN restored; ALTER TABLE proposals DROP COLUMN asked_by; ALTER TABLE swarm_authority DROP COLUMN placed_by; ALTER TABLE intents DROP COLUMN placed_by;
                 ALTER TABLE intents DROP COLUMN placement; PRAGMA user_version = 20; COMMIT",
            );
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = Connection::open(self.file()).unwrap();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// Every value of every intent, except the column of schema 21.
        fn intents(&self) -> Vec<String> {
            let columns = self.rows(
                "SELECT 'quote(' || name || ')' FROM pragma_table_info('intents')
                 WHERE name NOT IN ('placement', 'placed_by')",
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

    const HIDDEN: [&str; 5] = [
        "after-move",
        "orphan-1",
        "orphan-2",
        "after-other",
        "after-two-move",
    ];

    /// The upgrade changes the origin of these and of nothing else.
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
        for name in [
            "after-reset",
            "after-near",
            "ended",
            "after-both",
            "after-two-made",
        ] {
            assert!(has(&bare, name), "{name}");
        }
        assert!(has(&w.listed(CREATED, false), "created-orphan"));
    }

    /// A key that was used again, through the calls of the kernel, up to the step back: a `reset` has the key of
    /// a move that was done before, and each of them leaves a `cleanup` or none.
    #[test]
    fn a_key_that_a_move_used_before_hides_nothing() {
        const HOME: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
        for moved in [true, false] {
            let mut w = World::older();
            w.sql("DELETE FROM intents");
            w = w.restart();
            let digest = format!("sha256:{}", "bb".repeat(32));
            let mut n = 0;
            let mut call = |w: &mut World, who: &str, method: &str, mut p: Value| {
                n = u32::checked_add(n, 1).unwrap();
                if method != "driver.intents" && method != "driver.intent_report" {
                    p["operation_id"] = json!(format!("op-{n}"));
                }
                let c = w.h.caller(who).unwrap().on(ConnectionId(4));
                let c = c.at(Version::V0_3).with_extension(true);
                w.h.clock.advance(1_000);
                if who == "operator" {
                    w.h.approve(who, method, &p).unwrap();
                }
                let r = w.h.call(&c, method, &p);
                r.ok()
                    .unwrap_or_else(|| panic!("{method}: {:?}", r.result))
                    .clone()
            };
            let on = json!({"swarm_id": SWARM});
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"]});
            call(&mut w, "driver", "driver.attach", attach);
            let mut session = json!({"session_id": HOME, "epoch": 1});
            // The key is that of a move first, or of a `reset`.
            for turn in ["first", "last"] {
                if (turn == "first") == moved {
                    let p = json!({"swarm_id": SWARM, "expected_placement_revision": 0,
                        "placement": {"project_ref": "q", "workspace_ref": "w"},
                        "rebind": [{"member_id": "bob", "expected_session": session,
                            "replay_key": "rk"}]});
                    call(&mut w, "operator", "paseo.placement.change", p);
                } else {
                    let p = json!({"swarm_id": SWARM, "digest": digest,
                        "expected_revision": 1, "policy": policy(), "plan": [
                            {"action": "reset", "member_id": "bob", "binding_kind": "paseo",
                                "expected_session": session, "launch_digest": digest,
                                "prompt_digest": digest, "replay_key": "rk"}]});
                    call(&mut w, "operator", "policy.commit", p);
                }
                let all = call(&mut w, "driver", "driver.intents", on.clone());
                let i = all["intents"][0].clone();
                if turn == "first" {
                    let p = json!({"swarm_id": SWARM, "member_id": "bob",
                        "intent_id": i["intent_id"],
                        "binding": {"kind": "paseo", "agent_id": "new"}});
                    session = call(&mut w, "driver", "session.bind", p)["session"].clone();
                } else {
                    let p = json!({"intent_id": i["intent_id"],
                        "lease_epoch": i["lease_epoch"], "outcome": {"kind": "uncertain"}});
                    call(&mut w, "driver", "driver.intent_report", p);
                    let p = json!({"swarm_id": SWARM, "session": session, "reason": "exited"});
                    call(&mut w, "driver", "session.end", p);
                }
            }
            let origin = |w: &World| w.rows("SELECT origin FROM intents WHERE kind = 'cleanup'");
            let want = if moved { "superseded" } else { "placement" };
            assert_eq!(origin(&w), [want]);
            // An older kernel wrote `superseded` for both.
            w.sql("UPDATE intents SET origin = 'superseded' WHERE kind = 'cleanup'");
            w.back();
            let w = w.restart();
            assert_eq!(origin(&w), [want]);
            let events = w.rows("SELECT detail FROM audit WHERE kind = 'intent.cleanup.hidden'");
            assert_eq!(events, Vec::<String>::new());
        }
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

    /// A value that cannot be read stays as it is, and the other rows are upgraded. One value is
    /// written over: the `origin` of a `cleanup` of the extension, because its owner gives it.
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
