//! The origin that a `cleanup` gets decides who sees it (SPEC §15.8): one of the migration
//! extension is hidden from a client without it. SQLite only, without Paseo.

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
        fn new() -> Self {
            let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1,
                "placement": {"project_ref": "p", "workspace_ref": "w"}});
            let all = json!([SWARM]);
            let h = authority_harness::<SqliteStore>(&json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": policy(),
                "authority": {SWARM: kernel},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": all,
                        "capabilities": ["ext.paseo"]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": all, "operator": OP,
                        "capabilities": ["lifecycle"]}},
                "sessions": [{"session_id": "sess_1123456789ABCDEFGHJKMNPQRS",
                    "member_id": "bob", "driver_id": DRV, "epoch": 1}]}))
            .unwrap();
            Self { h }
        }

        fn file(&self) -> PathBuf {
            let dir = self.h.service.store().dir().unwrap();
            dir.join("ledger.sqlite3")
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = Connection::open(self.file()).unwrap();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        fn restart(self) -> Self {
            Self {
                h: self.h.restart().unwrap(),
            }
        }
    }

    /// A key that was used again, through the calls of the kernel, up to the step back: a `reset` has the key of
    /// a move that was done before, and each of them leaves a `cleanup` or none.
    #[test]
    fn a_key_that_a_move_used_before_hides_nothing() {
        const HOME: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
        for moved in [true, false] {
            let mut w = World::new();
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
            let w = w.restart();
            assert_eq!(origin(&w), [want]);
        }
    }
}
