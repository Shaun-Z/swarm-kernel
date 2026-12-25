//! SEND-SCALE: what a running kernel reads all the time passes over the settled deliveries
//! (SPEC §15.11 "What a running kernel notices"): it is not slower with a long history, and it
//! does not notice damage there. The next read of everything does.
#![allow(clippy::unwrap_used)]

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";

    struct World {
        h: Harness<SqliteStore>,
        n: u32,
    }

    impl World {
        /// One message from lead to bob is settled, and one waits.
        fn new() -> Self {
            let session = |id: &str, member: &str| json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1});
            let h = authority_harness(&json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": {"format": 2,
                    "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                    "members": [{"member_id": "lead", "role_id": "w"}, {"member_id": "bob", "role_id": "w"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "a": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle", "availability"]}},
                "sessions": [session(LEAD, "lead"), session(BOB, "bob")], "grants": []}))
            .unwrap();
            let mut w = Self { h, n: 0 };
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach"});
            w.ask("driver.attach", &attach).unwrap();
            w.send().unwrap();
            let got = w.ask("driver.lease", &json!({"max": 1})).unwrap();
            let l = &got["leases"][0];
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "handed_off"}});
            w.ask("driver.report", &p).unwrap();
            w
        }

        fn ask(&mut self, method: &str, p: &Value) -> Result<Map<String, Value>, String> {
            let c = self.caller();
            let r = self.h.call_at(&c, Version::V0_3, method, p);
            r.ok()
                .cloned()
                .ok_or_else(|| String::from_utf8_lossy(&r.raw).into_owned())
        }

        fn caller(&self) -> Caller {
            self.h.caller("a").unwrap().on(ConnectionId(1))
        }

        fn send(&mut self) -> Result<Map<String, Value>, String> {
            self.n += 1;
            let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1}, "to": "bob",
                "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": format!("k{}", self.n)});
            self.ask("message.send", &p)
        }

        /// `set` on the settled delivery.
        fn damage(&self, set: &str) {
            let dir = self.h.service.store().dir().unwrap();
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
            db.execute_batch("PRAGMA ignore_check_constraints = ON")
                .unwrap();
            let sql = format!("UPDATE deliveries SET {set} WHERE state = 'handed_off'");
            assert_eq!(db.execute(&sql, []), Ok(1));
        }

        /// What a kernel does all the time, one after the other; whether each was served.
        fn usual(&mut self) -> Vec<bool> {
            let notes = self.h.service.tick();
            let status = json!({"swarm_id": SWARM});
            vec![
                notes.is_ok(),
                self.ask("driver.lease", &json!({"max": 1})).is_ok(),
                self.ask("swarm.status", &status).is_ok(),
                self.send().is_ok(),
            ]
        }
    }

    #[test]
    fn damage_of_a_settled_delivery_is_noticed_by_the_next_read_of_everything() {
        for set in ["sender = 'no member'", "lease_epoch = -1", "recipient = ''"] {
            // The kernel goes on: a settled delivery gives no power and is not handed out.
            let mut w = World::new();
            w.damage(set);
            assert_eq!(w.usual(), [true; 4], "{set}");
            // A page that has it.
            let list = json!({"swarm_id": SWARM, "viewer": {"session_id": BOB, "epoch": 1}});
            let refused = w.ask("message.list", &list).unwrap_err();
            assert!(refused.contains("corrupt_store"), "{set}: {refused}");
            assert!(w.send().is_err(), "{set}");
            // And a start.
            let mut w = World::new();
            w.damage(set);
            w.h = w.h.restart().unwrap();
            let refused = w.send().unwrap_err();
            assert!(refused.contains("corrupt_store"), "{set}: {refused}");
        }
    }

    #[test]
    fn a_delivery_that_is_not_readably_settled_is_noticed_at_once() {
        for set in ["state = 'other'", "state = ''", "terminal_at = NULL"] {
            let mut w = World::new();
            assert_eq!(w.usual(), [true; 4], "{set}");
            w.damage(set);
            // A lease is for all Swarms of the driver: it passes over the damaged one.
            let got = w.ask("driver.lease", &json!({"max": 1})).unwrap();
            assert_eq!(got["leases"], json!([]), "{set}");
            let refused = w.send().unwrap_err();
            assert!(refused.contains("corrupt_store"), "{set}: {refused}");
        }
    }
}
