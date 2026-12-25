//! SEND-SCALE: what a running kernel reads all the time passes over the settled deliveries
//! (SPEC §15.11 "What a running kernel notices"): it is not slower with a long history, and it
//! does not notice damage there. The next read of everything does.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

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
            self.send_in("t", "b")
        }

        fn send_in(&mut self, thread: &str, body: &str) -> Result<Map<String, Value>, String> {
            self.n = self.n.saturating_add(1);
            let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1}, "to": "bob",
                "thread_id": thread, "summary": "s", "body": body,
                "idempotency_key": format!("k{}", self.n)});
            self.ask("message.send", &p)
        }

        /// The bodies of each page of `message.list`, to the end.
        fn pages(&mut self, limit: u32, thread: Option<&str>) -> Vec<Vec<String>> {
            let mut p = json!({"swarm_id": SWARM, "limit": limit,
                "viewer": {"session_id": BOB, "epoch": 1}});
            if let Some(t) = thread {
                p["thread_id"] = json!(t);
            }
            let mut out = Vec::new();
            loop {
                let got = self.ask("message.list", &p).unwrap();
                let found = got["messages"].as_array().unwrap().iter();
                let body = |m: &Value| m["body"].as_str().unwrap().to_owned();
                out.push(found.map(body).collect());
                match got.get("next_cursor") {
                    Some(c) if !c.is_null() => p["cursor"] = c.clone(),
                    _ => return out,
                }
            }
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

    /// 700 messages, of which every 300th is in the thread `rare`.
    #[test]
    fn the_pages_of_a_list_are_the_whole_list() {
        let mut w = World::new();
        let mut all = vec!["b".to_owned()];
        for n in 1..700 {
            let body = format!("m{n}");
            let thread = if n % 300 == 0 { "rare" } else { "t" };
            w.send_in(thread, &body).unwrap();
            all.push(body);
            if n % 100 == 0 {
                // The queue holds 256.
                let dir = w.h.service.store().dir().unwrap();
                let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
                let sql = "UPDATE deliveries SET state = 'expired', terminal_at = 1
                           WHERE state = 'queued'";
                assert_eq!(db.execute(sql, []), Ok(100));
            }
        }
        for limit in [1, 7, 50, 200] {
            let pages = w.pages(limit, None);
            let (last, full) = pages.split_last().unwrap();
            let limit = usize::try_from(limit).unwrap();
            assert!(full.iter().all(|p| p.len() == limit), "{limit}");
            assert!((1..=limit).contains(&last.len()), "{limit}");
            assert_eq!(pages.concat(), all, "{limit}");
        }
        // No page is there only to say that nothing follows.
        for (limit, want) in [
            (1, vec![vec!["m300"], vec!["m600"]]),
            (2, vec![vec!["m300", "m600"]]),
            (3, vec![vec!["m300", "m600"]]),
        ] {
            assert_eq!(w.pages(limit, Some("rare")), want, "{limit}");
        }
        assert_eq!(w.pages(5, Some("none")), [Vec::<String>::new()]);
    }

    /// Messages that three kernels took in, in pages of each size.
    #[test]
    fn the_pages_go_on_from_one_origin_node_to_the_next() {
        let mut w = World::new();
        for i in 2..=30 {
            let thread = if i % 7 == 0 { "rare" } else { "t" };
            w.send_in(thread, &format!("m{i}")).unwrap();
        }
        let dir = w.h.service.store().dir().unwrap().to_owned();
        let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
        db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        for table in ["deliveries", "messages", "idempotency"] {
            let sql = format!(
                "UPDATE {table} SET node = substr(node, 1, length(node) - 1) || (seq % 3)
                 WHERE seq % 3 > 0"
            );
            assert_eq!(db.execute(&sql, []), Ok(20));
        }
        let mut stmt = db
            .prepare("SELECT seq FROM deliveries ORDER BY node, seq")
            .unwrap();
        let seqs = stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap();
        let seqs: Vec<i64> = seqs.map(Result::unwrap).collect();
        let nodes = "SELECT count(DISTINCT node) FROM deliveries";
        assert_eq!(db.query_row(nodes, [], |r| r.get(0)), Ok(3));
        let body = |s: &i64| {
            if *s == 1 {
                "b".to_owned()
            } else {
                format!("m{s}")
            }
        };
        for limit in [1, 2, 3, 9, 10, 11, 29, 30, 31, 200] {
            let all: Vec<String> = seqs.iter().map(body).collect();
            assert_eq!(w.pages(limit, None).concat(), all, "{limit}");
            let rare = seqs.iter().filter(|s| **s % 7 == 0).map(body);
            let rare: Vec<String> = rare.collect();
            assert_eq!(w.pages(limit, Some("rare")).concat(), rare, "{limit}");
        }
    }

    /// Nothing notices the damage before retention wants to delete the row. Then the Swarm is
    /// marked, and the row and its message stay as evidence.
    #[test]
    fn retention_deletes_no_delivery_that_is_damaged() {
        const DAY: u64 = 86_400_000;
        for (set, stays) in [
            ("lease_epoch = lease_epoch", false),
            ("sender = 'no member'", true),
            ("recipient = ''", true),
            ("delivery_id = 'x'", true),
            ("lease_epoch = -1", true),
            ("outcome_unknown = 7", true),
            ("exposed = 0", true),
            ("holder = 'x'", true),
            ("stranded = 9", true),
            ("withdrawn = 5", true),
            ("expires_at = -4", true),
            ("held_remaining = 3", true),
            ("lease_session_epoch = -1", true),
        ] {
            let mut w = World::new();
            w.h = w.h.restart_with(|c| c.retention_ms = Some(DAY)).unwrap();
            w.damage(set);
            w.h.service.tick().unwrap();
            let status = json!({"swarm_id": SWARM});
            assert!(w.ask("swarm.status", &status).is_ok(), "{set}");
            w.h.clock.advance(40 * DAY);
            for _ in 0..3 {
                w.h.clock.advance(3_600_000);
                w.h.service.tick().unwrap();
            }
            let dir = w.h.service.store().dir().unwrap();
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
            for table in ["deliveries", "messages", "idempotency"] {
                let sql = format!("SELECT count(*) FROM {table} WHERE seq = 1");
                let left = db.query_row(&sql, [], |r| r.get::<_, i64>(0));
                assert_eq!(left, Ok(i64::from(stays)), "{set} {table}");
            }
            let swarm = SWARM.parse().unwrap();
            assert_eq!(w.h.service.is_served(&swarm), !stays, "{set}");
        }
    }

    /// A page also ends where the answer would get larger than a frame, in the middle of what
    /// was read, and the next one goes on right there.
    #[test]
    fn a_page_that_is_full_before_its_limit_loses_nothing() {
        let mut w = World::new();
        let mut all = vec!["b".to_owned()];
        for n in 0..60 {
            let body = format!("{n} {}", "x".repeat(n % 7 * 8_000));
            w.send_in("t", &body).unwrap();
            all.push(body);
        }
        let pages = w.pages(200, None);
        assert!(pages.len() > 1);
        assert_eq!(pages.concat(), all);
    }

    #[test]
    fn a_list_notices_the_damage_in_its_page_and_not_behind_it() {
        let (head, tail) = ("seq = 1", "seq = 3");
        for (row, limit, noticed) in [(tail, 1, false), (tail, 2, true), (head, 1, true)] {
            let mut w = World::new();
            w.send().unwrap();
            w.send().unwrap();
            let dir = w.h.service.store().dir().unwrap();
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
            let sql = format!("UPDATE deliveries SET sender = 'no member' WHERE {row}");
            assert_eq!(db.execute(&sql, []), Ok(1));
            let p = json!({"swarm_id": SWARM, "limit": limit,
                "viewer": {"session_id": BOB, "epoch": 1}});
            let got = w.ask("message.list", &p);
            assert_eq!(got.is_err(), noticed, "{row} {limit}: {got:?}");
        }
    }
}
