//! H1-GROWTH-2 (verifier): the table of live sessions, the one of past sessions and the used
//! names, written from the design and SPEC §14.3, §15.4 and §15.11 alone. Every damage is plain
//! SQL past the store, so a fault of the store cannot hide in it. SQLite only, no Paseo.

#[cfg(test)]
mod index_loss;

#[cfg(test)]
mod tests {
    use super::index_loss::lose;
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, PrincipalRef, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MAX_EPOCH: u64 = (1 << 53) - 1;
    const MEMBERS: [&str; 3] = ["lead", "alice", "bob"];

    /// A row as SQL literals by column.
    type Row = BTreeMap<String, String>;

    fn sess(swarm: &str, member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        let first = if swarm == SWARM { '0' } else { '1' };
        format!("sess_{first}{n}23456789ABCDEFGHJKMNPQRS")
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    struct World {
        h: Harness<SqliteStore>,
        n: u32,
    }

    impl World {
        /// Two Swarms, each with a session of every member, and the driver there.
        fn new() -> Self {
            let mut sessions = Vec::new();
            for swarm in [SWARM, OTHER] {
                for m in MEMBERS {
                    sessions.push(json!({"session_id": sess(swarm, m), "swarm_id": swarm,
                        "member_id": m, "driver_id": DRV, "epoch": 1,
                        "binding": {"kind": "paseo", "handle": format!("{m}-{}", &swarm[6..7])}}));
                }
            }
            let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
            let members: Vec<Value> = MEMBERS
                .iter()
                .map(|m| json!({"member_id": m, "role_id": "w", "pool": "p"}))
                .collect();
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "w", "grants": [{"capability": "swarm.spawn"},
                        {"capability": "team.message", "scope": "*"}]}],
                    "members": members,
                    "concurrency": {"pools": {"p": 9}, "expiry_minutes": 600},
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                        "max_depth": 2, "allowed_pools": ["p"]}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM, OTHER],
                        "operator": OP, "capabilities": ["ack", "lifecycle", "availability"]}},
                "passphrases": ["operator"],
                "authority": {SWARM: kernel, OTHER: kernel},
                "sessions": sessions});
            let mut w = Self {
                h: authority_harness::<SqliteStore>(&f).unwrap(),
                n: 0,
            };
            // The fixture writes a policy for one Swarm only.
            let mut r = w.row("policies", &format!("swarm_id = '{SWARM}'"));
            r.insert("swarm_id".into(), format!("'{OTHER}'"));
            w.put("policies", &r);
            w.attach();
            w
        }

        fn attach(&mut self) {
            for swarm in [SWARM, OTHER] {
                if self.served(swarm) {
                    let p = json!({"swarm_id": swarm, "worker_generation": 1,
                        "binding_kinds": ["paseo"], "operation_id": self.op()});
                    self.done("driver", "driver.attach", &p);
                }
            }
        }

        fn restart(self) -> Self {
            let mut w = Self {
                h: self.h.restart().unwrap(),
                n: self.n,
            };
            w.attach();
            w
        }

        fn kept(self) -> (Prepared, u32) {
            (self.h.prepared().unwrap(), self.n)
        }

        fn copy((made, n): &(Prepared, u32)) -> Self {
            Self {
                h: made.copy().unwrap(),
                n: *n,
            }
        }

        fn served(&self, swarm: &str) -> bool {
            self.h.service.is_served(&swarm.parse().unwrap())
        }

        // --------------------------------------------------------------- SQL

        fn file(&self) -> PathBuf {
            let dir = self.h.service.store().dir().unwrap();
            dir.join("ledger.sqlite3")
        }

        fn db(&self) -> Connection {
            raw(&self.file())
        }

        fn sql(&self, sql: &str) -> usize {
            self.db()
                .execute(sql, [])
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
        }

        /// Changes exactly one row.
        fn one(&self, sql: &str) {
            assert_eq!(self.sql(sql), 1, "{sql}");
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            texts(&self.db(), sql)
        }

        fn number(&self, sql: &str) -> i64 {
            self.db().query_row(sql, [], |r| r.get(0)).unwrap()
        }

        fn row(&self, table: &str, which: &str) -> Row {
            let columns = self.rows(&format!("SELECT name FROM pragma_table_info('{table}')"));
            columns
                .into_iter()
                .map(|c| {
                    let sql = format!("SELECT quote({c}) FROM {table} WHERE {which}");
                    let mut value = self.rows(&sql);
                    assert_eq!(value.len(), 1, "{sql}");
                    (c, value.remove(0))
                })
                .collect()
        }

        fn put(&self, table: &str, row: &Row) {
            let columns: Vec<&str> = row.keys().map(String::as_str).collect();
            let values: Vec<&str> = row.values().map(String::as_str).collect();
            self.one(&format!(
                "INSERT INTO {table} ({}) VALUES ({})",
                columns.join(", "),
                values.join(", ")
            ));
        }

        /// Everything the kernel stores, but for its log of requests and events.
        fn dump(&self) -> Vec<String> {
            let mut out = Vec::new();
            for t in self.rows(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%'
                 AND name NOT IN ('audit', 'grants', 'approval_grants', 'operator_grants',
                    'operations') ORDER BY name",
            ) {
                let columns = self.rows(&format!(
                    "SELECT 'quote(\"' || name || '\")' FROM pragma_table_info('{t}')"
                ));
                let columns = columns.join(" || ' ' || ");
                out.extend(self.rows(&format!(
                    "SELECT '{t} ' || {columns} FROM \"{t}\" ORDER BY 1"
                )));
            }
            out
        }

        fn live(&self, member: &str) -> Row {
            self.row("sessions", &of(member))
        }

        fn last_epoch(&self, member: &str) -> i64 {
            self.number(&format!(
                "SELECT last_epoch FROM used_members WHERE {}",
                named(member)
            ))
        }

        // ---------------------------------------------------------- requests

        fn op(&mut self) -> String {
            self.n = self.n.wrapping_add(1);
            format!("op-{}", self.n)
        }

        /// The answer, or the code and the reason of a refusal.
        fn by(&mut self, c: &Caller, method: &str, p: &Value) -> Result<Value, String> {
            let r = self.h.call(c, method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            Err(format!(
                "{} {}",
                e["code"].as_str().unwrap_or_default(),
                e["data"]["reason"].as_str().unwrap_or_default()
            )
            .trim_end()
            .to_owned())
        }

        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let on = ConnectionId(if who == "driver" { 1 } else { 2 });
            let c = self.h.caller(who).unwrap().on(on);
            self.by(&c, method, p)
        }

        #[track_caller]
        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            self.call(who, method, p)
                .unwrap_or_else(|e| panic!("{method} {p}: {e}"))
        }

        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, String> {
            self.n = self.n.wrapping_add(1);
            let mut id = [7; 32];
            id[..4].copy_from_slice(&self.n.to_be_bytes());
            let at = self.h.clock.wall();
            let grant = Grant {
                grant_id: GrantId::from_bytes(id),
                principal: OP.parse().unwrap(),
                node: self.h.node,
                instance: self.h.service.config().kernel_instance.unwrap(),
                kind: GrantKind::Operation,
                method: method.to_owned(),
                swarm: Some(p["swarm_id"].as_str().unwrap().parse().unwrap()),
                operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
                request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
                facts_digest: Some(self.h.facts_digest(method, p)),
                issued_at: at,
                expires_at: WallMs(at.0.wrapping_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
            self.call("operator", method, p)
        }

        /// The session of `member` that the table of live sessions holds.
        fn session(&self, member: &str) -> Value {
            let row = self.live(member);
            let epoch: u64 = row["epoch"].parse().unwrap();
            json!({"session_id": row["session_id"].trim_matches('\''), "epoch": epoch})
        }

        fn end(&mut self, session: &Value) -> Result<Value, String> {
            let p = json!({"swarm_id": SWARM, "session": session, "reason": "exited",
                "operation_id": self.op()});
            self.call("driver", "session.end", &p)
        }

        /// The operator asks for a new session of `member`; the answer is the intent.
        fn plan(&mut self, member: &str, action: &str) -> Value {
            let now = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            let mut entry = json!({"action": action, "member_id": member, "replay_key": self.op(),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "binding_kind": "paseo"});
            if action == "reset" {
                entry["expected_session"] = self.session(member);
            }
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": now["policy"], "operation_id": self.op(),
                "plan": [entry]});
            self.gated("policy.commit", &p)
                .unwrap_or_else(|e| panic!("{action} {member}: {e}"));
            self.intent(member)
        }

        fn intent(&mut self, member: &str) -> Value {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            let all = r["intents"].as_array().unwrap();
            let of = |i: &&Value| i["member_id"] == member && i["kind"] != "archive";
            all.iter().find(of).unwrap()["intent_id"].clone()
        }

        fn bind(&mut self, member: &str, intent: &Value) -> Result<Value, String> {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "operation_id": op, "member_id": member,
                "intent_id": intent, "binding": {"kind": "paseo", "handle": format!("agent-{op}")}});
            self.call("driver", "session.bind", &p)
        }

        /// A new session of `member` in the place of the one it has, or after it has ended.
        fn renew(&mut self, member: &str) {
            let has = self.number(&format!(
                "SELECT COUNT(*) FROM sessions WHERE {}",
                of(member)
            ));
            let intent = self.plan(member, if has == 1 { "reset" } else { "create" });
            self.bind(member, &intent).unwrap();
        }

        fn spawn_in(&mut self, swarm: &str, name: &str) -> Result<Value, String> {
            let op = self.op();
            let parent = json!({"session_id": sess(swarm, "lead"), "epoch": 1});
            let p = json!({"swarm_id": swarm, "parent": parent, "member_id": name,
                "binding_kind": "paseo", "pool": "p", "grants": [],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op});
            self.call("driver", "member.spawn", &p)
        }

        fn remove(&mut self, name: &str) -> Result<Value, String> {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": name,
                "operation_id": self.op()});
            self.call("operator", "member.terminate", &p)
        }

        /// The damage of one Swarm costs the other nothing.
        #[track_caller]
        fn other_works(&mut self, case: &str) {
            assert!(self.served(OTHER), "{case}: the other Swarm is not served");
            let op = self.op();
            let p = json!({"swarm_id": OTHER, "to": "bob", "thread_id": "t", "summary": "s",
                "from": {"session_id": sess(OTHER, "alice"), "epoch": 1}, "body": "b",
                "idempotency_key": op});
            self.call("driver", "message.send", &p)
                .unwrap_or_else(|e| panic!("{case}: the other Swarm cannot send: {e}"));
        }

        /// After a start `SWARM` is marked, and the other one goes on.
        #[track_caller]
        fn start_marks(self, case: &str) {
            let mut w = self.restart();
            assert!(!w.served(SWARM), "{case}: the start says nothing");
            w.other_works(case);
        }
    }

    fn raw(file: &std::path::Path) -> Connection {
        let db = Connection::open(file).unwrap();
        db.execute_batch(
            "PRAGMA synchronous = OFF; PRAGMA ignore_check_constraints = ON;
             PRAGMA foreign_keys = OFF",
        )
        .unwrap();
        db
    }

    fn texts(db: &Connection, sql: &str) -> Vec<String> {
        let mut stmt = db.prepare(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap_or_else(|e| panic!("{sql}: {e}")))
            .collect()
    }

    fn of(member: &str) -> String {
        format!("swarm_id = '{SWARM}' AND member = '{member}'")
    }

    fn named(member: &str) -> String {
        format!("swarm_id = '{SWARM}' AND member_id = '{member}'")
    }

    /// How a session is over.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Over {
        Ended,
        Replaced,
    }

    /// Bob's first session is over. The row it had while it was live, and the kernel.
    fn over(how: Over) -> (Row, World) {
        let mut w = World::new();
        let row = w.live("bob");
        let first = w.session("bob");
        match how {
            Over::Ended => {
                assert_eq!(w.end(&first).unwrap()["ended"], true);
            }
            Over::Replaced => w.renew("bob"),
        }
        (row, w)
    }

    /// The page of the live table is an old one, and the copy of the row is a past one too.
    fn old_page(w: &World, row: &Row) {
        w.put("sessions", row);
        let id = &row["session_id"];
        let copies = format!("SELECT COUNT(*) FROM past_sessions WHERE session_id = {id}");
        assert_eq!(w.number(&copies), 1);
    }

    /// The row is a live one again and the copy is gone: two tables are older.
    fn reopened(w: &World, row: &Row) {
        w.put("sessions", row);
        let id = &row["session_id"];
        w.one(&format!(
            "DELETE FROM past_sessions WHERE session_id = {id}"
        ));
    }

    // ------------------------------------------------------- a sound ledger

    /// The tables say the same at every moment: at most one live session of a member, no session
    /// twice, no epoch left out, and the last epoch is the highest one.
    #[track_caller]
    fn agrees(w: &World, case: &str) {
        let all = "(SELECT session_id, swarm_id, member, epoch FROM sessions
            UNION ALL SELECT session_id, swarm_id, member, epoch FROM past_sessions)";
        for (what, sql) in [
            (
                "two live sessions",
                "SELECT member FROM sessions GROUP BY swarm_id, member HAVING COUNT(*) > 1".into(),
            ),
            (
                "a session twice",
                format!("SELECT session_id FROM {all} GROUP BY session_id HAVING COUNT(*) > 1"),
            ),
            (
                "an epoch left out or twice",
                format!(
                    "SELECT member FROM {all} GROUP BY swarm_id, member
                     HAVING COUNT(*) <> MAX(epoch) OR COUNT(DISTINCT epoch) <> MAX(epoch)"
                ),
            ),
            (
                "another last epoch",
                format!(
                    "SELECT u.member_id FROM used_members u WHERE u.last_epoch <>
                       (SELECT COALESCE(MAX(epoch), 0) FROM {all} s
                        WHERE s.swarm_id = u.swarm_id AND s.member = u.member_id)"
                ),
            ),
            (
                "a session without its name",
                format!(
                    "SELECT s.member FROM {all} s WHERE NOT EXISTS (SELECT 1 FROM used_members u
                       WHERE u.swarm_id = s.swarm_id AND u.member_id = s.member)"
                ),
            ),
            (
                "a live row below a past one",
                "SELECT l.member FROM sessions l JOIN past_sessions p
                 ON p.swarm_id = l.swarm_id AND p.member = l.member AND p.epoch >= l.epoch"
                    .into(),
            ),
            (
                "a past session with both ends or none",
                "SELECT session_id FROM past_sessions
                 WHERE (ended_at IS NULL) <> (end_reason IS NULL)
                    OR (ended_at IS NULL AND replaced_at IS NULL)"
                    .into(),
            ),
        ] {
            assert_eq!(w.rows(&sql), [""; 0], "{case}: {what}");
        }
    }

    /// No order of the requests that open, replace and end sessions makes the tables differ, and
    /// no start marks such a ledger.
    #[test]
    fn every_order_of_requests_leaves_tables_that_agree() {
        let made = World::new().kept();
        for seed in 1..=24_u64 {
            let mut w = World::copy(&made);
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut done = Vec::new();
            for step in 0..14_u32 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let member = if state & 64 == 0 { "alice" } else { "bob" };
                let live = w.number(&format!(
                    "SELECT COUNT(*) FROM sessions WHERE {}",
                    of(member)
                ));
                match state % 6 {
                    0..=2 => {
                        done.push(format!("renew {member}"));
                        w.renew(member);
                    }
                    3 | 4 if live == 1 => {
                        done.push(format!("end {member}"));
                        let s = w.session(member);
                        assert_eq!(w.end(&s).unwrap()["ended"], true);
                        // Said again under a new operation, it changes nothing.
                        let before = w.dump();
                        assert_eq!(w.end(&s).unwrap()["ended"], false);
                        assert!(
                            w.dump() == before,
                            "{done:?}: a repeated end wrote something"
                        );
                    }
                    5 => {
                        done.push("restart".into());
                        w = w.restart();
                    }
                    _ => {
                        let name = format!("kid-{step}");
                        done.push(format!("spawn {name}"));
                        // At its limit the Swarm refuses, and that is all.
                        if w.spawn_in(SWARM, &name).is_ok() {
                            let intent = w.intent(&name);
                            w.bind(&name, &intent).unwrap();
                            if state & 128 == 0 {
                                w.remove(&name).unwrap();
                                assert_eq!(w.last_epoch(&name), 1, "{done:?}");
                            }
                        }
                    }
                }
                agrees(&w, &format!("seed {seed}: {done:?}"));
            }
            let w = w.restart();
            assert!(w.served(SWARM) && w.served(OTHER), "seed {seed}: {done:?}");
            agrees(&w, &format!("seed {seed} after a start"));
        }
    }

    /// (L4) The driver reports the end of a session after the reset has replaced it: nothing has
    /// ended, and the past row stays as it is.
    #[test]
    fn a_late_end_of_a_replaced_session_changes_nothing() {
        let (row, mut w) = over(Over::Replaced);
        let first = json!({"session_id": sess(SWARM, "bob"), "epoch": 1});
        let which = format!("session_id = {}", row["session_id"]);
        let past = w.row("past_sessions", &which);
        assert_ne!(past["replaced_at"], "NULL");
        assert_eq!(
            (past["ended_at"].as_str(), past["end_reason"].as_str()),
            ("NULL", "NULL")
        );
        for (column, value) in &row {
            assert_eq!(past.get(column), Some(value), "{column} was not moved");
        }
        let before = w.dump();
        assert_eq!(w.end(&first).unwrap()["ended"], false);
        assert!(w.dump() == before);
        let mut w = w.restart();
        assert!(w.served(SWARM));
        assert_eq!(w.end(&first).unwrap()["ended"], false);
        assert_eq!(w.row("past_sessions", &which), past);
    }

    // -------------------------------------- (L1) a live row that is a past one

    /// Every request in which the session `s` of bob acts.
    fn acting(s: &Value) -> Vec<(&'static str, Value)> {
        vec![
            (
                "message.send",
                json!({"swarm_id": SWARM, "from": s, "to": "alice", "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": "k-act"}),
            ),
            ("message.list", json!({"swarm_id": SWARM, "viewer": s})),
            (
                "member.spawn",
                json!({"swarm_id": SWARM, "parent": s, "member_id": "new",
                    "binding_kind": "paseo", "pool": "p", "grants": [],
                    "request_digest": digest("aa"), "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc"), "replay_key": "rk-new",
                    "operation_id": "op-act"}),
            ),
            (
                "capability.check",
                json!({"swarm_id": SWARM, "actor": s, "scope": "alice",
                    "capability": "team.message", "purpose": "other"}),
            ),
            (
                "driver.availability",
                json!({"swarm_id": SWARM, "session": s, "report_id": "r",
                    "state": "unavailable", "reason": "usage_limit", "retry_after_ms": 60_000}),
            ),
            (
                "driver.occupancy",
                json!({"sessions": [{"session": s, "state": "running"}]}),
            ),
            (
                "driver.reconcile",
                json!({"sessions": [{"session": s, "state": "running"}], "deliveries": []}),
            ),
            (
                "session.credential.issue",
                json!({"swarm_id": SWARM, "session": s}),
            ),
        ]
    }

    /// A session that is over and stands in the live table again gets nothing from any request:
    /// the answer is a refusal, or the one that it gets without the damage. Nothing goes out to
    /// it either, and a request that needs it marks the Swarm.
    #[test]
    fn a_session_that_is_over_gets_no_power_from_an_old_page() {
        for how in [Over::Ended, Over::Replaced] {
            let (row, mut w) = over(how);
            let p = json!({"swarm_id": SWARM, "to": "bob", "thread_id": "t", "summary": "s",
                "from": w.session("alice"), "body": "b", "idempotency_key": "waits"});
            w.done("driver", "message.send", &p);
            let made = w.kept();
            let first = json!({"session_id": sess(SWARM, "bob"), "epoch": 1});
            for (method, p) in acting(&first) {
                let case = format!("{how:?} {method}");
                let sound = World::copy(&made).call("driver", method, &p);
                let mut w = World::copy(&made);
                old_page(&w, &row);
                let got = w.call("driver", method, &p);
                assert!(
                    got.is_err() || got == sound,
                    "{case}: {got:?}, without: {sound:?}"
                );
                let sent = "SELECT COUNT(*) FROM deliveries WHERE sender = 'bob'";
                assert_eq!(w.number(sent), 0, "{case}");
                let issued = format!("SELECT COUNT(*) FROM credentials WHERE {}", of("bob"));
                assert_eq!(w.number(&issued), 0, "{case}");
                if method == "message.send" {
                    assert_eq!(got, Err("corrupt_store".into()), "{case}");
                    assert!(!w.served(SWARM), "{case}: the Swarm is not marked");
                }
                w.other_works(&case);
            }
            // The message that waits for bob goes to nobody under the old session.
            let mut w = World::copy(&made);
            old_page(&w, &row);
            if let Ok(r) = w.call("driver", "driver.lease", &json!({"max": 9})) {
                for l in r["leases"].as_array().unwrap() {
                    assert_ne!(l["session"], first, "{how:?}: {l}");
                    assert_ne!(l["swarm_id"], SWARM, "{how:?}: {l}");
                }
            }
            // And no new session of bob is opened beside it.
            let mut w = World::copy(&made);
            let intent = w.plan(
                "bob",
                if how == Over::Ended {
                    "create"
                } else {
                    "reset"
                },
            );
            old_page(&w, &row);
            let before = w.dump();
            assert_eq!(
                w.bind("bob", &intent),
                Err("corrupt_store".into()),
                "{how:?}"
            );
            assert!(
                w.dump() == before,
                "{how:?}: a refused bind wrote something"
            );
            assert!(
                !w.served(SWARM),
                "{how:?}: the bind has not marked the Swarm"
            );
            w.other_works("bind");

            let w = World::copy(&made);
            old_page(&w, &row);
            w.start_marks(&format!("{how:?} old page"));
        }
    }

    /// Whatever takes power away goes on beside such a row, and ends it.
    #[test]
    fn an_old_page_stops_nothing_that_takes_power_away() {
        for how in [Over::Ended, Over::Replaced] {
            let (row, w) = over(how);
            let made = w.kept();
            let first = json!({"session_id": sess(SWARM, "bob"), "epoch": 1});
            for marked in [false, true] {
                for act in ["session.end", "driver.detach"] {
                    let case = format!("{how:?} {act}, marked before: {marked}");
                    let mut w = World::copy(&made);
                    old_page(&w, &row);
                    if marked {
                        let p = acting(&first).remove(0).1;
                        w.call("driver", "message.send", &p).unwrap_err();
                        assert!(!w.served(SWARM), "{case}");
                    }
                    let r = match act {
                        "session.end" => w.end(&first),
                        _ => {
                            let p = json!({"swarm_id": SWARM, "end_sessions": true,
                                "operation_id": w.op()});
                            w.call("driver", act, &p)
                        }
                    };
                    r.unwrap_or_else(|e| panic!("{case}: {e}"));
                    let id = &row["session_id"];
                    let live = format!("SELECT COUNT(*) FROM sessions WHERE session_id = {id}");
                    assert_eq!(w.number(&live), 0, "{case}: the row is still a live one");
                    let past =
                        format!("SELECT COUNT(*) FROM past_sessions WHERE session_id = {id}");
                    assert_eq!(w.number(&past), 2, "{case}");
                    // Until its repair the Swarm stays marked, also after a start.
                    w.start_marks(&case);
                }
            }
        }
    }

    /// Whatever ends a session goes on beside such a row, and beside two current rows of one
    /// member, for a member of the policy and for a generated one. No row of hers is left.
    #[test]
    fn every_end_takes_all_current_rows() {
        let mut w = World::new();
        w.spawn_in(SWARM, "kid").unwrap();
        let intent = w.intent("kid");
        w.bind("kid", &intent).unwrap();
        let made = w.kept();
        let twin = "'sess_7123456789ABCDEFGHJKMNPQRS'";
        let mut wrong = Vec::new();
        for member in ["bob", "kid"] {
            for (what, id, epoch) in [
                ("also past", None, None),
                ("a second current one", Some(twin), Some("2")),
                ("a second one of the same epoch", Some(twin), None),
                ("the same one twice", None, None),
            ] {
                for act in [
                    "session.end",
                    "driver.detach",
                    "remove",
                    "stop_all",
                    "revoke",
                ] {
                    // `member.terminate` ends generated members alone.
                    if member == "bob" && ["remove", "stop_all"].contains(&act) {
                        continue;
                    }
                    let case = format!("{member}, {what}, {act}");
                    let mut w = World::copy(&made);
                    let mut row = w.live(member);
                    let session = w.session(member);
                    if what == "also past" {
                        w.end(&session).unwrap();
                    }
                    if let Some(id) = id {
                        row.insert("session_id".into(), id.into());
                    }
                    if let Some(epoch) = epoch {
                        row.insert("epoch".into(), epoch.into());
                    }
                    w.put("sessions", &row);
                    let done = match act {
                        "session.end" => {
                            // Each is named alone; the second call finds what the first left.
                            let other = json!({"session_id": row["session_id"].trim_matches('\''),
                                "epoch": row["epoch"].parse::<u64>().unwrap()});
                            let first = w.end(&session);
                            if id.is_some() {
                                first.and_then(|_| w.end(&other))
                            } else {
                                first
                            }
                        }
                        "driver.detach" => {
                            let p = json!({"swarm_id": SWARM, "end_sessions": true,
                                "operation_id": w.op()});
                            w.call("driver", act, &p)
                        }
                        "revoke" => {
                            let who = PrincipalRef::Driver(DRV.parse().unwrap());
                            let done = w.h.service.revoke_principal(&who);
                            done.map(|_| Value::Null).map_err(|e| e.to_string())
                        }
                        scope => {
                            let mut p =
                                json!({"swarm_id": SWARM, "scope": scope, "operation_id": w.op()});
                            if scope == "remove" {
                                p["target_member_id"] = member.into();
                            }
                            w.call("operator", "member.terminate", &p)
                        }
                    };
                    let of = of(member);
                    let left = w.number(&format!("SELECT COUNT(*) FROM sessions WHERE {of}"));
                    let past = w.number(&format!("SELECT COUNT(*) FROM past_sessions WHERE {of}"));
                    if done.is_err() || (left, past) != (0, 2) {
                        wrong.push(format!(
                            "{case}: {:?}, {left} current, {past} past",
                            done.err()
                        ));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Two tables are older. A replaced session is found by the last epoch. For an ended one the
    /// tables agree: that is the limit of §15.11, and only the log can say it.
    #[test]
    fn a_reopened_session_is_found_when_another_came_after_it() {
        let (row, mut w) = over(Over::Replaced);
        // The live table is the old page, so the row of the second session is not there.
        w.one(&format!("DELETE FROM sessions WHERE {}", of("bob")));
        reopened(&w, &row);
        assert_eq!(w.last_epoch("bob"), 2);
        let first = json!({"session_id": sess(SWARM, "bob"), "epoch": 1});
        let intent = json!("int_0123456789ABCDEFGHJKMNPQRS");
        w.bind("bob", &intent).unwrap_err();
        let _ = first;
        w.start_marks("reopened");
    }

    // --------------------------------------------- the epoch of a new session

    /// Each source of the last epoch is changed alone. The bind refuses, writes nothing and marks
    /// the Swarm, and so does the next start.
    #[test]
    fn a_bind_refuses_when_the_sources_of_the_epoch_differ() {
        let set = |n: &str| {
            let of = named("bob");
            format!("UPDATE used_members SET last_epoch = {n} WHERE {of}")
        };
        let bob = of("bob");
        for live in [true, false] {
            // Bob had two sessions. The second one is live, or ended.
            let (_, mut w) = over(Over::Replaced);
            if !live {
                let s = w.session("bob");
                w.end(&s).unwrap();
            }
            agrees(&w, "before");
            let intent = w.plan("bob", if live { "reset" } else { "create" });
            let made = w.kept();
            let highest = if live { "sessions" } else { "past_sessions" };
            let mut damages = vec![
                (
                    "no name",
                    format!("DELETE FROM used_members WHERE {}", named("bob")),
                ),
                ("last 0", set("0")),
                ("last 1", set("1")),
                ("last 3", set("3")),
                ("last -1", set("-1")),
                ("last too high", set(&(MAX_EPOCH + 1).to_string())),
                (
                    "highest raised",
                    format!("UPDATE {highest} SET epoch = 3 WHERE {bob} AND epoch = 2"),
                ),
                (
                    "highest lowered",
                    format!("UPDATE {highest} SET epoch = 1 WHERE {bob} AND epoch = 2"),
                ),
                (
                    "highest lost",
                    format!("DELETE FROM {highest} WHERE {bob} AND epoch = 2"),
                ),
                (
                    "past one raised",
                    format!("UPDATE past_sessions SET epoch = 3 WHERE {bob} AND epoch = 1"),
                ),
                (
                    "past one equal",
                    format!("UPDATE past_sessions SET epoch = 2 WHERE {bob} AND epoch = 1"),
                ),
            ];
            if live {
                damages.push((
                    "given to another member",
                    format!("UPDATE sessions SET member = 'alice' WHERE {bob}"),
                ));
            }
            for (what, sql) in damages {
                let case = format!("live {live}, {what}");
                let mut w = World::copy(&made);
                w.one(&sql);
                let before = w.dump();
                let got = w.bind("bob", &intent);
                assert!(got.is_err(), "{case}: {got:?}");
                assert!(w.dump() == before, "{case}: a refused bind wrote something");
                // A reset names the session that it replaces. Without that one it is stale
                // before anything is compared.
                let stale = live && got == Err("conflict intent_stale".into());
                if !stale {
                    assert!(!w.served(SWARM), "{case}: not marked ({got:?})");
                }
                w.other_works(&case);
                let w = World::copy(&made);
                w.one(&sql);
                w.start_marks(&case);
            }
            // The same bind without damage gets the next epoch.
            let mut w = World::copy(&made);
            w.bind("bob", &intent).unwrap();
            assert_eq!(w.last_epoch("bob"), 3);
            assert_eq!(w.session("bob")["epoch"], 3);
        }
    }

    /// A `last_epoch` that is no number of the protocol says nothing. It does not say that the
    /// member never had a session, also when the rows of its sessions are lost.
    #[test]
    fn an_unreadable_last_epoch_is_not_zero() {
        for value in ["-1", "9007199254740992"] {
            for lost in [false, true] {
                let mut w = World::new();
                w.renew("bob");
                let session = w.session("bob");
                w.end(&session).unwrap();
                let intent = w.plan("bob", "create");
                assert_eq!(w.last_epoch("bob"), 2);
                if lost {
                    assert_eq!(
                        w.sql(&format!("DELETE FROM past_sessions WHERE {}", of("bob"))),
                        2
                    );
                }
                w.one(&format!(
                    "UPDATE used_members SET last_epoch = {value} WHERE {}",
                    named("bob")
                ));
                let case = format!("{value}, sessions lost {lost}");
                let got = w.bind("bob", &intent);
                assert_eq!(got, Err("corrupt_store".into()), "{case}");
                assert_eq!(w.last_epoch("bob").to_string(), value, "{case}");
                w.start_marks(&case);
            }
        }
    }

    /// (L5) After the highest epoch there is none, and a request for one changes nothing.
    #[test]
    fn the_epoch_never_wraps() {
        for live in [true, false] {
            let mut w = World::new();
            let set = |w: &World, n: u64| {
                let bob = of("bob");
                w.one(&format!("UPDATE sessions SET epoch = {n} WHERE {bob}"));
                let bob = named("bob");
                w.one(&format!(
                    "UPDATE used_members SET last_epoch = {n} WHERE {bob}"
                ));
            };
            set(&w, MAX_EPOCH);
            if !live {
                let s = w.session("bob");
                w.end(&s).unwrap();
            }
            let intent = w.plan("bob", if live { "reset" } else { "create" });
            let before = w.dump();
            let got = w.bind("bob", &intent);
            assert!(got.is_err(), "live {live}: {got:?}");
            assert!(w.dump() == before, "live {live}");
            w.other_works("the highest epoch");

            // One below is the last that works.
            let mut w = World::new();
            set(&w, MAX_EPOCH - 1);
            w.renew("bob");
            assert_eq!(w.session("bob")["epoch"], MAX_EPOCH);
            assert_eq!(w.last_epoch("bob"), i64::try_from(MAX_EPOCH).unwrap());
        }
    }

    // ------------------------------------------------- (L2), (L3) past sessions

    /// The index of the past sessions lost an entry, so a lookup misses the highest epoch.
    #[test]
    fn a_lost_entry_of_an_index_gives_no_second_epoch() {
        let mut w = World::new();
        for _ in 0..2 {
            w.renew("bob");
        }
        let s = w.session("bob");
        w.end(&s).unwrap();
        let intent = w.plan("bob", "create");
        let made = w.kept();
        let w = World::copy(&made);
        let indexes = w.rows(
            "SELECT name FROM pragma_index_list('past_sessions') WHERE partial = 0 ORDER BY 1",
        );
        assert!(!indexes.is_empty(), "no index on past_sessions");
        let last = format!(
            "SELECT rowid FROM past_sessions WHERE {} AND epoch = 3",
            of("bob")
        );
        let last = w.number(&last);
        for index in indexes {
            let w = World::copy(&made);
            let file = w.file();
            lose(|| raw(&file), &index, "past_sessions", last);
            // The table still has the row, and the index does not.
            let mut w = w;
            let got = w.bind("bob", &intent);
            if got.is_ok() {
                // This index does not lead to the epoch: the epoch is right all the same.
                assert_eq!(w.session("bob")["epoch"], 4, "{index}");
            } else {
                assert!(!w.served(SWARM), "{index}: {got:?}");
            }
            w.other_works(&index);
            let w = World::copy(&made);
            let file = w.file();
            lose(|| raw(&file), &index, "past_sessions", last);
            // SQLite counts the entries of every index itself, and the kernel then serves nobody.
            let refused = w.h.restart().err().map(|e| e.to_string());
            assert!(
                refused
                    .as_ref()
                    .is_some_and(|e| e.contains("integrity check")),
                "{index}: {refused:?}"
            );
        }
    }

    /// (L3) Two past rows for one session, or for one epoch of a member: nobody takes the first.
    #[test]
    fn a_double_past_row_is_never_the_first_one() {
        let (_, mut w) = over(Over::Replaced);
        let s = w.session("bob");
        w.end(&s).unwrap();
        let intent = w.plan("bob", "create");
        let made = w.kept();
        let row = |w: &World, epoch: u32| {
            w.row(
                "past_sessions",
                &format!("{} AND epoch = {epoch}", of("bob")),
            )
        };
        let twin = "'sess_7123456789ABCDEFGHJKMNPQRS'";
        for (what, epoch, id) in [
            ("the same row", 2, None),
            ("the same epoch", 2, Some(twin)),
            ("the same row of an older session", 1, None),
            ("the same epoch of an older session", 1, Some(twin)),
        ] {
            let double = |w: &World| {
                let mut r = row(w, epoch);
                if let Some(id) = id {
                    r.insert("session_id".into(), id.into());
                }
                // The second row tells another end.
                r.insert("ended_at".into(), (NOW + 5).to_string());
                r.insert("end_reason".into(), "'lost'".into());
                w.put("past_sessions", &r);
            };
            let mut w = World::copy(&made);
            double(&w);
            if epoch == 2 {
                let before = w.dump();
                let got = w.bind("bob", &intent);
                assert_eq!(got, Err("corrupt_store".into()), "{what}");
                assert!(w.dump() == before, "{what}");
                assert!(!w.served(SWARM), "{what}");
            }
            if id.is_none() {
                let mut w = World::copy(&made);
                let id = row(&w, epoch)["session_id"].trim_matches('\'').to_owned();
                double(&w);
                let got = w.end(&json!({"session_id": id, "epoch": epoch}));
                // Both rows are over, so there is nothing to end.
                assert_eq!(got.unwrap()["ended"], false, "{what}");
            }
            w.other_works(what);
            let w = World::copy(&made);
            double(&w);
            w.start_marks(what);
        }
    }

    /// A past row that cannot be read, or whose end contradicts itself, is found by the start.
    #[test]
    fn a_start_finds_every_damaged_past_row() {
        let (_, mut w) = over(Over::Replaced);
        let s = w.session("bob");
        w.end(&s).unwrap();
        let made = w.kept();
        let (first, last) = (1, 2);
        for (epoch, change) in [
            (first, "replaced_at = NULL"),
            (first, "replaced_at = -1"),
            (first, "ended_at = 5"),
            (first, "end_reason = 'exited'"),
            (first, "session_id = 'x'"),
            (first, "member = 'a b'"),
            (first, "epoch = 0"),
            (first, "epoch = 'x'"),
            (first, "driver = 'x'"),
            (first, "suspended = -1"),
            (last, "ended_at = NULL"),
            (last, "ended_at = 'x'"),
            (last, "end_reason = NULL"),
            (last, "end_reason = 'x'"),
            (last, "ended_at = NULL, end_reason = NULL"),
            (last, "session_id = x'00'"),
            (last, "member = 'alice'"),
        ] {
            let w = World::copy(&made);
            w.one(&format!(
                "UPDATE past_sessions SET {change} WHERE {} AND epoch = {epoch}",
                of("bob")
            ));
            w.start_marks(&format!("epoch {epoch}: {change}"));
        }
    }

    /// Two live rows of one member, or two with one ID: no index forbids them, so every request
    /// that gives power refuses, and the start says it.
    #[test]
    fn two_live_rows_give_nobody_power() {
        let made = World::new().kept();
        let bob = json!({"session_id": sess(SWARM, "bob"), "epoch": 1});
        let second = "sess_7123456789ABCDEFGHJKMNPQRS";
        for (what, id, epoch) in [
            ("another session", second, 2),
            ("another session of the same epoch", second, 1),
            ("the same session", bob["session_id"].as_str().unwrap(), 1),
        ] {
            let double = |w: &World| {
                let mut r = w.live("bob");
                r.insert("session_id".into(), format!("'{id}'"));
                r.insert("epoch".into(), epoch.to_string());
                w.put("sessions", &r);
            };
            for s in [&bob, &json!({"session_id": id, "epoch": epoch})] {
                for (method, p) in acting(s) {
                    let mut w = World::copy(&made);
                    double(&w);
                    let got = w.call("driver", method, &p);
                    let took = match (method, &got) {
                        (_, Err(_)) => false,
                        // It leaves out what it cannot count, and says nothing of it.
                        ("driver.occupancy", Ok(_)) => false,
                        // This one says of each session whether it is a current one.
                        ("driver.reconcile", Ok(r)) => {
                            !r.to_string().contains(s["session_id"].as_str().unwrap())
                        }
                        ("capability.check", Ok(r)) => r["allowed"] == true,
                        _ => true,
                    };
                    assert!(!took, "{what}, {method} of {s}: {got:?}");
                    w.other_works(what);
                }
            }
            let w = World::copy(&made);
            double(&w);
            w.start_marks(what);
        }
    }

    // --------------------------------------------------------- used names

    /// Nobody gets a name that anything still knows: each source is lost alone, and all but one.
    #[test]
    fn a_name_is_used_as_long_as_one_place_knows_it() {
        let mut w = World::new();
        w.spawn_in(SWARM, "kid").unwrap();
        let intent = w.intent("kid");
        w.bind("kid", &intent).unwrap();
        w.remove("kid").unwrap();
        assert_eq!(
            w.spawn_in(SWARM, "kid"),
            Err("conflict member_exists".into())
        );
        let made = w.kept();
        let places = [
            ("used_members", named("kid")),
            ("lineage", named("kid")),
            ("past_sessions", of("kid")),
        ];
        let all: Vec<usize> = (1..(1 << places.len()) - 1).collect();
        for lost in all {
            let mut w = World::copy(&made);
            let mut names = Vec::new();
            for (n, (table, which)) in places.iter().enumerate() {
                if lost & (1 << n) != 0 {
                    w.one(&format!("DELETE FROM {table} WHERE {which}"));
                    names.push(*table);
                }
            }
            let before = w.number("SELECT COUNT(*) FROM intents");
            let got = w.spawn_in(SWARM, "kid");
            assert!(got.is_err(), "lost {names:?}: {got:?}");
            assert_eq!(
                w.number("SELECT COUNT(*) FROM intents"),
                before,
                "{names:?}"
            );
            w.other_works("a lost name");
            // Another Swarm never had the name.
            w.spawn_in(OTHER, "kid").unwrap();
        }
    }

    /// The policy alone still knows a configured member that never had a session. Nobody gets
    /// its name: a generated member of that name would act with the Role of the configured one,
    /// whatever grants it was spawned with.
    #[test]
    fn a_name_that_only_the_policy_knows_is_used() {
        for lost in [false, true] {
            let mut w = World::new();
            let now = w.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            let mut policy = now["policy"].clone();
            let carol = json!({"member_id": "carol", "role_id": "w", "pool": "p"});
            policy["members"].as_array_mut().unwrap().push(carol);
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy, "operation_id": w.op(), "plan": []});
            w.gated("policy.commit", &p).unwrap();
            if lost {
                w.one(&format!(
                    "DELETE FROM used_members WHERE {}",
                    named("carol")
                ));
            }
            let got = w.spawn_in(SWARM, "carol");
            assert!(got.is_err(), "lost {lost}: {got:?}");
            assert_eq!(w.number("SELECT COUNT(*) FROM lineage"), 0, "lost {lost}");
            assert_eq!(w.number("SELECT COUNT(*) FROM intents"), 0, "lost {lost}");
            w.other_works("a lost record of a configured member");
        }
    }

    /// Names of both Swarms, of which one has another byte in its key on the disk. A search by
    /// key then misses sound names too, and still nobody gets one of them. Without a start the
    /// kernel meets the damage itself; a start tells it.
    #[test]
    fn a_damaged_key_makes_no_other_name_free() {
        let names: Vec<String> = (0..60).map(|n| format!("name-{n:02}")).collect();
        let w = World::new();
        for swarm in [SWARM, OTHER] {
            for name in &names {
                let mut r = w.row("used_members", &named("bob"));
                r.insert("swarm_id".into(), format!("'{swarm}'"));
                r.insert("member_id".into(), format!("'{name}'"));
                r.insert("last_epoch".into(), "0".into());
                w.put("used_members", &r);
            }
        }
        let made = w.kept();
        // Which names a changed one hides depends on the pages, so look for some that do.
        let mut found = [0_u32; 2];
        for (n, from) in names.iter().enumerate() {
            let to = from.replacen('n', if n % 2 == 0 { "a" } else { "z" }, 1);
            let hides = found.get_mut(n % 2).unwrap();
            if *hides == 2 {
                continue;
            }
            let w = World::copy(&made);
            patch(&w, from, &to);
            let hidden = names.iter().filter(|n| {
                let which = named(n);
                w.number(&format!("SELECT COUNT(*) FROM used_members WHERE {which}")) == 0
            });
            if hidden.count() < 2 {
                continue;
            }
            *hides += 1;
            for start in [false, true] {
                let case = format!("{from} is {to} on the disk, after a start: {start}");
                let w = World::copy(&made);
                patch(&w, from, &to);
                let mut w = if start { w.restart() } else { w };
                if start {
                    assert!(!w.served(SWARM), "{case}: the start says nothing");
                }
                for swarm in [SWARM, OTHER] {
                    for name in names.iter().filter(|n| *n != from) {
                        let got = w.spawn_in(swarm, name);
                        assert!(got.is_err(), "{case}: {name} of {swarm} was free");
                    }
                }
            }
        }
        assert_eq!(found, [2; 2], "no changed name hides another one");
    }

    /// Changes a member ID in the first Swarm's row of `used_members` on the disk, past SQLite.
    fn patch(w: &World, from: &str, to: &str) {
        let db = w.db();
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap();
        drop(db);
        let mut bytes = std::fs::read(w.file()).unwrap();
        let mut done = false;
        for order in [format!("{from}{SWARM}"), format!("{SWARM}{from}")] {
            let at = order.find(from).unwrap();
            let found: Vec<usize> = bytes
                .windows(order.len())
                .enumerate()
                .filter(|(_, x)| *x == order.as_bytes())
                .map(|(n, _)| n)
                .collect();
            for n in found {
                for (byte, new) in bytes.iter_mut().skip(n).skip(at).zip(to.bytes()) {
                    *byte = new;
                }
                done = true;
            }
        }
        assert!(done, "{from} is not in the file");
        std::fs::write(w.file(), &bytes).unwrap();
        // A write elsewhere tells the kernel's connection that its pages are old.
        w.sql("UPDATE counters SET value = value");
    }
}
