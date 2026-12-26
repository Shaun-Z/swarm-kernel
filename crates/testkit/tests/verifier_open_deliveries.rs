//! SEND-SCALE, by the verifier: what the kernel reads all the time gives the same as a read of
//! everything (SPEC §15.11), and `message.list` in parts gives the same as in one go (§7.1).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::fmt::Write as _;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{MessageId, Seq, SwarmId};
    use swarm_kernel_core::traits::{
        ControlStore, DamageStore, DeliveryRecord, LedgerStore, Lookups, MessageStore, OutboxStore,
        WallMs,
    };
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const PEOPLE: [&str; 4] = ["lead", "bob", "carol", "dan"];

    fn sess(member: &str) -> String {
        let n = PEOPLE.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// `dan` runs at the driver `b`, the others at `a`.
    fn at(member: &str) -> &'static str {
        if member == "dan" { "b" } else { "a" }
    }

    fn fixture() -> Value {
        let drv = |n: u32| format!("drv_{n}123456789ABCDEFGHJKMNPQRS");
        let driver = |n: u32| {
            json!({"kind": "driver", "id": drv(n), "scopes": [SWARM, OTHER],
                "operator": "op_0123456789ABCDEFGHJKMNPQRS",
                "capabilities": ["ack", "lifecycle", "availability"]})
        };
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let sessions = PEOPLE.map(|m| {
            json!({"session_id": sess(m), "member_id": m, "epoch": 1,
                "driver_id": drv(u32::from(at(m) == "b"))})
        });
        json!({"clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": PEOPLE.map(|m| json!({"member_id": m, "role_id": "w"})),
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {SWARM: kernel, OTHER: kernel},
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS",
                    "scopes": [SWARM, OTHER]},
                "a": driver(0), "b": driver(1)},
            "sessions": sessions, "grants": []})
    }

    fn message_id(v: &Value) -> MessageId {
        MessageId {
            swarm: v["swarm_id"].as_str().unwrap().parse().unwrap(),
            origin_node: v["origin_node"].as_str().unwrap().parse().unwrap(),
            origin_seq: Seq::new(v["origin_seq"].as_u64().unwrap()).unwrap(),
        }
    }

    struct Dice(u64);
    impl Dice {
        fn upto(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 20).unwrap() % n
        }
        fn one<T: Clone>(&mut self, of: &[T]) -> T {
            of[self.upto(of.len())].clone()
        }
    }

    /// `text` without the random IDs, which differ between two runs. A message has its number.
    fn plain(text: &str) -> String {
        let end = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
        let mut out = String::new();
        // A cursor ends with the number of a message. Before it stands who may use it.
        let mut rest = text.split("cursor\":\"");
        let mut text = rest.next().unwrap().to_owned();
        for r in rest {
            text.push_str("cursor\":\"");
            text.push_str(r.get(32..).unwrap());
        }
        for word in text.split_inclusive(end) {
            let id = word.trim_end_matches(end);
            match ["dlv_", "cred_", "node_"]
                .iter()
                .find(|k| id.starts_with(**k))
            {
                Some(kind) => out.push_str(&word.replace(id, kind)),
                None => out.push_str(word),
            }
        }
        out
    }

    /// The events, in an order that does not depend on the random IDs.
    fn events(all: &[Event]) -> String {
        let mut all: Vec<String> = all.iter().map(|e| plain(&format!("{e:?}"))).collect();
        all.sort();
        all.join(" ")
    }

    struct Walk<S: FixtureStore> {
        h: Option<Harness<S>>,
        dice: Dice,
        said: String,
        ops: usize,
        /// Delivery, lease epoch and driver of each lease so far.
        leases: Vec<(Value, Value, &'static str)>,
        /// The message IDs so far.
        sent: Vec<Value>,
        /// The `max_frame` of the kernel.
        frame: usize,
    }

    impl<S: FixtureStore> Walk<S> {
        /// `caps` are lower limits of the queue than the usual ones.
        fn new(seed: u64, caps: &Value) -> Self {
            let mut f = fixture();
            f["config"] = caps.clone();
            let mut w = Self {
                h: Some(authority_harness::<S>(&f).unwrap()),
                dice: Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
                said: String::new(),
                ops: 0,
                leases: vec![],
                sent: vec![],
                frame: 1_048_576,
            };
            w.attach("a");
            w.attach("b");
            w
        }

        fn h(&mut self) -> &mut Harness<S> {
            self.h.as_mut().unwrap()
        }

        fn as_who(&mut self, c: &Caller, method: &str, p: &Value) -> Result<Value, String> {
            let version = if method == "message.list" {
                "0.3"
            } else {
                "0.4"
            };
            let r = self.h().call_at(c, version.parse().unwrap(), method, p);
            let raw = String::from_utf8_lossy(&r.raw).into_owned();
            let _ = writeln!(self.said, "{method} {p} -> {raw} {}", events(&r.events));
            r.ok().map(|m| Value::Object(m.clone())).ok_or(raw)
        }

        fn ask(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let conn = ["a", "b", "operator"].iter().position(|l| *l == who);
            let conn = u64::try_from(conn.unwrap()).unwrap();
            let c = self.h().caller(who).unwrap().on(ConnectionId(conn));
            self.as_who(&c, method, p)
        }

        fn attach(&mut self, who: &str) {
            self.ops += 1;
            let p = json!({"swarm_id": SWARM, "worker_generation": self.ops,
                "binding_kinds": ["paseo"], "operation_id": format!("attach{}", self.ops)});
            let _ = self.ask(who, "driver.attach", &p);
        }

        fn session(&mut self, member: &str) -> Option<Caller> {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": sess(member), "epoch": 1}});
            // The answer has the token, which differs.
            let c = self
                .h()
                .caller(at(member))
                .unwrap()
                .on(ConnectionId(u64::from(at(member) == "b")));
            let r = self
                .h()
                .call_at(&c, "0.4".parse().unwrap(), "session.credential.issue", &p);
            let id = r.ok()?["credential_id"].as_str().unwrap().parse().unwrap();
            let mut s = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
            s.credential_epoch = Some(1);
            Some(s)
        }

        fn send(&mut self) {
            self.ops += 1;
            let (from, to) = (self.dice.one(&PEOPLE), self.dice.one(&PEOPLE));
            let thread = self.dice.one(&["t", "t", "t", "u", "rare"]);
            let size = self.dice.one(&[1, 1, 1, 1, 3_000, 40_000]);
            let p = json!({"swarm_id": SWARM, "from": {"session_id": sess(from), "epoch": 1},
                "to": to, "thread_id": thread, "summary": "s",
                "body": format!("{} {}", self.ops, "x".repeat(size)),
                "idempotency_key": format!("k{}", self.ops)});
            if let Ok(r) = self.ask(at(from), "message.send", &p) {
                self.sent.push(r["message_id"].clone());
            }
        }

        fn lease(&mut self) {
            let who = self.dice.one(&["a", "a", "b"]);
            let max = self.dice.upto(4) + 1;
            if let Ok(r) = self.ask(who, "driver.lease", &json!({"max": max})) {
                for l in r["leases"].as_array().unwrap() {
                    self.leases
                        .push((l["delivery_id"].clone(), l["lease_epoch"].clone(), who));
                }
            }
        }

        fn report(&mut self) {
            if self.leases.is_empty() {
                return;
            }
            // Mostly the last ones, sometimes one from long ago.
            let n = self.leases.len();
            let last = self.dice.one(&[n, 4, 4]).min(n);
            let (d, e, who) = self.leases[n - 1 - self.dice.upto(last)].clone();
            let outcome = self.dice.one(&[
                json!({"kind": "handed_off"}),
                json!({"kind": "handed_off"}),
                json!({"kind": "refused", "retryable": true, "reason": "busy"}),
                json!({"kind": "refused", "retryable": false, "reason": "no"}),
                json!({"kind": "uncertain"}),
            ]);
            let p = json!({"delivery_id": d, "lease_epoch": e, "outcome": outcome});
            let _ = self.ask(who, "driver.report", &p);
        }

        fn availability(&mut self) {
            self.ops += 1;
            let m = self.dice.one(&PEOPLE);
            let mut p = json!({"swarm_id": SWARM, "session": {"session_id": sess(m), "epoch": 1},
                "report_id": format!("r{}", self.ops), "state": "available"});
            if self.dice.upto(2) == 0 {
                p["state"] = json!("unavailable");
                p["reason"] = json!("usage_limit");
                p["retry_after_ms"] = json!(600_000);
            }
            let _ = self.ask(at(m), "driver.availability", &p);
        }

        fn ack(&mut self) {
            let m = self.dice.one(&PEOPLE);
            let Some(s) = self.session(m) else { return };
            let Ok(r) = self.as_who(&s, "message.inbox", &json!({"limit": 5})) else {
                return;
            };
            // One of its inbox, or any.
            let inbox = r["items"].as_array().unwrap().iter();
            let mut ids: Vec<Value> = inbox.map(|i| i["message"]["message_id"].clone()).collect();
            ids.extend(self.sent.first().cloned());
            if !ids.is_empty() {
                let id = self.dice.one(&ids);
                let _ = self.as_who(&s, "message.ack", &json!({"message_ids": [id]}));
            }
        }

        /// Every page of a list, and that they are the messages that they have to be.
        fn list(&mut self) {
            let viewer = self.dice.one(&PEOPLE);
            let limit = self.dice.one(&[1usize, 2, 3, 5, 10, 60, 200]);
            let thread = self
                .dice
                .one(&[None, None, Some("t"), Some("rare"), Some("none")]);
            let mut p = json!({"swarm_id": SWARM, "limit": limit,
                "viewer": {"session_id": sess(viewer), "epoch": 1}});
            if let Some(t) = thread {
                p["thread_id"] = json!(t);
            }
            let mut pages: Vec<Vec<Value>> = vec![];
            loop {
                let Ok(r) = self.ask(at(viewer), "message.list", &p) else {
                    return;
                };
                pages.push(r["messages"].as_array().unwrap().clone());
                match r.get("next_cursor") {
                    Some(c) if !c.is_null() => p["cursor"] = c.clone(),
                    _ => break,
                }
                assert!(pages.len() < 2_000, "the pages do not end");
            }
            let size = |m: &Value| serde_json::to_vec(m).unwrap().len() + 1;
            for two in pages.windows(2) {
                assert!(!two[0].is_empty() && !two[1].is_empty() && two[0].len() <= limit);
                // It ends early only when the next one had no room.
                let used: usize = two[0].iter().map(size).sum();
                assert!(two[0].len() == limit || used + size(&two[1][0]) + 8_192 > self.frame);
            }
            let all: Vec<Value> = pages.concat();
            let ids: Vec<&Value> = all.iter().map(|m| &m["message_id"]).collect();
            // In the order in which they were sent, none twice and none missing.
            let mut want = vec![];
            let store = self.h.as_ref().unwrap().service.store();
            for id in &self.sent {
                let m = store.message(&message_id(id));
                let m = m.unwrap().unwrap();
                let content: Value = serde_json::from_slice(&m.content).unwrap();
                let d = &m.delivery;
                let mine = [d.sender.as_str(), d.recipient.as_str()].contains(&viewer);
                let there = thread.is_none_or(|t| content["thread_id"] == t);
                if mine && there && m.content.len() + 4_096 < self.frame {
                    want.push(id);
                }
            }
            assert_eq!(ids, want, "{viewer} {thread:?} {limit}");
        }

        fn step(&mut self) {
            match self.dice.upto(40) {
                0..=13 => self.send(),
                14..=19 => self.lease(),
                20..=26 => self.report(),
                27..=28 => self.availability(),
                29..=30 => self.ack(),
                31 => self.list(),
                32..=33 => {
                    let _ = self.ask("operator", "swarm.status", &json!({"swarm_id": SWARM}));
                }
                34..=36 => {
                    let ms = self.dice.one(&[200, 60_000, 700_000, 1_800_000, 1_900_000]);
                    self.h().clock.advance(ms);
                    let notes = self.h().tick().unwrap();
                    let _ = writeln!(self.said, "tick {ms} {}", events(&notes));
                }
                37 => {
                    let who = self.dice.one(&["a", "b"]);
                    self.attach(who);
                }
                38 => {
                    let frame = self.dice.one(&[1_048_576, 65_536]);
                    let h = self.h.take().unwrap();
                    self.h = Some(h.restart_with(|c| c.max_frame = frame).unwrap());
                    self.frame = frame;
                    self.attach("a");
                    self.attach("b");
                }
                _ => {
                    let who = self.dice.one(&["a", "b"]);
                    self.ops += 1;
                    let p = json!({"swarm_id": SWARM, "operation_id": format!("d{}", self.ops)});
                    let _ = self.ask(who, "driver.detach", &p);
                    self.attach(who);
                }
            }
        }

        fn run(mut self, steps: usize) -> String {
            for _ in 0..steps {
                self.step();
            }
            self.list();
            plain(&self.said)
        }
    }

    /// The in-memory store reads everything, always. The answers, events and pages are the same.
    #[test]
    fn a_ledger_with_the_index_answers_like_one_that_reads_everything() {
        let walk = |seed: u64| {
            // Each limit is the first to be reached in some of the walks.
            let caps = [
                json!({}),
                json!({"per_sender": 7}),
                json!({"per_recipient": 7}),
                json!({"per_swarm": 20}),
                json!({"per_kernel": 20}),
            ];
            let caps = &caps[usize::try_from(seed).unwrap() % caps.len()];
            let sql = Walk::<SqliteStore>::new(seed, caps).run(250);
            if let Ok(dir) = std::env::var("VERIFIER_OUT") {
                std::fs::write(format!("{dir}/{seed}"), &sql).unwrap();
            }
            let memory = Walk::<MemoryStore>::new(seed, caps).run(250);
            for (n, (a, b)) in sql.lines().zip(memory.lines()).enumerate() {
                let at = a.bytes().zip(b.bytes()).take_while(|(a, b)| a == b).count();
                let (a, b) = (a.get(at..), b.get(at..));
                let short = |t: Option<&str>| t.map(|t| t.chars().take(300).collect::<String>());
                assert_eq!(short(a), short(b), "seed {seed}, line {n}, byte {at}");
            }
            assert_eq!(sql.lines().count(), memory.lines().count());
            sql
        };
        let walk = &walk;
        let all: Vec<String> = std::thread::scope(|scope| {
            let part = |k: u64| move || (0..6).map(|n| walk(n * 4 + k)).collect::<String>();
            let parts: Vec<_> = (1..=4).map(|k| scope.spawn(part(k))).collect();
            parts.into_iter().map(|p| p.join().unwrap()).collect()
        });
        let all = all.concat();
        assert!(all.matches("\"busy\"").count() > 50);
        for s in [
            "handed_off",
            "consumed",
            "expired",
            "failed",
            "uncertain",
            "queued",
        ] {
            let n = all.matches(&format!("\"state\":\"{s}\"")).count();
            assert!(n > 50, "{s}: {n}");
        }
    }

    /// The states of a stored delivery.
    fn stored() -> impl Iterator<Item = DeliveryState> {
        let all = DeliveryState::ALL.into_iter();
        all.filter(|s| *s != DeliveryState::Admitted)
    }

    /// A ledger with deliveries in every state.
    fn full_ledger(seed: u64) -> Walk<SqliteStore> {
        let mut w = Walk::<SqliteStore>::new(seed, &json!({}));
        for _ in 0..2_000 {
            w.step();
            let swarm = SWARM.parse().unwrap();
            let all = w.store().deliveries_in(&swarm, &DeliveryState::ALL);
            let all = all.unwrap();
            let count = |s| all.iter().filter(|d| d.status.state == s).count();
            if stored().all(|s| count(s) > 0)
                && all
                    .iter()
                    .filter(|d| OPEN.contains(&d.status.state))
                    .count()
                    > 9
            {
                return w;
            }
        }
        panic!("no ledger with every state");
    }

    impl Walk<SqliteStore> {
        fn store(&self) -> &SqliteStore {
            self.h.as_ref().unwrap().service.store()
        }

        fn raw(&self) -> rusqlite::Connection {
            let file = self.store().dir().unwrap().join("ledger.sqlite3");
            let db = rusqlite::Connection::open(file).unwrap();
            db.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
                .unwrap();
            db
        }
    }

    const OPEN: [DeliveryState; 3] = [
        DeliveryState::Queued,
        DeliveryState::Dispatching,
        DeliveryState::Uncertain,
    ];

    /// The index only saves time: the reads give the same rows in the same order without it.
    #[test]
    fn the_reads_of_open_deliveries_are_the_same_without_the_index() {
        for seed in [101, 102, 103] {
            let mut w = full_ledger(seed);
            let swarm = SWARM.parse().unwrap();
            let reads = |s: &SqliteStore| -> Vec<Vec<DeliveryRecord>> {
                let mut all = vec![s.deliveries_open(&swarm, &OPEN).unwrap()];
                all.extend(OPEN.map(|o| s.deliveries_open(&swarm, &[o]).unwrap()));
                for at in [NOW, NOW + 3_000_000, NOW + 20_000_000, NOW + 900_000_000] {
                    all.push(s.deliveries_due(WallMs(at)).unwrap());
                }
                all
            };
            let with = reads(w.store());
            // What the timer settles, chosen here from all.
            let all = w.store().deliveries_in(&swarm, &OPEN).unwrap();
            let due = |d: &&DeliveryRecord| {
                let ends = d.status.state != DeliveryState::Uncertain || d.domain.stranded;
                ends && d.expires_at <= WallMs(NOW + 20_000_000)
            };
            let due: Vec<DeliveryRecord> = all.iter().filter(due).cloned().collect();
            assert_eq!(with[6], due);
            assert_eq!(with[0], w.store().deliveries_in(&swarm, &OPEN).unwrap());
            assert!(with[0].len() > 5 && with[7].len() > 3, "{seed}");
            w.h().service.store_mut().look_up(Lookups::Tables);
            assert_eq!(reads(w.store()), with);
            w.h().service.store_mut().look_up(Lookups::Indexed);
            w.raw().execute_batch("DROP INDEX deliveries_open").unwrap();
            assert_eq!(reads(w.store()), with);
        }
    }

    /// One value of one row is broken: the read of the open ones notices it exactly when the
    /// read of all does, unless the row is readably settled. A read that is served gives the
    /// same rows.
    #[test]
    fn only_damage_of_what_is_readably_settled_is_passed_over() {
        let w = full_ledger(104);
        let swarm = SWARM.parse().unwrap();
        let db = w.raw();
        let mut stmt = db
            .prepare("SELECT name, type FROM pragma_table_info('deliveries')")
            .unwrap();
        let text = |r: &rusqlite::Row<'_>, i| r.get::<_, String>(i);
        let columns = stmt
            .query_map([], |r| Ok((text(r, 0)?, text(r, 1)?)))
            .unwrap();
        let columns: Vec<(String, String)> = columns.map(Result::unwrap).collect();
        let names: Vec<&str> = columns.iter().map(|(name, _)| name.as_str()).collect();
        let names = names.join(", ");
        db.execute_batch(&format!(
            "CREATE TEMP TABLE kept AS SELECT rowid AS id, {names} FROM deliveries"
        ))
        .unwrap();
        let (mut noticed, mut passed) = (0, 0);
        for state in stored() {
            let find = "SELECT rowid FROM deliveries WHERE state = ?1 ORDER BY rowid DESC LIMIT 1";
            let row: i64 = db.query_row(find, [state.as_str()], |r| r.get(0)).unwrap();
            for (column, kind) in &columns {
                let values: &[&str] = if kind == "TEXT" {
                    &["'!'", "''", "'queued'", "'EXPIRED'", "NULL"]
                } else {
                    &["-1", "7", "9007199254740993", "NULL"]
                };
                if ["swarm", "admission_order"].contains(&column.as_str()) {
                    continue;
                }
                for value in values {
                    db.execute_batch("SAVEPOINT s").unwrap();
                    let sql =
                        format!("UPDATE deliveries SET {column} = {value} WHERE rowid = {row}");
                    if db.execute(&sql, []).is_err() {
                        db.execute_batch("ROLLBACK TO s; RELEASE s").unwrap();
                        continue;
                    }
                    db.execute_batch("RELEASE s").unwrap();
                    let settled: bool = db
                        .query_row(
                            "SELECT terminal_at IS NOT NULL
                            AND state IN ('handed_off', 'consumed', 'expired', 'failed')
                         FROM deliveries WHERE rowid = ?1",
                            [row],
                            |r| r.get(0),
                        )
                        .unwrap();
                    let store = w.store();
                    let all = store.deliveries_in(&swarm, &OPEN);
                    let open = store.deliveries_open(&swarm, &OPEN);
                    let what = format!("{state:?} {column} = {value}: {all:?}");
                    if settled {
                        passed += usize::from(all.is_err());
                        assert!(open.is_ok(), "{what}");
                    } else {
                        noticed += usize::from(all.is_err());
                        assert_eq!(open.is_err(), all.is_err(), "{what}");
                    }
                    if let (Ok(open), Ok(all)) = (open, all) {
                        assert_eq!(open, all, "{what}");
                    }
                    store.take_damage();
                    db.execute_batch(&format!(
                        "DELETE FROM deliveries WHERE rowid = {row};
                         INSERT INTO deliveries (rowid, {names}) SELECT * FROM kept WHERE id = {row}"
                    )).unwrap();
                }
            }
        }
        assert!(noticed > 50 && passed > 50, "{noticed} {passed}");
    }

    /// The end of a session reads all deliveries: it finds what the reads before passed over,
    /// and marks the Swarm. The session ends all the same.
    #[test]
    fn the_end_of_a_session_notices_damage_of_a_settled_delivery() {
        for damaged in [false, true] {
            let mut w = full_ledger(105);
            if damaged {
                let sql = "UPDATE deliveries SET sender = '!'
                    WHERE state IN ('expired', 'failed')";
                assert!(w.raw().execute(sql, []).unwrap() > 0);
            }
            w.h().tick().unwrap();
            let status = json!({"swarm_id": SWARM});
            w.ask("operator", "swarm.status", &status).unwrap();
            // Neither an acknowledgement nor a member that comes back reads what is settled.
            let bob = w.session("bob").unwrap();
            w.sent.reverse();
            let to_bob = |m: &&Value| {
                let found = w.store().message(&message_id(m)).unwrap().unwrap();
                found.delivery.recipient.as_str() == "bob"
                    && OPEN.contains(&found.delivery.status.state)
            };
            let id = w.sent.iter().find(to_bob).unwrap().clone();
            let r = w.as_who(&bob, "message.ack", &json!({"message_ids": [id]}));
            assert_eq!(r.unwrap()["results"][0]["result"], "consumed");
            for (n, state) in ["unavailable", "available"].iter().enumerate() {
                let mut p = json!({"swarm_id": SWARM, "report_id": format!("last{n}"),
                    "session": {"session_id": sess("bob"), "epoch": 1}, "state": state});
                if n == 0 {
                    p["reason"] = json!("usage_limit");
                }
                w.ask("a", "driver.availability", &p).unwrap();
                w.h().tick().unwrap();
            }
            let p = json!({"swarm_id": SWARM, "session": {"session_id": sess("bob"), "epoch": 1},
                "reason": "exited", "operation_id": "end"});
            let r = w.ask("a", "session.end", &p);
            assert_eq!(r.unwrap()["ended"], true);
            assert_eq!(w.ask("operator", "swarm.status", &status).is_err(), damaged);
        }
    }

    /// A kernel starts only with the index that its migrations make: another condition would
    /// leave open rows out.
    #[test]
    fn a_start_refuses_a_ledger_with_another_index() {
        let make = "CREATE INDEX deliveries_open ON deliveries (swarm, admission_order)";
        for other in [
            String::new(),
            make.to_owned(),
            format!("{make} WHERE state IN ('queued', 'dispatching')"),
        ] {
            let mut w = Walk::<SqliteStore>::new(1, &json!({}));
            let h = w.h.take().unwrap().restart().unwrap();
            w.h = Some(h);
            let sql = format!("DROP INDEX deliveries_open; {other}");
            w.raw().execute_batch(&sql).unwrap();
            assert!(w.h.take().unwrap().restart().is_err(), "{other}");
        }
    }

    /// Retention deletes no settled delivery that a read of it would refuse, and nothing else
    /// of its Swarm then. It marks no Swarm for a sound row, and another Swarm goes on.
    #[test]
    fn retention_reads_a_delivery_like_everybody_else() {
        const TABLES: [&str; 3] = ["idempotency", "deliveries", "messages"];
        let mut w = full_ledger(106);
        let swarm: SwarmId = SWARM.parse().unwrap();
        let db = w.raw();
        let settled = ["handed_off", "consumed", "expired", "failed"];
        let rows = settled.map(|state| -> i64 {
            let find = "SELECT rowid FROM deliveries WHERE state = ?1 ORDER BY rowid DESC LIMIT 1";
            db.query_row(find, [state], |r| r.get(0)).unwrap()
        });
        let columns = |table: &str| -> Vec<(String, String)> {
            let sql = format!("SELECT name, type FROM pragma_table_info('{table}')");
            let mut stmt = db.prepare(&sql).unwrap();
            let all = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            all.map(Result::unwrap).collect()
        };
        let names = |table: &str| -> String {
            let all: Vec<String> = columns(table).into_iter().map(|(name, _)| name).collect();
            all.join(", ")
        };
        // Four settled deliveries stay, and one more in the other Swarm.
        let [a, b, c, d] = rows;
        db.execute_batch(&format!(
            "DELETE FROM deliveries WHERE rowid NOT IN ({a}, {b}, {c}, {d});
             DELETE FROM messages WHERE (swarm, node, seq) NOT IN
                 (SELECT swarm, node, seq FROM deliveries);
             DELETE FROM idempotency WHERE delivery_id NOT IN
                 (SELECT delivery_id FROM deliveries)"
        ))
        .unwrap();
        for table in ["messages", "deliveries"] {
            let names = names(table);
            let other = names
                .replacen("swarm", &format!("'{OTHER}'"), 1)
                .replace("delivery_id", "'dlv_0123456789ABCDEFGHJKMNPQRS'")
                .replace("admission_order", "admission_order + 100000");
            let from = format!(
                "(SELECT * FROM {table} WHERE seq = (SELECT seq FROM deliveries WHERE rowid = {a}))"
            );
            let sql = format!("INSERT INTO {table} ({names}) SELECT {other} FROM {from}");
            assert_eq!(db.execute(&sql, []), Ok(1), "{sql}");
        }
        for table in TABLES {
            db.execute_batch(&format!(
                "CREATE TEMP TABLE kept_{table} AS SELECT rowid AS id, * FROM {table}"
            ))
            .unwrap();
        }
        let count = |table: &str, swarm: &str| -> i64 {
            let sql = format!("SELECT count(*) FROM {table} WHERE swarm = ?1");
            db.query_row(&sql, [swarm], |r| r.get(0)).unwrap()
        };
        let (mut kept, mut gone) = (0, 0);
        for (column, kind) in columns("deliveries") {
            let values: &[&str] = if kind == "TEXT" {
                &[
                    "'!'",
                    "''",
                    "'EXPIRED'",
                    "NULL",
                    "CAST(x'61FF' AS TEXT)",
                    "lower(delivery_id)",
                ]
            } else {
                &["-1", "0", "1", "7", "9007199254740993", "NULL"]
            };
            // Without its message, or without an end, it is not found.
            if ["swarm", "node", "seq"].contains(&column.as_str()) {
                continue;
            }
            for (value, row) in values.iter().flat_map(|v| rows.map(|r| (v, r))) {
                let sql = format!("UPDATE deliveries SET {column} = {value} WHERE rowid = {row}");
                if db.execute(&sql, []).is_ok() {
                    let what = format!("{sql}: {:?}", count("deliveries", SWARM));
                    let refused = w
                        .store()
                        .deliveries_in(&swarm, &DeliveryState::ALL)
                        .is_err();
                    w.store().take_damage();
                    let late = WallMs(9_000_000_000_000_000);
                    let store = w.h.as_mut().unwrap().service.store_mut();
                    let report = store.prune(late, late, 1_000, WallMs(NOW)).unwrap();
                    let marked = !w.store().take_damage().is_empty();
                    assert_eq!(count("deliveries", OTHER), 0, "{what}");
                    if refused {
                        // It stays, also when its end is too far away to be reached.
                        let there = "SELECT count(*) FROM deliveries AS d JOIN messages AS m
                            USING (swarm, node, seq) WHERE d.rowid = ?1";
                        assert_eq!(db.query_row(there, [row], |r| r.get(0)), Ok(1), "{what}");
                        assert!(marked || column == "terminal_at", "{what}");
                    }
                    if marked {
                        kept += 1;
                        assert_eq!(report.messages, 1, "{what}");
                        assert_eq!(TABLES.map(|t| count(t, SWARM)), [4; 3], "{what}");
                        assert!(refused || column == "state", "{what}: a sound row");
                    } else {
                        gone += 1;
                    }
                }
                for table in TABLES {
                    let names = names(table);
                    db.execute_batch(&format!(
                        "DELETE FROM {table};
                         INSERT INTO {table} (rowid, {names}) SELECT id, {names} FROM kept_{table}"
                    ))
                    .unwrap();
                }
            }
        }
        assert!(kept > 100 && gone > 50, "{kept} {gone}");
    }
}
