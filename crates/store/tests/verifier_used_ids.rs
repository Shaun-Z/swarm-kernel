//! H1-GROWTH-2 (verifier, Lead #2278): a used ID is not given away while one of its sources is
//! lost. Every request that asks whose an ID is runs in a sound Swarm and beside each loss, for
//! members in every state. SPEC §14.3 and §15.11 say what may differ. The losses are plain SQL
//! past the store. SQLite only, no Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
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

        fn live(&self, member: &str) -> Row {
            self.row("sessions", &of(member))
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
            let mut c = self.h.caller(who).unwrap().on(on);
            c.extension |= method == "session.open";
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

    /// A request or an intent of each member that has one.
    type Requests = BTreeMap<String, Value>;

    const REQUESTS: [&str; 7] = [
        "spawn",
        "approve",
        "commit",
        "commit+create",
        "open",
        "reset",
        "bind",
    ];
    const COUNTS: [(&str, usize); 5] = [
        ("known", 9),
        ("refused", 138),
        ("sound: goes on", 28),
        ("sound: refused", 29),
        ("the same", 12),
    ];

    /// `alice` and `bob` are configured and work, `carol` never had a session, that of `dora` has
    /// ended, `dave` and `erin` were removed, `erin` without ever having a session. `kid` is
    /// generated and works, `kim` is admitted only, `gone` and `gina` are terminated, `gina`
    /// without ever having a session. `adam` is generated, and the policy adopted it. `fresh`
    /// was never there.
    const NAMES: [&str; 12] = [
        "alice", "carol", "dora", "dave", "erin", "kid", "kim", "gone", "gina", "adam", "fresh",
        "bob",
    ];

    fn change(w: &mut World, edit: impl FnOnce(&mut Value), plan: Value) -> Result<Value, String> {
        let now = w.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
        let mut policy = now["policy"].clone();
        edit(&mut policy);
        let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"], "digest": digest("dd"),
            "policy": policy, "operation_id": w.op(), "plan": plan});
        w.gated("policy.commit", &p)
    }
    fn add(p: &mut Value, name: &str) {
        p["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": name, "role_id": "w", "pool": "p"}));
    }
    fn drop_(p: &mut Value, name: &str) {
        p["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["member_id"] != name);
    }
    fn create(w: &mut World, name: &str) -> Value {
        json!([{"action": "create", "member_id": name, "replay_key": w.op(), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "binding_kind": "paseo"}])
    }
    fn build() -> (World, Requests) {
        let mut w = World::new();
        change(
            &mut w,
            |p| {
                p["spawn_policy"]["out_of_policy"] = json!("propose");
                p["spawn_policy"]["max_generated_members"] = json!(20);
                p["concurrency"]["pools"]["q"] = json!(3);
            },
            json!([]),
        )
        .unwrap();
        let mut props = Requests::new();
        for name in NAMES {
            if !["carol", "dora", "dave", "erin"].contains(&name) {
                continue;
            }
            let op = w.op();
            let parent = json!({"session_id": sess(SWARM, "lead"), "epoch": 1});
            let p = json!({"swarm_id": SWARM, "parent": parent, "member_id": name, "binding_kind": "paseo", "pool": "q", "grants": [],
                "request_digest": digest("aa"), "launch_digest": digest("bb"), "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op});
            let r = w.done("driver", "member.spawn", &p);
            assert_eq!(r["outcome"], "pending", "{r}");
            props.insert(name.to_owned(), json!({"swarm_id": SWARM, "proposal_id": r["proposal"]["proposal_id"], "proposal_digest": r["proposal"]["proposal_digest"]}));
        }
        change(
            &mut w,
            |p| {
                for n in ["carol", "dora", "dave", "erin"] {
                    add(p, n);
                }
            },
            json!([]),
        )
        .unwrap();
        for n in ["dora", "dave"] {
            let i = w.plan(n, "create");
            w.bind(n, &i).unwrap();
        }
        let s = w.session("dora");
        w.end(&s).unwrap();
        let plan = json!([{"action": "archive", "member_id": "dave", "replay_key": w.op(), "expected_session": w.session("dave")}]);
        change(
            &mut w,
            |p| {
                drop_(p, "dave");
                drop_(p, "erin");
            },
            plan,
        )
        .unwrap();
        for n in ["kid", "gone", "adam"] {
            w.spawn_in(SWARM, n).unwrap();
            let i = w.intent(n);
            w.bind(n, &i).unwrap();
        }
        for n in ["kim", "gina"] {
            w.spawn_in(SWARM, n).unwrap();
        }
        for n in ["gone", "gina"] {
            w.remove(n).unwrap();
        }
        change(&mut w, |p| add(p, "adam"), json!([])).unwrap();
        (w, props)
    }

    const LOSS: [&str; 7] = [
        "none",
        "used",
        "policy",
        "policy, digest fits",
        "lineage",
        "live",
        "past",
    ];
    fn lose_one(w: &World, name: &str, loss: &str) -> usize {
        match loss {
            "none" => 1,
            "used" => w.sql(&format!("DELETE FROM used_members WHERE {}", named(name))),
            "lineage" => w.sql(&format!("DELETE FROM lineage WHERE {}", named(name))),
            "live" => w.sql(&format!("DELETE FROM sessions WHERE {}", of(name))),
            "past" => w.sql(&format!("DELETE FROM past_sessions WHERE {}", of(name))),
            _ => {
                let text = w
                    .rows(&format!(
                        "SELECT CAST(policy AS TEXT) FROM policies WHERE swarm_id = '{SWARM}'"
                    ))
                    .remove(0);
                let mut p: Value = serde_json::from_str(&text).unwrap();
                let had = p["members"].as_array().unwrap().len();
                drop_(&mut p, name);
                if p["members"].as_array().unwrap().len() == had {
                    return 0;
                }
                let new = serde_json::to_string(&p).unwrap();
                let hex: String = new.bytes().map(|b| format!("{b:02x}")).collect();
                let digest = if loss == "policy" {
                    String::new()
                } else {
                    format!(
                        ", policy_digest = '{}'",
                        swarm_kernel_core::traits::policy_digest(new.as_bytes())
                    )
                };
                w.sql(&format!(
                    "UPDATE policies SET policy = x'{hex}'{digest} WHERE swarm_id = '{SWARM}'"
                ))
            }
        }
    }
    fn state(w: &World, name: &str) -> Vec<String> {
        let mut out = w.rows(&format!(
            "SELECT 'lineage ' || generation || state || parent_member_id FROM lineage WHERE {}",
            named(name)
        ));
        out.extend(w.rows(&format!(
            "SELECT 'live ' || epoch || substr(driver,1,3) FROM sessions WHERE {}",
            of(name)
        )));
        out.extend(w.rows(&format!("SELECT 'past ' || epoch || coalesce(end_reason,'replaced') FROM past_sessions WHERE {}", of(name))));
        out.extend(w.rows(&format!(
            "SELECT 'used ' || last_epoch || asked_by FROM used_members WHERE {}",
            named(name)
        )));
        out.extend(w.rows(&format!(
            "SELECT 'intent ' || kind || state || coalesce(generation, '-') FROM intents WHERE {}",
            named(name)
        )));
        out.extend(w.rows(&format!("SELECT 'policy' FROM policies p, json_each(CAST(p.policy AS TEXT), '$.members') m WHERE p.swarm_id = '{SWARM}' AND json_extract(m.value, '$.member_id') = '{name}'")));
        out
    }

    /// What may go on beside a loss although it differs from the sound Swarm, and why.
    fn known(name: &str, what: &str, loss: &str) -> bool {
        match (name, loss) {
            // Its record was the only place that had the ID (SPEC §15.11).
            ("erin", "used") => ["approve", "commit", "commit+create"].contains(&what),
            // The policy is another sound one, which never had the member: the text says so.
            ("carol" | "dora", "policy, digest fits") => what == "commit+create",
            // The policy adopted a generated member that still lives. It is that member again.
            ("adam", "policy" | "policy, digest fits") => ["open", "reset"].contains(&what),
            _ => false,
        }
    }

    type Outcome = (Result<Value, String>, String, Vec<String>);

    /// One request about `name`, or `None` when the state of the member has none.
    fn ask(
        w: &mut World,
        name: &str,
        what: &str,
        props: &Requests,
        intents: &Requests,
        session: Option<&Value>,
    ) -> Option<(Result<Value, String>, String)> {
        let (method, mut p) = match what {
            "spawn" => return Some((w.spawn_in(SWARM, name), String::new())),
            "approve" => ("member.approve", props.get(name)?.clone()),
            "commit" | "commit+create" => {
                let plan = if what == "commit" {
                    json!([])
                } else {
                    create(w, name)
                };
                let now = w.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
                let mut policy = now["policy"].clone();
                let members = policy["members"].as_array().unwrap();
                if !members.iter().any(|m| m["member_id"] == name) {
                    add(&mut policy, name);
                } else if what == "commit" {
                    return None;
                }
                (
                    "policy.commit",
                    json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                    "digest": digest("dd"), "policy": policy, "plan": plan}),
                )
            }
            "open" => (
                "session.open",
                json!({"swarm_id": SWARM, "member_id": name,
                "expected_session": session, "credential": {}}),
            ),
            "reset" => {
                let p = json!({"swarm_id": SWARM, "member_id": name, "operation_id": w.op(),
                    "expected_session": session?, "replay_key": w.op()});
                return Some((w.call("operator", "member.reset", &p), String::new()));
            }
            _ => return Some((w.bind(name, intents.get(name)?), String::new())),
        };
        p["operation_id"] = json!(w.op());
        let text = format!("{:?}", w.h.facts_digest(method, &p));
        Some((w.gated(method, &p), text))
    }

    #[test]
    fn no_used_id_is_given_away_beside_one_lost_source() {
        let (w, props) = build();
        let plain = w.kept();
        // For `session.bind`: an open intent of each member that can have one.
        let mut w = World::copy(&plain);
        let mut intents = Requests::new();
        for (n, how) in [
            ("carol", "create"),
            ("dora", "create"),
            ("alice", "reset"),
            ("adam", "reset"),
        ] {
            intents.insert(n.to_owned(), w.plan(n, how));
        }
        let kim = format!(
            "SELECT intent_id FROM intents WHERE {} AND state = 'dispatching'",
            named("kim")
        );
        intents.insert("kim".into(), json!(w.rows(&kim)[0]));
        let p = json!({"swarm_id": SWARM, "member_id": "kid", "operation_id": w.op(),
            "expected_session": w.session("kid"), "replay_key": w.op()});
        w.done("operator", "member.reset", &p);
        intents.insert("kid".into(), w.intent("kid"));
        let asked = w.kept();

        let mut cases = Vec::new();
        for name in NAMES {
            for what in REQUESTS {
                cases.push((name, what));
            }
        }
        let next = AtomicUsize::new(0);
        let (wrong, counts) = (Mutex::new(Vec::new()), Mutex::new(BTreeMap::new()));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    while let Some((name, what)) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let from = if *what == "bind" { &asked } else { &plain };
                        one(from, name, what, &props, &intents, &wrong, &counts);
                    }
                });
            }
        });
        let mut wrong = wrong.into_inner().unwrap();
        wrong.sort();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // So that no case drops out unseen: sound requests that go on, refusals beside a loss,
        // requests that go on as in the sound Swarm, and the known differences.
        let counts = counts.into_inner().unwrap();
        assert_eq!(counts, BTreeMap::from(COUNTS));
    }

    fn one(
        from: &(Prepared, u32),
        name: &str,
        what: &str,
        props: &Requests,
        intents: &Requests,
        wrong: &Mutex<Vec<String>>,
        counts: &Mutex<BTreeMap<&'static str, usize>>,
    ) {
        let count = |k| {
            let mut all = counts.lock().unwrap();
            let n: &mut usize = all.entry(k).or_insert(0);
            *n = n.wrapping_add(1);
        };
        let mut sound: Option<Outcome> = None;
        for loss in LOSS {
            let mut w = World::copy(from);
            let session = w.rows(&format!(
                "SELECT json_object('session_id', session_id, 'epoch', epoch) FROM sessions WHERE {}", of(name)));
            let session = session.first().map(|s| serde_json::from_str(s).unwrap());
            if lose_one(&w, name, loss) == 0 {
                continue;
            }
            let before = state(&w, name);
            let Some((r, text)) = ask(&mut w, name, what, props, intents, session.as_ref()) else {
                return;
            };
            let gained: Vec<String> = (state(&w, name).into_iter())
                .filter(|x| !before.contains(x))
                .collect();
            let now = (r.map(|_| Value::Null), text, gained);
            let say = |why: &str| {
                wrong
                    .lock()
                    .unwrap()
                    .push(format!("{name} {what}, lost {loss}: {why}: {now:?}"))
            };
            let Some(sound) = &sound else {
                count(if now.0.is_ok() {
                    "sound: goes on"
                } else {
                    "sound: refused"
                });
                sound = Some(now);
                continue;
            };
            if now.0.is_err() {
                count("refused");
                // A refusal settles at most a proposal; it gives nothing to anybody.
                if !now.2.is_empty() {
                    say("the refusal wrote something");
                }
            } else if now == *sound {
                count("the same");
            } else if known(name, what, loss) {
                count("known");
            } else {
                say("goes on differently from the sound Swarm");
            }
            if loss == "used" && !known(name, what, loss) {
                if state(&w, name).iter().any(|s| s.starts_with("used")) {
                    say("the lost record is written again");
                }
                // `erin` has no other source, so nothing can say that a record is lost.
                let h = w.h.restart().unwrap();
                if h.service.is_served(&SWARM.parse().unwrap())
                    && !["erin", "fresh"].contains(&name)
                {
                    say("the next start says nothing");
                }
            }
        }
    }
}
