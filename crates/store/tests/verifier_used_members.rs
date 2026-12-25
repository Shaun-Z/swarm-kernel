//! MEMBER-ID (verifier): the record of used member IDs (SPEC §14.3, §15.11). An ID that a
//! Swarm has used names the same member for good, so the record has to survive an upgrade, a
//! failed write and damage, and a damaged one gives no ID away. SQLite only, no Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, NoFaults, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const V18: &str = include_str!("fixtures/ledger-v18-second-holder.sql");
    const TWO: &str = include_str!("fixtures/ledger-v18-two-launches.sql");
    const KID1: &str = "swarm_id = 'swarm_0123456789ABCDEFGHJKMNPQRS' AND member_id = 'kid'";

    /// The error code and reason of a refused request.
    type Refused = (String, String);

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn no(code: &str, reason: &str) -> Result<Value, Refused> {
        Err((code.to_owned(), reason.to_owned()))
    }

    fn lead(swarm: &str) -> Value {
        let n = usize::from(swarm == OTHER);
        json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"), "epoch": 1})
    }

    struct World {
        h: Harness<SqliteStore>,
        n: u32,
    }

    impl World {
        /// The ledger of schema 18 with `change`, before any kernel of today has opened it.
        fn old(change: &str) -> Self {
            Self::of(V18, change)
        }

        /// The ledger `written` of schema 18 with `change`.
        fn of(written: &str, change: &str) -> Self {
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 1, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "boss", "grants": []}],
                    "members": [{"member_id": "lead", "role_id": "boss", "provider": "p"}],
                    "concurrency": {"per_provider": {"p": 1}, "expiry_minutes": 600}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "a": {"kind": "driver", "id": A, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["lifecycle"]}},
                "passphrases": ["operator"]});
            let w = Self {
                h: authority_harness::<SqliteStore>(&f).unwrap(),
                n: 0,
            };
            let db = w.db();
            db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            for kind in ["trigger", "table"] {
                let of = format!(
                    "SELECT 'DROP {kind} \"' || name || '\"' FROM sqlite_schema
                     WHERE type = '{kind}' AND name NOT LIKE 'sqlite%'"
                );
                for sql in w.rows(&of) {
                    db.execute_batch(&sql).unwrap();
                }
            }
            db.execute_batch(&format!(
                "BEGIN; {written} PRAGMA user_version = 18; COMMIT;
                 PRAGMA ignore_check_constraints = ON; {change}"
            ))
            .unwrap_or_else(|e| panic!("{change}: {e}"));
            w
        }

        /// The same after its upgrade and start, with the driver there.
        fn new(change: &str) -> Self {
            Self::old(change).restart()
        }

        fn restart(self) -> Self {
            let h = self.h.restart().unwrap();
            let mut w = Self { h, n: self.n };
            let there = w.rows("SELECT swarm_id FROM swarms");
            for swarm in [SWARM, OTHER] {
                if there.contains(&swarm.to_owned()) && w.served(swarm) {
                    let p = json!({"swarm_id": swarm, "worker_generation": 1,
                        "binding_kinds": ["paseo"], "operation_id": w.op()});
                    w.done("a", "driver.attach", &p);
                }
            }
            w
        }

        fn served(&self, swarm: &str) -> bool {
            self.h.service.is_served(&swarm.parse().unwrap())
        }

        fn dir(&self) -> PathBuf {
            self.h.service.store().dir().unwrap().to_owned()
        }

        /// Opens the ledger as `serve` does and closes it again.
        fn opened(&self) -> Result<(), String> {
            SqliteStore::open_to_serve(&self.dir(), Arc::new(NoFaults))
                .map(drop)
                .map_err(|e| e.to_string())
        }

        fn db(&self) -> Connection {
            let db = Connection::open(self.dir().join("ledger.sqlite3")).unwrap();
            db.pragma_update(None, "synchronous", "OFF").unwrap();
            db
        }

        /// Changes exactly one row, whatever the tables say of its values.
        fn one(&self, sql: &str) {
            let db = self.db();
            let off = "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF";
            db.execute_batch(off).unwrap();
            assert_eq!(db.execute(sql, []).unwrap(), 1, "{sql}");
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = self.db();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(|r| r.unwrap_or_else(|e| panic!("{sql}: {e}")))
                .collect()
        }

        /// The used IDs of `swarm` in the record.
        fn used(&self, swarm: &str) -> Vec<String> {
            self.rows(&format!(
                "SELECT member_id FROM used_members WHERE swarm_id = '{swarm}' ORDER BY 1"
            ))
        }

        /// Every row of every table as text, but not the audit log and the grants.
        fn dump(&self) -> Vec<String> {
            let names = self.rows(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%'
                 AND name NOT IN ('audit', 'grants', 'approval_grants', 'operator_grants')",
            );
            let mut out = Vec::new();
            for t in names {
                let columns = self.rows(&format!(
                    "SELECT 'quote(\"' || name || '\")' FROM pragma_table_info('{t}')"
                ));
                let columns = columns.join(" || ' ' || ");
                out.extend(self.rows(&format!("SELECT '{t} ' || {columns} FROM \"{t}\"")));
            }
            out
        }

        // -------------------------------------------------------------- requests

        fn op(&mut self) -> String {
            self.n = self.n.wrapping_add(1);
            format!("op-{}", self.n)
        }

        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, Refused> {
            let on = ConnectionId(if who == "a" { 1 } else { 2 });
            let c = self.h.caller(who).unwrap().on(on);
            let r = self.h.call_at(&c, "0.4".parse().unwrap(), method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            Err((
                e["code"].as_str().unwrap_or_default().to_owned(),
                e["data"]["reason"].as_str().unwrap_or_default().to_owned(),
            ))
        }

        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            let r = self.call(who, method, p);
            r.unwrap_or_else(|e| panic!("{method} {p}: {e:?}"))
        }

        /// A request that the operator has approved.
        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, Refused> {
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

        /// The provider `q` is not in the spawn policy.
        fn ask(&mut self, swarm: &str, name: &str, provider: &str) -> Value {
            let op = self.op();
            json!({"swarm_id": swarm, "operation_id": op, "parent": lead(swarm),
                "member_id": name, "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": op, "provider": provider})
        }

        fn spawn(&mut self, swarm: &str, name: &str) -> Result<Value, Refused> {
            let p = self.ask(swarm, name, "p");
            self.call("a", "member.spawn", &p)
        }

        /// Nobody gets the name, and the refusal changes nothing.
        fn is_taken(&mut self, swarm: &str, name: &str) {
            let before = self.dump();
            assert_eq!(
                self.spawn(swarm, name),
                no("conflict", "member_exists"),
                "{name}"
            );
            assert!(
                self.dump() == before,
                "{name}: a refused spawn changed something"
            );
        }

        /// The policy with `change`.
        fn commit(
            &mut self,
            swarm: &str,
            change: impl FnOnce(&mut Value),
        ) -> Result<Value, Refused> {
            self.planned(swarm, change, &json!([]))
        }

        /// The same with a plan.
        fn planned(
            &mut self,
            swarm: &str,
            change: impl FnOnce(&mut Value),
            plan: &Value,
        ) -> Result<Value, Refused> {
            let now = self.done("operator", "policy.get", &json!({"swarm_id": swarm}));
            let mut policy = now["policy"].clone();
            change(&mut policy);
            let p = json!({"swarm_id": swarm, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy, "operation_id": self.op(), "plan": plan});
            self.gated("policy.commit", &p)
        }

        /// The open session of `name` in `SWARM`.
        fn session(&self, name: &str) -> Value {
            let sql = |what: &str| {
                format!(
                    "SELECT {what} FROM sessions WHERE swarm_id = '{SWARM}' AND member = '{name}'
                     AND ended_at IS NULL AND replaced_at IS NULL"
                )
            };
            let epoch: u64 = self.rows(&sql("CAST(epoch AS TEXT)"))[0].parse().unwrap();
            json!({"session_id": self.rows(&sql("session_id"))[0], "epoch": epoch})
        }

        /// The driver does what it is asked to: it archives, and it binds each `create` and
        /// `reset`.
        fn work(&mut self) {
            loop {
                let r = self.done("a", "driver.intents", &json!({"swarm_id": SWARM}));
                let all = r["intents"].as_array().unwrap().clone();
                if all.is_empty() {
                    return;
                }
                for i in all {
                    if i["kind"] == "archive" {
                        let p = json!({"intent_id": i["intent_id"],
                            "lease_epoch": i["lease_epoch"], "outcome": {"kind": "done"}});
                        self.done("a", "driver.intent_report", &p);
                    } else {
                        let op = self.op();
                        let p = json!({"swarm_id": SWARM, "operation_id": op,
                            "member_id": i["member_id"], "intent_id": i["intent_id"],
                            "binding": {"kind": "paseo", "agent_id": format!("agent-{op}")}});
                        self.done("a", "session.bind", &p);
                    }
                }
            }
        }

        /// `member.reset` of `name`: the first byte of the launch that it takes. The driver
        /// binds the new session.
        fn reset(&mut self, name: &str) -> Result<String, Refused> {
            let p = json!({"swarm_id": SWARM, "member_id": name, "operation_id": self.op(),
                "expected_session": self.session(name), "replay_key": self.op()});
            let r = self.call("operator", "member.reset", &p)?;
            let id = r["intent_id"].as_str().unwrap();
            let sql = format!("SELECT hex(launch_digest) FROM intents WHERE intent_id = '{id}'");
            let launch = self.rows(&sql).remove(0);
            assert_eq!(launch, launch[..2].repeat(32));
            self.work();
            assert_ne!(self.session(name), p["expected_session"], "{name}");
            Ok(launch[..2].to_owned())
        }

        /// The operator plans `action` with the launch `byte` for the member `name`.
        fn launch(&mut self, name: &str, action: &str, byte: &str, change: fn(&mut Value)) {
            let mut entry = json!({"action": action, "member_id": name, "replay_key": self.op(),
                "launch_digest": digest(byte), "prompt_digest": digest("cc")});
            if action == "reset" {
                entry["expected_session"] = self.session(name);
            }
            self.planned(SWARM, change, &json!([entry])).unwrap();
            self.work();
        }

        /// The operator archives the session of `name`.
        fn archive(&mut self, name: &str, change: fn(&mut Value)) {
            let entry = json!({"action": "archive", "member_id": name, "replay_key": self.op(),
                "expected_session": self.session(name)});
            self.planned(SWARM, change, &json!([entry])).unwrap();
            self.work();
        }

        /// So long that the retention removes every intent that is over.
        fn long_after(&mut self) {
            for _ in 0..3 {
                self.h.clock.advance(31 * 24 * 60 * 60_000);
                self.h.tick().unwrap();
            }
            let over = "SELECT intent_id FROM intents WHERE state IN ('done', 'cancelled')";
            assert_eq!(self.rows(over), [""; 0], "not pruned");
        }

        fn send_to(&mut self, to: &str) {
            let key = self.op();
            let p = json!({"swarm_id": SWARM, "from": lead(SWARM), "to": to, "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": key});
            self.done("a", "message.send", &p);
        }

        fn name(&mut self, swarm: &str, name: &str) -> Result<Value, Refused> {
            self.commit(swarm, |p| named(p, name))
        }

        fn propose(&mut self, swarm: &str, name: &str) -> Value {
            let r = self.commit(swarm, |p| {
                p["spawn_policy"]["out_of_policy"] = json!("propose");
            });
            r.unwrap();
            let p = self.ask(swarm, name, "q");
            let r = self.done("a", "member.spawn", &p);
            assert_eq!(r["outcome"], "pending", "{r}");
            json!({"swarm_id": swarm, "proposal_id": r["proposal"]["proposal_id"],
                "proposal_digest": r["proposal"]["proposal_digest"]})
        }

        fn approve(&mut self, proposal: &Value) -> Result<Value, Refused> {
            let mut p = proposal.clone();
            p["operation_id"] = json!(self.op());
            self.gated("member.approve", &p)
        }

        fn end(&mut self, name: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "one", "actor": lead(SWARM),
                "target_member_id": name, "operation_id": self.op()});
            self.done("a", "member.terminate", &p);
        }
    }

    fn named(policy: &mut Value, name: &str) {
        let member = json!({"member_id": name, "role_id": "boss", "provider": "p"});
        policy["members"].as_array_mut().unwrap().push(member);
    }

    // ------------------------------------------------------------ the upgrade

    /// An older kernel gave a name to a second holder. Its ledger is sound after the upgrade:
    /// both holders are there, the later one works and can be ended, and nobody gets the name a
    /// third time but by the operator.
    #[test]
    fn a_second_holder_of_an_older_kernel_is_sound() {
        let mut w = World::old("");
        let holders = "SELECT quote(swarm_id) || quote(member_id) || quote(generation) ||
             quote(parent_member_id) || quote(state) || quote(admitted_at) || quote(terminated_at)
             || quote(terminated_reason) FROM lineage ORDER BY 1";
        let sessions = "SELECT quote(session_id) || quote(member) || quote(epoch) ||
             quote(ended_at) || quote(end_reason) FROM sessions ORDER BY 1";
        let before = (w.rows(holders), w.rows(sessions));
        assert_eq!(before.0.len(), 4);
        w = w.restart();
        assert!(w.served(SWARM) && w.served(OTHER));
        assert_eq!((w.rows(holders), w.rows(sessions)), before);
        assert_eq!(w.used(SWARM), ["bob", "kid", "late", "lead"]);
        assert_eq!(w.used(OTHER), ["bob", "lead"]);
        for name in ["kid", "late"] {
            w.is_taken(SWARM, name);
        }
        // Another Swarm has never had the name.
        assert_eq!(w.spawn(OTHER, "kid").unwrap()["outcome"], "admitted");
        // The second holders work: one binds, and only the current session of the other sends.
        let r = w.done("a", "driver.intents", &json!({"swarm_id": SWARM}));
        let all = r["intents"].as_array().unwrap();
        let of = |i: &&Value| i["kind"] == "create" && i["member_id"] == "late";
        let create = all.iter().find(of).unwrap()["intent_id"].clone();
        let p = json!({"swarm_id": SWARM, "operation_id": w.op(), "member_id": "late",
            "intent_id": create, "binding": {"kind": "paseo", "agent_id": "agent-late"}});
        w.done("a", "session.bind", &p);
        for (n, sends) in [(1, false), (2, true)] {
            let sql =
                format!("SELECT session_id FROM sessions WHERE member = 'kid' AND epoch = {n}");
            let from = json!({"session_id": w.rows(&sql)[0], "epoch": n});
            let p = json!({"swarm_id": SWARM, "from": from, "to": "lead", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": format!("k{n}")});
            assert_eq!(w.call("a", "message.send", &p).is_ok(), sends, "epoch {n}");
        }
        for name in ["kid", "late"] {
            w.end(name);
            w.is_taken(SWARM, name);
        }
        w = w.restart();
        assert!(w.served(SWARM) && w.served(OTHER));
        for name in ["kid", "late"] {
            w.is_taken(SWARM, name);
            w.name(SWARM, name).unwrap();
            w.is_taken(SWARM, name);
        }
    }

    /// A row of `table` copied from one that is over, with other values in some columns.
    fn copied(table: &str, from: &str, with: &[(&str, &str)]) -> String {
        let w = World::old("");
        let names = w.rows(&format!("SELECT name FROM pragma_table_info('{table}')"));
        let all: Vec<&str> = names
            .iter()
            .map(|n| {
                with.iter()
                    .find(|(c, _)| c == n)
                    .map_or(n.as_str(), |w| w.1)
            })
            .collect();
        let sql = format!(
            "INSERT INTO {table} SELECT {} FROM {table} WHERE {from};",
            all.join(", ")
        );
        w.one(&sql);
        sql
    }

    /// The rows in which only one place names `solo`, and nobody of them is a member.
    fn alone() -> Vec<(&'static str, String)> {
        let first = format!("{KID1} AND generation = 1");
        let over = "sender = 'kid' AND state = 'expired'";
        let mail = |with: &[(&str, &str)]| {
            let mut all = vec![
                ("delivery_id", "'dlv_7123456789ABCDEFGHJKMNPQRS'"),
                ("seq", "77"),
                ("admission_order", "77"),
            ];
            all.extend(with);
            let of = "delivery_id = (SELECT delivery_id FROM deliveries WHERE sender = 'kid'
                AND state = 'expired')";
            copied("messages", of, &all[..2])
                + &copied("deliveries", over, &all)
                + "UPDATE seqs SET last = 77; UPDATE counters SET value = 77 WHERE name = 'admission_order';"
        };
        let lane = |recipient: &str, sender: &str| {
            format!(
                "INSERT OR REPLACE INTO counters VALUES ('lease_order', 1);
                 INSERT INTO lanes VALUES ('{SWARM}', '{recipient}', '{sender}', 1);"
            )
        };
        vec![
            (
                "lineage",
                copied("lineage", &first, &[("member_id", "'solo'")]),
            ),
            (
                "lineage parent",
                copied(
                    "lineage",
                    &first,
                    &[("member_id", "'solo2'"), ("parent_member_id", "'solo'")],
                ),
            ),
            (
                "proposal parent",
                copied(
                    "proposals",
                    "member_id = 'gone'",
                    &[
                        ("proposal_id", "'prop_7123456789ABCDEFGHJKMNPQRS'"),
                        ("parent_member_id", "'solo'"),
                    ],
                ),
            ),
            (
                "spawn_history",
                format!("INSERT INTO spawn_history VALUES ('{SWARM}', 'solo', {NOW});"),
            ),
            (
                "intents",
                copied(
                    "intents",
                    "kind = 'create' AND member_id = 'kid' AND generation = 1",
                    &[
                        ("intent_id", "'int_7123456789ABCDEFGHJKMNPQRS'"),
                        ("seq", "77"),
                        ("member_id", "'solo'"),
                        ("replay_key", "'solo'"),
                    ],
                ),
            ),
            (
                "sessions",
                copied(
                    "sessions",
                    "member = 'kid' AND epoch = 1",
                    &[
                        ("session_id", "'sess_7123456789ABCDEFGHJKMNPQRS'"),
                        ("member", "'solo'"),
                    ],
                ),
            ),
            ("sender", mail(&[("sender", "'solo'")])),
            ("recipient", mail(&[("recipient", "'solo'")])),
            ("lane sender", lane("bob", "solo")),
            ("lane recipient", lane("solo", "bob")),
        ]
    }

    /// Each place that can still name a member is enough for the upgrade, also a record of a
    /// spawn that the upgrade deletes. A name that was only proposed is free.
    #[test]
    fn each_place_alone_tells_the_upgrade_of_a_member() {
        for (place, change) in alone() {
            let mut w = World::new(&change);
            assert!(w.served(SWARM) && w.served(OTHER), "{place}");
            let used = w.used(SWARM);
            assert!(used.contains(&"solo".to_owned()), "{place}: {used:?}");
            assert_eq!(
                used.len(),
                if place == "lineage parent" { 6 } else { 5 },
                "{place}: {used:?}"
            );
            assert_eq!(w.used(OTHER), ["bob", "lead"], "{place}");
            w.is_taken(SWARM, "solo");
            // This one was only proposed.
            w.spawn(SWARM, "gone").unwrap();
            w.spawn(OTHER, "solo").unwrap();
            w.name(SWARM, "solo").unwrap();
        }
    }

    /// The columns that name somebody else in a row where something still waits.
    fn waiting() -> [(&'static str, &'static str, String); 5] {
        let open = "state = 'queued' AND sender = 'lead'";
        [
            (
                "deliveries",
                "sender",
                format!("UPDATE deliveries SET sender = $ WHERE {open}"),
            ),
            (
                "deliveries",
                "recipient",
                format!("UPDATE deliveries SET recipient = $ WHERE {open}"),
            ),
            (
                "lineage",
                "parent_member_id",
                format!("UPDATE lineage SET parent_member_id = $ WHERE {KID1} AND generation = 2"),
            ),
            (
                "lineage",
                "parent_member_id",
                "UPDATE lineage SET parent_member_id = $ WHERE member_id = 'late'
                     AND state = 'admitted'"
                    .to_owned(),
            ),
            (
                "proposals",
                "parent_member_id",
                "UPDATE proposals SET parent_member_id = $ WHERE state = 'pending'".to_owned(),
            ),
        ]
    }

    /// The upgrade could not collect a name that it cannot read, and after its repair that name
    /// would look like one that nobody ever had. So a ledger where something waits for such a
    /// name is not upgraded: nothing changes, the refusal says which row it is, and after the
    /// repair the upgrade goes through.
    #[test]
    fn no_upgrade_beside_an_unreadable_name_in_a_waiting_row() {
        for (table, column, change) in waiting() {
            // A settled word alone does not say that the row is over: it has no time.
            let word = match table {
                "deliveries" => "expired",
                "lineage" => "terminated",
                _ => "rejected",
            };
            for (value, word) in [
                ("''", None),
                ("'a b'", None),
                ("'é'", None),
                ("'-x'", None),
                ("''", Some(word)),
            ] {
                let case = format!("{table}.{column} = {value}, state {word:?}");
                let w = World::old("");
                let of = change.split_once(" WHERE ").unwrap().1;
                let was = &w.rows(&format!("SELECT {column} FROM {table} WHERE {of}"))[0];
                let row = &w.rows(&format!("SELECT rowid || '' FROM {table} WHERE {of}"))[0];
                let state = &w.rows(&format!("SELECT state FROM {table} WHERE {of}"))[0];
                w.one(&change.replace('$', value));
                let set = |word: &str| {
                    w.one(&format!(
                        "UPDATE {table} SET state = '{word}' WHERE rowid = {row}"
                    ));
                };
                if let Some(word) = word {
                    set(word);
                }
                let before = w.dump();
                let e = w.opened().expect_err(&case);
                for part in [table, SWARM, &format!("rowid {row},"), "version 18"] {
                    assert!(e.contains(part), "{case}: {part} is not in {e:?}");
                }
                assert!(w.dump() == before, "{case}: the refusal changed the ledger");
                assert_eq!(
                    w.rows("SELECT user_version || '' FROM pragma_user_version"),
                    ["18"],
                    "{case}"
                );
                w.one(&format!(
                    "UPDATE {table} SET {column} = '{was}' WHERE rowid = {row}"
                ));
                set(state);
                let w = w.restart();
                assert!(w.served(SWARM) && w.served(OTHER), "{case}");
                assert_eq!(w.used(SWARM), ["bob", "kid", "late", "lead"], "{case}");
            }
        }
    }

    /// An unreadable name in a row that is over stops no upgrade. The start after its repair
    /// records it, before the first request.
    #[test]
    fn an_unreadable_name_that_is_over_is_recorded_after_its_repair() {
        for (place, change) in alone() {
            // Nobody repairs a record that the upgrade deletes.
            if place == "spawn_history" || place == "lineage parent" {
                continue;
            }
            for value in ["''", "'a b'"] {
                let case = format!("{place} {value}");
                let (table, column) = match place {
                    "lineage" | "intents" => (place, "member_id"),
                    "proposal parent" => ("proposals", "parent_member_id"),
                    "sessions" => (place, "member"),
                    "sender" | "recipient" => ("deliveries", place),
                    _ => ("lanes", place.split_once(' ').unwrap().1),
                };
                let w = World::old(&change);
                w.one(&format!(
                    "UPDATE {table} SET {column} = {value} WHERE {column} = 'solo'"
                ));
                w.opened().unwrap_or_else(|e| panic!("{case}: {e}"));
                assert_eq!(w.used(SWARM), ["bob", "kid", "late", "lead"], "{case}");
                w.one(&format!(
                    "UPDATE {table} SET {column} = 'solo' WHERE {column} = {value}"
                ));
                let mut w = w.restart();
                assert!(w.served(SWARM), "{case}");
                w.is_taken(SWARM, "solo");
            }
        }
    }

    // ------------------------------------------------------------ every start

    /// A start compares before it records: a name that nobody ever had, in a row where
    /// something waits, marks the Swarm and does not become a used one by that. In a row that
    /// is over it only counts as used.
    #[test]
    fn a_start_compares_before_it_records() {
        for (table, column, change) in waiting() {
            let case = format!("{table}.{column}");
            let w = World::new("");
            assert!(w.served(SWARM), "{case}");
            w.one(&change.replace('$', "'ghost'"));
            for _ in 0..2 {
                w.opened().unwrap();
                assert_eq!(w.used(SWARM), ["bob", "kid", "late", "lead"], "{case}");
            }
            let mut w = w.restart();
            assert!(!w.served(SWARM) && w.served(OTHER), "{case}");
            w.spawn(OTHER, "ghost").unwrap();
        }
        let sql = "UPDATE deliveries SET sender = 'ghost'
             WHERE sender = 'kid' AND state = 'expired'";
        let w = World::new("");
        w.one(sql);
        let mut w = w.restart();
        assert!(w.served(SWARM));
        w.is_taken(SWARM, "ghost");
    }

    /// A lost record comes back with the next start while another row names the member. Where
    /// something waits for that member, the Swarm is marked. A start of a sound ledger writes
    /// nothing.
    #[test]
    fn a_lost_record_comes_back_with_a_start() {
        for (name, served) in [("late", true), ("bob", false), ("kid", false)] {
            let w = World::new("");
            w.opened().unwrap();
            let before = w.dump();
            w.opened().unwrap();
            assert!(w.dump() == before, "a second start changed something");
            w.one(&format!(
                "DELETE FROM used_members WHERE swarm_id = '{SWARM}' AND member_id = '{name}'"
            ));
            let mut w = w.restart();
            assert_eq!(w.served(SWARM), served, "{name}");
            assert!(w.served(OTHER), "{name}");
            if served {
                w.is_taken(SWARM, name);
            } else {
                assert_eq!(w.spawn(SWARM, name), no("corrupt_store", ""), "{name}");
            }
        }
    }

    /// Runs `sql` on the used IDs as damage in the file does it: an index of the table keeps
    /// what it had. `PRAGMA quick_check` does not see that.
    fn behind_the_index(w: &World, sql: &str) {
        let step = |change: &str| {
            let db = w.db();
            db.execute_batch("PRAGMA writable_schema = ON").unwrap();
            let version: i64 = db
                .query_row("PRAGMA schema_version", [], |r| r.get(0))
                .unwrap();
            let next = version.saturating_add(1);
            db.execute_batch(&format!("{change}; PRAGMA schema_version = {next}"))
                .unwrap();
        };
        let of = "FROM sqlite_schema WHERE tbl_name = 'used_members' AND type =";
        let table = w.rows(&format!("SELECT quote(sql) {of} 'table'")).remove(0);
        let indexes = w.rows(&format!(
            "SELECT quote(name) || ', ''used_members'', ' || rootpage || ', ' || quote(sql)
             {of} 'index'"
        ));
        step(&format!(
            "DELETE {of} 'index'; UPDATE sqlite_schema SET sql = 'CREATE TABLE used_members
                 (swarm_id TEXT NOT NULL, member_id TEXT NOT NULL) STRICT'
             WHERE name = 'used_members'"
        ));
        w.one(sql);
        let mut back =
            format!("UPDATE sqlite_schema SET sql = {table} WHERE name = 'used_members'");
        for index in indexes {
            back.push_str(&format!(
                "; INSERT INTO sqlite_schema (type, name, tbl_name, rootpage, sql)
                     VALUES ('index', {index})"
            ));
        }
        step(&back);
        assert_eq!(w.rows("PRAGMA quick_check"), ["ok"], "{sql}");
    }

    /// One changed row, and the index still has the old name: the start finds the name in the
    /// other rows and adds it, or it does not serve the Swarm. Whoever is made afterwards is
    /// recorded.
    #[test]
    fn a_stale_index_hides_no_lost_record() {
        let mut wrong = Vec::new();
        for name in ["late", "kid"] {
            let mut w = World::new("");
            if name == "kid" {
                w.end("kid");
            }
            behind_the_index(
                &w,
                &format!(
                    "UPDATE used_members SET member_id = 'elsewhere'
                     WHERE swarm_id = '{SWARM}' AND member_id = '{name}'"
                ),
            );
            w = w.restart();
            assert!(w.served(OTHER), "{name}");
            if w.served(SWARM) {
                let r = w.spawn(SWARM, name);
                if r != no("conflict", "member_exists") {
                    wrong.push(format!("{name} after a start: {r:?}"));
                }
            }
        }
        let mut w = World::new("");
        w.spawn(SWARM, "new").unwrap();
        behind_the_index(
            &w,
            &format!(
                "UPDATE used_members SET member_id = 'elsewhere'
                 WHERE swarm_id = '{SWARM}' AND member_id = 'new'"
            ),
        );
        w.end("new");
        // The kernel that runs cannot know what the row said.
        if w.spawn(SWARM, "new").is_ok() {
            w.end("new");
            let r = w.spawn(SWARM, "new");
            if r != no("conflict", "member_exists") {
                wrong.push(format!("a member without a record: {r:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    // ------------------------------------------------------------ a damaged record

    const RECORD: &str = "swarm_id = 'swarm_0123456789ABCDEFGHJKMNPQRS' AND member_id = 'kid'";

    /// A record that cannot be read may be the one of any ID. Nobody new gets in, whether the
    /// ID was used or not, and the operator adds nobody. What adds nobody goes on.
    #[test]
    fn nobody_gets_in_beside_an_unreadable_record() {
        let mut wrong = Vec::new();
        for value in ["''", "'a b'", "'é'"] {
            let bad = format!("UPDATE used_members SET member_id = {value} WHERE {RECORD}");
            for how in [
                "used",
                "fresh",
                "approve",
                "name used",
                "name fresh",
                "nobody",
                "start",
            ] {
                let case = format!("{value} {how}");
                let mut w = World::new("");
                w.end("kid");
                let proposal = w.propose(SWARM, "asked");
                w.one(&bad);
                let before = w.dump();
                let r = match how {
                    "used" => w.spawn(SWARM, "kid"),
                    "fresh" => w.spawn(SWARM, "new"),
                    "approve" => w.approve(&proposal),
                    "name used" => w.name(SWARM, "kid"),
                    "name fresh" => w.name(SWARM, "new"),
                    "nobody" => w.commit(SWARM, |p| p["concurrency"]["expiry_minutes"] = json!(5)),
                    _ => no("corrupt_store", ""),
                };
                if how == "nobody" {
                    assert!(r.is_ok(), "{case}: {r:?}");
                } else {
                    if r != no("corrupt_store", "") {
                        wrong.push(format!("{case}: {r:?}"));
                        continue;
                    }
                    assert!(w.dump() == before, "{case}: the refusal changed something");
                    assert_eq!(w.served(SWARM), how == "start", "{case}");
                }
                assert!(w.served(OTHER), "{case}");
                w.spawn(OTHER, "new").unwrap();
                w = w.restart();
                assert!(!w.served(SWARM) && w.served(OTHER), "{case}: after a start");
                w.one(&format!(
                    "UPDATE used_members SET member_id = 'kid' WHERE member_id = {value}"
                ));
                w = w.restart();
                assert!(w.served(SWARM), "{case}: after the repair");
                w.is_taken(SWARM, "kid");
                w.approve(&proposal).unwrap();
                w.name(SWARM, "kid").unwrap();
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A record that names no Swarm may be of every one. The ID that it carries is refused in
    /// each, and no Swarm is marked for that; everybody else goes on. A start refuses the
    /// ledger.
    #[test]
    fn a_record_without_a_swarm_refuses_its_name_everywhere() {
        for value in ["''", "'x'", "'swarm_7123456789ABCDEFGHJKMNPQRS'"] {
            let mut w = World::new("");
            w.end("kid");
            let proposals = [SWARM, OTHER].map(|s| w.propose(s, "asked"));
            w.one(&format!(
                "UPDATE used_members SET swarm_id = {value} WHERE {RECORD}"
            ));
            for swarm in [SWARM, OTHER] {
                let before = w.dump();
                assert_eq!(w.spawn(swarm, "kid"), no("corrupt_store", ""), "{value}");
                assert_eq!(w.name(swarm, "kid"), no("corrupt_store", ""), "{value}");
                assert!(w.dump() == before, "{value}: a refusal changed something");
                assert!(w.served(SWARM) && w.served(OTHER), "{value}");
            }
            for (swarm, proposal) in [SWARM, OTHER].into_iter().zip(&proposals) {
                w.spawn(swarm, "new").unwrap();
                w.name(swarm, "newer").unwrap();
                w.approve(proposal).unwrap();
            }
            assert!(w.opened().is_err(), "{value}");
            w.one(&format!(
                "UPDATE used_members SET swarm_id = '{SWARM}' WHERE swarm_id = {value}"
            ));
            w = w.restart();
            assert!(w.served(SWARM) && w.served(OTHER), "{value}");
            w.is_taken(SWARM, "kid");
            w.spawn(OTHER, "kid").unwrap();
        }
    }

    /// What only one check of the start finds in a row that waits: a deadline that is too far
    /// away, a state that contradicts another column, or an approval that says something else.
    /// The operator gives no used ID beside it, and a start does not serve the Swarm.
    #[test]
    fn a_used_name_waits_for_the_repair_of_every_open_row() {
        const YEAR: u64 = 31_536_000_000;
        let waits = "state NOT IN ('done', 'failed', 'cancelled')";
        let of = |table: &str, set: &str, which: &str| {
            let swarm = if table == "deliveries" {
                "swarm"
            } else {
                "swarm_id"
            };
            format!(
                "UPDATE {table} SET {set} WHERE rowid = (SELECT max(rowid) FROM {table}
                 WHERE {swarm} = '{SWARM}' AND {which})"
            )
        };
        let far = format!("expires_at = expires_at + {YEAR}");
        let mut wrong = Vec::new();
        for damage in [
            of("proposals", &far, "state = 'pending'"),
            of("deliveries", &far, "state = 'queued'"),
            of("deliveries", "terminal_at = 5", "state = 'queued'"),
            of(
                "intents",
                &format!("pin_driver = '{A}', pin_kind = 'paseo'"),
                "kind = 'create' AND state = 'pending'",
            ),
            of("lineage", "provider = 'z'", "member_id = 'asked'"),
            of("lineage", "parent_member_id = 'bob'", "member_id = 'asked'"),
            of(
                "intents",
                "launch_digest = prompt_digest",
                &format!("origin = 'approve' AND {waits}"),
            ),
            of(
                "intents",
                "member_id = 'new'",
                &format!("origin = 'approve' AND {waits}"),
            ),
        ] {
            let mut w = World::new("");
            w.end("kid");
            let first = w.propose(SWARM, "asked");
            w.approve(&first).unwrap();
            w.propose(SWARM, "later");
            w.spawn(SWARM, "new").unwrap();
            w.send_to("bob");
            w.one(&damage);
            let before = w.dump();
            let r = w.name(SWARM, "kid");
            let same = w.dump() == before;
            let marked = !w.served(SWARM);
            assert!(w.served(OTHER), "{damage}");
            w = w.restart();
            assert!(!w.served(SWARM), "{damage}: a start serves it");
            if r != no("corrupt_store", "") || !same || !marked {
                wrong.push(format!(
                    "{damage}: {r:?}, unchanged {same}, marked {marked}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    // ------------------------------------------------------------ one transaction

    /// Wherever the write fails that makes a member, there is neither the member nor its
    /// record, and the same request goes through afterwards.
    #[test]
    fn a_member_and_its_record_are_written_together() {
        let mut failed = 0_usize;
        for how in ["spawn", "approve", "name"] {
            let tables = World::new("").rows(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%'",
            );
            let mut stopped = BTreeSet::new();
            for table in tables {
                for act in ["INSERT", "UPDATE"] {
                    let case = format!("{how}: {act} {table}");
                    let mut w = World::new("");
                    let proposal = w.propose(SWARM, "asked");
                    let name = if how == "approve" { "asked" } else { "new" };
                    let mut p = w.ask(SWARM, name, "p");
                    p["operation_id"] = json!("same");
                    let run = |w: &mut World| match how {
                        "spawn" => w.call("a", "member.spawn", &p),
                        "approve" => w.approve(&proposal),
                        _ => w.name(SWARM, name),
                    };
                    let trigger = format!(
                        "CREATE TRIGGER fails BEFORE {act} ON {table}
                         BEGIN SELECT RAISE(ABORT, 'fails'); END"
                    );
                    w.db().execute_batch(&trigger).unwrap();
                    let before = w.dump();
                    // The approval itself is a row too.
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&mut w)));
                    w.db().execute_batch("DROP TRIGGER fails").unwrap();
                    if !matches!(r, Ok(Ok(_))) {
                        failed = failed.wrapping_add(1);
                        stopped.insert(table.clone());
                        assert!(w.dump() == before, "{case}: half of it was written");
                        assert!(!w.used(SWARM).contains(&name.to_owned()), "{case}");
                        w = w.restart();
                        assert!(w.served(SWARM), "{case}");
                        run(&mut w).unwrap_or_else(|e| panic!("{case}: afterwards {e:?}"));
                    }
                    assert!(
                        w.used(SWARM).contains(&name.to_owned()),
                        "{case}: no record"
                    );
                }
            }
            assert!(stopped.contains("used_members"), "{how}: {stopped:?}");
            assert!(stopped.len() >= 4, "{how}: {stopped:?}");
        }
        assert!(failed > 12, "{failed}");
    }

    // ------------------------------------------------------------ the launch of a member

    /// An older kernel kept a launch for each generation of a member and for its time in the
    /// policy. After the upgrade `member.reset` takes the one of the last bind (SPEC §14.8), at
    /// once and when the retention has removed the intents. When no intent said at the upgrade
    /// which it was, an adopted member has none until the operator plans one.
    #[test]
    fn an_upgrade_keeps_the_launch_of_the_last_bind() {
        let bound = "state = 'done' AND kind IN ('create', 'reset')";
        let last = format!(
            "DELETE FROM intents WHERE {bound} AND seq NOT IN (SELECT max(seq) FROM intents
                 WHERE {bound} GROUP BY swarm_id, member_id)"
        );
        let none = "DELETE FROM intents WHERE state = 'done'".to_owned();
        let mut wrong = Vec::new();
        for (said, change) in [("all", String::new()), ("the last", last), ("none", none)] {
            for late in [false, true] {
                let mut w = World::of(TWO, &change).restart();
                assert!(w.served(SWARM), "{said}");
                if late {
                    w.long_after();
                    w = w.restart();
                    assert!(w.served(SWARM), "{said}, late");
                }
                for (name, launch) in [
                    ("own", "11"),
                    ("plan", "13"),
                    ("twice", "15"),
                    ("back", "17"),
                ] {
                    let known = said != "none" || !["own", "plan"].contains(&name);
                    let want = if known {
                        Ok(launch.to_owned())
                    } else {
                        Err(("conflict".to_owned(), "launch_unknown".to_owned()))
                    };
                    let got = w.reset(name);
                    if got != want {
                        wrong.push(format!("{name}, {said} known, late {late}: {got:?}"));
                        continue;
                    }
                    if !known {
                        w.launch(name, "reset", "18", |_| {});
                    }
                    let launch = if known { launch } else { "18" };
                    assert_eq!(w.reset(name), Ok(launch.to_owned()), "{name} again");
                }
                w.long_after();
                w = w.restart();
                assert!(w.served(SWARM), "{said}, {late}: after the resets");
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A row that cannot be read at the upgrade does not cost a member its launch: whether the
    /// upgrade is refused or marks the Swarm, after the repair `member.reset` takes the launch of
    /// the last bind (SPEC §14.8, §15.11). Every column of every intent that bound a launch and of
    /// every stored launch. A value that a start can read is another matter.
    #[test]
    fn an_upgrade_beside_damage_loses_no_launch() {
        let first = World::of(TWO, "");
        let mut cases = Vec::new();
        for (table, of) in [
            ("intents", "state = 'done' AND kind IN ('create', 'reset')"),
            ("member_launch", "1"),
        ] {
            let columns = first.rows(&format!(
                "SELECT name || ' ' || type FROM pragma_table_info('{table}')"
            ));
            for row in first.rows(&format!(
                "SELECT rowid || ' ' || member_id FROM {table} WHERE {of}"
            )) {
                let (row, name) = row.split_once(' ').unwrap();
                for c in &columns {
                    let (column, kind) = c.split_once(' ').unwrap();
                    let values = match kind {
                        "INTEGER" => ["-1", "9223372036854775807", "NULL"],
                        "BLOB" => ["x''", "x'00'", "NULL"],
                        _ => ["''", "'x y'", "NULL"],
                    };
                    for value in values {
                        cases.push([table, row, name, column, value].map(str::to_owned));
                    }
                }
            }
        }
        // What went wrong in a case, and whether the damage was found at all.
        let one = |[table, row, name, column, value]: &[String; 5]| -> (bool, Option<String>) {
            let mut w = World::of(TWO, "");
            let at = format!("WHERE rowid = {row}");
            let was = &w.rows(&format!("SELECT quote({column}) FROM {table} {at}"))[0];
            let set = |v: &str| format!("UPDATE {table} SET {column} = {v} {at}");
            let db = w.db();
            db.execute_batch("PRAGMA ignore_check_constraints = ON")
                .unwrap();
            // Only what the table takes.
            if was == value || db.execute(&set(value), []).is_err() {
                return (false, None);
            }
            drop(db);
            if w.opened().is_ok() {
                w = w.restart();
                if w.served(SWARM) {
                    return (false, None);
                }
            }
            let db = w.db();
            if db.execute(&set(was), []) != Ok(1) {
                return (true, Some("the damaged row is gone".to_owned()));
            }
            drop(db);
            w = w.restart();
            if !w.served(SWARM) {
                return (true, Some("not served after the repair".to_owned()));
            }
            let want = match name.as_str() {
                "own" => "11",
                "plan" => "13",
                "twice" => "15",
                _ => "17",
            };
            let got = w.reset(name);
            (
                true,
                (got != Ok(want.to_owned())).then(|| format!("{got:?}, not {want}")),
            )
        };
        let next = std::sync::atomic::AtomicUsize::new(0);
        let (found, wrong) = (Mutex::new(0_u32), Mutex::new(Vec::new()));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    while let Some(case) =
                        cases.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    {
                        let (seen, bad) = one(case);
                        let mut found = found.lock().unwrap();
                        *found = found.saturating_add(u32::from(seen));
                        if let Some(bad) = bad {
                            wrong
                                .lock()
                                .unwrap()
                                .push(format!("{}: {bad}", case.join(" ")));
                        }
                    }
                });
            }
        });
        let (found, wrong) = (found.into_inner().unwrap(), wrong.into_inner().unwrap());
        assert!(wrong.is_empty(), "{} of {found}: {wrong:#?}", wrong.len());
        // Damage that nothing finds proves nothing here.
        assert!(found > 100, "{found} of {}", cases.len());
    }

    /// The row of a used ID or a proposal without who asked, and who that is.
    fn asked(row: &str) -> Option<(String, Option<String>)> {
        let at = if row.starts_with("used_members ") {
            // Swarm and name before it, `restored` after it.
            3
        } else if row.starts_with("proposals ") {
            row.split(' ').count().checked_sub(1)?
        } else {
            return None;
        };
        let mut parts: Vec<&str> = row.split(' ').collect();
        let list = parts.get(at).copied()?;
        let list = (list != "NULL").then(|| list.to_owned());
        parts.remove(at);
        Some((parts.join(" "), list))
    }

    impl World {
        /// A start as `serve` does it, without a request.
        fn started(self) -> Self {
            Self {
                h: self.h.restart().unwrap(),
                n: self.n,
            }
        }

        fn all_served(&self) -> bool {
            let all = self.rows("SELECT swarm_id FROM swarms");
            all.iter().all(|s| self.served(s))
        }

        fn sorted(&self) -> Vec<String> {
            let mut rows = self.dump();
            rows.sort();
            rows
        }

        /// Sets one cell, whatever the tables say of its values. The migration may write a table
        /// anew, but its rows keep their order. False if the ledger does not take it.
        fn set(&self, table: &str, row: usize, column: &str, value: &str) -> bool {
            let db = self.db();
            db.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
                .unwrap();
            let sql = format!(
                "UPDATE {table} SET {column} = {value} WHERE rowid =
                    (SELECT rowid FROM {table} ORDER BY rowid LIMIT 1 OFFSET {row})"
            );
            db.execute(&sql, []) == Ok(1)
        }
    }

    /// The launch of the last bind whose row cannot be read is not a launch that is not there:
    /// the older one does not take its place, and after the repair the right one is there
    /// (SPEC §14.8, §15.11).
    #[test]
    fn no_replaced_launch_starts_for_one_that_cannot_be_read() {
        let mut wrong = Vec::new();
        // The rows of the last binds: see `an_upgrade_beside_damage_loses_no_launch`.
        for (row, name, right) in [
            (1, "own", "11"),
            (3, "plan", "13"),
            (5, "twice", "15"),
            (7, "back", "17"),
        ] {
            for (column, value) in [
                ("member_id", "''"),
                ("member_id", "'x y'"),
                ("generation", "-1"),
                ("launch_digest", "x''"),
                ("prompt_digest", "x'00'"),
                ("binding_kind", "''"),
            ] {
                let mut w = World::of(TWO, "");
                let sql = format!(
                    "SELECT quote({column}) FROM member_launch ORDER BY rowid LIMIT 1 OFFSET {row}"
                );
                let was = w.rows(&sql).remove(0);
                assert!(w.set("member_launch", row, column, value));
                let case = format!("{name} {column} {value}");
                w = w.restart();
                if w.served(SWARM) {
                    let got = w.reset(name);
                    if got != Err(("corrupt_store".to_owned(), String::new())) {
                        wrong.push(format!("{case}: {got:?}"));
                        continue;
                    }
                }
                let db = w.db();
                db.execute_batch("PRAGMA ignore_check_constraints = ON")
                    .unwrap();
                let sql =
                    format!("UPDATE member_launch SET {column} = {was} WHERE {column} = {value}");
                assert_eq!(db.execute(&sql, []), Ok(1), "{case}");
                drop(db);
                w = w.restart();
                let got = w.reset(name);
                if got != Ok(right.to_owned()) {
                    wrong.push(format!("{case}, repaired: {got:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Whatever the upgrade deletes or rewrites, a damaged row does not decide it for good: after
    /// the repair and a start the ledger is the one of an upgrade without damage (SPEC §15.11).
    /// Only who asked for a member or a proposal can be lost: beside damage the upgrade proves
    /// less, and nobody can say it later. It is never somebody else, and never more.
    /// Any cell of the tables that say what a Swarm is; `VERIFIER_PART=n/of` chooses the cells.
    #[test]
    fn an_upgrade_beside_damage_is_the_same_after_the_repair() {
        const TABLES: [&str; 10] = [
            "credentials",
            "deliveries",
            "intents",
            "lanes",
            "lineage",
            "member_launch",
            "policies",
            "proposals",
            "sessions",
            "spawn_history",
        ];
        let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/20".into());
        let (n, of) = part.split_once('/').unwrap();
        let (n, of): (usize, usize) = (n.parse().unwrap(), of.parse().unwrap());
        let mut cases = Vec::new();
        for written in [TWO, V18] {
            let w = World::of(written, "");
            for table in TABLES {
                let columns = w.rows(&format!(
                    "SELECT name || ' ' || type FROM pragma_table_info('{table}')"
                ));
                let rows = w.rows(&format!("SELECT quote(count(*)) FROM {table}"));
                for row in 0..rows[0].parse().unwrap() {
                    for c in &columns {
                        let (column, kind) = c.split_once(' ').unwrap();
                        let values: &[&str] = match kind {
                            "INTEGER" => &["-1", "9223372036854775807", "NULL"],
                            "BLOB" => &["x''", "NULL"],
                            // A Swarm that the ledger does not have.
                            _ if column == "swarm_id" => {
                                &["'x y'", "'swarm_7ZZZZZZZZZZZZZZZZZZZZZZZZZ'", "''"]
                            }
                            // Characters after a zero, and bytes that are no text.
                            _ => &[
                                "'x y'",
                                "''",
                                "'a' || char(0)",
                                "CAST(x'61FF' AS TEXT)",
                                "NULL",
                            ],
                        };
                        for value in values {
                            cases.push((written, table, row, column.to_owned(), *value));
                        }
                    }
                }
            }
        }
        let cases: Vec<_> = cases.into_iter().skip(n).step_by(of).collect();
        let sound = [TWO, V18].map(|written| {
            let w = World::of(written, "").started();
            assert!(w.all_served());
            let first = w.sorted();
            // A later start has nothing left to do.
            assert_eq!(w.started().sorted(), first);
            first
        });
        let one = |(written, table, row, column, value): &(&str, &str, usize, String, &str)| {
            let mut w = World::of(written, "");
            let was = w.rows(&format!(
                "SELECT quote({column}) FROM {table} ORDER BY rowid LIMIT 1 OFFSET {row}"
            ));
            if was[0] == *value || !w.set(table, *row, column, value) {
                return (false, None);
            }
            // Started twice, as an operator does who looks at the message again.
            for _ in 0..2 {
                if w.opened().is_ok() {
                    w = w.started();
                    if w.all_served() {
                        return (false, None);
                    }
                }
            }
            if !w.set(table, *row, column, &was[0]) {
                return (true, Some("the damaged row is gone".to_owned()));
            }
            if let Err(e) = w.opened() {
                return (true, Some(e));
            }
            w = w.started();
            if !w.all_served() {
                return (true, Some("not served after the repair".to_owned()));
            }
            let then = &sound[usize::from(*written == V18)];
            let mut now = w.sorted();
            for row in &mut now {
                // Without its list the row is the one of the sound ledger without its list.
                if !then.contains(row)
                    && let Some((unsaid, None)) = asked(row)
                    && let Some(was) = then
                        .iter()
                        .find(|t| asked(t).is_some_and(|(t, list)| t == unsaid && list.is_some()))
                {
                    row.clone_from(was);
                }
            }
            // A `cleanup` whose Swarm could not be read at the upgrade: nobody could say whose it
            // was, so in a registered Swarm it counts as the extension's (schema 21).
            if *table == "intents" && column == "swarm_id" {
                for row in &mut now {
                    let as_sound = row.replacen(" 'placement' ", " 'terminate' ", 1);
                    if row.contains(" 'cleanup' ")
                        && !then.contains(row)
                        && then.contains(&as_sound)
                    {
                        *row = as_sound;
                    }
                }
            }
            now.sort();
            let of = |a: &[String], b: &[String]| -> Vec<String> {
                let not = a.iter().filter(|r| !b.contains(r));
                not.map(|r| r.chars().take(150).collect()).collect()
            };
            let differs = now != *then;
            let why = || format!("lost {:?}, new {:?}", of(then, &now), of(&now, then));
            (true, differs.then(why))
        };
        let next = std::sync::atomic::AtomicUsize::new(0);
        let (found, wrong) = (Mutex::new(0_usize), Mutex::new(Vec::new()));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    while let Some(case) =
                        cases.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    {
                        let (seen, bad) = one(case);
                        let mut found = found.lock().unwrap();
                        *found = found.saturating_add(usize::from(seen));
                        if let Some(bad) = bad {
                            let (written, table, row, column, value) = case;
                            let which = if *written == TWO { "two" } else { "second" };
                            wrong
                                .lock()
                                .unwrap()
                                .push(format!("{which} {table} {row} {column} {value}: {bad}"));
                        }
                    }
                });
            }
        });
        let (found, wrong) = (found.into_inner().unwrap(), wrong.into_inner().unwrap());
        assert!(wrong.is_empty(), "{} of {found}: {wrong:#?}", wrong.len());
        println!("{found} of {} damages were found", cases.len());
        // Damage that nothing finds proves nothing here.
        assert!(found.saturating_mul(3) > cases.len(), "{found}");
    }

    /// Each way to a launch, one after the other: `member.reset` takes the last one, before and
    /// after the retention, and after a start.
    #[test]
    fn a_reset_takes_the_last_launch_however_old_it_is() {
        fn with(p: &mut Value) {
            named(p, "z");
        }
        fn without(p: &mut Value) {
            p["members"]
                .as_array_mut()
                .unwrap()
                .retain(|m| m["member_id"] != "z");
        }
        type Step = (&'static str, fn(&mut World), &'static str);
        let steps: [Step; 6] = [
            (
                "spawned",
                |w| {
                    w.spawn(SWARM, "z").unwrap();
                    w.work();
                },
                "BB",
            ),
            ("adopted", |w| drop(w.commit(SWARM, with).unwrap()), "BB"),
            (
                "a planned reset",
                |w| w.launch("z", "reset", "22", |_| {}),
                "22",
            ),
            (
                "a planned create",
                |w| {
                    w.archive("z", |_| {});
                    w.launch("z", "create", "23", |_| {});
                },
                "23",
            ),
            ("reset", |w| assert_eq!(w.reset("z"), Ok("23".into())), "23"),
            (
                "came back",
                |w| {
                    w.archive("z", without);
                    w.launch("z", "create", "24", with);
                },
                "24",
            ),
        ];
        let mut wrong = Vec::new();
        for n in 1..=steps.len() {
            for late in [false, true] {
                let mut w = World::new("");
                for (_, step, _) in &steps[..n] {
                    step(&mut w);
                }
                let (what, _, launch) = &steps[n.wrapping_sub(1)];
                if late {
                    w.long_after();
                }
                w = w.restart();
                assert!(w.served(SWARM), "{what}, late {late}");
                let got = w.reset("z");
                if got != Ok((*launch).to_owned()) {
                    wrong.push(format!("{what}, late {late}: {got:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
