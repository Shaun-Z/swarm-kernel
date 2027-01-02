//! H1-4-VC1-FIX, verifier (Lead #424, #429). One damaged value anywhere in the ledger:
//! what a revocation marks as ended had been refused at requests before it, also for a
//! pull-only session and a generated member; and while another member's session row is
//! damaged, everything that only removes power still works. Without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::OperationId;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{PrincipalRef, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const NOW: u64 = 1_700_000_000_000;
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    /// Owns bob's pull-only session, and no driver.
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    /// Owns dave's session, so that its revocation looks at every credential of the Swarm.
    const IDLE: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const DAVE: &str = "sess_4123456789ABCDEFGHJKMNPQRS";

    /// A second Swarm of every principal, without members.
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    struct World {
        h: H,
        /// The credential of alice, bob, carol and kid.
        agents: Vec<(&'static str, Caller)>,
        /// The ID of bob's pull-only session.
        bob: String,
    }

    fn harness() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM, OTHER], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let member = |m: &str| json!({"member_id": m, "role_id": "r"});
        let members = ["lead", "alice", "bob", "carol", "dave", "erin"].map(member);
        authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "r", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {"codex": 1}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["codex"]}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER]},
                "second": {"kind": "operator", "id": OP2, "scopes": [SWARM, OTHER]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B), "idle": driver(IDLE)},
            "authority": {SWARM: {"origin": "created", "authority": "kernel",
                "native_mode": "off"},
                OTHER: {"origin": "created", "authority": "kernel", "native_mode": "off"}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": CAROL, "member_id": "carol", "driver_id": DRV_B, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_B, "epoch": 1},
                {"session_id": DAVE, "member_id": "dave", "driver_id": IDLE, "epoch": 1}],
            "intents": [{"intent_id": INTENT, "kind": "create", "member_id": "erin",
                "origin": "apply", "replay_key": "rk", "launch_digest": digest("bb"),
                "prompt_digest": digest("cc")}],
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "pool": "codex",
                "depth": 1, "state": "active", "first_epoch": 1, "admitted_at_ms": NOW,
                "grants": [{"capability": "team.message", "scope": "*"}]}]
        }))
        .unwrap()
    }

    fn world() -> World {
        let mut h = harness();
        for who in ["driver_a", "driver_b", "idle"] {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "att"});
            ok(&mut h, who, "driver.attach", &p);
        }
        let mut agents = Vec::new();
        for (who, member, session) in [
            ("driver_a", "alice", ALICE),
            ("driver_b", "carol", CAROL),
            ("driver_b", "kid", KID),
        ] {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
            let r = ok(&mut h, who, "session.credential.issue", &p);
            agents.push((member, agent(&r)));
        }
        let p = json!({"swarm_id": SWARM, "session": {"session_id": DAVE, "epoch": 1}});
        ok(&mut h, "idle", "session.credential.issue", &p);
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "expected_session": null,
            "operation_id": "open", "credential": {}});
        approve(&mut h, OP2, "session.open", &p, 1);
        let bob = ok(&mut h, "second", "session.open", &p);
        agents.push(("bob", agent(&bob)));
        let bob = bob["session"]["session_id"].as_str().unwrap().to_owned();
        let mut w = World { h, agents, bob };
        for (member, answers) in w.ask("sound") {
            assert_eq!(answers, [const { Ok(()) }; 3], "{member}");
        }
        w
    }

    fn agent(result: &Value) -> Caller {
        let id = result["credential_id"].as_str().unwrap().parse().unwrap();
        let mut c = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        c.credential_epoch = Some(1);
        c
    }

    fn approve(h: &mut H, operator: &str, method: &str, p: &Value, n: u8) {
        let operation: OperationId = p["operation_id"].as_str().unwrap().parse().unwrap();
        let grant = Grant {
            grant_id: GrantId::from_bytes([n; 32]),
            principal: operator.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: Some(h.swarm),
            operation_id: Some(operation),
            request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: WallMs(NOW),
            expires_at: WallMs(NOW + 300_000),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
    }

    fn call(h: &mut H, c: &Caller, method: &str, p: &Value) -> Result<Value, String> {
        let r = h.call(c, method, p);
        r.ok()
            .map(|m| Value::Object(m.clone()))
            .ok_or_else(|| r.code().unwrap_or("none").to_owned())
    }

    fn by(h: &H, label: &str) -> Caller {
        let labels = ["operator", "second", "driver_a", "driver_b", "idle"];
        let n = labels.iter().position(|l| *l == label).unwrap();
        let mut c = h
            .caller(label)
            .unwrap()
            .on(ConnectionId(u64::try_from(n).unwrap().saturating_add(1)));
        c.credential_epoch = Some(1);
        c
    }

    fn ok(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        let c = by(h, who);
        call(h, &c, method, p).unwrap_or_else(|e| panic!("{who} {method}: {e}"))
    }

    fn principal(id: &str) -> PrincipalRef {
        if id.starts_with("op_") {
            PrincipalRef::Operator(id.parse().unwrap())
        } else {
            PrincipalRef::Driver(id.parse().unwrap())
        }
    }

    /// A connection that writes what no kernel writes. The CHECKs stay on: a kernel does
    /// not open a ledger that breaks one.
    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA synchronous = OFF")
            .unwrap();
        c
    }

    impl World {
        /// What each agent gets: two reads and a send.
        fn ask(&mut self, key: &str) -> Vec<(&'static str, [Result<(), String>; 3])> {
            let mut out = Vec::new();
            for (member, c) in self.agents.clone() {
                let send = json!({"to": if member == "lead" { "alice" } else { "lead" },
                    "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": format!("{key}-{member}")});
                let answers = [
                    ("session.info", json!({})),
                    ("message.list", json!({"swarm_id": SWARM})),
                    ("message.send", send),
                ]
                .map(|(method, p)| call(&mut self.h, &c, method, &p).map(drop));
                out.push((member, answers));
            }
            out
        }
    }

    /// A world whose tables are put back before each case.
    struct Restored {
        w: Option<World>,
        db: Connection,
        /// The tables with a row.
        tables: Vec<String>,
        restore: String,
    }

    impl Restored {
        fn new() -> Self {
            let w = world();
            let db = raw(&w.h);
            db.execute_batch("ATTACH ':memory:' AS sound").unwrap();
            let mut tables = strings(
                &db,
                "SELECT name FROM main.sqlite_schema WHERE type = 'table'
                 AND name NOT LIKE 'sqlite%' AND name <> 'audit' ORDER BY name",
            );
            let mut restore = "BEGIN IMMEDIATE;".to_owned();
            tables.retain(|t| {
                restore += &format!("DELETE FROM main.{t};");
                let rows = strings(&db, &format!("SELECT 'x' FROM main.{t} LIMIT 1"));
                if rows.is_empty() {
                    return false;
                }
                let columns = columns(&db, t).join(", ");
                let (row, r) = if t == NO_ROWID {
                    ("", "")
                } else {
                    ("rowid AS r_, ", "r_, ")
                };
                let copy = format!("CREATE TABLE sound.{t} AS SELECT {row}* FROM main.{t}");
                db.execute_batch(&copy).unwrap();
                restore += &format!(
                    "INSERT INTO main.{t} ({}{columns}) SELECT {r}{columns} FROM sound.{t};",
                    r.replace("r_", "rowid")
                );
                true
            });
            // The log goes back with the rows: a start compares the two (SPEC §15.11).
            db.execute_batch("CREATE TABLE sound.audit AS SELECT * FROM main.audit")
                .unwrap();
            restore += &swarm_kernel_testkit::session_rows::in_log(
                "DELETE FROM main.audit;
                 INSERT INTO main.audit SELECT * FROM sound.audit;
                 UPDATE main.sqlite_sequence SET seq = (SELECT max(id) FROM main.audit)
                     WHERE name = 'audit';",
            );
            restore += "COMMIT";
            Self {
                w: Some(w),
                db,
                tables,
                restore,
            }
        }

        fn w(&mut self) -> &mut World {
            self.w.as_mut().unwrap()
        }

        /// A kernel that starts on the ledger as it is: no mark is left.
        fn restart(&mut self) -> bool {
            self.restart_as(true)
        }

        fn restart_as(&mut self, attach: bool) -> bool {
            let World { h, agents, bob } = self.w.take().unwrap();
            match h.restart() {
                Ok(mut h) => {
                    for who in ["driver_a", "driver_b", "idle"]
                        .into_iter()
                        .filter(|_| attach)
                    {
                        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                            "binding_kinds": ["paseo"], "operation_id": "att"});
                        let c = by(&h, who);
                        let _ = call(&mut h, &c, "driver.attach", &p);
                    }
                    self.w = Some(World { h, agents, bob });
                    true
                }
                Err(e) => {
                    println!("not started: {e}");
                    *self = Self::new();
                    false
                }
            }
        }

        fn restore(&mut self) {
            self.db.execute_batch(&self.restore).unwrap();
            assert!(self.restart());
        }

        /// Whether the ledger can hold the damage.
        fn damage(&mut self, sql: &str) -> bool {
            self.restore();
            self.db.execute(sql, []).is_ok_and(|n| n == 1)
        }

        fn live(&self) -> Vec<String> {
            let sql = "SELECT credential_id FROM main.credentials WHERE state = 'live'
                AND typeof(credential_id) = 'text' AND credential_id LIKE 'cred_%'";
            strings(&self.db, sql)
        }

        fn revoke(&mut self, id: &str) -> bool {
            self.w().h.service.revoke_principal(&principal(id)).is_ok()
        }
    }

    fn strings(db: &Connection, sql: &str) -> Vec<String> {
        let mut s = db.prepare(sql).unwrap();
        let rows = s.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn columns(db: &Connection, table: &str) -> Vec<String> {
        strings(
            db,
            &format!("SELECT name FROM pragma_table_info('{table}')"),
        )
    }

    const VALUES: [&str; 6] = [
        "-1",
        "0",
        "9223372036854775807",
        "NULL",
        "'garbage'",
        "x'7b'",
    ];
    /// The tables a credential rests on get every value in every row; of the others, one
    /// row gets the last three. (All values in all rows: 1,929 cases, three minutes.)
    const IDENTITY: [&str; 4] = ["credentials", "principals", "sessions", "past_sessions"];
    /// The table whose rows have no number.
    const NO_ROWID: &str = "used_members";

    /// Values of `VALUES` in every column of rows of `tables`, and each of the rows deleted.
    fn cases(db: &Connection, tables: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for t in tables {
            let identity = IDENTITY.contains(&t.as_str());
            let (limit, skip) = if identity { (12, 0) } else { (1, 3) };
            let of = if t == NO_ROWID {
                "'member_id = ' || quote(member_id) || ' AND swarm_id = ' || quote(swarm_id)"
            } else {
                "'rowid = ' || rowid"
            };
            let rows = strings(db, &format!("SELECT {of} FROM {t} LIMIT {limit}"));
            for r in rows {
                out.push(format!("DELETE FROM {t} WHERE {r}"));
                for c in columns(db, t) {
                    for v in VALUES.iter().skip(skip) {
                        out.push(format!("UPDATE {t} SET {c} = {v} WHERE {r}"));
                    }
                }
                if t != "sessions" {
                    continue;
                }
                // It is open, and over as well.
                for c in ["ended_at", "end_reason", "replaced_at"] {
                    for v in VALUES {
                        out.push(format!(
                            "INSERT INTO past_sessions (session_id, swarm_id, member, epoch, driver,
                                 binding, suspended, {c})
                             SELECT session_id, swarm_id, member, epoch, driver, binding,
                                 suspended, {v} FROM sessions WHERE {r}"
                        ));
                    }
                }
            }
        }
        out
    }

    /// Runs `each` on every case, on four ledgers side by side: what it found wrong, and
    /// how many cases ran.
    fn sweep(only: Option<&str>, each: fn(&mut Restored, &str) -> Vec<String>) -> usize {
        let all = {
            let r = Restored::new();
            let tables: Vec<String> = r
                .tables
                .iter()
                .filter(|t| only.is_none_or(|o| o == *t))
                .cloned()
                .collect();
            cases(&r.db, &tables)
        };
        let found: Vec<(usize, Vec<String>)> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..4)
                .map(|n| {
                    let own = all.iter().skip(n).step_by(4);
                    s.spawn(move || {
                        let mut r = Restored::new();
                        let (mut ran, mut bad) = (0_usize, Vec::new());
                        for sql in own {
                            if r.damage(sql) {
                                ran = ran.saturating_add(1);
                                bad.extend(each(&mut r, sql).iter().map(|b| format!("{sql}: {b}")));
                            }
                        }
                        (ran, bad)
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        let bad: Vec<&String> = found.iter().flat_map(|f| &f.1).collect();
        assert!(bad.is_empty(), "{} wrong: {bad:#?}", bad.len());
        found.iter().map(|f| f.0).sum()
    }

    fn unrelated(r: &mut Restored, sql: &str) -> Vec<String> {
        let mut bad = Vec::new();
        // What works after a start without the revocation: a start alone marks the Swarm of
        // a broken value (SPEC §15.11).
        let control = r.restart_as(false).then(|| r.w().ask("after"));
        assert!(r.damage(sql));
        let (live, before) = (r.live(), r.w().ask("before"));
        let own = format!(
            "SELECT CAST(rowid AS TEXT) FROM sound.principals WHERE principal_id = '{IDLE}'"
        );
        let own = strings(&r.db, &own.replace("rowid", "r_")).remove(0);
        if !r.revoke(IDLE) {
            if !(sql.contains(" principals ") && sql.ends_with(&format!("rowid = {own}"))) {
                bad.push("stops the revocation".to_owned());
            }
            return bad;
        }
        let left = r.live();
        for (i, (member, was)) in before.iter().enumerate() {
            let id = r.w().agents[i].1.credential_id().unwrap().to_string();
            if was.iter().any(Result::is_ok) && live.contains(&id) && !left.contains(&id) {
                bad.push(format!("{member}'s credential worked and was ended"));
            }
        }
        let started = r.restart_as(false);
        if started != control.is_some() {
            bad.push(format!(
                "a start after it: {started}, without it: {}",
                !started
            ));
        }
        let (true, Some(control)) = (started, control) else {
            return bad;
        };
        let after = r.w().ask("after");
        for (i, (member, was)) in control.iter().enumerate() {
            if was
                .iter()
                .zip(&after[i].1)
                .any(|(b, a)| b.is_ok() && a.is_err())
            {
                bad.push(format!("{member}: {was:?} became {:?}", after[i].1));
            }
        }
        bad
    }

    /// Whatever a revocation marks as ended was refused before it, and what works after a
    /// start without it works after a start with it: one damaged value anywhere in the ledger.
    #[test]
    fn an_unrelated_revocation_ends_nothing_that_worked() {
        let ran = sweep(None, unrelated);
        assert!(ran > 300, "{ran}");
        println!("{ran} cases");
    }

    fn owner(r: &mut Restored, sql: &str) -> Vec<String> {
        let mut bad = Vec::new();
        for (id, members) in [
            (DRV_A, &["alice"][..]),
            (DRV_B, &["carol", "kid"]),
            (OP2, &["bob"]),
        ] {
            assert!(r.damage(sql));
            let open =
                format!("SELECT CAST(rowid AS TEXT) FROM main.sessions WHERE driver = '{id}'");
            if !r.revoke(id) {
                // Only the principal's own row may stop it.
                if !sql.contains(" principals ") {
                    bad.push(format!("stops the revocation of {id}"));
                }
                continue;
            }
            let left = strings(&r.db, &open);
            if !left.is_empty() {
                bad.push(format!("{id}: sessions {left:?} stay open"));
            }
            for (member, answers) in r.w().ask("owner") {
                if members.contains(&member) && answers.iter().any(Result::is_ok) {
                    bad.push(format!("{id}: {member} still gets {answers:?}"));
                }
            }
        }
        bad
    }

    /// Revoking the owner ends its sessions and stops their credentials, a pull-only
    /// session of an operator included, whatever value is damaged.
    #[test]
    fn a_revoked_owner_leaves_nothing_that_works() {
        let ran = sweep(None, owner);
        assert!(ran > 300, "{ran}");
        println!("{ran} cases");
    }

    /// What only removes power, on members whose own rows are sound.
    fn removals(r: &mut Restored, sql: &str) -> Vec<String> {
        let mut bad = Vec::new();
        let alice = json!({"session_id": ALICE, "epoch": 1});
        let credential = r.w().agents[0].1.credential_id().unwrap().to_string();
        let stop = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "stop"});
        for (who, method, p, gone) in [
            (
                "driver_a",
                "session.credential.revoke",
                json!({"swarm_id": SWARM, "session": alice}),
                Some("alice"),
            ),
            (
                "operator",
                "session.credential.revoke",
                json!({"swarm_id": SWARM, "credential_id": credential}),
                Some("alice"),
            ),
            (
                "driver_a",
                "session.end",
                json!({"swarm_id": SWARM, "session": alice, "reason": "exited",
                    "operation_id": "end"}),
                Some("alice"),
            ),
            ("operator", "member.terminate", stop, Some("kid")),
        ] {
            assert!(r.damage(sql));
            if method == "member.terminate" {
                approve(&mut r.w().h, OP, method, &p, 7);
            }
            let c = by(&r.w().h, who);
            if let Err(e) = call(&mut r.w().h, &c, method, &p) {
                bad.push(format!("{who} {method}: {e}"));
                continue;
            }
            for (member, answers) in r.w().ask("removed") {
                if gone == Some(member) && answers.iter().any(Result::is_ok) {
                    bad.push(format!("{method}: {member} still gets {answers:?}"));
                }
            }
        }
        bad
    }

    /// Lead #429: carol's or bob's damaged session row does not keep anybody from taking
    /// power away from alice and kid.
    #[test]
    fn power_can_be_removed_beside_a_damaged_session() {
        let ran = sweep(Some("sessions"), |r, sql| {
            let of_others = [CAROL, "bob"].iter().any(|k| {
                let q = format!(
                    "SELECT CAST(r_ AS TEXT) FROM sound.sessions
                     WHERE session_id = '{k}' OR member = '{k}'"
                );
                strings(&r.db, &q)
                    .iter()
                    .any(|n| sql.ends_with(&format!("rowid = {n}")))
            });
            if of_others {
                removals(r, sql)
            } else {
                Vec::new()
            }
        });
        assert!(ran > 100, "{ran}");
    }

    /// Puts back the sessions alone, as a repair does.
    fn repair(r: &mut Restored) {
        let c = columns(&r.db, "sessions").join(", ");
        let sql = format!(
            "BEGIN IMMEDIATE; DELETE FROM main.sessions; INSERT INTO main.sessions (rowid, {c})
             SELECT r_, {c} FROM sound.sessions; DELETE FROM main.past_sessions; COMMIT"
        );
        assert!(!r.tables.iter().any(|t| t == "past_sessions"));
        r.db.execute_batch(&sql).unwrap();
        // A Swarm whose damage was met is served again only after a restart.
        assert!(r.restart());
    }

    /// One damaged session row, the credential that rests on it, and everybody who may
    /// or may not revoke it.
    fn revokes(r: &mut Restored, sql: &str) -> Vec<String> {
        let mut bad = Vec::new();
        let damaged = |c: &str| sql.contains(&format!("SET {c} = "));
        let deleted = sql.starts_with("DELETE");
        let row = sql.rsplit(' ').next().unwrap();
        for (member, session, owner) in [
            ("alice", ALICE.to_owned(), Some("driver_a")),
            ("bob", r.w().bob.clone(), None),
        ] {
            let of = "SELECT CAST(r_ AS TEXT) FROM sound.sessions WHERE session_id";
            if strings(&r.db, &format!("{of} = '{session}'")) != [row] {
                continue;
            }
            let agent = r
                .w()
                .agents
                .iter()
                .find(|a| a.0 == member)
                .unwrap()
                .1
                .clone();
            let id = agent.credential_id().unwrap().to_string();
            let by_id = json!({"swarm_id": SWARM, "credential_id": id});
            let by_ref = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
            let named = !deleted
                && !["session_id", "swarm_id", "epoch"]
                    .iter()
                    .any(|c| damaged(c));
            let owned = named && !damaged("driver");
            // Who, how, and whether it must work.
            let mut tries = vec![
                ("operator", &by_id, Some(true)),
                ("second", &by_id, Some(true)),
                ("operator", &by_ref, Some(named)),
            ];
            if let Some(owner) = owner {
                // By ID it needs the owner; whether it also looks at the epoch is open.
                let open = damaged("epoch") && !deleted;
                tries.push((owner, &by_id, if open { None } else { Some(owned) }));
                tries.push((owner, &by_ref, Some(owned)));
            }
            for (who, p, works) in tries {
                assert!(r.damage(sql));
                let c = by(&r.w().h, who);
                let got = call(&mut r.w().h, &c, "session.credential.revoke", p);
                let case = format!("{who} {member} {p}: {got:?}");
                let live = r.live().contains(&id);
                if works.is_some_and(|w| w != got.is_ok()) || live == got.is_ok() {
                    bad.push(format!("{case}, live {live}"));
                    continue;
                }
                if let Ok(first) = &got {
                    if *first != json!({"revoked": [id]}) {
                        bad.push(case.clone());
                    }
                    let again = call(&mut r.w().h, &c, "session.credential.revoke", p);
                    if again != Ok(json!({"revoked": []})) {
                        bad.push(format!("{case}, again {again:?}"));
                    }
                }
                repair(r);
                let asked = r.w().ask("repaired");
                let answers = &asked.iter().find(|a| a.0 == member).unwrap().1;
                if answers.iter().any(|a| a.is_ok() == got.is_ok()) {
                    bad.push(format!("{case}, after the repair {answers:?}"));
                }
            }
            // Not the caller's, or not of the named Swarm: as an unknown one.
            let mut foreign = vec![("driver_b", by_id.clone()), ("driver_b", by_ref.clone())];
            for who in ["operator", "driver_a"] {
                for p in [&by_id, &by_ref] {
                    let mut p = p.clone();
                    p["swarm_id"] = json!(OTHER);
                    foreign.push((who, p));
                }
            }
            for (who, p) in foreign {
                assert!(r.damage(sql));
                let c = by(&r.w().h, who);
                let got = call(&mut r.w().h, &c, "session.credential.revoke", &p);
                // Only an unreadable value that alone would refuse the caller may give
                // another answer: the owner, or the Swarm of a named session (Lead #438).
                let unread = if who == "driver_b" {
                    damaged("driver")
                } else {
                    damaged("swarm_id") && p.get("session").is_some()
                };
                let hidden = got == Err("not_found".to_owned()) || (unread && got.is_err());
                if !hidden || !r.live().contains(&id) {
                    bad.push(format!("foreign {who} {p}: {got:?}"));
                }
            }
        }
        bad
    }

    /// Lead #438, V1: a revocation takes power away and rests on nothing. It works
    /// whatever the credential's own session row holds, and outlives the repair.
    #[test]
    fn a_credential_is_revoked_whatever_its_session_row_holds() {
        let ran = sweep(Some("sessions"), revokes);
        assert!(ran > 100, "{ran}");
    }

    /// Lead #423, D2: the operator's record vanishes after the check of a request and
    /// before its write. The driver, and an agent whose credential it issued, write
    /// nothing; without the damage the same request succeeds.
    #[test]
    fn no_write_lands_once_the_operator_is_gone() {
        let at = |id: &str| json!({"session_id": id, "epoch": 1});
        let send = json!({"to": "lead", "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": "late"});
        let mut attested = send.clone();
        attested["swarm_id"] = json!(SWARM);
        attested["from"] = at(ALICE);
        let requests = [
            (
                "driver.attach",
                points::ATTACH,
                json!({"swarm_id": SWARM, "worker_generation": 2, "binding_kinds": ["paseo"],
                    "operation_id": "again"}),
            ),
            (
                "session.bind",
                points::LIFECYCLE,
                json!({"swarm_id": SWARM, "member_id": "erin", "intent_id": INTENT,
                    "binding": {"kind": "paseo", "handle": "new"}, "operation_id": "bind"}),
            ),
            (
                "session.end",
                points::LIFECYCLE,
                json!({"swarm_id": SWARM, "session": at(ALICE), "reason": "exited",
                    "operation_id": "end"}),
            ),
            (
                "session.credential.issue",
                points::CREDENTIAL,
                json!({"swarm_id": SWARM, "session": at(ALICE)}),
            ),
            ("message.send", points::ADMIT, attested),
            ("agent message.send", points::ADMIT, send),
        ];
        for (name, point, p) in requests {
            for gone in [false, true] {
                let World { mut h, agents, .. } = world();
                ok(
                    &mut h,
                    "driver_a",
                    "driver.intents",
                    &json!({"swarm_id": SWARM}),
                );
                let (c, method) = match name.strip_prefix("agent ") {
                    Some(m) => (agents[0].1.clone(), m),
                    None => (by(&h, "driver_a"), name),
                };
                let db = raw(&h);
                let tables = ["sessions", "credentials", "messages", "grants"];
                let rows = |db: &Connection| {
                    tables.map(|t| {
                        let all = columns(db, t).join("), quote(");
                        strings(db, &format!("SELECT concat_ws(',', quote({all})) FROM {t}"))
                    })
                };
                let before = rows(&db);
                let (other, reached) = (raw(&h), Arc::new(AtomicU32::new(0)));
                let (other, count) = (Mutex::new(other), reached.clone());
                h.faults.hook(point, move || {
                    if count.fetch_add(1, Ordering::SeqCst) == 0 && gone {
                        let sql = "DELETE FROM principals WHERE principal_id = ?1";
                        assert_eq!(other.lock().unwrap().execute(sql, [OP]).unwrap(), 1);
                    }
                });
                let r = call(&mut h, &c, method, &p).map(drop);
                assert!(reached.load(Ordering::SeqCst) > 0, "{name}: {r:?}");
                if gone {
                    assert_eq!(r, Err("unauthenticated".to_owned()), "{name}");
                    assert_eq!(rows(&db), before, "{name}");
                } else {
                    assert_eq!(r, Ok(()), "{name}");
                    assert_ne!(rows(&db), before, "{name}");
                }
            }
        }
    }
}
