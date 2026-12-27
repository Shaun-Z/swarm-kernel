//! `principal rotate --leaked` of a driver beside damage (SPEC §12.2 "A leaked token"): each
//! value of a full ledger is damaged in turn, and each row is taken out of each index. The
//! rotation runs, and a repair afterwards brings nothing of the holder back. Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use rusqlite::types::Value as Sql;
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore as _, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch, NodeId};
    use swarm_kernel_core::operator::{Acceptance, SeenSession};
    use swarm_kernel_core::traits::{
        AuditEvent, NoFaults, PrincipalRef, PrincipalStore as _, WallMs,
    };
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::config::Config;
    use swarm_kernel_server::service::Service;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::in_parts;
    use swarm_kernel_testkit::parts::Part;
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const SWARMS: [&str; 2] = [SWARM, SWARM2];
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// The sessions of lead and alice are at driver A, those of bob and carol at B.
    const MEMBERS: [(&str, &str); 4] = [
        ("lead", DRV_A),
        ("alice", DRV_A),
        ("bob", DRV_B),
        ("carol", DRV_B),
    ];
    const TABLES: [&str; 15] = [
        "sessions",
        "deliveries",
        "messages",
        "intents",
        "lineage",
        "proposals",
        "operations",
        "credentials",
        "principals",
        "grants",
        "swarm_authority",
        "policies",
        "swarms",
        "counters",
        "paseo_swarm_transitions",
    ];

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_{swarm}{member}23456789ABCDEFGHJKMNPQRS")
    }

    struct World {
        h: H,
        ops: u64,
    }

    impl World {
        fn call(&mut self, who: &Caller, method: &str, p: &Value) -> Value {
            let r = self.h.call(who, method, p);
            match r.ok() {
                Some(ok) => Value::Object(ok.clone()),
                None => panic!("{method} {p}: {}", String::from_utf8_lossy(&r.raw)),
            }
        }

        fn driver(&mut self, label: &str, method: &str, p: &Value) -> Value {
            let conn = if label == "a" { 1 } else { 2 };
            let c = self.h.caller(label).unwrap().on(ConnectionId(conn));
            self.call(&c, method, p)
        }

        fn op(&mut self) -> String {
            self.ops = self.ops.wrapping_add(1);
            format!("op-{}", self.ops)
        }

        fn send(&mut self, label: &str, swarm: usize, from: usize, to: &str) -> String {
            let key = self.op();
            let p = json!({"swarm_id": SWARMS[swarm],
                "from": {"session_id": session(swarm, from), "epoch": 1}, "to": to,
                "thread_id": "t", "summary": "s", "body": format!("{label} to {to}"),
                "idempotency_key": key});
            let sent = self.driver(label, "message.send", &p);
            sent["delivery_id"].as_str().unwrap().to_owned()
        }

        /// Leases everything for `label` and reports `outcome` for each, or nothing.
        fn lease(&mut self, label: &str, outcome: Option<&str>) {
            let got = self.driver(label, "driver.lease", &json!({"max": 16}));
            for l in got["leases"].as_array().unwrap() {
                if let Some(outcome) = outcome {
                    let p = json!({"delivery_id": l["delivery_id"],
                        "lease_epoch": l["lease_epoch"], "outcome": {"kind": outcome}});
                    self.driver(label, "driver.report", &p);
                }
            }
        }

        fn spawn(
            &mut self,
            label: &str,
            swarm: usize,
            parent: usize,
            name: &str,
            provider: &str,
        ) -> Value {
            self.spawn_in(label, swarm, &(session(swarm, parent), 1), name, provider)
        }

        fn spawn_below(
            &mut self,
            label: &str,
            parent: &(String, u64),
            name: &str,
            provider: &str,
        ) -> Value {
            self.spawn_in(label, 0, parent, name, provider)
        }

        /// `label` asks for `name`, and driver B starts it. Its session.
        fn runs_at_b(&mut self, label: &str, parent: &str, name: &str) -> String {
            let new = self.spawn_below(label, &(parent.to_owned(), 1), name, "codex");
            self.driver("b", "driver.intents", &json!({"swarm_id": SWARM}));
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "member_id": name, "intent_id": new["intent_id"],
                "binding": {"kind": "paseo", "handle": name}, "operation_id": op});
            let bound = self.driver("b", "session.bind", &p);
            bound["session"]["session_id"].as_str().unwrap().to_owned()
        }

        fn mail(&mut self, from: &str, to: &str) {
            let key = self.op();
            let p = json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": "at b",
                "idempotency_key": key});
            self.driver("b", "message.send", &p);
        }

        fn spawn_in(
            &mut self,
            label: &str,
            swarm: usize,
            (parent, epoch): &(String, u64),
            name: &str,
            provider: &str,
        ) -> Value {
            let digest = |b: &str| format!("sha256:{}", b.repeat(32));
            let op = self.op();
            let p = json!({"swarm_id": SWARMS[swarm],
                "parent": {"session_id": parent, "epoch": epoch},
                "member_id": name, "binding_kind": "paseo", "pool": provider,
                "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{name}"),
                "operation_id": op});
            self.driver(label, "member.spawn", &p)
        }

        fn approve(&mut self, spawned: &Value) {
            let x = &spawned["proposal"];
            let p = json!({"swarm_id": SWARM, "proposal_id": x["proposal_id"],
                "proposal_digest": x["proposal_digest"], "operation_id": x["member_id"]});
            self.h.approve("operator", "member.approve", &p).unwrap();
            let c = self.h.caller("operator").unwrap();
            self.call(&c, "member.approve", &p);
        }

        fn credential(&mut self, n: u8, swarm: usize, member: usize, issuer: &str) -> Caller {
            let id = CredentialId::from_u128(u128::from(n));
            let of = SWARMS[swarm].parse().unwrap();
            let new = NewCredential {
                credential: Credential {
                    credential_id: id,
                    swarm: of,
                    member: MEMBERS[member].0.parse().unwrap(),
                    session: session(swarm, member).parse().unwrap(),
                    epoch: Epoch::new(1).unwrap(),
                    ceiling: None,
                    issued_by: self.h.principal_ref(issuer).unwrap(),
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(NOW + 86_400_000),
                    state: CredentialState::Live,
                },
                token_hash: token_hash(&[n; 32]),
                audit: AuditEvent {
                    kind: "credential.issued",
                    detail: String::new(),
                },
                operation: None,
            };
            let store = self.h.service.store_mut();
            store.issue_credential(new, WallMs(NOW)).unwrap();
            let mut c = Caller::session(id, of);
            c.credential_epoch = Some(1);
            c
        }
    }

    /// Both Swarms with something of each kind of the holder (driver A) and of the honest
    /// driver B.
    fn world() -> H {
        let (mut w, members) = first_world();
        elsewhere(&mut w, &members);
        // Nobody leases it. In this Swarm driver B set the place.
        w.spawn("b", 1, 2, "b-late", "codex");
        w.h
    }

    /// Without the members of [`elsewhere`].
    fn first_world() -> (World, Vec<Value>) {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM, SWARM2], "operator": OP,
                "capabilities": ["ack", "lifecycle", "ext.paseo"]})
        };
        let mut sessions = Vec::new();
        for (s, swarm) in [SWARM, SWARM2].iter().enumerate() {
            for (m, (member, owner)) in MEMBERS.iter().enumerate() {
                sessions.push(json!({"session_id": session(s, m), "member_id": member,
                    "swarm_id": swarm, "driver_id": owner, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("h-{s}-{member}")}}));
            }
        }
        let members: Vec<Value> = (MEMBERS.iter().map(|m| m.0).chain(["dave", "erin", "frank"]))
            .map(|m| json!({"member_id": m, "role_id": "w", "pool": "codex"}))
            .collect();
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [
                    {"capability": "team.message", "scope": "*"}, {"capability": "swarm.spawn"}]}],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 16,
                    "max_depth": 2, "allowed_pools": ["codex"], "out_of_policy": "propose"},
                "members": members,
                "concurrency": {"pools": {"codex": 64}, "expiry_minutes": 30}},
            "authority": {SWARM: kernel, SWARM2: kernel},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM, SWARM2]},
                "a": driver(DRV_A), "b": driver(DRV_B)},
            "sessions": sessions,
            "grants": []
        }))
        .unwrap();
        let file = file_of(&h);
        let columns = texts(
            &open(&file),
            "SELECT name FROM pragma_table_info('policies')",
        );
        let taken: Vec<String> = columns
            .iter()
            .map(|c| {
                if c == "swarm_id" {
                    format!("'{SWARM2}'")
                } else {
                    c.clone()
                }
            })
            .collect();
        open(&file)
            .execute_batch(&format!(
                "INSERT INTO policies ({}) SELECT {} FROM policies WHERE swarm_id = '{SWARM}';
                 DELETE FROM used_members WHERE swarm_id = '{SWARM2}';
                 INSERT INTO used_members (swarm_id, member_id, asked_by)
                 SELECT '{SWARM2}', member_id, asked_by FROM used_members",
                columns.join(", "),
                taken.join(", ")
            ))
            .unwrap();
        let mut w = World {
            h: h.restart().unwrap(),
            ops: 0,
        };
        for label in ["a", "b"] {
            for swarm in [SWARM, SWARM2] {
                let op = w.op();
                w.driver(
                    label,
                    "driver.attach",
                    &json!({"swarm_id": swarm,
                    "worker_generation": 1, "binding_kinds": ["paseo"], "operation_id": op}),
                );
            }
        }
        let creates: Vec<Value> = [("dave", 1_u8), ("erin", 2)]
            .iter()
            .map(|(member, n)| {
                json!({"intent_id": format!("int_{n}123456789ABCDEFGHJKMNPQRS"), "kind": "create",
                    "member_id": member, "origin": "apply", "replay_key": format!("rk-{member}"),
                    "binding_kind": "paseo", "launch_digest": format!("sha256:{}", "bb".repeat(32)),
                    "prompt_digest": format!("sha256:{}", "cc".repeat(32))})
            })
            .collect();
        w.h.seed_intents(&json!({"intents": creates[..1]})).unwrap();
        w.driver("a", "driver.intents", &json!({"swarm_id": SWARM}));
        w.h.seed_intents(&json!({"intents": creates[1..]})).unwrap();
        w.driver("b", "driver.intents", &json!({"swarm_id": SWARM}));
        // Mail that was handed over, then some with an unknown outcome, some with a driver,
        // and some that waits.
        for outcome in [Some("handed_off"), Some("uncertain"), None] {
            w.send("a", 0, 0, "bob");
            w.send("b", 0, 2, "carol");
            w.lease("b", outcome);
        }
        for s in 0..2 {
            for to in ["alice", "carol"] {
                w.send("a", s, 0, to);
                w.send("b", s, 2, to);
            }
        }
        for (n, s, member, issuer) in [
            (1, 0, 1, "a"),
            (2, 0, 1, "operator"),
            (3, 0, 2, "b"),
            (4, 1, 0, "a"),
            (5, 1, 3, "b"),
        ] {
            let c = w.credential(n, s, member, issuer);
            if n <= 3 {
                let p = json!({"to": "carol", "thread_id": "t", "summary": "s",
                    "body": format!("by credential {n}"), "idempotency_key": format!("k{n}")});
                w.call(&c, "message.send", &p);
            }
        }
        for (label, parent) in [("a", 0), ("b", 2)] {
            let name = |what: &str| format!("{label}-{what}");
            let first = w.spawn(label, 0, parent, &name("active"), "codex");
            let op = w.op();
            w.driver(label, "driver.intents", &json!({"swarm_id": SWARM}));
            w.driver(
                label,
                "session.bind",
                &json!({"swarm_id": SWARM,
                "member_id": name("active"), "intent_id": first["intent_id"],
                "binding": {"kind": "paseo", "handle": name("active")}, "operation_id": op}),
            );
            w.spawn(label, 0, parent, &name("direct"), "codex");
            let asked = w.spawn(label, 0, parent, &name("approved"), "other");
            w.approve(&asked);
            w.spawn(label, 0, parent, &name("open"), "other");
            w.spawn(label, 1, parent, &name("direct"), "codex");
        }
        (w, members)
    }

    /// Members that driver B runs: those of the holder, what they asked for in the name of B,
    /// and an honest pair. Then work that waits for what the holder called done.
    fn elsewhere(w: &mut World, members: &[Value]) {
        let of = |s: &str| (s.to_owned(), 1_u64);
        let (lead, bob) = (session(0, 0), session(0, 2));
        let kid = w.runs_at_b("a", &lead, "kid");
        let grandkid = w.runs_at_b("b", &kid, "grandkid");
        let ended = w.runs_at_b("a", &lead, "ended");
        let adopted = w.runs_at_b("a", &lead, "adopted");
        let own = w.runs_at_b("b", &bob, "own");
        let below = w.runs_at_b("b", &own, "own-below");
        for from in [&ended, &kid, &own] {
            w.mail(from, "bob");
            w.lease("b", Some("handed_off"));
        }
        for from in [&ended, &kid, &grandkid, &adopted, &own, &below] {
            w.mail(from, "carol");
        }
        for (name, from) in [("kid", &kid), ("own", &own)] {
            w.spawn_below("b", &of(from), &format!("soon-{name}"), "codex");
            w.spawn_below("b", &of(from), &format!("open-{name}"), "other");
        }
        let p = json!({"swarm_id": SWARM, "scope": "one", "target_member_id": "ended",
            "actor": {"session_id": lead, "epoch": 1}, "operation_id": "ended"});
        w.driver("a", "member.terminate", &p);
        let mut members = members.to_vec();
        members.push(json!({"member_id": "adopted", "role_id": "w", "pool": "codex"}));
        let c = w.h.caller("operator").unwrap();
        let now = w.call(&c, "policy.get", &json!({"swarm_id": SWARM}));
        let mut policy = now["policy"].clone();
        policy["members"] = json!(members);
        let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"], "plan": [],
            "digest": format!("sha256:{}", "dd".repeat(32)), "policy": policy,
            "operation_id": "adopts"});
        w.h.approve("operator", "policy.commit", &p).unwrap();
        w.call(&c, "policy.commit", &p);
        for (s, label, n, next) in [(0, "a", 3, 4), (1, "b", 5, 6)] {
            let id = |n: u8| format!("int_{n}123456789ABCDEFGHJKMNPQRS");
            let digest = |b: &str| format!("sha256:{}", b.repeat(32));
            let seed = json!({"swarm_id": SWARMS[s], "intents": [
                {"intent_id": id(n), "swarm_id": SWARMS[s], "kind": "workspace",
                    "origin": "restore", "replay_key": "place", "project_ref": "p",
                    "binding_kind": "paseo"},
                {"intent_id": id(next), "swarm_id": SWARMS[s], "kind": "create",
                    "member_id": "frank", "origin": "restore", "replay_key": "rk-frank",
                    "binding_kind": "paseo", "depends_on": [id(n)],
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]});
            w.h.seed_intents(&seed).unwrap();
            let got = w.driver(label, "driver.intents", &json!({"swarm_id": SWARMS[s]}));
            let work = got["intents"].as_array().unwrap();
            let place = work.iter().find(|i| i["intent_id"] == id(n)).unwrap();
            let p = json!({"intent_id": id(n), "lease_epoch": place["lease_epoch"],
                "outcome": {"kind": "done", "placement": {"project_ref": "p",
                    "workspace_ref": label}}});
            w.driver(label, "driver.intent_report", &p);
        }
    }

    fn file_of(h: &H) -> PathBuf {
        h.service.store().dir().unwrap().join("ledger.sqlite3")
    }

    fn open(file: &Path) -> Connection {
        let c = Connection::open(file).unwrap();
        c.execute_batch(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;
             PRAGMA synchronous = OFF",
        )
        .unwrap();
        c
    }

    fn texts(c: &Connection, sql: &str) -> Vec<String> {
        let mut q = c.prepare(sql).unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn copy(from: &Path) -> DirGuard {
        let to = DirGuard(temp_store_dir().unwrap());
        for f in std::fs::read_dir(from).unwrap() {
            let f = f.unwrap();
            std::fs::copy(f.path(), to.0.join(f.file_name())).unwrap();
        }
        to
    }

    /// Changes the stored schema for as long as `f` runs, so that any value can be written.
    fn unchecked(file: &Path, table: &str, f: impl FnOnce(&Connection)) {
        let db = open(file);
        let version: i64 = db
            .query_row("PRAGMA schema_version", [], |r| r.get(0))
            .unwrap();
        let set = |sql: &str| {
            db.execute_batch("PRAGMA writable_schema = ON").unwrap();
            db.execute(
                "UPDATE sqlite_schema SET sql = ?1 WHERE name = ?2",
                [sql, table],
            )
            .unwrap();
            db.execute_batch("PRAGMA writable_schema = RESET").unwrap();
        };
        let sql = format!("SELECT sql FROM sqlite_schema WHERE name = '{table}'");
        let own = texts(&db, &sql).remove(0);
        // Without its types, so that a text stays one.
        let free = own
            .replace("IS NOT NULL", "NOTNULL")
            .replace(" STRICT", "")
            .replace(" NOT NULL", "")
            .replace(" INTEGER", " BLOB")
            .replace(" TEXT", " BLOB");
        set(&free);
        f(&db);
        set(&own);
        db.execute_batch(&format!(
            "PRAGMA schema_version = {}",
            version.wrapping_add(1)
        ))
        .unwrap();
    }

    /// Table, row and column.
    type Cell = (&'static str, i64, String);

    fn value(db: &Connection, (table, row, column): &Cell) -> Option<Sql> {
        let sql = format!("SELECT {column} FROM {table} NOT INDEXED WHERE rowid = ?1");
        db.query_row(&sql, [row], |r| r.get(0)).ok()
    }

    /// The whole row, to see whether the rotation wrote it.
    fn row_of(file: &Path, (table, row, _): &Cell) -> Vec<Sql> {
        let db = open(file);
        let sql = format!("SELECT * FROM {table} NOT INDEXED WHERE rowid = {row}");
        let mut q = db.prepare(&sql).unwrap();
        let n = q.column_count();
        q.query_row([], |r| (0..n).map(|i| r.get(i)).collect())
            .unwrap()
    }

    /// Whether a repair still has to give the cell its value back. An end that the rotation
    /// wrote can be the same word that the damage had put there.
    fn is_damaged(file: &Path, cell: &Cell, to: &Sql, before: &[Sql]) -> bool {
        let of_an_end = ["state", "end_reason", "terminated_reason"].contains(&cell.2.as_str());
        value(&open(file), cell).as_ref() == Some(to)
            && !(of_an_end && row_of(file, cell) != before)
    }

    fn put(file: &Path, cell: &Cell, to: &Sql) {
        let (table, row, column) = cell;
        unchecked(file, table, |db| {
            let sql = format!("UPDATE {table} SET {column} = ?1 WHERE rowid = ?2");
            let write = || db.execute(&sql, rusqlite::params![to, row]);
            let mut done = write();
            if done.is_err() && *table == "intents" {
                // Newer work has its number, which nobody could see, so it needs another.
                let sql = "UPDATE intents SET seq = 1000 WHERE rowid = ?1";
                assert_eq!(db.execute(sql, [row]), Ok(1));
                if column == "seq" {
                    return;
                }
                done = write();
            }
            assert_eq!(done, Ok(1), "{cell:?} {to:?}");
        });
    }

    /// What still has power or can be handed out, as `table row`.
    const ALIVE: [(&str, &str); 6] = [
        (
            "sessions",
            "ended_at IS NULL AND replaced_at IS NULL AND suspended = 0",
        ),
        (
            "deliveries",
            "state IN ('admitted', 'queued', 'dispatching', 'uncertain')
                OR (state = 'handed_off' AND withdrawn = 0)",
        ),
        (
            "intents",
            "state NOT IN ('done', 'failed', 'cancelled') AND kind <> 'cleanup'",
        ),
        ("lineage", "state = 'admitted'"),
        ("proposals", "state = 'pending'"),
        ("credentials", "state = 'live'"),
    ];

    fn alive(file: &Path) -> BTreeSet<String> {
        let db = open(file);
        ALIVE
            .iter()
            .flat_map(|(table, how)| {
                texts(
                    &db,
                    &format!("SELECT '{table} ' || rowid FROM {table} NOT INDEXED WHERE ({how})"),
                )
            })
            .collect()
    }

    fn rotate(dir: &Path) -> Result<(), String> {
        let mut store =
            SqliteStore::open(dir, Arc::new(NoFaults)).map_err(|e| format!("open {e:?}"))?;
        let forms = swarm_kernel_testkit::fakes::forms();
        let id = PrincipalRef::Driver(DRV_A.parse().unwrap());
        let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms);
        done.map_err(|e| format!("rotate {e:?}"))?
            .ok_or("not stored")?;
        Ok(())
    }

    /// The ledger, what the rotation of a sound one ends, and what it leaves.
    struct Sound {
        _h: H,
        dir: PathBuf,
        ends: BTreeSet<String>,
        stays: BTreeSet<String>,
        /// The work of the members that end.
        of_ended: BTreeSet<String>,
    }

    fn sound() -> Sound {
        let h = world().restart().unwrap();
        for swarm in SWARMS {
            assert!(h.service.is_served(&swarm.parse().unwrap()), "{swarm}");
        }
        let dir = h.service.store().dir().unwrap().to_owned();
        let done = copy(&dir);
        let before = alive(&done.0.join("ledger.sqlite3"));
        rotate(&done.0).unwrap();
        let stays = alive(&done.0.join("ledger.sqlite3"));
        let ends: BTreeSet<String> = before.difference(&stays).cloned().collect();
        for (table, _) in ALIVE {
            for of in [&ends, &stays] {
                assert!(of.iter().any(|r| r.starts_with(table)), "{table}: {of:?}");
            }
        }
        let of_ended = texts(
            &open(&dir.join("ledger.sqlite3")),
            "SELECT 'intents ' || rowid FROM intents WHERE member_id IN ('a-direct', 'a-approved')",
        );
        assert_eq!(of_ended.len(), 3);
        let of_ended = of_ended.into_iter().collect();
        Sound {
            _h: h,
            dir,
            ends,
            stays,
            of_ended,
        }
    }

    /// The Swarm of each row that has one.
    fn swarms(db: &Connection) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for table in TABLES {
            let Some(column) = swarm_column(db, table) else {
                continue;
            };
            let sql = format!("SELECT rowid, {column} FROM {table} NOT INDEXED");
            let mut q = db.prepare(&sql).unwrap();
            let mut rows = q.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                let (row, swarm): (i64, String) = (r.get(0).unwrap(), r.get(1).unwrap());
                out.insert(format!("{table} {row}"), swarm);
            }
        }
        assert!(out.len() > 60, "{out:?}");
        out
    }

    fn swarm_column(db: &Connection, table: &str) -> Option<String> {
        let sql = format!(
            "SELECT name FROM pragma_table_info('{table}') WHERE name IN ('swarm', 'swarm_id')"
        );
        texts(db, &sql).pop()
    }

    /// Runs `one` for every case, a few at a time.
    fn each<T: Sync>(cases: &[T], one: impl Fn(&T) + Sync) {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    while let Some(case) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                        one(case);
                    }
                });
            }
        });
    }

    fn damages() -> [(&'static str, Sql); 6] {
        [
            ("null", Sql::Null),
            ("text", Sql::Text("zz".into())),
            ("empty", Sql::Text(String::new())),
            ("blob", Sql::Blob(vec![b'{'])),
            ("negative", Sql::Integer(-1)),
            ("huge", Sql::Integer(i64::MAX)),
        ]
    }

    /// A live row that says that it has ended, without the other values of an end.
    const ENDS: [(&str, &str, &[&str]); 7] = [
        (
            "deliveries",
            "state",
            &["expired", "failed", "consumed", "handed_off"],
        ),
        ("intents", "state", &["done", "failed", "cancelled"]),
        ("lineage", "state", &["terminated", "active"]),
        ("proposals", "state", &["approved", "rejected", "expired"]),
        ("credentials", "state", &["revoked", "expired"]),
        ("sessions", "end_reason", &["revoked"]),
        ("lineage", "terminated_reason", &["removed"]),
    ];

    /// Another value that is allowed there, which no kernel can tell from a sound one.
    const ALLOWED: [(&str, &str, &str); 4] = [
        ("sessions", "member", "text"),
        ("deliveries", "sender", "text"),
        ("lineage", "member_id", "text"),
        ("intents", "depends_on", "empty"),
    ];

    fn a_repair_brings_nothing_of_the_holder_back(p: Part) {
        let sound = sound();
        let file = sound.dir.join("ledger.sqlite3");
        let db = open(&file);
        let mut cases = Vec::new();
        for table in TABLES {
            let columns = texts(
                &db,
                &format!("SELECT name FROM pragma_table_info('{table}')"),
            );
            let rows = texts(
                &db,
                &format!("SELECT CAST(rowid AS TEXT) FROM {table} ORDER BY rowid"),
            );
            for row in &rows {
                for column in &columns {
                    let cell = (table, row.parse().unwrap(), column.clone());
                    let was = value(&db, &cell).unwrap();
                    for (name, to) in damages() {
                        if to != was && !ALLOWED.contains(&(table, column.as_str(), name)) {
                            cases.push((cell.clone(), name, to, was.clone()));
                        }
                    }
                    let ends = ENDS.iter().filter(|e| e.0 == table && e.1 == column);
                    // With the time of an end it is another sound row, and no damage.
                    let over = table == "deliveries"
                        && value(&db, &(table, cell.1, "terminal_at".to_owned()))
                            != Some(Sql::Null);
                    for name in ends.filter(|_| !over).flat_map(|e| e.2) {
                        let to = Sql::Text((*name).to_owned());
                        if to != was {
                            cases.push((cell.clone(), *name, to, was.clone()));
                        }
                    }
                }
            }
        }
        let cases = p.take(cases);
        let of_swarm = swarms(&db);
        drop(db);
        let wrong = Mutex::new(Vec::new());
        let ran = AtomicUsize::new(0);
        each(&cases, |(cell, name, to, was)| {
            let (table, row, column) = cell;
            let case = format!("{table}.{column} row {row} {name}");
            let at = copy(&sound.dir);
            let file = at.0.join("ledger.sqlite3");
            put(&file, cell, to);
            let damaged = row_of(&file, cell);
            if rotate(&at.0).is_err() {
                return;
            }
            ran.fetch_add(1, Ordering::Relaxed);
            // The repair gives back what the rotation did not write itself.
            if is_damaged(&file, cell, to, &damaged) {
                put(&file, cell, was);
            }
            let left = alive(&file);
            let back: Vec<&String> = sound
                .ends
                .intersection(&left)
                // What cannot be found as the work of a member that ended is closed by the
                // next start: `a_member_of_the_holder_does_not_start_after_a_repair`.
                .filter(|r| {
                    !(sound.of_ended.contains(*r) && ["intents", "lineage"].contains(table))
                })
                .collect();
            if !back.is_empty() {
                wrong
                    .lock()
                    .unwrap()
                    .push(format!("{case}: {back:?} is alive"));
            }
            // Damage takes nothing with it in another Swarm. A driver whose own ID cannot be
            // read vouches for nothing any more.
            let own = of_swarm.get(&format!("{table} {row}"));
            let lost: Vec<&String> = (sound.stays.difference(&left))
                .filter(|r| own.is_some() && of_swarm.get(*r) != own)
                .collect();
            if !lost.is_empty() {
                let text = format!("{case}: {lost:?} of the other Swarm ended");
                wrong.lock().unwrap().push(text);
            }
        });
        // The others are values that no kernel opens.
        // More than 3000 over all parts.
        let ran = ran.load(Ordering::Relaxed);
        assert!(ran.saturating_mul(p.of) > 3000, "{ran}");
        println!("{ran} of {} cases", cases.len());
        let wrong = wrong.into_inner().unwrap();
        assert!(
            wrong.is_empty(),
            "{} {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(80)]
        );
    }

    in_parts!(a_repair_brings_nothing_of_the_holder_back: part_0 part_1 part_2 part_3 part_4);

    /// Work for a member that ended, or a member whose work ended, that damage kept open: the
    /// start after the repair closes it before a driver is offered it.
    fn a_member_of_the_holder_does_not_start_after_a_repair(p: Part) {
        let sound = sound();
        let db = open(&sound.dir.join("ledger.sqlite3"));
        let mut cases = Vec::new();
        for table in ["lineage", "intents"] {
            let columns = texts(
                &db,
                &format!("SELECT name FROM pragma_table_info('{table}')"),
            );
            let rows = format!(
                "SELECT CAST(rowid AS TEXT) FROM {table}
                 WHERE member_id IN ('a-direct', 'a-approved') ORDER BY rowid"
            );
            for row in texts(&db, &rows) {
                for column in &columns {
                    let cell = (table, row.parse().unwrap(), column.clone());
                    let was = value(&db, &cell).unwrap();
                    for (name, to) in damages() {
                        if to != was {
                            cases.push((cell.clone(), name, to, was.clone()));
                        }
                    }
                }
            }
        }
        let cases = p.take(cases);
        let wrong = Mutex::new(Vec::new());
        let ran = AtomicUsize::new(0);
        each(&cases, |(cell, name, to, was)| {
            let h = world();
            let dir = h.service.store().dir().unwrap().to_owned();
            let file = file_of(&h);
            put(&file, cell, to);
            let damaged = row_of(&file, cell);
            if rotate(&dir).is_err() {
                return;
            }
            ran.fetch_add(1, Ordering::Relaxed);
            if is_damaged(&file, cell, to, &damaged) {
                put(&file, cell, was);
            }
            // The rotation settles the work of a row by the name that it reads there. The
            // repair takes that name out of every row (SPEC §15.11).
            if cell.2 == "member_id"
                && let (rusqlite::types::Value::Text(to), rusqlite::types::Value::Text(was)) =
                    (to, was)
                && to.parse::<swarm_kernel_core::ids::MemberId>().is_ok()
            {
                let sql = "UPDATE intents SET member_id = ?2 WHERE member_id = ?1";
                open(&file).execute(sql, [to, was]).unwrap();
            }
            let work = "SELECT intent_id || ' ' || swarm_id || ' ' || member_id FROM intents
                WHERE member_id IN ('a-direct', 'a-approved') AND kind = 'create'";
            let work = texts(&open(&file), work);
            let mut w = World {
                h: h.restart().unwrap(),
                ops: 1000,
            };
            for swarm in SWARMS {
                assert!(
                    w.h.service.is_served(&swarm.parse().unwrap()),
                    "{cell:?} {name}"
                );
            }
            for label in ["a", "b"] {
                for swarm in SWARMS {
                    let op = w.op();
                    w.driver(
                        label,
                        "driver.attach",
                        &json!({"swarm_id": swarm,
                        "worker_generation": 9, "binding_kinds": ["paseo"],
                        "operation_id": op}),
                    );
                    for i in &work {
                        let [id, of, member] = i.split(' ').collect::<Vec<_>>()[..] else {
                            panic!("{i}")
                        };
                        let op = w.op();
                        let p = json!({"swarm_id": of, "member_id": member, "intent_id": id,
                            "binding": {"kind": "paseo", "handle": "late"}, "operation_id": op});
                        let conn = ConnectionId(if label == "a" { 1 } else { 2 });
                        let c = w.h.caller(label).unwrap().on(conn);
                        let r = w.h.call(&c, "session.bind", &p);
                        if r.code().is_none() {
                            wrong
                                .lock()
                                .unwrap()
                                .push(format!("{cell:?} {name}: {i} is bound"));
                        }
                    }
                    let got = w.driver(label, "driver.intents", &json!({"swarm_id": swarm}));
                    for i in got["intents"].as_array().unwrap() {
                        let member = i["member_id"].as_str().unwrap();
                        if member.starts_with("a-") && i["kind"] != "cleanup" {
                            wrong.lock().unwrap().push(format!("{cell:?} {name}: {i}"));
                        }
                    }
                }
            }
        });
        // More than 100 over all parts.
        let ran = ran.load(Ordering::Relaxed);
        assert!(ran.saturating_mul(p.of) > 100, "{ran}");
        let wrong = wrong.into_inner().unwrap();
        assert!(
            wrong.is_empty(),
            "{} {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(20)]
        );
    }

    in_parts!(a_member_of_the_holder_does_not_start_after_a_repair: part_0 part_1 part_2);

    /// The row of a member that has not started is missing. Its `create` is offered to nobody,
    /// neither before the rotation nor after it: whoever carried it out would start an agent
    /// with the launch and the prompt that the holder chose.
    #[test]
    fn a_create_whose_member_is_missing_is_offered_to_nobody() {
        let mut asked = Vec::new();
        for member in ["a-direct", "a-approved"] {
            for swarm in SWARMS {
                let h = world();
                let dir = h.service.store().dir().unwrap().to_owned();
                let file = file_of(&h);
                let sql = format!(
                    "DELETE FROM lineage WHERE member_id = '{member}' AND swarm_id = '{swarm}'"
                );
                if open(&file).execute(&sql, []) == Ok(0) {
                    continue;
                }
                rotate(&dir).unwrap();
                let mut w = World {
                    h: h.restart().unwrap(),
                    ops: 1000,
                };
                let served = w.h.service.is_served(&swarm.parse().unwrap());
                if !served {
                    continue;
                }
                asked.push(member);
                for label in ["a", "b"] {
                    let op = w.op();
                    let p = json!({"swarm_id": swarm, "worker_generation": 9,
                        "binding_kinds": ["paseo"], "operation_id": op});
                    w.driver(label, "driver.attach", &p);
                    let got = w.driver(label, "driver.intents", &json!({"swarm_id": swarm}));
                    for i in got["intents"].as_array().unwrap() {
                        assert!(
                            i["member_id"] != member || i["kind"] == "cleanup",
                            "{label} is offered {i}"
                        );
                    }
                }
            }
        }
        // Without the row of the other one its Swarm is not served, so nobody is offered
        // anything there.
        assert_eq!(asked, ["a-approved"]);
    }

    /// What driver B hands out of the holder, and whether `session` can send there.
    fn sends(h: H, session: &str) -> Option<String> {
        let mut w = World { h, ops: 1000 };
        if !w.h.service.is_served(&SWARM.parse().unwrap()) {
            return None;
        }
        let op = w.op();
        let p = json!({"swarm_id": SWARM, "worker_generation": 9,
            "binding_kinds": ["paseo"], "operation_id": op});
        w.driver("b", "driver.attach", &p);
        let p = json!({"swarm_id": SWARM, "from": {"session_id": session, "epoch": 1},
            "to": "bob", "thread_id": "t", "summary": "s", "body": "HOLDER",
            "idempotency_key": "late"});
        let c = w.h.caller("b").unwrap().on(ConnectionId(2));
        let r = w.h.call(&c, "message.send", &p);
        r.code().is_none().then(|| "sent".to_owned())
    }

    /// The start of a member that runs cannot be read. Its session counts all the same: the
    /// member cannot act after the rotation, before a repair or after it.
    #[test]
    fn a_member_whose_start_cannot_be_read_does_not_act() {
        let mut cases = Vec::new();
        for member in ["kid", "grandkid", "adopted"] {
            for column in ["activated_at", "activated_epoch", "state"] {
                for (name, to) in damages() {
                    for repair in [false, true] {
                        cases.push((member, column, name, to.clone(), repair));
                    }
                }
            }
            cases.push((member, "row", "missing", Sql::Null, false));
        }
        let wrong = Mutex::new(Vec::new());
        let ran = AtomicUsize::new(0);
        let served = AtomicUsize::new(0);
        each(&cases, |(member, column, name, to, repair)| {
            let h = world();
            let dir = h.service.store().dir().unwrap().to_owned();
            let file = file_of(&h);
            let one = |sql: &str| texts(&open(&file), sql).pop().unwrap();
            let row = one(&format!(
                "SELECT CAST(rowid AS TEXT) FROM lineage WHERE member_id = '{member}'"
            ));
            let session = one(&format!(
                "SELECT session_id FROM sessions WHERE member = '{member}'"
            ));
            if *column == "row" {
                let sql = format!("DELETE FROM lineage WHERE rowid = {row}");
                assert_eq!(open(&file).execute(&sql, []), Ok(1));
                rotate(&dir).unwrap();
                let h = h.restart().unwrap();
                eprintln!(
                    "{member}: served {}",
                    h.service.is_served(&SWARM.parse().unwrap())
                );
                if let Some(text) = sends(h, &session) {
                    wrong
                        .lock()
                        .unwrap()
                        .push(format!("{member} without a row: {text}"));
                }
                return;
            }
            let cell = ("lineage", row.parse().unwrap(), (*column).to_owned());
            let was = value(&open(&file), &cell).unwrap();
            put(&file, &cell, to);
            let damaged = row_of(&file, &cell);
            if rotate(&dir).is_err() {
                return;
            }
            ran.fetch_add(1, Ordering::Relaxed);
            if *repair && is_damaged(&file, &cell, to, &damaged) {
                put(&file, &cell, &was);
            }
            let h = h.restart().unwrap();
            if !h.service.is_served(&SWARM.parse().unwrap()) {
                assert!(!repair, "{member}.{column} {name}: a repair helps");
                return;
            }
            served.fetch_add(1, Ordering::Relaxed);
            if let Some(text) = sends(h, &session) {
                let text = format!("{member}.{column} {name}, repaired: {repair}: {text}");
                wrong.lock().unwrap().push(text);
            }
        });
        let (ran, served) = (ran.into_inner(), served.into_inner());
        assert!(ran > 40 && served > 25, "{ran} {served}");
        let wrong = wrong.into_inner().unwrap();
        assert!(wrong.is_empty(), "sent: {} {wrong:#?}", wrong.len());
    }

    /// Takes one row out of one index. The row is deleted and written again, while the index
    /// stands for that of a helper table, which gets the entry instead.
    fn lose(file: &Path, index: &str, table: &str, row: i64) {
        let db = open(file);
        let columns = texts(
            &db,
            &format!("SELECT name FROM pragma_table_info('{table}')"),
        )
        .join(", ");
        let keys = format!("SELECT 'k' || seqno FROM pragma_index_info('{index}')");
        let keys = texts(&db, &keys).join(", ");
        db.execute_batch(&format!(
            "CREATE TABLE helper ({keys}, UNIQUE ({keys}));
             CREATE TABLE kept AS SELECT rowid AS id, {columns} FROM {table} WHERE rowid = {row};
             DELETE FROM {table} WHERE rowid = {row};"
        ))
        .unwrap();
        let root = |name: &str| -> i64 {
            let sql = "SELECT rootpage FROM sqlite_schema WHERE name = ?1";
            db.query_row(sql, [name], |r| r.get(0)).unwrap()
        };
        let (own, other) = (root(index), root("sqlite_autoindex_helper_1"));
        let point = |to: i64| {
            let set = "UPDATE sqlite_schema SET rootpage = ?1 WHERE name = ?2";
            db.execute_batch("PRAGMA writable_schema = ON").unwrap();
            db.execute(set, rusqlite::params![to, index]).unwrap();
            db.execute_batch("PRAGMA writable_schema = RESET").unwrap();
        };
        point(other);
        db.execute_batch(&format!(
            "INSERT INTO {table} (rowid, {columns}) SELECT id, {columns} FROM kept"
        ))
        .unwrap();
        point(own);
        db.execute_batch("DROP TABLE helper; DROP TABLE kept")
            .unwrap();
    }

    /// Beside an index that lost a row the rotation ends the same as on a sound ledger, or it
    /// fails and nothing has changed (SPEC §15.11), so that the old token is not half dead.
    #[test]
    fn an_index_that_lost_a_row_hides_nothing_of_the_holder() {
        let sound = sound();
        let file = sound.dir.join("ledger.sqlite3");
        let db = open(&file);
        let mut cases = Vec::new();
        for table in TABLES {
            let rows = texts(&db, &format!("SELECT CAST(rowid AS TEXT) FROM {table}"));
            let indexes = format!(
                "SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = '{table}'"
            );
            for index in texts(&db, &indexes) {
                for row in &rows {
                    cases.push((table, index.clone(), row.parse::<i64>().unwrap()));
                }
            }
        }
        let token = |file: &Path| {
            let sql = format!(
                "SELECT quote(token_hash) || epoch FROM principals NOT INDEXED
                 WHERE principal_id = '{DRV_A}'"
            );
            texts(&open(file), &sql)
        };
        let (old, all) = (token(&file), alive(&file));
        let wrong = Mutex::new(Vec::new());
        let ran = AtomicUsize::new(0);
        each(&cases, |(table, index, row)| {
            let at = copy(&sound.dir);
            let file = at.0.join("ledger.sqlite3");
            lose(&file, index, table, *row);
            assert_eq!(alive(&file), all, "{index} {row}");
            let done = rotate(&at.0);
            let left = alive(&file);
            let as_whole = if done.is_err() {
                left == all && token(&file) == old
            } else {
                ran.fetch_add(1, Ordering::Relaxed);
                left == sound.stays && token(&file) != old
            };
            if !as_whole {
                wrong
                    .lock()
                    .unwrap()
                    .push(format!("{index} row {row}: {done:?}"));
            }
        });
        assert!(ran.load(Ordering::Relaxed) > 50, "{ran:?}");
        let wrong = wrong.into_inner().unwrap();
        assert!(
            wrong.is_empty(),
            "{} {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(40)]
        );
    }

    /// A row that is missing spares nothing that names it, in no Swarm.
    #[test]
    fn a_missing_row_spares_nothing_of_the_holder() {
        let sound = sound();
        let db = open(&sound.dir.join("ledger.sqlite3"));
        let mut cases = Vec::new();
        for table in TABLES {
            for row in texts(&db, &format!("SELECT CAST(rowid AS TEXT) FROM {table}")) {
                cases.push((table, row));
            }
        }
        let wrong = Mutex::new(Vec::new());
        let of_swarm = swarms(&db);
        let ran = AtomicUsize::new(0);
        each(&cases, |(table, row)| {
            let at = copy(&sound.dir);
            let file = at.0.join("ledger.sqlite3");
            let sql = format!("DELETE FROM {table} WHERE rowid = {row}");
            assert_eq!(open(&file).execute(&sql, []), Ok(1));
            if rotate(&at.0).is_err() {
                // Without the row of the driver there is nothing to rotate.
                assert_eq!(*table, "principals");
                return;
            }
            ran.fetch_add(1, Ordering::Relaxed);
            let left = alive(&file);
            let back: Vec<&String> = (sound.ends.intersection(&left))
                .filter(|r| !(*table == "lineage" && sound.of_ended.contains(*r)))
                .collect();
            if !back.is_empty() {
                wrong
                    .lock()
                    .unwrap()
                    .push(format!("{table} {row}: {back:?} is alive"));
            }
            // It takes nothing with it in another Swarm.
            let own = of_swarm.get(&format!("{table} {row}"));
            let lost: Vec<&String> = (sound.stays.difference(&left))
                .filter(|r| own.is_some() && of_swarm.get(*r) != own)
                .collect();
            if !lost.is_empty() {
                let text = format!("{table} {row}: {lost:?} of the other Swarm ended");
                wrong.lock().unwrap().push(text);
            }
        });
        assert_eq!(ran.load(Ordering::Relaxed).saturating_add(1), cases.len());
        let wrong = wrong.into_inner().unwrap();
        assert!(wrong.is_empty(), "{} {wrong:#?}", wrong.len());
    }

    /// Work that nobody leased stays only when the whole row says so: without a lease, but in
    /// a state that only a lease gives, it may be the holder's.
    #[test]
    fn work_whose_row_contradicts_itself_counts_as_leased() {
        let sound = sound();
        let file = sound.dir.join("ledger.sqlite3");
        let row = "SELECT CAST(rowid AS TEXT) FROM intents WHERE member_id = 'b-late'";
        for row in texts(&open(&file), row) {
            let set = |sets: &str| {
                let at = copy(&sound.dir);
                let file = at.0.join("ledger.sqlite3");
                let sql = format!("UPDATE intents SET {sets} WHERE rowid = {row}");
                assert_eq!(open(&file).execute(&sql, []), Ok(1));
                rotate(&at.0).unwrap();
                let sql = format!("SELECT state FROM intents WHERE rowid = {row}");
                texts(&open(&file), &sql).remove(0)
            };
            assert_eq!(set("state = 'pending'"), "pending");
            for sets in [
                "state = 'uncertain'",
                "state = 'dispatching'",
                "state = 'zz'",
                "lease_epoch = 1",
                "lease_driver = 'zz', lease_driver_epoch = 1, lease_idempotent = 0,
                 lease_attach_epoch = 1",
                "settled_at = 1",
            ] {
                assert_eq!(set(sets), "failed", "{sets}");
            }
        }
    }

    /// The state of the generation `member` in each Swarm.
    fn states(file: &Path, member: &str) -> Vec<String> {
        let sql = format!(
            "SELECT state FROM lineage WHERE member_id = '{member}' ORDER BY swarm_id, generation"
        );
        texts(&open(file), &sql)
    }

    /// Two drivers spawned the same member ID in the same millisecond, each in its own Swarm.
    /// What is known of one says nothing about the other, also when its `create` is gone.
    #[test]
    fn the_same_member_of_another_swarm_spares_nobody() {
        for (own, other) in [(0, 1), (1, 0)] {
            for gone in [None, Some(own), Some(other)] {
                let mut w = World {
                    h: world(),
                    ops: 5000,
                };
                w.spawn("a", own, 0, "twin", "codex");
                w.spawn("b", other, 2, "twin", "codex");
                let file = file_of(&w.h);
                assert_eq!(states(&file, "twin"), ["admitted", "admitted"]);
                if let Some(of) = gone {
                    let sql = format!(
                        "DELETE FROM intents WHERE member_id = 'twin' AND swarm_id = '{}'",
                        SWARMS[of]
                    );
                    assert_eq!(open(&file).execute(&sql, []), Ok(1));
                }
                rotate(w.h.service.store().dir().unwrap()).unwrap();
                let mut want = ["admitted"; 2];
                want[own] = "terminated";
                assert_eq!(states(&file, "twin"), want, "gone {gone:?}");
            }
        }
    }

    /// A generated member that a switch brought and that has no session yet is nobody's
    /// spawn. The list of its ID says so, and no switch, answer or time does.
    #[test]
    fn a_member_that_a_switch_brought_stays() {
        let digest = format!("sha256:{}", "aa".repeat(32));
        let begin = |import: &str| {
            json!({"swarm_id": SWARM, "operation_id": "op", "to": "kernel",
                "expected_mode_revision": 0, "expected_policy_revision": 1,
                "drain_timeout_ms": 60_000,
                "host": {"control_revision": 7, "worker_ref": "worker-1",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
                "manifest_digest": digest, "manifest_count": 0,
                "import": [import], "parentless_generated": []})
            .to_string()
        };
        let committed = i64::try_from(NOW).unwrap();
        for (list, stays) in [
            (Some("[]".to_owned()), true),
            (Some(format!("[\"{DRV_B}\"]")), true),
            (Some(format!("[\"{DRV_A}\"]")), false),
            (Some(format!("[\"{DRV_A}\",\"{DRV_B}\"]")), false),
            (Some("[".to_owned()), false),
            (None, false),
        ] {
            for (name, switches) in [
                ("no switch", vec![]),
                ("this one", vec![(0, "guest", committed)]),
                ("another member", vec![(0, "other", committed)]),
                ("another time", vec![(0, "guest", committed - 1)]),
                ("another Swarm", vec![(1, "guest", committed)]),
                (
                    "a later one that cannot be read",
                    vec![(0, "guest", committed), (0, "", committed)],
                ),
            ] {
                let h = world();
                let file = file_of(&h);
                let db = open(&file);
                // As `a-direct` stands.
                let columns = texts(&db, "SELECT name FROM pragma_table_info('lineage')");
                let taken: Vec<String> = columns
                    .iter()
                    .map(|c| {
                        if c == "member_id" {
                            "'guest'".to_owned()
                        } else {
                            c.clone()
                        }
                    })
                    .collect();
                let sql = format!(
                    "INSERT INTO lineage ({}) SELECT {} FROM lineage
                     WHERE member_id = 'a-direct' AND swarm_id = '{SWARM}'",
                    columns.join(", "),
                    taken.join(", ")
                );
                assert_eq!(db.execute(&sql, []), Ok(1));
                let sql = "INSERT INTO used_members (swarm_id, member_id, asked_by)
                    VALUES (?1, 'guest', ?2)";
                assert_eq!(
                    db.execute(
                        sql,
                        rusqlite::params![SWARM, list.clone().unwrap_or_default()]
                    ),
                    Ok(1)
                );
                db.execute("DELETE FROM paseo_swarm_transitions", [])
                    .unwrap();
                for (n, (swarm, import, at)) in switches.iter().enumerate() {
                    let params = if import.is_empty() {
                        "{".to_owned()
                    } else {
                        begin(import)
                    };
                    let sql = "INSERT INTO paseo_swarm_transitions (transition_id, swarm_id,
                            operation_id, from_authority, to_authority, phase, started_at,
                            drain_deadline, committed_at, begin_params, mode_revision, principal,
                            policy_revision, lineage_revision, placement_revision, closed_at)
                        VALUES (?1, ?2, 'op', 'native', 'kernel', 'committed', 1, 1, ?3, ?4, ?5,
                            'op_0123456789ABCDEFGHJKMNPQRS', 0, 0, 0, 1)";
                    let n = i64::try_from(n).unwrap();
                    let id = format!("trn_{n}123456789ABCDEFGHJKMNPQRS");
                    let values =
                        rusqlite::params![id, SWARMS[*swarm], at, params.into_bytes(), n + 1];
                    assert_eq!(db.execute(sql, values), Ok(1));
                }
                drop(db);
                rotate(h.service.store().dir().unwrap()).unwrap();
                let want = if stays { "admitted" } else { "terminated" };
                assert_eq!(states(&file, "guest"), [want], "{name} {list:?}");
            }
        }
    }

    fn service(dir: &Path) -> Option<Service<SqliteStore>> {
        let store = SqliteStore::open(dir, Arc::new(NoFaults)).ok()?;
        let mut out = Service::without_leases(
            store,
            Arc::new(ManualClock::new(WallMs(NOW + 2))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(NoFaults),
            Config::new(NodeId::from_u128(0)),
        );
        out.mark_damaged().unwrap();
        Some(out)
    }

    /// Accepts all that waits in the first Swarm, as `session accept --all` does.
    fn accept(service: &mut Service<SqliteStore>) -> Result<(usize, u64), String> {
        let swarm = SWARM.parse().unwrap();
        if !service.serves(&swarm) {
            return Err("the Swarm is not served".to_owned());
        }
        let shown = service
            .store()
            .show_sessions(&swarm)
            .map_err(|e| format!("{e:?}"))?;
        let seen: Vec<SeenSession> = shown
            .iter()
            .filter(|s| s.sound)
            .filter_map(|s| {
                Some(SeenSession {
                    member: s.member.clone()?,
                    session: s.session?,
                    epoch: s.epoch?,
                    suspended: s.suspended??,
                })
            })
            .collect();
        let op = OP.parse().unwrap();
        let store = service.store_mut();
        match swarm_kernel_testkit::harness::accept_sessions(
            store,
            &op,
            1,
            &swarm,
            &seen,
            WallMs(NOW + 2),
        ) {
            Ok(Acceptance::Done { still_suspended }) => Ok((seen.len(), still_suspended)),
            other => Err(format!("{other:?}")),
        }
    }

    /// A human can go on in one Swarm while another one is damaged, and nothing of the damaged
    /// one is accepted.
    #[test]
    fn damage_of_another_swarm_does_not_stop_the_accept() {
        let sound = sound();
        rotate(&sound.dir).unwrap();
        let db = open(&sound.dir.join("ledger.sqlite3"));
        let marks = "SELECT 'x' FROM sessions NOT INDEXED WHERE suspended > 0";
        // lead, alice, `a-active` and the three at driver B in the first Swarm, lead and alice
        // in the other one.
        assert_eq!(texts(&db, marks).len(), 8);
        let mut cases = Vec::new();
        for table in TABLES {
            let Some(of) = swarm_column(&db, table) else {
                continue;
            };
            let columns = texts(
                &db,
                &format!("SELECT name FROM pragma_table_info('{table}')"),
            );
            let rows = format!("SELECT CAST(rowid AS TEXT) FROM {table} WHERE {of} = '{SWARM2}'");
            for row in texts(&db, &rows) {
                for column in columns.iter().filter(|c| **c != of) {
                    let cell: Cell = (table, row.parse().unwrap(), column.clone());
                    let was = value(&db, &cell).unwrap();
                    for (name, to) in damages() {
                        if to != was {
                            cases.push((cell.clone(), name, to));
                        }
                    }
                }
            }
        }
        drop(db);
        let wrong = Mutex::new(Vec::new());
        let ran = AtomicUsize::new(0);
        let marked = AtomicUsize::new(0);
        each(&cases, |(cell, name, to)| {
            let at = copy(&sound.dir);
            let file = at.0.join("ledger.sqlite3");
            put(&file, cell, to);
            let Some(mut service) = service(&at.0) else {
                return;
            };
            ran.fetch_add(1, Ordering::Relaxed);
            if !service.serves(&SWARM2.parse().unwrap()) {
                marked.fetch_add(1, Ordering::Relaxed);
            }
            let before = texts(&open(&file), marks).len();
            let done = accept(&mut service);
            let after = texts(&open(&file), marks).len();
            if done != Ok((6, 0)) || after.saturating_add(6) != before {
                let text = format!("{cell:?} {name}: {done:?}, {before} to {after} marks");
                wrong.lock().unwrap().push(text);
            }
        });
        let wrong = wrong.into_inner().unwrap();
        assert!(wrong.is_empty(), "{} {wrong:#?}", wrong.len());
        // The others are values that no kernel opens.
        assert!(ran.load(Ordering::Relaxed) > 400, "{ran:?}");
        assert!(marked.load(Ordering::Relaxed) > 100, "{marked:?}");
    }

    /// A session of a `native` Swarm whose owner nobody can read is suspended. After a repair
    /// a human accepts it, and it works as before.
    #[test]
    fn an_owner_that_is_repaired_can_be_accepted_in_a_native_swarm() {
        let h = first_world().0.h;
        let dir = h.service.store().dir().unwrap().to_owned();
        let file = file_of(&h);
        let native = "UPDATE swarm_authority SET authority = 'native'";
        open(&file).execute(native, []).unwrap();
        let row = "SELECT CAST(rowid AS TEXT) FROM sessions WHERE session_id = ?1";
        let row: String = open(&file)
            .query_row(row, [session(0, 2)], |r| r.get(0))
            .unwrap();
        let cell: Cell = ("sessions", row.parse().unwrap(), "driver".to_owned());
        let was = value(&open(&file), &cell).unwrap();
        assert_eq!(was, Sql::Text(DRV_B.into()));
        put(&file, &cell, &Sql::Text("zz".into()));
        rotate(&dir).unwrap();
        let mut service = service(&dir).unwrap();
        // It waits, and nobody can accept it like that. The three of driver A can be accepted.
        assert_eq!(accept(&mut service), Ok((3, 1)));
        put(&file, &cell, &was);
        let mut service = self::service(&dir).unwrap();
        assert_eq!(accept(&mut service), Ok((1, 0)));
        let open_ones = "SELECT member FROM sessions WHERE swarm_id = ?1 AND ended_at IS NULL
                         AND replaced_at IS NULL AND suspended = 0 ORDER BY member";
        let db = open(&file);
        let mut q = db.prepare(open_ones).unwrap();
        let left: Vec<String> = q
            .query_map([SWARM], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            left,
            ["a-active", "alice", "b-active", "bob", "carol", "lead"]
        );
    }
}
