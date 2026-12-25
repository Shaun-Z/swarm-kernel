//! DAMAGE-CONTAIN-2c, D5 part 2: an index that lost a row leaves nothing alive that an
//! answer says has ended. Every row of the tables that carry power is taken out of every
//! index in turn, and each operation that takes power away runs: it fails, or it ends what
//! it ends on a sound ledger. SQLite only, and without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch};
    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, WallMs};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const PAL: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// What holds or gives power, and the condition for it.
    const LIVE: [(&str, &str, &str); 8] = [
        (
            "sessions",
            "session_id",
            "ended_at IS NULL AND replaced_at IS NULL",
        ),
        ("credentials", "credential_id", "state = 'live'"),
        ("lineage", "member_id", "state <> 'terminated'"),
        ("principals", "principal_id", "revoked = 0"),
        ("grants", "principal", "1"),
        ("driver_attachments", "driver", "1"),
        ("deliveries", "recipient", "state = 'dispatching'"),
        ("intents", "kind || ' ' || member_id", "state = 'leased'"),
    ];

    /// `driver_a` owns the sessions of `lead` and `kid`, `driver_b` that of `pal`; `kid`
    /// and `pal` are generated. A delivery to each of them is leased. Credentials: 1 and 2
    /// of `kid`, 3 of `pal`, 4 of `lead`.
    fn harness() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let generated = |id: &str| {
            json!({"member_id": id, "parent_member_id": "lead", "provider": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1,
                "grants": [{"capability": "team.message", "scope": "*"}]})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "provider": "claude"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_providers": ["codex"]}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "lineage": [generated("kid"), generated("pal")],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1},
                {"session_id": PAL, "member_id": "pal", "driver_id": DRV_B, "epoch": 1}]
        }))
        .unwrap();
        for who in ["driver_a", "driver_b"] {
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "att"});
            call(&mut h, who, "driver.attach", &attach).unwrap();
        }
        for (n, member, session) in [
            (1, "kid", KID),
            (2, "kid", KID),
            (3, "pal", PAL),
            (4, "lead", LEAD),
        ] {
            let new = NewCredential {
                credential: Credential {
                    credential_id: id(n),
                    swarm: h.swarm,
                    member: member.parse().unwrap(),
                    session: session.parse().unwrap(),
                    epoch: Epoch::new(1).unwrap(),
                    ceiling: None,
                    issued_by: PrincipalRef::Operator(OP.parse().unwrap()),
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
            let store = h.service.store_mut();
            store.issue_credential(new, WallMs(NOW)).unwrap();
        }
        for to in ["kid", "pal"] {
            let send = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": to});
            call(&mut h, "driver_a", "message.send", &send).unwrap();
        }
        for who in ["driver_a", "driver_b"] {
            let got = call(&mut h, who, "driver.lease", &json!({"max": 8})).unwrap();
            assert_eq!(got["leases"].as_array().unwrap().len(), 1, "{got}");
        }
        h
    }

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, String> {
        let mut c = h.caller(who).unwrap().on(ConnectionId(1));
        c.credential_epoch = Some(1);
        let r = h.call_at(&c, Version::V0_4, method, p);
        match r.code() {
            None => Ok(Value::Object(r.ok().unwrap().clone())),
            Some(code) => Err(code.to_owned()),
        }
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        c
    }

    fn texts(c: &Connection, sql: &str) -> Vec<String> {
        let mut s = c.prepare(sql).unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// What is alive, read from the tables.
    fn alive(h: &H) -> Vec<String> {
        let db = raw(h);
        let of = |(table, name, live): &(&str, &str, &str)| {
            texts(
                &db,
                &format!(
                    "SELECT '{table} ' || {name} FROM {table} NOT INDEXED WHERE {live} ORDER BY 1"
                ),
            )
        };
        LIVE.iter().flat_map(of).collect()
    }

    /// Every index of the tables in [`LIVE`], with its table and each row.
    fn cases(h: &H) -> Vec<(String, String, i64)> {
        let db = raw(h);
        let mut out = Vec::new();
        for (table, ..) in LIVE {
            let indexes = texts(
                &db,
                &format!("SELECT name FROM pragma_index_list('{table}')"),
            );
            let rows = texts(&db, &format!("SELECT CAST(rowid AS TEXT) FROM {table}"));
            for index in &indexes {
                for row in &rows {
                    out.push((index.clone(), table.to_owned(), row.parse().unwrap()));
                }
            }
        }
        out
    }

    /// Takes one row out of one index. The row is deleted and written again, while the index
    /// stands for that of a helper table, which gets the entry instead.
    fn lose(h: &H, index: &str, table: &str, row: i64) {
        let db = raw(h);
        let columns = texts(
            &db,
            &format!("SELECT name FROM pragma_table_info('{table}')"),
        );
        let columns = columns.join(", ");
        let n = texts(
            &db,
            &format!("SELECT CAST(seqno AS TEXT) FROM pragma_index_info('{index}')"),
        )
        .len();
        let keys: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        let keys = keys.join(", ");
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
        drop(db);
        let point = |to: i64| {
            let db = raw(h);
            let version: i64 = db
                .query_row("PRAGMA schema_version", [], |r| r.get(0))
                .unwrap();
            db.execute_batch(&format!(
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET rootpage = {to} WHERE name = '{index}';
                 PRAGMA schema_version = {}",
                version.wrapping_add(1)
            ))
            .unwrap();
        };
        point(other);
        raw(h)
            .execute_batch(&format!(
                "INSERT INTO {table} (rowid, {columns}) SELECT id, {columns} FROM kept"
            ))
            .unwrap();
        point(own);
        raw(h)
            .execute_batch("DROP TABLE helper; DROP TABLE kept")
            .unwrap();
    }

    /// Whether the index lost the row, by SQLite's own comparison. A partial index that did
    /// not have it lost nothing.
    fn lost(h: &H) -> bool {
        texts(&raw(h), "PRAGMA integrity_check") != ["ok"]
    }

    /// The driver that holds the lease of a delivery cannot report on it.
    fn lapses_later(h: &mut H) {
        let (delivery, epoch, to): (String, i64, String) = raw(h)
            .query_row(
                "SELECT delivery_id, lease_epoch, recipient FROM deliveries NOT INDEXED
                 WHERE state = 'dispatching' ORDER BY recipient",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        let report = json!({"delivery_id": delivery, "lease_epoch": epoch,
            "outcome": {"kind": "handed_off"}});
        let holder = if to == "kid" { "driver_a" } else { "driver_b" };
        call(h, holder, "driver.report", &report).unwrap_err();
    }

    type Operation = fn(&mut H) -> Result<(), String>;

    /// Runs `op` on a sound ledger, where it ends `gone`, then beside each index that lost a
    /// row: it refuses, or it ends the same.
    fn ends_the_same(op: Operation, gone: &[(&str, usize)]) {
        let mut sound = harness();
        let before = alive(&sound);
        op(&mut sound).unwrap();
        let after = alive(&sound);
        let of = |rows: &[String], table: &str| -> usize {
            let named = |r: &&String| r.split(' ').next() == Some(table);
            rows.iter().filter(named).count()
        };
        let ended: Vec<(&str, usize)> = LIVE
            .iter()
            .map(|(t, ..)| (*t, of(&before, t).saturating_sub(of(&after, t))))
            .filter(|(_, n)| *n > 0)
            .collect();
        assert_eq!(ended, gone);
        // Whether the operation refused beside each index that lost a row.
        let one = |(index, table, row): &(String, String, i64)| -> Option<bool> {
            let mut h = harness();
            lose(&h, index, table, *row);
            if !lost(&h) {
                return None;
            }
            assert_eq!(alive(&h), before, "{index} {row}");
            if op(&mut h).is_err() {
                return Some(true);
            }
            let mut left = alive(&h);
            if left != after && table == "deliveries" {
                // The leases lapse after the commit. One that cannot is not alive: its
                // attachment is gone, and the timer tries again.
                lapses_later(&mut h);
                left.retain(|r| after.contains(r) || !r.starts_with("deliveries "));
            }
            assert_eq!(left, after, "{index} lost the row {row} of {table}");
            Some(false)
        };
        let cases = cases(&harness());
        let found: Vec<bool> = std::thread::scope(|s| {
            let part = |n| cases.iter().skip(n).step_by(4).filter_map(&one).collect();
            let parts: Vec<_> = (0..4)
                .map(|n| s.spawn(move || -> Vec<bool> { part(n) }))
                .collect();
            parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
        });
        let refused = found.iter().filter(|r| **r).count();
        println!("{} indexes and rows; refused {refused}", found.len());
        assert!(refused > 0 && refused < found.len() / 2);
    }
    /// A new intent takes no number that another one has, also when the index of the
    /// numbers does not show it: nothing would refuse the second.
    #[test]
    fn an_intent_gets_a_number_of_its_own() {
        let mut h = harness();
        let end = |who: &str, h: &mut H| {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": who,
                "operation_id": who});
            call(h, "operator", "member.terminate", &p).unwrap();
        };
        end("kid", &mut h);
        let last = "SELECT rowid FROM intents ORDER BY seq DESC LIMIT 1";
        let last: i64 = raw(&h).query_row(last, [], |r| r.get(0)).unwrap();
        lose(&h, "intents_seq", "intents", last);
        assert!(lost(&h));
        end("pal", &mut h);
        let numbers = texts(
            &raw(&h),
            "SELECT CAST(seq AS TEXT) FROM intents NOT INDEXED",
        );
        let distinct: std::collections::BTreeSet<_> = numbers.iter().collect();
        assert!(numbers.len() > 1, "{numbers:?}");
        assert_eq!(distinct.len(), numbers.len(), "{numbers:?}");
    }

    /// A session whose row cannot be read, beside each index of its table that lost the row
    /// as well: the answer says that it may still run, or the request is refused.
    #[test]
    fn a_damaged_session_ends_beside_a_stale_index() {
        let sessions = |(_, table, _): &(String, String, i64)| table == "sessions";
        let (mut ended, mut refused) = (0, 0);
        for (index, table, row) in cases(&harness()).into_iter().filter(sessions) {
            let mut h = harness();
            let whose = format!("SELECT member FROM sessions WHERE rowid = {row}");
            if texts(&raw(&h), &whose) != ["kid"] {
                continue;
            }
            lose(&h, &index, &table, row);
            if !lost(&h) {
                continue;
            }
            let damage =
                format!("UPDATE sessions NOT INDEXED SET binding = x'00' WHERE rowid = {row}");
            assert_eq!(raw(&h).execute(&damage, []).unwrap(), 1);
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                "operation_id": "stop"});
            // Refused, or true.
            let Ok(r) = call(&mut h, "operator", "member.terminate", &p) else {
                assert!(alive(&h).contains(&"lineage kid".to_owned()), "{index}");
                refused += 1;
                continue;
            };
            assert_eq!(r["unarchived_members"], json!(["kid"]), "{index}: {r}");
            let open = format!(
                "SELECT session_id FROM sessions NOT INDEXED WHERE rowid = {row} AND ended_at IS NULL"
            );
            assert_eq!(texts(&raw(&h), &open), [""; 0], "{index}");
            ended += 1;
        }
        assert!(ended > refused, "ended {ended}, refused {refused}");
        println!("ended {ended}, refused {refused}");
    }

    /// `kid` has ended, and a session of another Swarm uses its native object. The `archive` for
    /// it is cancelled beside each index of the sessions that lost that one.
    #[test]
    fn an_object_in_use_is_not_archived() {
        let world = || {
            let authority =
                json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
            let session = |id: &str, member: &str, swarm: &str, agent: &str| {
                json!({"session_id": id, "member_id": member, "swarm_id": swarm, "driver_id": DRV_A,
                    "epoch": 1, "binding": {"kind": "paseo", "agent_id": agent}})
            };
            let mut h = authority_harness::<SqliteStore>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 1, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "boss"}],
                    "members": [{"member_id": "lead", "role_id": "boss", "provider": "claude"}],
                    "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, SWARM2]},
                    "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM, SWARM2],
                        "operator": OP, "capabilities": ["lifecycle"]}},
                "authority": {SWARM: authority, SWARM2: authority},
                "lineage": [{"member_id": "kid", "parent_member_id": "lead", "provider": "codex",
                    "depth": 1, "state": "active", "activated_epoch": 1}],
                "sessions": [session(LEAD, "lead", SWARM, "agent-lead"),
                    session(KID, "kid", SWARM, "agent-kid"),
                    session(PAL, "zoe", SWARM2, "agent-kid")]
            }))
            .unwrap();
            let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "att"});
            call(&mut h, "driver_a", "driver.attach", &p).unwrap();
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                "operation_id": "stop"});
            call(&mut h, "operator", "member.terminate", &p).unwrap();
            h
        };
        let state = |h: &H| {
            let sql = "SELECT state FROM intents NOT INDEXED WHERE kind = 'archive'";
            texts(&raw(h), sql)
        };
        let mut stale = 0;
        let whose = "SELECT CAST(rowid AS TEXT) FROM sessions WHERE member = 'zoe'";
        let sound = world();
        let row: i64 = texts(&raw(&sound), whose)[0].parse().unwrap();
        let of = |(_, table, r): &(String, String, i64)| table == "sessions" && *r == row;
        for (index, table, row) in cases(&sound).into_iter().filter(of) {
            let mut h = world();
            assert_eq!(state(&h), ["pending"]);
            lose(&h, &index, &table, row);
            stale += u32::from(lost(&h));
            let r = call(
                &mut h,
                "driver_a",
                "driver.intents",
                &json!({"swarm_id": SWARM}),
            )
            .unwrap();
            assert_eq!(r["intents"], json!([]), "{index}");
            assert_eq!(state(&h), ["cancelled"], "{index}");
        }
        assert!(stale > 2, "{stale}");
        // Nobody uses it: the `archive` goes out.
        let mut h = world();
        let sql = "UPDATE sessions SET ended_at = 1, end_reason = 'exited' WHERE member = 'zoe'";
        assert_eq!(raw(&h).execute(sql, []).unwrap(), 1);
        call(
            &mut h,
            "driver_a",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        )
        .unwrap();
        assert_eq!(state(&h), ["dispatching"]);
    }

    #[test]
    fn stop_all() {
        ends_the_same(
            |h| {
                let p = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "stop"});
                call(h, "operator", "member.terminate", &p).map(drop)
            },
            &[
                ("sessions", 2),
                ("credentials", 3),
                ("lineage", 2),
                ("deliveries", 2),
            ],
        );
    }

    #[test]
    fn remove() {
        ends_the_same(
            |h| {
                let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                    "operation_id": "stop"});
                call(h, "operator", "member.terminate", &p).map(drop)
            },
            &[
                ("sessions", 1),
                ("credentials", 2),
                ("lineage", 1),
                ("deliveries", 1),
            ],
        );
    }

    /// The scope of a parent, which is no pure removal of an operator.
    #[test]
    fn terminate_a_child() {
        ends_the_same(
            |h| {
                let p = json!({"swarm_id": SWARM, "scope": "one", "target_member_id": "kid",
                    "actor": {"session_id": LEAD, "epoch": 1}, "operation_id": "stop"});
                call(h, "driver_a", "member.terminate", &p).map(drop)
            },
            &[
                ("sessions", 1),
                ("credentials", 2),
                ("lineage", 1),
                ("deliveries", 1),
            ],
        );
    }

    #[test]
    fn session_end() {
        ends_the_same(
            |h| {
                let p = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1},
                    "reason": "exited", "operation_id": "end"});
                call(h, "driver_a", "session.end", &p).map(drop)
            },
            &[("sessions", 1), ("credentials", 2)],
        );
    }

    #[test]
    fn detach() {
        ends_the_same(
            |h| {
                let p = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "det"});
                call(h, "driver_a", "driver.detach", &p).map(drop)
            },
            &[("sessions", 2), ("credentials", 3), ("deliveries", 1)],
        );
    }

    #[test]
    fn revoke_the_credentials_of_a_session() {
        ends_the_same(
            |h| {
                let p = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1}});
                call(h, "operator", "session.credential.revoke", &p).map(drop)
            },
            &[("credentials", 2)],
        );
    }

    #[test]
    fn revoke_a_credential() {
        ends_the_same(
            |h| {
                let p = json!({"swarm_id": SWARM, "credential_id": id(3).to_string()});
                call(h, "operator", "session.credential.revoke", &p).map(drop)
            },
            &[("credentials", 1)],
        );
    }

    fn revoke(h: &mut H, id: PrincipalRef) -> Result<(), String> {
        let done = h.service.revoke_principal(&id);
        done.map(drop).map_err(|e| e.code().to_string())
    }

    #[test]
    fn revoke_a_driver() {
        ends_the_same(
            |h| revoke(h, PrincipalRef::Driver(DRV_A.parse().unwrap())),
            &[
                ("sessions", 2),
                ("credentials", 3),
                ("principals", 1),
                ("grants", 1),
                ("driver_attachments", 1),
                ("deliveries", 1),
            ],
        );
    }

    #[test]
    fn revoke_the_operator() {
        ends_the_same(
            |h| revoke(h, PrincipalRef::Operator(OP.parse().unwrap())),
            &[
                ("sessions", 3),
                ("credentials", 4),
                ("principals", 3),
                ("grants", 3),
                ("driver_attachments", 2),
                ("deliveries", 2),
            ],
        );
    }

    // ------------------------------------------------ the `archive` of an object in use

    const ELSEWHERE: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";

    /// `kid` and another member work with the native object `shared`: `pal` of the same Swarm
    /// or `zoe` of `ELSEWHERE`. `theirs` is the object of that other one.
    fn sharing(swarm: &str, theirs: &str) -> H {
        let agent = |id: &str| json!({"kind": "paseo", "agent_id": id});
        let mut generated = vec!["kid"];
        generated.extend((swarm == SWARM).then_some("pal"));
        let lineage: Vec<Value> = generated
            .iter()
            .map(|id| {
                json!({"member_id": id, "parent_member_id": "lead", "provider": "codex",
                    "depth": 1, "state": "active", "activated_epoch": 1, "grants": []})
            })
            .collect();
        let who = if swarm == SWARM { "pal" } else { "zoe" };
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "provider": "claude"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_providers": ["codex"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, ELSEWHERE]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM, ELSEWHERE],
                    "operator": OP, "capabilities": ["lifecycle"]}},
            "authority": {SWARM: kernel, ELSEWHERE: kernel},
            "lineage": lineage,
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1,
                    "binding": agent("lead")},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1,
                    "binding": agent("shared")},
                {"session_id": PAL, "member_id": who, "driver_id": DRV_A, "epoch": 1,
                    "swarm_id": swarm, "binding": agent(theirs)}]
        }))
        .unwrap();
        attach(&mut h);
        h
    }

    fn attach(h: &mut H) {
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": format!("att-{}", texts(&raw(h),
                "SELECT CAST(count(*) AS TEXT) FROM operations")[0])});
        call(h, "driver_a", "driver.attach", &p).unwrap();
    }

    fn end_kid(h: &mut H) {
        let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
            "operation_id": "stop"});
        call(h, "operator", "member.terminate", &p).unwrap();
    }

    /// What the driver may do now, as `kind member`, and the state of the `archive` of `kid`.
    fn leased(h: &mut H) -> (Vec<String>, String) {
        let r = call(h, "driver_a", "driver.intents", &json!({"swarm_id": SWARM})).unwrap();
        let of = |i: &Value| format!("{} {}", i["kind"], i["member_id"]).replace('"', "");
        let all = r["intents"].as_array().unwrap().iter().map(of).collect();
        let state = "SELECT state FROM intents NOT INDEXED
            WHERE kind = 'archive' AND member_id = 'kid'";
        (all, texts(&raw(h), state).remove(0))
    }

    /// Every index of `table`.
    fn indexes(h: &H, table: &str) -> Vec<String> {
        let sql = format!("SELECT name FROM pragma_index_list('{table}')");
        texts(&raw(h), &sql)
    }

    /// No `archive` goes out for a native object that a current session uses (SPEC §14.7),
    /// also when an index does not show that session: in the same Swarm and in another one,
    /// lost before the `archive` was issued or after it, with and without a start.
    #[test]
    fn a_stale_index_hides_no_session_from_an_archive() {
        let mut wrong = Vec::new();
        for swarm in [SWARM, ELSEWHERE] {
            // The control: another object is no obstacle.
            let mut h = sharing(swarm, "other");
            end_kid(&mut h);
            let free = (vec!["archive kid".to_owned()], "dispatching".to_owned());
            assert_eq!(leased(&mut h), free);
            let all = indexes(&sharing(swarm, "shared"), "sessions");
            assert!(all.len() > 2, "{all:?}");
            let (mut met, mut started) = (0, 0);
            for index in all.iter().map(Some).chain([None]) {
                for early in [true, false] {
                    for start in [true, false] {
                        let mut h = sharing(swarm, "shared");
                        if !early {
                            end_kid(&mut h);
                        }
                        if let Some(index) = index {
                            let row = format!(
                                "SELECT CAST(rowid AS TEXT) FROM sessions WHERE session_id = '{PAL}'"
                            );
                            let row = texts(&raw(&h), &row)[0].parse().unwrap();
                            lose(&h, index, "sessions", row);
                            met += i32::from(lost(&h));
                        }
                        if early {
                            end_kid(&mut h);
                        }
                        if start {
                            // A start may find the index and refuse the ledger: nothing goes out then.
                            let Ok(again) = h.restart() else {
                                continue;
                            };
                            h = again;
                            attach(&mut h);
                            started += 1;
                        }
                        let got = leased(&mut h);
                        if got != (Vec::new(), "cancelled".to_owned()) {
                            wrong.push(format!(
                                "{swarm}, {index:?} lost, early {early}, start {start}: {got:?}"
                            ));
                        }
                    }
                }
            }
            // The control starts twice; the others are the ones with a lost entry.
            assert!(met > 4 && started > 2, "{met} {started}");
        }
        assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
    }

    /// The bind does not see the waiting `archive` of its native object, because an index lost
    /// it. The `archive` does not go out all the same.
    #[test]
    fn a_stale_index_hides_no_archive_from_a_bind() {
        let mut wrong = Vec::new();
        let (mut met, mut bound, mut started) = (0, 0, 0);
        for index in indexes(&sharing(ELSEWHERE, "other"), "intents") {
            for start in [true, false] {
                let mut h = sharing(ELSEWHERE, "other");
                let p = json!({"swarm_id": SWARM, "operation_id": "new", "member_id": "new",
                    "parent": {"session_id": LEAD, "epoch": 1}, "grants": [],
                    "provider": "codex", "replay_key": "new",
                    "request_digest": format!("sha256:{}", "aa".repeat(32)),
                    "launch_digest": format!("sha256:{}", "bb".repeat(32)),
                    "prompt_digest": format!("sha256:{}", "cc".repeat(32))});
                call(&mut h, "driver_a", "member.spawn", &p).unwrap();
                let r = call(
                    &mut h,
                    "driver_a",
                    "driver.intents",
                    &json!({"swarm_id": SWARM}),
                );
                let create = r.unwrap()["intents"][0]["intent_id"].clone();
                end_kid(&mut h);
                let row = "SELECT CAST(rowid AS TEXT) FROM intents WHERE kind = 'archive'";
                let row = texts(&raw(&h), row)[0].parse().unwrap();
                lose(&h, &index, "intents", row);
                met += i32::from(lost(&h));
                let p = json!({"swarm_id": SWARM, "operation_id": "bind", "member_id": "new",
                    "intent_id": create, "binding": {"kind": "paseo", "agent_id": "shared"}});
                if call(&mut h, "driver_a", "session.bind", &p).is_err() {
                    // Nobody uses the object then.
                    continue;
                }
                bound += 1;
                if start {
                    // A start may find the index and refuse the ledger: nothing goes out then.
                    let Ok(again) = h.restart() else {
                        continue;
                    };
                    h = again;
                    attach(&mut h);
                    started += 1;
                }
                let (got, state) = leased(&mut h);
                if !got.is_empty() {
                    wrong.push(format!("{index}, start {start}: {got:?}, {state}"));
                }
            }
        }
        assert!(
            met > 2 && bound > 2 && started > 0,
            "{met} {bound} {started}"
        );
        assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
    }

    /// GATE-DAMAGE H: the launch that a `reset` starts again is found without the index.
    #[test]
    fn a_stale_index_hides_no_launch() {
        use swarm_kernel_core::lineage::LifecycleStore as _;
        let h = harness();
        let row = |generation: i64, byte: &str| {
            format!(
                "INSERT INTO member_launch (swarm_id, member_id, generation, launch_digest,
                     prompt_digest, binding_kind)
                 VALUES ('{SWARM}', 'kid', {generation}, X'{}', X'{}', 'paseo')",
                byte.repeat(32),
                byte.repeat(32)
            )
        };
        let sql = format!(
            "DELETE FROM member_launch; {}; {}",
            row(1, "11"),
            row(2, "22")
        );
        raw(&h).execute_batch(&sql).unwrap();
        let swarm = SWARM.parse().unwrap();
        let launch = |generation: u64| {
            let store = h.service.store();
            store.approved_launch(&swarm, &"kid".parse().unwrap(), generation)
        };
        let before = [launch(1), launch(2)];
        assert!(
            before.iter().all(|l| matches!(l, Ok(Some(_)))),
            "{before:?}"
        );
        let id = "SELECT CAST(rowid AS TEXT) FROM member_launch WHERE generation = 2";
        let id = texts(&raw(&h), id)[0].parse().unwrap();
        let index = &indexes(&h, "member_launch")[0];
        lose(&h, index, "member_launch", id);
        assert!(lost(&h));
        assert_eq!([launch(1), launch(2)], before);
    }

    /// GATE-DAMAGE H: a new launch replaces the old one of the same generation also when the
    /// index does not have that one any more. Otherwise a `reset` could start the old one.
    #[test]
    fn a_stale_index_keeps_no_replaced_launch() {
        use swarm_kernel_core::lineage::{
            ApprovedLaunch, LaunchDigests, LifecycleStore as _, LifecycleWrite,
        };
        for lost_before in [false, true] {
            let mut h = harness();
            let swarm = SWARM.parse().unwrap();
            let revision = "SELECT CAST(lineage_revision AS TEXT) FROM swarm_authority
                WHERE swarm_id = 'swarm_0123456789ABCDEFGHJKMNPQRS'";
            let revision = texts(&raw(&h), revision)[0].parse().unwrap();
            let of = |byte: u8| ApprovedLaunch {
                swarm,
                member_id: "kid".parse().unwrap(),
                generation: 1,
                launch: LaunchDigests {
                    launch: [byte; 32],
                    prompt: [byte; 32],
                },
                binding_kind: "paseo".parse().unwrap(),
            };
            let bind = |h: &mut H, byte: u8| {
                let mut write = LifecycleWrite::new(swarm, WallMs(NOW), revision);
                write.launch = Some(of(byte));
                h.service.store_mut().commit_lifecycle(write).unwrap();
            };
            bind(&mut h, 1);
            if lost_before {
                let id = "SELECT CAST(rowid AS TEXT) FROM member_launch";
                let id = texts(&raw(&h), id)[0].parse().unwrap();
                let index = &indexes(&h, "member_launch")[0];
                lose(&h, index, "member_launch", id);
                assert!(lost(&h));
            }
            bind(&mut h, 2);
            let all = "SELECT hex(launch_digest) FROM member_launch NOT INDEXED";
            assert_eq!(texts(&raw(&h), all), ["02".repeat(32)]);
            let store = h.service.store();
            let now = store.approved_launch(&swarm, &"kid".parse().unwrap(), 1);
            assert_eq!(now, Ok(Some(of(2))), "{lost_before}");
        }
    }
}
