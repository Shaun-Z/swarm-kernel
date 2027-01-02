//! H1-4-VC1-FIX: damaged records of sessions, principals and credentials (Lead #423). A
//! request and a revocation use one definition of a current session and of an issuer, so
//! whatever a revocation ends was refused before it. A driver, an observer and their
//! credentials act only while their operator does. SQLite only, and without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch, SwarmId};
    use swarm_kernel_core::traits::{
        AuditEvent, PrincipalRef, PrincipalStore, StoreError, WallMs, WriteFence,
    };
    use swarm_kernel_proto::preauth::TokenVerifier;
    use swarm_kernel_server::auth::{PrincipalVerifier, token_hash};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::session_rows::{EVERY_SESSION, ended};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const IDLE: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const OLD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// Text that is not UTF-8.
    const NOT_TEXT: &str = "CAST(x'ff' AS TEXT)";
    /// Number, member, session, epoch, issuer.
    const CREDENTIALS: [(u8, &str, &str, u64, &str); 5] = [
        (1, "alice", ALICE, 2, DRV_A),
        (2, "alice", ALICE, 2, OP),
        (3, "bob", BOB, 1, DRV_B),
        (4, "bob", BOB, 1, OP),
        (5, "bob", BOB, 1, IDLE),
    ];

    /// `driver_a` owns alice's session and the one before it, `driver_b` bob's. `idle` only
    /// issued a credential, so that its revocation looks at the others of the Swarm.
    fn harness() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "ext.paseo"]})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "r",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "alice", "role_id": "r"},
                    {"member_id": "bob", "role_id": "r"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B), "idle": driver(IDLE)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": OLD, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 2},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}]
        }))
        .unwrap();
        for who in ["driver_a", "driver_b"] {
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "att"});
            let c = driver_caller(&h, who);
            assert_eq!(call(&mut h, &c, "driver.attach", &attach), Ok(()));
        }
        for (n, member, session, epoch, by) in CREDENTIALS {
            let new = new_credential(h.swarm, n, member, session, epoch, by);
            let store = h.service.store_mut();
            store.issue_credential(new, WallMs(NOW)).unwrap();
        }
        h
    }

    fn new_credential(
        swarm: SwarmId,
        n: u8,
        member: &str,
        session: &str,
        epoch: u64,
        by: &str,
    ) -> NewCredential {
        NewCredential {
            credential: Credential {
                credential_id: id(n),
                swarm,
                member: member.parse().unwrap(),
                session: session.parse().unwrap(),
                epoch: Epoch::new(epoch).unwrap(),
                ceiling: None,
                issued_by: who(by),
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
        }
    }

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn who(id: &str) -> PrincipalRef {
        if id.starts_with("op_") {
            PrincipalRef::Operator(id.parse().unwrap())
        } else {
            PrincipalRef::Driver(id.parse().unwrap())
        }
    }

    fn driver_caller(h: &H, label: &str) -> Caller {
        let mut c = h.caller(label).unwrap().on(ConnectionId(1));
        c.credential_epoch = Some(1);
        c
    }

    fn call(h: &mut H, c: &Caller, method: &str, p: &Value) -> Result<(), String> {
        let r = h.call(c, method, p);
        match r.code() {
            None => Ok(()),
            Some(code) => Err(code.to_owned()),
        }
    }

    /// A connection that writes what no kernel writes.
    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    fn damage(h: &H, sql: &str) {
        assert_eq!(raw(h).execute(sql, []).unwrap(), 1, "{sql}");
    }

    /// The columns that only a session that is over has.
    const OF_THE_END: [&str; 3] = ["ended_at", "end_reason", "replaced_at"];

    /// SQL: the current session `id` with `value` in `column`. A session that is open has no
    /// column for its end: there it is a second row, among those that are over.
    fn session_with(column: &str, value: &str, id: &str) -> String {
        if OF_THE_END.contains(&column) {
            format!(
                "INSERT INTO past_sessions (session_id, swarm_id, member, epoch, driver, binding,
                     suspended, {column})
                 SELECT session_id, swarm_id, member, epoch, driver, binding, suspended, {value}
                 FROM sessions WHERE session_id = '{id}'"
            )
        } else {
            format!("UPDATE sessions SET {column} = {value} WHERE session_id = '{id}'")
        }
    }

    fn authenticates(h: &H, token: u8) -> bool {
        PrincipalVerifier::new(h.service.store())
            .at(WallMs(NOW))
            .verify(&[token; 32])
            .is_some()
    }

    /// What the credential `n` gets: at `auth`, for two reads and for a send.
    fn asks(h: &mut H, n: u8, key: &str) -> [Result<(), String>; 4] {
        let (_, member, _, epoch, _) = *CREDENTIALS.iter().find(|c| c.0 == n).unwrap();
        let mut c =
            Caller::session(id(n), h.swarm).on(ConnectionId(u64::from(n).saturating_add(10)));
        c.credential_epoch = Some(epoch);
        let to = if member == "alice" { "bob" } else { "alice" };
        let auth = if authenticates(h, n) {
            Ok(())
        } else {
            Err("unauthenticated".to_owned())
        };
        [
            auth,
            call(h, &c, "session.info", &json!({})),
            call(h, &c, "message.list", &json!({"swarm_id": SWARM})),
            call(
                h,
                &c,
                "message.send",
                &json!({"to": to, "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": format!("{key}-{n}")}),
            ),
        ]
    }

    fn refused() -> [Result<(), String>; 4] {
        [(); 4].map(|()| Err("unauthenticated".to_owned()))
    }

    fn live(h: &H) -> Vec<String> {
        let db = raw(h);
        let mut s = db
            .prepare("SELECT hex(token_hash) FROM credentials WHERE state = 'live'")
            .unwrap();
        let rows = s.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    }

    fn hash(n: u8) -> String {
        let hex = |b: &u8| format!("{b:02X}");
        token_hash(&[n; 32]).iter().map(hex).collect()
    }

    /// The harness of one sweep and its sound tables, copied within the ledger. A new
    /// ledger for each damage would cost fifty syncs. (The audit log only grows.)
    struct Restored {
        h: H,
        db: Connection,
        tables: Vec<String>,
    }

    impl Restored {
        fn new() -> Self {
            let h = harness();
            let db = raw(&h);
            db.execute_batch("PRAGMA synchronous = OFF; ATTACH ':memory:' AS sound")
                .unwrap();
            let tables: Vec<String> = db
                .prepare("SELECT name FROM main.sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%' AND name <> 'audit'")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(|n| n.unwrap())
                .collect();
            for t in &tables {
                let copy = format!("CREATE TABLE sound.{t} AS SELECT * FROM main.{t}");
                db.execute_batch(&copy).unwrap();
            }
            Self { h, db, tables }
        }

        fn restore(&self) {
            let mut sql = "BEGIN IMMEDIATE;".to_owned();
            for t in &self.tables {
                sql +=
                    &format!("DELETE FROM main.{t}; INSERT INTO main.{t} SELECT * FROM sound.{t};");
            }
            self.db.execute_batch(&(sql + "COMMIT")).unwrap();
        }
    }

    fn add(a: usize, b: usize) -> usize {
        a.saturating_add(b)
    }

    fn sum(a: [usize; 3], b: [usize; 3]) -> [usize; 3] {
        [add(a[0], b[0]), add(a[1], b[1]), add(a[2], b[2])]
    }

    /// One damage: whether the ledger can hold it, how many credentials the revocation of
    /// `idle` ended, and how many worked before it.
    fn damaged_case(r: &mut Restored, sql: &str) -> [usize; 3] {
        r.restore();
        let h = &mut r.h;
        // The column's type or a unique index refuses the value.
        if raw(h).execute(sql, []).is_err() {
            return [0; 3];
        }
        let before = live(h);
        let usable: Vec<bool> = CREDENTIALS
            .iter()
            .map(|c| asks(h, c.0, "before").iter().any(Result::is_ok))
            .collect();
        let worked = usable.iter().filter(|u| **u).count();
        if h.service.revoke_principal(&who(IDLE)).is_err() {
            return [1, 0, worked];
        }
        let after = live(h);
        let mut ended = 0;
        for (c, usable) in CREDENTIALS.iter().zip(usable) {
            if c.4 != IDLE && before.contains(&hash(c.0)) && !after.contains(&hash(c.0)) {
                ended = add(ended, 1);
                assert!(!usable, "{sql}: credential {} worked and was ended", c.0);
            }
        }
        [1, ended, worked]
    }

    /// Every column of every row of `table`, damaged in every way that it can hold: what
    /// the revocation of `idle` ends, other than its own credential, was refused before it.
    fn sweep(table: &str, key: &str, rows: &[&str]) {
        let columns: Vec<String> = {
            let h = harness();
            let db = raw(&h);
            let mut s = db
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .unwrap();
            let names = s.query_map([table], |r| r.get(0)).unwrap();
            names.map(|n| n.unwrap()).collect()
        };
        let values = [
            "-1",
            "0",
            "1",
            "99",
            "NULL",
            "x'00'",
            "'garbage'",
            "'live'",
            "'bob'",
            NOT_TEXT,
        ];
        let of_the_end = OF_THE_END.map(str::to_owned);
        let ends = of_the_end.iter().filter(|_| table == "sessions");
        let columns: Vec<&String> = columns.iter().chain(ends).collect();
        let cases: Vec<String> = rows
            .iter()
            .flat_map(|r| columns.iter().map(move |c| (r, c)))
            .flat_map(|(r, c)| {
                values.map(|v| match table {
                    "sessions" => session_with(c, v, r),
                    _ => format!("UPDATE {table} SET {c} = {v} WHERE {key} = '{r}'"),
                })
            })
            .collect();
        // Every worker has its own ledger, so the cases run side by side.
        let totals = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|w| {
                    let own = cases.iter().skip(w).step_by(4);
                    scope.spawn(move || {
                        let mut r = Restored::new();
                        own.map(|c| damaged_case(&mut r, c)).fold([0; 3], sum)
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .fold([0; 3], sum)
        });
        let [damaged, ended, worked] = totals;
        // The sweep reaches both sides.
        assert!(damaged > 20 && worked > 0, "{table}: {damaged} {worked}");
        println!("{table}: {damaged} damaged, {ended} ended, {worked} worked");
    }

    #[test]
    fn a_revocation_ends_nothing_that_worked_sessions() {
        sweep("sessions", "session_id", &[ALICE, BOB]);
        sweep("past_sessions", "session_id", &[OLD]);
    }

    #[test]
    fn a_revocation_ends_nothing_that_worked_principals() {
        sweep("principals", "principal_id", &[OP, DRV_A, DRV_B, IDLE]);
    }

    #[test]
    fn a_revocation_ends_nothing_that_worked_credentials() {
        let ids = CREDENTIALS.map(|c| id(c.0).to_string());
        sweep(
            "credentials",
            "credential_id",
            &ids.each_ref().map(String::as_str),
        );
    }

    /// The columns of a member's latest session: what is written, and the value before.
    const SESSION_DAMAGE: [(&str, &str); 14] = [
        ("replaced_at", "-1"),
        ("replaced_at", "0"),
        ("replaced_at", "1700000000000"),
        ("ended_at", "-1"),
        ("ended_at", "5"),
        ("end_reason", "'lost'"),
        ("binding", "x''"),
        ("binding", "x'00ff'"),
        ("binding", "CAST('{}' AS BLOB)"),
        ("binding", "CAST('{\"kind\":\"paseo\"}' AS BLOB)"),
        (
            "binding",
            "CAST('{\"kind\":\"acme.chat\",\"agent_id\":\"a\"}' AS BLOB)",
        ),
        ("binding", "CAST('{\"kind\":7,\"handle\":\"h\"}' AS BLOB)"),
        ("driver", "'garbage'"),
        ("driver", NOT_TEXT),
    ];

    /// Every request that rests on a damaged current session is refused, reads as well,
    /// from its credential and from its driver. An unrelated revocation leaves the row.
    #[test]
    fn nothing_rests_on_a_damaged_current_session() {
        for (column, value) in SESSION_DAMAGE {
            let case = format!("{column} = {value}");
            let mut h = harness();
            for n in 1..=4 {
                assert_eq!(asks(&mut h, n, "sound"), [const { Ok(()) }; 4], "{case}");
            }
            damage(&h, &session_with(column, value, ALICE));
            for n in [1, 2] {
                assert_eq!(asks(&mut h, n, "damaged"), refused(), "{case}: {n}");
            }
            assert_eq!(asks(&mut h, 3, "damaged")[0], Ok(()), "{case}: bob's");
            let driver = driver_caller(&h, "driver_a");
            let from = json!({"session_id": ALICE, "epoch": 2});
            let send = json!({"swarm_id": SWARM, "from": from, "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "driver"});
            assert!(
                call(&mut h, &driver, "message.send", &send).is_err(),
                "{case}"
            );
            let issue = json!({"swarm_id": SWARM, "session": from});
            assert!(
                call(&mut h, &driver, "session.credential.issue", &issue).is_err(),
                "{case}"
            );
            h.service.revoke_principal(&who(IDLE)).unwrap();
            // One marked as ended or replaced has ended its credentials; one that only
            // cannot be read has not, and a repair brings them back.
            let marked = OF_THE_END.contains(&column);
            let table = if marked { "past_sessions" } else { "sessions" };
            let same = format!("SELECT {column} IS {value} FROM {table} WHERE session_id = ?1");
            let same: bool = raw(&h).query_row(&same, [ALICE], |r| r.get(0)).unwrap();
            assert!(same, "{case}");
            for n in [1, 2] {
                assert_eq!(!live(&h).contains(&hash(n)), marked, "{case}: {n}");
            }
            for n in [3, 4] {
                assert!(
                    live(&h).contains(&hash(n)),
                    "{case}: bob's {n} is as it was"
                );
            }
        }
    }

    /// A credential acts as the member that it names, and only while its session is that
    /// member's.
    #[test]
    fn a_credential_needs_a_session_of_its_own_member() {
        let mut h = harness();
        damage(
            &h,
            &format!("UPDATE sessions SET member = 'carol' WHERE session_id = '{ALICE}'"),
        );
        for n in [1, 2] {
            assert_eq!(asks(&mut h, n, "damaged"), refused(), "{n}");
        }
    }

    /// The revocation of its owner ends a damaged current session; the session that it
    /// replaced stays as it was.
    #[test]
    fn a_damaged_current_session_ends_with_its_owner() {
        for (column, value) in SESSION_DAMAGE {
            if column == "driver" {
                continue;
            }
            let case = format!("{column} = {value}");
            let mut h = harness();
            damage(&h, &session_with(column, value, ALICE));
            let row = |h: &H, id: &str| -> (Option<i64>, Option<String>, Option<i64>) {
                raw(h)
                    .query_row(
                        // The end that the revocation wrote is the newest one.
                        &format!(
                            "SELECT ended_at, end_reason, replaced_at FROM {EVERY_SESSION}
                             WHERE session_id = ?1 ORDER BY row DESC LIMIT 1"
                        ),
                        [id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .unwrap()
            };
            let old = row(&h, OLD);
            assert!(old.0.is_none() && old.2.is_some());
            h.service.revoke_principal(&who(DRV_A)).unwrap();
            let (ended_at, reason, _) = row(&h, ALICE);
            assert!(ended_at.is_some_and(|at| at > 5), "{case}: {ended_at:?}");
            assert_eq!(reason.as_deref(), Some("revoked"), "{case}");
            assert_eq!(row(&h, OLD), old, "{case}");
            let open = "SELECT count(*) FROM sessions WHERE session_id = ?1";
            let open: i64 = raw(&h).query_row(open, [ALICE], |r| r.get(0)).unwrap();
            assert_eq!(open, 0, "{case}");
            assert_eq!(
                live(&h).len(),
                3,
                "{case}: alice's credentials end, bob's stay"
            );
        }
    }

    /// A session that has a readable end is not ended again.
    #[test]
    fn an_ended_session_keeps_its_end() {
        let mut h = harness();
        let hers = format!("session_id = '{ALICE}'");
        raw(&h).execute_batch(&ended(&hers, 7, "lost")).unwrap();
        damage(
            &h,
            &format!("UPDATE past_sessions SET binding = x'00' WHERE {hers}"),
        );
        h.service.revoke_principal(&who(DRV_A)).unwrap();
        let end: (i64, String) = raw(&h)
            .query_row(
                "SELECT ended_at, end_reason FROM past_sessions WHERE session_id = ?1",
                [ALICE],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(end, (7, "lost".to_owned()));
    }

    /// A driver whose stored operator may not act gets nothing, and neither does a
    /// credential it issued: at `auth`, at requests and inside a write. The repair brings
    /// both back. Meanwhile it is listed and can be revoked.
    #[test]
    fn a_driver_acts_only_under_a_live_operator() {
        let other = "op_7123456789ABCDEFGHJKMNPQRS";
        let of_driver = |v: &str| {
            format!("UPDATE principals SET operator = {v} WHERE principal_id = '{DRV_A}'")
        };
        let back = of_driver(&format!("'{OP}'"));
        let op = |set: &str| format!("UPDATE principals SET {set} WHERE principal_id = '{OP}'");
        for (sql, repair) in [
            (of_driver(&format!("'{other}'")), back.clone()),
            (of_driver(&format!("'{DRV_B}'")), back.clone()),
            (of_driver("NULL"), back),
            (op(&format!("principal_id = '{other}'")), {
                format!(
                    "UPDATE principals SET principal_id = '{OP}' WHERE principal_id = '{other}'"
                )
            }),
            (op("revoked = 1"), op("revoked = 0")),
            (op("kind = 'observer'"), op("kind = 'operator'")),
        ] {
            let mut h = harness();
            damage(
                &h,
                &format!(
                    "UPDATE principals SET token_hash = x'{}' WHERE principal_id = '{DRV_A}'",
                    hash(9)
                ),
            );
            let driver = driver_caller(&h, "driver_a");
            let get = json!({"swarm_id": SWARM});
            assert!(authenticates(&h, 9));
            assert_eq!(call(&mut h, &driver, "paseo.swarm.mode.get", &get), Ok(()));

            damage(&h, &sql);
            assert!(!authenticates(&h, 9), "{sql}");
            let code = call(&mut h, &driver, "paseo.swarm.mode.get", &get).unwrap_err();
            assert_eq!(code, "unauthenticated", "{sql}");
            assert_eq!(asks(&mut h, 1, "damaged"), refused(), "{sql}");
            let fence = |principal| {
                Some(WriteFence {
                    principal,
                    credential_epoch: Some(1),
                })
            };
            for principal in [who(DRV_A), PrincipalRef::Session(id(1))] {
                let store = h.service.store_mut();
                store.set_write_fence(fence(principal));
                let audit = AuditEvent {
                    kind: "test",
                    detail: String::new(),
                };
                let out = store.expire_credential(&id(3), WallMs(NOW), audit);
                store.set_write_fence(None);
                assert_eq!(out, Err(StoreError::Revoked), "{sql}: {principal}");
            }
            // A row that contradicts itself: a list that says who holds a Swarm is refused.
            let contradicts = ["revoked = 1", "kind = ", "= NULL", DRV_B]
                .iter()
                .any(|s| sql.contains(s));
            let listed = h.service.store().principals().map(|all| all.len());
            match listed {
                Ok(n) => assert!(!contradicts && n == 4, "{sql}: {n}"),
                Err(e) => assert!(contradicts && e == StoreError::corrupt(), "{sql}: {e:?}"),
            }

            // Another principal's revocation looks at this Swarm, and ends none of it.
            h.service.revoke_principal(&who(IDLE)).unwrap();

            damage(&h, &repair);
            assert!(authenticates(&h, 9), "{sql}");
            assert_eq!(
                call(&mut h, &driver, "paseo.swarm.mode.get", &get),
                Ok(()),
                "{sql}"
            );
            assert_eq!(asks(&mut h, 1, "repaired"), [const { Ok(()) }; 4], "{sql}");

            damage(&h, &sql);
            h.service
                .revoke_principal(&who(DRV_A))
                .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
            damage(&h, &repair);
            assert_eq!(asks(&mut h, 1, "revoked"), refused(), "{sql}");
        }
    }

    /// The same for an observer: it authenticates only under a live operator.
    #[test]
    fn an_observer_acts_only_under_a_live_operator() {
        let h = harness();
        let observer = "obs_0123456789ABCDEFGHJKMNPQRS";
        damage(
            &h,
            &format!(
                "INSERT INTO principals (principal_id, kind, operator, epoch, token_hash,
                     revoked, has_passphrase)
                 VALUES ('{observer}', 'observer', '{OP}', 1, x'{}', 0, 0)",
                hash(8)
            ),
        );
        assert!(authenticates(&h, 8));
        let id = PrincipalRef::Observer(observer.parse().unwrap());
        damage(
            &h,
            &format!("UPDATE principals SET revoked = 1 WHERE principal_id = '{OP}'"),
        );
        assert!(!authenticates(&h, 8));
        assert!(h.service.store().live_principal(&id).unwrap().is_none());
        assert!(h.service.store().principal(&id).unwrap().is_some());
    }

    /// A credential that is only refused until a repair still counts against the limit of
    /// its session, so that a repair never brings back more than the limit.
    #[test]
    fn a_credential_that_waits_for_a_repair_counts() {
        let mut h = harness();
        damage(
            &h,
            &format!(
                "UPDATE principals SET operator = 'op_7123456789ABCDEFGHJKMNPQRS'
                 WHERE principal_id = '{DRV_B}'"
            ),
        );
        assert_eq!(asks(&mut h, 3, "damaged"), refused());
        let (sixth, seventh) = [6, 7]
            .map(|n| new_credential(h.swarm, n, "bob", BOB, 1, OP))
            .into();
        let store = h.service.store_mut();
        assert_eq!(store.issue_credential(sixth, WallMs(NOW)), Ok(()));
        assert_eq!(
            store.issue_credential(seventh, WallMs(NOW)),
            Err(StoreError::Exhausted)
        );
    }

    /// The same rules hold for a pull-only session, which its operator owns.
    #[test]
    fn a_damaged_pull_only_session_carries_nothing_and_ends_with_its_operator() {
        let harness = || {
            let h = harness();
            damage(
                &h,
                &format!(
                    "UPDATE sessions SET driver = '{OP}',
                        binding = CAST('{{\"kind\":\"none\",\"handle\":\"{BOB}\"}}' AS BLOB)
                     WHERE session_id = '{BOB}'"
                ),
            );
            h
        };
        let mut h = harness();
        assert_eq!(asks(&mut h, 4, "sound"), [const { Ok(()) }; 4]);
        for value in ["-1", "0", "1700000000000"] {
            let mut h = harness();
            damage(&h, &session_with("replaced_at", value, BOB));
            assert_eq!(asks(&mut h, 4, "damaged"), refused(), "{value}");
            h.service.revoke_principal(&who(OP)).unwrap();
            let end: Option<String> = raw(&h)
                .query_row(
                    "SELECT end_reason FROM past_sessions WHERE session_id = ?1
                     ORDER BY rowid DESC LIMIT 1",
                    [BOB],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(end.as_deref(), Some("revoked"), "{value}");
            assert!(live(&h).is_empty(), "{value}");
        }
    }

    /// What only removes power works beside another member's damaged session (Lead #428).
    #[test]
    fn power_is_removed_beside_a_damaged_session() {
        for (column, value) in SESSION_DAMAGE {
            let sql = session_with(column, value, BOB);
            let at = json!({"session_id": ALICE, "epoch": 2});
            for (label, method, params) in [
                (
                    "driver_a",
                    "session.credential.revoke",
                    json!({"swarm_id": SWARM, "session": at}),
                ),
                (
                    "driver_a",
                    "session.end",
                    json!({"swarm_id": SWARM, "session": at, "reason": "exited",
                        "operation_id": "end"}),
                ),
                (
                    "operator",
                    "member.terminate",
                    json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "stop"}),
                ),
            ] {
                let mut h = harness();
                damage(&h, &sql);
                let caller = driver_caller(&h, label);
                assert_eq!(
                    call(&mut h, &caller, method, &params),
                    Ok(()),
                    "{sql}: {method}"
                );
            }
            let mut h = harness();
            damage(&h, &sql);
            h.service
                .revoke_principal(&who(DRV_A))
                .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
            assert!(!live(&h).contains(&hash(1)), "{sql}");
        }
    }
}
