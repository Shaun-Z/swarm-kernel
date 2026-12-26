//! Independent tests of `principal rotate --leaked` and `credential list` in the store
//! (LEAKED-TOKEN, SPEC §12.2 "A leaked token"): whether something of the thief can come back.
//! Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};
    use swarm_kernel_core::credential::{
        CredentialState, CredentialStore as _, DEAD_PER_SWARM, Leaked, PER_SWARM,
    };
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_core::traits::{NoFaults, PrincipalRef, PrincipalStore as _, WallMs};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{Shown, SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "alice", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "observer": {"kind": "observer", "id": OBS, "scopes": [SWARM], "operator": OP},
                "a": {"kind": "driver", "id": A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "b": {"kind": "driver", "id": B, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": A, "epoch": 1}],
            "grants": []
        })
    }

    fn world() -> H {
        authority_harness::<SqliteStore>(&fixture()).unwrap()
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    fn texts(c: &Connection, sql: &str) -> Vec<String> {
        let mut s = c.prepare(sql).unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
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

    fn who(id: &str) -> PrincipalRef {
        match id.split('_').next() {
            Some("op") => PrincipalRef::Operator(id.parse().unwrap()),
            Some("obs") => PrincipalRef::Observer(id.parse().unwrap()),
            _ => PrincipalRef::Driver(id.parse().unwrap()),
        }
    }

    fn cred(n: u64) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    /// Row `n`, live for a day, as the kernel writes it.
    fn row(db: &Connection, n: u64, swarm: &str, by: &str) {
        db.execute(
            "INSERT INTO credentials (credential_id, swarm_id, member, session_id, epoch,
                 ceiling, issued_by, issued_at, expires_at, token_hash, state)
             VALUES (?1, ?2, 'alice', ?3, 1, CAST('null' AS BLOB), ?4, ?5, ?5 + 86400000,
                 CAST(printf('%032d', ?6) AS BLOB), 'live')",
            rusqlite::params![
                cred(n).to_string(),
                swarm,
                ALICE,
                by,
                i64::try_from(NOW).unwrap(),
                i64::try_from(n).unwrap()
            ],
        )
        .unwrap();
    }

    /// 1 of driver A, 2 of driver B, 3 of the operator, all for a session of B: only the
    /// issuer tells them apart.
    fn issued() -> H {
        let h = world();
        let db = raw(&h);
        db.execute("UPDATE sessions SET driver = ?1", [B]).unwrap();
        for (n, by) in [(1, A), (2, B), (3, OP)] {
            row(&db, n, SWARM, by);
        }
        h
    }

    fn works(h: &H, n: u64) -> bool {
        let mut c = Caller::session(cred(n), SWARM.parse().unwrap());
        c.credential_epoch = Some(1);
        matches!(h.service.credential_current(&c), Ok(true))
    }

    fn leaked(h: &mut H, whose: &str) -> Leaked {
        static N: AtomicU8 = AtomicU8::new(100);
        let token = [N.fetch_add(1, Ordering::Relaxed); 32];
        let store = h.service.store_mut();
        store
            .rotate_leaked(
                &who(whose),
                token,
                WallMs(NOW + 1),
                &swarm_kernel_testkit::fakes::forms(),
            )
            .unwrap()
            .unwrap()
    }

    fn bytes(h: &H, n: u64) -> String {
        texts(
            &raw(h),
            &format!(
                "SELECT quote(rowid) || quote(swarm_id) || quote(member) || quote(session_id)
                    || quote(epoch) || quote(ceiling) || quote(issued_by) || quote(issued_at)
                    || quote(expires_at) || quote(token_hash) || quote(state) || quote(state_at)
                    || quote(end_cause) FROM credentials WHERE credential_id = '{}'",
                cred(n)
            ),
        )
        .remove(0)
    }

    /// A row of the thief whose end is not a readable one is not an end: one damaged value in a
    /// live row makes it, and the repair of that value brings the credential back. So every row
    /// of the principal reads as ended afterwards; one that did before is not touched.
    #[test]
    fn a_contradictory_state_keeps_no_credential_alive() {
        let mut wrong = Vec::new();
        for state in ["live", "revoked", "expired", "x"] {
            for at in ["NULL", "1700000000000", "-1"] {
                for cause in ["NULL", "'revoked'", "'issuer_revoked'", "'x'"] {
                    let mut h = issued();
                    raw(&h)
                        .execute_batch(&format!(
                            "UPDATE credentials SET state = '{state}', state_at = {at},
                                 end_cause = {cause} WHERE credential_id = '{}'",
                            cred(1)
                        ))
                        .unwrap();
                    let read = |h: &H| h.service.store().credential(&cred(1));
                    let over = |c: &CredentialState| *c != CredentialState::Live;
                    let was = read(&h).is_ok_and(|c| over(&c.unwrap().state));
                    let before = bytes(&h, 1);
                    let others = [bytes(&h, 2), bytes(&h, 3)];
                    leaked(&mut h, A);
                    let is = read(&h).is_ok_and(|c| over(&c.unwrap().state));
                    if was {
                        assert_eq!(bytes(&h, 1), before, "{state} {at} {cause}");
                    }
                    assert_eq!([bytes(&h, 2), bytes(&h, 3)], others);
                    if !is {
                        // What a human does who finds the damaged value.
                        raw(&h)
                            .execute_batch(&format!(
                                "UPDATE credentials SET state = 'live', state_at = NULL,
                                     end_cause = NULL WHERE credential_id = '{}'",
                                cred(1)
                            ))
                            .unwrap();
                        wrong.push((state, at, cause, works(&h, 1)));
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "not ended, works after the repair: {wrong:?}"
        );
    }

    /// Whatever index has lost the row of the thief's credential, it ends. And an index that has
    /// lost the row of another principal does not make its credentials those of nobody.
    #[test]
    fn no_stale_index_changes_what_ends() {
        let indexes = texts(
            &raw(&issued()),
            "SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'credentials'",
        );
        assert!(indexes.len() >= 6, "{indexes:?}");
        for index in indexes.iter().filter(|i| *i != "credentials_dead") {
            let mut h = issued();
            lose(&h, index, "credentials", 1);
            if index.contains("_live_") {
                // SQLite does not change a row that an index over it has lost. So the whole
                // command is refused, like `session.credential.revoke` and `principal revoke`.
                let before = [bytes(&h, 1), bytes(&h, 2), bytes(&h, 3)];
                let epoch = "SELECT quote(epoch) || quote(token_hash) FROM principals";
                let was = texts(&raw(&h), epoch);
                let store = h.service.store_mut();
                let done = store.rotate_leaked(
                    &who(A),
                    [9; 32],
                    WallMs(NOW + 1),
                    &swarm_kernel_testkit::fakes::forms(),
                );
                assert!(done.is_err(), "{index}: {done:?}");
                assert_eq!(
                    [bytes(&h, 1), bytes(&h, 2), bytes(&h, 3)],
                    before,
                    "{index}"
                );
                assert_eq!(texts(&raw(&h), epoch), was, "{index}");
                continue;
            }
            let done = leaked(&mut h, A);
            assert_eq!((done.issued, done.unknown_issuer), (1, 0), "{index}");
            assert!(!works(&h, 1) && works(&h, 2) && works(&h, 3), "{index}");
            let states = "SELECT state FROM credentials NOT INDEXED ORDER BY rowid";
            assert_eq!(
                texts(&raw(&h), states),
                ["revoked", "live", "live"],
                "{index}"
            );
        }
        let indexes = texts(
            &raw(&issued()),
            "SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'principals'",
        );
        assert!(!indexes.is_empty());
        for index in &indexes {
            for lost in [B, OP] {
                let mut h = issued();
                let row =
                    format!("SELECT quote(rowid) FROM principals WHERE principal_id = '{lost}'");
                let row = texts(&raw(&h), &row)[0].parse().unwrap();
                lose(&h, index, "principals", row);
                let before = [bytes(&h, 2), bytes(&h, 3)];
                let done = leaked(&mut h, A);
                assert_eq!((done.issued, done.unknown_issuer), (1, 0), "{index} {lost}");
                assert_eq!([bytes(&h, 2), bytes(&h, 3)], before, "{index} {lost}");
            }
        }
    }

    /// Criterion 4: a driver that a repair can bring back is told. A revoked mark beside a token
    /// is no readable revocation: the kernel never leaves one.
    #[test]
    fn a_driver_that_is_not_readably_revoked_is_told() {
        let mut wrong = Vec::new();
        for (revoked, token, told) in [
            ("0", "token_hash", true),
            ("1", "NULL", false),
            ("1", "token_hash", true),
            ("7", "token_hash", true),
            ("0", "NULL", true),
        ] {
            for (whose, column) in [(B, "b"), (OBS, "observer")] {
                let mut h = issued();
                raw(&h)
                    .execute_batch(&format!(
                        "UPDATE principals SET revoked = {revoked}, token_hash = {token}
                         WHERE principal_id = '{whose}'"
                    ))
                    .unwrap();
                let done = leaked(&mut h, OP);
                let named = done
                    .not_covered
                    .iter()
                    .any(|p| p.principal == Some(who(whose)));
                if named != told {
                    wrong.push((column, revoked, token, named));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// The most that a Swarm holds, beside as many ended ones as are kept, and more Swarms than
    /// the output names. All end, all are counted, and what is kept stays within its limit once
    /// the kernel has tidied up.
    #[test]
    fn the_largest_ledger_ends_as_a_whole() {
        let mut h = world();
        let live = PER_SWARM;
        let dead = DEAD_PER_SWARM;
        {
            let mut db = raw(&h);
            let tx = db.transaction().unwrap();
            for n in 0..live {
                row(&tx, n, SWARM, A);
            }
            for n in 0..dead {
                row(&tx, 100_000 + n, SWARM, A);
            }
            tx.execute(
                "UPDATE credentials SET state = 'expired', state_at = ?1
                 WHERE rowid > ?2",
                [i64::try_from(NOW).unwrap(), i64::try_from(live).unwrap()],
            )
            .unwrap();
            for n in 0..130_u64 {
                let swarm = swarm_kernel_core::ids::SwarmId::from_u128(u128::from(1_000 + n));
                row(&tx, 200_000 + n, &swarm.to_string(), A);
            }
            tx.commit().unwrap();
        }
        let done = leaked(&mut h, A);
        assert_eq!((done.issued, done.unknown_issuer), (live + 130, 0));
        assert_eq!((done.swarm_count, done.swarms.len()), (131, 100));
        let left = "SELECT quote(count(*)) FROM credentials WHERE state = 'live'";
        assert_eq!(texts(&raw(&h), left), ["0"]);
        while h
            .service
            .store_mut()
            .prune_credentials(WallMs(0), 1000)
            .unwrap()
            > 0
        {}
        // What the command ended is the newest, so it is kept: `--all` still shows it.
        let kept = format!(
            "SELECT quote(count(*)) || ' ' || quote(sum(state = 'revoked')) FROM credentials
             WHERE swarm_id = '{SWARM}'"
        );
        assert_eq!(texts(&raw(&h), &kept), [format!("{dead} {live}")]);
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        let mut c = h.caller(who).unwrap().on(ConnectionId(1));
        // As the handshake does: the epoch that the token had then.
        c.credential_epoch = Some(1);
        let r = h.call_at(&c, Version::V0_3, method, p);
        serde_json::from_slice(&r.raw).unwrap()
    }

    fn attach(h: &mut H, who: &str, worker: u64) {
        let p = json!({"swarm_id": SWARM, "worker_generation": worker,
            "binding_kinds": ["paseo"], "operation_id": format!("attach-{who}-{worker}")});
        let r = call(h, who, "driver.attach", &p);
        assert!(r.get("error").is_none(), "{r}");
    }

    /// The thief asks for a credential while the command runs. If the issue commits first, the
    /// command ends it. If the command commits first, there is no credential.
    #[test]
    fn an_issue_at_the_same_moment_leaves_nothing() {
        let issue = json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1}});
        for point in [None, Some(points::CREDENTIAL)] {
            for flag in [true, false] {
                let mut h = world();
                attach(&mut h, "a", 1);
                let dir = h.service.store().dir().unwrap().to_owned();
                let command = move || {
                    let mut s = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
                    if flag {
                        s.rotate_leaked(
                            &who(A),
                            [9; 32],
                            WallMs(NOW + 1),
                            &swarm_kernel_testkit::fakes::forms(),
                        )
                        .unwrap();
                    } else {
                        s.rotate_principal(&who(A), [9; 32], WallMs(NOW + 1))
                            .unwrap();
                    }
                };
                let r = if let Some(point) = point {
                    h.faults.hook(point, command);
                    call(&mut h, "a", "session.credential.issue", &issue)
                } else {
                    let r = call(&mut h, "a", "session.credential.issue", &issue);
                    command();
                    r
                };
                let live = "SELECT quote(count(*)) FROM credentials WHERE state = 'live'";
                let left = texts(&raw(&h), live).remove(0);
                let case = format!("{point:?} {flag}: {r}");
                assert_eq!(r.get("error").is_some(), point.is_some(), "{case}");
                // Without the flag the credential of before the command lives on.
                let want = if point.is_none() && !flag { "1" } else { "0" };
                assert_eq!(left, want, "{case}");
            }
        }
    }

    const LARGEST: u64 = 9_007_199_254_740_991;

    /// `attach_epoch:worker_generation` of driver A and of driver B.
    fn numbers(h: &H) -> Vec<String> {
        let all = "SELECT attach_epoch || ':' || worker_generation FROM grants
            WHERE attach_epoch > 0 ORDER BY principal";
        texts(&raw(h), all)
    }

    /// The thief attaches with the largest number while the command runs. Whoever commits
    /// first, no number of the thief is left: the honest driver attaches with the smallest.
    /// Another driver of the Swarm notices nothing.
    #[test]
    fn an_attach_at_the_same_moment_leaves_no_number() {
        for point in [None, Some(points::ATTACH)] {
            let mut h = world();
            attach(&mut h, "a", 1);
            attach(&mut h, "b", 5);
            let dir = h.service.store().dir().unwrap().to_owned();
            let command = move || {
                let mut s = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
                s.rotate_leaked(
                    &who(A),
                    [9; 32],
                    WallMs(NOW + 1),
                    &swarm_kernel_testkit::fakes::forms(),
                )
                .unwrap();
            };
            let p = json!({"swarm_id": SWARM, "worker_generation": LARGEST,
                "binding_kinds": ["paseo"], "operation_id": "thief"});
            let r = if let Some(point) = point {
                h.faults.hook(point, command);
                call(&mut h, "a", "driver.attach", &p)
            } else {
                let r = call(&mut h, "a", "driver.attach", &p);
                command();
                r
            };
            let case = format!("{point:?}: {r}");
            assert_eq!(r.get("error").is_some(), point.is_some(), "{case}");
            let own = if point.is_some() { "1:0" } else { "3:0" };
            assert_eq!(numbers(&h), [own, "2:5"], "{case}");
            // The old token opens nothing with the number that is free again.
            let again = json!({"swarm_id": SWARM, "worker_generation": 0,
                "binding_kinds": ["paseo"], "operation_id": "again"});
            let r = call(&mut h, "a", "driver.attach", &again);
            assert_eq!(r["error"]["code"], "unauthenticated", "{case}: {r}");
            let mut c = h.caller("a").unwrap().on(ConnectionId(3));
            c.credential_epoch = Some(2);
            let r = h.call_at(&c, Version::V0_3, "driver.attach", &again);
            let r: Value = serde_json::from_slice(&r.raw).unwrap();
            assert!(r.get("error").is_none(), "{case}: {r}");
        }
    }

    /// The number, the token and the credentials change together or not at all.
    #[test]
    fn a_number_never_goes_back_without_the_token() {
        for point in [points::PRINCIPAL, points::PRINCIPAL_COMMIT] {
            let mut h = issued();
            attach(&mut h, "a", LARGEST);
            h.faults.arm(point, 1);
            let store = h.service.store_mut();
            let r = store.rotate_leaked(
                &who(A),
                [9; 32],
                WallMs(NOW + 1),
                &swarm_kernel_testkit::fakes::forms(),
            );
            assert!(r.is_err(), "{point}");
            assert_eq!(numbers(&h), [format!("1:{LARGEST}")], "{point}");
            assert!(works(&h, 1), "{point}");
            leaked(&mut h, A);
            assert_eq!(numbers(&h), ["1:0"], "{point}");
        }
    }

    /// No number that somebody damaged stops the command, and none keeps the driver out.
    #[test]
    fn a_damaged_number_goes_back_too() {
        for value in ["-1", "9007199254740992", "9223372036854775807"] {
            let mut h = issued();
            attach(&mut h, "a", 3);
            attach(&mut h, "b", 5);
            raw(&h)
                .execute_batch(&format!(
                    "UPDATE grants SET worker_generation = {value}
                     WHERE principal = '{A}'"
                ))
                .unwrap();
            assert_eq!(leaked(&mut h, A).issued, 1, "{value}");
            assert_eq!(numbers(&h), ["1:0", "2:5"], "{value}");
            assert!(!works(&h, 1) && works(&h, 2), "{value}");
        }
    }

    /// The operator repeats the thief's approved operation with its new token: there is no token
    /// in the answer, and nothing is live.
    #[test]
    fn a_repeated_issue_brings_nothing_back() {
        let issue = json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1},
            "operation_id": "issue"});
        let mut f = fixture();
        f["passphrases"] = json!(["operator"]);
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "session.credential.issue", "swarm_id": SWARM, "operation_id": "issue",
            "request": {"method": "session.credential.issue", "params": issue}}]);
        let mut h = authority_harness::<SqliteStore>(&f).unwrap();
        let first = call(&mut h, "operator", "session.credential.issue", &issue);
        let token = first.pointer("/result/token").and_then(Value::as_str);
        let token = token.unwrap_or_else(|| panic!("{first}")).to_owned();
        assert_eq!(leaked(&mut h, OP).issued, 1);
        let again = call(&mut h, "operator", "session.credential.issue", &issue).to_string();
        assert!(!again.contains(&token), "{again}");
        let live = "SELECT quote(count(*)) FROM credentials WHERE state = 'live'";
        assert_eq!(texts(&raw(&h), live), ["0"], "{again}");
    }

    /// The list changes nothing, also beside a row whose time has passed and beside damage, and
    /// shows every row under `--all`.
    #[test]
    fn the_list_only_reads() {
        let h = issued();
        raw(&h)
            .execute_batch(
                "UPDATE credentials SET expires_at = issued_at + 1 WHERE rowid = 1;
                 UPDATE credentials SET issued_by = 'x' WHERE rowid = 2",
            )
            .unwrap();
        let all = || {
            let db = raw(&h);
            let tables = texts(&db, "SELECT name FROM sqlite_schema WHERE type = 'table'");
            let mut out: Vec<String> = Vec::new();
            for t in tables.iter().filter(|t| !t.starts_with("sqlite_stat")) {
                let columns = texts(&db, &format!("SELECT name FROM pragma_table_info('{t}')"));
                let row: Vec<String> = columns.iter().map(|c| format!("quote({c})")).collect();
                let sql = format!("SELECT '{t} ' || {} FROM {t}", row.join(" || ' ' || "));
                out.extend(texts(&db, &sql));
            }
            out
        };
        let before = all();
        for (every, rows) in [(false, 2), (true, 3)] {
            let which = Shown {
                swarm: None,
                issuer: None,
                all: every,
                now: WallMs(NOW + 1),
            };
            let shown = h.service.store().show_credentials(&which).unwrap();
            assert_eq!(shown.len(), rows, "{shown:?}");
        }
        assert_eq!(all(), before);
    }
}
