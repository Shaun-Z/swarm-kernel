//! The real `principal revoke` on a ledger with one damaged row (SPEC §15.4 "Damaged
//! records", Lead #399): only a damaged row of a principal that is to be revoked may
//! stop it. The token is gone, the principal's sessions end and their credentials die,
//! whatever else cannot be read, and stderr says what was not settled. Without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    /// Owns alice's and bob's sessions and issued alice's credential.
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    /// Owns carol's session and issued its credential.
    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    /// Has a scope and no session.
    const IDLE: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const INCOMPLETE: &str = "may be incomplete";
    const UNNAMED: &str = "a Swarm that cannot be read";

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn call(h: &mut Harness<SqliteStore>, who: &str, method: &str, p: &Value) -> Value {
        let on = ConnectionId(if who == "driver" { 1 } else { 2 });
        let c = h.caller(who).unwrap().on(on);
        let r: Response = h.call_at(&c, Version::V0_3, method, p);
        let reply: Value = serde_json::from_slice(&r.raw).unwrap();
        assert!(reply.get("error").is_none(), "{method}: {reply}");
        reply["result"].clone()
    }

    /// A kernel home with two drivers at work in one Swarm: two queued
    /// deliveries, a reset for alice that may have run, and a credential of each driver.
    fn home() -> Home {
        static N: AtomicU32 = AtomicU32::new(0);
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let session = |id: &str, member: &str, driver: &str| json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1});
        let members: Vec<Value> = ["alice", "bob", "carol"]
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "r"}))
            .collect();
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2,
                "roles": [{"role_id": "r",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": driver(DRV), "other": driver(OTHER), "idle": driver(IDLE)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [session(ALICE, "alice", DRV), session(BOB, "bob", DRV),
                session(CAROL, "carol", OTHER)],
            "intents": [{"intent_id": "int_0123456789ABCDEFGHJKMNPQRS", "kind": "reset",
                "member_id": "alice", "origin": "apply", "replay_key": "rk",
                "lease_epoch": 1, "driver_epoch": 1, "outcome_unknown": true,
                "leased_by": "driver",
                "expected_session": {"session_id": ALICE, "epoch": 1},
                "launch_digest": format!("sha256:{}", "bb".repeat(32)),
                "prompt_digest": format!("sha256:{}", "cc".repeat(32))}]
        }))
        .unwrap();
        for who in ["driver", "other"] {
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "att"});
            call(&mut h, who, "driver.attach", &attach);
        }
        for (who, session) in [("driver", ALICE), ("other", CAROL)] {
            let issue = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
            call(&mut h, who, "session.credential.issue", &issue);
        }
        for key in ["k1", "k2"] {
            let send = json!({"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1},
                "to": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": key});
            call(&mut h, "driver", "message.send", &send);
        }
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
        let dir = PathBuf::from(root).join(format!("skr{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let home = Home(dir);
        let from = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let to = home.0.join("ledger.sqlite3");
        let source = Connection::open(from).unwrap();
        source
            .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
            .unwrap();
        // The fixture keeps the scopes in memory; a kernel stores them.
        for who in [OP, DRV, OTHER, IDLE] {
            let grant = "INSERT OR IGNORE INTO grants (principal, swarm_id) VALUES (?1, ?2)";
            home.ledger().execute(grant, [who, SWARM]).unwrap();
        }
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
        home
    }

    impl Home {
        fn ledger(&self) -> Connection {
            let c = Connection::open(self.0.join("ledger.sqlite3")).unwrap();
            c.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            c
        }

        /// Exactly one row changes.
        fn damage(&self, sql: &str) {
            assert_eq!(self.ledger().execute(sql, []).unwrap(), 1, "{sql}");
        }

        fn count(&self, sql: &str) -> i64 {
            self.ledger().query_row(sql, [], |r| r.get(0)).unwrap()
        }

        /// `principal revoke`: whether it exited 0, and its stderr.
        fn revoke(&self, id: &str) -> (bool, String) {
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&self.0)
                .args(["principal", "revoke", "--id", id])
                .env("XDG_RUNTIME_DIR", &self.0)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            (out.status.success(), stderr)
        }

        fn unsettled(&self) -> i64 {
            self.count("SELECT COUNT(*) FROM audit WHERE kind = 'revocation.lifecycle_unsettled'")
        }

        /// `drivers` are revoked in full; the sessions and credentials of the others
        /// are as they were.
        fn check_revoked(&self, drivers: &[&str], case: &str) {
            let of = |d: &str| {
                let live =
                    format!("principal_id = '{d}' AND (revoked <> 1 OR token_hash IS NOT NULL)");
                [
                    self.count(&format!("SELECT COUNT(*) FROM principals WHERE {live}")),
                    self.count(&format!(
                        "SELECT COUNT(*) FROM sessions
                         WHERE driver = '{d}' AND ended_at IS NULL AND replaced_at IS NULL"
                    )),
                    self.count(&format!(
                        "SELECT COUNT(*) FROM credentials WHERE issued_by = '{d}' AND state = 'live'"
                    )),
                ]
            };
            for d in [DRV, OTHER] {
                let sessions = if d == DRV { 2 } else { 1 };
                let want = if drivers.contains(&d) {
                    [0; 3]
                } else {
                    [1, sessions, 1]
                };
                assert_eq!(of(d), want, "{case}: {d}");
            }
        }
    }

    /// Text that is not UTF-8.
    const NOT_TEXT: &str = "CAST(x'ff' AS TEXT)";

    /// One damaged row outside the principals: the revocation of a driver with sessions
    /// in the Swarm succeeds and names it when its work was left unsettled. The
    /// revocation of a driver without one has nothing to settle there.
    #[test]
    fn damage_in_a_swarm_stops_no_revocation() {
        for (damage, unsettled) in [
            (
                "UPDATE deliveries SET state = 'acknowledged', terminal_at = 1, lease_epoch = -1
                 WHERE rowid = 1"
                    .to_owned(),
                true,
            ),
            (
                format!("UPDATE deliveries SET recipient = {NOT_TEXT} WHERE rowid = 2"),
                true,
            ),
            (format!("UPDATE swarms SET team_id = {NOT_TEXT}"), false),
            ("UPDATE swarms SET swarm_id = 'garbage'".to_owned(), true),
            (
                format!("UPDATE swarm_authority SET authority = {NOT_TEXT}"),
                true,
            ),
            ("DELETE FROM swarm_authority".to_owned(), true),
            (
                "UPDATE intents SET seq = 9223372036854775807".to_owned(),
                true,
            ),
        ] {
            for (id, unsettled) in [(DRV, unsettled), (IDLE, false)] {
                let home = home();
                home.damage(&damage);
                let (ok, stderr) = home.revoke(id);
                assert!(ok, "{damage}: {stderr}");
                assert_eq!(stderr.contains(SWARM), unsettled, "{damage}: {stderr}");
                home.check_revoked(&[id], &damage);
                assert_eq!(home.unsettled(), i64::from(unsettled), "{damage}");
            }
        }
    }

    /// A session row of the driver itself: it ends by its stored owner, and its
    /// credential, issued here by the operator, dies with it. The audit says what can
    /// be read and invents nothing.
    #[test]
    fn a_damaged_session_ends_with_its_owner() {
        for (damage, named, audited) in [
            ("epoch = -1", true, "member MEMBER epoch unreadable"),
            ("epoch = 0", true, "member MEMBER epoch unreadable"),
            (
                "session_id = 'garbage'",
                true,
                "session unreadable member MEMBER",
            ),
            (
                "session_id = CAST(x'ff' AS TEXT)",
                true,
                "session unreadable member MEMBER",
            ),
            (
                "member = CAST(x'ff' AS TEXT)",
                true,
                "member unreadable epoch 1",
            ),
            ("swarm_id = 'garbage'", false, "member MEMBER epoch 1"),
            (
                "swarm_id = CAST(x'ff' AS TEXT)",
                false,
                "member MEMBER epoch 1",
            ),
        ] {
            let audited = |member: &str| audited.replace("MEMBER", member);
            // alice's driver has another session there, carol's has none.
            for (driver, member, session) in [(DRV, "alice", ALICE), (OTHER, "carol", CAROL)] {
                let audited = audited(member);
                let home = home();
                home.damage(&format!(
                    "UPDATE credentials SET issued_by = '{OP}' WHERE member = '{member}'"
                ));
                home.damage(&format!(
                    "UPDATE sessions SET {damage} WHERE session_id = '{session}'"
                ));
                let (ok, stderr) = home.revoke(driver);
                assert!(ok, "{damage}: {stderr}");
                home.check_revoked(&[driver], damage);
                let live = format!(
                    "SELECT COUNT(*) FROM credentials WHERE member = '{member}' AND state = 'live'"
                );
                assert_eq!(home.count(&live), 0, "{damage}");
                let warning = if named { SWARM } else { UNNAMED };
                assert!(stderr.contains(warning), "{damage}: {stderr}");
                assert!(home.unsettled() > 0, "{damage}");
                let ended = format!(
                    "SELECT COUNT(*) FROM audit WHERE kind = 'session.ended'
                     AND detail LIKE '%{audited}%driver {driver} reason revoked'"
                );
                assert_eq!(home.count(&ended), 1, "{damage}");
            }
        }
    }

    /// An open session that a damaged older row outranks is not its member's latest any
    /// more. It ends all the same, and is no session bound meanwhile.
    #[test]
    fn a_session_behind_a_damaged_one_ends() {
        let home = home();
        home.damage(&format!(
            "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding, replaced_at)
             SELECT 'sess_3123456789ABCDEFGHJKMNPQRS', swarm_id, member, 7, driver, x'00', 1
             FROM sessions WHERE session_id = '{ALICE}'"
        ));
        let (ok, stderr) = home.revoke(DRV);
        assert!(ok && stderr.contains(SWARM), "{stderr}");
        home.check_revoked(&[DRV], "older row");
    }

    /// The same for an operator's own pull-only session.
    #[test]
    fn a_damaged_pull_only_session_ends_with_its_operator() {
        let home = home();
        home.damage(&format!(
            "UPDATE sessions SET driver = '{OP}', epoch = -1 WHERE session_id = '{BOB}'"
        ));
        let (ok, stderr) = home.revoke(OP);
        assert!(ok && stderr.contains(SWARM), "{stderr}");
        home.check_revoked(&[DRV, OTHER], "pull-only");
        let open =
            format!("SELECT COUNT(*) FROM sessions WHERE driver = '{OP}' AND ended_at IS NULL");
        assert_eq!(home.count(&open), 0);
    }

    /// Damage in another principal's row or in a scope: the revocation succeeds, and an
    /// operator's says that its list may be incomplete.
    #[test]
    fn damage_in_other_principals_and_scopes_is_reported() {
        let home1 = home();
        let (ok, stderr) = home1.revoke(OP);
        assert!(ok && !stderr.contains(INCOMPLETE), "{stderr}");
        home1.check_revoked(&[DRV, OTHER], "no damage");

        for damage in [
            format!("UPDATE grants SET swarm_id = {NOT_TEXT} WHERE principal = '{IDLE}'"),
            format!("UPDATE grants SET swarm_id = 'garbage' WHERE principal = '{OP}'"),
            format!("UPDATE grants SET principal = {NOT_TEXT} WHERE principal = '{IDLE}'"),
        ] {
            let home = home();
            home.damage(&damage);
            let (ok, stderr) = home.revoke(OP);
            assert!(ok, "{damage}: {stderr}");
            assert!(stderr.contains(INCOMPLETE), "{damage}: {stderr}");
            home.check_revoked(&[DRV, OTHER], &damage);
        }

        // Which operator it is under cannot be read, so it is not revoked, and said so.
        let home3 = home();
        home3.damage(&format!(
            "UPDATE principals SET operator = 'garbage' WHERE principal_id = '{OTHER}'"
        ));
        let (ok, stderr) = home3.revoke(OP);
        assert!(ok && stderr.contains(INCOMPLETE), "{stderr}");
        assert!(stderr.contains(&left(OTHER)), "{stderr}");
        home3.check_revoked(&[DRV], "operator");
        // What stderr says to do works.
        let (ok, stderr) = home3.revoke(OTHER);
        assert!(ok && stderr.is_empty(), "{stderr}");
        home3.check_revoked(&[DRV, OTHER], "operator, by ID");

        let home4 = home();
        home4.damage(&format!(
            "UPDATE principals SET epoch = -1 WHERE principal_id = '{OTHER}'"
        ));
        let (ok, stderr) = home4.revoke(DRV);
        assert!(ok && !stderr.contains(INCOMPLETE), "{stderr}");
        home4.check_revoked(&[DRV], "another driver");
    }

    /// The text that names the principals an operator's revocation left.
    fn left(named: &str) -> String {
        format!(
            "swarm-kernel: these drivers or observers are not revoked, because the operator \
             stored for them cannot be read or does not exist: {named}. If one of them belongs \
             to {OP}, revoke it by its ID: swarm-kernel principal revoke --id <principal_id>\n"
        )
    }

    /// Every way a driver can be left is named, up to 20 of them; a revoked one, another
    /// operator's and an operator itself are not. No other revocation says so.
    #[test]
    fn an_operators_revocation_names_who_is_left() {
        let home = home();
        let unknown = "op_7123456789ABCDEFGHJKMNPQRS";
        let live = "op_6123456789ABCDEFGHJKMNPQRS";
        let add = |id: &str, kind: &str, operator: &str, revoked: i64| {
            home.damage(&format!(
                "INSERT INTO principals (principal_id, kind, operator, epoch, revoked)
                 VALUES ({id}, '{kind}', {operator}, 1, {revoked})"
            ));
        };
        add(&format!("'{live}'"), "operator", "NULL", 0);
        let obs = "'obs_0123456789ABCDEFGHJKMNPQRS'";
        add(obs, "observer", &format!("'{unknown}'"), 0);
        add(
            "'drv_3123456789ABCDEFGHJKMNPQRS'",
            "driver",
            &format!("'{live}'"),
            0,
        );
        add("'drv_4123456789ABCDEFGHJKMNPQRS'", "driver", "'garbage'", 1);
        add("'drv_5123456789ABCDEFGHJKMNPQRS'", "driver", NOT_TEXT, 2);
        // A driver's ID is no operator.
        add(
            "'drv_6123456789ABCDEFGHJKMNPQRS'",
            "driver",
            &format!("'{OTHER}'"),
            0,
        );
        add(NOT_TEXT, "driver", "'garbage'", 0);
        add("'garbage'", "driver", "'garbage'", 0);
        // An operator is under nobody, whatever its own ID says.
        add("'op_garbage'", "operator", "NULL", 0);

        let (ok, stderr) = home.revoke(IDLE);
        assert!(ok && stderr.is_empty(), "{stderr}");
        let (ok, stderr) = home.revoke(OP);
        assert!(ok, "{stderr}");
        let named = "drv_5123456789ABCDEFGHJKMNPQRS, drv_6123456789ABCDEFGHJKMNPQRS, \
                     obs_0123456789ABCDEFGHJKMNPQRS";
        let unnamed = format!("{named}, 2 whose ID cannot be read");
        assert!(stderr.contains(&left(&unnamed)), "{stderr}");
        home.check_revoked(&[DRV, OTHER], "others left");

        for n in 10..29 {
            let id = format!("'drv_7{n}3456789ABCDEFGHJKMNPQRS'");
            add(&id, "driver", "'garbage'", 0);
        }
        let (ok, stderr) = home.revoke(OP);
        assert!(ok, "{stderr}");
        assert!(stderr.contains(", 2 more, 2 whose ID"), "{stderr}");
        let shown = stderr.matches("drv_").count() + stderr.matches("obs_").count();
        assert_eq!(shown, 20, "{stderr}");
    }

    /// The principal's own row: a damaged mark is no revocation yet, and a row that
    /// cannot be changed stops the command with nothing written.
    #[test]
    fn a_damaged_own_row_is_revoked_or_stops_it() {
        let marked = home();
        marked.damage(&format!(
            "UPDATE principals SET revoked = -1 WHERE principal_id = '{DRV}'"
        ));
        let (ok, stderr) = marked.revoke(DRV);
        assert!(ok, "{stderr}");
        marked.check_revoked(&[DRV], "revoked = -1");

        let stuck = home();
        stuck.damage(&format!(
            "UPDATE principals SET epoch = 9223372036854775807 WHERE principal_id = '{DRV}'"
        ));
        let before = stuck.count("SELECT COUNT(*) FROM audit");
        let (ok, stderr) = stuck.revoke(DRV);
        assert!(!ok && stderr.contains("corrupt_store"), "{stderr}");
        stuck.check_revoked(&[], "epoch");
        assert_eq!(stuck.count("SELECT COUNT(*) FROM audit"), before);
    }
}
