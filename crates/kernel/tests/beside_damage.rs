//! DAMAGE-CONTAIN-2c (Lead #420, #435, #438): the commands that take a Swarm back or take
//! power away, beside damage. A damaged Swarm stops no `swarm downgrade`, `swarm downgrade
//! prepare` or `swarm receipt consume` of another one; an operator that may not act runs
//! none of them; `principal revoke` says what a ledger that fails its integrity check means;
//! and the commands about principals take every ledger that a kernel serves (ruling D7). The real binary, except where a passphrase is typed. Without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::error::KernelError;
    use swarm_kernel_server::OfflineCheck;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn harness() -> Harness<SqliteStore> {
        let h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"}],
                "members": [{"member_id": "lead", "role_id": "orchestrator",
                    "pool": "claude"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]}}
        }))
        .unwrap();
        // A delivery of the other Swarm that a stopped kernel had leased.
        ledger(&h)
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF;
                 CREATE TEMP TABLE one AS SELECT * FROM swarms;
                 UPDATE one SET swarm_id = '{OTHER}', locator = 'elsewhere';
                 INSERT INTO swarms SELECT * FROM one;
                 INSERT INTO deliveries (delivery_id, swarm, node, seq, sender, recipient, state,
                    outcome_unknown, lease_epoch, lease_open, holder, holder_idempotent,
                    expires_at, admission_order, domain_driver, domain_kind, domain_handle,
                    holder_driver_epoch, holder_attach_epoch)
                 VALUES ('dlv_0123456789ABCDEFGHJKMNPQRS', '{OTHER}',
                    'node_0123456789ABCDEFGHJKMNPQRS', 1, 'not a member', 'lead',
                    'dispatching', 0, 1, 1, 'drv_0123456789ABCDEFGHJKMNPQRS', 0,
                    {NOW}, 1, 'drv_0123456789ABCDEFGHJKMNPQRS', 'paseo', 'a', 1, 1)"
            ))
            .unwrap();
        h
    }

    fn ledger(h: &Harness<SqliteStore>) -> Connection {
        Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap()
    }

    fn request() -> swarm_kernel::downgrade::Request {
        let params = json!({"swarm_id": SWARM, "operation_id": "op-d", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 0});
        let file = json!({"format": 1, "operator": OP, "kind": "operation",
            "method": "swarm.downgrade", "params": params});
        swarm_kernel::downgrade::parse_request(file.to_string().as_bytes()).unwrap()
    }

    /// A kernel home with a copy of the harness's ledger, removed on drop.
    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        fn of(h: &Harness<SqliteStore>) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let root = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
            let dir = PathBuf::from(root).join(format!("skb{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let home = Self(dir);
            let to = home.0.join("ledger.sqlite3");
            ledger(h)
                .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
                .unwrap();
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
            // The fixture keeps the scopes in memory; a kernel stores them.
            home.sql(&format!(
                "INSERT OR IGNORE INTO grants VALUES ('{OP}', '{SWARM}', 0, 0, '')"
            ));
            home
        }

        fn sql(&self, sql: &str) {
            let c = Connection::open(self.0.join("ledger.sqlite3")).unwrap();
            c.execute_batch(&format!(
                "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {sql}"
            ))
            .unwrap();
        }

        /// Whether the command exited 0, its stdout and its stderr.
        fn run(&self, args: &[&str]) -> (bool, String, String) {
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&self.0)
                .args(args)
                .env("XDG_RUNTIME_DIR", &self.0)
                .output()
                .unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            (out.status.success(), text(&out.stdout), text(&out.stderr))
        }
    }

    #[test]
    fn a_swarm_is_downgraded_beside_a_damaged_one() {
        let mut h = harness();
        let home = Home::of(&h);
        let file = home.0.join("request.json");
        let (done, _, err) = home.run(&[
            "swarm",
            "downgrade",
            "prepare",
            "--swarm",
            SWARM,
            "--native-mode",
            "off",
            "--operation-id",
            "op-d",
            "--out",
            file.to_str().unwrap(),
        ]);
        assert!(done, "{err}");
        assert!(file.exists());

        // The downgrade itself reads a passphrase, so it runs on the service; the binary
        // starts it the same way.
        let r = request();
        let OfflineCheck::Proceed { operator_epoch } = h.service.offline_check(&r.offline).unwrap()
        else {
            panic!("a new request");
        };
        let record = swarm_kernel_testkit::harness::offline_downgrade(
            &mut h.service,
            &r.offline,
            operator_epoch,
        )
        .unwrap();
        let id = record.handback.header.handback_id.0.to_string();

        let home = Home::of(&h);
        let (done, out, err) = home.run(&[
            "swarm",
            "receipt",
            "consume",
            "--receipt-id",
            &id,
            "--swarm",
            SWARM,
            "--operation-id",
            "op-d",
            "--digest",
            record.handback_digest.as_str(),
            "--consumer-operation-id",
            "c-1",
        ]);
        assert!(done, "{err}");
        let out: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(out["consumed"]["consumer_operation_id"], json!("c-1"));
    }

    /// The rule of every request (SPEC §12.2): an operator under another principal is no
    /// operator, whatever else its row says. No kernel writes such a row.
    #[test]
    fn an_operator_that_may_not_act_downgrades_nothing() {
        let mut h = harness();
        h.service.offline_check(&request().offline).unwrap();
        let set = |value: &str| {
            let sql =
                format!("UPDATE principals SET operator = {value} WHERE principal_id = '{OP}'");
            let db = ledger(&h);
            db.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
                .unwrap();
            assert_eq!(db.execute(&sql, []).unwrap(), 1);
        };
        set("'op_1123456789ABCDEFGHJKMNPQRS'");
        let refused = h.service.offline_check(&request().offline);
        assert!(
            matches!(refused, Err(KernelError::CorruptStore(_))),
            "{refused:?}"
        );
    }

    #[test]
    fn a_revocation_says_that_a_running_kernel_serves_on() {
        let home = Home::of(&harness());
        home.sql(BROKEN_FILE);
        let state = || {
            let c = Connection::open(home.0.join("ledger.sqlite3")).unwrap();
            let sql = "SELECT (SELECT revoked FROM principals), (SELECT COUNT(*) FROM audit)";
            c.query_row(sql, [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
        };
        let before = state();
        let (done, out, err) = home.run(&["principal", "revoke", "--id", OP]);
        assert!(!done && out.is_empty(), "{out}");
        for part in [
            "the database failed an integrity check",
            &format!("{OP} is not revoked and nothing was recorded"),
            "A kernel that is already running keeps serving",
            "That stops every Swarm on it",
            "until the ledger is repaired",
        ] {
            assert!(err.contains(part), "{part}: {err}");
        }
        assert_eq!((before.0, state()), (0, before));
        // The other commands say only that the check failed.
        let (done, _, err) = home.run(&["principal", "list"]);
        assert!(!done && !err.contains("revoked"), "{err}");
    }

    /// Two tables share their pages.
    const BROKEN_FILE: &str = "PRAGMA writable_schema = ON;
        UPDATE sqlite_schema SET rootpage =
            (SELECT rootpage FROM sqlite_schema WHERE name = 'swarms')
        WHERE name = 'paseo_switch_manifest'";
    const DRV: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

    /// A home with a driver of the operator, and `sql` done to its ledger.
    fn damaged(sql: &str) -> Home {
        let home = Home::of(&harness());
        home.sql(&format!(
            "UPDATE principals SET token_hash = randomblob(32) WHERE token_hash IS NULL;
             INSERT INTO principals (principal_id, kind, operator, epoch, token_hash,
                     revoked, has_passphrase)
                 VALUES ('{DRV}', 'driver', '{OP}', 1, randomblob(32), 0, 0);
             INSERT INTO grants VALUES ('{DRV}', '{SWARM}', 0, 0, '');
             INSERT OR REPLACE INTO counters VALUES ('admission_order', 1);
             INSERT OR REPLACE INTO seqs SELECT swarm, node, max(seq) FROM deliveries
                 GROUP BY swarm, node;
             INSERT OR IGNORE INTO meta VALUES ('node_id', 'node_0123456789ABCDEFGHJKMNPQRS');
             {sql};"
        ));
        home
    }

    /// The last line that a kernel wrote about damage, while it serves.
    fn serving(home: &Home, during: impl FnOnce()) {
        let mut kernel = Command::new(BIN)
            .arg("--home")
            .arg(&home.0)
            .arg("serve")
            .env("XDG_RUNTIME_DIR", &home.0)
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        while !home.0.join("discovery.json").exists() {
            assert!(kernel.try_wait().unwrap().is_none(), "it serves");
            assert!(start.elapsed().as_secs() < 60, "it serves");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(during));
        kernel.kill().unwrap();
        kernel.wait().unwrap();
        done.unwrap();
    }

    /// Damage of a Swarm, of another principal and of rows of nobody stops none of the
    /// commands about principals, whether a kernel runs or not.
    #[test]
    fn a_damaged_row_elsewhere_stops_no_command_about_principals() {
        for elsewhere in [
            "UPDATE deliveries SET stranded = 7",
            "UPDATE swarm_authority SET authority = 'x'",
            "UPDATE policies SET policy = x'00'",
            "INSERT INTO operations (principal, method, operation_id, params_digest, request_digest,
                 auth_method, grant_id, result, at)
                 VALUES ('x', 'x', 'x', x'00', x'', 'none', '', x'00', 1)",
        ] {
            let home = damaged(elsewhere);
            let commands = || {
                let (done, out, err) = home.run(&["principal", "list"]);
                assert!(done && out.contains(DRV), "{elsewhere}: {err}");
                let (done, _, err) = home.run(&["principal", "rotate", "--id", DRV]);
                assert!(done, "{elsewhere}: {err}");
            };
            commands();
            serving(&home, || {
                commands();
                let (done, _, err) = home.run(&["principal", "revoke", "--id", DRV]);
                assert!(done, "{elsewhere}: {err}");
            });
        }
    }

    /// The row of the principal itself: it is revoked whatever else is wrong in it, and
    /// nothing else is done with it. The refusal names the table.
    #[test]
    fn a_principal_is_revoked_whatever_else_its_row_says() {
        for (n, set) in [
            "kind = 'x'",
            "kind = 'operator'",
            "operator = 'x'",
            "operator = NULL",
            "epoch = -1",
            "epoch = 9223372036854775807",
            "token_hash = x'00'",
            "token_hash = NULL",
            "revoked = 7",
            "revoked = 1",
        ]
        .into_iter()
        .enumerate()
        {
            let home = damaged(&format!(
                "UPDATE principals SET {set} WHERE principal_id = '{DRV}'"
            ));
            let file = home.0.join("token");
            let (done, out, err) = home.run(&["principal", "list"]);
            assert!(done, "{set}: {err}");
            let named = json!({"principal_id": DRV, "damaged": true});
            let list: Value = serde_json::from_str(&out).unwrap();
            assert!(
                list["principals"].as_array().unwrap().contains(&named),
                "{set}: {out}"
            );
            for command in [
                &["principal", "rotate", "--id", DRV][..],
                &[
                    "principal",
                    "rotate",
                    "--id",
                    DRV,
                    "--token-file",
                    file.to_str().unwrap(),
                ],
            ] {
                let (done, out, err) = home.run(command);
                assert!(!done && out.is_empty(), "{set}: {out}");
                assert!(err.contains("corrupt_store"), "{set}: {err}");
                assert!(err.contains("table principals"), "{set}: {err}");
                assert!(!file.exists(), "{set}");
            }
            let revoke = || {
                let (done, _, err) = home.run(&["principal", "revoke", "--id", DRV]);
                assert!(done, "{set}: {err}");
            };
            // Both ways, half of the cases each.
            if n % 2 == 0 {
                revoke();
            } else {
                serving(&home, revoke);
            }
            let c = Connection::open(home.0.join("ledger.sqlite3")).unwrap();
            let sql = "SELECT count(*) FROM principals WHERE principal_id = ?1 AND revoked = 1
                         AND token_hash IS NULL AND epoch BETWEEN 1 AND 9007199254740991";
            let gone: i64 = c.query_row(sql, [DRV], |r| r.get(0)).unwrap();
            assert_eq!(gone, 1, "{set}");
            let sql = "SELECT count(*) FROM grants WHERE principal = ?1";
            let left: i64 = c.query_row(sql, [DRV], |r| r.get(0)).unwrap();
            assert_eq!(left, 0, "{set}");
        }
    }

    /// A child whose ID cannot be read stops the revocation of its operator no more than
    /// any other damage, and loses its token with it.
    #[test]
    fn an_operator_is_revoked_with_a_child_that_cannot_be_named() {
        let home = damaged(&format!(
            "UPDATE principals SET principal_id = 'drv_x' WHERE principal_id = '{DRV}'"
        ));
        let (done, _, err) = home.run(&["principal", "revoke", "--id", OP]);
        assert!(done, "{err}");
        let c = Connection::open(home.0.join("ledger.sqlite3")).unwrap();
        let sql = "SELECT count(*) FROM principals WHERE revoked = 0 OR token_hash IS NOT NULL";
        let live: i64 = c.query_row(sql, [], |r| r.get(0)).unwrap();
        assert_eq!(live, 0);
    }

    /// The list says who has which Swarm, so it names a principal with a damaged grant. A
    /// rotation needs no grant.
    #[test]
    fn a_damaged_grant_is_named_in_the_list() {
        let home = damaged(&format!(
            "UPDATE grants SET swarm_id = 'x' WHERE principal = '{DRV}'"
        ));
        let (done, out, err) = home.run(&["principal", "list"]);
        assert!(done, "{err}");
        let list: Value = serde_json::from_str(&out).unwrap();
        let of = |id: &str| {
            let all = list["principals"].as_array().unwrap();
            all.iter().find(|p| p["principal_id"] == id).unwrap()
        };
        assert_eq!(of(DRV)["damaged"], true, "{out}");
        assert!(of(OP).get("damaged").is_none(), "{out}");
        let (done, _, err) = home.run(&["principal", "rotate", "--id", DRV]);
        assert!(done, "{err}");
    }

    /// The kernel would refuse the approved request, so nobody is asked for a passphrase,
    /// whether the request names the Swarm itself or through an intent.
    #[test]
    fn nothing_is_approved_for_a_damaged_swarm() {
        const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
        // The Swarm was created as a `kernel` one, so no switch has to be stored.
        const SOUND: &str = "UPDATE swarm_authority SET origin = 'created';
            DELETE FROM paseo_swarms";
        let intent = |kind: &str| {
            format!(
                "{SOUND};
                 INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation,
                     origin, launch_digest, prompt_digest, depends_on, replay_key, state,
                     lease_epoch, outcome_unknown, issued_at, expires_at, exempt, binding_kind,
                     placement, has_part)
                 VALUES ('{INTENT}', '{SWARM}', 1, '{kind}', 'lead', 1, 'apply', zeroblob(32),
                     zeroblob(32), '', 'k', 'pending', 0, 0, 1, 2, 0, 'paseo', '', 0)"
            )
        };
        let authority = "UPDATE swarm_authority SET authority = 'x'";
        let resolve = json!({"operation_id": "o1", "intent_id": INTENT, "action": "abandon"});
        let begin = json!({"swarm_id": SWARM, "operation_id": "o1", "member_id": "lead",
            "expected_session": null});
        // What a starting kernel reads besides its checks: the row of the Swarm, which the
        // check at the opening does not read whole, a leased delivery and a wait.
        let leased = format!(
            "{SOUND};
             INSERT INTO messages VALUES ('{SWARM}', 'node_0123456789ABCDEFGHJKMNPQRS', 1,
                 'dlv_1123456789ABCDEFGHJKMNPQRS', {NOW}, X'00');
             INSERT INTO deliveries (delivery_id, swarm, node, seq, sender, recipient, state,
                 outcome_unknown, lease_epoch, lease_open, holder, holder_idempotent,
                 expires_at, admission_order, domain_driver, domain_kind, domain_handle,
                    holder_driver_epoch, holder_attach_epoch)
             VALUES ('dlv_1123456789ABCDEFGHJKMNPQRS', '{SWARM}',
                 'node_0123456789ABCDEFGHJKMNPQRS', 1, 'not a member', 'lead', 'dispatching',
                 0, 1, 1, '{DRV}', 0, {NOW}, 2, '{DRV}', 'paseo', 'a', 1, 1);
             UPDATE counters SET value = 2 WHERE name = 'admission_order';
             INSERT INTO seqs VALUES ('{SWARM}', 'node_0123456789ABCDEFGHJKMNPQRS', 1)"
        );
        let wait = format!(
            "{SOUND};
             INSERT INTO availability (swarm_id, member_id, epoch, state, reason, since,
                 reported_at, wait_end)
             VALUES ('{SWARM}', 'lead', 1, 'x', 'x', {NOW}, {NOW}, {NOW})"
        );
        let row =
            |set: &str| format!("{SOUND}; UPDATE swarms SET {set} WHERE swarm_id = '{SWARM}'");
        for (sql, method, params, refused, named) in [
            (
                format!("{authority}; {}", intent("create")),
                "intent.resolve",
                &resolve,
                true,
                true,
            ),
            (intent("x"), "intent.resolve", &resolve, true, false),
            (authority.to_owned(), "session.open", &begin, true, true),
            (row("project_id = 'x'"), "session.open", &begin, true, true),
            (row("team_id = -1"), "session.open", &begin, true, true),
            (leased, "session.open", &begin, true, true),
            (wait, "session.open", &begin, true, true),
            (intent("create"), "intent.resolve", &resolve, false, false),
        ] {
            let home = damaged(&sql);
            let file = home.0.join("request.json");
            let body = json!({"format": 1, "operator": OP, "kind": "operation",
                "method": method, "params": params});
            std::fs::write(&file, body.to_string()).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            let receipt = home.0.join("receipt.json");
            serving(&home, || {
                let (done, _, err) = home.run(&[
                    "operator",
                    "approve",
                    "--request",
                    file.to_str().unwrap(),
                    "--receipt",
                    receipt.to_str().unwrap(),
                ]);
                // Without a terminal even a sound one goes no further than the passphrase.
                assert!(!done);
                assert_eq!(err.contains("corrupt_store"), refused, "{sql}: {err}");
                assert_eq!(err.contains(SWARM), named, "{sql}: {err}");
            });
            assert!(!receipt.exists());
        }
    }

    /// What no kernel serves, these commands refuse as well.
    #[test]
    fn a_ledger_that_no_kernel_serves_is_refused() {
        for sql in [BROKEN_FILE, "DROP INDEX lineage_live"] {
            let home = damaged(sql);
            for command in [
                &["principal", "list"][..],
                &["principal", "rotate", "--id", DRV],
                &["principal", "revoke", "--id", DRV],
            ] {
                assert!(!home.run(command).0, "{sql} {command:?}");
            }
        }
    }

    const B: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const C: &str = "op_2123456789ABCDEFGHJKMNPQRS";

    /// Operators beside `OP`, and passphrases under the names in `phrases`. `OP` has a driver.
    fn operators(others: &[&str], phrases: &[&str]) -> Home {
        let home = damaged("DELETE FROM deliveries; DELETE FROM operator_passphrase");
        for o in others {
            home.sql(&format!(
                "INSERT INTO principals (principal_id, kind, epoch, token_hash,
                     revoked, has_passphrase)
                 VALUES ('{o}', 'operator', 1, randomblob(32), 0, 0)"
            ));
        }
        for of in phrases {
            home.sql(&format!(
                "INSERT INTO operator_passphrase VALUES ('{of}', 'p', 'r', 1, 1, 1, 0, 0, NULL)"
            ));
        }
        home.sql(
            "UPDATE principals SET has_passphrase = principal_id IN
                 (SELECT principal_id FROM operator_passphrase)
             WHERE kind = 'operator' AND revoked = 0",
        );
        home
    }

    fn texts(home: &Home, sql: &str) -> Vec<String> {
        let c = Connection::open(home.0.join("ledger.sqlite3")).unwrap();
        let mut stmt = c.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn phrases(home: &Home) -> Vec<String> {
        texts(
            home,
            "SELECT principal_id FROM operator_passphrase ORDER BY 1",
        )
    }

    /// Whether a kernel starts, and what it says when it does not.
    fn starts(home: &Home) -> Result<(), String> {
        let (_, _, err) = home.run(&[
            "principal",
            "rotate",
            "--id",
            "drv_7123456789ABCDEFGHJKMNPQRS",
        ]);
        if err.contains("unknown or revoked principal") {
            serving(home, || ());
            return Ok(());
        }
        // The same check refuses, so this one ends.
        let (done, _, err) = home.run(&["serve"]);
        assert!(!done);
        Err(err)
    }

    const NOBODYS: &str = "names no operator";

    /// GATE-DAMAGE K: an operator whose passphrase lost its name rotates, and everything goes
    /// on. The command says that approvals are not asked for until a new one is set.
    #[test]
    fn the_rotation_of_an_operator_is_the_way_out_of_a_passphrase_of_nobody() {
        for change in ["rotate", "revoke"] {
            for (others, stored) in [(&[][..], &["x y"][..]), (&[B], &["x y", B])] {
                let home = operators(others, stored);
                let err = starts(&home).unwrap_err();
                assert!(
                    err.contains(NOBODYS) && err.contains("principal rotate"),
                    "{err}"
                );
                let (done, out, err) = home.run(&["principal", change, "--id", OP]);
                assert!(done && out.contains(OP), "{change}: {err}");
                assert!(!err.contains(NOBODYS), "{change}: {err}");
                if change == "rotate" {
                    assert!(
                        err.contains(&format!("{OP} has no passphrase now")),
                        "{err}"
                    );
                    assert!(err.contains("need no approval"), "{err}");
                    assert!(err.contains(&format!("passphrase set --id {OP}")), "{err}");
                }
                assert_eq!(phrases(&home), others, "{change}");
                let told = "SELECT detail FROM audit
                            WHERE kind = 'operator.passphrase.nobodys_deleted'";
                let want = format!("rowid 1 stored principal_id unreadable with {OP}");
                assert_eq!(texts(&home, told), [want], "{change}");
                starts(&home).unwrap();
            }
        }
    }

    /// The two ways into the dead end that `verifier-critical` found: the owner of the row is
    /// revoked, and then the last operator with a passphrase rotates or is replaced.
    #[test]
    fn no_command_leads_into_a_passphrase_of_nobody() {
        for change in ["rotate", "revoke"] {
            // As an earlier kernel left it: the owner is revoked, the row stayed.
            let home = operators(&[B], &["op_9", B]);
            home.sql(&format!(
                "UPDATE principals SET revoked = 1, token_hash = NULL
                     WHERE principal_id IN ('{OP}', '{DRV}');
                 DELETE FROM grants"
            ));
            starts(&home).unwrap();
            let (done, _, err) = home.run(&["principal", change, "--id", B]);
            assert!(done, "{err}");
            assert_eq!(phrases(&home), [""; 0], "{change}");
            let (done, _, err) = home.run(&["principal", "create", "--kind", "operator"]);
            assert!(done, "{change}: {err}");
            starts(&home).unwrap();
        }
    }

    /// A passphrase whose name was damaged into the ID of a driver is still an operator's: no
    /// change of the driver deletes it, but the one of the operator does (verifier #1019).
    #[test]
    fn a_driver_takes_no_passphrase_with_it() {
        for change in ["rotate", "revoke"] {
            // `OP` lost the name of its row. The check before a rotation refuses.
            let home = operators(&[], &[DRV]);
            let (done, _, err) = home.run(&["principal", change, "--id", DRV]);
            assert_eq!(done, change == "revoke", "{err}");
            assert_eq!(phrases(&home), [DRV], "{change}");
            assert!(starts(&home).unwrap_err().contains(NOBODYS), "{change}");

            // Beside an operator with a passphrase a kernel starts, and every change works.
            let home = operators(&[], &[DRV, OP]);
            starts(&home).unwrap();
            let (done, _, err) = home.run(&["principal", change, "--id", DRV]);
            assert!(done, "{change}: {err}");
            assert_eq!(phrases(&home), [DRV, OP], "{change}");
            let (done, _, err) = home.run(&["principal", change, "--id", OP]);
            assert!(done, "{change}: {err}");
            assert_eq!(phrases(&home), [""; 0], "{change}");
            let told = "SELECT detail FROM audit
                        WHERE kind = 'operator.passphrase.nobodys_deleted'";
            let want = format!("rowid 1 stored principal_id {DRV} with {OP}");
            assert_eq!(texts(&home, told), [want], "{change}");
        }
    }

    /// The row may be the one of another operator that has none: it stays, and the command
    /// says why and who that is. The way on that it names works.
    #[test]
    fn a_passphrase_that_may_be_of_another_operator_stays() {
        let home = operators(&[B, C], &["x y", B]);
        for change in ["rotate", "revoke"] {
            let (done, _, err) = home.run(&["principal", change, "--id", OP]);
            assert!(done, "{err}");
            assert!(err.contains("still names no operator"), "{err}");
            assert!(err.contains("refuses to start"), "{err}");
            assert!(err.contains(&format!("{C} has no passphrase")), "{err}");
            assert!(!err.contains(B), "{err}");
            assert_eq!(phrases(&home), [B, "x y"]);
            assert!(starts(&home).unwrap_err().contains(NOBODYS));
        }
        let (done, _, err) = home.run(&["principal", "rotate", "--id", C]);
        assert!(done && !err.contains(NOBODYS), "{err}");
        assert_eq!(phrases(&home), [B]);
        starts(&home).unwrap();
    }

    /// The row of the operator `C` is damaged, and its passphrase is there: it names `C`, or
    /// nobody that can be read. No change of another operator takes it away, because after the
    /// repair `C` would need no approval.
    #[test]
    fn a_passphrase_stays_beside_the_damaged_row_of_its_operator() {
        let sets = [
            "principal_id = 'x y'",
            "principal_id = ''",
            "principal_id = CAST(x'ff' AS TEXT)",
            "principal_id = 'op_9'",
            "kind = 'x'",
            "kind = NULL",
            "kind = 'driver'",
            "revoked = NULL",
            "revoked = 7",
            "revoked = 1",
            "token_hash = NULL",
        ];
        for set in sets {
            for change in ["rotate", "revoke"] {
                let home = operators(&[C], &[OP, C]);
                loose(
                    &home,
                    "principals",
                    &format!("UPDATE principals SET {set} WHERE principal_id = '{C}'"),
                );
                // Refused or not: a damaged ledger may stop a rotation.
                let (done, _, err) = home.run(&["principal", change, "--id", OP]);
                assert!(done || change == "rotate", "{set}: {err}");
                let left = phrases(&home);
                assert!(
                    left.iter().any(|p| p == C),
                    "{set} {change}: {left:?} {err}"
                );
            }
        }
        // The other way round: the passphrase lost its name, and `C` is damaged as well.
        for set in [
            "principal_id = 'x y'",
            "kind = 'x'",
            "kind = NULL",
            "revoked = NULL",
        ] {
            let home = operators(&[B, C], &["x y", B]);
            loose(
                &home,
                "principals",
                &format!("UPDATE principals SET {set} WHERE principal_id = '{C}'"),
            );
            let (done, _, err) = home.run(&["principal", "revoke", "--id", OP]);
            assert!(done, "{set}: {err}");
            assert_eq!(phrases(&home), [B, "x y"], "{set}");
            let named = if set.starts_with("principal_id") {
                "no readable ID"
            } else {
                C
            };
            assert!(err.contains(named), "{set}: {err}");
        }
    }

    /// Runs `sql` where `table` takes a NULL in every column, as after damage of the file.
    fn loose(home: &Home, table: &str, sql: &str) {
        let schema = |change: &str| {
            let c = Connection::open(home.0.join("ledger.sqlite3")).unwrap();
            let v: i64 = c
                .query_row("PRAGMA schema_version", [], |r| r.get(0))
                .unwrap();
            c.execute_batch(&format!(
                "PRAGMA writable_schema = ON; {change}; PRAGMA schema_version = {}",
                v.wrapping_add(1)
            ))
            .unwrap();
        };
        let made = texts(
            home,
            &format!("SELECT sql FROM sqlite_schema WHERE name = '{table}'"),
        );
        let set = |text: &str| {
            schema(&format!(
                "UPDATE sqlite_schema SET sql = '{}' WHERE name = '{table}'",
                text.replace('\'', "''")
            ));
        };
        set(&made[0].replace(" NOT NULL", ""));
        home.sql(sql);
        set(&made[0]);
    }

    /// Nothing but the passphrase of nobody is let through, and only for an operator.
    #[test]
    fn a_rotation_goes_past_no_other_damage() {
        let home = operators(&[], &["x y"]);
        let (done, out, err) = home.run(&["principal", "rotate", "--id", DRV]);
        assert!(!done && out.is_empty() && err.contains(NOBODYS), "{err}");
        for sql in [
            "INSERT INTO meta VALUES ('m', 'x')",
            "UPDATE swarm_authority SET swarm_id = 'x'",
        ] {
            let home = operators(&[], &["x y"]);
            home.sql(sql);
            let epoch = "SELECT principal_id || epoch FROM principals ORDER BY 1";
            let before = texts(&home, epoch);
            let (done, out, err) = home.run(&["principal", "rotate", "--id", OP]);
            assert!(
                !done && out.is_empty() && !err.contains(NOBODYS),
                "{sql}: {err}"
            );
            assert_eq!(texts(&home, epoch), before, "{sql}");
            assert_eq!(phrases(&home), ["x y"], "{sql}");
        }
    }

    // ------------------------------------------------ `--leaked` and `credential show`

    const PASTED: &str = "S3cretS3cretS3cretS3cretS3cretS3cretS3cret0";
    const HASH: &str = "abababababababababababababababababababababababababababababababab";

    /// `n` credentials of `issuer` in `swarm`, live for a day.
    fn credentials(swarm: &str, issuer: &str, numbers: std::ops::Range<u8>) -> String {
        let now = std::time::SystemTime::now();
        let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
        let now = u64::try_from(now.as_millis()).unwrap();
        let mut sql = String::new();
        for n in numbers {
            sql.push_str(&format!(
                "INSERT INTO credentials (credential_id, swarm_id, member, session_id, epoch,
                    ceiling, issued_by, issued_at, expires_at, token_hash, state)
                 VALUES ('cred_0{n}23456789ABCDEFGHJKMNPQRS', '{swarm}', 'lead',
                    'sess_0{n}23456789ABCDEFGHJKMNPQRS', 1, CAST('null' AS BLOB), '{issuer}',
                    {now}, {now} + 86400000, x'{}{n:02x}', 'live');",
                &HASH[2..]
            ));
        }
        sql
    }

    fn json_of(text: &str) -> Value {
        serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    fn list(home: &Home, more: &[&str]) -> Vec<Value> {
        let (done, out, err) = home.run(&[&["credential", "show"], more].concat());
        assert!(done, "{err}");
        for secret in [PASTED, &HASH[2..]] {
            assert!(!out.contains(secret) && !err.contains(secret), "{out}{err}");
        }
        json_of(&out)["credentials"].as_array().unwrap().clone()
    }

    /// What ended in one Swarm: credentials, and messages whose sender nobody can read.
    fn ended_in(swarm: &str, ended: u64, sessions: u64, messages: u64) -> Value {
        json!({"swarm_id": swarm, "ended": ended, "sessions": sessions, "messages_ended": messages,
            "messages_withdrawn": 0, "sessions_suspended": 0, 
            "work_ended": 0, "members_terminated": 0, "proposals_rejected": 0})
    }

    /// Every credential of the driver ends, in the damaged Swarm too, whether a kernel runs or
    /// not. The words name what the numbers mean, and nothing shows a stored secret.
    #[test]
    fn a_leaked_token_is_replaced_beside_damage() {
        let one = "cred_0123456789ABCDEFGHJKMNPQRS";
        for run in [false, true] {
            let home = damaged(&format!(
                "{} {} {}
                 UPDATE credentials SET ceiling = CAST('{PASTED}' AS BLOB)
                     WHERE credential_id = '{one}';
                 UPDATE credentials SET issued_by = '{PASTED}'
                     WHERE credential_id = 'cred_0223456789ABCDEFGHJKMNPQRS'",
                credentials(SWARM, DRV, 1..4),
                credentials(OTHER, DRV, 4..5),
                credentials(SWARM, OP, 5..6)
            ));
            let work = || {
                let before = list(&home, &[]);
                assert_eq!(before.len(), 5, "{before:?}");
                let bad = |field: &str| {
                    let has = |c: &&Value| c["damaged"] == json!([field]);
                    before.iter().filter(has).count()
                };
                assert_eq!((bad("ceiling"), bad("issued_by")), (1, 1), "{before:?}");
                assert_eq!(list(&home, &["--issuer", OP]).len(), 2);
                assert_eq!(list(&home, &["--swarm", OTHER]).len(), 1);

                let rotate = ["principal", "rotate", "--leaked", "--id", DRV];
                let (done, out, err) = home.run(&rotate);
                assert!(done, "{err}");
                let out = json_of(&out);
                assert_eq!(out["principal_id"], DRV);
                assert_eq!(
                    (
                        &out["credentials_ended"],
                        &out["unreadable_issuer_ended"],
                        &out["swarm_count"]
                    ),
                    (&json!(3), &json!(1), &json!(2)),
                    "{out}"
                );
                // The one of the operator is for a session that the ledger does not have, so
                // nobody can say whose that session was.
                assert_eq!(out["session_credentials_ended"], 1, "{out}");
                assert_eq!(
                    out["swarms"],
                    json!([ended_in(SWARM, 4, 4, 0), ended_in(OTHER, 1, 1, 1)])
                );
                assert_eq!(out.get("not_covered"), None, "{out}");
                for words in [
                    "3 credential(s)",
                    "1 more are ended because nobody can say who issued them",
                    "session.credential.issue",
                    "1 credential(s) that others issued for its sessions",
                    "2. Give the driver its new token",
                    "end that access first",
                    "credential show",
                ] {
                    assert!(err.contains(words), "{words}: {err}");
                }
                // Nothing of it is there, so no step names it.
                for words in [
                    "suspended",
                    "\"spawned\"",
                    "adopted_ended",
                    "in native Swarms",
                ] {
                    assert!(!err.contains(words), "{words}: {err}");
                }
                let token = out["token"].as_str().unwrap();
                assert!(!err.contains(token) && !err.contains(PASTED), "{err}");

                assert_eq!(list(&home, &[]).len(), 0);
                let all = list(&home, &["--all"]);
                let ended = |c: &&Value| c["state"] == "revoked" && c["cause"] == "revoked";
                assert_eq!((all.len(), all.iter().filter(ended).count()), (5, 5));

                // The operator: who is not covered is in the output and in the words.
                let (done, out, err) = home.run(&["principal", "rotate", "--leaked", "--id", OP]);
                assert!(done, "{err}");
                let out = json_of(&out);
                assert_eq!(out["credentials_ended"], 0);
                assert_eq!(out.get("sessions_suspended"), None, "{out}");
                assert_eq!(
                    out["not_covered"],
                    json!([{"principal_id": DRV, "kind": "driver", "operator_known": true,
                        "live_credentials": 0}])
                );
                assert!(err.contains("NOT covered") && err.contains(DRV), "{err}");
                assert!(!err.contains("cannot be read"), "{err}");
                assert_eq!(list(&home, &[]).len(), 0);
            };
            if run { serving(&home, work) } else { work() }
        }
    }

    /// An observer leaves nothing behind that somebody could end.
    #[test]
    fn the_words_for_an_observer_name_nothing_to_end() {
        let home = damaged("");
        let (done, out, err) = home.run(&[
            "principal",
            "create",
            "--kind",
            "observer",
            "--operator",
            OP,
        ]);
        assert!(done, "{err}");
        let id = json_of(&out)["principal_id"].as_str().unwrap().to_owned();
        let (done, _, err) = home.run(&["principal", "rotate", "--leaked", "--id", &id]);
        assert!(done, "{err}");
        assert!(err.contains("nothing else to end"), "{err}");
        for words in [
            "still there",
            "suspended",
            "session.end",
            "member.",
            "Do NOT",
        ] {
            assert!(!err.contains(words), "{words}: {err}");
        }
    }

    /// Condition 1 of the design: what could not be read is in the words too.
    #[test]
    fn what_a_leaked_rotation_cannot_read_is_said() {
        let home = damaged(&format!(
            "{}
             DELETE FROM grants WHERE principal = '{DRV}';
             UPDATE principals SET principal_id = 'x' WHERE principal_id = '{DRV}'",
            credentials(SWARM, OP, 1..2)
        ));
        let (done, out, err) = home.run(&["principal", "rotate", "--leaked", "--id", OP]);
        assert!(done, "{err}");
        let out = json_of(&out);
        assert_eq!(out["not_covered"][0]["principal_id"], Value::Null, "{out}");
        for words in ["1 more that the output", "table principals"] {
            assert!(err.contains(words), "{words}: {err}");
        }
        // Nobody can say whose a credential without a readable Swarm is: no kernel starts, and
        // the command refuses like every other but the revocation.
        let home = damaged(&format!(
            "{} UPDATE credentials SET swarm_id = 'x'",
            credentials(SWARM, DRV, 1..2)
        ));
        for args in [
            &["principal", "rotate", "--leaked", "--id", DRV][..],
            &["principal", "rotate", "--id", DRV],
            &["credential", "show"],
        ] {
            let (done, _, err) = home.run(args);
            assert!(!done && err.contains("integrity check"), "{args:?}: {err}");
        }
        assert!(home.run(&["principal", "revoke", "--id", DRV]).0);
    }

    /// The flag opens no ledger that the rotation without it does not (D2): beside a passphrase
    /// of nobody the operator passes and the driver does not, and the words name both ways on.
    #[test]
    fn a_leaked_token_beside_a_passphrase_of_nobody() {
        let home = operators(&[], &[DRV]);
        let before = texts(&home, "SELECT hex(token_hash) FROM principals ORDER BY 1");
        let (done, out, err) = home.run(&["principal", "rotate", "--leaked", "--id", DRV]);
        assert!(!done && out.is_empty(), "{out}");
        cause_first(&err, "principal rotate --id <op_id>", DRV);
        let after = texts(&home, "SELECT hex(token_hash) FROM principals ORDER BY 1");
        assert_eq!(before, after);
        let (done, _, err) = home.run(&["principal", "rotate", "--leaked", "--id", OP]);
        assert!(done, "{err}");
        starts(&home).unwrap();
        assert!(
            home.run(&["principal", "rotate", "--leaked", "--id", DRV])
                .0
        );
    }

    /// The same damage lets the revocation pass and stops what follows it. The words say what is
    /// done and what is not, and the next run does the rest.
    #[test]
    fn a_revocation_stands_when_the_rest_cannot_be_ended() {
        let home = operators(&[], &[DRV]);
        home.sql(&credentials(SWARM, DRV, 1..3));
        let revoke = ["principal", "revoke", "--leaked", "--id", DRV];
        let dead = "SELECT count(*) || '' FROM principals WHERE revoked = 1 AND token_hash IS NULL";
        for _ in 0..2 {
            let (done, out, err) = home.run(&revoke);
            assert!(!done, "{err}");
            let out = json_of(&out);
            assert_eq!(out["revoked"], true);
            assert!(out.get("spawned").is_none(), "{out}");
            for words in [
                "principal rotate --id <op_id>",
                "is revoked and its token is dead. Nothing else is ended",
                "run the same command again",
            ] {
                assert!(err.contains(words), "{words}: {err}");
            }
            assert_eq!(texts(&home, dead), ["1"]);
        }
        let events =
            "SELECT kind FROM audit WHERE kind IN ('principal.revoked', 'principal.leaked')";
        assert_eq!(texts(&home, events), ["principal.revoked"]);
        assert!(home.run(&["principal", "rotate", "--id", OP]).0);
        let (done, out, err) = home.run(&revoke);
        assert!(done, "{err}");
        assert_eq!(json_of(&out)["spawned"], json!([]));
        assert_eq!(
            texts(&home, events),
            ["principal.revoked", "principal.leaked"]
        );
        starts(&home).unwrap();
    }

    /// Whoever revokes a driver reads that this is not all, and the command that is. It gives
    /// no token, works again, and names those under an operator whenever they were revoked.
    #[test]
    fn a_revocation_names_what_goes_on_and_the_command_that_ends_it() {
        let home = operators(&[], &[]);
        let (done, out, err) = home.run(&["principal", "revoke", "--id", DRV]);
        assert!(done, "{err}");
        assert_eq!(
            json_of(&out),
            json!({"principal_id": DRV, "revoked": true, "orphaned_swarm_count": 0,
                "orphaned_swarms": []})
        );
        let way = format!("run: swarm-kernel principal revoke --leaked --id {DRV}");
        for words in ["go on", "messages that it sent", &way] {
            assert!(err.contains(words), "{words}: {err}");
        }
        for _ in 0..2 {
            let (done, out, err) = home.run(&["principal", "revoke", "--leaked", "--id", DRV]);
            assert!(done, "{err}");
            let out = json_of(&out);
            for name in [
                "orphaned_swarms",
                "credentials_ended",
                "spawned",
                "open_archives",
            ] {
                assert!(out.get(name).is_some(), "{name}: {out}");
            }
            assert_eq!(out["native_suspended"], json!([]), "{out}");
            assert!(out.get("token").is_none(), "{out}");
            assert!(err.contains("gets no new token"), "{err}");
            assert!(
                !err.contains("go on.") && !err.contains("Give the driver"),
                "{err}"
            );
        }
        let (done, out, err) = home.run(&["principal", "revoke", "--leaked", "--id", OP]);
        assert!(done, "{err}");
        let out = json_of(&out);
        assert_eq!(out["not_covered"][0]["principal_id"], DRV, "{out}");
        for words in [
            "also those that were revoked before it",
            "swarm-kernel principal revoke --leaked --id <principal_id>",
            "swarm-kernel swarm adopt",
        ] {
            assert!(err.contains(words), "{words}: {err}");
        }
        assert!(!err.contains("need the new token"), "{err}");
        assert!(!err.contains("principal rotate"), "{err}");
    }

    /// The revocation ends the credentials of the principal, so the number that follows is of
    /// others; and a row that is not there may come back with a repair (N38).
    #[test]
    fn a_revocation_says_what_it_ended_and_whom_it_did_not_find() {
        let home = damaged(&credentials(SWARM, DRV, 1..4));
        let (done, _, err) = home.run(&["principal", "revoke", "--leaked", "--id", DRV]);
        assert!(done, "{err}");
        let words = format!(
            "The revocation ended the credentials that {DRV} issued. 0 more that were left are \
             ended now."
        );
        assert!(err.contains(&words), "{err}");
        assert!(list(&home, &[]).is_empty());
        home.sql(&format!(
            "DELETE FROM principals WHERE principal_id = '{DRV}'"
        ));
        for args in [
            &["principal", "revoke", "--id", DRV][..],
            &["principal", "revoke", "--leaked", "--id", DRV],
        ] {
            let (done, out, err) = home.run(args);
            assert!(!done && out.is_empty(), "{args:?}: {out}");
            for words in [
                "No principal has this ID",
                "after the repair and before the kernel starts",
            ] {
                assert!(err.contains(words), "{args:?}: {err}");
            }
        }
    }

    /// The end is committed before the output: without a stdout the words say so.
    #[test]
    fn a_leaked_token_is_ended_when_the_new_one_cannot_be_written() {
        let home = damaged(&credentials(SWARM, DRV, 1..3));
        let file = home.0.join("token");
        let ways = super::common::unwritable();
        for (unwritable, to_file) in ways.iter().flat_map(|w| [(w, false), (w, true)]) {
            let mut args = vec!["principal", "rotate", "--leaked", "--id", DRV];
            if to_file {
                let _ = std::fs::remove_file(&file);
                args.extend(["--token-file", file.to_str().unwrap()]);
            }
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&home.0)
                .args(&args)
                .env("XDG_RUNTIME_DIR", &home.0)
                .stdout(unwritable())
                .output()
                .unwrap();
            assert!(!out.status.success());
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(
                err.contains("The change stands and the old token is dead"),
                "{err}"
            );
            assert_eq!(
                err.contains("Rotate again WITHOUT --leaked"),
                !to_file,
                "{err}"
            );
            assert_eq!(err.contains("in the token file"), to_file, "{err}");
            assert_eq!(list(&home, &[]).len(), 0);
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim().len(), 43);
        // A file that is there already stops everything before the commit.
        home.sql(&credentials(SWARM, DRV, 3..4));
        let taken = file.to_str().unwrap();
        let (done, _, err) = home.run(&[
            "principal",
            "rotate",
            "--leaked",
            "--token-file",
            taken,
            "--id",
            DRV,
        ]);
        assert!(!done);
        cause_first(&err, taken, DRV);
        assert_eq!(list(&home, &[]).len(), 1);
        // The words fit the principal: what a revocation does is not the same for each.
        let mut args = [
            "principal",
            "rotate",
            "--leaked",
            "--token-file",
            taken,
            "--id",
            OP,
        ];
        let (done, _, err) = home.run(&args);
        assert!(!done && err.contains("have no operator until"), "{err}");
        cause_first(&err, taken, OP);
        // Without the flag nobody said that the token was stolen.
        let (done, _, err) = home.run(&["principal", "rotate", "--token-file", taken, "--id", DRV]);
        assert!(!done && !err.contains("revoke"), "{err}");
        // An unknown ID has no old token, and that of a revoked one is dead: another command
        // ends what is left of it.
        let unknown = DRV.replace("drv_0", "drv_1");
        assert!(home.run(&["principal", "revoke", "--id", DRV]).0);
        for id in [unknown.as_str(), DRV] {
            args[6] = id;
            for args in [&args[..], &["principal", "rotate", "--leaked", "--id", id]] {
                let (done, _, err) = home.run(args);
                assert!(!done, "{id}");
                for words in ["still works", "run the command again"] {
                    assert!(!err.contains(words), "{words}: {err}");
                }
                let other = format!("run: swarm-kernel principal revoke --leaked --id {id}");
                assert_eq!(err.contains(&other), id == DRV, "{err}");
            }
        }
    }

    /// The human reads what is in the way, then that the same command is the way on, and only
    /// then the other command, with what it leaves.
    fn cause_first(err: &str, cause: &str, id: &str) {
        let mut rest = err;
        for words in [
            cause,
            "the old token still works",
            "Correct this and run the command again",
            "Only if that is impossible",
            &format!("principal revoke --leaked --id {id}"),
        ] {
            let at = rest.find(words);
            let (_, after) = rest.split_at(at.unwrap_or_else(|| panic!("{words}: {err}")));
            rest = after;
        }
    }
}
