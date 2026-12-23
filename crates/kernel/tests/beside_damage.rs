//! DAMAGE-CONTAIN-2c (Lead #420, #435, #438): the commands that take a Swarm back or take
//! power away, beside damage. A damaged Swarm stops no `swarm downgrade`, `swarm downgrade
//! prepare` or `swarm receipt consume` of another one; an operator that may not act runs
//! none of them; and `principal revoke` says what a ledger that fails its integrity check
//! means. The real binary, except where a passphrase is typed. Without Paseo.

#![cfg(unix)]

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
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"}],
                "members": [{"member_id": "lead", "role_id": "orchestrator",
                    "provider": "claude"}],
                "concurrency": {"per_provider": {}, "expiry_minutes": 30}},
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
                    expires_at, admission_order)
                 VALUES ('dlv_0123456789ABCDEFGHJKMNPQRS', '{OTHER}',
                    'node_0123456789ABCDEFGHJKMNPQRS', 1, 'not a member', 'lead',
                    'dispatching', 0, 1, 1, 'drv_0123456789ABCDEFGHJKMNPQRS', 0,
                    {NOW}, 1)"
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
                "INSERT OR IGNORE INTO grants (principal, swarm_id) VALUES ('{OP}', '{SWARM}')"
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
        let record = h
            .service
            .offline_downgrade(&r.offline, operator_epoch)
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
    /// operator, whatever else its row says.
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
            matches!(refused, Err(KernelError::Forbidden)),
            "{refused:?}"
        );
    }

    #[test]
    fn a_revocation_says_that_a_running_kernel_serves_on() {
        let home = Home::of(&harness());
        home.sql("UPDATE principals SET operator = 'op_1123456789ABCDEFGHJKMNPQRS'");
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
}
