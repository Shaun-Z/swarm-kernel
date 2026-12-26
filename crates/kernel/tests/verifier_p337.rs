#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel::downgrade::{self, Request};
    use swarm_kernel::operator;
    use swarm_kernel::os::{OsRandom, SystemClock};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::authority::AuthorityRecord;
    use swarm_kernel_core::ids::{OperatorId, SwarmId};
    use swarm_kernel_core::traits::{AuthorityStore, NoFaults, RandomError, RandomSource, WallMs};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{DB_FILE, SqliteStore};
    use swarm_kernel_testkit::harness::Harness;
    use swarm_kernel_testkit::vectors::authority_harness;

    const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const PASS: &str = "correct horse battery staple";
    const NOW: u64 = 1_700_000_000_000;

    struct Script(VecDeque<Vec<u8>>, String);
    impl Script {
        fn new(lines: &[&str]) -> Self {
            Self(
                lines
                    .iter()
                    .map(|l| format!("{l}\n").into_bytes())
                    .collect(),
                String::new(),
            )
        }
    }
    impl Terminal for Script {
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            self.1.push_str(text);
            Ok(())
        }
        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            let line = self.0.pop_front().ok_or(TerminalError::Cancelled)?;
            let mut it = line.into_iter();
            read_line(|| Ok(it.next()))
        }
    }

    struct Seq(AtomicU8);
    impl RandomSource for Seq {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            buf.fill(self.0.fetch_add(1, Ordering::Relaxed));
            Ok(())
        }
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn fixture() -> Value {
        json!({
            "policy": {
                "format": 1,
                "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"}],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                    {"member_id": "bob", "role_id": "orchestrator", "provider": "claude"}],
                "concurrency": {"per_provider": {}, "expiry_minutes": 30}
            },
            "policy_revision": 4,
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 3, "lineage_revision": 5, "placement_revision": 7,
                "driver_epoch": 11,
                "registration": {"project_ref": "p", "workspace_ref": "w",
                    "team_title": "Core \u{001b}[31mteam"}}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "messages": [{"message_id":
                    {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "thread_id": "t1", "summary": "CANARY-summary", "body": "CANARY-body",
                "thread_title": "CANARY-title", "from_member_id": "lead",
                "to_member_id": "bob", "admitted_at_utc_ms": NOW}],
            "deliveries": [{"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "state": "queued", "outcome_unknown": false, "lease_epoch": 0,
                "lease_open": false, "expires_at_utc_ms": NOW + 1_800_000}],
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "provider": "codex",
                "depth": 1, "state": "admitted", "grants": []}],
            "intents": [{"intent_id": "int_0123456789ABCDEFGHJKMNPQRS", "kind": "create",
                "member_id": "kid", "generation": 1, "origin": "spawn", "replay_key": "rk",
                "state": "pending", "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "expires_at_ms": NOW + 900_000}]
        })
    }

    fn change(store: &mut SqliteStore, f: impl FnOnce(&mut AuthorityRecord)) {
        let swarm: SwarmId = SWARM.parse().unwrap();
        let mut record = store.authority(&swarm).unwrap().unwrap();
        f(&mut record);
        store.seed_authority(&record).unwrap();
    }

    fn harness(fix: &Value) -> Harness<SqliteStore> {
        let mut h = authority_harness::<SqliteStore>(fix).unwrap();
        let wanted = fix["authority"][SWARM]["lineage_revision"].as_u64();
        change(h.service.store_mut(), |a| {
            a.lineage_revision = wanted.unwrap_or(0);
        });
        let mut t = Script::new(&[PASS, PASS]);
        let random = Seq(AtomicU8::new(1));
        let op: OperatorId = OP.parse().unwrap();
        operator::set(h.service.store_mut(), &mut t, &random, &op, WallMs(NOW)).unwrap();
        h
    }

    struct Home {
        root: PathBuf,
        path: PathBuf,
    }
    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    impl Home {
        fn empty() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let base = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
            let root = PathBuf::from(base).join(format!("vp337-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let path = root.join("h");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&path)
                .unwrap();
            Self { root, path }
        }
        fn crashed(h: &Harness<SqliteStore>) -> Self {
            let home = Self::empty();
            let from = h.service.store().path().to_path_buf();
            let wal = |p: &Path| PathBuf::from(format!("{}-wal", p.display()));
            std::fs::copy(&from, home.ledger()).unwrap();
            std::fs::copy(wal(&from), wal(&home.ledger())).unwrap();
            home
        }
        fn ledger(&self) -> PathBuf {
            self.path.join(DB_FILE)
        }
        fn wal(&self) -> PathBuf {
            PathBuf::from(format!("{}-wal", self.ledger().display()))
        }
        fn bytes(&self) -> (Vec<u8>, Vec<u8>) {
            (
                std::fs::read(self.ledger()).unwrap(),
                std::fs::read(self.wal()).unwrap_or_default(),
            )
        }
        fn run(&self, args: &[&str]) -> std::process::Output {
            Command::new(BIN)
                .arg("--home")
                .arg(&self.path)
                .args(args)
                .output()
                .unwrap()
        }
        fn prepare(
            &self,
            swarm: &str,
            mode: &str,
            op_id: &str,
            out: &Path,
        ) -> std::process::Output {
            let out_s = out.to_str().unwrap();
            self.run(&[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                swarm,
                "--native-mode",
                mode,
                "--operation-id",
                op_id,
                "--out",
                out_s,
            ])
        }
    }

    #[test]
    fn wal_only_driver_epoch_is_read_with_immutable_bytes_and_downgrade_accepts_it() {
        let mut h = harness(&fixture());
        change(h.service.store_mut(), |a| {
            a.driver_epoch = 42;
        });
        let home = Home::crashed(&h);
        let before = home.bytes();
        assert!(!before.1.is_empty(), "WAL must be non-empty");

        let req = home.root.join("req.json");
        let out = home.prepare(SWARM, "off", "op-wal", &req);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            home.bytes(),
            before,
            "ledger.sqlite3 and -wal must keep exact bytes"
        );

        let stdout_s = String::from_utf8(out.stdout).unwrap();
        let stderr_s = String::from_utf8(out.stderr).unwrap();
        let summary: Value = serde_json::from_str(&stdout_s).unwrap();
        assert_eq!(summary["driver_epoch"], 42);
        assert_eq!(summary["mode_revision"], 3);
        assert_eq!(summary["policy_revision"], 4);
        assert_eq!(summary["lineage_revision"], 5);
        assert_eq!(summary["placement_revision"], 7);
        assert_eq!(summary["request"], req.to_str().unwrap());

        let req_text = std::fs::read_to_string(&req).unwrap();
        for forbidden in [
            PASS,
            "CANARY-summary",
            "CANARY-body",
            "CANARY-title",
            "\u{1b}",
        ] {
            assert!(!stdout_s.contains(forbidden), "stdout leaked {forbidden:?}");
            assert!(!stderr_s.contains(forbidden), "stderr leaked {forbidden:?}");
            assert!(
                !req_text.contains(forbidden),
                "request leaked {forbidden:?}"
            );
        }
        assert!(
            stderr_s.contains("Core \\u001b[31mteam"),
            "stderr must JSON-escape title: {stderr_s}"
        );

        assert_eq!(
            std::fs::metadata(&req).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let req_json: Value = serde_json::from_str(&req_text).unwrap();
        assert!(req_json.get("receipt").is_none());

        let store = SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap();
        let mut service = Service::new(
            store,
            Arc::new(SystemClock::new()),
            Arc::new(OsRandom),
            Arc::new(NoFaults),
            Config::new(NODE.parse().unwrap()),
        )
        .unwrap();
        let mut term = Script::new(&[PASS]);
        let parsed: Request = downgrade::parse_request(req_text.as_bytes()).unwrap();
        assert!(downgrade::summary(&parsed).contains(summary["request_digest"].as_str().unwrap()));
        let rcpt = home.root.join("rcpt.json");
        downgrade::downgrade(
            &mut service,
            &mut term,
            &parsed,
            &rcpt,
            &|| WallMs(NOW + 1000),
            &mut |p, bytes| std::fs::write(p, bytes).map_err(|e| e.to_string()),
        )
        .unwrap();
    }

    #[test]
    fn all_five_revisions_mismatch_before_passphrase_and_count_zero_failures() {
        let h = harness(&fixture());
        let home = Home::crashed(&h);
        let req = home.root.join("req.json");
        let out = home.prepare(SWARM, "off", "op-rev", &req);
        assert!(out.status.success());
        let orig: Value = serde_json::from_str(&std::fs::read_to_string(&req).unwrap()).unwrap();

        let store = SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap();
        let op: OperatorId = OP.parse().unwrap();
        let mut service = Service::new(
            store,
            Arc::new(SystemClock::new()),
            Arc::new(OsRandom),
            Arc::new(NoFaults),
            Config::new(NODE.parse().unwrap()),
        )
        .unwrap();
        for field in [
            "expected_mode_revision",
            "expected_policy_revision",
            "expected_lineage_revision",
            "expected_placement_revision",
            "expected_driver_epoch",
        ] {
            let mut mutated = orig.clone();
            mutated["params"][field] = json!(mutated["params"][field].as_u64().unwrap() + 1);
            let parsed: Request = downgrade::parse_request(mutated.to_string().as_bytes()).unwrap();
            let mut empty_term = Script::new(&[]);
            let rcpt = home.root.join("rcpt.json");
            let err = downgrade::downgrade(
                &mut service,
                &mut empty_term,
                &parsed,
                &rcpt,
                &|| WallMs(NOW + 1000),
                &mut |p, bytes| std::fs::write(p, bytes).map_err(|e| e.to_string()),
            )
            .expect_err("must fail");
            assert!(err.contains("revision_mismatch"), "{field}: {err}");
            let st = operator::status(service.store(), &op, WallMs(NOW + 1000)).unwrap();
            assert_eq!(
                st["failures"], 0,
                "{field} must not count a passphrase failure"
            );
        }
    }

    #[test]
    fn dual_cause_refusal_order_and_zero_output_file() {
        let empty = Home::empty();
        let out_missing = empty.root.join("missing-out.json");
        let r1 = empty.prepare(OTHER, "off", "op-1", &out_missing);
        assert!(!r1.status.success());
        assert!(!empty.ledger().exists());
        assert!(!out_missing.exists());

        let h = harness(&fixture());
        let home = Home::crashed(&h);
        let sql = |sql: &str| {
            let c = rusqlite::Connection::open(home.ledger()).unwrap();
            c.execute_batch(sql).unwrap();
        };
        // The number of an older schema on the tables of this one.
        sql("PRAGMA user_version = 11");
        let before_v11 = home.bytes();
        let req_v11 = home.root.join("v11.json");
        let r_v11 = home.prepare(OTHER, "off", "op-v11", &req_v11);
        assert!(!r_v11.status.success());
        assert!(String::from_utf8_lossy(&r_v11.stderr).contains("corrupt_store"));
        assert_eq!(home.bytes(), before_v11);
        assert!(!req_v11.exists());
        assert!(!home.run(&["principal", "list"]).status.success());
        sql(&format!(
            "PRAGMA user_version = {}",
            swarm_kernel_store::SCHEMA_VERSION
        ));
        let req_ok = home.root.join("ok.json");
        assert!(
            home.prepare(SWARM, "off", "op-v11", &req_ok)
                .status
                .success()
        );

        let existing = home.root.join("existing.json");
        std::fs::write(&existing, b"keep").unwrap();
        let r_nf = home.prepare(OTHER, "off", "op-nf", &existing);
        assert!(!r_nf.status.success());
        assert!(String::from_utf8_lossy(&r_nf.stderr).contains("not_found"));
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep");

        let target = home.root.join("target.txt");
        std::fs::write(&target, b"untouched").unwrap();
        let link = home.root.join("link.json");
        symlink(&target, &link).unwrap();
        let r_sym = home.prepare(SWARM, "off", "op-sym", &link);
        assert!(!r_sym.status.success());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");

        let dangling = home.root.join("dangling.json");
        symlink(home.root.join("nope.json"), &dangling).unwrap();
        assert!(
            !home
                .prepare(SWARM, "off", "op-dangling", &dangling)
                .status
                .success()
        );
    }

    #[test]
    fn broken_stdout_keeps_file_and_exits_zero() {
        let h = harness(&fixture());
        let home = Home::crashed(&h);
        let req = home.root.join("broken-stdout.json");
        let mut child = Command::new(BIN)
            .arg("--home")
            .arg(&home.path)
            .args([
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                SWARM,
                "--native-mode",
                "off",
                "--operation-id",
                "op-pipe",
                "--out",
                req.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "broken stdout must exit 0, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(req.exists(), "--out must remain valid when stdout fails");
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr_s.contains("stdout") || stderr_s.contains("write") || stderr_s.contains("pipe"),
            "stderr: {stderr_s}"
        );
    }
}
