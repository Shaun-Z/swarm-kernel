#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel::downgrade;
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

    const CLOSED_CODES: &[&str] = &[
        "invalid_params",
        "home_unusable",
        "kernel_running",
        "ledger_missing",
        "ledger_older",
        "ledger_newer",
        "ledger_unusable",
        "corrupt_store",
        "not_found",
        "conflict",
        "output_failed",
    ];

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

    fn fixture() -> Value {
        json!({
            "policy": {
                "format": 2,
                "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"}],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                    {"member_id": "bob", "role_id": "orchestrator", "pool": "claude"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}
            },
            "policy_revision": 4,
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 3, "lineage_revision": 5, "placement_revision": 7,
                "driver_epoch": 11,
                "registration": {"project_ref": "p", "workspace_ref": "w", "team_title": "Core"}}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "messages": [{"message_id":
                    {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "thread_id": "t1", "summary": "CANARY-summary", "body": "CANARY-body",
                "thread_title": "CANARY-title", "from_member_id": "lead",
                "to_member_id": "bob", "admitted_at_utc_ms": NOW}]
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
        // No kernel writes the authority `kernel` without the switch to it.
        h.service.store_mut().seed_switches().unwrap();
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
            let root = PathBuf::from(base).join(format!("vp339-{}-{n}", std::process::id()));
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
        fn show(&self, swarm: &str) -> std::process::Output {
            self.run(&["swarm", "show", "--swarm", swarm])
        }
        fn receipt_show(&self, id: &str) -> std::process::Output {
            self.run(&["swarm", "receipt", "show", "--receipt-id", id])
        }
        fn receipt_consume(
            &self,
            id: &str,
            swarm: &str,
            op_id: &str,
            digest: &str,
            consumer_op: &str,
        ) -> std::process::Output {
            self.run(&[
                "swarm",
                "receipt",
                "consume",
                "--receipt-id",
                id,
                "--swarm",
                swarm,
                "--operation-id",
                op_id,
                "--digest",
                digest,
                "--consumer-operation-id",
                consumer_op,
            ])
        }
    }

    fn assert_refusal(out: &std::process::Output, expected_code: &str) {
        assert_eq!(
            out.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "refusal must not write stdout");
        let stderr = String::from_utf8(out.stderr.clone()).unwrap();
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "expected exactly 1 stderr line, got {stderr:?}"
        );
        let rest = lines[0]
            .strip_prefix("swarm-kernel: ")
            .expect("missing prefix");
        let (code, _) = rest.split_once(": ").expect("missing second colon");
        assert!(CLOSED_CODES.contains(&code), "unknown code {code}");
        assert_eq!(code, expected_code);
    }

    fn perform_offline_downgrade(home: &Home, op_id: &str) -> (String, String) {
        let req = home.root.join("req.json");
        let prep = home.run(&[
            "swarm",
            "downgrade",
            "prepare",
            "--swarm",
            SWARM,
            "--native-mode",
            "off",
            "--operation-id",
            op_id,
            "--out",
            req.to_str().unwrap(),
        ]);
        assert!(
            prep.status.success(),
            "{}",
            String::from_utf8_lossy(&prep.stderr)
        );
        let req_bytes = std::fs::read(&req).unwrap();
        let parsed = downgrade::parse_request(&req_bytes).unwrap();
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
        let s_out = home.show(SWARM);
        assert!(s_out.status.success());
        let sj: Value = serde_json::from_slice(&s_out.stdout).unwrap();
        let id = sj["mode"]["last_handback"]["handback_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let dig = sj["mode"]["last_handback"]["handback_digest"]
            .as_str()
            .unwrap()
            .to_owned();
        (id, dig)
    }

    #[test]
    fn interleaved_attacker_across_four_step_order() {
        let h = harness(&fixture());
        let home = Home::crashed(&h);
        let (hb_id, hb_digest) = perform_offline_downgrade(&home, "op-hb-1");

        // Step 1: swarm show
        let s1 = home.show(SWARM);
        assert!(s1.status.success());
        let j1: Value = serde_json::from_slice(&s1.stdout).unwrap();
        assert_eq!(j1["format"], 1);
        assert_eq!(j1["mode"]["record"]["authority"], "native");
        assert_eq!(j1["mode"]["last_handback"]["handback_id"], hb_id);

        // Step 2: receipt show (also verify foreign swarm_id would mismatch OTHER)
        let r2 = home.receipt_show(&hb_id);
        assert!(r2.status.success());
        let jr2: Value = serde_json::from_slice(&r2.stdout).unwrap();
        assert_eq!(jr2["handback"]["header"]["swarm_id"], SWARM);
        assert_ne!(jr2["handback"]["header"]["swarm_id"], OTHER);
        assert!(jr2["consumed"].is_null());

        // Foreign consumer consumes between step 2 and step 3 -> step 3 fails with conflict.
        let foreign = home.receipt_consume(&hb_id, SWARM, "op-hb-1", &hb_digest, "cons-foreign");
        assert!(foreign.status.success());
        let r2_after = home.receipt_show(&hb_id);
        assert!(r2_after.status.success());
        let jr2_after: Value = serde_json::from_slice(&r2_after.stdout).unwrap();
        assert_eq!(
            jr2_after["consumed"]["consumer_operation_id"],
            "cons-foreign"
        );

        let ours = home.receipt_consume(&hb_id, SWARM, "op-hb-1", &hb_digest, "cons-ours");
        assert_refusal(&ours, "conflict");

        // Idempotent retry with foreign consumer_operation_id still succeeds.
        let retry = home.receipt_consume(&hb_id, SWARM, "op-hb-1", &hb_digest, "cons-foreign");
        assert!(retry.status.success());

        // Step 4 detects state changed if authority/mode moved since step 1.
        let mut store = SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap();
        change(&mut store, |a| {
            a.driver_epoch += 1;
        });
        drop(store);
        let s4 = home.show(SWARM);
        assert!(s4.status.success());
        let j4: Value = serde_json::from_slice(&s4.stdout).unwrap();
        assert_ne!(j4["mode"], j1["mode"]);
    }

    #[test]
    fn wal_recovery_keeps_exact_bytes_and_subsequent_open_retains_rows() {
        let mut h = harness(&fixture());
        change(h.service.store_mut(), |a| {
            a.driver_epoch = 77;
        });
        let home = Home::crashed(&h);
        let before = home.bytes();
        assert!(!before.1.is_empty());

        for _ in 0..2 {
            let out = home.show(SWARM);
            assert!(out.status.success());
            let j: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(j["mode"]["record"]["driver_epoch"], 77);
            assert_eq!(home.bytes(), before);
        }

        let store = SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap();
        let rec = store.authority(&SWARM.parse().unwrap()).unwrap().unwrap();
        assert_eq!(rec.driver_epoch, 77);
    }

    #[test]
    fn refusal_format_closed_codes_canary_absence_and_broken_stdout() {
        let empty = Home::empty();
        assert_refusal(&empty.show(SWARM), "ledger_missing");
        assert_refusal(
            &empty.receipt_show("hbk_0123456789ABCDEFGHJKMNPQRS"),
            "ledger_missing",
        );

        let h = harness(&fixture());
        let home = Home::crashed(&h);
        let out = home.show(SWARM);
        assert!(out.status.success());
        let stdout_s = String::from_utf8(out.stdout).unwrap();
        let stderr_s = String::from_utf8(out.stderr).unwrap();
        for forbidden in [PASS, "CANARY-summary", "CANARY-body", "CANARY-title"] {
            assert!(!stdout_s.contains(forbidden));
            assert!(!stderr_s.contains(forbidden));
        }
        assert!(stdout_s.len() <= 1_114_112);

        // Broken stdout -> exit 1 with output_failed on stderr. The read end is closed
        // before the child starts, so no write can reach the pipe first.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let child = Command::new(BIN)
            .arg("--home")
            .arg(&home.path)
            .args(["swarm", "show", "--swarm", SWARM])
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let broken = child.wait_with_output().unwrap();
        assert_eq!(broken.status.code(), Some(1));
        let b_err = String::from_utf8_lossy(&broken.stderr);
        assert!(
            b_err.contains("swarm-kernel: output_failed:"),
            "stderr: {b_err}"
        );
    }
}
