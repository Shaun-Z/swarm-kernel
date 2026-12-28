//! `swarm-kernel swarm downgrade prepare` (SPEC §12.5 "Preparing the request", P3-37):
//! the real binary on a kernel home whose ledger the test support crate filled. The
//! ledger is copied either as a clean stop or as a killed kernel leaves it. Where the
//! passphrase is needed, `swarm downgrade` runs in this process with a scripted
//! terminal, on the file that the binary wrote. A real `serve` and Driver are in
//! `e2e.rs`; the read-only connection itself is tested in the store crate.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel::downgrade::{self, Request};
    use swarm_kernel::home::{self, LockState};
    use swarm_kernel::operator;
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::authority::AuthorityRecord;
    use swarm_kernel_core::ids::{NodeId, OperatorId, SwarmId};
    use swarm_kernel_core::operator::OperatorStore;
    use swarm_kernel_core::traits::{
        AuthorityStore, ControlStore, NoFaults, PrincipalRef, RandomError, RandomSource, WallMs,
    };
    use swarm_kernel_server::{Config, Service, auth};
    use swarm_kernel_store::{DB_FILE, SqliteStore};
    use swarm_kernel_testkit::harness::Harness;
    use swarm_kernel_testkit::vectors::authority_harness;

    use super::common::store_its_switch;

    const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NEXT: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const PASS: &str = "correct horse battery staple";
    const NOW: u64 = 1_700_000_000_000;
    /// Only ends a wait that would never end; no test is about this limit.
    const HANG_LIMIT: Duration = Duration::from_secs(60);

    // ------------------------------------------------------------ the ledger

    struct Script(VecDeque<Vec<u8>>, String);

    impl Script {
        fn new(lines: &[&str]) -> Self {
            let lines = lines.iter().map(|l| format!("{l}\n").into_bytes());
            Self(lines.collect(), String::new())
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

    fn swarm() -> SwarmId {
        SWARM.parse().unwrap()
    }

    /// A `kernel` Swarm with five different revisions, a queued message with texts that
    /// nothing may print, an open intent and a title with a control character.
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
                "registration": {"project_ref": "p", "workspace_ref": "w",
                    "team_title": "Core \u{1b}[31mteam\u{9b}\u{202e}"}}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "next": {"kind": "operator", "id": NEXT, "scopes": []},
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
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "pool": "codex",
                "depth": 1, "state": "admitted", "grants": []}],
            "intents": [{"intent_id": "int_0123456789ABCDEFGHJKMNPQRS", "kind": "create",
                "member_id": "kid", "generation": 1, "origin": "spawn", "replay_key": "rk",
                "state": "pending", "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "expires_at_ms": NOW + 900_000}]
        })
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A harness over `fixture`, whose operator has a real passphrase.
    fn harness(fixture: &Value) -> Harness<SqliteStore> {
        let mut h = authority_harness::<SqliteStore>(fixture).unwrap();
        // The seeded lineage raises the revision; the fixture's value counts.
        let wanted = fixture["authority"][SWARM]["lineage_revision"].as_u64();
        change(h.service.store_mut(), |a| {
            a.lineage_revision = wanted.unwrap_or(0);
        });
        let mut t = Script::new(&[PASS, PASS]);
        let random = Seq(AtomicU8::new(1));
        let op = OP.parse().unwrap();
        operator::set(h.service.store_mut(), &mut t, &random, &op, WallMs(NOW)).unwrap();
        h
    }

    fn change(store: &mut SqliteStore, f: impl FnOnce(&mut AuthorityRecord)) {
        let mut record = store.authority(&swarm()).unwrap().unwrap();
        f(&mut record);
        store.seed_authority(&record).unwrap();
        // Every change of the authority has its switch.
        let db = rusqlite::Connection::open(store.dir().unwrap().join(DB_FILE)).unwrap();
        store_its_switch(&db, SWARM);
    }

    // ------------------------------------------------------------ the home

    /// `root` holds the kernel home `h` and the files beside it.
    struct Home {
        root: PathBuf,
        path: PathBuf,
    }

    #[derive(Debug)]
    struct Out {
        ok: bool,
        stdout: Value,
        stderr: String,
    }

    impl Home {
        fn empty() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let base = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
            let root = PathBuf::from(base).join(format!("skp{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let path = root.join("h");
            let mut dir = std::fs::DirBuilder::new();
            dir.mode(0o700).recursive(true).create(&path).unwrap();
            Self { root, path }
        }

        /// A home with a ledger of schema 23, from before protocol 0.4.
        fn old() -> Self {
            let home = Self::empty();
            let sql = include_str!("../../store/tests/fixtures/ledger-v23.sql");
            let c = rusqlite::Connection::open(home.ledger()).unwrap();
            c.execute_batch(sql).unwrap();
            drop(c);
            mode(&home.ledger(), 0o600);
            home
        }

        /// The ledger of `h` as a killed kernel leaves it: with what is only in `-wal`.
        fn crashed(h: &Harness<SqliteStore>) -> Self {
            let home = Self::empty();
            let from = h.service.store().path().to_path_buf();
            let wal = |p: &Path| PathBuf::from(format!("{}-wal", p.display()));
            std::fs::copy(&from, home.ledger()).unwrap();
            std::fs::copy(wal(&from), wal(&home.ledger())).unwrap();
            home
        }

        /// The ledger of `h` after a clean stop.
        fn stopped(h: &Harness<SqliteStore>) -> Self {
            let home = Self::crashed(h);
            drop(home.store());
            assert_eq!(home.bytes()[1], b"");
            home
        }

        fn new() -> Self {
            Self::stopped(&harness(&fixture()))
        }

        fn ledger(&self) -> PathBuf {
            self.path.join(DB_FILE)
        }

        /// The ledger opened for writing, as every other command does.
        fn store(&self) -> SqliteStore {
            SqliteStore::open(&self.path, Arc::new(NoFaults)).unwrap()
        }

        /// The ledger and its `-wal`; an absent `-wal` counts as an empty one.
        fn bytes(&self) -> [Vec<u8>; 2] {
            let wal = format!("{}-wal", self.ledger().display());
            [
                std::fs::read(self.ledger()).unwrap_or_default(),
                std::fs::read(wal).unwrap_or_default(),
            ]
        }

        fn file(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut c = Command::new(BIN);
            c.arg("--home")
                .arg(&self.path)
                .args(args)
                .env("XDG_RUNTIME_DIR", &self.root)
                .stdin(Stdio::null());
            c
        }

        fn run(&self, args: &[&str]) -> Out {
            let out = self.command(args).output().unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            Out {
                ok: out.status.success(),
                stdout: serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
                stderr,
            }
        }

        fn prepare_for(&self, swarm: &str, operation: &str, out: &Path) -> Out {
            let before = self.bytes();
            let done = self.run(&args(swarm, operation, out));
            assert!(self.bytes() == before, "the ledger changed: {done:?}");
            done
        }

        fn prepare(&self, operation: &str, out: &str) -> Out {
            self.prepare_for(SWARM, operation, &self.file(out))
        }

        /// `prepare` is refused: one line that starts with `error`, and no file.
        fn refused(&self, error: &str) -> String {
            let out = self.prepare("op-d", "refused.json");
            assert!(!out.ok && out.stdout == Value::Null, "{out:?}");
            assert!(!self.file("refused.json").exists(), "{out:?}");
            let rest = out.stderr.strip_prefix("swarm-kernel: ").unwrap();
            assert!(rest.starts_with(error), "wanted {error}: {rest}");
            assert_eq!(rest.lines().count(), 1, "{rest}");
            rest.to_owned()
        }

        fn config(&self, text: &str) {
            let path = self.path.join("config.json");
            std::fs::write(&path, text).unwrap();
            mode(&path, 0o600);
        }

        /// `swarm downgrade` in this process, with the passphrase typed once.
        fn downgrade(&self, request: &str) -> (Result<downgrade::Outcome, String>, String) {
            let request = read_request(&self.file(request));
            let config = Config::new(NodeId::from_u128(9));
            let mut service = Service::new(
                self.store(),
                Arc::new(swarm_kernel::os::SystemClock::new()),
                Arc::new(swarm_kernel::os::OsRandom),
                Arc::new(NoFaults),
                config,
            )
            .unwrap();
            let mut t = Script::new(&[PASS]);
            let done = downgrade::downgrade(
                &mut service,
                &mut t,
                &request,
                &self.file("receipt.json"),
                &|| WallMs(NOW),
                &mut |path, body| home::write_receipt_file(path, body).map(drop),
            );
            (done, t.1)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn args<'a>(swarm: &'a str, operation: &'a str, out: &'a Path) -> [&'a str; 11] {
        let out = out.to_str().unwrap();
        [
            "swarm",
            "downgrade",
            "prepare",
            "--swarm",
            swarm,
            "--native-mode",
            "shadow",
            "--operation-id",
            operation,
            "--out",
            out,
        ]
    }

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn read_request(path: &Path) -> Request {
        downgrade::parse_request(&home::read_private_file(path, 65_536).unwrap()).unwrap()
    }

    fn json_file(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    // ------------------------------------------------------------ the file and the summary

    #[test]
    fn the_request_and_the_summary_hold_the_current_values() {
        let home = Home::new();
        let out = home.prepare("op-d", "request.json");
        assert!(out.ok, "{out:?}");
        let path = home.file("request.json");
        assert_eq!(
            json_file(&path),
            json!({"format": 1, "operator": OP, "kind": "operation",
                "method": "swarm.downgrade", "params": {
                    "swarm_id": SWARM, "operation_id": "op-d", "native_mode": "shadow",
                    "expected_mode_revision": 3, "expected_policy_revision": 4,
                    "expected_lineage_revision": 5, "expected_placement_revision": 7,
                    "expected_driver_epoch": 11}})
        );
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        let shown = downgrade::summary(&read_request(&path));
        let digest = out.stdout["request_digest"].as_str().unwrap().to_owned();
        assert!(digest.len() == 71 && shown.contains(&digest), "{shown}");
        assert_eq!(
            out.stdout,
            json!({"format": 1, "request": path, "operator": OP, "passphrase_set": true,
                "swarm_id": SWARM, "operation_id": "op-d", "native_mode": "shadow",
                "request_digest": digest, "authority": "kernel", "mode_revision": 3,
                "policy_revision": 4, "lineage_revision": 5, "placement_revision": 7,
                "driver_epoch": 11, "open_deliveries": 1, "open_intents": 1})
        );
        for line in [
            format!("  operator:           {OP}"),
            "  mode_revision:      3".to_owned(),
            "  policy_revision:    4".to_owned(),
            "  lineage_revision:   5".to_owned(),
            "  placement_revision: 7".to_owned(),
            "  driver_epoch:       11".to_owned(),
            "  open transition:    none".to_owned(),
            format!("  request digest:     {digest}"),
            format!(
                "Next, while the kernel is stopped: swarm-kernel --home {} swarm downgrade \
                 --request {} --receipt <absolute path of a new file>",
                home.path.display(),
                path.display()
            ),
        ] {
            assert!(
                out.stderr.lines().any(|l| l == line),
                "{line}\n{}",
                out.stderr
            );
        }
        assert!(!out.stderr.contains("passphrase"), "{}", out.stderr);
    }

    #[test]
    fn an_open_transition_and_a_missing_passphrase_are_named() {
        let mut f = fixture();
        let transition = json!({"transition_id": "trn_0123456789ABCDEFGHJKMNPQRS",
            "operation_id": "op-online", "from": "kernel", "to": "native",
            "phase": "draining_out", "started_at_ms": NOW, "drain_deadline_ms": NOW + 1});
        f["authority"][SWARM]["transition"] = transition;
        let h = authority_harness::<SqliteStore>(&f).unwrap();
        // The operation ID of an online begin is not one of a committed downgrade.
        let out = Home::stopped(&h).prepare("op-online", "request.json");
        assert!(out.ok, "{out:?}");
        assert_eq!(
            out.stdout["open_transition"],
            json!({"transition_id": "trn_0123456789ABCDEFGHJKMNPQRS", "to": "native",
                "phase": "draining_out", "operation_id": "op-online"})
        );
        assert_eq!(out.stdout["passphrase_set"], json!(false));
        let set = format!("operator passphrase set --id {OP}");
        assert!(out.stderr.contains(&set), "{}", out.stderr);
        let open = "in draining_out, operation \"op-online\"; the downgrade will abort it";
        assert!(out.stderr.contains(open), "{}", out.stderr);
    }

    #[test]
    fn nothing_secret_is_printed_or_written() {
        let home = Home::new();
        let out = home.prepare("op-d", "request.json");
        assert!(out.ok, "{out:?}");
        let file = std::fs::read_to_string(home.file("request.json")).unwrap();
        let hash = {
            let op: OperatorId = OP.parse().unwrap();
            home.store().passphrase(&op).unwrap().unwrap().phc
        };
        let all = format!("{}{}{file}", out.stdout, out.stderr);
        for secret in ["CANARY", "argon2", PASS, hash.as_str()] {
            assert!(!all.contains(secret), "{secret}: {all}");
        }
        // The title is free text: its escape sequence stays text.
        assert!(!all.contains(['\u{1b}', '\u{9b}', '\u{202e}']));
        assert!(
            out.stderr.contains("Core \\u001b[31mteam\\u{9b}\\u{202e}"),
            "{}",
            out.stderr
        );
    }

    // ------------------------------------------------------------ after a crash

    /// The newest Driver connection is only in the `-wal`. Two runs give the same file
    /// and leave the ledger alone; the second finds the index file of the first. The
    /// written request is the one that `swarm downgrade` accepts.
    #[test]
    fn after_a_kill_the_newest_values_are_used_and_the_downgrade_accepts_them() {
        let mut h = harness(&fixture());
        h.service.store().checkpoint().unwrap();
        change(h.service.store_mut(), |a| a.driver_epoch = 12);
        let home = Home::crashed(&h);
        // Without its `-wal` this ledger says 11: the fixture tells the cases apart.
        let alone = Home::empty();
        std::fs::copy(home.ledger(), alone.ledger()).unwrap();
        let old = alone.store().authority(&swarm()).unwrap().unwrap();
        assert_eq!(old.driver_epoch, 11);

        let rows = h.service.store().snapshot().unwrap();
        for name in ["a.json", "b.json"] {
            let out = home.prepare("op-d", name);
            assert!(out.ok, "{out:?}");
            assert_eq!(out.stdout["driver_epoch"], json!(12));
        }
        let files = ["a.json", "b.json"].map(|n| std::fs::read(home.file(n)).unwrap());
        assert_eq!(files[0], files[1]);
        assert_eq!(home.store().snapshot().unwrap(), rows, "no row was added");

        let (done, shown) = home.downgrade("a.json");
        let record = done.unwrap().record;
        assert!(shown.contains("expected_driver_epoch:       12"), "{shown}");
        let show = home.run(&[
            "swarm",
            "receipt",
            "show",
            "--receipt-id",
            &record.handback.header.handback_id.0.to_string(),
        ]);
        assert_eq!(
            show.stdout["handback"]["header"]["operation_id"],
            json!("op-d")
        );
    }

    // ------------------------------------------------------------ refusals

    /// Each case also has the cause of a later row of the SPEC table, so the order is
    /// tested too. `refused` checks that there is no file and no change.
    #[test]
    fn refusals_come_in_the_documented_order() {
        // `serve` is running, and there is no ledger.
        let home = Home::empty();
        let LockState::Held(lock) = home::lock(&home.path, true).unwrap() else {
            panic!("the lock is free");
        };
        home.config("{");
        home.refused("kernel_running");
        drop(lock);
        // No ledger, and an invalid config.json. None is created.
        home.refused("store: there is no ledger");
        assert!(!home.ledger().exists());

        // An invalid config.json, and an unknown Swarm.
        let home = Home::new();
        let unknown = |home: &Home| home.prepare_for(OTHER, "op-d", &home.file("taken.json"));
        std::fs::write(home.file("taken.json"), b"mine").unwrap();
        home.config("{\"format\": 1, \"colour\": 1}");
        let out = unknown(&home);
        assert!(
            out.stderr.contains("config.json: unknown member colour"),
            "{out:?}"
        );
        // An unknown Swarm, and an output path that exists.
        home.config("{\"format\": 1}");
        let out = unknown(&home);
        assert!(!out.ok && out.stderr.contains("not_found"), "{out:?}");

        // No live operator, and the Swarm is native.
        let mut store = home.store();
        change(&mut store, |a| {
            a.authority = swarm_kernel_core::authority::Authority::Native
        });
        revoke(&mut store, OP);
        // A revocation takes the scopes too. One that is still there counts for nothing.
        let revoked = PrincipalRef::Operator(OP.parse().unwrap());
        store.seed_scope(&revoked, &swarm()).unwrap();
        drop(store);
        let error = home.refused("forbidden: no live operator has this Swarm");
        assert!(
            error.contains("swarm adopt --operator <op_id> --swarm"),
            "{error}"
        );

        // Native, and an output path that exists. The same with an open `fencing_in`.
        let mut f = fixture();
        f["authority"][SWARM]["authority"] = json!("native");
        for transition in [
            Value::Null,
            json!({"transition_id": "trn_0123456789ABCDEFGHJKMNPQRS",
                "operation_id": "op-in", "from": "native", "to": "kernel",
                "phase": "fencing_in", "started_at_ms": NOW, "drain_deadline_ms": NOW + 1}),
        ] {
            if !transition.is_null() {
                f["authority"][SWARM]["transition"] = transition;
            }
            let home = Home::stopped(&harness(&f));
            std::fs::write(home.file("taken.json"), b"mine").unwrap();
            let out = home.prepare("op-d", "taken.json");
            assert!(out.stderr.contains("conflict: already_in_mode"), "{out:?}");
            home.refused("conflict: already_in_mode");
        }

        // Over a cap (grants that a hand-back cannot carry), and a path that exists.
        let mut f = fixture();
        let scope: Vec<String> = (0..80).map(|i| format!("{i:0>100}")).collect();
        f["lineage"][0]["grants"] = json!([{"capability": "files.read", "scope": scope}]);
        let home = Home::stopped(&harness(&f));
        std::fs::write(home.file("taken.json"), b"mine").unwrap();
        let out = home.prepare("op-d", "taken.json");
        assert!(
            out.stderr.contains("invalid_params: lineage member kid"),
            "{out:?}"
        );
        assert_eq!(std::fs::read(home.file("taken.json")).unwrap(), b"mine");
    }

    fn revoke(store: &mut SqliteStore, op: &str) {
        let id = PrincipalRef::Operator(op.parse().unwrap());
        auth::revoke_principal(store, &id, WallMs(NOW)).unwrap();
    }

    /// The operation ID belongs to the operator: it is used for its other Swarms too,
    /// and also when the first Swarm is back in the kernel.
    #[test]
    fn a_used_operation_id_is_refused_with_its_hand_back() {
        let mut f = fixture();
        let mut other = f["authority"][SWARM].clone();
        other["driver_epoch"] = json!(1);
        f["authority"][OTHER] = other;
        f["principals"]["operator"]["scopes"] = json!([SWARM, OTHER]);
        let home = Home::stopped(&harness(&f));
        assert!(home.prepare("op-d", "request.json").ok);
        let record = home.downgrade("request.json").0.unwrap().record;
        let id = record.handback.header.handback_id.0.to_string();
        let used = |out: Out| {
            assert!(!out.ok && out.stdout == Value::Null, "{out:?}");
            assert!(
                out.stderr.contains("conflict: operation_conflict"),
                "{out:?}"
            );
            let show = format!("receipt show --receipt-id {id}");
            assert!(out.stderr.contains(&show), "{out:?}");
            assert!(!home.file("refused.json").exists());
        };
        used(home.prepare("op-d", "refused.json"));
        used(home.prepare_for(OTHER, "op-d", &home.file("refused.json")));
        change(&mut home.store(), |a| {
            a.authority = swarm_kernel_core::authority::Authority::Kernel;
            // As every switch does.
            a.ext.mode_revision += 1;
        });
        used(home.prepare("op-d", "refused.json"));
        let out = home.prepare("op-e", "next.json");
        assert!(out.ok, "{out:?}");
    }

    /// The operator comes from the ledger: the new one after an adoption. Two live
    /// operators break the invariant of SPEC §12.2.
    #[test]
    fn the_one_live_operator_is_found() {
        let home = Home::new();
        let mut store = home.store();
        revoke(&mut store, OP);
        let next = PrincipalRef::Operator(NEXT.parse().unwrap());
        store.seed_scope(&next, &swarm()).unwrap();
        drop(store);
        let out = home.prepare("op-d", "request.json");
        assert_eq!(out.stdout["operator"], json!(NEXT), "{out:?}");

        let home = Home::new();
        home.store().seed_scope(&next, &swarm()).unwrap();
        home.refused("corrupt_store");
    }

    /// SPEC §15.12 (H1-3): a Swarm made by `swarm.create` never had a Paseo host.
    /// `prepare` refuses it before writing a file, and `swarm downgrade` refuses it
    /// right after reading the request file, before the replay lookup and the
    /// passphrase, with `not_extension_swarm` and no change to the ledger.
    #[test]
    fn a_created_swarm_is_never_downgraded() {
        let home = Home::new();
        assert!(home.prepare("op-d", "request.json").ok);
        let mut store = home.store();
        change(&mut store, |r| {
            let at = r.registered_at;
            *r = AuthorityRecord::created(
                r.swarm,
                at,
                swarm_kernel_core::authority::CreatedRegistration::default(),
            );
        });
        drop(store);
        // Nobody ever switched it.
        let db = rusqlite::Connection::open(home.ledger()).unwrap();
        db.execute("DELETE FROM paseo_swarm_transitions", [])
            .unwrap();
        drop(db);
        home.refused("conflict: not_extension_swarm");
        let before = home.bytes();
        let (done, shown) = home.downgrade("request.json");
        let error = done.err().unwrap();
        assert!(error.contains("not_extension_swarm"), "{error}");
        assert!(
            shown.is_empty(),
            "the downgrade asked for a passphrase before refusing: {shown}"
        );
        assert!(!home.file("receipt.json").exists(), "a receipt was written");
        assert!(home.bytes() == before, "the ledger changed");
    }

    /// Another schema, a damaged ledger, and files or a home that cannot be written.
    #[test]
    fn a_ledger_that_cannot_be_used_is_refused() {
        let home = Home::old();
        let error = home.refused("ledger_incompatible");
        assert!(error.contains("Use a new kernel home"), "{error}");

        let home = Home::new();
        let mut ledger = home.bytes()[0].clone();
        let pages = ledger.iter_mut().skip(3 * 4096).take(8192);
        pages.for_each(|b| *b = 0xff);
        std::fs::write(home.ledger(), ledger).unwrap();
        home.refused("corrupt_store");

        let home = Home::new();
        mode(&home.ledger(), 0o400);
        home.refused("store: unsafe database file: not writable by its owner");
        mode(&home.ledger(), 0o600);
        mode(&home.path, 0o500);
        let error = home.refused(&home.path.display().to_string());
        mode(&home.path, 0o700);
        assert!(error.contains("is not writable"), "{error}");
        assert!(
            home.prepare("op-d", "request.json").ok,
            "nothing was left behind"
        );
    }

    /// The same checks of the home as `swarm downgrade`, with the same words.
    #[test]
    fn an_unsafe_home_is_refused_as_by_swarm_downgrade() {
        let home = Home::new();
        let same = |home: &Home| {
            let a = home.run(&args(SWARM, "op-d", &home.file("request.json")));
            let b = home.run(&["swarm", "downgrade", "--request", "/r", "--receipt", "/c"]);
            assert!(!a.ok && !b.ok && a.stderr == b.stderr, "{a:?} {b:?}");
            assert!(!home.file("request.json").exists());
            a.stderr
        };
        mode(&home.path, 0o750);
        assert!(same(&home).contains("group or other access"));
        mode(&home.path, 0o700);
        std::fs::rename(&home.path, home.file("real")).unwrap();
        assert!(same(&home).contains("does not exist"));
        assert!(!home.path.exists());
        symlink(home.file("real"), &home.path).unwrap();
        assert!(same(&home).contains("not a real directory"));
    }

    // ------------------------------------------------------------ the output file

    #[test]
    fn the_output_file_is_never_replaced_or_followed() {
        let home = Home::new();
        let taken = home.file("taken.json");
        std::fs::write(&taken, b"mine").unwrap();
        symlink(&taken, home.file("link.json")).unwrap();
        symlink(home.file("absent.json"), home.file("dangling.json")).unwrap();
        for name in ["taken.json", "link.json", "dangling.json", "no-dir/r.json"] {
            let out = home.prepare("op-d", name);
            assert!(!out.ok && out.stdout == Value::Null, "{out:?}");
            assert!(out.stderr.contains(name), "{out:?}");
        }
        assert_eq!(std::fs::read(&taken).unwrap(), b"mine");
        assert!(!home.file("absent.json").exists());

        // A relative path is joined to the current directory, as for a token file. The
        // system reports that directory without symbolic links (macOS: /tmp is one).
        let root = home.root.canonicalize().unwrap();
        let out = home
            .command(&args(SWARM, "op-d", Path::new("it's here.json")))
            .current_dir(&home.root)
            .output()
            .unwrap();
        let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(summary["request"], json!(root.join("it's here.json")));
        let stderr = String::from_utf8(out.stderr).unwrap();
        let word = format!("--request '{}/it'\\''s here.json' ", root.display());
        assert!(stderr.contains(&word), "{stderr}");
    }

    /// Nobody reads stdout: the file stands, and the command says so and succeeds.
    #[test]
    fn a_lost_summary_is_not_a_failure() {
        let home = Home::new();
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let path = home.file("request.json");
        let out = home
            .command(&args(SWARM, "op-d", &path))
            .stdout(writer)
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "{stderr}");
        let note = format!("{} is written, but cannot write to stdout", path.display());
        assert!(stderr.contains(&note), "{stderr}");
        read_request(&path);
    }

    /// The command waits on a full stdout after it wrote the file: the instance lock is
    /// still held, so `serve` does not start before the command ends.
    #[test]
    fn the_lock_is_held_until_the_command_ends() {
        let home = Home::new();
        let (mut reader, mut writer) = std::io::pipe().unwrap();
        // More than fits: a thread fills the pipe, so the child finds it full.
        let filler = {
            let mut writer = writer.try_clone().unwrap();
            std::thread::spawn(move || writer.write_all(&vec![b' '; 4 << 20]).unwrap())
        };
        std::thread::sleep(Duration::from_millis(200));
        let path = home.file("request.json");
        let mut child = home
            .command(&args(SWARM, "op-d", &path))
            .stdout(writer.try_clone().unwrap())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while std::fs::metadata(&path).map_or(0, |m| m.len()) == 0 {
            assert!(started.elapsed() < HANG_LIMIT, "no file");
            assert!(child.try_wait().unwrap().is_none(), "ended early");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Time for a lock that is released too early to be released.
        std::thread::sleep(Duration::from_millis(300));
        assert!(child.try_wait().unwrap().is_none(), "the pipe was not full");
        // Looked at first: with a free lock `serve` would start and not come back.
        let busy = matches!(home::lock(&home.path, true).unwrap(), LockState::Busy);
        assert!(busy, "the lock is free before the command ended");
        let serve = home.run(&["serve"]);
        assert!(serve.stderr.contains("another instance holds"), "{serve:?}");
        writer.flush().unwrap();
        drop(writer);
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        filler.join().unwrap();
        assert!(child.wait().unwrap().success());
        assert!(matches!(
            home::lock(&home.path, true).unwrap(),
            LockState::Held(_)
        ));
    }

    // ------------------------------------------------------------ a stale request

    /// Any of the five values that moved in between makes `swarm downgrade` refuse the
    /// request before the passphrase. The first error line is the one it always had;
    /// one more line names `prepare`, and that command gives a request that works.
    #[test]
    fn a_stale_request_is_refused_and_the_way_on_is_named() {
        type Change = fn(&mut AuthorityRecord);
        let changes: [Option<Change>; 5] = [
            Some(|a| a.ext.mode_revision += 1),
            Some(|a| a.lineage_revision += 1),
            Some(|a| a.placement_revision += 1),
            Some(|a| a.driver_epoch += 1),
            None,
        ];
        for (i, f) in changes.into_iter().enumerate() {
            let home = Home::new();
            assert!(home.prepare("op-d", "old.json").ok);
            let mut store = home.store();
            match f {
                Some(f) => change(&mut store, f),
                None => {
                    let mut policy = store.policy(&swarm()).unwrap().unwrap();
                    policy.revision += 1;
                    store.seed_policy(&policy).unwrap();
                }
            }
            drop(store);
            let (old, receipt) = (home.file("old.json"), home.file("receipt.json"));
            let out = home.run(&[
                "swarm",
                "downgrade",
                "--request",
                old.to_str().unwrap(),
                "--receipt",
                receipt.to_str().unwrap(),
            ]);
            assert!(!out.ok && out.stdout == Value::Null, "{i} {out:?}");
            let lines: Vec<&str> = out.stderr.lines().collect();
            assert_eq!(lines.len(), 2, "{lines:?}");
            assert_eq!(lines[0], "swarm-kernel: conflict: revision_mismatch");
            let hint = format!(
                "swarm-kernel --home {} swarm downgrade prepare --swarm {SWARM} \
                 --native-mode shadow --operation-id op-d --out",
                home.path.display()
            );
            assert!(lines[1].contains(&hint), "{}", lines[1]);
            assert_eq!(
                home.store()
                    .attempts(&OP.parse().unwrap())
                    .unwrap()
                    .unwrap()
                    .failures,
                0
            );
            // The old file is not replaced; the same operation ID may be used again.
            assert!(!home.prepare("op-d", "old.json").ok);
            assert!(home.prepare("op-d", "new.json").ok);
            home.downgrade("new.json").0.unwrap();
        }
    }

    /// Another refusal of `swarm downgrade` gets no extra line.
    #[test]
    fn only_a_stale_request_names_prepare() {
        let home = Home::new();
        assert!(home.prepare("op-d", "old.json").ok);
        change(&mut home.store(), |a| {
            a.authority = swarm_kernel_core::authority::Authority::Native;
        });
        let (old, receipt) = (home.file("old.json"), home.file("receipt.json"));
        let out = home.run(&[
            "swarm",
            "downgrade",
            "--request",
            old.to_str().unwrap(),
            "--receipt",
            receipt.to_str().unwrap(),
        ]);
        assert_eq!(out.stderr, "swarm-kernel: conflict: already_in_mode\n");
    }
}
