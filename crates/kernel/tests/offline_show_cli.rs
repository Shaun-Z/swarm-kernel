//! `swarm-kernel swarm show` and `swarm receipt show` (SPEC §12.3 "Reading without a
//! kernel", P3-39): the real binary on a kernel home whose ledger the test support crate
//! filled, copied as a clean stop or as a killed kernel leaves it. A real `serve` is in
//! `e2e.rs`; the read-only connection itself is tested in the store crate.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel::home::{self, Lock, LockState};
    use swarm_kernel_core::authority::{Authority, AuthorityRecord, CreatedRegistration};
    use swarm_kernel_core::error::KernelError;
    use swarm_kernel_core::ext_paseo::switch::HandbackPart;
    use swarm_kernel_core::ext_paseo::switch::SwitchStore;
    use swarm_kernel_core::ids::{HandbackId, SwarmId};
    use swarm_kernel_core::operator::{OperatorStore, PassphraseRecord};
    use swarm_kernel_core::traits::{
        AuthorityStore, ControlStore, NoFaults, PrincipalRef, PrincipalStore, WallMs,
    };
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_server::{Config, OfflineRequest, Service};
    use swarm_kernel_store::{DB_FILE, SqliteStore};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens};
    use swarm_kernel_testkit::vectors::authority_harness;

    const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN_RECORD: &str = "hbk_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    // ------------------------------------------------------------ the ledger

    fn swarm() -> SwarmId {
        SWARM.parse().unwrap()
    }

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                {"member_id": "bob", "role_id": "orchestrator", "pool": "claude"}],
            "concurrency": {"pools": {"claude": 2}, "expiry_minutes": 30}})
    }

    fn to_native() -> Value {
        json!({"swarm_id": SWARM, "operation_id": "op-out", "to": "native",
            "native_mode": "off", "expected_mode_revision": 3, "expected_policy_revision": 4,
            "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}})
    }

    fn transition(from: &str, to: &str, phase: &str) -> Value {
        json!({"transition_id": "trn_0123456789ABCDEFGHJKMNPQRS", "operation_id": "op-open",
            "from": from, "to": to, "phase": phase, "started_at_ms": NOW,
            "drain_deadline_ms": NOW + 1})
    }

    /// A `kernel` Swarm with different revisions and a queued message with texts that
    /// nothing may print.
    fn fixture() -> Value {
        json!({
            "policy": policy(),
            "policy_revision": 4,
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 3, "placement_revision": 7, "driver_epoch": 11,
                "worker_generation": 5,
                "placement": {"project_ref": "p", "workspace_ref": "w"}}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "grants": [{"operator": "operator", "kind": "operation",
                "method": "paseo.swarm.mode.begin", "operation_id": "op-out", "swarm_id": SWARM,
                "request": {"method": "paseo.swarm.mode.begin", "params": to_native()}}],
            "messages": [{"message_id":
                    {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "thread_id": "t1", "summary": "CANARY-summary", "body": "CANARY-body",
                "thread_title": "CANARY-title", "from_member_id": "lead",
                "to_member_id": "bob", "admitted_at_utc_ms": NOW}],
            "deliveries": [{"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "state": "queued", "outcome_unknown": false, "exposed": true,
                "lease_epoch": 0, "lease_open": false, "expires_at_utc_ms": NOW + 1_800_000}]
        })
    }

    /// A harness over `fixture`, whose policy has another digest of the plugin than the
    /// kernel's own.
    fn harness(fixture: &Value) -> Harness<SqliteStore> {
        let mut h = authority_harness::<SqliteStore>(fixture).unwrap();
        let store = h.service.store_mut();
        if let Some(mut policy) = store.policy(&swarm()).unwrap() {
            policy.digest = format!("sha256:{}", "dd".repeat(32));
            SqliteStore::seed_policy(store, &policy).unwrap();
        }
        // A command looks at the whole ledger, so the authority needs the switch behind it.
        store.seed_switches().unwrap();
        h
    }

    fn change(store: &mut SqliteStore, f: impl FnOnce(&mut AuthorityRecord)) {
        let mut record = store.authority(&swarm()).unwrap().unwrap();
        f(&mut record);
        SqliteStore::seed_authority(store, &record).unwrap();
    }

    /// The offline downgrade `operation`, as `swarm downgrade` commits it after the
    /// passphrase. Returns what it prints.
    fn downgrade_as(h: &mut Harness<SqliteStore>, operation: &str) -> Value {
        let now = h.service.store().authority(&swarm()).unwrap().unwrap();
        let policy = h.service.store().policy(&swarm()).unwrap().unwrap();
        let request = OfflineRequest {
            operator: OP.parse().unwrap(),
            params: serde_json::from_value(json!({"swarm_id": SWARM, "operation_id": operation,
                "native_mode": "shadow", "expected_mode_revision": now.ext.mode_revision,
                "expected_policy_revision": policy.revision,
                "expected_lineage_revision": now.lineage_revision,
                "expected_placement_revision": now.placement_revision,
                "expected_driver_epoch": now.driver_epoch}))
            .unwrap(),
            request_digest: [7; 32],
        };
        let operator = PrincipalRef::Operator(OP.parse().unwrap());
        let epoch = h
            .service
            .store()
            .principal(&operator)
            .unwrap()
            .unwrap()
            .epoch;
        let record =
            swarm_kernel_testkit::harness::offline_downgrade(&mut h.service, &request, epoch)
                .unwrap();
        serde_json::to_value(record).unwrap()
    }

    fn downgrade(h: &mut Harness<SqliteStore>) -> Value {
        downgrade_as(h, "op-d")
    }

    /// What a running kernel answers to the operator on a connection of version 0.3.
    fn ask(
        h: &mut Harness<SqliteStore>,
        method: &str,
        params: Value,
    ) -> Result<Value, KernelError> {
        let caller = h.caller("operator").unwrap();
        let payload = json!({"id": 1, "method": method, "params": params}).to_string();
        let mut conn = Connection::authenticated(caller.clone());
        let step = conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens);
        let Step::Execute { id, method, params } = step else {
            panic!("not a request of 0.3");
        };
        let digest = conn.request_digest(id);
        let reply = h.service.handle_request(&caller, method, params, digest);
        reply.result.map(Value::Object)
    }

    /// A downgraded Swarm: its harness, what the downgrade printed and the record's ID.
    fn downgraded() -> (Harness<SqliteStore>, Value, String) {
        let mut h = harness(&fixture());
        // The downgrade is then only in the `-wal`.
        h.service.store().checkpoint().unwrap();
        let record = downgrade(&mut h);
        let id = record["handback"]["header"]["handback_id"].as_str();
        let id = id.unwrap().to_owned();
        (h, record, id)
    }

    // ------------------------------------------------------------ the home

    /// `root` holds the kernel home `h` and the files beside it.
    struct Home {
        root: PathBuf,
        path: PathBuf,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Out {
        status: Option<i32>,
        stdout: String,
        stderr: String,
    }

    impl Out {
        fn json(&self) -> Value {
            assert!(self.status == Some(0) && self.stderr.is_empty(), "{self:?}");
            let line = self.stdout.strip_suffix('\n').unwrap();
            assert!(!line.contains('\n'), "{line}");
            serde_json::from_str(line).unwrap()
        }

        /// The text of a refusal with `code`: status 1, no stdout and one line.
        fn refused(&self, code: &str) -> &str {
            assert!(
                self.status == Some(1) && self.stdout.is_empty(),
                "wanted {code}: {self:?}"
            );
            let line = self.stderr.strip_suffix('\n').unwrap();
            assert!(!line.contains(char::is_control), "{line:?}");
            let text = line.strip_prefix(&format!("swarm-kernel: {code}: "));
            let text = text.unwrap_or_else(|| panic!("wanted {code}: {line}"));
            assert!(!text.is_empty());
            text
        }
    }

    impl Home {
        fn empty() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let base = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
            let root = PathBuf::from(base).join(format!("sks{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let path = root.join("h");
            let mut dir = std::fs::DirBuilder::new();
            dir.mode(0o700).recursive(true).create(&path).unwrap();
            Self { root, path }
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

        fn ledger(&self) -> PathBuf {
            self.path.join(DB_FILE)
        }

        /// The ledger opened for writing, as every other command does.
        fn store(&self) -> SqliteStore {
            SqliteStore::open(&self.path, Arc::new(NoFaults)).unwrap()
        }

        /// A service over the ledger as the two commands open it.
        fn reader(&self) -> Service<SqliteStore> {
            let store = SqliteStore::open_read_only(&self.path, Arc::new(NoFaults)).unwrap();
            let node = store.stored_node().unwrap().unwrap();
            Service::new(
                store,
                Arc::new(swarm_kernel::os::SystemClock::new()),
                Arc::new(swarm_kernel::os::OsRandom),
                Arc::new(NoFaults),
                Config::new(node),
            )
            .unwrap()
        }

        /// The ledger and its `-wal`; an absent `-wal` counts as an empty one.
        fn bytes(&self) -> [Vec<u8>; 2] {
            let wal = format!("{}-wal", self.ledger().display());
            [
                std::fs::read(self.ledger()).unwrap_or_default(),
                std::fs::read(wal).unwrap_or_default(),
            ]
        }

        fn lock(&self) -> Lock {
            match home::lock(&self.path, true).unwrap() {
                LockState::Held(lock) => lock,
                LockState::Busy => panic!("the lock is taken"),
            }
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
            Out {
                status: out.status.code(),
                stdout: String::from_utf8(out.stdout).unwrap(),
                stderr: String::from_utf8(out.stderr).unwrap(),
            }
        }

        /// A reading command: the ledger keeps its bytes, and an absent one stays absent.
        fn read(&self, args: &[&str]) -> Out {
            let before = (self.bytes(), self.ledger().exists());
            let out = self.run(args);
            let after = (self.bytes(), self.ledger().exists());
            assert!(after == before, "the ledger changed: {out:?}");
            out
        }

        fn show(&self) -> Out {
            self.read(&show(SWARM))
        }

        fn receipt(&self, id: &str) -> Out {
            self.read(&receipt(id))
        }

        /// Both commands refuse with `code`; the Swarm and the record are unknown ones.
        fn both_refused(&self, code: &str) {
            self.read(&show(OTHER)).refused(code);
            self.receipt(UNKNOWN_RECORD).refused(code);
        }

        fn consume(&self, record: &Value, consumer: &str) -> Out {
            let header = &record["handback"]["header"];
            self.run(&[
                "swarm",
                "receipt",
                "consume",
                "--receipt-id",
                header["handback_id"].as_str().unwrap(),
                "--swarm",
                SWARM,
                "--operation-id",
                header["operation_id"].as_str().unwrap(),
                "--digest",
                record["handback_digest"].as_str().unwrap(),
                "--consumer-operation-id",
                consumer,
            ])
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn show(swarm: &str) -> [&str; 4] {
        ["swarm", "show", "--swarm", swarm]
    }

    fn receipt(id: &str) -> [&str; 5] {
        ["swarm", "receipt", "show", "--receipt-id", id]
    }

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn damage(home: &Home) {
        let mut ledger = home.bytes()[0].clone();
        let pages = ledger.iter_mut().skip(3 * 4096).take(8192);
        pages.for_each(|b| *b = 0xff);
        std::fs::write(home.ledger(), ledger).unwrap();
    }

    // ------------------------------------------------------------ the output

    /// For the same ledger, `mode` and `policy` are what a running kernel answers to an
    /// operator, in every state that a Swarm can have.
    #[test]
    fn the_output_is_what_a_running_kernel_answers() {
        type Prepare = fn(&mut Harness<SqliteStore>);
        // An online downgrade waits for queued work, and a Swarm that no kernel had has none.
        let mut idle = fixture();
        idle["messages"] = json!([]);
        idle["deliveries"] = json!([]);
        let mut never = idle.clone();
        never["authority"][SWARM] = json!({});
        let mut bare = never.clone();
        bare["policy"] = Value::Null;
        let mut draining = fixture();
        draining["authority"][SWARM]["transition"] = transition("kernel", "native", "draining_out");
        let mut fencing = never.clone();
        fencing["authority"][SWARM]["transition"] = transition("native", "kernel", "fencing_in");
        let nothing: Prepare = |_| {};
        let online: Prepare = |h| {
            let begun = ask(h, "paseo.swarm.mode.begin", to_native()).unwrap();
            let id = begun["transition_id"].clone();
            let params = json!({"operation_id": "op-commit", "transition_id": id});
            ask(h, "paseo.swarm.mode.commit", params).unwrap();
        };
        let offline: Prepare = |h| {
            downgrade(h);
        };
        let has = |v: &Value, path: &str| v.pointer(path).is_some();
        for (name, fixture, prepare, handed_back, open) in [
            ("bare", &bare, nothing, false, false),
            ("never switched", &never, nothing, false, false),
            ("kernel", &fixture(), nothing, false, false),
            ("draining_out", &draining, nothing, false, true),
            ("fencing_in", &fencing, nothing, false, true),
            ("online downgrade", &idle, online, true, false),
            ("offline downgrade", &fixture(), offline, true, false),
        ] {
            let mut h = harness(fixture);
            prepare(&mut h);
            let params = json!({"swarm_id": SWARM});
            let mode = ask(&mut h, "paseo.swarm.mode.get", params.clone()).unwrap();
            let policy = match ask(&mut h, "policy.get", params) {
                Err(KernelError::NotFound) => Value::Null,
                answer => answer.unwrap(),
            };
            assert_eq!(policy.is_null(), name == "bare", "{name}");
            if !policy.is_null() {
                assert_ne!(policy["digest"], policy["policy_digest"], "{name}");
            }
            let shown = Home::crashed(&h).show().json();
            assert_eq!(
                shown,
                json!({"format": 1, "mode": mode, "policy": policy}),
                "{name}"
            );
            assert_eq!(has(&shown, "/mode/last_handback"), handed_back, "{name}");
            assert_eq!(has(&shown, "/mode/record/transition"), open, "{name}");
        }
    }

    /// After a downgrade nobody else can say what became of the Swarm. A damaged driver row takes
    /// only the driver rows out of the answer; the record and the way back stay.
    #[test]
    fn a_damaged_driver_row_hides_no_record() {
        for change in ["kinds = 'no kind'", "worker_generation = -1"] {
            let mut h = harness(&fixture());
            let c = h.caller("driver").unwrap().on(ConnectionId(1));
            let p = json!({"swarm_id": SWARM, "worker_generation": 6, "binding_kinds": ["paseo"],
                "operation_id": "attach"});
            assert!(h.call(&c, "driver.attach", &p).ok().is_some());
            let record = downgrade(&mut h);
            let mut wanted = Home::crashed(&h).show().json();
            let mode = wanted["mode"].as_object_mut().unwrap();
            let rows = mode.remove("drivers").unwrap();
            assert_eq!(rows[0]["worker_generation"], json!(6));
            wanted["mode"]["drivers_damaged"] = json!(true);

            let sql = format!("UPDATE grants SET {change} WHERE principal = '{DRV}'");
            assert_eq!(h.service.store_mut().change_silently(&sql), Ok(1));
            let home = Home::crashed(&h);
            assert_eq!(home.show().json(), wanted, "{change}");
            let id = record["handback"]["header"]["handback_id"].as_str();
            assert_eq!(home.receipt(id.unwrap()).json(), record, "{change}");
            // A command that writes refuses every ledger with a value that breaks a `CHECK`.
            if change.starts_with("kinds") {
                home.consume(&record, "c-1").json();
                assert_eq!(home.show().json()["mode"]["drivers_damaged"], json!(true));
            }
        }
    }

    /// Who finishes a downgrade does not need the message counter. When only a switch or the
    /// hand-back says that one is missing, it takes only itself out of the answer. Beside a stored
    /// message with a higher number the ledger contradicts itself, and the command refuses it.
    #[test]
    fn a_lost_message_counter_hides_no_record() {
        let lose = |h: &mut Harness<SqliteStore>, tables: &[&str]| {
            for table in tables {
                let done = h
                    .service
                    .store_mut()
                    .change_silently(&format!("DELETE FROM {table}"));
                assert!(done.is_ok(), "{table}");
            }
        };
        let messages = ["idempotency", "deliveries", "messages"];
        let (mut h, record, id) = downgraded();
        lose(&mut h, &messages);
        let mut wanted = Home::crashed(&h).show().json();
        let mode = wanted["mode"].as_object_mut().unwrap();
        assert!(mode.remove("message_counter").unwrap().as_u64().unwrap() > 0);
        mode.insert("message_counter_damaged".to_owned(), json!(true));
        lose(&mut h, &["seqs"]);
        let home = Home::crashed(&h);
        assert_eq!(home.show().json(), wanted);
        assert_eq!(home.receipt(&id).json(), record);

        // The record is lost too. The copy of its number stays, and says that one is missing.
        forget_message_number(h.service.store_mut(), &id.parse().unwrap());
        let shown = Home::crashed(&h).show().json();
        assert_eq!(shown["mode"]["handback_damaged"], json!(true));
        assert_eq!(shown["mode"]["message_counter_damaged"], json!(true));
        assert!(shown["mode"].get("last_origin_seq").is_none());

        // Without the node nobody knows which counter is its own, and nothing is shown.
        for change in [
            "DELETE FROM meta WHERE key = 'node_id'",
            "UPDATE meta SET value = 'no node' WHERE key = 'node_id'",
        ] {
            let (mut h, _, _) = downgraded();
            assert_eq!(h.service.store_mut().change_silently(change), Ok(1));
            Home::crashed(&h).show().refused("corrupt_store");
        }

        let (mut h, _, _) = downgraded();
        lose(&mut h, &["seqs"]);
        Home::crashed(&h).show().refused("corrupt_store");
    }

    /// The whole record that the downgrade printed, as one line; a consumed one with who
    /// consumed it. Nothing depends on how the downgrade was made.
    #[test]
    fn a_record_is_printed_as_before() {
        let (h, record, id) = downgraded();
        let home = Home::crashed(&h);
        let out = home.receipt(&id);
        assert_eq!(out.json(), record);
        assert_eq!(out.stdout, format!("{record}\n"));
        assert_eq!(record["consumed"], Value::Null);
        // The message ended, and bob may have read it.
        let delivery = &record["handback"]["deliveries"][0];
        assert_eq!(delivery["state"]["after"], "expired");
        assert_eq!(delivery["exposed"], json!(true));
        let consumed = home.consume(&record, "c-1").json();
        assert_eq!(consumed["consumed"]["consumer_operation_id"], json!("c-1"));
        assert_eq!(
            consumed["handback"]["deliveries"],
            record["handback"]["deliveries"]
        );
        assert_eq!(home.receipt(&id).json(), consumed);

        // The number in a record is lost.
        let (mut h, _, id) = downgraded();
        forget_message_number(h.service.store_mut(), &id.parse().unwrap());
        let home = Home::crashed(&h);
        home.receipt(&id).refused("corrupt_store");
        let shown = home.show().json();
        assert_eq!(shown["mode"]["handback_damaged"], json!(true));
        assert_eq!(shown["mode"]["record"]["authority"], json!("native"));
    }

    /// With two records in the ledger each ID gives its own, and `swarm show` names the
    /// one that holds now.
    #[test]
    fn each_record_is_found_by_its_id() {
        let (mut h, first, _) = downgraded();
        change(h.service.store_mut(), |a| {
            a.authority = Authority::Kernel;
            a.ext.mode_revision += 1;
        });
        let second = downgrade_as(&mut h, "op-e");
        let home = Home::crashed(&h);
        for (record, operation) in [(&first, "op-d"), (&second, "op-e")] {
            let header = &record["handback"]["header"];
            assert_eq!(header["operation_id"], json!(operation));
            let id = header["handback_id"].as_str().unwrap();
            assert_eq!(home.receipt(id).json(), *record);
        }
        assert_ne!(first["handback_digest"], second["handback_digest"]);
        assert_eq!(
            home.show().json()["mode"]["last_handback"],
            json!({"handback_id": second["handback"]["header"]["handback_id"],
                "handback_digest": second["handback_digest"]})
        );
    }

    /// Rewrites record `id` as a kernel before P3-36 stored it.
    fn forget_message_number(store: &mut SqliteStore, id: &HandbackId) {
        let items = |part| store.handback_items(id, part, 0, 10_000).unwrap();
        let mut header: Value = serde_json::from_slice(&items(HandbackPart::Header)[0]).unwrap();
        header
            .as_object_mut()
            .unwrap()
            .remove("last_origin_seq")
            .unwrap();
        let header = swarm_kernel_proto::canonical::to_vec(&header).unwrap();
        let digest = swarm_kernel_proto::ext_paseo::handback::handback_digest(
            &header,
            &items(HandbackPart::Policy)[0],
            items(HandbackPart::Lineage).iter().map(Vec::as_slice),
            items(HandbackPart::Intents).iter().map(Vec::as_slice),
            items(HandbackPart::Deliveries).iter().map(Vec::as_slice),
        );
        FixtureStore::set_handback_header(store, id, header, digest.as_str()).unwrap();
    }

    #[test]
    fn nothing_secret_is_printed() {
        let (mut h, _, id) = downgraded();
        let store = h.service.store_mut();
        let driver = PrincipalRef::Driver(DRV.parse().unwrap());
        store
            .rotate_principal(&driver, [0x5c; 32], WallMs(NOW))
            .unwrap();
        let op = OP.parse().unwrap();
        let hash: PassphraseRecord = store.passphrase(&op).unwrap().unwrap();
        let home = Home::crashed(&h);
        // The fixture has them: the ledger's own bytes do.
        let ledger = home.bytes().concat();
        let holds = |text: &str| ledger.windows(text.len()).any(|w| w == text.as_bytes());
        let texts = ["CANARY-summary", "CANARY-body", "CANARY-title", &hash.phc];
        assert!(texts.iter().all(|t| holds(t)));
        for out in [home.show(), home.receipt(&id), home.read(&show(OTHER))] {
            let all = format!("{}{}", out.stdout, out.stderr);
            for secret in ["CANARY", "argon2", "5c5c5c", "XFxcXFxc", &hash.phc] {
                assert!(!all.contains(secret), "{secret}: {all}");
            }
        }
    }

    /// Other processes commit between the open and the reads: the output holds one state.
    #[test]
    fn the_output_holds_one_state_of_the_ledger() {
        let (h, record, id) = downgraded();
        let home = Home::crashed(&h);
        let (before, reader) = (home.show().json(), home.reader());
        let mut store = home.store();
        let mut policy = store.policy(&swarm()).unwrap().unwrap();
        policy.revision += 1;
        SqliteStore::seed_policy(&mut store, &policy).unwrap();
        change(&mut store, |a| a.worker_generation += 1);
        drop(store);
        assert!(home.consume(&record, "c-1").status == Some(0));

        let shown = serde_json::to_value(reader.swarm_show(&swarm()).unwrap()).unwrap();
        assert_eq!(shown, before);
        let shown = reader.handback_record(&id.parse().unwrap()).unwrap();
        assert_eq!(serde_json::to_value(shown).unwrap(), record);
        drop(reader);
        let after = home.show().json();
        let generation = |v: &Value| v["mode"]["record"]["worker_generation"].as_u64().unwrap();
        assert_eq!(generation(&after), generation(&before) + 1);
        assert_eq!(after["mode"]["policy_revision"], json!(5));
        assert_eq!(after["policy"]["revision"], json!(5));
    }

    // ------------------------------------------------------------ the ledger's bytes

    /// `read` compares the bytes around each run. After a crash the newest facts are only
    /// in the `-wal`, and a second run finds the index file of the first.
    #[test]
    fn the_newest_facts_are_read_and_the_bytes_stay() {
        let (h, record, id) = downgraded();
        let crashed = Home::crashed(&h);
        let alone = Home::empty();
        std::fs::copy(crashed.ledger(), alone.ledger()).unwrap();
        let old = alone.show().json();
        assert_eq!(old["mode"]["record"]["authority"], json!("kernel"));
        alone.receipt(&id).refused("not_found");
        for home in [&crashed, &Home::stopped(&h)] {
            for _ in 0..2 {
                let shown = home.show().json();
                assert_eq!(shown["mode"]["record"]["authority"], json!("native"));
                assert_eq!(shown["mode"]["last_handback"]["handback_id"], json!(id));
                assert_eq!(home.receipt(&id).json(), record);
            }
        }
        let rows = h.service.store().snapshot().unwrap();
        assert_eq!(crashed.store().snapshot().unwrap(), rows);
    }

    // ------------------------------------------------------------ the order of a program

    /// Show, receipt show, consume, show. Only a change by somebody else makes the two
    /// shows differ.
    #[test]
    fn the_second_look_finds_a_change_in_between() {
        let (h, _, _) = downgraded();
        for changed in [false, true] {
            let home = Home::crashed(&h);
            let first = home.show().json();
            assert_eq!(first["mode"]["record"]["authority"], json!("native"));
            let named = &first["mode"]["last_handback"];
            let record = home.receipt(named["handback_id"].as_str().unwrap()).json();
            assert_eq!(record["handback_digest"], named["handback_digest"]);
            let header = &record["handback"]["header"];
            assert_eq!(header["swarm_id"], json!(SWARM));
            assert_eq!(
                header["revisions"]["mode_revision"]["after"],
                first["mode"]["record"]["mode_revision"]
            );
            assert_eq!(home.consume(&record, "c-1").status, Some(0));
            if changed {
                change(&mut home.store(), |a| a.worker_generation += 1);
            }
            // The same consume again is harmless and does not see the change.
            assert_eq!(home.consume(&record, "c-1").status, Some(0));
            assert_eq!(home.show().json() == first, !changed);
        }
    }

    // ------------------------------------------------------------ refusals

    /// Each case also has the cause of a later row of the SPEC table, so the order is
    /// tested too. `read` checks that nothing is created or changed.
    #[test]
    fn refusals_come_in_the_documented_order() {
        // A wrong ID, and no home.
        let home = Home::empty();
        std::fs::remove_dir(&home.path).unwrap();
        for id in [
            "",
            "x",
            "hbk_0123456789ABCDEFGHJKMNPQRS",
            "swarm_0123456789abcdef",
        ] {
            home.read(&show(id)).refused("invalid_params");
        }
        for id in ["", "x", SWARM] {
            home.receipt(id).refused("invalid_params");
        }
        // No home; none is created.
        home.both_refused("home_unusable");
        assert!(!home.path.exists());

        // An unusable home, and the lock is taken.
        let home = Home::empty();
        let lock = home.lock();
        mode(&home.path, 0o750);
        home.both_refused("home_unusable");
        mode(&home.path, 0o500);
        home.both_refused("home_unusable");
        mode(&home.path, 0o700);
        // The lock is taken, and there is no ledger. Only `swarm show` needs the lock.
        home.show().refused("kernel_running");
        home.receipt(UNKNOWN_RECORD).refused("ledger_missing");
        drop(lock);
        // No ledger, or the empty file of a kernel that stopped before the first schema,
        // and a leftover file that cannot be used.
        let wal = PathBuf::from(format!("{}-wal", home.ledger().display()));
        std::fs::write(&wal, b"").unwrap();
        mode(&wal, 0o644);
        home.both_refused("ledger_missing");
        std::fs::remove_file(&wal).unwrap();
        std::fs::write(home.ledger(), b"").unwrap();
        mode(&home.ledger(), 0o600);
        home.both_refused("ledger_missing");

        // The lock is taken, and the schema is older.
        let (h, _, id) = downgraded();
        let home = Home::old();
        let lock = home.lock();
        home.show().refused("kernel_running");
        home.receipt(&id).refused("ledger_incompatible");
        drop(lock);
        // A file that cannot be used, and the schema is older.
        for bad in [0o400, 0o640] {
            mode(&home.ledger(), bad);
            home.both_refused("ledger_unusable");
        }
        mode(&home.ledger(), 0o600);
        home.both_refused("ledger_incompatible");

        // The ledger is damaged, and the Swarm and the record are unknown.
        let home = Home::stopped(&h);
        damage(&home);
        home.both_refused("corrupt_store");
        // They are unknown, and stdout cannot be written.
        let home = Home::stopped(&h);
        home.both_refused("not_found");
        for args in [&show(OTHER)[..], &receipt(UNKNOWN_RECORD)[..]] {
            unread(&home, args).refused("not_found");
        }
        for args in [&show(SWARM)[..], &receipt(&id)[..]] {
            unread(&home, args).refused("output_failed");
        }
    }

    /// The command `args` with a stdout that nobody reads.
    fn unread(home: &Home, args: &[&str]) -> Out {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = home.command(args).stdout(writer).output().unwrap();
        Out {
            status: out.status.code(),
            stdout: String::new(),
            stderr: String::from_utf8(out.stderr).unwrap(),
        }
    }

    #[test]
    fn a_home_or_a_file_that_is_a_link_or_open_to_others_is_refused() {
        let (h, _, _) = downgraded();
        let home = Home::stopped(&h);
        let real = home.root.join("real");
        std::fs::rename(&home.path, &real).unwrap();
        symlink(&real, &home.path).unwrap();
        home.both_refused("home_unusable");
        std::fs::remove_file(&home.path).unwrap();
        std::fs::rename(&real, &home.path).unwrap();

        let lock = home.path.join("lock");
        std::fs::write(&lock, b"").unwrap();
        mode(&lock, 0o644);
        home.both_refused("home_unusable");
        std::fs::remove_file(&lock).unwrap();
        symlink(home.root.join("elsewhere"), &lock).unwrap();
        home.both_refused("home_unusable");
        assert!(!home.root.join("elsewhere").exists());
        std::fs::remove_file(&lock).unwrap();

        std::fs::rename(home.ledger(), home.root.join("ledger")).unwrap();
        symlink(home.root.join("ledger"), home.ledger()).unwrap();
        home.both_refused("ledger_unusable");

        // `--home` is not an absolute path, or its name has a line break.
        for bad in ["relative", "/tmp/no\nsuch\u{1b}[31mhome"] {
            let home = Home {
                root: home.root.join("unused"),
                path: bad.into(),
            };
            home.read(&show(SWARM)).refused("home_unusable");
            home.read(&receipt(UNKNOWN_RECORD)).refused("home_unusable");
        }
    }

    /// The text says what to do with the Swarms of the old ledger, and which they are.
    #[test]
    fn an_older_ledger_is_named_and_left_alone() {
        let home = Home::old();
        for out in [home.show(), home.receipt(UNKNOWN_RECORD)] {
            let text = out.refused("ledger_incompatible");
            for part in [
                "schema version 23",
                "Use a new kernel home",
                "swarm_0123456789ABCDEFGHJKMNPQRS (under the kernel)",
                "swarm_1123456789ABCDEFGHJKMNPQRS (native)",
                "swarm_2123456789ABCDEFGHJKMNPQRS (created here)",
                "swarm_3123456789ABCDEFGHJKMNPQRS (authority unknown)",
                "Hand every swarm that is under the kernel back",
            ] {
                assert!(text.contains(part), "{part}: {text}");
            }
        }
        // A command that writes says the same and writes nothing either.
        home.read(&["principal", "list"])
            .refused("ledger_incompatible");
        for (sql, text) in [
            ("", "4 swarms without a readable ID. Hand"),
            (
                "DELETE FROM swarms WHERE rowid > (SELECT min(rowid) FROM swarms)",
                "The ledger has 1 swarm without a readable ID. Hand",
            ),
        ] {
            let c = rusqlite::Connection::open(home.ledger()).unwrap();
            c.execute_batch("PRAGMA foreign_keys = 0; PRAGMA ignore_check_constraints = 1")
                .unwrap();
            c.execute_batch(&format!("{sql}; UPDATE swarms SET swarm_id = 'x' || rowid"))
                .unwrap();
            drop(c);
            let out = home.show();
            let said = out.refused("ledger_incompatible");
            assert!(said.contains(text), "{said}");
        }
    }

    #[test]
    fn a_newer_schema_is_refused() {
        let (h, _, _) = downgraded();
        let home = Home::stopped(&h);
        let newer = swarm_kernel_store::SCHEMA_VERSION + 1;
        let number = format!("PRAGMA user_version = {newer}");
        let sql = |sql: &str| {
            let c = rusqlite::Connection::open(home.ledger()).unwrap();
            c.execute_batch(sql).unwrap();
        };
        // The number alone is a damaged one.
        sql(&number);
        home.both_refused("corrupt_store");
        sql("CREATE TABLE later (a)");
        home.both_refused("ledger_newer");
        damage(&home);
        home.both_refused("ledger_newer");
        for command in [&["serve"][..], &["principal", "list"]] {
            home.read(command).refused("ledger_newer");
        }
    }

    /// A managed native Swarm without the record that made it native: damaged rows that
    /// the integrity check of the file does not see.
    #[test]
    fn contradicting_rows_are_refused() {
        let (mut h, _, id) = downgraded();
        change(h.service.store_mut(), |a| a.ext.mode_revision += 1);
        let home = Home::crashed(&h);
        home.show().refused("corrupt_store");
        assert_eq!(home.receipt(&id).status, Some(0));
    }

    /// An invalid `config.json` may be the reason why the kernel does not start.
    #[test]
    fn the_configuration_is_not_read() {
        let (h, record, id) = downgraded();
        let home = Home::stopped(&h);
        let config = home.path.join("config.json");
        std::fs::write(&config, "{\"format\": 1, \"colour\": 1}").unwrap();
        mode(&config, 0o600);
        // A command that does read it.
        let args = "swarm downgrade prepare --native-mode off --operation-id op-x";
        let mut args: Vec<&str> = args.split(' ').collect();
        let out = home.root.join("r.json");
        args.extend(["--swarm", SWARM, "--out", out.to_str().unwrap()]);
        assert!(home.run(&args).stderr.contains("unknown member colour"));
        assert_eq!(
            home.show().json()["mode"]["last_handback"]["handback_id"],
            json!(id)
        );
        assert_eq!(home.receipt(&id).json(), record);
    }

    #[test]
    fn a_wrong_invocation_has_status_2_and_no_code() {
        let home = Home::empty();
        for args in [
            &["swarm", "show"][..],
            &["swarm", "show", "--swarm"],
            &["swarm", "show", "--swarm", SWARM, "--receipt-id", "x"],
            &["swarm", "look", "--swarm", SWARM],
            &["swarm", "receipt", "show"],
        ] {
            let out = home.read(args);
            assert!(out.status == Some(2) && out.stdout.is_empty(), "{out:?}");
            let line = out.stderr.strip_prefix("swarm-kernel: ").unwrap();
            let code = line.split(": ").next().unwrap();
            assert!(code.contains(' '), "looks like a code: {line}");
        }
    }

    // ------------------------------------------------------------ `receipt consume`

    /// It keeps its messages.
    #[test]
    fn consuming_works_as_before() {
        let (h, record, id) = downgraded();
        let home = Home::stopped(&h);
        let done = home.consume(&record, "c-1");
        assert_eq!(
            done.json()["consumed"]["consumer_operation_id"],
            json!("c-1")
        );
        assert_eq!(home.receipt(&id).json(), done.json());

        let again = |change: fn(&mut Value)| {
            let mut record = record.clone();
            change(&mut record);
            home.consume(&record, "c-1")
        };
        for (out, line) in [
            (
                again(|r| r["handback"]["header"]["handback_id"] = json!("x")),
                "--receipt-id is not a hand-back ID",
            ),
            (
                again(|r| r["handback_digest"] = json!("x")),
                "--digest is not a sha256 digest",
            ),
            (
                again(|r| r["handback"]["header"]["handback_id"] = json!(UNKNOWN_RECORD)),
                "not_found: not found",
            ),
            (
                again(|r| r["handback"]["header"]["operation_id"] = json!("op-other")),
                "conflict: operation_conflict",
            ),
        ] {
            assert_eq!(out.status, Some(1));
            assert_eq!(out.stderr, format!("swarm-kernel: {line}\n"));
        }
    }

    // ------------------------------------------------------------ the lock

    /// The output is larger than a pipe, so the command waits in the middle of it: the
    /// instance lock is still held, and `serve` does not start before the command ends.
    #[test]
    fn the_lock_is_held_until_the_output_is_written() {
        let mut f = fixture();
        let scope: Vec<String> = (0..80).map(|i| format!("{i:0>100}")).collect();
        let role = |i: u32| {
            json!({"role_id": format!("r{i}"),
                "grants": [{"capability": "files.read", "scope": scope}]})
        };
        let roles = f["policy"]["roles"].as_array_mut().unwrap();
        roles.extend((0..40).map(role));
        let mut h = harness(&f);
        let record = downgrade(&mut h);
        let id = record["handback"]["header"]["handback_id"]
            .as_str()
            .unwrap();
        let home = Home::stopped(&h);
        for args in [&show(SWARM)[..], &receipt(id)[..]] {
            let (mut reader, writer) = std::io::pipe().unwrap();
            let mut child = home.command(args).stdout(writer).spawn().unwrap();
            let mut all = vec![0];
            reader.read_exact(&mut all).unwrap();
            // Time for a lock that is released too early to be released.
            std::thread::sleep(Duration::from_millis(300));
            assert!(child.try_wait().unwrap().is_none(), "it did not wait");
            // Looked at first: with a free lock `serve` would start and not come back.
            let busy = matches!(home::lock(&home.path, true).unwrap(), LockState::Busy);
            assert!(busy, "the lock is free before the command ended");
            let serve = home.run(&["serve"]);
            assert!(serve.stderr.contains("another instance holds"), "{serve:?}");
            reader.read_to_end(&mut all).unwrap();
            assert!(child.wait().unwrap().success());
            assert!(all.len() > 300_000, "{}", all.len());
            serde_json::from_slice::<Value>(&all).unwrap();
            drop(home.lock());
        }
    }

    /// SPEC §15.12, §15.14 item 13 `created-receipt-unknown`: a created Swarm
    /// never had a hand-back record, so `swarm receipt show` and
    /// `swarm receipt consume` answer exactly as for an unknown receipt, and
    /// neither command changes the ledger.
    #[test]
    fn a_created_swarm_answers_receipts_as_unknown() {
        let unknown_record = json!({
            "handback": {"header": {
                "handback_id": UNKNOWN_RECORD, "operation_id": "op-d"
            }},
            "handback_digest": format!("sha256:{}", "aa".repeat(32))
        });
        let (h, _, _) = downgraded();
        let regular = Home::stopped(&h);
        let regular_show = regular
            .receipt(UNKNOWN_RECORD)
            .refused("not_found")
            .to_owned();
        let regular_consume = regular.consume(&unknown_record, "c-1");
        let regular_consume = regular_consume.refused("not_found").to_owned();

        let mut h = harness(&fixture());
        change(h.service.store_mut(), |r| {
            let at = r.registered_at;
            *r = AuthorityRecord::created(r.swarm, at, CreatedRegistration::default());
        });
        let created = Home::stopped(&h);
        let created_show = created
            .receipt(UNKNOWN_RECORD)
            .refused("not_found")
            .to_owned();
        assert_eq!(created_show, regular_show, "receipt show differs");
        let before = created.bytes();
        let created_consume = created.consume(&unknown_record, "c-1");
        let created_consume = created_consume.refused("not_found").to_owned();
        assert_eq!(created_consume, regular_consume, "receipt consume differs");
        assert!(created.bytes() == before, "the ledger changed");
    }
}
