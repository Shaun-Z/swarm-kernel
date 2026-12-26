//! `swarm-kernel swarm downgrade` and `swarm receipt show|consume` command logic
//! (SPEC §12.5) against a real SQLite store, with a scripted terminal in place of
//! `/dev/tty` and a real passphrase set through `operator passphrase set`.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};
    use swarm_kernel::downgrade::{self, Request};
    use swarm_kernel::home;
    use swarm_kernel::operator::{self, VERIFICATION_FAILED};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::authority::Authority;
    use swarm_kernel_core::ids::{HandbackId, OperationId, OperatorId, SwarmId};
    use swarm_kernel_core::operator::OperatorStore;
    use swarm_kernel_core::traits::{AuthorityStore, RandomError, RandomSource, WallMs};
    use swarm_kernel_server::OfflineCheck;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::Harness;
    use swarm_kernel_testkit::vectors::authority_harness;

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const PASS: &str = "correct horse battery staple";
    const NOW: u64 = 1_700_000_000_000;

    /// Typed lines in order; records everything shown and how many secrets were read.
    struct Script {
        lines: VecDeque<Vec<u8>>,
        shown: String,
        reads: usize,
    }

    impl Script {
        fn new(lines: &[&str]) -> Self {
            Self {
                lines: lines
                    .iter()
                    .map(|l| format!("{l}\n").into_bytes())
                    .collect(),
                shown: String::new(),
                reads: 0,
            }
        }
    }

    impl Terminal for Script {
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            self.shown.push_str(text);
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            self.reads = self.reads.saturating_add(1);
            let line = self.lines.pop_front().ok_or(TerminalError::Cancelled)?;
            let mut it = line.into_iter();
            read_line(|| Ok(it.next()))
        }
    }

    /// Types the right passphrase after four others have guessed at the same time.
    struct Overtaken {
        dir: PathBuf,
    }

    impl Terminal for Overtaken {
        fn show(&mut self, _text: &str) -> Result<(), TerminalError> {
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            let none = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            let mut store = SqliteStore::open(&self.dir, none).unwrap();
            for _ in 0..4 {
                store
                    .book_attempt(
                        &OP.parse().unwrap(),
                        swarm_kernel_core::operator::Secret::Passphrase,
                        "test",
                        &|| WallMs(NOW),
                    )
                    .unwrap();
            }
            let mut typed = PASS.bytes().chain(*b"\n");
            read_line(|| Ok(typed.next()))
        }
    }

    /// Another command replaces the passphrase of `op`.
    fn new_hash(dir: &std::path::Path, op: OperatorId) {
        let none = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
        let mut store = SqliteStore::open(dir, none).unwrap();
        let event = swarm_kernel_core::traits::AuditEvent {
            kind: "operator.passphrase.changed",
            detail: "test".to_owned(),
        };
        let phc = "another".to_owned();
        let by = swarm_kernel_testkit::harness::approval(&mut store, &op);
        store
            .replace_passphrase(phc, None, 1, &by, event, WallMs(NOW))
            .unwrap();
    }

    struct Seq(std::sync::atomic::AtomicU8);

    impl RandomSource for Seq {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            buf.fill(n);
            Ok(())
        }
    }

    /// A private scratch directory for receipt files, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("sk-dg-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn op() -> OperatorId {
        OP.parse().unwrap()
    }

    fn swarm() -> SwarmId {
        SWARM.parse().unwrap()
    }

    /// A kernel-primary Swarm (mode and policy revision 1, lineage, placement and
    /// driver epoch 0) and one operator with the Swarm in scope and a real passphrase.
    fn harness() -> Harness<SqliteStore> {
        let fixture = json!({
            "policy": {
                "format": 1,
                "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"}],
                "members": [{"member_id": "lead", "role_id": "orchestrator", "provider": "claude"}],
                "concurrency": {"per_provider": {}, "expiry_minutes": 30}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]}}
        });
        let mut h = authority_harness::<SqliteStore>(&fixture).unwrap();
        // The harness stored the operator and its scope; the passphrase here is real.
        let mut t = Script::new(&[PASS, PASS]);
        let random = Seq(std::sync::atomic::AtomicU8::new(1));
        operator::set(h.service.store_mut(), &mut t, &random, &op(), WallMs(NOW)).unwrap();
        h
    }

    fn params(operation_id: &str, mode_revision: u64) -> Value {
        json!({"swarm_id": SWARM, "operation_id": operation_id, "native_mode": "off",
            "expected_mode_revision": mode_revision, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 0})
    }

    fn request_file(params: Value) -> Value {
        json!({"format": 1, "operator": OP, "kind": "operation",
            "method": "swarm.downgrade", "params": params})
    }

    fn request(params: Value) -> Request {
        downgrade::parse_request(request_file(params).to_string().as_bytes()).unwrap()
    }

    fn run(
        h: &mut Harness<SqliteStore>,
        t: &mut Script,
        r: &Request,
        receipt: &Path,
        at: u64,
    ) -> Result<downgrade::Outcome, String> {
        let mut write = |p: &Path, body: &str| home::write_receipt_file(p, body).map(|_| ());
        downgrade::downgrade(&mut h.service, t, r, receipt, &|| WallMs(at), &mut write)
    }

    fn authority(h: &Harness<SqliteStore>) -> Authority {
        h.service
            .store()
            .authority(&swarm())
            .unwrap()
            .unwrap()
            .authority
    }

    fn failures(h: &Harness<SqliteStore>) -> u32 {
        h.service
            .store()
            .attempts(&OP.parse().unwrap())
            .unwrap()
            .unwrap()
            .failures
    }

    fn snapshot(h: &Harness<SqliteStore>) -> String {
        h.service.store().delivery_snapshot().unwrap()
    }

    #[test]
    fn the_right_passphrase_downgrades_nothing_during_the_wait() {
        let mut h = harness();
        let dir = Dir::new("overtaken");
        let receipt = dir.path("receipt.json");
        let r = request(params("op-d", 1));
        let mut t = Overtaken {
            dir: h.service.store().dir().unwrap().to_owned(),
        };
        let mut write = |p: &Path, body: &str| home::write_receipt_file(p, body).map(|_| ());
        let now = || WallMs(NOW);
        let got = downgrade::downgrade(&mut h.service, &mut t, &r, &receipt, &now, &mut write);
        assert_eq!(
            got.err().unwrap(),
            "backoff: try again in 2 s; other attempts at this operator were counted while the secret was typed (see swarm-kernel operator passphrase status)"
        );
        assert_eq!((failures(&h), authority(&h)), (4, Authority::Kernel));
        assert!(!receipt.exists());
    }

    /// The operator gets a new passphrase after the old one was typed: that one gives nothing.
    #[test]
    fn a_passphrase_that_was_changed_meanwhile_downgrades_nothing() {
        let mut h = harness();
        let dir = Dir::new("changed");
        let receipt = dir.path("receipt.json");
        let r = request(params("op-d", 1));
        let home = h.service.store().dir().unwrap().to_owned();
        h.faults.hook(swarm_kernel_store::points::SWITCH, move || {
            new_hash(&home, OP.parse().unwrap());
        });
        let mut t = Script::new(&[PASS]);
        let mut write = |p: &Path, body: &str| home::write_receipt_file(p, body).map(|_| ());
        let now = || WallMs(NOW);
        let got = downgrade::downgrade(&mut h.service, &mut t, &r, &receipt, &now, &mut write);
        assert!(got.err().unwrap().contains("changed meanwhile"));
        assert_eq!(authority(&h), Authority::Kernel);
        assert!(!receipt.exists());
    }

    /// A wrong passphrase is counted and audited with the command `swarm downgrade`,
    /// and nothing else changes; past the free attempts the next one waits out the
    /// backoff.
    #[test]
    fn a_wrong_passphrase_commits_nothing() {
        let mut h = harness();
        let dir = Dir::new("wrong");
        let receipt = dir.path("receipt.json");
        let r = request(params("op-d", 1));
        let mut t = Script::new(&["not the passphrase"]);
        let err = run(&mut h, &mut t, &r, &receipt, NOW).unwrap_err();
        assert_eq!(err, VERIFICATION_FAILED);
        assert_eq!(t.reads, 1);
        assert!(t.shown.contains("Downgrade this Swarm offline"));
        assert!(t.shown.contains("op-d"));
        assert_eq!(failures(&h), 1);
        assert!(snapshot(&h).contains("command swarm downgrade"));
        assert_eq!(authority(&h), Authority::Kernel);
        assert!(!receipt.exists());
        // The first three failures are free; after the fourth the next attempt
        // waits, and the backoff is checked before any passphrase is read.
        for n in 2..=4u32 {
            let mut t = Script::new(&["not the passphrase"]);
            let err = run(&mut h, &mut t, &r, &receipt, NOW).unwrap_err();
            assert_eq!(err, VERIFICATION_FAILED);
            assert_eq!(failures(&h), n);
        }
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, &r, &receipt, NOW).unwrap_err();
        assert!(err.starts_with("backoff"), "{err}");
        assert_eq!(t.reads, 0);
        assert_eq!(authority(&h), Authority::Kernel);
    }

    /// The right passphrase commits the downgrade, resets the failure count and writes
    /// an owner-only receipt naming the record; a re-run of the same request reads no
    /// passphrase, prints the same record and leaves the receipt as is.
    #[test]
    fn a_downgrade_commits_writes_the_receipt_and_replays() {
        use std::os::unix::fs::PermissionsExt;
        let mut h = harness();
        let dir = Dir::new("ok");
        let receipt = dir.path("receipt.json");
        let r = request(params("op-d", 1));
        let mut t = Script::new(&["not the passphrase"]);
        run(&mut h, &mut t, &r, &receipt, NOW).unwrap_err();
        assert_eq!(failures(&h), 1);

        let later = NOW.saturating_add(3_600_000);
        let mut t = Script::new(&[PASS]);
        let out = run(&mut h, &mut t, &r, &receipt, later).unwrap();
        assert_eq!(t.reads, 1);
        assert_eq!(out.note, None);
        assert_eq!(failures(&h), 0);
        assert_eq!(authority(&h), Authority::Native);
        let record = serde_json::to_value(&out.record).unwrap();
        assert_eq!(record["format"], json!(1));
        assert_eq!(record["consumed"], Value::Null);
        assert_eq!(record["handback"]["header"]["offline"], json!(true));
        assert_eq!(record["handback"]["header"]["operation_id"], json!("op-d"));
        assert_eq!(record["handback"]["header"]["last_origin_seq"], json!(0));
        let id = record["handback"]["header"]["handback_id"].clone();

        let meta = std::fs::symlink_metadata(&receipt).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let body: Value =
            serde_json::from_str(&std::fs::read_to_string(&receipt).unwrap()).unwrap();
        assert_eq!(
            body,
            json!({"format": 1, "receipt_id": id, "swarm_id": SWARM, "operation_id": "op-d",
                "handback_digest": record["handback_digest"]})
        );

        let before = std::fs::read(&receipt).unwrap();
        let mut t = Script::new(&[]);
        let again = run(&mut h, &mut t, &r, &receipt, later).unwrap();
        assert_eq!(t.reads, 0);
        assert_eq!(t.shown, "");
        assert_eq!(again.record, out.record);
        assert!(again.note.unwrap().contains("left as is"));
        assert_eq!(std::fs::read(&receipt).unwrap(), before);
    }

    /// A failed receipt write after the commit is an error naming the receipt ID; the
    /// downgrade stands, and a re-run writes the missing receipt without a passphrase.
    #[test]
    fn a_failed_receipt_write_is_recovered_by_a_re_run() {
        let mut h = harness();
        let dir = Dir::new("recover");
        let receipt = dir.path("receipt.json");
        let r = request(params("op-d", 1));
        let mut t = Script::new(&[PASS]);
        let mut fail =
            |_: &Path, _: &str| Err::<(), String>("cannot create the receipt file".into());
        let err = downgrade::downgrade(
            &mut h.service,
            &mut t,
            &r,
            &receipt,
            &|| WallMs(NOW),
            &mut fail,
        )
        .unwrap_err();
        assert!(
            err.contains("the downgrade is committed (receipt ID hbk_"),
            "{err}"
        );
        assert!(
            err.contains("swarm receipt show --receipt-id hbk_"),
            "{err}"
        );
        assert_eq!(authority(&h), Authority::Native);
        assert!(!receipt.exists());

        let mut t = Script::new(&[]);
        let out = run(&mut h, &mut t, &r, &receipt, NOW).unwrap();
        assert_eq!(t.reads, 0);
        assert_eq!(
            out.note.as_deref(),
            Some("already committed: printed the stored record")
        );
        let body: Value =
            serde_json::from_str(&std::fs::read_to_string(&receipt).unwrap()).unwrap();
        assert_eq!(
            body["receipt_id"],
            serde_json::to_value(&out.record).unwrap()["handback"]["header"]["handback_id"]
        );
    }

    /// A stale compare-and-set, an already-native Swarm and a reused operation ID with
    /// other params are refused before the summary and the passphrase: nothing is
    /// shown, read, counted or written.
    #[test]
    fn refusals_come_before_the_passphrase() {
        let mut h = harness();
        let dir = Dir::new("refuse");
        let receipt = dir.path("receipt.json");
        let before = snapshot(&h);
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, &request(params("op-s", 2)), &receipt, NOW).unwrap_err();
        assert_eq!(err, "conflict: revision_mismatch");
        assert_eq!((t.reads, t.shown.as_str()), (0, ""));
        assert_eq!(failures(&h), 0);
        assert_eq!(snapshot(&h), before);

        let mut t = Script::new(&[PASS]);
        run(&mut h, &mut t, &request(params("op-d", 1)), &receipt, NOW).unwrap();
        std::fs::remove_file(&receipt).unwrap();
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, &request(params("op-e", 2)), &receipt, NOW).unwrap_err();
        assert_eq!(err, "conflict: already_in_mode");
        assert_eq!(t.reads, 0);
        let mut other = params("op-d", 1);
        other["native_mode"] = json!("shadow");
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, &request(other), &receipt, NOW).unwrap_err();
        assert_eq!(err, "conflict: operation_conflict");
        assert_eq!(t.reads, 0);
        assert_eq!(failures(&h), 0);
        assert!(!receipt.exists());
    }

    /// `swarm receipt show` prints the stored record; `swarm receipt consume` marks it
    /// consumed once by `local:cli`, and a replay with the same consumer operation ID
    /// prints the same record without a second audit row.
    #[test]
    fn receipt_show_and_consume() {
        let mut h = harness();
        let dir = Dir::new("consume");
        let receipt = dir.path("receipt.json");
        let r = request(params("op-d", 1));
        let mut t = Script::new(&[PASS]);
        let out = run(&mut h, &mut t, &r, &receipt, NOW).unwrap();
        let id: HandbackId = out.record.handback.header.handback_id.0;
        assert_eq!(h.service.handback_record(&id).unwrap(), out.record);

        let consume = |h: &mut Harness<SqliteStore>, op: &str, consumer: &str| {
            h.service.handback_consume_local(
                &id,
                &swarm(),
                &op.parse::<OperationId>().unwrap(),
                &out.record.handback_digest,
                &consumer.parse::<OperationId>().unwrap(),
            )
        };
        let err = consume(&mut h, "op-other", "c-1").unwrap_err();
        assert_eq!(downgrade::kernel_err(&err), "conflict: operation_conflict");
        let done = consume(&mut h, "op-d", "c-1").unwrap();
        let consumed = serde_json::to_value(&done.consumed).unwrap();
        assert_eq!(consumed["consumer_operation_id"], json!("c-1"));
        assert!(snapshot(&h).contains("by local:cli consumer_operation_id c-1"));
        let rows = h
            .service
            .store()
            .audit_rows()
            .unwrap()
            .iter()
            .filter(|row| row.3 == "swarm.handback.consumed")
            .count();
        assert_eq!(rows, 1);
        assert_eq!(consume(&mut h, "op-d", "c-1").unwrap(), done);
        let err = consume(&mut h, "op-d", "c-2").unwrap_err();
        assert_eq!(downgrade::kernel_err(&err), "conflict: already_consumed");
        let rows_after = h
            .service
            .store()
            .audit_rows()
            .unwrap()
            .iter()
            .filter(|row| row.3 == "swarm.handback.consumed")
            .count();
        assert_eq!(rows_after, 1);
        assert_eq!(h.service.handback_record(&id).unwrap(), done);
    }

    /// The check alone (no passphrase) proceeds for a valid request and replays a
    /// committed one.
    #[test]
    fn the_check_tells_a_new_request_from_a_re_run() {
        let mut h = harness();
        let r = request(params("op-d", 1));
        assert!(matches!(
            h.service.offline_check(&r.offline).unwrap(),
            OfflineCheck::Proceed { .. }
        ));
        let dir = Dir::new("check");
        let mut t = Script::new(&[PASS]);
        run(&mut h, &mut t, &r, &dir.path("receipt.json"), NOW).unwrap();
        assert!(matches!(
            h.service.offline_check(&r.offline).unwrap(),
            OfflineCheck::Replay(_)
        ));
    }

    /// Request file and `--receipt` validation.
    #[test]
    fn request_files_are_strict() {
        let good = request_file(params("op-d", 1));
        let parse = |v: &Value| downgrade::parse_request(v.to_string().as_bytes());
        assert!(parse(&good).is_ok());
        for (key, value) in [
            ("format", json!(2)),
            ("kind", json!("grant")),
            ("method", json!("paseo.swarm.mode.commit")),
            ("operator", json!("drv_0123456789ABCDEFGHJKMNPQRS")),
            ("extra", json!(1)),
            ("receipt", json!(7)),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(parse(&bad).is_err(), "{key}");
        }
        let mut unknown = good.clone();
        unknown["params"]["note"] = json!("x");
        assert!(parse(&unknown).is_err());
        let mut missing = good.clone();
        missing["params"]
            .as_object_mut()
            .unwrap()
            .remove("expected_driver_epoch");
        assert!(parse(&missing).is_err());
        assert!(downgrade::parse_request(b"{\"format\":1,\"format\":1}").is_err());

        let r = parse(&good).unwrap();
        let abs = Path::new("/tmp/sk-receipt.json");
        assert_eq!(downgrade::receipt_path(abs, &r).unwrap(), abs);
        assert!(downgrade::receipt_path(Path::new("receipt.json"), &r).is_err());
        let mut with = good.clone();
        with["receipt"] = json!("/tmp/sk-receipt.json");
        let r = parse(&with).unwrap();
        assert!(downgrade::receipt_path(abs, &r).is_ok());
        assert!(downgrade::receipt_path(Path::new("/tmp/other.json"), &r).is_err());
    }

    /// `operator approve` never approves a downgrade with a grant (Lead ruling #1504
    /// item 1): its request parser refuses the method.
    #[test]
    fn operator_approve_refuses_a_downgrade_request() {
        let file = request_file(params("op-d", 1));
        let err = operator::parse_request(file.to_string().as_bytes()).unwrap_err();
        assert!(err.contains("swarm-kernel swarm downgrade"), "{err}");
    }
}
