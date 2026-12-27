//! `swarm-kernel swarm adopt` command logic (SPEC §12.6) against a real SQLite store,
//! with a scripted terminal in place of `/dev/tty` and real passphrases. The store's
//! rules are tested on both backends in the testkit (`adopt.rs`).

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use serde_json::{Value, json};
    use swarm_kernel::adopt;
    use swarm_kernel::operator::{self, VERIFICATION_FAILED};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::authority::{
        Authority, AuthorityRecord, CreatedRegistration, SwarmOrigin,
    };
    use swarm_kernel_core::error::{KernelError, Reason};
    use swarm_kernel_core::ids::{OperatorId, SwarmId};
    use swarm_kernel_core::operator::OperatorStore;
    use swarm_kernel_core::traits::{
        AuthorityStore, PrincipalRef, PrincipalStore, RandomError, RandomSource, WallMs,
    };
    use swarm_kernel_server::auth;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::Harness;
    use swarm_kernel_testkit::vectors::authority_harness;

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    /// Registered the Swarm; revoked in most tests.
    const FIRST: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NEXT: &str = "op_1123456789ABCDEFGHJKMNPQRS";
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
        dir: std::path::PathBuf,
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
                        &next(),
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
            .replace_passphrase(phc, None, 1, by, event, WallMs(NOW))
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

    fn next() -> OperatorId {
        NEXT.parse().unwrap()
    }

    fn swarm() -> SwarmId {
        SWARM.parse().unwrap()
    }

    fn revoke(h: &mut Harness<SqliteStore>, op: &str) {
        let id = PrincipalRef::Operator(op.parse().unwrap());
        auth::revoke_principal(h.service.store_mut(), &id, WallMs(NOW)).unwrap();
    }

    /// A `kernel` Swarm of the live `FIRST`, and `NEXT` with a real passphrase.
    fn harness() -> Harness<SqliteStore> {
        let fixture = json!({
            "policy": {
                "format": 2,
                "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"}],
                "members": [{"member_id": "lead", "role_id": "orchestrator", "pool": "claude"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "first": {"kind": "operator", "id": FIRST, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "next": {"kind": "operator", "id": NEXT, "scopes": [], "capabilities": ["ext.paseo"]}}
        });
        let mut h = authority_harness::<SqliteStore>(&fixture).unwrap();
        let mut t = Script::new(&[PASS, PASS]);
        let random = Seq(std::sync::atomic::AtomicU8::new(1));
        let store = h.service.store_mut();
        store.seed_given(&swarm(), FIRST.parse().unwrap()).unwrap();
        operator::set(store, &mut t, &random, &next(), WallMs(NOW)).unwrap();
        h
    }

    fn run(h: &mut Harness<SqliteStore>, t: &mut Script, at: u64) -> Result<Value, String> {
        adopt::adopt(&mut h.service, t, next(), &swarm(), &|| WallMs(at))
            .map(|record| serde_json::to_value(record).unwrap())
    }

    fn has_swarm(h: &Harness<SqliteStore>) -> bool {
        h.service
            .store()
            .principal(&PrincipalRef::Operator(next()))
            .unwrap()
            .unwrap()
            .scopes
            .contains(&swarm())
    }

    fn failures(h: &Harness<SqliteStore>) -> u32 {
        h.service
            .store()
            .attempts(&next())
            .unwrap()
            .unwrap()
            .failures
    }

    /// The human sees what is compared and who had the Swarm, types the passphrase, and
    /// the failure count resets. The next run asks for nothing.
    #[test]
    fn the_right_passphrase_adopts_once() {
        let mut h = harness();
        revoke(&mut h, FIRST);
        let mut t = Script::new(&["not the passphrase"]);
        assert_eq!(run(&mut h, &mut t, NOW).unwrap_err(), VERIFICATION_FAILED);
        assert_eq!((failures(&h), has_swarm(&h)), (1, false));
        let audit = h.service.store().delivery_snapshot().unwrap();
        assert!(audit.contains("command swarm adopt"));
        assert!(!audit.contains("swarm.adopted"));

        let mut t = Script::new(&[PASS]);
        let record = run(&mut h, &mut t, NOW).unwrap();
        assert_eq!(record["adopted"], json!(true));
        assert_eq!((t.reads, failures(&h), has_swarm(&h)), (1, 0, true));
        for line in [
            SWARM,
            NEXT,
            "\"fixture-team\"",
            &format!("earlier operator:      {FIRST} (revoked)"),
            "authority:             kernel",
            "mode_revision:         1",
            "policy_revision:       1",
            "driver_epoch:          0",
            "open transition:       none",
        ] {
            assert!(t.shown.contains(line), "{line}: {}", t.shown);
        }
        assert!(!t.shown.contains(PASS));

        let mut t = Script::new(&[]);
        let again = run(&mut h, &mut t, NOW).unwrap();
        assert_eq!(again["adopted"], json!(false));
        assert_eq!((t.reads, t.shown.as_str()), (0, ""));
    }

    /// Past the free attempts the next one waits, and the backoff comes before the
    /// passphrase is read. It is the same counter as every other command's.
    #[test]
    fn wrong_passphrases_run_into_the_backoff() {
        let mut h = harness();
        revoke(&mut h, FIRST);
        for n in 1..=4u32 {
            let mut t = Script::new(&["not the passphrase"]);
            assert_eq!(run(&mut h, &mut t, NOW).unwrap_err(), VERIFICATION_FAILED);
            assert_eq!(failures(&h), n);
        }
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, NOW).unwrap_err();
        assert!(err.starts_with("backoff"), "{err}");
        assert_eq!((t.reads, has_swarm(&h)), (0, false));
        run(&mut h, &mut t, NOW.saturating_add(3_600_000)).unwrap();
        assert!(has_swarm(&h));
    }

    #[test]
    fn the_right_passphrase_adopts_nothing_during_the_wait() {
        let mut h = harness();
        revoke(&mut h, FIRST);
        let dir = h.service.store().dir().unwrap().to_owned();
        let mut t = Overtaken { dir };
        let got = adopt::adopt(&mut h.service, &mut t, next(), &swarm(), &|| WallMs(NOW));
        assert_eq!(
            got.unwrap_err(),
            "backoff: try again in 2 s; other attempts at this operator were counted while the secret was typed (see swarm-kernel operator passphrase status)"
        );
        assert_eq!((failures(&h), has_swarm(&h)), (4, false));
    }

    /// The adopter gets a new passphrase after the old one was typed: that one gives nothing.
    #[test]
    fn a_passphrase_that_was_changed_meanwhile_adopts_nothing() {
        let mut h = harness();
        revoke(&mut h, FIRST);
        let dir = h.service.store().dir().unwrap().to_owned();
        h.faults.hook(swarm_kernel_store::points::SWITCH, move || {
            new_hash(&dir, next())
        });
        let mut t = Script::new(&[PASS]);
        let got = adopt::adopt(&mut h.service, &mut t, next(), &swarm(), &|| WallMs(NOW));
        assert!(got.unwrap_err().contains("changed meanwhile"));
        assert!(!has_swarm(&h));
    }

    /// A refusal comes before the summary and the passphrase; a cancelled prompt and an
    /// operator without a passphrase adopt nothing.
    #[test]
    fn refusals_cost_no_attempt() {
        let mut h = harness();
        let before = h.service.store().delivery_snapshot().unwrap();
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, NOW).unwrap_err();
        assert_eq!(err, "conflict: operator_live");
        assert_eq!((t.reads, t.shown.as_str(), failures(&h)), (0, "", 0));
        assert_eq!(h.service.store().delivery_snapshot().unwrap(), before);

        revoke(&mut h, FIRST);
        let mut t = Script::new(&[]);
        assert!(run(&mut h, &mut t, NOW).is_err());
        assert_eq!((failures(&h), has_swarm(&h)), (0, false));

        // Rotation deletes the passphrase.
        let id = PrincipalRef::Operator(next());
        let random = Seq(std::sync::atomic::AtomicU8::new(9));
        auth::rotate_principal(h.service.store_mut(), &random, &id, WallMs(NOW)).unwrap();
        let mut t = Script::new(&[PASS]);
        assert_eq!(run(&mut h, &mut t, NOW).unwrap_err(), VERIFICATION_FAILED);
        assert!(!has_swarm(&h));

        revoke(&mut h, NEXT);
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, NOW).unwrap_err();
        assert!(err.starts_with("forbidden"), "{err}");
        assert_eq!(t.reads, 0);
    }

    /// The text says "(revoked)" only of an operator that is: when the grant of a live one is
    /// lost, nobody else is asked for a passphrase, and that operator reads what happened.
    #[test]
    fn a_live_operator_is_never_called_revoked() {
        let lose = |h: &Harness<SqliteStore>, op: &str| {
            let dir = h.service.store().dir().unwrap();
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
            let lost = db.execute("DELETE FROM grants WHERE principal = ?1", [op]);
            assert_eq!(lost, Ok(1));
        };
        let mut h = harness();
        lose(&h, FIRST);
        let mut t = Script::new(&[PASS]);
        let err = run(&mut h, &mut t, NOW).unwrap_err();
        assert!(err.starts_with("corrupt_store"), "{err}");
        assert_eq!((t.reads, t.shown.as_str(), failures(&h)), (0, "", 0));
        assert!(!has_swarm(&h));

        let mut h = harness();
        revoke(&mut h, FIRST);
        run(&mut h, &mut Script::new(&[PASS]), NOW).unwrap();
        lose(&h, NEXT);
        let mut t = Script::new(&[PASS]);
        let record = run(&mut h, &mut t, NOW).unwrap();
        assert_eq!(record["previous_operator"], json!(NEXT));
        let line = "earlier operator:      the same operator, which has lost its grant\n";
        assert!(t.shown.contains(line), "{}", t.shown);
        assert!(!t.shown.contains("revoked"), "{}", t.shown);
        assert!(has_swarm(&h));
    }

    /// `operator approve` issues no grant for an adoption.
    #[test]
    fn operator_approve_refuses_an_adoption() {
        let file = json!({"format": 1, "operator": NEXT, "kind": "operation",
            "method": "swarm.adopt",
            "params": {"swarm_id": SWARM, "operation_id": "op-a"}});
        assert!(operator::parse_request(file.to_string().as_bytes()).is_err());
    }

    /// LEAD #325, SPEC §15.12, §15.14 item 13 `created-adopt-no-switch`: adoption
    /// of a created Swarm grants ownership only. Its kernel authority, origin and
    /// mode_revision stay as they were, the extension methods and the offline
    /// downgrade remain refused, and core recovery reads still work.
    #[test]
    fn a_created_swarm_adopts_without_enabling_a_switch() {
        let mut h = harness();
        revoke(&mut h, FIRST);
        let record = h.service.store().authority(&swarm()).unwrap().unwrap();
        let created = AuthorityRecord::created(
            record.swarm,
            record.registered_at,
            CreatedRegistration::default(),
        );
        h.service.store_mut().seed_authority(&created).unwrap();

        let mut t = Script::new(&[PASS]);
        let out = run(&mut h, &mut t, NOW).unwrap();
        assert_eq!(out["adopted"], json!(true));
        assert_eq!(out["authority"], json!("kernel"));
        assert_eq!(out["mode_revision"], json!(0));
        assert!(t.shown.contains("authority:             kernel"));
        assert!(t.shown.contains("mode_revision:         0"));

        let after = h.service.store().authority(&swarm()).unwrap().unwrap();
        assert_eq!(after.authority, Authority::Kernel);
        assert_eq!(after.ext.mode_revision, 0);
        assert_eq!(
            after.origin,
            SwarmOrigin::Created(CreatedRegistration::default())
        );

        let c = h.caller("next").unwrap();
        let mode = h.call(&c, "paseo.swarm.mode.get", &json!({"swarm_id": SWARM}));
        let body: Value = serde_json::from_slice(&mode.raw).unwrap();
        assert_eq!(body["error"]["code"], json!("conflict"), "{body}");
        assert_eq!(
            body["error"]["data"]["reason"],
            json!("not_extension_swarm"),
            "{body}"
        );
        let offline = h
            .service
            .offline_view(&swarm(), &"op-d".parse().unwrap())
            .unwrap_err();
        assert!(
            matches!(offline, KernelError::Refused(Reason::NotExtensionSwarm)),
            "{offline:?}"
        );
        let policy = h.call(&c, "policy.get", &json!({"swarm_id": SWARM}));
        assert!(policy.ok().is_some(), "{policy:?}");
    }
}
