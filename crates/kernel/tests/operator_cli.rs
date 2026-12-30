//! `swarm-kernel operator …` command logic (SPEC §12.4) against a real SQLite store,
//! with a scripted terminal in place of `/dev/tty`.

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use serde_json::{Value, json};
    use swarm_kernel::operator::{self, Kernel, VERIFICATION_FAILED};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId, OperatorId};
    use swarm_kernel_core::operator::{GrantId, OperatorStore};
    use swarm_kernel_core::traits::{
        AuditEvent, NoFaults, PrincipalRef, PrincipalStore, RandomError, RandomSource, WallMs,
    };
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::compared_events::has_its_form;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const PASS: &str = "correct horse battery staple";
    const NOW: u64 = 1_700_000_000_000;

    /// Typed lines in order; records everything shown and how many secrets were read.
    struct Script {
        lines: VecDeque<Vec<u8>>,
        shown: String,
        reads: usize,
        columns: Option<u16>,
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
                columns: None,
            }
        }

        /// The recovery code shown by the last `set`/`recover`.
        fn recovery_code(&self) -> String {
            self.shown
                .lines()
                .rfind(|l| l.trim().len() == 39 && l.trim().matches('-').count() == 7)
                .unwrap()
                .trim()
                .to_owned()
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

        fn columns(&self) -> Option<u16> {
            self.columns
        }
    }

    struct Seq(std::sync::atomic::AtomicU8);

    impl RandomSource for Seq {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            buf.fill(n);
            Ok(())
        }
    }

    fn random() -> Seq {
        Seq(std::sync::atomic::AtomicU8::new(1))
    }

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn store(tag: &str) -> (SqliteStore, Home) {
        let dir = std::env::temp_dir().join(format!("sk-op-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut s = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        s.create_principal(PrincipalRef::Operator(op()), None, [7; 32], WallMs(NOW))
            .unwrap();
        (s, Home(dir))
    }

    fn op() -> OperatorId {
        OP.parse().unwrap()
    }

    fn kernel() -> Kernel {
        Kernel {
            node: NodeId::from_u128(5),
            instance: KernelInstanceId::from_u128(6),
        }
    }

    fn request(params: Value) -> operator::Request {
        let file = json!({"format": 1, "operator": OP, "kind": "operation",
        "method": "policy.commit", "params": params});
        operator::parse_request(file.to_string().as_bytes()).unwrap()
    }

    fn commit_params() -> Value {
        json!({"swarm_id": SWARM, "expected_revision": 1,
        "digest": format!("sha256:{}", "a".repeat(64)),
        "policy": {"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}],
            "members": [{"member_id": "lead", "role_id": "orchestrator", "pool": "claude"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}},
        "operation_id": "pc-1"})
    }

    fn set(s: &mut SqliteStore) -> String {
        let mut t = Script::new(&[PASS, PASS]);
        let out = operator::set(s, &mut t, &random(), &op(), WallMs(NOW)).unwrap();
        assert_eq!(out, json!({"principal_id": OP, "passphrase_set": true}));
        t.recovery_code()
    }

    /// What the human was shown; `approval_facts.rs` tests what goes into it.
    fn shown() -> operator::Approval {
        operator::Approval {
            text: "Approve this kernel request?\n".into(),
            facts_digest: Some([7; 32]),
        }
    }

    fn approve(
        s: &mut SqliteStore,
        t: &mut Script,
        r: &operator::Request,
        at: u64,
        receipts: &mut Vec<String>,
    ) -> Result<Value, String> {
        operator::approve(
            s,
            t,
            &random(),
            r,
            &shown(),
            Some(Path::new("/receipt")),
            300_000,
            kernel(),
            &|| WallMs(at),
            &mut |_, body| {
                receipts.push(body.to_owned());
                Ok(())
            },
        )
    }

    #[test]
    fn set_stores_hashes_only_and_shows_the_recovery_code_on_the_terminal_once() {
        let (mut s, _h) = store("set");
        let code = set(&mut s);
        let r = s.passphrase(&op()).unwrap().unwrap();
        assert!(r.phc.starts_with("$argon2id$v=19$m=131072,t=3,p=1$"));
        assert!(!r.phc.contains(PASS) && !r.recovery_phc.contains(&code));
        // A second set is refused; so are mismatched and short passphrases.
        let mut t = Script::new(&[PASS, PASS]);
        assert!(operator::set(&mut s, &mut t, &random(), &op(), WallMs(NOW)).is_err());
        let (mut s2, _h2) = store("set2");
        for lines in [&[PASS, "something else entirely"][..], &["short", "short"]] {
            let mut t = Script::new(lines);
            assert!(operator::set(&mut s2, &mut t, &random(), &op(), WallMs(NOW)).is_err());
        }
        assert!(!s2.has_passphrase(&op()).unwrap());
        let st = operator::status(&s, &op(), WallMs(NOW)).unwrap();
        assert_eq!(
            st,
            json!({"principal_id": OP, "passphrase_set": true, "failures": 0,
                "set_at_ms": NOW, "changed_at_ms": NOW})
        );
    }

    #[test]
    fn approve_issues_one_grant_bound_to_the_request_and_writes_the_receipt() {
        let (mut s, _h) = store("approve");
        set(&mut s);
        let r = request(commit_params());
        let mut t = Script::new(&[PASS]);
        let mut receipts = Vec::new();
        let out = approve(&mut s, &mut t, &r, NOW, &mut receipts).unwrap();
        let gid = out["grant_id"].as_str().unwrap().to_owned();
        assert_eq!(out["expires_at_ms"], json!(NOW + 300_000));
        assert!(t.shown.contains(&shown().text), "{}", t.shown);
        let grants = s.operation_grants(&op(), &r.digest).unwrap();
        assert_eq!(grants.len(), 1);
        let g = &grants[0];
        assert_eq!(g.grant_id.to_string(), gid);
        assert_eq!(g.facts_digest, shown().facts_digest);
        assert_eq!((g.node, g.instance), (kernel().node, kernel().instance));
        assert_eq!(g.swarm, Some(SWARM.parse().unwrap()));
        assert_eq!(g.operation_id.as_ref().map(|o| o.as_str()), Some("pc-1"));
        let receipt: Value = serde_json::from_str(&receipts[0]).unwrap();
        assert_eq!(receipt["operationId"], json!("pc-1"));
        assert_eq!(receipt["grantId"], json!(gid));
        assert!(receipt["digest"].as_str().unwrap().starts_with("sha256:"));
    }

    /// Nobody types a passphrase under a text that the terminal cannot show row by row.
    #[test]
    fn a_narrow_terminal_is_refused_before_the_passphrase() {
        let (mut s, _h) = store("narrow");
        set(&mut s);
        let r = request(commit_params());
        for (columns, asked) in [(39, 0), (40, 1)] {
            let mut t = Script::new(&[PASS]);
            t.columns = Some(columns);
            let out = approve(&mut s, &mut t, &r, NOW, &mut Vec::new());
            assert_eq!((out.is_ok(), t.reads), (asked == 1, asked), "{out:?}");
            assert_eq!(t.shown.is_empty(), asked == 0);
            let grants = s.operation_grants(&op(), &r.digest).unwrap();
            assert_eq!(grants.len(), asked);
        }
    }

    #[test]
    fn a_receipt_that_cannot_be_written_withdraws_the_grant() {
        let (mut s, _h) = store("receipt");
        set(&mut s);
        let r = request(commit_params());
        let mut t = Script::new(&[PASS]);
        let err = operator::approve(
            &mut s,
            &mut t,
            &random(),
            &r,
            &shown(),
            Some(Path::new("/receipt")),
            300_000,
            kernel(),
            &|| WallMs(NOW),
            &mut |_, _| Err("cannot create the receipt".into()),
        )
        .unwrap_err();
        assert!(err.contains("withdrawn"), "{err}");
        assert!(s.operation_grants(&op(), &r.digest).unwrap().is_empty());
    }

    #[test]
    fn a_failed_receipt_keeps_an_already_used_grant() {
        let (mut s, home) = store("receipt-used");
        set(&mut s);
        let r = request(commit_params());
        let mut t = Script::new(&[PASS]);
        let mut other = SqliteStore::open(&home.0, Arc::new(NoFaults)).unwrap();
        let err = operator::approve(
            &mut s,
            &mut t,
            &random(),
            &r,
            &shown(),
            Some(Path::new("/receipt")),
            300_000,
            kernel(),
            &|| WallMs(NOW),
            &mut |_, body| {
                let receipt: Value = serde_json::from_str(body).unwrap();
                let id = GrantId::parse(receipt["grantId"].as_str().unwrap()).unwrap();
                other
                    .consume_grant(
                        &id,
                        AuditEvent {
                            kind: "operator.grant.consumed",
                            detail: format!("grant_id {id} outcome used"),
                        },
                        WallMs(NOW),
                    )
                    .unwrap();
                Err("cannot create the receipt".into())
            },
        )
        .unwrap_err();
        assert!(err.contains("approval was used already"), "{err}");
        assert!(!err.contains("withdrawn"), "{err}");
        let grants = s.all_grants().unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].consumed_at, Some(WallMs(NOW)));
    }

    /// A long commit takes long to read. The approval lasts from the moment the passphrase is
    /// right, and a wrong one counts from the moment it was typed.
    #[test]
    fn the_time_to_read_is_not_taken_from_the_approval() {
        struct Slow<'a>(Script, &'a std::cell::Cell<u64>);
        impl Terminal for Slow<'_> {
            fn show(&mut self, text: &str) -> Result<(), TerminalError> {
                self.1.set(self.1.get().saturating_add(1_000_000));
                self.0.show(text)
            }
            fn secret(&mut self, prompt: &str) -> Result<Secret, TerminalError> {
                self.1.set(self.1.get().saturating_add(500_000));
                self.0.secret(prompt)
            }
        }
        let (mut s, _home) = store("slow");
        set(&mut s);
        let r = request(commit_params());
        let clock = std::cell::Cell::new(NOW);
        let mut t = Slow(Script::new(&[PASS]), &clock);
        let out = operator::approve(
            &mut s,
            &mut t,
            &random(),
            &r,
            &shown(),
            Some(Path::new("/receipt")),
            1_000,
            kernel(),
            &|| WallMs(clock.get()),
            &mut |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(out["expires_at_ms"], NOW + 1_501_000);
        let grants = s.operation_grants(&op(), &r.digest).unwrap();
        let times: Vec<_> = grants.iter().map(|g| (g.issued_at, g.expires_at)).collect();
        assert_eq!(times, [(WallMs(NOW + 1_500_000), WallMs(NOW + 1_501_000))]);
    }

    #[test]
    fn failures_are_uniform_counted_and_backed_off_without_reading_a_secret() {
        let (mut s, _h) = store("backoff");
        set(&mut s);
        let r = request(commit_params());
        let mut receipts = Vec::new();
        let mut at = NOW;
        for n in 1..=4u32 {
            let mut t = Script::new(&["wrong passphrase!"]);
            let e = approve(&mut s, &mut t, &r, at, &mut receipts).unwrap_err();
            assert_eq!(e, VERIFICATION_FAILED);
            assert_eq!(s.attempts(&op()).unwrap().unwrap().failures, n);
            at += 1;
        }
        // After the 4th failure: 2 s. An attempt before then reads nothing.
        let mut t = Script::new(&[PASS]);
        let e = approve(&mut s, &mut t, &r, at, &mut receipts).unwrap_err();
        assert!(e.starts_with("backoff"), "{e}");
        assert_eq!(t.reads, 0);
        let st = operator::status(&s, &op(), WallMs(at)).unwrap();
        assert_eq!(st["failures"], json!(4));
        assert!(st.get("next_attempt_at_ms").is_some());
        // Once it passes, a success resets the counter.
        let mut t = Script::new(&[PASS]);
        approve(&mut s, &mut t, &r, at + 2_000, &mut receipts).unwrap();
        assert_eq!(s.attempts(&op()).unwrap().unwrap().failures, 0);
    }

    #[test]
    fn an_operator_without_a_passphrase_fails_like_a_wrong_one() {
        let (mut s, _h) = store("missing");
        let r = request(commit_params());
        let mut t = Script::new(&[PASS]);
        let e = approve(&mut s, &mut t, &r, NOW, &mut Vec::new()).unwrap_err();
        assert_eq!(e, VERIFICATION_FAILED);
        // Nothing to guess, so nothing is counted and nobody waits.
        assert_eq!(s.attempts(&op()), Ok(None));
    }

    /// SPEC §8 "Audit": whoever only started a command is `local:cli`; the operator is the
    /// actor once a secret proved it.
    #[test]
    fn an_operator_acts_from_its_verification_on() {
        let (mut s, _h) = store("actor");
        let code = set(&mut s);
        let new = "a completely new passphrase";
        let events = |f: &mut dyn FnMut(&mut SqliteStore)| {
            // Every command is a process of its own.
            let mut s = SqliteStore::open(s.dir().unwrap(), Arc::new(NoFaults)).unwrap();
            let mark = s.audit_mark().unwrap();
            f(&mut s);
            let rows = s.audit_after(mark).unwrap();
            for (kind, _, detail) in &rows {
                assert!(has_its_form(kind, detail), "{kind}: {detail}");
            }
            rows.into_iter().map(|(k, a, _)| (k, a)).collect::<Vec<_>>()
        };
        let event = |kind: &str, actor: &str| (format!("operator.{kind}"), actor.to_owned());
        let attempt = event("passphrase.attempt", "local:cli");
        let wrong = events(&mut |s| {
            let mut t = Script::new(&["not the current one", new, new]);
            operator::change(s, &mut t, &random(), &op(), false, &|| WallMs(NOW)).unwrap_err();
        });
        assert_eq!(
            wrong,
            [attempt.clone(), event("passphrase.failed", "local:cli")]
        );
        let changed = events(&mut |s| {
            let mut t = Script::new(&[PASS, new, new]);
            operator::change(s, &mut t, &random(), &op(), false, &|| WallMs(NOW)).unwrap();
        });
        assert_eq!(changed, [attempt.clone(), event("passphrase.changed", OP)]);
        let granted = events(&mut |s| {
            let mut t = Script::new(&[new]);
            approve(s, &mut t, &request(commit_params()), NOW, &mut Vec::new()).unwrap();
        });
        assert_eq!(granted, [attempt.clone(), event("grant.issued", OP)]);
        let recovered = events(&mut |s| {
            let mut t = Script::new(&[code.as_str(), PASS, PASS]);
            let later = Seq(std::sync::atomic::AtomicU8::new(100));
            operator::recover(s, &mut t, &later, &op(), &|| WallMs(NOW)).unwrap();
        });
        assert_eq!(recovered, [attempt, event("passphrase.recovered", OP)]);
    }

    #[test]
    fn change_needs_the_current_passphrase_and_recover_the_recovery_code() {
        let (mut s, _h) = store("change");
        let code = set(&mut s);
        let new = "a completely new passphrase";
        let mut t = Script::new(&["not the current one", new, new]);
        assert_eq!(
            operator::change(&mut s, &mut t, &random(), &op(), false, &|| WallMs(NOW)).unwrap_err(),
            VERIFICATION_FAILED
        );
        let mut t = Script::new(&[PASS, new, new]);
        operator::change(&mut s, &mut t, &random(), &op(), false, &|| WallMs(NOW)).unwrap();
        // An outstanding grant survives a change but not a recovery.
        let r = request(commit_params());
        let mut t = Script::new(&[new]);
        approve(&mut s, &mut t, &r, NOW, &mut Vec::new()).unwrap();
        let newer = "the passphrase after recovery";
        let typed = code.to_lowercase().replace('-', " ");
        let mut t = Script::new(&[typed.as_str(), newer, newer]);
        let later = Seq(std::sync::atomic::AtomicU8::new(100));
        operator::recover(&mut s, &mut t, &later, &op(), &|| WallMs(NOW)).unwrap();
        assert!(s.operation_grants(&op(), &r.digest).unwrap().is_empty());
        let rotated = t.recovery_code();
        assert_ne!(rotated, code);
        // The old recovery code no longer works.
        let mut t = Script::new(&[code.as_str(), newer, newer]);
        assert_eq!(
            operator::recover(&mut s, &mut t, &random(), &op(), &|| WallMs(NOW)).unwrap_err(),
            VERIFICATION_FAILED
        );
    }

    #[test]
    fn rotating_or_revoking_the_operator_forgets_its_passphrase_and_grants() {
        let (mut s, _h) = store("revoke");
        set(&mut s);
        let r = request(commit_params());
        approve(&mut s, &mut Script::new(&[PASS]), &r, NOW, &mut Vec::new()).unwrap();
        s.rotate_principal(&PrincipalRef::Operator(op()), [8; 32], WallMs(NOW))
            .unwrap();
        assert!(!s.has_passphrase(&op()).unwrap());
        assert!(s.operation_grants(&op(), &r.digest).unwrap().is_empty());
        set(&mut s);
        s.revoke_principal(&PrincipalRef::Operator(op()), WallMs(NOW), &[])
            .unwrap();
        assert!(!s.has_passphrase(&op()).unwrap());
        assert!(operator::status(&s, &op(), WallMs(NOW)).is_err());
    }

    fn damage(home: &Home, sql: &str) {
        let c = rusqlite::Connection::open(home.0.join(swarm_kernel_store::DB_FILE)).unwrap();
        assert_eq!(c.execute(sql, []).unwrap(), 1, "{sql}");
    }

    fn start_notes(home: &Home) -> Vec<String> {
        SqliteStore::open_to_serve(&home.0, Arc::new(NoFaults))
            .unwrap()
            .take_start_notes()
    }

    /// The row of a passphrase that is lost is not "no passphrase", and neither is a row that
    /// its operator does not know of: whoever holds the token could act without an approval,
    /// or set a passphrase of its own. The rotation is the way out, as for a forgotten one.
    #[test]
    fn a_lost_passphrase_is_not_none() {
        for (n, sql) in [
            "DELETE FROM operator_passphrase",
            "UPDATE principals SET has_passphrase = 0",
        ]
        .into_iter()
        .enumerate()
        {
            let (mut s, home) = store(&format!("lost-{n}"));
            set(&mut s);
            assert_eq!(start_notes(&home), Vec::<String>::new());
            // Beside a store that is open, and after a start.
            damage(&home, sql);
            for _ in 0..2 {
                assert!(s.has_passphrase(&op()).is_err(), "{sql}");
                assert!(operator::status(&s, &op(), WallMs(NOW)).is_err(), "{sql}");
                let mut t = Script::new(&[PASS, PASS]);
                assert!(operator::set(&mut s, &mut t, &random(), &op(), WallMs(NOW)).is_err());
                assert_eq!(t.reads, 0, "{sql}");
                let notes = start_notes(&home);
                assert_eq!(notes.len(), 1, "{notes:?}");
                assert!(notes[0].starts_with(OP) && notes[0].contains("principal rotate"));
                s = SqliteStore::open_to_serve(&home.0, Arc::new(NoFaults)).unwrap();
            }
            let new = "a completely new passphrase";
            let mut t = Script::new(&[PASS, new, new]);
            let e = operator::change(&mut s, &mut t, &random(), &op(), false, &|| WallMs(NOW));
            assert_eq!(e.unwrap_err(), VERIFICATION_FAILED);
            s.rotate_principal(&PrincipalRef::Operator(op()), [8; 32], WallMs(NOW))
                .unwrap();
            assert_eq!(s.has_passphrase(&op()), Ok(false));
            set(&mut s);
            assert_eq!(s.has_passphrase(&op()), Ok(true));
            assert_eq!(start_notes(&home), Vec::<String>::new());
        }
    }

    /// The store compares once more in the transaction that sets the passphrase.
    #[test]
    fn no_passphrase_is_set_over_a_lost_one() {
        let (mut s, home) = store("over");
        set(&mut s);
        let old = s.passphrase(&op()).unwrap().unwrap();
        damage(&home, "DELETE FROM operator_passphrase");
        let event = AuditEvent {
            kind: "operator.passphrase.set",
            detail: String::new(),
        };
        assert!(s.set_passphrase(old, 1, event).is_err());
        damage(&home, "UPDATE principals SET has_passphrase = 0");
        assert_eq!(s.has_passphrase(&op()), Ok(false));
    }

    /// A count that cannot be read is no count of 0: nothing is asked for, and only a rotation
    /// and a new passphrase help. Nobody else is affected.
    #[test]
    fn no_passphrase_counts_while_its_count_cannot_be_read() {
        for broken in [
            "failures = 9",
            "failures = 4294967296, booked = 4294967297, last_attempt_at = 1",
            "booked = 1, last_attempt_at = -5",
            "booked = -1",
            "last_attempt_at = 5",
            "booked = 1",
        ] {
            let (mut s, home) = store("attempts");
            set(&mut s);
            let c = rusqlite::Connection::open(home.0.join(swarm_kernel_store::DB_FILE)).unwrap();
            c.execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON; UPDATE operator_passphrase SET {broken}"
            ))
            .unwrap();
            let r = request(commit_params());
            let mut t = Script::new(&[PASS]);
            assert!(
                approve(&mut s, &mut t, &r, NOW, &mut Vec::new()).is_err(),
                "{broken}"
            );
            assert_eq!(t.reads, 0, "{broken}");
            let notes = start_notes(&home);
            assert_eq!(notes.len(), 1, "{broken} {notes:?}");
            assert!(notes[0].contains("passphrase"), "{notes:?}");
            s.rotate_principal(&PrincipalRef::Operator(op()), [8; 32], WallMs(NOW))
                .unwrap();
            set(&mut s);
            approve(&mut s, &mut Script::new(&[PASS]), &r, NOW, &mut Vec::new()).unwrap();
        }
    }

    /// `passphrase status` tells when the passphrase was set and last changed: a
    /// change or a recovery moves only the second, a rotation starts both again.
    #[test]
    fn status_tells_when_the_passphrase_was_set_and_last_changed() {
        let (mut s, _h) = store("times");
        let who = PrincipalRef::Operator(op());
        let times = |s: &SqliteStore| {
            let st = operator::status(s, &op(), WallMs(NOW + 9)).unwrap();
            let text = st.to_string();
            assert!(!text.contains("argon2") && !text.contains('$'), "{text}");
            (st["set_at_ms"].as_u64(), st["changed_at_ms"].as_u64())
        };
        assert_eq!(times(&s), (None, None));
        let code = set(&mut s);
        assert_eq!(times(&s), (Some(NOW), Some(NOW)));
        let new = "a completely new passphrase";
        let mut t = Script::new(&[PASS, new, new]);
        operator::change(&mut s, &mut t, &random(), &op(), false, &|| WallMs(NOW + 1)).unwrap();
        assert_eq!(times(&s), (Some(NOW), Some(NOW + 1)));
        let mut t = Script::new(&[code.as_str(), PASS, PASS]);
        operator::recover(&mut s, &mut t, &random(), &op(), &|| WallMs(NOW + 2)).unwrap();
        assert_eq!(times(&s), (Some(NOW), Some(NOW + 2)));
        // A rotation removes the passphrase; the next `set` carries its own time.
        s.rotate_principal(&who, [8; 32], WallMs(NOW + 3)).unwrap();
        let st = operator::status(&s, &op(), WallMs(NOW + 3)).unwrap();
        assert_eq!(
            st,
            json!({"principal_id": OP, "passphrase_set": false, "failures": 0})
        );
        let mut t = Script::new(&[PASS, PASS]);
        operator::set(&mut s, &mut t, &random(), &op(), WallMs(NOW + 4)).unwrap();
        assert_eq!(times(&s), (Some(NOW + 4), Some(NOW + 4)));
    }

    #[test]
    fn request_files_are_strict() {
        let ok = json!({"format": 1, "operator": OP, "kind": "read", "method": "paseo.shadow.report",
        "params": {"swarm_id": SWARM}, "receipt": "/tmp/r"});
        let r = operator::parse_request(ok.to_string().as_bytes()).unwrap();
        assert_eq!(r.receipt.as_deref(), Some(Path::new("/tmp/r")));
        let bad: Vec<Value> = vec![
            json!({"format": 2, "operator": OP, "kind": "read", "method": "paseo.shadow.report", "params": {"swarm_id": SWARM}}),
            json!({"format": 1, "operator": OP, "kind": "read", "method": "paseo.shadow.report", "params": {"swarm_id": SWARM}, "extra": 1}),
            json!({"format": 1, "operator": OP, "kind": "read", "method": "policy.commit", "params": {"swarm_id": SWARM}}),
            json!({"format": 1, "operator": OP, "kind": "operation", "method": "paseo.shadow.report", "params": {"swarm_id": SWARM}}),
            json!({"format": 1, "operator": OP, "kind": "read", "method": "paseo.shadow.report", "params": {"swarm_id": SWARM, "x": 1}}),
            json!({"format": 1, "operator": OP, "kind": "read", "method": "message.list", "params": {"swarm_id": SWARM}}),
            json!({"format": 1, "operator": OP, "kind": "operation", "method": "policy.commit",
            "params": {"swarm_id": SWARM, "expected_revision": 1}}),
            json!({"format": 1, "operator": "drv_0123456789ABCDEFGHJKMNPQRS", "kind": "read",
            "method": "paseo.shadow.report", "params": {"swarm_id": SWARM}}),
        ];
        for b in bad {
            assert!(
                operator::parse_request(b.to_string().as_bytes()).is_err(),
                "{b}"
            );
        }
        // Remove and Stop All need no grant (SPEC §14.6), so none can be approved.
        for scope in ["remove", "stop_all"] {
            let mut params = json!({"swarm_id": SWARM, "scope": scope, "operation_id": "op-x"});
            if scope == "remove" {
                params["target_member_id"] = json!("kid");
            }
            let stop = json!({"format": 1, "operator": OP, "kind": "operation",
                "method": "member.terminate", "params": params});
            let refused = operator::parse_request(stop.to_string().as_bytes()).unwrap_err();
            assert!(refused.contains("not a gated method"), "{refused}");
        }
        let dup = format!(
            r#"{{"format":1,"format":1,"operator":"{OP}","kind":"read","method":"paseo.shadow.report","params":{{"swarm_id":"{SWARM}"}}}}"#
        );
        assert!(operator::parse_request(dup.as_bytes()).is_err());
    }

    #[test]
    fn ttl_is_one_to_nine_hundred_seconds() {
        assert_eq!(operator::ttl_ms(None), Ok(300_000));
        assert_eq!(operator::ttl_ms(Some("900")), Ok(900_000));
        for bad in ["0", "901", "-1", "x"] {
            assert!(operator::ttl_ms(Some(bad)).is_err());
        }
    }
}

/// Lead #286 item 2, SPEC §15.5 "Gate": the summary of a fixed `swarm.create`
/// request shows the authority the definition grants with every omitted default
/// written out. A definition the kernel would refuse cannot be approved.
#[cfg(test)]
mod create_summary {
    use serde_json::{Value, json};
    use swarm_kernel::operator;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";

    fn shown(r: &operator::Request) -> String {
        let h = authority_harness::<SqliteStore>(&json!({})).unwrap();
        operator::summary_of(&h.service, r).unwrap()
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn file(params: Value) -> Vec<u8> {
        json!({"format": 1, "operator": OP, "kind": "operation", "method": "swarm.create",
            "params": params})
        .to_string()
        .into_bytes()
    }

    fn params() -> Value {
        json!({
            "operation_id": "op-create",
            "registration": {"locator": "loc-1", "team_id": "team-a", "title": "A team",
                "placement": "proj-1"},
            "policy": {
                "format": 2,
                "orchestrator_member_id": "lead",
                "contact_members": ["lead"],
                "roles": [
                    {"role_id": "plain"},
                    {"role_id": "worker", "grants": [
                        {"capability": "team.message", "scope": ["lead", "bob"]},
                        {"capability": "files.read"},
                        {"capability": "acme:tools", "scope": ["grep"]}]},
                    {"role_id": "mute", "grants": []}
                ],
                "members": [
                    {"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "worker", "pool": "fast"},
                    {"member_id": "bob", "role_id": "mute"}
                ],
                "concurrency": {"pools": {"fast": 2}, "expiry_minutes": 30}
            },
            "plan": [
                {"action": "create", "member_id": "alice", "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc"), "binding_kind": "acme.chat",
                    "replay_key": "rk-alice"}
            ]
        })
    }

    #[test]
    fn a_fixed_definition_shows_every_default() {
        let r = operator::parse_request(&file(params())).unwrap();
        let want = [
            "Approve this kernel request?",
            "  operator:       op_0123456789ABCDEFGHJKMNPQRS",
            "  kind:           operation",
            "  method:         swarm.create",
            "  request digest: sha256:943d6d8368cf334c95ba1b6e11a6d81c9c3475476ed11b85510044fa0da012ae",
            "  operation_id:   \"op-create\"",
            "  The new Swarm is kernel from its start and never switches (SPEC §15.5).",
            "  natural key:    locator \"loc-1\" team_id \"team-a\"",
            "  title:          \"A team\"",
            "  placement:      \"proj-1\"",
            "  members:",
            "    \"alice\" role \"worker\" pool \"fast\" grants: \"team.message\" scope [\"bob\",\"lead\"]; \"files.read\" unscoped; \"acme:tools\" scope [\"grep\"]",
            "    \"bob\" role \"mute\" pool (none: uncapped) grants: none",
            "    \"lead\" role \"plain\" pool (none: uncapped) grants: default rules: team.message, shell, web.search, web.fetch, files.read, files.write (unscoped)",
            "  contact_members: \"lead\"",
            "  orchestrator:   \"lead\" (display only)",
            "  pool caps:      \"fast\" 2 (any other pool is uncapped)",
            "  expiry_minutes: 30",
            "  spawn_policy:   (absent: defaults) auto_approve false max_generated_members 6 max_depth 2 allowed_pools [] rate (none) out_of_policy refuse",
            "  plan:           1 entries",
            &format!(
                "    create \"alice\" binding_kind \"acme.chat\" launch_digest {} prompt_digest {} \
                 replay_key \"rk-alice\"",
                digest("bb"),
                digest("cc")
            ),
            "",
        ]
        .join("\n");
        assert_eq!(shown(&r), want);

        // A given spawn_policy is shown with every field.
        let mut given = params();
        given["policy"]["spawn_policy"] = json!({"auto_approve": true,
            "max_generated_members": 3, "max_depth": 1, "allowed_pools": ["fast"],
            "rate": {"window_minutes": 10, "max_spawns": 2}, "out_of_policy": "propose"});
        let shown = shown(&operator::parse_request(&file(given)).unwrap());
        assert!(
            shown.contains(
                "  spawn_policy:   (given) auto_approve true max_generated_members 3 max_depth 1 \
                 allowed_pools [\"fast\"] rate 2 per 10 minutes out_of_policy propose"
            ),
            "{shown}"
        );
    }

    /// A definition the kernel would refuse has no summary and cannot be approved.
    #[test]
    fn a_definition_without_a_summary_cannot_be_approved() {
        let mut format1 = params();
        format1["policy"]["format"] = json!(1);
        let mut reset = params();
        reset["plan"][0]["action"] = json!("reset");
        let mut kindless = params();
        if let Some(e) = kindless["plan"][0].as_object_mut() {
            e.remove("binding_kind");
        }
        let mut generated = params();
        generated["policy"]["members"][2]["parent_member_id"] = json!("lead");
        let mut unknown_role = params();
        unknown_role["policy"]["members"][2]["role_id"] = json!("nobody");
        for (name, p) in [
            ("format 1", format1),
            ("reset", reset),
            ("kindless", kindless),
            ("generated", generated),
            ("unknown role", unknown_role),
        ] {
            assert!(operator::parse_request(&file(p)).is_err(), "{name}");
        }
    }
}
