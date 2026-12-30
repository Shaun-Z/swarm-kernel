//! Wrong passphrases at the same time count as if they came in a row, and none is free
//! (SPEC §12.4 "Backoff").

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::cell::Cell;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    use serde_json::json;
    use swarm_kernel::operator::{self, Kernel, Secret as Which, VERIFICATION_FAILED};
    use swarm_kernel::os::OsRandom;
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId, OperatorId, SwarmId};
    use swarm_kernel_core::operator::{
        Acceptance, Attempts, Booking, Grant, GrantId, GrantKind, OperatorStore, PassphraseRecord,
        SeenSession, StoredHash, Verified,
    };
    use swarm_kernel_core::traits::{
        AuditEvent, NoFaults, PrincipalRef, PrincipalStore, StoreError, WallMs,
    };
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::Failpoints;
    use swarm_kernel_testkit::harness::approval;
    use swarm_kernel_testkit::store::MemoryStore;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const PASS: &str = "correct horse battery staple";
    const WRONG: &str = "not the passphrase";
    const CHANGED: &str = "conflict: the passphrase was changed meanwhile; nothing was done";
    const NOW: u64 = 1_700_000_000_000;

    fn op() -> OperatorId {
        OP.parse().unwrap()
    }

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        fn empty(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("sk-pc-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }

        fn store(&self) -> SqliteStore {
            SqliteStore::open(&self.0, Arc::new(NoFaults)).unwrap()
        }

        /// An operator with the passphrase [`PASS`], and its recovery code.
        fn with_passphrase(tag: &str) -> (Self, String) {
            let home = Self::empty(tag);
            let mut s = home.store();
            let who = PrincipalRef::Operator(op());
            s.create_principal(who, None, [7; 32], WallMs(NOW)).unwrap();
            let mut t = Human::new(PASS);
            operator::set(&mut s, &mut t, &OsRandom, &op(), WallMs(NOW)).unwrap();
            let code = |l: &&str| l.trim().len() == 39 && l.trim().matches('-').count() == 7;
            let code = t.saw.lines().find(code).unwrap().trim().to_owned();
            (home, code)
        }

        fn failures_in_the_audit(&self) -> usize {
            self.audited("operator.passphrase.failed")
        }

        fn audited(&self, kind: &str) -> usize {
            let db = rusqlite::Connection::open(self.0.join("ledger.sqlite3")).unwrap();
            let sql = "SELECT count(*) FROM audit WHERE kind = ?1";
            let n: i64 = db.query_row(sql, [kind], |r| r.get(0)).unwrap();
            usize::try_from(n).unwrap()
        }
    }

    /// Types `typed` at every prompt, the first time after `meanwhile` has run.
    struct Human<'a> {
        saw: String,
        typed: String,
        meanwhile: Option<Box<dyn FnOnce() + 'a>>,
    }

    impl<'a> Human<'a> {
        fn new(typed: &str) -> Self {
            Self {
                saw: String::new(),
                typed: typed.to_owned(),
                meanwhile: None,
            }
        }

        fn after(typed: &str, meanwhile: impl FnOnce() + 'a) -> Self {
            Self {
                meanwhile: Some(Box::new(meanwhile)),
                ..Self::new(typed)
            }
        }
    }

    impl Terminal for Human<'_> {
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            self.saw.push_str(text);
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            if let Some(f) = self.meanwhile.take() {
                f();
            }
            let mut typed = self.typed.bytes().chain(*b"\n");
            read_line(|| Ok(typed.next()))
        }
    }

    /// Types one line after the other.
    struct Keys<'a> {
        lines: Vec<String>,
        read: usize,
        before_the_second: Option<Box<dyn FnOnce() + 'a>>,
    }

    impl Keys<'_> {
        fn new(lines: &[&str]) -> Self {
            Self {
                lines: lines.iter().map(|l| (*l).to_owned()).collect(),
                read: 0,
                before_the_second: None,
            }
        }
    }

    impl Terminal for Keys<'_> {
        fn show(&mut self, _text: &str) -> Result<(), TerminalError> {
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            if self.read == 1
                && let Some(f) = self.before_the_second.take()
            {
                f();
            }
            let mut typed = self.lines[self.read].bytes().chain(*b"\n");
            self.read = self.read.saturating_add(1);
            read_line(|| Ok(typed.next()))
        }
    }

    /// `n` prompts that are all open before the first of them gets its wrong guess. The
    /// answers, in the order of the guesses.
    fn at_once(home: &Home, n: usize, which: Which) -> Vec<Result<(), String>> {
        fn open(home: &Home, n: usize, which: Which, out: &std::cell::RefCell<Vec<Answer>>) {
            if n == 0 {
                return;
            }
            let mut t = Human::after(WRONG, || open(home, n.saturating_sub(1), which, out));
            let mut s = home.store();
            let got = operator::verify(&mut s, &mut t, &op(), which, "test", &|| WallMs(NOW));
            let got = got.map(drop);
            drop(t);
            out.borrow_mut().push(got);
        }
        type Answer = Result<(), String>;
        let out = std::cell::RefCell::new(Vec::new());
        open(home, n, which, &out);
        out.into_inner()
    }

    #[test]
    fn guesses_at_the_same_time_count_as_if_in_a_row() {
        for which in [Which::Passphrase, Which::Recovery] {
            let (row, _) = Home::with_passphrase("row");
            let (same, _) = Home::with_passphrase("same");
            let mut want = Vec::new();
            for _ in 0..7 {
                let mut t = Human::new(WRONG);
                let clock = || WallMs(NOW);
                let mut s = row.store();
                want.push(operator::verify(
                    &mut s,
                    &mut t,
                    &op(),
                    which,
                    "test",
                    &clock,
                ));
            }
            let want: Vec<_> = want.into_iter().map(|r| r.map(drop)).collect();
            // Those that are refused after the prompt are told of the others, and only those.
            let overtaken = |r: &Result<(), String>| match r {
                Err(e) if e.starts_with("backoff") => Err(OVERTAKEN.to_owned()),
                r => r.clone(),
            };
            let told: Vec<_> = want.iter().map(overtaken).collect();
            assert_eq!(at_once(&same, 7, which), told);
            let refused = want
                .iter()
                .filter(|r| r.as_ref().unwrap_err() != VERIFICATION_FAILED);
            assert_eq!(refused.count(), 3);
            let count = same.store().attempts(&op()).unwrap().unwrap();
            assert_eq!(count, row.store().attempts(&op()).unwrap().unwrap());
            assert_eq!(
                (count.failures, count.next_attempt_at()),
                (4, Some(WallMs(NOW + 2_000)))
            );
            assert_eq!(same.failures_in_the_audit(), 4);
            assert_eq!(same.audited("operator.passphrase.attempt"), 4);
        }
    }

    fn approve(s: &mut SqliteStore, t: &mut Human<'_>) -> Result<(), String> {
        let file = json!({"format": 1, "operator": OP, "kind": "read",
            "method": "paseo.shadow.report",
            "params": {"swarm_id": "swarm_0123456789ABCDEFGHJKMNPQRS"}});
        let request = operator::parse_request(file.to_string().as_bytes()).unwrap();
        let shown = operator::Approval {
            text: String::new(),
            facts_digest: None,
        };
        let kernel = Kernel {
            node: NodeId::from_u128(5),
            instance: KernelInstanceId::from_u128(6),
        };
        let now = || WallMs(NOW);
        let mut write = |_: &Path, _: &str| -> Result<(), String> { Ok(()) };
        let to = Path::new("receipt");
        let write = &mut write;
        operator::approve(
            s,
            t,
            &OsRandom,
            &request,
            &shown,
            Some(to),
            1_000,
            kernel,
            &now,
            write,
        )
        .map(drop)
    }

    /// The passphrase is replaced at the moment of the booking. Only a comparison that comes
    /// after the booking sees the new one.
    #[test]
    fn the_secret_is_compared_after_the_booking() {
        const NEW: &str = "the passphrase from then on";
        let (home, _) = Home::with_passphrase("order");
        let faults = Arc::new(Failpoints::new());
        let mut s = SqliteStore::open(&home.0, faults.clone()).unwrap();
        let mut others = home.store();
        faults.hook(points::PASSPHRASE, move || {
            let (mut t, now) = (Keys::new(&[PASS, NEW, NEW]), || WallMs(NOW));
            operator::change(&mut others, &mut t, &OsRandom, &op(), false, &now).unwrap();
        });
        let mut t = Human::new(NEW);
        let now = || WallMs(NOW);
        operator::verify(&mut s, &mut t, &op(), Which::Passphrase, "test", &now).unwrap();
    }

    /// The store of a process that somebody stops right after its booking; `then` runs
    /// before it goes on. It has what [`operator::verify`] can use, and no more.
    struct Paused<'a> {
        inner: SqliteStore,
        then: Option<Box<dyn FnOnce() + 'a>>,
    }

    impl OperatorStore for Paused<'_> {
        fn has_passphrase(&self, of: &OperatorId) -> Result<bool, StoreError> {
            self.inner.has_passphrase(of)
        }

        fn passphrase(&self, of: &OperatorId) -> Result<Option<PassphraseRecord>, StoreError> {
            self.inner.passphrase(of)
        }

        fn attempts(&self, of: &OperatorId) -> Result<Option<Attempts>, StoreError> {
            self.inner.attempts(of)
        }

        fn book_attempt(
            &mut self,
            of: &OperatorId,
            secret: Which,
            command: &str,
            now: &dyn Fn() -> WallMs,
        ) -> Result<Booking, StoreError> {
            let booked = self.inner.book_attempt(of, secret, command, now);
            if let Some(then) = self.then.take() {
                then();
            }
            booked
        }

        fn rely_on_secret(&mut self, attempt: u64, by: &Verified) -> Result<(), StoreError> {
            self.inner.rely_on_secret(attempt, by)
        }

        fn operator_audit(&mut self, audit: AuditEvent, at: WallMs) -> Result<(), StoreError> {
            self.inner.operator_audit(audit, at)
        }

        fn set_passphrase(
            &mut self,
            _: PassphraseRecord,
            _: u64,
            _: AuditEvent,
        ) -> Result<(), StoreError> {
            unreachable!()
        }

        fn replace_passphrase(
            &mut self,
            _: String,
            _: Option<String>,
            _: u64,
            _: Verified,
            _: AuditEvent,
            _: WallMs,
        ) -> Result<(), StoreError> {
            unreachable!()
        }

        fn issue_grant(
            &mut self,
            _: Grant,
            _: u64,
            _: Verified,
            _: AuditEvent,
        ) -> Result<(), StoreError> {
            unreachable!()
        }

        fn delete_grant(
            &mut self,
            _: &GrantId,
            _: AuditEvent,
            _: WallMs,
        ) -> Result<swarm_kernel_core::operator::GrantWithdrawal, StoreError> {
            unreachable!()
        }

        fn purge_grants(&mut self, _: KernelInstanceId, _: WallMs) -> Result<u64, StoreError> {
            unreachable!()
        }

        fn operation_grants(&self, _: &OperatorId, _: &[u8; 32]) -> Result<Vec<Grant>, StoreError> {
            unreachable!()
        }

        fn read_grants(&self, _: &OperatorId, _: &SwarmId) -> Result<Vec<Grant>, StoreError> {
            unreachable!()
        }

        fn consume_grant(
            &mut self,
            _: &GrantId,
            _: AuditEvent,
            _: WallMs,
        ) -> Result<(), StoreError> {
            unreachable!()
        }

        fn accept_sessions(
            &mut self,
            _: &OperatorId,
            _: u64,
            _: Verified,
            _: &SwarmId,
            _: &[SeenSession],
            _: WallMs,
        ) -> Result<Acceptance, StoreError> {
            unreachable!()
        }
    }

    /// Guesses that were typed before the operator had this passphrase, and processes that
    /// were stopped after the booking: none is compared with the new passphrase, for which
    /// nothing was booked, and the new count begins at 0.
    #[test]
    fn a_paused_guess_is_not_compared_with_a_later_passphrase() {
        const NEW: &str = "the passphrase from then on";
        for (name, had_one, typed) in [
            ("none before", false, NEW),
            ("rotated, the new one", true, NEW),
            ("rotated, the old one", true, PASS),
        ] {
            let home = if had_one {
                Home::with_passphrase("paused").0
            } else {
                let home = Home::empty("paused");
                let who = PrincipalRef::Operator(op());
                let made = home
                    .store()
                    .create_principal(who, None, [7; 32], WallMs(NOW));
                made.unwrap();
                home
            };
            let human = || {
                let mut s = home.store();
                if had_one {
                    let who = PrincipalRef::Operator(op());
                    s.rotate_principal(&who, [8; 32], WallMs(NOW))
                        .unwrap()
                        .unwrap();
                }
                assert!(!s.has_passphrase(&op()).unwrap(), "{name}");
                operator::set(&mut s, &mut Human::new(NEW), &OsRandom, &op(), WallMs(NOW)).unwrap();
            };
            let mut s = Paused {
                inner: home.store(),
                then: Some(Box::new(human)),
            };
            let (mut t, now) = (Human::new(typed), || WallMs(NOW));
            let got = operator::verify(&mut s, &mut t, &op(), Which::Passphrase, "test", &now);
            assert_eq!(got.map(drop), Err(VERIFICATION_FAILED.to_owned()), "{name}");
            assert!(s.then.is_none(), "{name}");
            assert_eq!(
                home.store().attempts(&op()),
                Ok(Some(Attempts::default())),
                "{name}"
            );
            // Typed again, it is an attempt like every other one.
            let got = operator::verify(&mut s, &mut t, &op(), Which::Passphrase, "test", &now);
            assert_eq!(got.is_ok(), typed == NEW, "{name}");
        }
    }

    /// The wait begins when the guess is counted, however long the prompt was open.
    #[test]
    fn a_late_guess_starts_its_wait_when_it_is_counted() {
        let (home, _) = Home::with_passphrase("late");
        assert_eq!(at_once(&home, 3, Which::Passphrase).len(), 3);
        let clock = Cell::new(NOW);
        let now = || WallMs(clock.get());
        let mut t = Human::after(WRONG, || clock.set(NOW + 20_000));
        let mut s = home.store();
        operator::verify(&mut s, &mut t, &op(), Which::Passphrase, "test", &now).unwrap_err();
        let count = s.attempts(&op()).unwrap().unwrap();
        assert_eq!(count.next_attempt_at(), Some(WallMs(NOW + 22_000)));
    }

    const OVERTAKEN: &str = "backoff: try again in 2 s; other attempts at this operator were \
                             counted while the secret was typed (see swarm-kernel operator \
                             passphrase status)";

    /// Only other attempts are called that: not the clock that went back while the secret was
    /// typed, and not the wait that was there before the prompt.
    #[test]
    fn a_wait_without_others_names_none() {
        for typed in [PASS, WRONG] {
            let (home, _) = Home::with_passphrase("alone");
            assert_eq!(at_once(&home, 4, Which::Passphrase).len(), 4);
            let clock = Cell::new(NOW + 60_000);
            let now = || WallMs(clock.get());
            let mut t = Human::after(typed, || clock.set(NOW - 1));
            let mut s = home.store();
            for _ in 0..2 {
                let got = operator::verify(&mut s, &mut t, &op(), Which::Passphrase, "test", &now);
                assert_eq!(got.unwrap_err(), "backoff: try again in 2 s");
            }
        }
    }

    /// Four wrong guesses while the right secret is typed: it is refused, with the words
    /// that a wrong one gets, and nothing is done.
    #[test]
    fn the_right_secret_is_not_compared_during_the_wait() {
        type Run = fn(&mut SqliteStore, &mut Human<'_>) -> Result<(), String>;
        let change: Run =
            |s, t| operator::change(s, t, &OsRandom, &op(), false, &|| WallMs(NOW)).map(drop);
        let recover: Run =
            |s, t| operator::recover(s, t, &OsRandom, &op(), &|| WallMs(NOW)).map(drop);
        for (name, run, recovery) in [
            ("approve", approve as Run, false),
            ("change", change, false),
            ("recover", recover, true),
        ] {
            let mut said = Vec::new();
            for right in [true, false] {
                let (home, code) = Home::with_passphrase(name);
                let typed = match (right, recovery) {
                    (true, true) => code.as_str(),
                    (true, false) => PASS,
                    (false, _) => WRONG,
                };
                let before = home.store().passphrase(&op()).unwrap().unwrap();
                let mut t = Human::after(typed, || {
                    assert_eq!(at_once(&home, 4, Which::Passphrase).len(), 4);
                });
                said.push(run(&mut home.store(), &mut t).unwrap_err());
                drop(t);
                let s = home.store();
                assert_eq!(
                    s.attempts(&op()).unwrap().unwrap().failures,
                    4,
                    "{name} {right}"
                );
                assert_eq!(home.failures_in_the_audit(), 4, "{name} {right}");
                let now = s.passphrase(&op()).unwrap().unwrap();
                assert_eq!(
                    (&now.phc, &now.recovery_phc),
                    (&before.phc, &before.recovery_phc)
                );
            }
            assert_eq!(said, [OVERTAKEN; 2], "{name}");
        }
    }

    /// The operators, each with a passphrase, for a store that has none yet.
    fn two(s: &mut (impl OperatorStore + PrincipalStore)) {
        for id in [op(), other()] {
            let who = PrincipalRef::Operator(id);
            s.create_principal(who, None, [id.to_string().as_bytes()[3]; 32], WallMs(NOW))
                .unwrap();
            let r = PassphraseRecord {
                principal: id,
                phc: "p".to_owned(),
                recovery_phc: "r".to_owned(),
                format: 1,
                set_at: WallMs(NOW),
                changed_at: WallMs(NOW),
            };
            s.set_passphrase(r, 1, event()).unwrap();
        }
    }

    fn other() -> OperatorId {
        "op_1123456789ABCDEFGHJKMNPQRS".parse().unwrap()
    }

    fn event() -> AuditEvent {
        AuditEvent {
            kind: "test",
            detail: String::new(),
        }
    }

    fn by(operator: OperatorId, secret: Which, hash: &str) -> Verified {
        Verified {
            operator,
            secret,
            hash: StoredHash(hash.to_owned()),
        }
    }

    /// A wrong guess that was booked after the right one stays, whichever ends first, and
    /// each operator has a count of its own.
    fn later_ones_stay(s: &mut (impl OperatorStore + PrincipalStore)) {
        two(s);
        let mut book = |id: OperatorId, at: u64| {
            let hash = |h: &str| Some(StoredHash(h.to_owned()));
            let which = [Which::Passphrase, Which::Recovery][usize::from(at.is_multiple_of(2))];
            match s.book_attempt(&id, which, "test", &|| WallMs(at)).unwrap() {
                Booking::Booked(b, h) => {
                    assert_eq!(h, hash(if at.is_multiple_of(2) { "r" } else { "p" }));
                    b.booked
                }
                more => panic!("{more:?}"),
            }
        };
        let of = |failures, last| Attempts {
            failures,
            booked: 3,
            last: Some(WallMs(last)),
        };
        for n in 1..=3 {
            assert_eq!((book(op(), n), book(other(), n.saturating_add(10))), (n, n));
        }
        let right = |s: &mut dyn OperatorStore, n| {
            s.rely_on_secret(n, &by(op(), Which::Passphrase, "p"))
                .unwrap();
            s.attempts(&op()).unwrap().unwrap()
        };
        assert_eq!(right(s, 2), of(1, 3));
        assert_eq!(right(s, 1), of(1, 3));
        // It is no longer the hash, so it is not right, and it takes nothing back.
        let old = s.rely_on_secret(3, &by(op(), Which::Passphrase, "q"));
        assert_eq!(old, Err(StoreError::SecretChanged));
        assert_eq!(s.attempts(&op()), Ok(Some(of(1, 3))));
        assert_eq!(right(s, 3), of(0, 3));
        assert_eq!(s.attempts(&other()), Ok(Some(of(3, 13))));
    }

    #[test]
    fn a_right_one_takes_back_nothing_that_came_after_it() {
        let home = Home::empty("later");
        later_ones_stay(&mut home.store());
        later_ones_stay(&mut MemoryStore::default());
    }

    /// What a typed secret approves is not done once the operator has another one. The other
    /// secret may have changed.
    fn an_old_secret_approves_nothing(s: &mut (impl OperatorStore + PrincipalStore)) {
        two(s);
        let new = |s: &mut dyn OperatorStore, phc: &str, recovery: Option<&str>, by: Verified| {
            let (phc, recovery) = (phc.to_owned(), recovery.map(str::to_owned));
            s.replace_passphrase(phc, recovery, 1, by, event(), WallMs(NOW))
        };
        let grant = |n: u8| Grant {
            grant_id: GrantId::from_bytes([n; 32]),
            principal: op(),
            node: NodeId::from_u128(5),
            instance: KernelInstanceId::from_u128(6),
            kind: GrantKind::Operation,
            method: "policy.commit".to_owned(),
            swarm: None,
            operation_id: Some("op-1".parse().unwrap()),
            request_digest: Some([1; 32]),
            facts_digest: Some([2; 32]),
            issued_at: WallMs(NOW),
            expires_at: WallMs(NOW + 1_000),
            consumed_at: None,
        };
        let passphrase = || by(op(), Which::Passphrase, "p");
        let recovery = || by(op(), Which::Recovery, "r");
        let others = || by(other(), Which::Passphrase, "p");
        s.issue_grant(grant(1), 1, passphrase(), event()).unwrap();
        let foreign = Grant {
            principal: other(),
            ..grant(3)
        };
        s.issue_grant(foreign, 1, others(), event()).unwrap();
        let grants = |s: &dyn OperatorStore, of| s.operation_grants(&of, &[1; 32]).unwrap().len();
        new(s, "p2", None, passphrase()).unwrap();
        // What the old one approved is gone, and nobody else's.
        assert_eq!((grants(s, op()), grants(s, other())), (0, 1));
        let changed = Err(StoreError::SecretChanged);
        assert_eq!(s.rely_on_secret(0, &passphrase()), changed);
        assert_eq!(s.issue_grant(grant(2), 1, passphrase(), event()), changed);
        assert_eq!(new(s, "p3", None, passphrase()), changed);
        // The recovery code is still the same.
        s.rely_on_secret(0, &recovery()).unwrap();
        // It approves a new passphrase and nothing else (SPEC §12.4).
        assert_eq!(s.issue_grant(grant(2), 1, recovery(), event()), changed);
        let accept = |s: &mut dyn OperatorStore, by| {
            s.accept_sessions(&op(), 1, by, &SwarmId::from_u128(1), &[], WallMs(NOW))
        };
        assert_eq!(accept(s, recovery()), Err(StoreError::SecretChanged));
        // With the passphrase it is the Swarm that is missing.
        let right = by(op(), Which::Passphrase, "p2");
        assert_eq!(accept(s, right), Err(StoreError::Conflict));
        new(s, "p3", Some("r2"), recovery()).unwrap();
        assert_eq!(s.rely_on_secret(0, &recovery()), changed);
        // Nobody acts with the secret of another operator, also when the hash is the same.
        s.rely_on_secret(0, &others()).unwrap();
        new(s, "p", None, by(op(), Which::Passphrase, "p3")).unwrap();
        assert_eq!(s.issue_grant(grant(2), 1, others(), event()), changed);
        s.issue_grant(grant(2), 1, passphrase(), event()).unwrap();
    }

    #[test]
    fn an_approval_is_of_one_operator_and_one_secret() {
        let home = Home::empty("act");
        an_old_secret_approves_nothing(&mut home.store());
        an_old_secret_approves_nothing(&mut MemoryStore::default());
    }

    /// Somebody typed the old passphrase, or the old recovery code, and waits at the next
    /// prompt while the human replaces it. What is typed then changes nothing.
    #[test]
    fn a_waiting_command_does_not_undo_the_new_passphrase() {
        const NEW: &str = "the new passphrase of the human";
        const THIEF: &str = "the passphrase of the thief";
        let now = || WallMs(NOW);
        for thief_recovers in [false, true] {
            for human_recovers in [false, true] {
                let (home, code) = Home::with_passphrase("waits");
                let human = || {
                    let mut s = home.store();
                    if human_recovers {
                        let mut t = Keys::new(&[&code, NEW, NEW]);
                        operator::recover(&mut s, &mut t, &OsRandom, &op(), &now).unwrap();
                    } else {
                        let mut t = Keys::new(&[PASS, NEW, NEW]);
                        operator::change(&mut s, &mut t, &OsRandom, &op(), true, &now).unwrap();
                    }
                };
                let secret = if thief_recovers { &code } else { PASS };
                let mut t = Keys::new(&[secret, THIEF, THIEF]);
                t.before_the_second = Some(Box::new(human));
                let mut s = home.store();
                let done = if thief_recovers {
                    operator::recover(&mut s, &mut t, &OsRandom, &op(), &now)
                } else {
                    operator::change(&mut s, &mut t, &OsRandom, &op(), false, &now)
                };
                let e = done.unwrap_err();
                let code = "conflict: the recovery code was changed meanwhile; nothing was done";
                assert_eq!(e, if thief_recovers { code } else { CHANGED });
                drop(t);
                let check = |typed| {
                    let mut t = Human::new(typed);
                    let which = Which::Passphrase;
                    operator::verify(&mut home.store(), &mut t, &op(), which, "test", &now)
                };
                assert!(check(THIEF).is_err());
                assert!(check(NEW).is_ok());
            }
        }
    }

    /// The same for an approval: the passphrase changes between the right answer and the
    /// grant.
    #[test]
    fn no_grant_for_a_passphrase_that_was_changed_meanwhile() {
        let (home, _) = Home::with_passphrase("grant");
        let faults = Arc::new(Failpoints::new());
        let mut s = SqliteStore::open(&home.0, faults.clone()).unwrap();
        let mut others = home.store();
        faults.hook(points::GRANT, move || {
            let phc = "another".to_owned();
            let by = approval(&mut others, &op());
            others
                .replace_passphrase(phc, None, 1, by, event(), WallMs(NOW))
                .unwrap();
        });
        let e = approve(&mut s, &mut Human::new(PASS)).unwrap_err();
        assert_eq!(e, CHANGED);
        assert!(s.all_grants().unwrap().is_empty());
    }

    /// Somebody reads the time, is stopped before the booking and goes on after the guesses of
    /// others. That does not set the wait back. (The probe of `verifier-critical`, F1.)
    #[test]
    fn the_time_is_read_in_the_booking() {
        const LATER: WallMs = WallMs(NOW + 100_000);
        let (home, _) = Home::with_passphrase("time");
        let clock = Arc::new(AtomicU64::new(NOW));
        let faults = Arc::new(Failpoints::new());
        let mut s = SqliteStore::open(&home.0, faults.clone()).unwrap();
        let (mut others, late) = (home.store(), clock.clone());
        faults.hook(points::PASSPHRASE, move || {
            late.store(LATER.0, SeqCst);
            for _ in 0..4 {
                let b = others.book_attempt(&op(), Which::Passphrase, "t", &|| LATER);
                assert!(matches!(b.unwrap(), Booking::Booked(..)));
            }
        });
        let now = || WallMs(clock.load(SeqCst));
        s.book_attempt(&op(), Which::Passphrase, "t", &now).unwrap();
        let next = s.book_attempt(&op(), Which::Passphrase, "t", &now);
        assert!(matches!(next, Ok(Booking::Wait(2_000))), "{next:?}");
    }

    /// Only a new passphrase ends what the old one approved, not an attempt at it.
    #[test]
    fn a_change_that_does_not_happen_leaves_the_grants() {
        const NEW: &str = "the new passphrase of the human";
        for recovers in [false, true] {
            let (home, code) = Home::with_passphrase("leaves");
            approve(&mut home.store(), &mut Human::new(PASS)).unwrap();
            let old = if recovers { &code } else { PASS };
            for (typed, left) in [
                ([WRONG, NEW, NEW], 1),
                ([old, "short", "short"], 1),
                ([old, NEW, WRONG], 1),
                ([old, NEW, NEW], 0),
            ] {
                let (mut s, mut t) = (home.store(), Keys::new(&typed));
                let now = || WallMs(NOW);
                let done = if recovers {
                    operator::recover(&mut s, &mut t, &OsRandom, &op(), &now)
                } else {
                    operator::change(&mut s, &mut t, &OsRandom, &op(), false, &now)
                };
                assert_eq!(done.is_ok(), left == 0, "{typed:?}");
                assert_eq!(s.all_grants().unwrap().len(), left, "{typed:?}");
            }
        }
    }

    /// The right passphrase counts when it is typed, also when nothing comes of the command.
    #[test]
    fn the_right_one_sets_the_count_back_at_once() {
        let (home, _) = Home::with_passphrase("once");
        assert_eq!(at_once(&home, 3, Which::Passphrase).len(), 3);
        let mut t = Human::new(PASS);
        let mut s = home.store();
        operator::verify(&mut s, &mut t, &op(), Which::Passphrase, "test", &|| {
            WallMs(NOW)
        })
        .unwrap();
        assert_eq!(s.attempts(&op()).unwrap().unwrap().failures, 0);
        assert_eq!(home.failures_in_the_audit(), 3);
    }

    /// The program itself, each at a terminal of its own that `script` makes.
    #[cfg(target_os = "linux")]
    mod program {
        use std::io::{Read, Write};
        use std::process::{Child, ChildStdin, Command, Stdio};
        use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
        use std::time::{Duration, Instant};

        use super::*;

        const LONG: Duration = Duration::from_secs(60);

        struct Prompt {
            script: Child,
            keys: Option<ChildStdin>,
            output: Receiver<Vec<u8>>,
            saw: String,
        }

        impl Prompt {
            /// `operator passphrase change` that waits for the current passphrase. It writes
            /// its process ID to `pid`.
            fn open(home: &Home, pid: &Path) -> Self {
                let program = env!("CARGO_BIN_EXE_swarm-kernel");
                let command = format!(
                    "echo $$ > '{}'; exec '{program}' --home '{}' operator passphrase change --id {OP}",
                    pid.display(),
                    home.0.display()
                );
                let mut script = Command::new("script")
                    .args(["-q", "-e", "-c", &command, "/dev/null"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("`script` of util-linux");
                let keys = script.stdin.take();
                let mut out = script.stdout.take().unwrap();
                let (send, output) = channel();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = out.read(&mut buf) {
                        if send.send(buf[..n].to_vec()).is_err() {
                            return;
                        }
                    }
                });
                let mut p = Self {
                    script,
                    keys,
                    output,
                    saw: String::new(),
                };
                p.until("Passphrase: ");
                p
            }

            fn until(&mut self, what: &str) {
                let end = Instant::now().checked_add(LONG).unwrap();
                while !self.saw.contains(what) {
                    let left = end.saturating_duration_since(Instant::now());
                    let more = self.output.recv_timeout(left);
                    let more = more.unwrap_or_else(|e| panic!("{e}: {}", self.saw));
                    self.saw.push_str(&String::from_utf8_lossy(&more));
                }
            }

            fn types(&mut self, text: &str) {
                let keys = self.keys.as_mut().unwrap();
                writeln!(keys, "{text}").unwrap();
                keys.flush().unwrap();
            }

            /// What it said until its end, after the prompt.
            fn end(mut self) -> String {
                loop {
                    match self.output.recv_timeout(LONG) {
                        Ok(more) => self.saw.push_str(&String::from_utf8_lossy(&more)),
                        Err(RecvTimeoutError::Disconnected) => break,
                        Err(e) => panic!("{e}: {}", self.saw),
                    }
                }
                self.keys = None;
                self.script.wait().unwrap();
                self.saw
                    .split_off(self.saw.find(": ").unwrap().saturating_add(2))
            }
        }

        impl Drop for Prompt {
            fn drop(&mut self) {
                let _ = self.script.kill();
                let _ = self.script.wait();
            }
        }

        #[test]
        fn twelve_prompts_give_four_guesses() {
            let (home, _) = Home::with_passphrase("twelve");
            let pid = home.0.join("pid");
            let mut open: Vec<Prompt> = (0..12).map(|_| Prompt::open(&home, &pid)).collect();
            for p in &mut open {
                p.types(WRONG);
            }
            let said: Vec<String> = open.into_iter().map(Prompt::end).collect();
            let of = |what: &str| said.iter().filter(|s| s.contains(what)).count();
            let (wrong, wait) = (of(VERIFICATION_FAILED), of("backoff: try again in "));
            assert_eq!(wrong + wait, 12, "{said:#?}");
            // A slow host can come past the first wait of 2 s, then one more is compared.
            let count = home.store().attempts(&op()).unwrap().unwrap();
            assert_eq!(usize::try_from(count.failures).unwrap(), wrong, "{said:#?}");
            assert!((4..=6).contains(&wrong), "{said:#?}");
            assert!(count.next_attempt_at().is_some());
            assert_eq!(home.failures_in_the_audit(), wrong);
        }

        /// It is killed as soon as the ledger shows its attempt, before it says anything.
        #[test]
        fn a_killed_guess_has_counted() {
            let (home, _) = Home::with_passphrase("killed");
            let pid = home.0.join("pid");
            let store = home.store();
            for n in 1..=4u32 {
                let mut p = Prompt::open(&home, &pid);
                p.types(PASS);
                let end = Instant::now().checked_add(LONG).unwrap();
                while store.attempts(&op()).unwrap().unwrap().failures < n {
                    assert!(Instant::now() < end, "{}", p.saw);
                }
                let id = std::fs::read_to_string(&pid).unwrap();
                let killed = Command::new("kill").args(["-9", id.trim()]).status();
                assert!(killed.unwrap().success());
                assert!(!p.end().contains("New passphrase"));
                assert_eq!(store.attempts(&op()).unwrap().unwrap().failures, n);
            }
            assert_eq!(home.failures_in_the_audit(), 0);
            assert_eq!(home.audited("operator.passphrase.attempt"), 4);
            let e = operator::verify(
                &mut home.store(),
                &mut Human::new(PASS),
                &op(),
                Which::Passphrase,
                "test",
                &swarm_kernel::os::now,
            );
            assert!(e.unwrap_err().starts_with("backoff"));
        }
    }
}
