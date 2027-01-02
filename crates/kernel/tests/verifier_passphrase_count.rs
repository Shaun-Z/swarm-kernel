//! The count of wrong passphrases as somebody attacks it (SPEC §12.4 "Backoff" and "A secret
//! that was replaced"): random orders of simultaneous attempts against a model that knows only
//! the rules, a booking that cannot be written, and an operator that gets its passphrase while
//! a prompt is open.

#[cfg(test)]
#[cfg(unix)]
// The model counts in small numbers, and its own overflow would panic in a test.
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::Arc;

    use swarm_kernel::operator::{self, Secret as Which, VERIFICATION_FAILED};
    use swarm_kernel::os::OsRandom;
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::ids::{KernelInstanceId, OperatorId, SwarmId};
    use swarm_kernel_core::operator::{
        Acceptance, Attempts, Booking, Grant, GrantId, OperatorStore, PassphraseRecord,
        SeenSession, StoredHash, Verified,
    };
    use swarm_kernel_core::traits::{
        AuditEvent, NoFaults, PrincipalRef, PrincipalStore, StoreError, WallMs,
    };
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::Failpoints;
    use swarm_kernel_testkit::store::MemoryStore;

    const PASS: &str = "correct horse battery staple";
    const WRONG: &str = "not the passphrase";
    const NOW: u64 = 1_700_000_000_000;

    fn op() -> OperatorId {
        "op_0123456789ABCDEFGHJKMNPQRS".parse().unwrap()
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

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        /// Both operators, without a passphrase.
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("sk-vp-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let home = Self(dir);
            operators(&mut home.store());
            home
        }

        fn store(&self) -> SqliteStore {
            SqliteStore::open(&self.0, Arc::new(NoFaults)).unwrap()
        }

        fn set(&self) {
            let mut t = Types(PASS);
            operator::set(&mut self.store(), &mut t, &OsRandom, &op(), WallMs(NOW)).unwrap();
        }

        fn audited(&self, kind: &str) -> i64 {
            let db = rusqlite::Connection::open(self.0.join("ledger.sqlite3")).unwrap();
            let sql = "SELECT count(*) FROM audit WHERE kind = ?1";
            db.query_row(sql, [kind], |r| r.get(0)).unwrap()
        }
    }

    fn operators(s: &mut impl PrincipalStore) {
        for (n, id) in [(1, op()), (2, other())] {
            let who = PrincipalRef::Operator(id);
            s.create_principal(who, None, [n; 32], WallMs(NOW)).unwrap();
        }
    }

    struct Types(&'static str);

    impl Terminal for Types {
        fn show(&mut self, _text: &str) -> Result<(), TerminalError> {
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            let mut typed = self.0.bytes().chain(*b"\n");
            read_line(|| Ok(typed.next()))
        }
    }

    // ------------------------------------------------- between the booking and the comparison

    /// A store that runs `gap` once an attempt has been booked, before anything else.
    struct Gap<'a> {
        store: SqliteStore,
        gap: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
    }

    impl OperatorStore for Gap<'_> {
        fn has_passphrase(&self, o: &OperatorId) -> Result<bool, StoreError> {
            self.store.has_passphrase(o)
        }
        fn passphrase(&self, o: &OperatorId) -> Result<Option<PassphraseRecord>, StoreError> {
            self.store.passphrase(o)
        }
        fn attempts(&self, o: &OperatorId) -> Result<Option<Attempts>, StoreError> {
            self.store.attempts(o)
        }
        fn set_passphrase(
            &mut self,
            r: PassphraseRecord,
            e: u64,
            a: AuditEvent,
        ) -> Result<(), StoreError> {
            self.store.set_passphrase(r, e, a)
        }
        fn replace_passphrase(
            &mut self,
            phc: String,
            recovery: Option<String>,
            e: u64,
            by: Verified,
            a: AuditEvent,
            at: WallMs,
        ) -> Result<(), StoreError> {
            self.store.replace_passphrase(phc, recovery, e, by, a, at)
        }
        fn book_attempt(
            &mut self,
            o: &OperatorId,
            which: Which,
            command: &str,
            now: &dyn Fn() -> WallMs,
        ) -> Result<Booking, StoreError> {
            let done = self.store.book_attempt(o, which, command, now);
            if let Some(gap) = self.gap.borrow_mut().take() {
                gap();
            }
            done
        }
        fn rely_on_secret(&mut self, n: u64, by: &Verified) -> Result<(), StoreError> {
            self.store.rely_on_secret(n, by)
        }
        fn issue_grant(
            &mut self,
            g: Grant,
            e: u64,
            by: Verified,
            a: AuditEvent,
        ) -> Result<(), StoreError> {
            self.store.issue_grant(g, e, by, a)
        }
        fn delete_grant(
            &mut self,
            g: &GrantId,
            a: AuditEvent,
            t: WallMs,
        ) -> Result<swarm_kernel_core::operator::GrantWithdrawal, StoreError> {
            self.store.delete_grant(g, a, t)
        }
        fn purge_grants(&mut self, i: KernelInstanceId, at: WallMs) -> Result<u64, StoreError> {
            self.store.purge_grants(i, at)
        }
        fn operation_grants(
            &self,
            o: &OperatorId,
            digest: &[u8; 32],
        ) -> Result<Vec<Grant>, StoreError> {
            self.store.operation_grants(o, digest)
        }
        fn read_grants(&self, o: &OperatorId, s: &SwarmId) -> Result<Vec<Grant>, StoreError> {
            self.store.read_grants(o, s)
        }
        fn consume_grant(
            &mut self,
            g: &GrantId,
            a: AuditEvent,
            at: WallMs,
        ) -> Result<(), StoreError> {
            self.store.consume_grant(g, a, at)
        }
        fn accept_sessions(
            &mut self,
            o: &OperatorId,
            e: u64,
            by: Verified,
            s: &SwarmId,
            seen: &[SeenSession],
            at: WallMs,
        ) -> Result<Acceptance, StoreError> {
            self.store.accept_sessions(o, e, by, s, seen, at)
        }
        fn operator_audit(&mut self, a: AuditEvent, at: WallMs) -> Result<(), StoreError> {
            self.store.operator_audit(a, at)
        }
    }

    /// A guess is compared only with the passphrase that was there when it was booked. Here a
    /// new one is set right after the booking: the first of the operator, or the one after a
    /// rotation. Nothing was booked for that one, so the guess is wrong whatever it is, and the
    /// new count is as `set` left it.
    #[test]
    fn a_guess_that_was_not_booked_is_not_compared() {
        for rotated in [false, true] {
            for typed in [PASS, WRONG] {
                let home = Home::new("gap");
                if rotated {
                    home.set();
                }
                let gap = || {
                    if rotated {
                        let who = PrincipalRef::Operator(op());
                        let mut s = home.store();
                        s.rotate_principal(&who, [9; 32], WallMs(NOW)).unwrap();
                    }
                    home.set();
                };
                let mut s = Gap {
                    store: home.store(),
                    gap: RefCell::new(Some(Box::new(gap))),
                };
                let mut t = Types(typed);
                let now = || WallMs(NOW);
                let got = operator::verify(&mut s, &mut t, &op(), Which::Passphrase, "test", &now);
                assert!(s.gap.borrow().is_none(), "the new passphrase was set");
                let count = home.store().attempts(&op()).unwrap().unwrap();
                assert_eq!(
                    (got.map(drop), count),
                    (Err(VERIFICATION_FAILED.to_owned()), Attempts::default()),
                    "rotated {rotated}, typed {typed}"
                );
            }
        }
    }

    /// Every write that books, takes back or notes an attempt fails once. Until the booking is
    /// written, a right and a wrong secret get the same answer, and nothing has changed.
    #[test]
    fn a_booking_that_cannot_be_written_tells_nothing() {
        for point in [points::PASSPHRASE, points::PASSPHRASE_COMMIT] {
            let mut said = Vec::new();
            for typed in [PASS, WRONG] {
                let home = Home::new("fault");
                home.set();
                let faults = Arc::new(Failpoints::new());
                let mut s = SqliteStore::open(&home.0, faults.clone()).unwrap();
                faults.arm(point, 1);
                let now = || WallMs(NOW);
                let mut t = Types(typed);
                said.push(operator::verify(
                    &mut s,
                    &mut t,
                    &op(),
                    Which::Passphrase,
                    "test",
                    &now,
                ));
                assert_eq!(s.attempts(&op()), Ok(Some(Attempts::default())), "{point}");
                assert_eq!(home.audited("operator.passphrase.attempt"), 0);
                assert_eq!(home.audited("operator.passphrase.failed"), 0);
            }
            assert!(said[0].is_err(), "{point}");
            assert_ne!(said[0], Err(VERIFICATION_FAILED.to_owned()));
            assert_eq!(said[0], said[1], "{point}");
        }
    }

    // ----------------------------------------------------------------- random orders

    struct Dice(u64);

    impl Dice {
        fn to(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.checked_rem(n).unwrap()
        }
    }

    /// The rules in words: a list of what was booked. What counts are the entries after the
    /// last one that was right.
    #[derive(Clone, Default)]
    struct Model {
        /// Whether each booked attempt has turned out to be right.
        booked: Vec<bool>,
        /// From when the delay counts.
        from: Option<u64>,
        phc: u32,
        recovery: u32,
    }

    impl Model {
        fn failures(&self) -> usize {
            let right = self.booked.iter().rposition(|r| *r);
            self.booked.len() - right.map_or(0, |i| i + 1)
        }

        fn delay(&self) -> u64 {
            match self.failures() {
                0..=3 => 0,
                n => 1_000 * 2u64.pow(u32::try_from(n - 3).unwrap().min(6)).min(60),
            }
        }

        /// The time to wait when somebody tries at `now`.
        fn book(&mut self, now: u64) -> Option<u64> {
            if let Some(from) = self.from
                && self.delay() > 0
            {
                if now < from {
                    self.from = Some(now);
                    return Some(self.delay());
                }
                if now < from + self.delay() {
                    return Some(from + self.delay() - now);
                }
            }
            self.from = Some(now);
            self.booked.push(false);
            None
        }
    }

    /// An attempt between its booking and its answer, or a command between its answer and
    /// what it does.
    #[derive(Clone)]
    struct Open {
        of: usize,
        number: usize,
        secret: Which,
        right: bool,
        /// The hash that it matches, if it is right.
        hash: u32,
        answered: bool,
    }

    fn walk(seed: u64, mut s: impl OperatorStore, seen: &mut [u32; 9]) {
        let ids = [op(), other()];
        let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (mut now, mut fresh) = (NOW, 10u32);
        // The approvals that nobody has used yet: every right answer gives one.
        let mut approvals: Vec<(usize, Which, u32)> = Vec::new();
        let mut m = [Model::default(), Model::default()];
        for id in ids {
            let r = PassphraseRecord {
                principal: id,
                phc: "0".to_owned(),
                recovery_phc: "0".to_owned(),
                format: 1,
                set_at: WallMs(NOW),
                changed_at: WallMs(NOW),
            };
            s.set_passphrase(r, 1, event()).unwrap();
        }
        let mut open: Vec<Open> = Vec::new();
        for step in 0..70 {
            let at = format!("seed {seed} step {step}");
            match d.to(10) {
                // Somebody types: the booking.
                0..=3 if open.len() < 6 => {
                    let of = usize::from(d.to(4) == 0);
                    let secret = if d.to(3) == 0 {
                        Which::Recovery
                    } else {
                        Which::Passphrase
                    };
                    let want = m[of].book(now);
                    let got = s
                        .book_attempt(&ids[of], secret, "test", &|| WallMs(now))
                        .unwrap();
                    match (want, got) {
                        (Some(ms), Booking::Wait(w)) => {
                            assert_eq!(ms, w, "{at}");
                            seen[0] += 1;
                        }
                        (None, Booking::Booked(b, stored)) => {
                            assert_eq!(b.booked, m[of].booked.len() as u64, "{at}");
                            seen[1] += 1;
                            let hash = match secret {
                                Which::Passphrase => m[of].phc,
                                Which::Recovery => m[of].recovery,
                            };
                            assert_eq!(stored, Some(StoredHash(hash.to_string())), "{at}");
                            open.push(Open {
                                of,
                                number: m[of].booked.len(),
                                secret,
                                right: d.to(3) == 0,
                                hash,
                                answered: false,
                            });
                        }
                        other => panic!("{at}: {other:?}"),
                    }
                }
                // The answer to one of them, in any order.
                4..=6 if !open.is_empty() => {
                    let i = usize::try_from(d.to(open.len() as u64)).unwrap();
                    let mut o = open.swap_remove(i);
                    if o.answered || !o.right {
                        // Wrong, or killed after the answer: what was booked stays.
                        seen[2] += 1;
                    } else {
                        let by = Verified {
                            operator: ids[o.of],
                            secret: o.secret,
                            hash: StoredHash(o.hash.to_string()),
                        };
                        let still = o.hash
                            == match o.secret {
                                Which::Passphrase => m[o.of].phc,
                                Which::Recovery => m[o.of].recovery,
                            };
                        let got = s.rely_on_secret(o.number as u64, &by);
                        approvals.extend(still.then_some((o.of, o.secret, o.hash)));
                        if still {
                            assert_eq!(got, Ok(()), "{at}");
                            m[o.of].booked[o.number - 1] = true;
                            o.answered = true;
                            open.push(o);
                            seen[3] += 1;
                        } else {
                            assert_eq!(got, Err(StoreError::SecretChanged), "{at}");
                            seen[4] += 1;
                        }
                    }
                }
                // Killed.
                7 if !open.is_empty() && d.to(3) == 0 => {
                    open.swap_remove(0);
                }
                // The next act: a new passphrase, sometimes with a new recovery code. It is done
                // only if what one of the right answers matched, in any order, is still the
                // operator's secret. Without a right answer it has an approval of this moment.
                8 => {
                    let of = usize::from(d.to(4) == 0);
                    let (of, secret, hash) = if approvals.is_empty() {
                        (of, Which::Passphrase, m[of].phc)
                    } else {
                        let i = usize::try_from(d.to(approvals.len() as u64)).unwrap();
                        approvals.swap_remove(i)
                    };
                    let by = Verified {
                        operator: ids[of],
                        secret,
                        hash: StoredHash(hash.to_string()),
                    };
                    let new_code = d.to(2) == 0;
                    fresh += 1;
                    let got = s.replace_passphrase(
                        fresh.to_string(),
                        new_code.then(|| fresh.to_string()),
                        1,
                        by,
                        event(),
                        WallMs(now),
                    );
                    let may = hash
                        == match secret {
                            Which::Passphrase => m[of].phc,
                            Which::Recovery => m[of].recovery,
                        };
                    if may {
                        assert_eq!(got, Ok(()), "{at}");
                        m[of].phc = fresh;
                        if new_code {
                            m[of].recovery = fresh;
                        }
                    } else {
                        assert_eq!(got, Err(StoreError::SecretChanged), "{at}");
                        seen[5] += 1;
                    }
                }
                _ => {
                    let by = [1, 900, 2_100, 9_000, 61_000][usize::try_from(d.to(5)).unwrap()];
                    if d.to(8) == 0 {
                        now -= by;
                        seen[6] += 1;
                    } else {
                        now += by;
                        seen[7] += 1;
                    }
                }
            }
            for (i, id) in ids.iter().enumerate() {
                let a = s.attempts(id).unwrap().unwrap();
                assert_eq!(a.failures as usize, m[i].failures(), "{at}");
                assert_eq!(a.booked, m[i].booked.len() as u64, "{at}");
                assert_eq!(a.last.map(|t| t.0), m[i].from, "{at}");
                if a.failures > 3 {
                    seen[8] += 1;
                }
            }
        }
    }

    #[test]
    fn random_orders_leave_the_count_that_the_rules_say() {
        let mut seen = [0; 9];
        for seed in 1..=4_000 {
            let mut s = MemoryStore::default();
            operators(&mut s);
            walk(seed, s, &mut seen);
        }
        for seed in 1..=60 {
            let home = Home::new("walk");
            walk(seed, home.store(), &mut seen);
        }
        assert!(seen.iter().all(|n| *n > 1_000), "{seen:?}");
    }
}
