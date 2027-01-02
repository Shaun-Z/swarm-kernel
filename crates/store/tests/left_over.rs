//! H1-GROWTH-3 (#2634): a write transaction that failed and could not be rolled back at once.
//! What it wrote is not stored, so nobody may read it, and no later write may take it along.
//! SQLite is stopped at each of its steps, and at the following ones too, so that the ROLLBACK
//! fails as well.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use rusqlite::Connection;
    use swarm_kernel_core::traits::{NoFaults, PrincipalRef, PrincipalStore, StoreError, WallMs};
    use swarm_kernel_store::{DB_FILE, SqliteStore};
    use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NEW: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const LATER: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    /// So many steps in a row are stopped: the failing statement, and what ends its transaction.
    const LENGTHS: [u64; 6] = [1, 2, 3, 4, 5, u64::MAX];

    /// What the store is asked for after the call.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Then {
        Read,
        Write,
        /// The steps that are stopped may reach into this read, so that the left-over cannot be
        /// ended before it either.
        ReadWhileItFails,
    }

    fn id(id: &str) -> PrincipalRef {
        PrincipalRef::Operator(id.parse().unwrap())
    }

    /// Two writes with one meaning each: the first makes `NEW`, the second changes `OP`.
    fn make(s: &mut SqliteStore) -> Result<(), StoreError> {
        s.create_principal(id(NEW), None, [2; 32], WallMs(2))
    }

    fn rotate(s: &mut SqliteStore) -> Result<(), StoreError> {
        s.rotate_principal(&id(OP), [3; 32], WallMs(3)).map(drop)
    }

    fn ledger() -> DirGuard {
        let dir = DirGuard(temp_store_dir().unwrap());
        let mut s = SqliteStore::open(&dir.0, Arc::new(NoFaults)).unwrap();
        s.create_principal(id(OP), None, [1; 32], WallMs(1))
            .unwrap();
        s.checkpoint().unwrap();
        dir
    }

    /// What another process sees: whether `NEW` is stored, and how often `OP` was rotated. Each
    /// write is seen with its line in the audit or not at all.
    fn stored(dir: &Path) -> (bool, bool) {
        let db = Connection::open(dir.join(DB_FILE)).unwrap();
        let one = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        let new = one(&format!(
            "SELECT count(*) FROM principals WHERE principal_id = '{NEW}'"
        ));
        let rotated = one(&format!(
            "SELECT epoch > 1 FROM principals WHERE principal_id = '{OP}'"
        ));
        let later = one(&format!(
            "SELECT count(*) FROM principals WHERE principal_id = '{LATER}'"
        ));
        let lines = one("SELECT count(*) FROM audit");
        assert_eq!(lines, 1 + new + rotated + later, "a write in halves");
        (new == 1, rotated == 1)
    }

    /// The same, as the store itself sees it.
    fn seen(s: &SqliteStore) -> Result<(bool, bool), StoreError> {
        let op = s.principal(&id(OP))?.unwrap();
        let new = s.principal(&id(NEW))?;
        Ok((new.is_some(), op.epoch > 1))
    }

    /// Runs `call` with each step stopped, for each of the [`LENGTHS`]. After it nothing fails
    /// any more, and what the store reads and writes next has to rest on what is stored.
    /// `whole`: a call that answers has stored its writes.
    fn at_every_step(
        whole: bool,
        call: impl Fn(&mut SqliteStore) -> Result<(), StoreError> + Sync,
    ) {
        let ledger = ledger();
        std::thread::scope(|s| {
            for length in LENGTHS {
                let (ledger, call) = (&ledger, &call);
                s.spawn(move || {
                    let mut at = 1;
                    while stopped(whole, &ledger.0, at, length, call) {
                        at += 1;
                    }
                    assert!(at > 20, "{at}");
                });
            }
        });
    }

    /// Whether the call had a step `at`.
    fn stopped(
        whole: bool,
        ledger: &Path,
        at: u64,
        length: u64,
        call: impl Fn(&mut SqliteStore) -> Result<(), StoreError>,
    ) -> bool {
        let mut reached = true;
        for then in [Then::Read, Then::Write, Then::ReadWhileItFails] {
            let dir = DirGuard(temp_store_dir().unwrap());
            std::fs::copy(ledger.join(DB_FILE), dir.0.join(DB_FILE)).unwrap();
            let mut store = SqliteStore::open(&dir.0, Arc::new(NoFaults)).unwrap();
            // 0 is before the call and after it.
            let step = Arc::new(AtomicU64::new(0));
            let here = Arc::clone(&step);
            let handler = move || {
                let n = here.load(Relaxed);
                if n > 0 {
                    here.store(n + 1, Relaxed);
                }
                n >= at && n - at < length
            };
            store.at_each_step(handler).unwrap();
            step.store(1, Relaxed);
            let answer = call(&mut store);
            reached = step.load(Relaxed) > at;
            let what = format!("step {at}, {length} stopped, then {then:?}: {answer:?}");
            if then == Then::ReadWhileItFails {
                let found = seen(&store);
                step.store(0, Relaxed);
                let kept = Ok(stored(&dir.0));
                assert!(found.is_err() || found == kept, "{what}: {found:?}");
            }
            step.store(0, Relaxed);
            let kept = stored(&dir.0);
            assert!(!whole || answer.is_err() || kept.0, "{what}");
            if length == 1 {
                // The ROLLBACK works, and at once: no other process has to wait.
                let db = Connection::open(dir.0.join(DB_FILE)).unwrap();
                db.busy_timeout(std::time::Duration::ZERO).unwrap();
                let free = db.execute_batch("BEGIN IMMEDIATE; ROLLBACK");
                assert_eq!(free, Ok(()), "{what}");
            }
            if then == Then::Write {
                let later = store.create_principal(id(LATER), None, [4; 32], WallMs(4));
                assert_eq!(later, Ok(()), "{what}");
                assert_eq!(stored(&dir.0), kept, "{what}");
            }
            assert_eq!(seen(&store), Ok(kept), "{what}");
            // The repeat hears what is so.
            let again = if kept.0 {
                Err(StoreError::Conflict)
            } else {
                Ok(())
            };
            assert_eq!(make(&mut store), again, "{what}");
            assert_eq!(stored(&dir.0), (true, kept.1), "{what}");
        }
        reached
    }

    /// A ledger that is open to be read only shows one commit as long as it is open, also after
    /// a read that failed: then the same commit or nothing, and never a newer one.
    #[test]
    fn a_failed_read_of_a_read_only_ledger_moves_it_to_no_other_commit() {
        let ledger = ledger();
        let mut store = SqliteStore::open_read_only(&ledger.0, Arc::new(NoFaults)).unwrap();
        make(&mut SqliteStore::open(&ledger.0, Arc::new(NoFaults)).unwrap()).unwrap();
        let old = Ok((false, false));
        assert_eq!(seen(&store), old);
        let left = store.stop_at_step().unwrap();
        for at in 1.. {
            left.store(at, Relaxed);
            let found = seen(&store);
            if left.swap(0, Relaxed) > 0 {
                assert_eq!(found, old);
                assert!(at > 10, "{at}");
                break;
            }
            assert!(found.is_err(), "step {at}: {found:?}");
            assert_eq!(seen(&store), old, "step {at}");
        }
        // SQLite ends the transaction by itself, as after a failed read of the file.
        store.lose_transaction().unwrap();
        assert_eq!(seen(&store), Err(StoreError::Unavailable));
        assert_eq!(seen(&store), Err(StoreError::Unavailable));
    }

    #[test]
    fn a_write_that_fails_leaves_nothing() {
        at_every_step(true, make);
    }

    /// As a request does it: the first error ends the call.
    #[test]
    fn held_writes_that_fail_leave_nothing() {
        at_every_step(true, |s| {
            s.hold_writes()?;
            let done = make(s).and_then(|()| rotate(s));
            let kept = s.release_writes(done.is_ok());
            done.and(kept)
        });
    }

    /// One write of several may fail and the others stay. Then nothing of it may be among them,
    /// also when it could not be undone alone.
    #[test]
    fn a_held_write_that_fails_is_not_stored_with_the_others() {
        at_every_step(false, |s| {
            s.hold_writes()?;
            let _ = make(s);
            let _ = rotate(s);
            s.release_writes(true)?;
            Ok(())
        });
    }
}
