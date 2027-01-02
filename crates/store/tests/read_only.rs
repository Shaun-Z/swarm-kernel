//! `SqliteStore::open_read_only` (SPEC §12.5 "What stays unchanged", P3-37): it reads
//! the newest commit after a crash, and the bytes of the ledger and its `-wal` stay.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use rusqlite::Connection;
    use swarm_kernel_core::ids::NodeId;
    use swarm_kernel_core::operator::OperatorStore;
    use swarm_kernel_core::traits::{NoFaults, PrincipalRef, PrincipalStore, WallMs};
    use swarm_kernel_store::{DB_FILE, OpenError, SCHEMA_VERSION, SqliteStore};
    use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";

    fn op() -> PrincipalRef {
        PrincipalRef::Operator(OP.parse().unwrap())
    }

    fn dir() -> DirGuard {
        DirGuard(temp_store_dir().unwrap())
    }

    fn file(dir: &Path, suffix: &str) -> PathBuf {
        dir.join(format!("{DB_FILE}{suffix}"))
    }

    /// The ledger and its `-wal`; an absent `-wal` counts as an empty one.
    fn bytes(dir: &Path) -> [Vec<u8>; 2] {
        [
            std::fs::read(file(dir, "")).unwrap(),
            std::fs::read(file(dir, "-wal")).unwrap_or_default(),
        ]
    }

    fn open(dir: &Path) -> Result<SqliteStore, OpenError> {
        SqliteStore::open(dir, Arc::new(NoFaults))
    }

    fn read_only(dir: &Path) -> Result<SqliteStore, OpenError> {
        SqliteStore::open_read_only(dir, Arc::new(NoFaults))
    }

    fn refusal(dir: &Path) -> OpenError {
        read_only(dir).map(drop).unwrap_err()
    }

    fn failures(s: &SqliteStore) -> u32 {
        s.attempts(&OP.parse().unwrap()).unwrap().unwrap().failures
    }

    fn set_failures(c: &Connection, n: u32) {
        c.execute_batch(&format!(
            "PRAGMA foreign_keys = OFF;
             INSERT OR REPLACE INTO operator_passphrase
                 VALUES ('{OP}', 'p', 'r', 1, 1, 1, {n}, {n}, 1)"
        ))
        .unwrap();
    }

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A copy as a power loss leaves it: 1 is in the ledger file, the committed 2 only
    /// in the `-wal`, followed by the written frames of an unfinished transaction.
    fn crashed(with_index: bool) -> DirGuard {
        let (live, copy) = (dir(), dir());
        drop(open(&live.0).unwrap());
        let c = Connection::open(file(&live.0, "")).unwrap();
        c.execute_batch("PRAGMA wal_autocheckpoint=0; PRAGMA cache_size=1")
            .unwrap();
        set_failures(&c, 1);
        c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        set_failures(&c, 2);
        let committed = bytes(&live.0)[1].len();
        c.execute_batch("BEGIN IMMEDIATE; CREATE TABLE junk (a BLOB)")
            .unwrap();
        set_failures(&c, 3);
        c.execute_batch("INSERT INTO junk VALUES (zeroblob(400000))")
            .unwrap();
        for suffix in ["", "-wal", "-shm"] {
            if suffix != "-shm" || with_index {
                std::fs::copy(file(&live.0, suffix), file(&copy.0, suffix)).unwrap();
            }
        }
        assert!(bytes(&copy.0)[1].len() > committed, "unfinished frames");
        copy
    }

    #[test]
    fn after_a_crash_the_newest_commit_is_read_and_the_bytes_stay() {
        for with_index in [true, false] {
            let d = crashed(with_index);
            let before = bytes(&d.0);
            // Twice: the second run finds the index that the first one left.
            for _ in 0..2 {
                let s = read_only(&d.0).unwrap();
                assert_eq!(failures(&s), 2);
                drop(s);
                assert_eq!(bytes(&d.0), before);
            }
            // The fixture tells the cases apart: without its `-wal` the ledger says 1.
            let alone = dir();
            std::fs::copy(file(&d.0, ""), file(&alone.0, "")).unwrap();
            assert_eq!(failures(&read_only(&alone.0).unwrap()), 1);
            // The next ordinary open recovers the ledger as usual.
            assert_eq!(failures(&open(&d.0).unwrap()), 2);
            assert_ne!(bytes(&d.0), before);
        }
    }

    #[test]
    fn after_a_clean_stop_the_bytes_stay_and_the_next_open_works() {
        let d = dir();
        drop(open(&d.0).unwrap());
        let before = bytes(&d.0);
        assert!(!file(&d.0, "-wal").exists());
        drop(read_only(&d.0).unwrap());
        assert_eq!(bytes(&d.0), before);
        for suffix in ["-wal", "-shm"] {
            let left = file(&d.0, suffix);
            if let Ok(m) = std::fs::metadata(left) {
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
            }
        }
        let mut s = open(&d.0).unwrap();
        s.create_principal(op(), None, [1; 32], WallMs(1)).unwrap();
    }

    /// Beside a `serve` other commits go on: every read of one connection sees the ledger
    /// as it was opened.
    #[test]
    fn every_read_sees_the_commit_at_the_open() {
        let d = dir();
        drop(open(&d.0).unwrap());
        let c = Connection::open(file(&d.0, "")).unwrap();
        c.execute_batch("PRAGMA busy_timeout=5000").unwrap();
        set_failures(&c, 1);
        let s = read_only(&d.0).unwrap();
        // Before its first read, and between two reads.
        for n in [2, 3] {
            set_failures(&c, n);
            assert_eq!(failures(&s), 1);
        }
        drop(s);
        assert_eq!(failures(&read_only(&d.0).unwrap()), 3);
    }

    /// Two causes at once: a missing ledger is named, whatever is left beside it.
    #[test]
    fn a_missing_ledger_is_named_before_an_unsafe_file() {
        let d = dir();
        std::fs::write(file(&d.0, "-wal"), b"").unwrap();
        mode(&file(&d.0, "-wal"), 0o644);
        assert_eq!(refusal(&d.0), OpenError::Missing);
        assert!(!file(&d.0, "").exists());
    }

    #[test]
    fn every_write_fails() {
        let d = crashed(true);
        let before = bytes(&d.0);
        let mut s = read_only(&d.0).unwrap();
        s.create_principal(op(), None, [1; 32], WallMs(1))
            .unwrap_err();
        s.rotate_principal(&op(), [2; 32], WallMs(1)).unwrap_err();
        // An `INSERT OR IGNORE`, which the offline commands run first.
        s.node_id(NodeId::from_u128(7)).unwrap_err();
        // Whatever SQLite answers: the `-wal` has commits, and they must not move.
        let _ = s.checkpoint();
        drop(s);
        assert_eq!(bytes(&d.0), before);
    }

    #[test]
    fn a_missing_or_empty_ledger_is_refused_and_not_created() {
        let d = dir();
        assert_eq!(refusal(&d.0), OpenError::Missing);
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 0);
        std::fs::write(file(&d.0, ""), b"").unwrap();
        mode(&file(&d.0, ""), 0o600);
        assert_eq!(refusal(&d.0), OpenError::Missing);
        assert!(bytes(&d.0)[0].is_empty());
    }

    #[test]
    fn another_schema_is_refused_and_not_changed() {
        let old = [
            (1, include_str!("fixtures/ledger-v1.sql")),
            (23, include_str!("fixtures/ledger-v23.sql")),
        ];
        for (version, sql) in old {
            let d = dir();
            let c = Connection::open(file(&d.0, "")).unwrap();
            c.execute_batch(&format!("{sql} PRAGMA user_version = {version}"))
                .unwrap();
            drop(c);
            mode(&file(&d.0, ""), 0o600);
            let before = bytes(&d.0);
            for refused in [refusal(&d.0), open(&d.0).map(drop).unwrap_err()] {
                let OpenError::Incompatible(old) = refused else {
                    panic!("version {version}: {refused:?}");
                };
                assert_eq!(old.version, version);
                assert!(!old.swarms.unwrap().named.is_empty(), "version {version}");
            }
            assert_eq!(bytes(&d.0), before, "version {version}");
        }
        let d = dir();
        drop(open(&d.0).unwrap());
        let newer = SCHEMA_VERSION.saturating_add(1);
        Connection::open(file(&d.0, ""))
            .unwrap()
            .execute_batch(&format!(
                "PRAGMA user_version={newer}; CREATE TABLE later (a)"
            ))
            .unwrap();
        let before = bytes(&d.0);
        assert_eq!(refusal(&d.0), OpenError::NewerVersion(newer.into()));
        assert_eq!(bytes(&d.0), before);
    }

    #[test]
    fn a_damaged_ledger_is_refused() {
        let d = dir();
        drop(open(&d.0).unwrap());
        let mut ledger = bytes(&d.0)[0].clone();
        ledger
            .iter_mut()
            .skip(3 * 4096)
            .take(8192)
            .for_each(|b| *b = 0xff);
        std::fs::write(file(&d.0, ""), &ledger).unwrap();
        assert_eq!(refusal(&d.0), OpenError::Corrupt);
        assert_eq!(bytes(&d.0)[0], ledger);
        std::fs::write(
            file(&d.0, ""),
            b"not a database, but long enough to look at",
        )
        .unwrap();
        assert_eq!(refusal(&d.0), OpenError::Corrupt);
    }

    /// SQLite gives a new `-wal` the mode of the ledger: without the refusal it would
    /// leave one that no later kernel can write.
    #[test]
    fn a_ledger_its_owner_cannot_write_is_refused() {
        for suffix in ["", "-wal", "-shm"] {
            let d = crashed(true);
            let before = bytes(&d.0);
            mode(&file(&d.0, suffix), 0o400);
            assert_eq!(
                refusal(&d.0),
                OpenError::UnsafeFile("not writable by its owner")
            );
            assert_eq!(bytes(&d.0), before);
        }
        let d = dir();
        drop(open(&d.0).unwrap());
        mode(&file(&d.0, ""), 0o400);
        refusal(&d.0);
        assert!(!file(&d.0, "-wal").exists());
        // The directory: the owner probe fails before SQLite is asked.
        mode(&file(&d.0, ""), 0o600);
        mode(&d.0, 0o500);
        let refused = refusal(&d.0);
        mode(&d.0, 0o700);
        assert_eq!(refused, OpenError::UnsafeDirectory("not writable"));
        assert!(!file(&d.0, "-wal").exists());
    }
}
