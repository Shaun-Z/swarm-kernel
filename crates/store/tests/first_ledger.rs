//! A kernel can die at any moment while it makes the first ledger of a home. Nothing was
//! stored yet, so the next command that writes begins again (SPEC §15.13).

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use rusqlite::Connection;
    use swarm_kernel_core::traits::{FaultInjector, NoFaults, PrincipalStore};
    use swarm_kernel_store::{DB_FILE, OpenError, SqliteStore};
    use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};

    /// Its name, the bytes of the ledger, and those of its journal.
    type Moment = (&'static str, Vec<u8>, Option<Vec<u8>>);
    type Open = fn(&Path) -> Result<SqliteStore, OpenError>;

    fn faults() -> Arc<dyn FaultInjector> {
        Arc::new(NoFaults)
    }

    /// Every way to open a ledger for writing.
    const OPENINGS: [(&str, Open); 5] = [
        ("open", |d| SqliteStore::open(d, faults())),
        ("serve", |d| SqliteStore::open_to_serve(d, faults())),
        ("beside", |d| {
            SqliteStore::open_beside_damage(d, faults(), true)
        }),
        ("rotate", |d| SqliteStore::open_to_rotate(d, faults(), true)),
        ("revoke", |d| SqliteStore::open_to_revoke(d, faults(), true)),
    ];

    fn file(dir: &Path, suffix: &str) -> PathBuf {
        dir.join(format!("{DB_FILE}{suffix}"))
    }

    fn put(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// The journal of a write that changed no page of a file with `pages` pages. SQLite calls
    /// it hot, because no process holds a lock on the file.
    fn journal(pages: u32) -> Vec<u8> {
        let mut bytes = vec![0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
        for number in [0, 7, pages, 512, 4096] {
            bytes.extend(u32::to_be_bytes(number));
        }
        bytes.resize(512, 0);
        bytes
    }

    /// What `sql` leaves in a new file.
    fn made(sql: &str) -> Vec<u8> {
        let dir = DirGuard(temp_store_dir().unwrap());
        let path = dir.0.join("made");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(sql).unwrap();
        c.close().unwrap();
        std::fs::read(path).unwrap()
    }

    #[test]
    fn every_moment_of_the_first_opening_can_be_the_last() {
        let page = made("PRAGMA journal_mode = WAL");
        assert_eq!(page.len(), 4096);
        let moments: [Moment; 4] = [
            ("the file is made", vec![], None),
            ("the journal is made", vec![], Some(journal(0))),
            ("page 1 is written", page.clone(), Some(journal(0))),
            ("the journal is gone", page, None),
        ];
        for (moment, ledger, journal) in moments {
            for (name, open) in OPENINGS {
                let dir = DirGuard(temp_store_dir().unwrap());
                put(&file(&dir.0, ""), &ledger);
                if let Some(journal) = &journal {
                    put(&file(&dir.0, "-journal"), journal);
                }
                // A command that only reads leaves that to the others, and says so.
                let read = SqliteStore::open_read_only(&dir.0, faults()).map(drop);
                let unfinished = !ledger.is_empty() && journal.is_some();
                let want = if unfinished {
                    OpenError::Unfinished
                } else {
                    OpenError::Missing
                };
                assert_eq!(read, Err(want), "{moment}");
                assert_eq!(std::fs::read(file(&dir.0, "")).unwrap(), ledger, "{moment}");
                for time in ["first", "second"] {
                    let s = open(&dir.0).unwrap_or_else(|e| panic!("{moment}, {name}: {e}"));
                    assert_eq!(s.principals().unwrap(), [], "{moment}, {name}, {time}");
                }
                assert!(!file(&dir.0, "-journal").exists(), "{moment}, {name}");
                SqliteStore::open_read_only(&dir.0, faults()).unwrap();
            }
        }
    }

    /// A build of the same schema number without a table is another kernel's too. A command that
    /// went on would fail at the first write of that table.
    #[test]
    fn a_ledger_without_a_table_of_this_kernel_is_refused() {
        for (name, open) in OPENINGS {
            let dir = DirGuard(temp_store_dir().unwrap());
            drop(open(&dir.0).unwrap());
            let db = Connection::open(file(&dir.0, "")).unwrap();
            db.execute_batch("DROP TABLE paseo_handed_back").unwrap();
            drop(db);
            let got = open(&dir.0).map(drop).unwrap_err();
            assert_eq!(got, OpenError::OtherSchema, "{name}");
            let got = SqliteStore::open_read_only(&dir.0, faults()).map(drop);
            assert_eq!(got, Err(OpenError::OtherSchema), "{name}");
        }
    }

    /// A journal opens no door: what SQLite leaves is looked at like every other file.
    #[test]
    fn a_ledger_of_another_kernel_stays_refused_beside_a_journal() {
        let old = made(include_str!("fixtures/ledger-v23.sql"));
        let pages = u32::try_from(old.len() / 4096).unwrap();
        let other = made("CREATE TABLE t (a); PRAGMA user_version = 24");
        let two = u32::try_from(other.len() / 4096).unwrap();
        for (name, open) in OPENINGS {
            for (ledger, pages) in [(&old, pages), (&other, two)] {
                let dir = DirGuard(temp_store_dir().unwrap());
                put(&file(&dir.0, ""), ledger);
                put(&file(&dir.0, "-journal"), &journal(pages));
                let got = open(&dir.0).map(drop).unwrap_err();
                if pages == two {
                    assert_eq!(got, OpenError::OtherSchema, "{name}");
                } else {
                    assert!(matches!(got, OpenError::Incompatible(_)), "{name}: {got}");
                }
                assert_eq!(&std::fs::read(file(&dir.0, "")).unwrap(), ledger, "{name}");
            }
        }
    }

    /// The journal is a file of the ledger: nobody else may write what goes back into it.
    #[cfg(unix)]
    #[test]
    fn a_journal_that_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = DirGuard(temp_store_dir().unwrap());
        put(&file(&dir.0, ""), &made("PRAGMA journal_mode = WAL"));
        let path = file(&dir.0, "-journal");
        put(&path, &journal(0));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        let got = SqliteStore::open(&dir.0, faults()).map(drop);
        assert!(matches!(got, Err(OpenError::UnsafeFile(_))), "{got:?}");
        assert!(path.exists());
    }
}
