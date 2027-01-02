//! Independent tests of how a ledger is opened (SPEC §15.13): the file can be exchanged between
//! the look at it and the opening for writing. Without Paseo.

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use swarm_kernel_core::traits::{FaultInjector, InjectedFault, NoFaults};
    use swarm_kernel_store::{OpenError, SqliteStore, points};
    use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};

    type Opened = Result<SqliteStore, OpenError>;
    type Open = fn(&Path, Arc<dyn FaultInjector>) -> Opened;

    /// Every opening that can write.
    const OPENINGS: [(&str, Open); 5] = [
        ("open", |d, f| SqliteStore::open(d, f)),
        ("to serve", |d, f| SqliteStore::open_to_serve(d, f)),
        ("beside damage", |d, f| {
            SqliteStore::open_beside_damage(d, f, true)
        }),
        ("to rotate", |d, f| SqliteStore::open_to_rotate(d, f, true)),
        ("to revoke", |d, f| SqliteStore::open_to_revoke(d, f, true)),
    ];

    /// Puts another file in the place of the ledger after the first look.
    struct Exchange {
        from: PathBuf,
        to: PathBuf,
        done: AtomicU32,
    }

    impl FaultInjector for Exchange {
        fn check(&self, point: &'static str) -> Result<(), InjectedFault> {
            if point == points::OPEN_AFTER_LOOK {
                std::fs::rename(&self.from, &self.to).expect("rename");
                self.done.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }
    }

    fn file(dir: &Path) -> PathBuf {
        dir.join("ledger.sqlite3")
    }

    /// A ledger file next to the real one, made by `sql`.
    fn made(dir: &Path, sql: &str) -> PathBuf {
        let path = dir.join("other");
        let db = Connection::open(&path).expect("open");
        db.execute_batch(sql).expect("sql");
        drop(db);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        path
    }

    type Other = (&'static str, String, fn(&OpenError) -> bool);

    /// An older ledger, one of this kernel under a wrong number, and tables of somebody else,
    /// come after a sound ledger, or where there was none, was looked at. No opening goes on
    /// with them, and each file keeps its bytes.
    #[test]
    fn a_file_that_comes_after_the_look_is_refused() {
        let sound = DirGuard(temp_store_dir().unwrap());
        drop(SqliteStore::open(&sound.0, Arc::new(NoFaults)).unwrap());
        let tables: String = Connection::open(file(&sound.0))
            .unwrap()
            .query_row(
                "SELECT group_concat(sql, ';') FROM sqlite_schema
                 WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let old = include_str!("fixtures/ledger-v23.sql").to_owned();
        let others: [Other; 4] = [
            ("older", old, |e| matches!(e, OpenError::Incompatible(_))),
            (
                "wrong number",
                format!("{tables}; PRAGMA user_version = 23"),
                |e| matches!(e, OpenError::WrongNumber(23)),
            ),
            (
                "newer",
                "CREATE TABLE t (x); PRAGMA user_version = 25".to_owned(),
                |e| matches!(e, OpenError::NewerVersion(25)),
            ),
            ("foreign", "CREATE TABLE t (x)".to_owned(), |e| {
                matches!(e, OpenError::Corrupt)
            }),
        ];
        for (name, open) in OPENINGS {
            for (what, sql, right) in &others {
                for missing in [false, true] {
                    let case = format!("{name}, {what}, missing {missing}");
                    let dir = DirGuard(temp_store_dir().unwrap());
                    if !missing {
                        drop(SqliteStore::open(&dir.0, Arc::new(NoFaults)).unwrap());
                    }
                    let from = made(&dir.0, sql);
                    let bytes = std::fs::read(&from).unwrap();
                    let exchange = Arc::new(Exchange {
                        from,
                        to: file(&dir.0),
                        done: AtomicU32::new(0),
                    });
                    let refused = open(&dir.0, exchange.clone()).err();
                    assert_eq!(exchange.done.load(Ordering::Relaxed), 1, "{case}");
                    let refused = refused.unwrap_or_else(|| panic!("{case}: it was opened"));
                    assert!(right(&refused), "{case}: {refused:?}");
                    assert!(
                        std::fs::read(file(&dir.0)).unwrap() == bytes,
                        "{case}: the refusal changed the file"
                    );
                }
            }
        }
    }
}
