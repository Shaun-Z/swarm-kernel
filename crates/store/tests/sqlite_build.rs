//! How the bundled SQLite was built.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    #[test]
    fn sqlite_keeps_no_memory_statistics() {
        let db = Connection::open_in_memory().unwrap();
        let mut stmt = db.prepare("PRAGMA compile_options").unwrap();
        let options: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            options.iter().any(|o| o == "DEFAULT_MEMSTATUS=0"),
            "SQLite was built without -DSQLITE_DEFAULT_MEMSTATUS=0. It is set as LIBSQLITE3_FLAGS \
             in .cargo/config.toml, which a LIBSQLITE3_FLAGS in the environment replaces and a \
             build started outside the repository does not read. SQLite has: {options:?}"
        );
    }
}
