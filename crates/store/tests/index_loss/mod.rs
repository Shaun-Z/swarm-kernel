//! An index that has lost the entry of a row.

use rusqlite::Connection;

/// Takes one row out of one index. The row is deleted and written again, while the index
/// stands for that of a helper table, which gets the entry instead.
pub fn lose(raw: impl Fn() -> Connection, index: &str, table: &str, row: i64) {
    let db = raw();
    let texts = |sql: &str| -> Vec<String> {
        let mut stmt = db.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    };
    let columns = texts(&format!("SELECT name FROM pragma_table_info('{table}')"));
    let columns = columns.join(", ");
    let n = texts(&format!(
        "SELECT CAST(seqno AS TEXT) FROM pragma_index_info('{index}')"
    ))
    .len();
    let keys: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
    let keys = keys.join(", ");
    db.execute_batch(&format!(
        "CREATE TABLE helper ({keys}, UNIQUE ({keys}));
         CREATE TABLE kept AS SELECT rowid AS id, {columns} FROM {table} WHERE rowid = {row};
         DELETE FROM {table} WHERE rowid = {row};"
    ))
    .unwrap();
    let root = |name: &str| -> i64 {
        let sql = "SELECT rootpage FROM sqlite_schema WHERE name = ?1";
        db.query_row(sql, [name], |r| r.get(0)).unwrap()
    };
    let (own, other) = (root(index), root("sqlite_autoindex_helper_1"));
    drop(db);
    let point = |to: i64| {
        let db = raw();
        let version: i64 = db
            .query_row("PRAGMA schema_version", [], |r| r.get(0))
            .unwrap();
        db.execute_batch(&format!(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET rootpage = {to} WHERE name = '{index}';
             PRAGMA schema_version = {}",
            version.wrapping_add(1)
        ))
        .unwrap();
    };
    point(other);
    raw()
        .execute_batch(&format!(
            "INSERT INTO {table} (rowid, {columns}) SELECT id, {columns} FROM kept"
        ))
        .unwrap();
    point(own);
    raw()
        .execute_batch("DROP TABLE helper; DROP TABLE kept")
        .unwrap();
}
