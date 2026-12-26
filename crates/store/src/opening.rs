//! What a file is that a command wants to open (SPEC §15.13). Every opening asks here first:
//! the number of the schema alone says too little, because a number can be damaged, and other
//! builds of one version can have other tables.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};
use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::ids::SwarmId;

use crate::OpenError;
use crate::codec::sql_err;
use crate::schema::{FIRST, VERSION, make};
use crate::start::readable;

/// A ledger that this kernel can go on with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// An empty file.
    New,
    /// The tables of this version, under its number.
    Ledger(u32),
}

/// A ledger from before [`FIRST`]. It is never upgraded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OldLedger {
    pub version: i64,
    /// `None`: nobody can say which Swarms it has.
    pub swarms: Option<OldSwarms>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OldSwarms {
    pub named: Vec<OldSwarm>,
    /// Rows without a readable ID.
    pub unreadable: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OldSwarm {
    pub id: SwarmId,
    /// `None`: it does not read, or the ledger is from before it was stored.
    pub authority: Option<Authority>,
    /// Made by `swarm.create`, so no host can take it back.
    pub created: bool,
}

/// How many Swarms the message names.
const NAMED: usize = 20;

impl std::fmt::Display for OldLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the ledger has schema version {}, from before protocol 0.4. This kernel does not read \
             or upgrade it, and the ledger is as it was. Use a new kernel home",
            self.version
        )?;
        let Some(swarms) = &self.swarms else {
            return write!(
                f,
                ". Which swarms the ledger has cannot be read. {BEFORE_LEAVING}"
            );
        };
        if swarms.named.is_empty() && swarms.unreadable == 0 {
            return f.write_str(". The ledger has no swarm");
        }
        if swarms.named.is_empty() {
            let (n, s) = (
                swarms.unreadable,
                if swarms.unreadable == 1 { "" } else { "s" },
            );
            return write!(
                f,
                ". The ledger has {n} swarm{s} without a readable ID. {BEFORE_LEAVING}"
            );
        }
        f.write_str(". The ledger has these swarms: ")?;
        for (n, s) in swarms.named.iter().take(NAMED).enumerate() {
            let state = match (s.authority, s.created) {
                (Some(Authority::Kernel), true) => "created here",
                (Some(Authority::Kernel), false) => "under the kernel",
                (Some(Authority::Native), _) => "native",
                (None, _) => "authority unknown",
            };
            write!(f, "{}{} ({state})", if n > 0 { ", " } else { "" }, s.id)?;
        }
        let more = swarms.named.len().saturating_sub(NAMED);
        if more > 0 {
            write!(f, " and {more} more")?;
        }
        if swarms.unreadable > 0 {
            write!(f, ", and {} without a readable ID", swarms.unreadable)?;
        }
        if swarms.unreadable == 0
            && (swarms.named.iter()).all(|s| s.authority == Some(Authority::Native))
        {
            return f.write_str(". None of them is under the kernel");
        }
        write!(f, ". {BEFORE_LEAVING}")
    }
}

/// What has to happen with the old kernel first. It does not say how to stop that kernel: it
/// may be working.
const BEFORE_LEAVING: &str = "Hand every swarm that is under the kernel back to its host first, \
     with the kernel that wrote this ledger. Keep that kernel and this home until the host has \
     consumed the hand-back record, because this kernel cannot show it. A swarm that was created \
     in the ledger has no host to go back to: end its work with the old kernel";

/// Type, name, table and text of every object in a schema.
type SchemaText = BTreeSet<(String, String, String, Option<String>)>;

/// Everything the schema of `c` says, without the pages.
fn schema_text(c: &Connection) -> rusqlite::Result<SchemaText> {
    let mut stmt = c.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema")?;
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect()
}

/// What this kernel makes for each version. It is the same for every ledger of this process.
fn made() -> Result<&'static [(u32, SchemaText)], OpenError> {
    static MADE: OnceLock<Vec<(u32, SchemaText)>> = OnceLock::new();
    if let Some(made) = MADE.get() {
        return Ok(made);
    }
    let all = (FIRST..=VERSION)
        .map(|v| {
            let c = Connection::open_in_memory()?;
            make(&c, v)?;
            Ok((v, schema_text(&c)?))
        })
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| open_err(&e))?;
    Ok(MADE.get_or_init(|| all))
}

fn open_err(e: &rusqlite::Error) -> OpenError {
    let code = e.sqlite_error().map(|f| f.extended_code);
    if code == Some(rusqlite::ffi::SQLITE_READONLY_ROLLBACK) {
        return OpenError::Unfinished;
    }
    OpenError::from(sql_err(e))
}

/// What the database of `c` is. The schema has to be the one that this kernel makes, word for
/// word: a changed rule would let broken values pass, and a changed index or trigger would
/// hide rows or let them be changed.
pub(crate) fn look(c: &Connection) -> Result<Found, OpenError> {
    let number: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| open_err(&e))?;
    let tables = schema_text(c).map_err(|e| open_err(&e))?;
    let made = made()?.iter().find(|(_, text)| *text == tables);
    match (number, made) {
        (n, Some((v, _))) if n == i64::from(*v) => Ok(Found::Ledger(*v)),
        (n, Some(_)) => Err(OpenError::WrongNumber(n)),
        (0, None) if tables.is_empty() => Ok(Found::New),
        (n, None) if (1..i64::from(FIRST)).contains(&n) => {
            Err(OpenError::Incompatible(OldLedger {
                version: n,
                swarms: old_swarms(c).ok(),
            }))
        }
        (n, None) if n > i64::from(VERSION) => Err(OpenError::NewerVersion(n)),
        (n, None) if n >= i64::from(FIRST) => Err(OpenError::OtherSchema),
        _ => Err(OpenError::Corrupt),
    }
}

/// The Swarms of an old ledger. Its tables can be of any earlier version, and damaged.
fn old_swarms(c: &Connection) -> rusqlite::Result<OldSwarms> {
    let mut found = OldSwarms::default();
    let mut stmt = c.prepare("SELECT swarm_id FROM swarms NOT INDEXED ORDER BY rowid")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        match readable::<SwarmId>(row, 0) {
            Some(id) => found.named.push(OldSwarm {
                id,
                authority: None,
                created: false,
            }),
            None => found.unreadable = found.unreadable.saturating_add(1),
        }
    }
    // Before schema 6 every Swarm was `native`, and before schema 16 none was created.
    let columns: BTreeSet<String> = c
        .prepare("SELECT name FROM pragma_table_info('swarm_authority')")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if columns.is_empty() {
        for s in &mut found.named {
            s.authority = Some(Authority::Native);
        }
        return Ok(found);
    }
    let created = if columns.contains("origin") {
        "origin IS NOT 'registered'"
    } else {
        "FALSE"
    };
    let sql = format!("SELECT swarm_id, authority, {created} FROM swarm_authority NOT INDEXED");
    let mut stmt = c.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = readable::<SwarmId>(row, 0);
        if let Some(s) = found.named.iter_mut().find(|s| Some(s.id) == id) {
            s.authority = (row.get::<_, String>(1).ok()).and_then(|a| Authority::parse(&a));
            s.created = row.get(2)?;
        }
    }
    Ok(found)
}

/// A connection that leaves the file as it is when it closes. SQLite would else move the
/// commits of a left-over `-wal` into it, also after a refusal.
pub(crate) fn untouched(path: &Path, flags: OpenFlags) -> Result<Connection, OpenError> {
    let c = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|e| open_err(&e))?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(|e| open_err(&e))?;
    c.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| open_err(&e))?;
    Ok(c)
}

/// [`look`] in one read transaction of `c`.
pub(crate) fn look_at_one_commit(c: &Connection) -> Result<Found, OpenError> {
    c.execute_batch("BEGIN").map_err(|e| open_err(&e))?;
    let found = look(c);
    c.execute_batch("ROLLBACK").map_err(|e| open_err(&e))?;
    found
}
