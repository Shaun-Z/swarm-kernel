//! Which reads see the same commit. Another process writes while a kernel serves: `principal
//! revoke`, for example, moves sessions from one table to another. Two statements that read on
//! both sides of such a write disagree, and that must not pass for damage.
//!
//! - One read of the store ([`SqliteStore::read`]) is always one commit, however many statements
//!   it has.
//! - Between [`DamageStore::read_together`] with `true` and with `false`, so for a whole request,
//!   all reads up to a write see one commit, and all reads after it another one.
//!
//! [`DamageStore::read_together`]: swarm_kernel_core::traits::DamageStore::read_together

use std::cell::Cell;

use swarm_kernel_core::traits::StoreError;

use crate::{SqliteStore, sql_err};

/// The read transaction that this module has open on the connection. A transaction that somebody
/// else opened, such as held writes, is one commit already and is not in here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Open {
    #[default]
    Nothing,
    /// Of one read. A read inside it belongs to it.
    One,
    /// Of a request. It stays open until a write or the end of the request.
    Together,
    /// It could not be ended, so it may be old. Nothing reads or writes in it.
    Stuck,
}

#[derive(Debug, Default)]
pub(crate) struct Reads {
    open: Cell<Open>,
    together: Cell<bool>,
}

#[cfg(feature = "test-fixtures")]
impl Reads {
    /// Nobody reads, and no request is running.
    pub(crate) fn idle(&self) -> bool {
        self.open.get() == Open::Nothing && !self.together.get()
    }
}

/// Ends the transaction of one read, also when the read fails or unwinds.
struct One<'a>(&'a SqliteStore);

impl Drop for One<'_> {
    fn drop(&mut self) {
        // What fails here is tried again before the next read or write.
        let _ = self.0.end_reads();
    }
}

impl SqliteStore {
    /// Everything that `read` reads comes from one commit, also while a kernel writes. Inside
    /// held writes or another such read it belongs to them.
    pub fn at_one_commit<T>(&self, read: impl FnOnce() -> T) -> Result<T, StoreError> {
        if self.reads.open.get() == Open::Stuck {
            self.end_reads()?;
        }
        if !self.conn.is_autocommit() {
            return Ok(read());
        }
        self.still_held()?;
        let together = self.reads.together.get();
        self.reads
            .open
            .set(if together { Open::Together } else { Open::One });
        if let Err(e) = self.run("BEGIN") {
            // It can fail in its last step, and then the transaction is open.
            self.end_reads()?;
            return Err(e);
        }
        if together {
            return Ok(read());
        }
        let one = One(self);
        let out = read();
        self.end_reads()?;
        drop(one);
        Ok(out)
    }

    /// Ends the read transaction if one is open. A write does this first: it takes the lock on
    /// the newest commit and compares again what it rests on.
    pub(crate) fn end_reads(&self) -> Result<(), StoreError> {
        if self.reads.open.get() == Open::Nothing {
            return Ok(());
        }
        let done = if self.conn.is_autocommit() {
            Ok(())
        } else {
            self.run("COMMIT")
        };
        if !self.conn.is_autocommit() {
            let _ = self.run("ROLLBACK");
        }
        if !self.conn.is_autocommit() {
            self.reads.open.set(Open::Stuck);
            return Err(StoreError::Unavailable);
        }
        self.reads.open.set(Open::Nothing);
        done
    }

    /// Held writes are one transaction from the first read to the commit. After some errors, such
    /// as a failed read of the file or too little memory, SQLite rolls a transaction back by
    /// itself. What was written is gone then, and the next statement would begin another
    /// transaction or commit alone. So nothing more is read or written until the writes are
    /// released, and that cannot end well.
    pub(crate) fn still_held(&self) -> Result<(), StoreError> {
        if self.held && self.conn.is_autocommit() {
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }

    /// A `BEGIN IMMEDIATE` failed. It can do so in its last step, and then the transaction is
    /// open and has the write lock, which no other process could get until this one ends.
    pub(crate) fn not_begun(&self, e: &rusqlite::Error) -> StoreError {
        if !self.conn.is_autocommit() {
            self.reads.open.set(Open::One);
            // What fails here is tried again before the next read or write.
            let _ = self.end_reads();
        }
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy) => StoreError::Locked,
            _ => sql_err(e),
        }
    }

    /// See [`swarm_kernel_core::traits::DamageStore::read_together`].
    pub(crate) fn together(&self, on: bool) -> bool {
        if !on && self.reads.open.get() == Open::Together {
            // What fails here is tried again before the next read or write.
            let _ = self.end_reads();
        }
        self.reads.together.replace(on)
    }

    /// A transaction that does not begin or end says nothing about the ledger.
    fn run(&self, sql: &str) -> Result<(), StoreError> {
        let done = self.conn.execute_batch(sql);
        done.map_err(|_| StoreError::Unavailable)
    }
}
