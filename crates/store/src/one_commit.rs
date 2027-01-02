//! Which reads see the same commit. Another process writes while a kernel serves: `principal
//! revoke`, for example, moves sessions from one table to another. Two statements that read on
//! both sides of such a write disagree, and that must not pass for damage.
//!
//! - One read of the store ([`SqliteStore::read`]) is always one commit, however many statements
//!   it has.
//! - Between [`DamageStore::read_together`] with `true` and with `false`, so for a whole request,
//!   all reads up to a write see one commit, and all reads after it another one.
//!
//! A transaction that is open and belongs to nobody is what a failed ROLLBACK left. It holds
//! writes of a call that failed, so it is only ever rolled back, and nothing is read or written
//! before that has worked ([`SqliteStore::end_left_over`]).
//!
//! [`DamageStore::read_together`]: swarm_kernel_core::traits::DamageStore::read_together

use std::cell::Cell;

use rusqlite::Connection;
use swarm_kernel_core::traits::StoreError;

use crate::{SqliteStore, sql_err};

/// The read transaction that this module has open on the connection. Held writes are one commit
/// already and are not in here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Open {
    #[default]
    Nothing,
    /// Of one read. A read inside it belongs to it.
    One,
    /// Of a request. It stays open until a write or the end of the request.
    Together,
    /// Of the whole time in which a ledger is open to be read only, or of the checks when it is
    /// opened. Whoever opened it ends it, and no read or write does.
    Kept,
    /// What is open could not be ended. It may be old, or a part of what failed: nothing reads,
    /// writes or commits in it.
    Stuck,
}

#[derive(Debug, Default)]
pub(crate) struct Reads {
    open: Cell<Open>,
    together: Cell<bool>,
}

impl Reads {
    /// Whether the transaction that is open, or about to begin, is of whoever opens the ledger.
    pub(crate) fn keep(&self, on: bool) {
        self.open.set(if on { Open::Kept } else { Open::Nothing });
    }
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
    /// held writes or another such read it belongs to them. When SQLite ended the read of a
    /// request by itself, the request reads nothing more: it would go on in another commit. A
    /// write of it still goes on, because it takes the newest commit and compares again.
    pub fn at_one_commit<T>(&self, read: impl FnOnce() -> T) -> Result<T, StoreError> {
        self.still_held()?;
        if self.reads.open.get() == Open::Together && self.conn.is_autocommit() {
            return Err(StoreError::Unavailable);
        }
        self.end_left_over()?;
        if !self.conn.is_autocommit() {
            return Ok(read());
        }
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

    /// [`Self::at_one_commit`] for a read of rows. Whatever serves a request reaches the
    /// connection through this or through [`Self::write`], never alone: what a failed call left
    /// open would be read as if it were stored (`tests/one_way_in.rs`).
    pub(crate) fn look<T>(&self, read: impl FnOnce(&Connection) -> T) -> Result<T, StoreError> {
        self.at_one_commit(|| read(&self.conn))
    }

    /// Ends the read transaction if one is open. A write does this first: it takes the lock on
    /// the newest commit and compares again what it rests on.
    pub(crate) fn end_reads(&self) -> Result<(), StoreError> {
        if !matches!(self.reads.open.get(), Open::One | Open::Together) {
            return self.end_left_over();
        }
        let done = if self.conn.is_autocommit() {
            Ok(())
        } else {
            self.run("COMMIT")
        };
        self.reads.open.set(Open::Nothing);
        self.end_left_over()?;
        done
    }

    /// Rolls back a transaction that belongs to no read and to no held writes. While it cannot be
    /// rolled back, nothing is read or written.
    pub(crate) fn end_left_over(&self) -> Result<(), StoreError> {
        if self.held || !matches!(self.reads.open.get(), Open::Nothing | Open::Stuck) {
            return Ok(());
        }
        if !self.conn.is_autocommit() {
            let _ = self.run("ROLLBACK");
        }
        if !self.conn.is_autocommit() {
            self.reads.open.set(Open::Stuck);
            return Err(StoreError::Unavailable);
        }
        self.reads.open.set(Open::Nothing);
        Ok(())
    }

    /// One write among held ones, as a savepoint: when it fails, the others stay as they were.
    /// When it cannot be undone alone, all of them are lost.
    pub(crate) fn within_held<T>(
        &self,
        write: impl FnOnce() -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.run("SAVEPOINT held")?;
        let done = write().and_then(|out| self.run("RELEASE held").map(|()| out));
        if done.is_err() {
            if self.run("ROLLBACK TO held").is_err() {
                self.reads.open.set(Open::Stuck);
            }
            // Undone already. What stays open is empty and ends with the held writes.
            let _ = self.run("RELEASE held");
        }
        done
    }

    /// Held writes are one transaction from the first read to the commit. After some errors, such
    /// as a failed read of the file or too little memory, SQLite rolls a transaction back by
    /// itself. What was written is gone then, and the next statement would begin another
    /// transaction or commit alone. The same holds when one of the writes failed and is still
    /// among them. So nothing more is read or written until the writes are released, and that
    /// cannot end well. A ledger that is open to be read only reads nothing more either, because
    /// it would see another commit.
    pub(crate) fn still_held(&self) -> Result<(), StoreError> {
        let lost = self.conn.is_autocommit();
        match self.reads.open.get() {
            Open::Stuck if self.held => Err(StoreError::Unavailable),
            Open::Kept if lost => Err(StoreError::Unavailable),
            _ if self.held && lost => Err(StoreError::Unavailable),
            _ => Ok(()),
        }
    }

    /// A `BEGIN IMMEDIATE` failed. It can do so in its last step, and then the transaction is
    /// open and has the write lock, which no other process could get until this one ends.
    pub(crate) fn not_begun(&self, e: &rusqlite::Error) -> StoreError {
        // What fails here is tried again before the next read or write.
        let _ = self.end_left_over();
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
        done.map_err(|e| {
            let number = e.sqlite_error().map(|f| f.extended_code);
            crate::codec::LAST_FAILURE.set(number);
            StoreError::Unavailable
        })
    }
}
