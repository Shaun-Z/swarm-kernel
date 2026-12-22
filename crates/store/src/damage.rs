//! Which Swarm a damaged row belongs to (SPEC §15.11 "A damaged Swarm").
//!
//! A read that meets an unreadable or contradictory stored row records the Swarm and
//! the kind of row; the service takes the list and stops serving those Swarms. Only a
//! row that was found and does not decode is recorded: never a missing row, never a
//! failed or refused write, and never a value of a request.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension};
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::traits::{Damage, DamageStore, StoreError};

use crate::SqliteStore;
use crate::codec::sql_err;

/// `AND`-able condition: the Swarm in column `$column` is served. `$list` is the bound
/// parameter with [`SqliteStore::left_out`].
macro_rules! served {
    ($column:literal, $list:literal) => {
        concat!(
            $column,
            " NOT IN (SELECT value FROM json_each(",
            $list,
            "))"
        )
    };
}
pub(crate) use served;

/// What a row of a list over all Swarms gave: its Swarm as stored, and its decoding.
pub(crate) type ListRow<T> = rusqlite::Result<(Option<String>, Result<T, StoreError>)>;

impl DamageStore for SqliteStore {
    fn take_damage(&self) -> BTreeSet<Damage> {
        self.damage.take()
    }

    fn leave_out(&mut self, swarms: &BTreeSet<SwarmId>) {
        // IDs are hex text with a prefix: nothing in them needs escaping.
        let ids: Vec<String> = swarms.iter().map(|s| format!("\"{s}\"")).collect();
        self.left_out = format!("[{}]", ids.join(","));
    }
}

impl SqliteStore {
    pub(crate) fn damaged(&self, swarm: Option<SwarmId>, kind: &'static str) {
        self.damage.borrow_mut().insert(Damage { swarm, kind });
    }

    /// A read of `kind` rows of `swarm`.
    pub(crate) fn read_for<T>(
        &self,
        swarm: &SwarmId,
        kind: &'static str,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.read(|c| {
            let out = f(c);
            if matches!(out, Err(StoreError::Corrupt)) {
                self.damaged(Some(*swarm), kind);
            }
            out
        })
    }

    /// A read of the `kind` row with the ID `id`. `owner` selects the Swarm of `?1`; it
    /// runs only when
    /// the read is refused as damaged, and finds nothing when the row is missing.
    pub(crate) fn read_by_id<T>(
        &self,
        kind: &'static str,
        owner: &str,
        id: &dyn rusqlite::ToSql,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.read(|c| {
            let out = f(c);
            if matches!(out, Err(StoreError::Corrupt)) {
                // A missing row is no damaged one.
                let row = c.query_row(owner, [id], |r| Ok(r.get::<_, String>(0).ok()));
                if let Ok(Some(swarm)) = row.optional() {
                    self.damaged(swarm.and_then(|s| s.parse().ok()), kind);
                }
            }
            out
        })
    }

    /// The readable rows of a list over all Swarms, at most `max`. A damaged row is
    /// recorded and passed over, so it stops nothing for another Swarm.
    pub(crate) fn readable<T>(
        &self,
        kind: &'static str,
        rows: impl Iterator<Item = ListRow<T>>,
        max: usize,
    ) -> Result<Vec<T>, StoreError> {
        let mut found = Vec::new();
        let damaged = split(rows, max, &mut found)?;
        for swarm in damaged {
            self.damaged(swarm, kind);
        }
        Ok(found)
    }
}

/// Collects up to `max` readable rows into `found` and returns the Swarms of the damaged
/// ones it passed. `None` stands for a row whose Swarm cannot be read either.
pub(crate) fn split<T>(
    rows: impl Iterator<Item = ListRow<T>>,
    max: usize,
    found: &mut Vec<T>,
) -> Result<BTreeSet<Option<SwarmId>>, StoreError> {
    let mut damaged = BTreeSet::new();
    for row in rows {
        if found.len() >= max {
            break;
        }
        let (swarm, row) = row.map_err(|e| sql_err(&e))?;
        // A row whose Swarm cannot be read belongs to nobody, whatever else it says.
        let swarm: Option<SwarmId> = swarm.and_then(|s| s.parse().ok());
        match row {
            Ok(row) if swarm.is_some() => found.push(row),
            Ok(_) | Err(StoreError::Corrupt) => {
                damaged.insert(swarm);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(damaged)
}
