//! Which Swarm a damaged row belongs to (SPEC §15.11 "A damaged Swarm").
//!
//! A read that meets an unreadable or contradictory stored row records the Swarm and
//! the kind of row; the service takes the list and stops serving those Swarms. Only a
//! row that was found and does not decode is recorded: never a missing row, never a
//! failed or refused write, and never a value of a request.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension};
use swarm_kernel_core::ids::{DeliveryId, SwarmId};
use swarm_kernel_core::traits::{Damage, DamageStore, Lookups, Reader, StoreError, Whose};

use crate::SqliteStore;
use crate::codec::{MAX_NUMBER, principal, sql_err};
use crate::{DELIVERY_SWARM, delivery_by_id};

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

    fn read_together(&self, together: bool) -> bool {
        self.together(together)
    }

    fn take_details(&self) -> BTreeSet<String> {
        self.details.take()
    }

    fn leave_out(&mut self, swarms: &BTreeSet<SwarmId>) {
        // IDs are hex text with a prefix: nothing in them needs escaping.
        let ids: Vec<String> = swarms.iter().map(|s| format!("\"{s}\"")).collect();
        self.left_out = format!("[{}]", ids.join(","));
    }

    fn read_as(&mut self, reader: Option<Reader>) {
        self.reader = reader;
    }

    fn conceals(&self, swarm: &SwarmId) -> bool {
        self.hides(Some(*swarm)).unwrap_or(true)
    }

    fn put_damage(&self, damage: BTreeSet<Damage>) {
        self.damage.borrow_mut().extend(damage);
    }
}

/// Whose the damage is that a read or a write of the store meets. [`SqliteStore::read`]
/// and `write` ask for it, so nobody can read a row without having decided.
pub(crate) enum Of<'a> {
    /// Rows of one Swarm.
    Swarm(&'a SwarmId, &'static str),
    /// The row with this ID; the query selects the Swarm of `?1`. It runs only when the
    /// row is damaged. Without a row there is nothing to record.
    Row(&'static str, &'static str, &'a dyn rusqlite::ToSql),
    /// These deliveries, of whichever Swarms: each one that is damaged by itself.
    Deliveries(Vec<DeliveryId>),
    /// A login looked the row up by its token.
    Login(&'static str),
    /// Rows that belong to no Swarm, or do not say readably to which.
    Nobody(&'static str),
    /// Rows of all Swarms, or that all Swarms need. Where one damaged row can be told
    /// from the others, [`SqliteStore::readable`] has recorded it and gone on.
    All(&'static str),
}

/// Whether the reader may learn of the damage.
#[derive(PartialEq, Eq)]
enum Seen {
    Yes,
    /// The damaged row must look like a missing one to it.
    No,
}

impl SqliteStore {
    /// Records damage that a read or write of `of` met.
    fn record(&self, of: Of<'_>) -> Result<Seen, StoreError> {
        let (whose, kind) = match of {
            Of::Swarm(swarm, kind) => return self.met(Some(*swarm), kind),
            Of::Row(kind, owner, id) => {
                let row = self.look(|c| {
                    let row = c.query_row(owner, [id], |r| Ok(r.get::<_, String>(0).ok()));
                    row.optional().map_err(|e| sql_err(&e))
                })?;
                return match row? {
                    Some(swarm) => self.met(swarm.and_then(|s| s.parse().ok()), kind),
                    // A missing row is no damaged one.
                    None => Ok(Seen::Yes),
                };
            }
            Of::Deliveries(ids) => {
                let mut swarms = BTreeSet::new();
                let mut found = false;
                for id in ids {
                    match self.look(|c| delivery_by_id(c, &id))? {
                        Err(StoreError::Corrupt(_)) => {
                            found = true;
                            self.record(Of::Row("delivery", DELIVERY_SWARM, &id.to_string()))?;
                        }
                        Ok(Some(d)) => {
                            swarms.insert(d.message_id.swarm);
                        }
                        Ok(None) => {}
                        Err(e) => return Err(e),
                    }
                }
                if found {
                    return Ok(Seen::Yes);
                }
                // A row beside them, of their Swarm when they have only one.
                let kind = "availability or session";
                match (swarms.pop_first(), swarms.is_empty()) {
                    (Some(swarm), true) => return self.met(Some(swarm), kind),
                    _ => (Whose::Nobody, kind),
                }
            }
            Of::Login(kind) => (Whose::Login, kind),
            Of::Nobody(kind) => (Whose::Nobody, kind),
            Of::All(kind) => (Whose::All, kind),
        };
        self.damage.borrow_mut().insert(Damage { whose, kind });
        Ok(Seen::Yes)
    }

    /// Records the damage `e` that a read or write of `of` met. A missing row is no
    /// damage: there is nothing to record, only a reader to keep it from.
    fn record_of(&self, e: &StoreError, of: Of<'_>) -> Result<Seen, StoreError> {
        match of {
            Of::Swarm(swarm, _) if e.is_missing() => Ok(if self.hides(Some(*swarm))? {
                Seen::No
            } else {
                Seen::Yes
            }),
            _ if e.is_missing() => Ok(Seen::Yes),
            Of::Swarm(swarm, _) => {
                let seen = self.record(of)?;
                if let (Seen::Yes, Some(epochs)) = (&seen, e.epochs()) {
                    let line = format!("swarm {swarm}: {epochs}");
                    self.details.borrow_mut().insert(line);
                }
                Ok(seen)
            }
            of => self.record(of),
        }
    }

    /// The outcome `out` of a read of `of`: damage is recorded, and is nothing to a reader
    /// without the row's Swarm.
    pub(crate) fn recorded<T: Default>(
        &self,
        of: Of<'_>,
        out: Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if let Err(e @ StoreError::Corrupt(_)) = &out
            && self.record_of(e, of)? == Seen::No
        {
            return Ok(T::default());
        }
        out
    }

    /// The outcome `out` of a write of `of`, as [`Self::recorded`]. A number that every
    /// write takes ([`shared_damage`]) belongs to no Swarm, whoever needed it. Whose the damage
    /// is, only stored rows say: not those of the write that failed, also when they could not be
    /// rolled back yet. When that cannot be read, the caller hears this, and the next request
    /// that meets the damage records it.
    pub(crate) fn recorded_write<T>(
        &self,
        of: Of<'_>,
        out: Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if let Err(e @ StoreError::Corrupt(_)) = &out {
            self.at_one_commit(|| self.met_in_write(of, e))??;
        }
        out
    }

    fn met_in_write(&self, of: Of<'_>, e: &StoreError) -> Result<(), StoreError> {
        let of = if self.look(shared_damage)?? {
            Of::All("counter")
        } else {
            of
        };
        // Damage is logged by its row. A missing row is not, so the credential is named.
        let swarm = match &of {
            Of::Swarm(swarm, _) if e.is_missing() => Some(**swarm),
            _ => None,
        };
        if self.record_of(e, of)? == Seen::No {
            return Err(StoreError::Conflict);
        }
        if let (Some(swarm), Some(credential)) = (swarm, e.unproven_credential()) {
            self.damage.borrow_mut().insert(Damage {
                whose: Whose::Unproven(swarm, credential),
                kind: "credential",
            });
        }
        Ok(())
    }

    pub(crate) fn damaged(&self, swarm: Option<SwarmId>, kind: &'static str) {
        let whose = Whose::Nobody;
        let damage = swarm.map_or(Damage { whose, kind }, |s| Damage::of(s, kind));
        self.damage.borrow_mut().insert(damage);
    }

    /// The `kind` row that a login looked up by its token. Damage of it marks no Swarm:
    /// the token may have ended long ago, and the row cannot say (SPEC §15.11). The hash
    /// of the token found the row, so this is never a missing one.
    pub(crate) fn read_at_login<T: Default>(
        &self,
        kind: &'static str,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.read(Of::Login(kind), f)
    }

    /// Whether a damaged row of `swarm` must look like a missing one to the reader. A row
    /// that names no Swarm belongs to nobody and is hidden from nobody.
    pub(crate) fn hides(&self, swarm: Option<SwarmId>) -> Result<bool, StoreError> {
        let (Some(reader), Some(swarm)) = (&self.reader, swarm) else {
            return Ok(false);
        };
        if reader.scopes.contains(&swarm) {
            return Ok(false);
        }
        let granted = self.look(|c| {
            c.query_row(
                "SELECT EXISTS(SELECT 1 FROM grants WHERE principal = ?1 AND swarm_id = ?2)",
                [principal(&reader.principal), swarm.to_string()],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|e| sql_err(&e))
        })??;
        Ok(!granted)
    }

    /// Damage of a `kind` row of `swarm`: recorded, unless the reader is without it.
    fn met(&self, swarm: Option<SwarmId>, kind: &'static str) -> Result<Seen, StoreError> {
        if self.hides(swarm)? {
            return Ok(Seen::No);
        }
        self.damaged(swarm, kind);
        Ok(Seen::Yes)
    }

    /// A read of `kind` rows of `swarm`.
    pub(crate) fn read_for<T: Default>(
        &self,
        swarm: &SwarmId,
        kind: &'static str,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.read(Of::Swarm(swarm, kind), f)
    }

    /// A read of the `kind` row with the ID `id`, see [`Of::Row`].
    pub(crate) fn read_by_id<T: Default>(
        &self,
        kind: &'static str,
        owner: &'static str,
        id: &dyn rusqlite::ToSql,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.read(Of::Row(kind, owner, id), f)
    }

    /// The rows of `swarm` that `sql` selects, whose second column is their Swarm. One that
    /// cannot be read fails the list, or is passed over ([`Lookups::PastDamage`]).
    pub(crate) fn list_of<T>(
        &self,
        swarm: &SwarmId,
        kind: &'static str,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
        row: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<Result<T, StoreError>>,
    ) -> Result<Vec<T>, StoreError> {
        self.read_for(swarm, kind, |c| {
            let mut stmt = c.prepare(sql).map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(args, |r| {
                    let found = row(r).unwrap_or_else(|e| Err(sql_err(&e)));
                    Ok((r.get(1).ok(), found))
                })
                .map_err(|e| sql_err(&e))?;
            if self.lookups == Lookups::PastDamage {
                self.readable(kind, rows, usize::MAX)
            } else {
                rows.map(|r| r.map_err(|e| sql_err(&e))?.1).collect()
            }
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
            if !self.hides(swarm)? {
                self.damaged(swarm, kind);
            }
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
            Ok(_) | Err(StoreError::Corrupt(_)) => {
                damaged.insert(swarm);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(damaged)
}

/// Whether a number is damaged that the writes of every Swarm take. A failed read does not say
/// so: it would mark the whole ledger.
fn shared_damage(c: &Connection) -> Result<bool, StoreError> {
    let damaged = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM counters
            WHERE typeof(value) <> 'integer' OR value NOT BETWEEN 0 AND ?1)
            OR (SELECT count(*) FROM counters) < 3",
        [MAX_NUMBER.cast_signed()],
        |r| r.get(0),
    );
    match damaged.map_err(|e| sql_err(&e)) {
        Err(StoreError::Corrupt(_)) => Ok(true),
        damaged => damaged,
    }
}
