//! What a `native` Swarm keeps from a time under the kernel (SPEC §14.9): nothing when it never
//! was, and after a hand-back at most messages whose time is not over.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::traits::{StoreError, WallMs};

use crate::codec::{corrupt, sql_err, uint};
use crate::start::terminal_states;

/// The tables that only a kernel with the authority writes, with the column of the Swarm.
const OF_THE_KERNEL: [(&str, &str); 17] = [
    ("sessions", "swarm_id"),
    ("past_sessions", "swarm_id"),
    ("credentials", "swarm_id"),
    ("availability", "swarm_id"),
    ("lanes", "swarm"),
    ("seqs", "swarm"),
    ("messages", "swarm"),
    ("deliveries", "swarm"),
    ("idempotency", "swarm"),
    ("lineage", "swarm_id"),
    ("member_launch", "swarm_id"),
    ("spawn_history", "swarm_id"),
    ("proposals", "swarm_id"),
    ("intents", "swarm_id"),
    ("paseo_intents", "swarm_id"),
    ("paseo_handbacks", "swarm_id"),
    ("paseo_handed_back", "swarm_id"),
];

/// The Swarms that were never under the kernel by their authority record and have traces of
/// such a time: the tables with their rows, and the tables with a number above 0. No kernel
/// writes them, so the ledger was changed, or the record of a switch is lost.
///
/// `only` asks about one Swarm: the tables are not read at all when it was under the kernel. No
/// statement uses an index, because a damaged one could hide a row.
pub(crate) fn traces(
    c: &Connection,
    only: Option<&SwarmId>,
) -> Result<BTreeMap<SwarmId, BTreeSet<&'static str>>, rusqlite::Error> {
    let only = only.map(ToString::to_string);
    let mut never = BTreeSet::new();
    let mut found: BTreeMap<SwarmId, BTreeSet<&'static str>> = BTreeMap::new();
    let rows = |sql: &str, f: &mut dyn FnMut(SwarmId, &rusqlite::Row<'_>)| {
        let mut stmt = c.prepare(sql)?;
        let mut rows = stmt.query([&only])?;
        while let Some(row) = rows.next()? {
            // The check of the owners finds an ID that does not read.
            if let Some(id) = row.get::<_, String>(0).ok().and_then(|s| s.parse().ok()) {
                f(id, row);
            }
        }
        Ok::<(), rusqlite::Error>(())
    };
    let sql = "SELECT swarm_id,
            driver_epoch = 0 AND worker_generation = 0 AND lineage_revision = 0
                AND placement_revision = 0,
            placed_by = ''
        FROM swarm_authority NOT INDEXED NATURAL JOIN paseo_swarms NOT INDEXED
        WHERE origin = 'registered' AND authority = 'native' AND mode_revision = 0
            AND (?1 IS NULL OR swarm_id = ?1)";
    rows(sql, &mut |id, row| {
        never.insert(id);
        for (at, table) in [(1, "swarm_authority"), (2, "paseo_swarms")] {
            if !matches!(row.get(at), Ok(true)) {
                found.entry(id).or_default().insert(table);
            }
        }
    })?;
    if never.is_empty() {
        return Ok(found);
    }
    let attached = "SELECT DISTINCT swarm_id FROM grants NOT INDEXED
        WHERE attach_epoch IS NOT 0 AND (?1 IS NULL OR swarm_id = ?1)";
    let of = |(table, column): (&'static str, &str)| {
        let sql = format!(
            "SELECT DISTINCT {column} FROM {table} NOT INDEXED WHERE ?1 IS NULL OR {column} = ?1"
        );
        (table, sql)
    };
    let all = OF_THE_KERNEL.into_iter().map(of);
    for (table, sql) in all.chain([("grants", attached.to_owned())]) {
        rows(&sql, &mut |id, _| {
            if never.contains(&id) {
                found.entry(id).or_default().insert(table);
            }
        })?;
    }
    Ok(found)
}

/// [`StoreError::Corrupt`] when a delivery that is not over names no stored Swarm. Nothing says
/// that it is not of the Swarm that goes to the kernel: a hand-back passed over it, and a repair
/// would bring it back in the new period.
pub(crate) fn no_open_delivery_without_swarm(c: &Connection) -> Result<(), StoreError> {
    let sql = format!(
        "SELECT EXISTS (SELECT 1 FROM deliveries AS d NOT INDEXED
         WHERE (d.state NOT IN ({}) OR coalesce(d.terminal_at, -1) < 0)
           AND NOT EXISTS (SELECT 1 FROM swarms AS w NOT INDEXED WHERE w.swarm_id = d.swarm))",
        terminal_states()
    );
    let found: bool = c
        .query_row(&sql, [], |r| r.get(0))
        .map_err(|e| sql_err(&e))?;
    if found { Err(corrupt()) } else { Ok(()) }
}

/// Whether `swarm` can go to the kernel: [`StoreError::Corrupt`] with [`traces`] or beside a
/// message that names no Swarm ([`no_open_delivery_without_swarm`]), and
/// [`StoreError::OpenDeliveries`] while messages from before the hand-back wait or are leased.
/// A hand-back settles them all, but it passes over rows that are damaged, and a repair can
/// bring those back.
pub(crate) fn may_leave(c: &Connection, swarm: &SwarmId) -> Result<(), StoreError> {
    let found = traces(c, Some(swarm)).map_err(|e| sql_err(&e))?;
    if found.contains_key(swarm) {
        return Err(corrupt());
    }
    no_open_delivery_without_swarm(c)?;
    let (count, until): (i64, Option<i64>) = c
        .query_row(
            "SELECT count(*), max(expires_at) FROM deliveries NOT INDEXED
             WHERE swarm = ?1 AND state IN ('queued', 'dispatching')",
            params![swarm.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| sql_err(&e))?;
    match until {
        None => Ok(()),
        Some(until) => Err(StoreError::OpenDeliveries {
            count: uint(count)?,
            until: WallMs(uint(until)?),
        }),
    }
}
