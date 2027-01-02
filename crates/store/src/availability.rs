//! The availability records (SPEC §14.15) in SQLite, schema V13.

use rusqlite::{Connection, OptionalExtension, Row, params};
use swarm_kernel_core::availability::{
    AvailabilityRecord, AvailabilityStore, AvailabilityWrite, Deadline, ReportRef,
};
use swarm_kernel_core::ids::{DeliveryId, MemberId, SwarmId};
use swarm_kernel_core::traits::{StoreError, WallMs};

use crate::codec::{corrupt, int, parse, sql_err, uint};
use crate::damage::Of;
use crate::damage::served;
use crate::{AuditCtx, SqliteStore, points, push_audit};

pub(crate) const COLUMNS: &str =
    "swarm_id, member_id, epoch, state, reason, report_id, report_digest,
    since, reported_at, retry_after, wait_end, probe";

pub(crate) fn record(r: &Row<'_>) -> Result<AvailabilityRecord, StoreError> {
    let g = |e: rusqlite::Error| sql_err(&e);
    let text = |i: usize| r.get::<_, String>(i).map_err(g);
    let num = |i: usize| r.get::<_, i64>(i).map_err(g).and_then(uint);
    let optional = |i: usize| {
        r.get::<_, Option<i64>>(i)
            .map_err(g)
            .and_then(|v| v.map(uint).transpose())
    };
    let id: Option<String> = r.get(5).map_err(g)?;
    let digest: Option<Vec<u8>> = r.get(6).map_err(g)?;
    let report = match (id, digest) {
        (None, None) => None,
        (Some(id), Some(digest)) => Some(ReportRef {
            id: parse(&id)?,
            digest: digest.try_into().map_err(|_| corrupt())?,
        }),
        _ => return Err(corrupt()),
    };
    let probe: Option<String> = r.get(11).map_err(g)?;
    let record = AvailabilityRecord {
        swarm: parse(&text(0)?)?,
        member: parse(&text(1)?)?,
        epoch: num(2)?,
        state: parse(&text(3)?)?,
        reason: parse(&text(4)?)?,
        report,
        since: WallMs(num(7)?),
        reported_at: WallMs(num(8)?),
        retry_after_ms: optional(9)?,
        wait_end: optional(10)?.map(WallMs),
        probe: probe.map(|p| parse(&p)).transpose()?,
    };
    if record.is_consistent() {
        Ok(record)
    } else {
        Err(corrupt())
    }
}

fn read(
    c: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<AvailabilityRecord>, StoreError> {
    c.query_row(
        &format!("SELECT {COLUMNS} FROM availability WHERE swarm_id = ?1 AND member_id = ?2"),
        params![swarm.to_string(), member.as_str()],
        |r| Ok(record(r)),
    )
    .optional()
    .map_err(|e| sql_err(&e))?
    .transpose()
}

fn list(
    c: &Connection,
    rest: &str,
    args: impl rusqlite::Params,
) -> Result<Vec<AvailabilityRecord>, StoreError> {
    let mut stmt = c
        .prepare(&format!("SELECT {COLUMNS} FROM availability {rest}"))
        .map_err(|e| sql_err(&e))?;
    stmt.query_map(args, |r| Ok(record(r)))
        .map_err(|e| sql_err(&e))?
        .map(|row| row.map_err(|e| sql_err(&e))?)
        .collect()
}

/// Stores the deadline of one delivery.
pub(crate) fn set_deadline(
    tx: &Connection,
    delivery: &DeliveryId,
    d: &Deadline,
) -> Result<(), StoreError> {
    if !d.is_consistent() {
        return Err(StoreError::Conflict);
    }
    let remaining = d.hold.and_then(|h| h.remaining_ms);
    tx.execute(
        "UPDATE deliveries SET expires_at = ?2, held_remaining = ?3, hard_end = ?4, hold = ?5
         WHERE delivery_id = ?1",
        params![
            delivery.to_string(),
            int(d.expires_at.0)?,
            remaining.map(int).transpose()?,
            d.hold.map(|h| int(h.hard_end.0)).transpose()?,
            crate::codec::hold_word(d.hold),
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// Applies `writes` inside a caller's transaction, each as a compare-and-set on the
/// whole record and on the deadlines it changes, with their audit events.
pub(crate) fn write_in(tx: &crate::Tx<'_>, writes: &[AvailabilityWrite]) -> Result<(), StoreError> {
    for w in writes {
        if read(tx, &w.swarm, &w.member)? != w.expected {
            return Err(StoreError::Conflict);
        }
        match &w.next {
            Some(n) => {
                if n.swarm != w.swarm || n.member != w.member || !n.is_consistent() {
                    return Err(StoreError::Conflict);
                }
                tx.execute(
                    &format!(
                        "INSERT OR REPLACE INTO availability ({COLUMNS})
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
                    ),
                    params![
                        n.swarm.to_string(),
                        n.member.as_str(),
                        int(n.epoch)?,
                        n.state.as_str(),
                        n.reason.as_str(),
                        n.report.as_ref().map(|r| r.id.as_str()),
                        n.report.as_ref().map(|r| &r.digest[..]),
                        int(n.since.0)?,
                        int(n.reported_at.0)?,
                        n.retry_after_ms.map(int).transpose()?,
                        n.wait_end.map(|t| int(t.0)).transpose()?,
                        n.probe.map(|p| p.to_string()),
                    ],
                )
            }
            None => tx.execute(
                "DELETE FROM availability WHERE swarm_id = ?1 AND member_id = ?2",
                params![w.swarm.to_string(), w.member.as_str()],
            ),
        }
        .map_err(|e| sql_err(&e))?;
        for d in &w.deadlines {
            let stored = crate::delivery_by_id(tx, &d.delivery)?.ok_or(StoreError::Conflict)?;
            if stored.deadline() != d.expected {
                return Err(StoreError::Conflict);
            }
            set_deadline(tx, &d.delivery, &d.next)?;
        }
        for event in &w.audit {
            let ctx = AuditCtx {
                at: w.at,
                swarm: Some(&w.swarm),
                delivery: None,
            };
            push_audit(tx, ctx, event)?;
        }
    }
    Ok(())
}

impl AvailabilityStore for SqliteStore {
    fn availability(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<AvailabilityRecord>, StoreError> {
        self.read_for(swarm, "availability", |c| read(c, swarm, member))
    }

    fn availabilities(&self, swarm: &SwarmId) -> Result<Vec<AvailabilityRecord>, StoreError> {
        self.read_for(swarm, "availability", |c| {
            list(
                c,
                "WHERE swarm_id = ?1 ORDER BY member_id",
                [swarm.to_string()],
            )
        })
    }

    fn waiting(&self, due: Option<WallMs>) -> Result<Vec<AvailabilityRecord>, StoreError> {
        let due = due.map_or(Ok(i64::MAX), |t| int(t.0))?;
        self.read(Of::All("availability"), |c| {
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM availability
                     WHERE wait_end IS NOT NULL AND wait_end <= ?1 AND {}
                     ORDER BY wait_end, swarm_id, member_id",
                    served!("swarm_id", "?2")
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![due, self.left_out], |r| {
                    Ok((r.get(0).ok(), record(r)))
                })
                .map_err(|e| sql_err(&e))?;
            self.readable("availability", rows, usize::MAX)
        })
    }

    fn write_availability(&mut self, write: AvailabilityWrite) -> Result<(), StoreError> {
        self.write(
            points::AVAILABILITY,
            points::AVAILABILITY_COMMIT,
            Of::Swarm(&write.swarm, "availability"),
            |tx, faults| {
                write_in(tx, std::slice::from_ref(&write))?;
                faults.check(points::AVAILABILITY_AFTER_ROW)?;
                Ok(())
            },
        )
    }
}
