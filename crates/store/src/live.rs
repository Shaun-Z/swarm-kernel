//! The sessions of the members (SPEC §15.4). To be in `sessions` is to be current; a session
//! that is over is in `past_sessions`. Here a session moves from one to the other, and here is
//! the one answer to which session is current.
//!
//! `sessions` is read whole: it has no index that could lose a row. A row of `past_sessions` is
//! found by an index, and what the index says is compared with the row itself.

use rusqlite::{Connection, OptionalExtension, Row, params};
use swarm_kernel_core::binding::{SessionEndReason, SessionOwner, owner_fits_bytes};
use swarm_kernel_core::ids::{Epoch, MemberId, SessionId, SwarmId};
use swarm_kernel_core::lineage::SessionPin;
use swarm_kernel_core::traits::{
    AuditEvent, DamagedSession, Epochs, SessionEnded, SessionKey, SessionRecord, StoreError, WallMs,
};

use crate::codec::{corrupt, int, parse, sql_err, uint};
use crate::{AuditCtx, Tx, binding_reads, push_audit};

/// SQL: another row of `sessions` is of the member of `s` or has its ID. Nothing says which of
/// the two is the current one.
macro_rules! live_twice {
    () => {
        "EXISTS (SELECT 1 FROM sessions AS t WHERE t.rowid <> s.rowid
            AND (t.session_id = s.session_id
                OR (t.swarm_id = s.swarm_id AND t.member = s.member)))"
    };
}
/// [`live_twice`] for a statement that reads many rows: SQLite finds the doubled ones once and
/// not again for each row.
macro_rules! live_twice_of_many {
    () => {
        "coalesce(s.session_id IN (SELECT session_id FROM sessions
                GROUP BY session_id HAVING count(*) > 1)
            OR (s.swarm_id, s.member) IN (SELECT swarm_id, member FROM sessions
                GROUP BY swarm_id, member HAVING count(*) > 1), 0)"
    };
}
/// SQL: the session `s` of `sessions` is also one that is over. An old page of the database
/// can bring the row back after its end. Without the `+` SQLite would compare as numbers, for
/// which it reads every past session of the member instead of using the whole index.
macro_rules! also_past {
    () => {
        "(EXISTS (SELECT 1 FROM past_sessions AS p INDEXED BY past_sessions_by_id
              WHERE p.session_id = s.session_id)
          OR EXISTS (SELECT 1 FROM past_sessions AS p INDEXED BY past_sessions_by_member
              WHERE p.swarm_id = s.swarm_id AND p.member = s.member AND p.epoch = +s.epoch))"
    };
}
/// The columns [`record`] reads of `sessions AS s`. The ninth, `$doubt`, says why the row does
/// not count although it reads. Then come the parts of the binding.
macro_rules! live_columns {
    ($doubt:expr) => {
        concat!(
            "s.session_id, s.swarm_id, s.member, s.epoch, s.driver, s.binding, NULL, NULL, ",
            $doubt,
            ", ",
            crate::binding_parts!("s.binding"),
            ", s.suspended"
        )
    };
}
/// For whatever takes power away: it goes on where a row is also in `past_sessions`.
const TO_END: &str = live_columns!(live_twice!());
const MANY_TO_END: &str = live_columns!(live_twice_of_many!());
/// For whatever gives power.
const TO_ACT: &str = live_columns!(concat!("(", live_twice!(), " OR ", also_past!(), ")"));
const MANY_TO_ACT: &str = live_columns!(concat!(
    "(",
    live_twice_of_many!(),
    " OR ",
    also_past!(),
    ")"
));
/// For the start, which compares the rows with each other itself.
pub(crate) const ALONE: &str = live_columns!("0");
/// The columns [`record`] reads of `past_sessions AS s`. The ninth says that the row does not
/// say in exactly one way why the session is over.
pub(crate) const PAST: &str = concat!(
    "s.session_id, s.swarm_id, s.member, s.epoch, s.driver, s.binding, s.ended_at, s.end_reason,
     (s.replaced_at IS NULL) = (s.ended_at IS NULL)
        OR (s.replaced_at IS NOT NULL
            AND (typeof(s.replaced_at) <> 'integer' OR s.replaced_at < 0)), ",
    crate::binding_parts!("s.binding"),
    ", s.suspended"
);
/// How many columns each of these lists has. `suspended` is the last one.
pub(crate) const WIDTH: usize = 13;

/// SQL: the rows of `past_sessions`, as `s`, with the session ID `$id`. The index only names the
/// rows, and the row itself must have the ID.
macro_rules! past_rows {
    ($id:literal) => {
        concat!(
            "past_sessions AS s NOT INDEXED WHERE s.rowid IN (
                SELECT p.rowid FROM past_sessions AS p INDEXED BY past_sessions_by_id
                WHERE p.session_id = ",
            $id,
            ") AND s.session_id = ",
            $id
        )
    };
}
pub(crate) use past_rows;

pub(crate) fn record(r: &Row<'_>) -> rusqlite::Result<Result<SessionRecord, StoreError>> {
    let (id, swarm, member, epoch, driver, binding): (
        String,
        String,
        String,
        i64,
        String,
        Vec<u8>,
    ) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
    );
    let (ended_at, end_reason): (Option<i64>, Option<String>) = (r.get(6)?, r.get(7)?);
    let sound = !r.get::<_, bool>(8)? && binding_reads(r, 9)?;
    let suspended: i64 = r.get(WIDTH - 1)?;
    Ok((|| {
        if !sound {
            return Err(corrupt());
        }
        // Both or neither (SPEC §15.4): anything else no kernel wrote.
        let ended = match (ended_at, end_reason) {
            (None, None) => None,
            (Some(at), Some(reason)) => Some(SessionEnded {
                at: WallMs(uint(at)?),
                reason: SessionEndReason::parse(&reason).ok_or_else(corrupt)?,
            }),
            _ => return Err(corrupt()),
        };
        Ok(SessionRecord {
            session_id: parse::<SessionId>(&id)?,
            swarm: parse(&swarm)?,
            member: parse(&member)?,
            epoch: Epoch::new(uint(epoch)?).map_err(|_| corrupt())?,
            owner: SessionOwner::parse(&driver)
                .filter(|o| {
                    id.parse::<SessionId>()
                        .is_ok_and(|sid| owner_fits_bytes(o, &sid, &binding))
                })
                .ok_or_else(corrupt)?,
            binding,
            ended,
            suspended: Some(uint(suspended)?).filter(|n| *n > 0),
        })
    })())
}

/// Why a session is looked for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum To {
    /// Something rests on it. A row that is also in `past_sessions` is damage.
    Act,
    /// To take power away. Such a row is ended like any other.
    End,
}

impl To {
    /// The columns for a statement that looks for one row.
    fn columns(self) -> &'static str {
        match self {
            Self::Act => TO_ACT,
            Self::End => TO_END,
        }
    }

    /// The same for one that reads many.
    pub(crate) fn columns_of_many(self) -> &'static str {
        match self {
            Self::Act => MANY_TO_ACT,
            Self::End => MANY_TO_END,
        }
    }
}

fn one(
    c: &Connection,
    sql: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Option<SessionRecord>, StoreError> {
    c.query_row(sql, args, record)
        .optional()
        .map_err(|e| sql_err(&e))?
        .transpose()
}

/// The current session of `member`. Every read that gives power goes through here or through
/// [`with_id`].
pub(crate) fn of(
    c: &Connection,
    to: To,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<SessionRecord>, StoreError> {
    let sql = format!(
        "SELECT {} FROM sessions AS s WHERE s.swarm_id = ?1 AND s.member = ?2 LIMIT 1",
        to.columns()
    );
    one(c, &sql, params![swarm.to_string(), member.as_str()])
}

/// The current session of each of `members`, in their order, with one pass over `sessions`. Each
/// has the answer that [`of`] would give for it. A row of anybody else is not read.
pub(crate) fn of_members(
    c: &Connection,
    to: To,
    swarm: &SwarmId,
    members: &[&MemberId],
) -> Result<Vec<Result<Option<SessionRecord>, StoreError>>, StoreError> {
    // An ID has nothing in it that needs escaping.
    let names: Vec<String> = members.iter().map(|m| format!("\"{m}\"")).collect();
    let names = format!("[{}]", names.join(","));
    let sql = format!(
        "SELECT {}, s.member FROM sessions AS s NOT INDEXED
         WHERE s.swarm_id = ?1 AND s.member IN (SELECT value FROM json_each(?2))
         ORDER BY s.rowid",
        to.columns_of_many()
    );
    let mut stmt = c.prepare(&sql).map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map(params![swarm.to_string(), names], |r| {
            Ok((r.get::<_, String>(WIDTH)?, record(r)))
        })
        .map_err(|e| sql_err(&e))?;
    let mut found = std::collections::BTreeMap::new();
    for row in rows {
        let (member, row) = row.map_err(|e| sql_err(&e))?;
        // Two rows of one member are damage in either of them.
        found
            .entry(member)
            .or_insert_with(|| row.map_err(|e| sql_err(&e)).flatten());
    }
    Ok((members.iter())
        .map(|m| found.get(m.as_str()).cloned().transpose())
        .collect())
}

/// The session `id`, if it is current.
pub(crate) fn with_id(
    c: &Connection,
    to: To,
    id: &str,
) -> Result<Option<SessionRecord>, StoreError> {
    let sql = format!(
        "SELECT {} FROM sessions AS s WHERE s.session_id = ?1 LIMIT 1",
        to.columns()
    );
    one(c, &sql, params![id])
}

/// Whether the current session that `pin` names is still there. What its row says is not read:
/// the plan did that, and a revocation in another process takes the row away.
pub(crate) fn is_there(
    c: &Connection,
    swarm: &SwarmId,
    pin: SessionPin,
) -> Result<bool, StoreError> {
    let sql = "SELECT EXISTS (SELECT 1 FROM sessions
                 WHERE session_id = ?1 AND swarm_id = ?2 AND epoch = ?3)";
    let named = params![
        pin.session_id.to_string(),
        swarm.to_string(),
        int(pin.epoch)?
    ];
    c.query_row(sql, named, |r| r.get(0))
        .map_err(|e| sql_err(&e))
}

/// Whether `member` still has a current session, as [`is_there`].
pub(crate) fn has_one(
    c: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<bool, StoreError> {
    // The member first: it tells most rows apart, and a pass that ends many leases asks this
    // for each of them.
    let sql = "SELECT EXISTS (SELECT 1 FROM sessions WHERE member = ?2 AND swarm_id = ?1)";
    let whose = params![swarm.to_string(), member.as_str()];
    c.query_row(sql, whose, |r| r.get(0))
        .map_err(|e| sql_err(&e))
}

/// The current sessions whose column `$column` is `key`, in the order of their members. `Err`
/// for each one that cannot be read or does not count.
pub(crate) fn all_with(
    c: &Connection,
    to: To,
    column: &'static str,
    key: &str,
) -> Result<Vec<Result<SessionRecord, StoreError>>, StoreError> {
    let mut stmt = c
        .prepare(&format!(
            "SELECT {} FROM sessions AS s WHERE s.{column} = ?1 ORDER BY s.swarm_id, s.member",
            to.columns_of_many()
        ))
        .map_err(|e| sql_err(&e))?;
    let rows = stmt.query_map([key], record).map_err(|e| sql_err(&e))?;
    Ok(rows.map(|r| r.map_err(|e| sql_err(&e)).flatten()).collect())
}

/// Whether the current session `s` is also one that is over.
pub(crate) fn is_also_past(c: &Connection, s: &SessionRecord) -> Result<bool, StoreError> {
    c.query_row(
        concat!(
            "SELECT EXISTS (SELECT 1 FROM sessions AS s WHERE s.session_id = ?1 AND ",
            also_past!(),
            ")"
        ),
        [s.session_id.to_string()],
        |r| r.get(0),
    )
    .map_err(|e| sql_err(&e))
}

/// The row `row` of `past_sessions`, which an index named. `None`: the row does not have the
/// ID, or it is of another member or epoch, so the index is wrong.
fn past_at(
    c: &Connection,
    row: i64,
    is: impl FnOnce(&SessionRecord) -> bool,
) -> Result<SessionRecord, StoreError> {
    let sql = format!("SELECT {PAST} FROM past_sessions AS s NOT INDEXED WHERE s.rowid = ?1");
    one(c, &sql, params![row])?.filter(is).ok_or_else(corrupt)
}

/// The session `id`, if it is over. Two rows are damage: it does not take the first.
pub(crate) fn past_with_id(c: &Connection, id: &str) -> Result<Option<SessionRecord>, StoreError> {
    let mut stmt = c
        .prepare(
            "SELECT rowid FROM past_sessions INDEXED BY past_sessions_by_id
             WHERE session_id = ?1 LIMIT 2",
        )
        .map_err(|e| sql_err(&e))?;
    let rows: Result<Vec<i64>, _> = stmt
        .query_map([id], |r| r.get(0))
        .map_err(|e| sql_err(&e))?
        .collect();
    match rows.map_err(|e| sql_err(&e))?[..] {
        [] => Ok(None),
        [row] => past_at(c, row, |s| s.session_id.to_string() == id).map(Some),
        _ => Err(corrupt()),
    }
}

/// The last session of `member` that is over. Two rows for its epoch are damage.
pub(crate) fn last_past(
    c: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<SessionRecord>, StoreError> {
    let mut stmt = c
        .prepare(
            "SELECT rowid, epoch FROM past_sessions INDEXED BY past_sessions_by_member
             WHERE swarm_id = ?1 AND member = ?2 ORDER BY epoch DESC LIMIT 2",
        )
        .map_err(|e| sql_err(&e))?;
    let rows: Result<Vec<(i64, i64)>, _> = stmt
        .query_map(params![swarm.to_string(), member.as_str()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(|e| sql_err(&e))?
        .collect();
    let rows = rows.map_err(|e| sql_err(&e))?;
    let Some((row, epoch)) = rows.first().copied() else {
        return Ok(None);
    };
    if rows.get(1).is_some_and(|(_, e)| *e == epoch) {
        return Err(corrupt());
    }
    let epoch = uint(epoch)?;
    past_at(c, row, |s| {
        s.swarm == *swarm && s.member == *member && s.epoch.get() == epoch
    })
    .map(Some)
}

/// The latest session of `member`, current or over. For [`To::Act`] everything that the ledger
/// says of its epochs must agree: the next one follows from it, and must be higher than every
/// earlier one (SPEC §15.4).
pub(crate) fn latest(
    c: &Connection,
    to: To,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<SessionRecord>, StoreError> {
    let live = of(c, to, swarm, member)?;
    if to == To::End && live.is_some() {
        return Ok(live);
    }
    let past = last_past(c, swarm, member)?;
    // The session that replaced it is lost.
    if live.is_none() && past.as_ref().is_some_and(|p| p.ended.is_none()) {
        return Err(corrupt());
    }
    if to == To::End {
        return Ok(past);
    }
    let epoch = |s: &Option<SessionRecord>| s.as_ref().map(|s| s.epoch.get());
    let stored = crate::used::last_epoch(c, swarm, member)?;
    let last = stored.flatten();
    let epochs = Epochs {
        member: member.clone(),
        live: epoch(&live),
        past: epoch(&past),
        last,
    };
    let agree = match (epochs.live, epochs.past) {
        (Some(live), past) => last == Some(live) && past.is_none_or(|p| p < live),
        (None, Some(past)) => last == Some(past),
        // Without a record the member has no session either, and gets none.
        (None, None) => stored.is_none_or(|l| l == Some(0)),
    };
    if agree {
        Ok(live.or(past))
    } else {
        Err(corrupt().with_epochs(epochs))
    }
}

/// What can be read of the session `id`, current or over. Where two rows differ it says nothing.
pub(crate) fn key(c: &Connection, id: &SessionId) -> Result<Option<SessionKey>, StoreError> {
    let mut stmt = c
        .prepare(concat!(
            "SELECT swarm_id, epoch, driver FROM sessions WHERE session_id = ?1
             UNION ALL SELECT s.swarm_id, s.epoch, s.driver FROM ",
            past_rows!("?1")
        ))
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map([id.to_string()], |r| {
            Ok(SessionKey {
                swarm: text(r, 0),
                epoch: epoch_at(r, 1),
                owner: owner_at(r, 2),
            })
        })
        .map_err(|e| sql_err(&e))?;
    let mut key: Option<SessionKey> = None;
    for row in rows {
        let row = row.map_err(|e| sql_err(&e))?;
        key = Some(match key {
            None => row,
            Some(k) => SessionKey {
                swarm: k.swarm.filter(|v| row.swarm == Some(*v)),
                epoch: k.epoch.filter(|v| row.epoch == Some(*v)),
                owner: k.owner.filter(|v| row.owner == Some(*v)),
            },
        });
    }
    Ok(key)
}

fn text<T: std::str::FromStr>(r: &Row<'_>, at: usize) -> Option<T> {
    r.get::<_, String>(at).ok().and_then(|t| t.parse().ok())
}

fn epoch_at(r: &Row<'_>, at: usize) -> Option<Epoch> {
    let n = r.get::<_, i64>(at).ok().and_then(|e| uint(e).ok());
    n.and_then(|e| Epoch::new(e).ok())
}

fn owner_at(r: &Row<'_>, at: usize) -> Option<SessionOwner> {
    let owner = r.get::<_, String>(at).ok();
    owner.and_then(|o| SessionOwner::parse(&o))
}

/// The current sessions of `swarm` whose member it never had: the name was changed into another
/// one, or its record is lost. Whose they are nobody can say.
pub(crate) fn without_record(
    c: &Connection,
    swarm: &SwarmId,
) -> Result<Vec<DamagedSession>, StoreError> {
    let mut stmt = c
        .prepare(
            "SELECT s.rowid, s.session_id, s.epoch, s.driver, s.member FROM sessions AS s
             WHERE s.swarm_id = ?1
                 AND NOT EXISTS (SELECT 1 FROM used_members AS u
                     WHERE u.swarm_id = s.swarm_id AND u.member_id = s.member)",
        )
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map([swarm.to_string()], |r| {
            // The caller has the row already when its name cannot be read.
            let named = text::<MemberId>(r, 4).is_some();
            Ok(named.then_some(DamagedSession {
                row: r.get(0)?,
                session_id: text(r, 1),
                member: None,
                epoch: epoch_at(r, 2),
                owner: owner_at(r, 3),
            }))
        })
        .map_err(|e| sql_err(&e))?;
    let rows: Result<Vec<_>, _> = rows.collect();
    Ok(rows
        .map_err(|e| sql_err(&e))?
        .into_iter()
        .flatten()
        .collect())
}

pub(crate) struct DamagedRow {
    pub swarm: Option<SwarmId>,
    pub session: DamagedSession,
}

/// The rows of `sessions` (as `s`) that `filter` selects and that cannot be read, or stand
/// beside another one of their member or their ID. With them, whether `filter` selects one that
/// can be read.
pub(crate) fn damaged(
    c: &Connection,
    to: To,
    filter: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<(Vec<DamagedRow>, bool), StoreError> {
    let mut stmt = c
        .prepare(&format!(
            "SELECT {}, s.rowid FROM sessions AS s WHERE {filter} ORDER BY s.rowid",
            to.columns_of_many()
        ))
        .map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query(args).map_err(|e| sql_err(&e))?;
    let mut damaged = Vec::new();
    let mut readable = false;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        match record(r).map_err(|e| sql_err(&e)).flatten() {
            Ok(_) => {
                readable = true;
                continue;
            }
            Err(StoreError::Corrupt(_)) => {}
            Err(e) => return Err(e),
        }
        damaged.push(DamagedRow {
            swarm: text(r, 1),
            session: DamagedSession {
                row: r.get(WIDTH).map_err(|e| sql_err(&e))?,
                session_id: text(r, 0),
                member: text(r, 2),
                epoch: epoch_at(r, 3),
                owner: owner_at(r, 4),
            },
        });
    }
    Ok((damaged, readable))
}

/// Why a session is over.
pub(crate) enum Over {
    Ended(SessionEndReason),
    Replaced,
}

/// Moves the row `row` of `sessions` to `past_sessions`, as it is.
pub(crate) fn end_row(
    tx: &Connection,
    row: i64,
    over: &Over,
    at: WallMs,
) -> Result<(), StoreError> {
    let at = int(at.0)?;
    let (ended, reason, replaced) = match over {
        Over::Ended(reason) => (Some(at), Some(reason.as_str()), None),
        Over::Replaced => (None, None, Some(at)),
    };
    let moved = tx
        .execute(
            "INSERT INTO past_sessions (session_id, swarm_id, member, epoch, driver, binding,
                 suspended, ended_at, end_reason, replaced_at)
             SELECT session_id, swarm_id, member, epoch, driver, binding, suspended, ?2, ?3, ?4
             FROM sessions WHERE rowid = ?1",
            params![row, ended, reason, replaced],
        )
        .map_err(|e| sql_err(&e))?;
    let gone = tx
        .execute("DELETE FROM sessions WHERE rowid = ?1", [row])
        .map_err(|e| sql_err(&e))?;
    if (moved, gone) == (1, 1) {
        Ok(())
    } else {
        Err(StoreError::Conflict)
    }
}

/// The row of the current session `id`, which [`of`] or [`with_id`] has just read: it is the
/// only one with this ID.
pub(crate) fn row_of(tx: &Connection, id: &SessionId) -> Result<i64, StoreError> {
    tx.query_row(
        "SELECT rowid FROM sessions WHERE session_id = ?1",
        [id.to_string()],
        |r| r.get(0),
    )
    .map_err(|e| sql_err(&e))
}

/// Ends the damaged session `s` of `swarm`, with its audit event.
pub(crate) fn end_damaged(
    tx: &Tx<'_>,
    s: &DamagedSession,
    swarm: Option<&SwarmId>,
    reason: SessionEndReason,
    at: WallMs,
) -> Result<(), StoreError> {
    fn shown<T: std::fmt::Display>(value: Option<T>) -> String {
        value.map_or_else(|| "unreadable".to_owned(), |v| v.to_string())
    }
    end_row(tx, s.row, &Over::Ended(reason), at)?;
    let ended = AuditEvent {
        kind: "session.ended",
        detail: format!(
            "session {} member {} epoch {} driver {} reason {reason}",
            shown(s.session_id),
            shown(s.member.as_ref()),
            shown(s.epoch.map(Epoch::get)),
            shown(s.owner),
        ),
    };
    let ctx = AuditCtx {
        at,
        swarm,
        delivery: None,
    };
    push_audit(tx, ctx, &ended)
}

/// Whether the session `id` ended at `at`.
pub(crate) fn ended_at(tx: &Connection, id: &str, at: WallMs) -> Result<bool, StoreError> {
    tx.query_row(
        concat!(
            "SELECT EXISTS (SELECT 1 FROM ",
            past_rows!("?1"),
            " AND s.ended_at = ?2)"
        ),
        params![id, int(at.0)?],
        |r| r.get(0),
    )
    .map_err(|e| sql_err(&e))
}

/// Whether the session `id` is over twice, once because it ended at `at`: an old page had
/// brought it back, and a write ended it again.
pub(crate) fn ended_again(tx: &Connection, id: &str, at: WallMs) -> Result<bool, StoreError> {
    let sql = concat!("SELECT count(*) > 1 FROM ", past_rows!("?1"));
    let twice: bool = tx
        .query_row(sql, [id], |r| r.get(0))
        .map_err(|e| sql_err(&e))?;
    Ok(twice && ended_at(tx, id, at)?)
}
