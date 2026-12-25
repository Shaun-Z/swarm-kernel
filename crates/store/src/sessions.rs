//! The current sessions of a Swarm as a human sees them, and the end of a suspension
//! (`session list` and `session accept`, SPEC §12.3).

use rusqlite::Connection;
use swarm_kernel_core::binding::SessionOwner;
use swarm_kernel_core::ids::{Epoch, MemberId, OperatorId, SessionId, SwarmId};
use swarm_kernel_core::operator::{Acceptance, SeenSession};
use swarm_kernel_core::traits::{StoreError, WallMs};

use crate::damage::Of;
use crate::{
    AuditCtx, SESSION_COLUMNS, SqliteStore, current_session_of, points, push_audit, readably_ended,
    session_record, sql_err, uint,
};

/// A row of `sessions` as far as it can be read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShownSession {
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub session: Option<SessionId>,
    pub epoch: Option<Epoch>,
    pub owner: Option<SessionOwner>,
    pub binding: Option<Vec<u8>>,
    /// The number of the rotation that suspended it. `Some(None)`: it is not suspended.
    pub suspended: Option<Option<u64>>,
    /// Each field reads, and they agree with each other.
    pub sound: bool,
}

impl SqliteStore {
    /// The sessions of `swarm` that have not readably ended and that nothing replaced, by
    /// member. One whose Swarm cannot be read is shown too.
    pub fn show_sessions(&self, swarm: &SwarmId) -> Result<Vec<ShownSession>, StoreError> {
        let mut out = self.read(Of::Nobody("session"), |c| {
            let mut stmt = c
                .prepare(&format!(
                    "WITH {all}
                     SELECT {SESSION_COLUMNS} FROM sessions AS s NOT INDEXED
                     WHERE s.replaced_at IS NULL OR {latest}",
                    all = crate::ALL_SESSIONS,
                    latest = crate::session_latest!("all_sessions")
                ))
                .map_err(|e| sql_err(&e))?;
            let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
            let mut out = Vec::new();
            while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
                if readably_ended(r, 6) {
                    continue;
                }
                let shown = shown(r)?;
                if shown.swarm.is_none_or(|s| s == *swarm) {
                    out.push(shown);
                }
            }
            Ok(out)
        })?;
        out.sort_by(|a, b| (&a.member, a.session).cmp(&(&b.member, b.session)));
        Ok(out)
    }
}

fn shown(r: &rusqlite::Row<'_>) -> Result<ShownSession, StoreError> {
    let text = |i: usize| r.get::<_, String>(i).ok();
    let sound = match session_record(r).map_err(|e| sql_err(&e)).flatten() {
        Ok(_) => true,
        Err(StoreError::Corrupt(_)) => false,
        Err(e) => return Err(e),
    };
    Ok(ShownSession {
        session: text(0).and_then(|t| t.parse().ok()),
        swarm: text(1).and_then(|t| t.parse().ok()),
        member: text(2).and_then(|t| t.parse().ok()),
        epoch: (r.get::<_, i64>(3).ok())
            .and_then(|v| uint(v).ok())
            .and_then(|v| Epoch::new(v).ok()),
        owner: text(4).and_then(|t| SessionOwner::parse(&t)),
        binding: r.get(5).ok(),
        suspended: match r.get::<_, Option<i64>>(13) {
            Ok(None) => Some(None),
            Ok(Some(n)) => uint(n).ok().map(Some),
            Err(_) => None,
        },
        sound,
    })
}

/// Whether the current session of its member is still the one that was seen.
fn is_seen(tx: &Connection, swarm: &SwarmId, seen: &SeenSession) -> Result<bool, StoreError> {
    match current_session_of(tx, "", swarm, &seen.member) {
        Ok(now) => Ok(now.is_some_and(|s| {
            s.ended.is_none()
                && s.session_id == seen.session
                && s.epoch == seen.epoch
                && s.suspended == Some(seen.suspended)
        })),
        // It read when it was shown.
        Err(StoreError::Corrupt(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// `OperatorStore::accept_sessions`.
pub(crate) fn accept(
    store: &mut SqliteStore,
    operator: &OperatorId,
    expected_epoch: u64,
    swarm: &SwarmId,
    seen: &[SeenSession],
    at: WallMs,
) -> Result<Acceptance, StoreError> {
    store.write(
        points::ACCEPT,
        points::ACCEPT_COMMIT,
        Of::Swarm(swarm, "session"),
        |tx, faults| {
            crate::operator::check_operator(tx, operator, expected_epoch)?;
            let has: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM grants WHERE principal = ?1 AND swarm_id = ?2)",
                    [operator.to_string(), swarm.to_string()],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&e))?;
            if !has {
                return Err(StoreError::Conflict);
            }
            let mut changed = Vec::new();
            for s in seen {
                if !is_seen(tx, swarm, s)? {
                    changed.push(s.member.clone());
                }
            }
            if !changed.is_empty() {
                return Ok(Acceptance::Changed(changed));
            }
            for s in seen {
                let done = tx
                    .execute(
                        "UPDATE sessions SET suspended = NULL WHERE session_id = ?1",
                        [s.session.to_string()],
                    )
                    .map_err(|e| sql_err(&e))?;
                if done != 1 {
                    return Err(StoreError::Conflict);
                }
                faults.check(points::ACCEPT_AFTER_ROW)?;
                let ctx = AuditCtx {
                    at,
                    swarm: Some(swarm),
                    delivery: None,
                };
                push_audit(tx, ctx, &s.accepted_by(operator))?;
            }
            crate::operator::reset_attempts(tx)?;
            let left: i64 = tx
                .query_row(
                    "SELECT count(*) FROM sessions NOT INDEXED
                     WHERE swarm_id = ?1 AND suspended IS NOT NULL
                       AND ended_at IS NULL AND replaced_at IS NULL",
                    [swarm.to_string()],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&e))?;
            Ok(Acceptance::Done {
                still_suspended: uint(left)?,
            })
        },
    )
}
