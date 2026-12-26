//! [`ShadowStore`] over SQLite (SPEC §13). Shadow rows live in their own tables and
//! their own transactions; only window open, close and discard write audit events.

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::ext_paseo::shadow::{
    AggregateKey, AliasRow, AttemptRow, CapturePoint, CaptureRow, FactRow, GapRow, LineageRow,
    ObservationBody, ShadowBatch, ShadowStore, StageFilter, StageRow, WindowRecord, WindowScope,
    WindowState,
};
use swarm_kernel_core::ids::{SwarmId, WindowId};
use swarm_kernel_core::traits::{AuditEvent, OperationRecord, PrincipalRef, StoreError, WallMs};

use crate::codec::{Flag, MAX_NUMBER, corrupt, int, parse, sql_err, uint};
use crate::damage::Of;
use crate::damage::served;
use crate::{AuditCtx, SqliteStore, points, push_audit, record_operation};

pub(crate) const WINDOW_COLUMNS: &str = "window_id, swarm_id, observer, operator, state, opened_at, \
     closed_at, discarded_at, observed_from, policy_revision, control_revision, mode_revision, \
     trust, baseline_trusted, control_rollback, comparator_version, policy, open_operation, \
     close_operation, discard_operation, observations, facts, simulated_seq, scope_project, \
     scope_workspace";

fn opt_time(v: Option<i64>) -> Result<Option<WallMs>, StoreError> {
    v.map(|t| uint(t).map(WallMs)).transpose()
}

pub(crate) fn window_from(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<WindowRecord, StoreError>> {
    let get_text = |i: usize| r.get::<_, String>(i);
    let id = get_text(0)?;
    let swarm = get_text(1)?;
    let observer = get_text(2)?;
    let operator = get_text(3)?;
    let state = get_text(4)?;
    let opened_at: i64 = r.get(5)?;
    let closed_at: Option<i64> = r.get(6)?;
    let discarded_at: Option<i64> = r.get(7)?;
    let observed_from: Option<i64> = r.get(8)?;
    let revisions: [i64; 3] = [r.get(9)?, r.get(10)?, r.get(11)?];
    let trust: Vec<u8> = r.get(12)?;
    let Flag(baseline_trusted) = r.get(13)?;
    let Flag(control_rollback) = r.get(14)?;
    let comparator_version: String = r.get(15)?;
    let policy: Vec<u8> = r.get(16)?;
    let open_operation: String = r.get(17)?;
    let close_operation: Option<String> = r.get(18)?;
    let discard_operation: Option<String> = r.get(19)?;
    let counts: [i64; 3] = [r.get(20)?, r.get(21)?, r.get(22)?];
    let scope: (Option<String>, Option<String>) = (r.get(23)?, r.get(24)?);
    Ok((|| {
        // Each end of a window has its time, and an open one has none.
        let times = (closed_at.is_some(), discarded_at.is_some());
        let sound = match WindowState::parse(&state) {
            Some(WindowState::Open) => times == (false, false),
            Some(WindowState::Closed) => times == (true, false),
            // Only a closed one is discarded.
            Some(WindowState::Discarded) => times == (true, true),
            None => false,
        };
        if !sound {
            return Err(corrupt());
        }
        Ok(WindowRecord {
            window_id: parse(&id)?,
            swarm: parse(&swarm)?,
            observer: parse(&observer)?,
            operator: parse(&operator)?,
            state: WindowState::parse(&state).ok_or_else(corrupt)?,
            opened_at: WallMs(uint(opened_at)?),
            closed_at: opt_time(closed_at)?,
            discarded_at: opt_time(discarded_at)?,
            observed_from: opt_time(observed_from)?,
            policy_revision: uint(revisions[0])?,
            control_revision: uint(revisions[1])?,
            mode_revision: uint(revisions[2])?,
            trust,
            baseline_trusted,
            control_rollback,
            comparator_version,
            policy,
            open_operation,
            close_operation,
            discard_operation,
            observations: uint(counts[0])?,
            facts: uint(counts[1])?,
            simulated_seq: uint(counts[2])?,
            scope: match scope {
                (Some(project_ref), Some(workspace_ref)) => Some(WindowScope {
                    project_ref,
                    workspace_ref,
                }),
                (None, None) => None,
                _ => return Err(corrupt()),
            },
        })
    })())
}

fn query_windows(
    c: &Connection,
    sql: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<WindowRecord>, StoreError> {
    let mut stmt = c.prepare(sql).map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map(args, window_from)
        .map_err(|e| sql_err(&e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql_err(&e))?;
    rows.into_iter().collect()
}

fn window_state(tx: &Connection, id: &WindowId) -> Result<Option<WindowState>, StoreError> {
    let state: Option<String> = tx
        .query_row(
            "SELECT state FROM paseo_shadow_windows WHERE window_id = ?1",
            [id.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    state
        .map(|s| WindowState::parse(&s).ok_or_else(corrupt))
        .transpose()
}

fn window_audit<'a>(swarm: &'a SwarmId, at: WallMs) -> AuditCtx<'a> {
    AuditCtx {
        at,
        swarm: Some(swarm),
        delivery: None,
    }
}

fn window_swarm(tx: &Connection, id: &WindowId) -> Result<SwarmId, StoreError> {
    let swarm: String = tx
        .query_row(
            "SELECT swarm_id FROM paseo_shadow_windows WHERE window_id = ?1",
            [id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    parse(&swarm)
}

/// Deletes every detail row of `window` and returns the deleted (observations, gaps).
fn delete_rows(tx: &Connection, window: &str) -> Result<(u64, u64), StoreError> {
    let observations = tx
        .execute(
            "DELETE FROM paseo_shadow_observations WHERE window_id = ?1",
            [window],
        )
        .map_err(|e| sql_err(&e))?;
    let gaps = tx
        .execute(
            "DELETE FROM paseo_shadow_gaps WHERE window_id = ?1",
            [window],
        )
        .map_err(|e| sql_err(&e))?;
    for table in [
        "paseo_shadow_attempts",
        "paseo_shadow_aliases",
        "paseo_shadow_aggregates",
        "paseo_shadow_captures",
        "paseo_shadow_proposals",
        "paseo_shadow_scope_changes",
        "paseo_shadow_lineage",
    ] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE window_id = ?1"),
            [window],
        )
        .map_err(|e| sql_err(&e))?;
    }
    let n = |v: usize| u64::try_from(v).map_err(|_| StoreError::Exhausted);
    Ok((n(observations)?, n(gaps)?))
}

fn add_gap(tx: &Connection, window: &str, gap: &GapRow) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO paseo_shadow_gaps (window_id, gap_id, source, digest, reason, count, from_ms, to_ms)
         VALUES (?1, ?2, 'kernel', NULL, ?3, ?4, ?5, ?6)
         ON CONFLICT (window_id, gap_id) DO UPDATE SET count = count + excluded.count,
           from_ms = min(from_ms, excluded.from_ms), to_ms = max(to_ms, excluded.to_ms)",
        params![
            window,
            format!("kernel:{}", gap.reason),
            gap.reason,
            int(gap.count)?,
            int(gap.from.0)?,
            int(gap.to.0)?
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// No ledger without damage reaches this row number: every new row gets the next one.
const SOUND_SEQ_END: i64 = 1 << 52;

/// The number of the next observation of `window`: larger than those of its Swarm, whose
/// pages follow it, and one that can be read back. All Swarms share the numbers, so a
/// damaged one of another Swarm must not decide it (SPEC §15.11). `last` is the one this
/// batch gave before.
fn next_seq(tx: &Connection, window: &str, last: Option<i64>) -> Result<i64, StoreError> {
    let get = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Result<Option<i64>, StoreError> {
        tx.query_row(sql, params, |r| r.get(0))
            .map_err(|e| sql_err(&e))
    };
    let sound = "SELECT coalesce(max(seq), 0) + 1 FROM paseo_shadow_observations
         WHERE seq >= 0 AND seq < ?1";
    if let Some(next) = get(sound, &[&SOUND_SEQ_END])?
        && next < SOUND_SEQ_END
        && last.is_none_or(|l| l < next)
    {
        return Ok(next);
    }
    // A damaged number stands right below the end: the first free one after the Swarm's own.
    let end = int(MAX_NUMBER)?;
    let own = match last {
        Some(last) => last,
        None => get(
            "SELECT coalesce(max(o.seq), 0) FROM paseo_shadow_observations AS o
             WHERE o.seq BETWEEN 0 AND ?2 AND o.window_id IN (
                SELECT w.window_id FROM paseo_shadow_windows AS w WHERE w.swarm_id =
                    (SELECT swarm_id FROM paseo_shadow_windows WHERE window_id = ?1))",
            &[&window, &end],
        )?
        .unwrap_or(0),
    };
    let free = "SELECT CASE
            WHEN ?1 < ?2 AND NOT EXISTS (SELECT 1 FROM paseo_shadow_observations WHERE seq = ?1 + 1)
                THEN ?1 + 1
            ELSE (SELECT s.seq + 1 FROM paseo_shadow_observations AS s
                WHERE s.seq > ?1 AND s.seq < ?2 AND NOT EXISTS (
                    SELECT 1 FROM paseo_shadow_observations AS n WHERE n.seq = s.seq + 1)
                ORDER BY s.seq LIMIT 1) END";
    get(free, &[&own, &end])?.ok_or(StoreError::Exhausted)
}

fn write_batch(tx: &Connection, window: &str, batch: &ShadowBatch) -> Result<(), StoreError> {
    let mut last = None;
    let mut stored: u64 = 0;
    let mut facts: u64 = 0;
    for o in &batch.observations {
        let (kind, fact, member, operation, stage, attempt, classification, body) = match &o.body {
            ObservationBody::Fact { kind, member, data } => (
                "fact",
                Some(kind.as_str()),
                member.as_deref(),
                None,
                None,
                None,
                None,
                data,
            ),
            ObservationBody::Stage {
                operation,
                stage,
                attempt_id,
                classification,
                codes: _,
                record,
            } => (
                "stage",
                None,
                None,
                Some(operation.as_str()),
                Some(stage.as_str()),
                Some(attempt_id.as_str()),
                Some(classification.as_str()),
                record,
            ),
        };
        // `,code,…,` so the `code` filter matches whole codes (codes hold no commas).
        let codes = match &o.body {
            ObservationBody::Stage { codes, .. } => Some(format!(",{},", codes.join(","))),
            ObservationBody::Fact { .. } => None,
        };
        let seq = next_seq(tx, window, last)?;
        last = Some(seq);
        // Whether the run already holds this ordinal (checked before this row exists).
        let duplicate: bool = tx
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM paseo_shadow_observations
                   WHERE window_id = ?1 AND run_id = ?2 AND ordinal = ?3)",
                params![window, o.at.run_id, int(o.at.ordinal)?],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))?;
        tx.execute(
            "INSERT INTO paseo_shadow_observations (window_id, observation_id, digest, run_id, ordinal,
               observed_at, recorded_at, kind, fact, member, operation, stage, attempt_id,
               classification, body, codes, seq)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                window,
                o.observation_id,
                &o.digest[..],
                o.at.run_id,
                int(o.at.ordinal)?,
                int(o.at.observed_at.0)?,
                int(o.recorded_at.0)?,
                kind,
                fact,
                member,
                operation,
                stage,
                attempt,
                classification,
                body,
                codes,
                seq
            ],
        )
        .map_err(|e| sql_err(&e))?;
        tx.execute(
            "INSERT INTO paseo_shadow_captures
               (window_id, run_id, count, min_ordinal, max_ordinal, duplicates, last_at)
             VALUES (?1, ?2, 1, ?3, ?3, ?5, ?4)
             ON CONFLICT (window_id, run_id) DO UPDATE SET count = count + 1,
               min_ordinal = min(min_ordinal, excluded.min_ordinal),
               max_ordinal = max(max_ordinal, excluded.max_ordinal),
               duplicates = duplicates + excluded.duplicates,
               last_at = max(last_at, excluded.last_at)",
            params![
                window,
                o.at.run_id,
                int(o.at.ordinal)?,
                int(o.recorded_at.0)?,
                i64::from(duplicate)
            ],
        )
        .map_err(|e| sql_err(&e))?;
        stored = stored.saturating_add(1);
        if kind == "fact" {
            facts = facts.saturating_add(1);
        }
    }
    for a in &batch.attempts {
        tx.execute(
            "INSERT INTO paseo_shadow_attempts (window_id, attempt_id, state, next_deadline)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (window_id, attempt_id) DO UPDATE SET state = excluded.state,
               next_deadline = excluded.next_deadline",
            params![
                window,
                a.attempt_id,
                a.state,
                a.next_deadline.map(|d| int(d.0)).transpose()?
            ],
        )
        .map_err(|e| sql_err(&e))?;
    }
    for a in &batch.aliases {
        tx.execute(
            "INSERT OR IGNORE INTO paseo_shadow_aliases (window_id, alias, lineage, run_id, ordinal)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![window, int(a.alias)?, a.lineage, a.run_id, int(a.ordinal)?],
        )
        .map_err(|e| sql_err(&e))?;
    }
    for (key, n) in &batch.aggregates {
        tx.execute(
            "INSERT INTO paseo_shadow_aggregates (window_id, operation, stage, counter, code, n)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (window_id, operation, stage, counter, code) DO UPDATE SET n = n + excluded.n",
            params![window, key.operation, key.stage, key.counter, key.code, int(*n)?],
        )
        .map_err(|e| sql_err(&e))?;
    }
    for gap in &batch.kernel_gaps {
        add_gap(tx, window, gap)?;
    }
    for at in &batch.scope_changes {
        tx.execute(
            "INSERT INTO paseo_shadow_scope_changes (window_id, run_id, ordinal, observed_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![window, at.run_id, int(at.ordinal)?, int(at.observed_at.0)?],
        )
        .map_err(|e| sql_err(&e))?;
    }
    for (p, at) in &batch.proposals {
        tx.execute(
            "INSERT OR IGNORE INTO paseo_shadow_proposals
               (window_id, proposal_ref, run_id, ordinal, observed_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                window,
                p,
                at.run_id,
                int(at.ordinal)?,
                int(at.observed_at.0)?
            ],
        )
        .map_err(|e| sql_err(&e))?;
    }
    for row in &batch.lineage {
        tx.execute(
            "INSERT OR IGNORE INTO paseo_shadow_lineage
               (window_id, key, run_id, ordinal, observed_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                window,
                row.key,
                row.at.run_id,
                int(row.at.ordinal)?,
                int(row.at.observed_at.0)?,
                row.data
            ],
        )
        .map_err(|e| sql_err(&e))?;
    }
    tx.execute(
        "UPDATE paseo_shadow_windows SET observations = observations + ?2, facts = facts + ?3,
           simulated_seq = coalesce(?4, simulated_seq)
         WHERE window_id = ?1",
        params![
            window,
            int(stored)?,
            int(facts)?,
            batch.simulated_seq.map(int).transpose()?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    Ok(())
}

fn attempt_from(
    window: &WindowId,
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, Vec<u8>, Option<i64>)> {
    let _ = window;
    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
}

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
    /// Inserts a window record exactly as given (state, times, operations and
    /// counters), closing nothing. Test fixtures only.
    pub fn seed_window(&mut self, w: &WindowRecord) -> Result<(), StoreError> {
        let time = |t: Option<WallMs>| t.map(|t| int(t.0)).transpose();
        self.conn
            .execute(
                &format!(
                    "INSERT INTO paseo_shadow_windows ({WINDOW_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5,
                       ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
                       ?21, ?22, ?23, ?24, ?25)"
                ),
                params![
                    w.window_id.to_string(),
                    w.swarm.to_string(),
                    w.observer.to_string(),
                    w.operator.to_string(),
                    w.state.as_str(),
                    int(w.opened_at.0)?,
                    time(w.closed_at)?,
                    time(w.discarded_at)?,
                    time(w.observed_from)?,
                    int(w.policy_revision)?,
                    int(w.control_revision)?,
                    int(w.mode_revision)?,
                    w.trust,
                    w.baseline_trusted,
                    w.control_rollback,
                    w.comparator_version,
                    w.policy,
                    w.open_operation,
                    w.close_operation,
                    w.discard_operation,
                    int(w.observations)?,
                    int(w.facts)?,
                    int(w.simulated_seq)?,
                    w.scope.as_ref().map(|s| s.project_ref.as_str()),
                    w.scope.as_ref().map(|s| s.workspace_ref.as_str())
                ],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }
}

fn attempt_row(r: &rusqlite::Row<'_>) -> Result<AttemptRow, StoreError> {
    let g = |e: rusqlite::Error| sql_err(&e);
    Ok(AttemptRow {
        window_id: parse(&r.get::<_, String>(0).map_err(g)?)?,
        attempt_id: r.get(1).map_err(g)?,
        state: r.get(2).map_err(g)?,
        next_deadline: opt_time(r.get(3).map_err(g)?)?,
    })
}

/// The Swarm of a comparison window, and so of its detail rows.
const WINDOW_SWARM: &str = "SELECT swarm_id FROM paseo_shadow_windows WHERE window_id = ?1";

impl ShadowStore for SqliteStore {
    fn shadow_window(&self, id: &WindowId) -> Result<Option<WindowRecord>, StoreError> {
        self.read_by_id("shadow window", WINDOW_SWARM, &id.to_string(), |c| {
            Ok(query_windows(
                c,
                &format!("SELECT {WINDOW_COLUMNS} FROM paseo_shadow_windows WHERE window_id = ?1"),
                &[&id.to_string()],
            )?
            .into_iter()
            .next())
        })
    }

    fn shadow_windows(
        &self,
        swarm: &SwarmId,
        after: Option<&WindowId>,
        limit: usize,
    ) -> Result<Vec<WindowRecord>, StoreError> {
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        self.read_for(swarm, "shadow window", |c| match after {
            None => query_windows(
                c,
                &format!(
                    "SELECT {WINDOW_COLUMNS} FROM paseo_shadow_windows WHERE swarm_id = ?1
                     ORDER BY opened_at DESC, window_id DESC LIMIT ?2"
                ),
                &[&swarm.to_string(), &limit],
            ),
            Some(after) => query_windows(
                c,
                &format!(
                    "SELECT {WINDOW_COLUMNS} FROM paseo_shadow_windows w WHERE swarm_id = ?1
                       AND (opened_at, window_id) < (SELECT opened_at, window_id
                         FROM paseo_shadow_windows WHERE window_id = ?2)
                     ORDER BY opened_at DESC, window_id DESC LIMIT ?3"
                ),
                &[&swarm.to_string(), &after.to_string(), &limit],
            ),
        })
    }

    fn latest_window(&self, swarm: &SwarmId) -> Result<Option<WindowRecord>, StoreError> {
        Ok(self.shadow_windows(swarm, None, 1)?.into_iter().next())
    }

    fn open_window_of(&self, swarm: &SwarmId) -> Result<Option<WindowRecord>, StoreError> {
        let rows = self.read_for(swarm, "shadow window", |c| {
            query_windows(
                c,
                &format!(
                    "SELECT {WINDOW_COLUMNS} FROM paseo_shadow_windows
                     WHERE swarm_id = ?1 AND state = 'open'
                     ORDER BY opened_at DESC, window_id DESC LIMIT 1"
                ),
                &[&swarm.to_string()],
            )
        })?;
        Ok(rows.into_iter().next())
    }

    fn policy_committer(&self, swarm: &SwarmId) -> Result<Option<PrincipalRef>, StoreError> {
        self.read_for(swarm, "policy", |c| {
            let who: Option<String> = c
                .query_row(
                    "SELECT committed_by FROM policies WHERE swarm_id = ?1",
                    [swarm.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            who.map(|w| crate::parse_principal(&w)).transpose()
        })
    }

    fn open_window(
        &mut self,
        w: WindowRecord,
        operation: OperationRecord,
        audit: Vec<AuditEvent>,
    ) -> Result<(), StoreError> {
        self.write(
            points::SHADOW_WINDOW,
            points::SHADOW_WINDOW_COMMIT,
            Of::Swarm(&w.swarm, "shadow window"),
            |tx, _| {
                let id = w.window_id.to_string();
                tx.execute(
                    "UPDATE paseo_shadow_windows SET state = 'closed', closed_at = ?2
                 WHERE swarm_id = ?1 AND state = 'open'",
                    params![w.swarm.to_string(), int(w.opened_at.0)?],
                )
                .map_err(|e| sql_err(&e))?;
                tx.execute(
                    &format!(
                        "INSERT INTO paseo_shadow_windows ({WINDOW_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, 'open', ?5, NULL, NULL, ?6, ?7, ?8, ?9, ?10, ?11,
                       ?12, ?13, ?14, ?15, NULL, NULL, 0, 0, 0, ?16, ?17)"
                    ),
                    params![
                        id,
                        w.swarm.to_string(),
                        w.observer.to_string(),
                        w.operator.to_string(),
                        int(w.opened_at.0)?,
                        w.observed_from.map(|t| int(t.0)).transpose()?,
                        int(w.policy_revision)?,
                        int(w.control_revision)?,
                        int(w.mode_revision)?,
                        w.trust,
                        w.baseline_trusted,
                        w.control_rollback,
                        w.comparator_version,
                        w.policy,
                        w.open_operation,
                        w.scope.as_ref().map(|s| s.project_ref.as_str()),
                        w.scope.as_ref().map(|s| s.workspace_ref.as_str())
                    ],
                )
                .map_err(|e| sql_err(&e))?;
                for a in &audit {
                    push_audit(tx, window_audit(&w.swarm, w.opened_at), a)?;
                }
                record_operation(tx, &operation)
            },
        )
    }

    fn close_window(
        &mut self,
        id: &WindowId,
        at: WallMs,
        operation_id: &str,
        operation: OperationRecord,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.write(
            points::SHADOW_WINDOW,
            points::SHADOW_WINDOW_COMMIT,
            Of::Row("shadow window", WINDOW_SWARM, &id.to_string()),
            |tx, _| {
                if window_state(tx, id)? != Some(WindowState::Open) {
                    return Err(StoreError::Conflict);
                }
                tx.execute(
                "UPDATE paseo_shadow_windows SET state = 'closed', closed_at = ?2, close_operation = ?3
                 WHERE window_id = ?1",
                params![id.to_string(), int(at.0)?, operation_id],
            )
            .map_err(|e| sql_err(&e))?;
                let swarm = window_swarm(tx, id)?;
                push_audit(tx, window_audit(&swarm, at), &audit)?;
                record_operation(tx, &operation)
            },
        )
    }

    fn discard_window(
        &mut self,
        id: &WindowId,
        at: WallMs,
        operation_id: &str,
        operation: &dyn Fn(u64, u64) -> Result<(OperationRecord, AuditEvent), StoreError>,
    ) -> Result<(u64, u64), StoreError> {
        self.write(
            points::SHADOW_WINDOW,
            points::SHADOW_WINDOW_COMMIT,
            Of::Row("shadow window", WINDOW_SWARM, &id.to_string()),
            |tx, _| {
                if window_state(tx, id)? != Some(WindowState::Closed) {
                    return Err(StoreError::Conflict);
                }
                let (observations, gaps) = delete_rows(tx, &id.to_string())?;
                tx.execute(
                    "UPDATE paseo_shadow_windows SET state = 'discarded', discarded_at = ?2,
                   discard_operation = ?3, observations = 0, facts = 0
                 WHERE window_id = ?1",
                    params![id.to_string(), int(at.0)?, operation_id],
                )
                .map_err(|e| sql_err(&e))?;
                let (record, audit) = operation(observations, gaps)?;
                let swarm = window_swarm(tx, id)?;
                push_audit(tx, window_audit(&swarm, at), &audit)?;
                record_operation(tx, &record)?;
                Ok((observations, gaps))
            },
        )
    }

    fn shadow_total(&self, per_window: u64) -> Result<u64, StoreError> {
        self.read(Of::All("shadow window"), |c| {
            let n: i64 = c
                .query_row(
                    concat!(
                        "SELECT coalesce(sum(min(observations, ?1)), 0) FROM paseo_shadow_windows
                         WHERE typeof(observations) = 'integer'
                           AND observations BETWEEN 0 AND ?2 AND ",
                        served!("swarm_id", "?3")
                    ),
                    params![
                        int(per_window.min(MAX_NUMBER))?,
                        int(MAX_NUMBER)?,
                        self.left_out
                    ],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&e))?;
            uint(n)
        })
    }

    fn shadow_observation(
        &self,
        window: &WindowId,
        observation_id: &str,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        self.read_by_id(
            "shadow observation",
            WINDOW_SWARM,
            &window.to_string(),
            |c| {
                let digest: Option<Vec<u8>> = c
                    .query_row(
                        "SELECT digest FROM paseo_shadow_observations
                     WHERE window_id = ?1 AND observation_id = ?2",
                        params![window.to_string(), observation_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| sql_err(&e))?;
                digest
                    .map(|d| <[u8; 32]>::try_from(d.as_slice()).map_err(|_| corrupt()))
                    .transpose()
            },
        )
    }

    fn shadow_attempt(
        &self,
        window: &WindowId,
        attempt_id: &str,
    ) -> Result<Option<AttemptRow>, StoreError> {
        self.read_by_id("shadow attempt", WINDOW_SWARM, &window.to_string(), |c| {
            let row = c
                .query_row(
                    "SELECT attempt_id, state, next_deadline FROM paseo_shadow_attempts
                     WHERE window_id = ?1 AND attempt_id = ?2",
                    params![window.to_string(), attempt_id],
                    |r| attempt_from(window, r),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            row.map(|(attempt_id, state, next)| {
                Ok(AttemptRow {
                    window_id: *window,
                    attempt_id,
                    state,
                    next_deadline: opt_time(next)?,
                })
            })
            .transpose()
        })
    }

    fn scope_changed_before(
        &self,
        window: &WindowId,
        before: &CapturePoint,
    ) -> Result<bool, StoreError> {
        self.read_by_id(
            "shadow observation",
            WINDOW_SWARM,
            &window.to_string(),
            |c| {
                c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM paseo_shadow_scope_changes WHERE window_id = ?1
                   AND ((run_id = ?2 AND ordinal < ?3) OR (run_id <> ?2 AND observed_at < ?4)))",
                    params![
                        window.to_string(),
                        before.run_id,
                        int(before.ordinal)?,
                        int(before.observed_at.0)?
                    ],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&e))
            },
        )
    }

    fn fact_members(
        &self,
        window: &WindowId,
        kind: &str,
        before: &CapturePoint,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        self.read_by_id(
            "shadow observation",
            WINDOW_SWARM,
            &window.to_string(),
            |c| {
                let mut stmt = c
                    .prepare(
                        "SELECT DISTINCT member FROM paseo_shadow_observations
                     WHERE window_id = ?1 AND kind = 'fact' AND fact = ?2 AND member IS NOT NULL
                       AND ((run_id = ?3 AND ordinal < ?4) OR (run_id <> ?3 AND observed_at < ?5))
                     ORDER BY member LIMIT ?6",
                    )
                    .map_err(|e| sql_err(&e))?;
                let rows = stmt
                    .query_map(
                        params![
                            window.to_string(),
                            kind,
                            before.run_id,
                            int(before.ordinal)?,
                            int(before.observed_at.0)?,
                            i64::try_from(limit).map_err(|_| StoreError::Exhausted)?
                        ],
                        |r| r.get::<_, String>(0),
                    )
                    .map_err(|e| sql_err(&e))?;
                rows.map(|r| r.map_err(|e| sql_err(&e))).collect()
            },
        )
    }

    fn shadow_lineage(
        &self,
        window: &WindowId,
        limit: usize,
    ) -> Result<Vec<LineageRow>, StoreError> {
        self.read_by_id("shadow lineage", WINDOW_SWARM, &window.to_string(), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT key, run_id, ordinal, observed_at, data FROM paseo_shadow_lineage
                     WHERE window_id = ?1 ORDER BY rowid LIMIT ?2",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(
                    params![
                        window.to_string(),
                        i64::try_from(limit).map_err(|_| StoreError::Exhausted)?
                    ],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, Vec<u8>>(4)?,
                        ))
                    },
                )
                .map_err(|e| sql_err(&e))?;
            rows.map(|r| {
                let (key, run_id, ordinal, observed_at, data) = r.map_err(|e| sql_err(&e))?;
                Ok(LineageRow {
                    key,
                    at: CapturePoint {
                        run_id,
                        ordinal: uint(ordinal)?,
                        observed_at: WallMs(uint(observed_at)?),
                    },
                    data,
                })
            })
            .collect()
        })
    }

    fn shadow_proposal(
        &self,
        window: &WindowId,
        proposal_ref: &str,
    ) -> Result<Option<CapturePoint>, StoreError> {
        self.read_by_id("shadow proposal", WINDOW_SWARM, &window.to_string(), |c| {
            let row: Option<(Option<String>, Option<i64>, Option<i64>)> = c
                .query_row(
                    "SELECT run_id, ordinal, observed_at FROM paseo_shadow_proposals
                     WHERE window_id = ?1 AND proposal_ref = ?2",
                    params![window.to_string(), proposal_ref],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            match row {
                Some((Some(run_id), Some(ordinal), Some(at))) => Ok(Some(CapturePoint {
                    run_id,
                    ordinal: uint(ordinal)?,
                    observed_at: WallMs(uint(at)?),
                })),
                _ => Ok(None),
            }
        })
    }

    fn latest_fact(
        &self,
        window: &WindowId,
        kind: &str,
        member: Option<&str>,
        before: &CapturePoint,
    ) -> Result<Option<FactRow>, StoreError> {
        type Raw = (String, i64, i64, Vec<u8>);
        self.read_by_id(
            "shadow observation",
            WINDOW_SWARM,
            &window.to_string(),
            |c| {
                let query =
                    |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<Option<Raw>, StoreError> {
                        c.query_row(sql, p, |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                            .optional()
                            .map_err(|e| sql_err(&e))
                    };
                let (w, ordinal, at) = (
                    window.to_string(),
                    int(before.ordinal)?,
                    int(before.observed_at.0)?,
                );
                // Within the stage's run, capture order only: `observed_at` cannot
                // reorder facts of one run (SPEC §13.5).
                let same = query(
                    "SELECT run_id, ordinal, observed_at, body FROM paseo_shadow_observations
                 WHERE window_id = ?1 AND kind = 'fact' AND fact = ?2 AND member IS ?3
                   AND run_id = ?4 AND ordinal < ?5
                 ORDER BY ordinal DESC, seq DESC LIMIT 1",
                    params![w, kind, member, before.run_id, ordinal],
                )?;
                let other = query(
                    "SELECT run_id, ordinal, observed_at, body FROM paseo_shadow_observations
                 WHERE window_id = ?1 AND kind = 'fact' AND fact = ?2 AND member IS ?3
                   AND run_id <> ?4 AND observed_at < ?5
                 ORDER BY observed_at DESC, ordinal DESC, seq DESC LIMIT 1",
                    params![w, kind, member, before.run_id, at],
                )?;
                let row = match (same, other) {
                    (Some(s), Some(o)) => Some(if o.2 > s.2 { o } else { s }),
                    (s, o) => s.or(o),
                };
                row.map(|(run_id, ordinal, observed_at, data)| {
                    Ok(FactRow {
                        kind: kind.to_owned(),
                        member: member.map(str::to_owned),
                        at: CapturePoint {
                            run_id,
                            ordinal: uint(ordinal)?,
                            observed_at: WallMs(uint(observed_at)?),
                        },
                        data,
                    })
                })
                .transpose()
            },
        )
    }

    fn shadow_aliases(
        &self,
        window: &WindowId,
        alias: u64,
        run_id: &str,
    ) -> Result<Vec<AliasRow>, StoreError> {
        self.read_by_id("shadow alias", WINDOW_SWARM, &window.to_string(), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT alias, lineage, run_id, ordinal FROM paseo_shadow_aliases
                     WHERE window_id = ?1 AND (alias = ?2 OR run_id = ?3)",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![window.to_string(), int(alias)?, run_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(|e| sql_err(&e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| sql_err(&e))?;
            rows.into_iter()
                .map(|(alias, lineage, run_id, ordinal)| {
                    Ok(AliasRow {
                        alias: uint(alias)?,
                        lineage,
                        run_id,
                        ordinal: uint(ordinal)?,
                    })
                })
                .collect()
        })
    }

    fn observer_gap(
        &self,
        window: &WindowId,
        gap_id: &str,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        self.read_by_id("shadow gap", WINDOW_SWARM, &window.to_string(), |c| {
            let digest: Option<Option<Vec<u8>>> = c
                .query_row(
                    "SELECT digest FROM paseo_shadow_gaps
                     WHERE window_id = ?1 AND gap_id = ?2 AND source = 'observer'",
                    params![window.to_string(), format!("observer:{gap_id}")],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            digest
                .flatten()
                .map(|d| <[u8; 32]>::try_from(d.as_slice()).map_err(|_| corrupt()))
                .transpose()
        })
    }

    fn record_shadow(
        &mut self,
        window: &WindowId,
        batch: ShadowBatch,
        allow_closed: bool,
    ) -> Result<(), StoreError> {
        self.write(
            points::SHADOW_RECORD,
            points::SHADOW_RECORD_COMMIT,
            Of::Row(
                "shadow window, attempt or gap",
                WINDOW_SWARM,
                &window.to_string(),
            ),
            |tx, faults| {
                match window_state(tx, window)? {
                    Some(WindowState::Open) => {}
                    Some(WindowState::Closed) if allow_closed => {}
                    _ => return Err(StoreError::Conflict),
                }
                write_batch(tx, &window.to_string(), &batch)?;
                faults.check(points::SHADOW_RECORD_AFTER_ROWS)?;
                Ok(())
            },
        )
    }

    fn record_observer_gap(
        &mut self,
        window: &WindowId,
        gap_id: &str,
        digest: [u8; 32],
        gap: GapRow,
    ) -> Result<(), StoreError> {
        self.write(
            points::SHADOW_RECORD,
            points::SHADOW_RECORD_COMMIT,
            Of::Row("shadow window", WINDOW_SWARM, &window.to_string()),
            |tx, _| {
                if window_state(tx, window)? != Some(WindowState::Open) {
                    return Err(StoreError::Conflict);
                }
                let inserted = tx
                    .execute(
                        "INSERT INTO paseo_shadow_gaps (window_id, gap_id, source, digest, reason, count,
                       from_ms, to_ms)
                     VALUES (?1, ?2, 'observer', ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT (window_id, gap_id) DO NOTHING",
                        params![
                            window.to_string(),
                            format!("observer:{gap_id}"),
                            &digest[..],
                            gap.reason,
                            int(gap.count)?,
                            int(gap.from.0)?,
                            int(gap.to.0)?
                        ],
                    )
                    .map_err(|e| sql_err(&e))?;
                if inserted != 1 {
                    return Err(StoreError::Conflict);
                }
                Ok(())
            },
        )
    }

    fn shadow_aggregates(&self, window: &WindowId) -> Result<Vec<(AggregateKey, u64)>, StoreError> {
        self.read_by_id("shadow aggregate", WINDOW_SWARM, &window.to_string(), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT operation, stage, counter, code, n FROM paseo_shadow_aggregates
                     WHERE window_id = ?1 ORDER BY operation, stage, counter, code",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([window.to_string()], |r| {
                    Ok((
                        AggregateKey {
                            operation: r.get(0)?,
                            stage: r.get(1)?,
                            counter: r.get(2)?,
                            code: r.get(3)?,
                        },
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(|e| sql_err(&e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| sql_err(&e))?;
            rows.into_iter().map(|(k, n)| Ok((k, uint(n)?))).collect()
        })
    }

    fn shadow_captures(
        &self,
        window: &WindowId,
        limit: usize,
    ) -> Result<Vec<CaptureRow>, StoreError> {
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        self.read_by_id("shadow capture", WINDOW_SWARM, &window.to_string(), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT run_id, count, min_ordinal, max_ordinal, last_at, duplicates FROM paseo_shadow_captures
                     WHERE window_id = ?1 ORDER BY last_at DESC, run_id LIMIT ?2",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![window.to_string(), limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                })
                .map_err(|e| sql_err(&e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| sql_err(&e))?;
            rows.into_iter()
                .map(|(run_id, count, min, max, last, duplicates)| {
                    Ok(CaptureRow {
                        run_id,
                        count: uint(count)?,
                        min_ordinal: uint(min)?,
                        max_ordinal: uint(max)?,
                        duplicates: uint(duplicates)?,
                        last_at: WallMs(uint(last)?),
                    })
                })
                .collect()
        })
    }

    fn shadow_capture_count(&self, window: &WindowId) -> Result<u64, StoreError> {
        self.read_by_id("shadow capture", WINDOW_SWARM, &window.to_string(), |c| {
            let n: i64 = c
                .query_row(
                    "SELECT count(*) FROM paseo_shadow_captures WHERE window_id = ?1",
                    [window.to_string()],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&e))?;
            uint(n)
        })
    }

    fn shadow_gaps(&self, window: &WindowId, limit: usize) -> Result<Vec<GapRow>, StoreError> {
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        self.read_by_id("shadow gap", WINDOW_SWARM, &window.to_string(), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT source, reason, count, from_ms, to_ms FROM paseo_shadow_gaps
                     WHERE window_id = ?1
                     ORDER BY source = 'kernel', from_ms, gap_id LIMIT ?2",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![window.to_string(), limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(|e| sql_err(&e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| sql_err(&e))?;
            rows.into_iter()
                .map(|(source, reason, count, from, to)| {
                    if source != "observer" && source != "kernel" {
                        return Err(corrupt());
                    }
                    Ok(GapRow {
                        source,
                        reason,
                        count: uint(count)?,
                        from: WallMs(uint(from)?),
                        to: WallMs(uint(to)?),
                    })
                })
                .collect()
        })
    }

    fn shadow_gap_count(&self, window: &WindowId) -> Result<u64, StoreError> {
        self.read_by_id("shadow gap", WINDOW_SWARM, &window.to_string(), |c| {
            let n: i64 = c
                .query_row(
                    "SELECT count(*) FROM paseo_shadow_gaps WHERE window_id = ?1",
                    [window.to_string()],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&e))?;
            uint(n)
        })
    }

    fn shadow_stages(
        &self,
        windows: &[WindowId],
        filter: &StageFilter,
        after_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StageRow>, StoreError> {
        let limit_sql = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let after = after_seq.map(int).transpose()?.unwrap_or(0);
        // The windows are of one Swarm.
        let first = windows.first().map(ToString::to_string).unwrap_or_default();
        let of = Of::Row("shadow observation", WINDOW_SWARM, &first);
        self.read(of, |c| {
            let mut out = Vec::new();
            let mut stmt = c
                .prepare(
                    "SELECT seq, operation, stage, attempt_id, classification, body
                     FROM paseo_shadow_observations
                     WHERE window_id = ?1 AND kind = 'stage' AND seq > ?2
                       AND (?3 IS NULL OR operation = ?3) AND (?4 IS NULL OR stage = ?4)
                       AND (?5 IS NULL OR classification = ?5)
                       AND (?6 IS NULL OR attempt_id = ?6)
                       AND (?7 IS NULL OR instr(codes, ',' || ?7 || ',') > 0)
                     ORDER BY seq LIMIT ?8",
                )
                .map_err(|e| sql_err(&e))?;
            for window in windows {
                let rows = stmt
                    .query_map(
                        params![
                            window.to_string(),
                            after,
                            filter.operation,
                            filter.stage,
                            filter.classification,
                            filter.attempt_id,
                            filter.code,
                            limit_sql
                        ],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, Option<String>>(1)?,
                                r.get::<_, Option<String>>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Vec<u8>>(5)?,
                            ))
                        },
                    )
                    .map_err(|e| sql_err(&e))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| sql_err(&e))?;
                for (seq, operation, stage, attempt_id, classification, record) in rows {
                    out.push(StageRow {
                        window_id: *window,
                        seq: uint(seq)?,
                        operation: operation.ok_or_else(corrupt)?,
                        stage: stage.ok_or_else(corrupt)?,
                        attempt_id: attempt_id.ok_or_else(corrupt)?,
                        classification: classification.ok_or_else(corrupt)?,
                        record,
                    });
                }
            }
            out.sort_by_key(|r| r.seq);
            out.truncate(limit);
            Ok(out)
        })
    }

    fn due_attempts(&self, due: WallMs, limit: usize) -> Result<Vec<AttemptRow>, StoreError> {
        self.read(Of::All("shadow attempt"), |c| {
            let mut stmt = c
                .prepare(concat!(
                    "SELECT a.window_id, a.attempt_id, a.state, a.next_deadline, w.swarm_id
                     FROM paseo_shadow_attempts a LEFT JOIN paseo_shadow_windows w ON w.window_id = a.window_id
                     WHERE a.next_deadline IS NOT NULL AND a.next_deadline <= ?1 AND ",
                    served!("coalesce(w.swarm_id, '')", "?2"),
                    " ORDER BY a.next_deadline"
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![int(due.0)?, self.left_out], |r| {
                    Ok((r.get(4).ok(), attempt_row(r)))
                })
                .map_err(|e| sql_err(&e))?;
            self.readable("shadow attempt", rows, limit)
        })
    }

    fn prune_shadow(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError> {
        let max = i64::try_from(max).map_err(|_| StoreError::Exhausted)?;
        let left_out = self.left_out.clone();
        self.write(
            points::SHADOW_PRUNE,
            points::SHADOW_PRUNE_COMMIT,
            Of::All("shadow window"), |tx, _| {
                let ids: Vec<String> = {
                    let mut stmt = tx
                        .prepare(
                            concat!("SELECT window_id FROM paseo_shadow_windows
                         WHERE state <> 'open' AND coalesce(discarded_at, closed_at) < ?1 AND ", served!("swarm_id", "?3"), "                          ORDER BY coalesce(discarded_at, closed_at) LIMIT ?2"),
                        )
                        .map_err(|e| sql_err(&e))?;
                    stmt.query_map(params![int(before.0)?, max, left_out], |r| r.get(0))
                        .map_err(|e| sql_err(&e))?
                        .collect::<Result<_, _>>()
                        .map_err(|e| sql_err(&e))?
                };
                for id in &ids {
                    delete_rows(tx, id)?;
                    tx.execute("DELETE FROM paseo_shadow_windows WHERE window_id = ?1", [id])
                        .map_err(|e| sql_err(&e))?;
                }
                Ok(ids.len())
            },
        )
    }
}
