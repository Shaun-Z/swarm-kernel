//! The switch records in the store: transitions, settlements, hand-back records, and the
//! transactions of a switch step, an offline downgrade and an adoption (SPEC §14.9, §14.10,
//! §12.5, store v6 and later). Every value is validated on read, as in `authority`.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::authority::{AuthMethod, Authority, AuthorityRecord, PlacementOrigin};
use swarm_kernel_core::ext_paseo::switch::{
    ADOPTED_ABORT_REASON, Adoption, Disposition, DrainAtStart, HandbackConsume,
    HandbackConsumption, HandbackMeta, HandbackPart, HandbackRecord, HandedBack, Handover,
    ManifestItem, ModeChange, OFFLINE_ABORT_REASON, OfflineDowngrade, OwnCounter, Revisions,
    SettlementKind, SettlementRecord, SwitchCommit, SwitchStep, SwitchStore, SwitchWrite,
    TransitionDetail, TransitionPhase, TransitionRecord, gave, operator_given,
};
use swarm_kernel_core::ids::{
    HandbackId, NodeId, OperationId, OperatorId, Seq, SwarmId, TransitionId,
};
use swarm_kernel_core::operator::GrantId;
use swarm_kernel_core::traits::{FaultInjector, StoreError, WallMs};

use crate::authority::{ranged, read};
use crate::codec::{corrupt, int, parse, sql_err, uint};
use crate::damage::Of;
use crate::ext_paseo::native::{may_leave, no_open_delivery_without_swarm};
use crate::ext_paseo::swarms::set_mode;
use crate::{AuditCtx, SqliteStore, bind_session_in, points, push_audit, record_operation};

type TransitionRow = (
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
    Option<i64>,
    Option<String>,
);

const TRANSITION_COLUMNS: &str = "transition_id, operation_id, from_authority, to_authority,
    phase, started_at, drain_deadline, committed_at, auth_method";

/// Who set the current placement of each Swarm that has one. `None`: nobody can say.
pub(crate) fn placed(
    tx: &Connection,
) -> Result<BTreeMap<SwarmId, Option<PlacementOrigin>>, StoreError> {
    let text = |r: &rusqlite::Row<'_>, i: usize| r.get::<_, String>(i).ok();
    let mut out = BTreeMap::new();
    let mut stmt = tx
        .prepare(
            "SELECT swarm_id, placed_by FROM paseo_swarms NOT INDEXED
             WHERE (placement_project = '' AND placement_workspace = '' AND placed_by = '')
                 IS NOT TRUE",
        )
        .map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        if let Some(swarm) = text(r, 0).and_then(|s| s.parse().ok()) {
            out.insert(swarm, text(r, 1).and_then(|by| PlacementOrigin::parse(&by)));
        }
    }
    Ok(out)
}

fn transition_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TransitionRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
    ))
}

fn transition(row: TransitionRow) -> Result<TransitionRecord, StoreError> {
    let (id, op, from, to, phase, started, deadline, committed, auth) = row;
    let phase = TransitionPhase::parse(&phase).ok_or_else(corrupt)?;
    // The time of the commit comes with it.
    if committed.is_some() != (phase == TransitionPhase::Committed) {
        return Err(corrupt());
    }
    Ok(TransitionRecord {
        transition_id: parse::<TransitionId>(&id)?,
        operation_id: OperationId::parse(&op).map_err(|_| corrupt())?,
        from: Authority::parse(&from).ok_or_else(corrupt)?,
        to: Authority::parse(&to).ok_or_else(corrupt)?,
        phase,
        started_at: WallMs(ranged(started)?),
        drain_deadline: WallMs(ranged(deadline)?),
        committed_at: committed.map(ranged).transpose()?.map(WallMs),
        auth_method: auth
            .map(|a| AuthMethod::parse(&a).ok_or_else(corrupt))
            .transpose()?,
    })
}

pub(crate) fn open_transition(
    c: &Connection,
    swarm: &SwarmId,
) -> Result<Option<TransitionRecord>, StoreError> {
    let mut stmt = c
        .prepare(&format!(
            "SELECT {TRANSITION_COLUMNS} FROM paseo_swarm_transitions
             WHERE swarm_id = ?1 AND phase IN ('fencing_in', 'draining_out')"
        ))
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map([swarm.to_string()], transition_row)
        .map_err(|e| sql_err(&e))?;
    let mut open = Vec::new();
    for row in rows {
        open.push(transition(row.map_err(|e| sql_err(&e))?)?);
    }
    // The unique index allows one; anything else is not a state we can act on.
    match open.len() {
        0 => Ok(None),
        1 => Ok(open.pop()),
        _ => Err(corrupt()),
    }
}

/// The Swarm of a transition, and so of its manifest and settlements.
const TRANSITION_SWARM: &str =
    "SELECT swarm_id FROM paseo_swarm_transitions WHERE transition_id = ?1";
fn handback_state(consumed: bool) -> &'static str {
    if consumed { "consumed" } else { "open" }
}

const HANDBACK_SWARM: &str = "SELECT swarm_id FROM paseo_handbacks WHERE handback_id = ?1";

pub(super) fn handback_from(r: &rusqlite::Row<'_>) -> Result<HandbackMeta, StoreError> {
    let g = |e: rusqlite::Error| sql_err(&e);
    let text = |i: usize| r.get::<_, String>(i).map_err(g);
    let number = |i: usize| r.get::<_, i64>(i).map_err(g).and_then(ranged);
    let consumed = match (
        r.get::<_, Option<i64>>(8).map_err(g)?,
        r.get::<_, Option<String>>(9).map_err(g)?,
        r.get::<_, Option<String>>(10).map_err(g)?,
    ) {
        (None, None, None) => None,
        (Some(at), Some(consumer_operation_id), Some(principal)) => Some(HandbackConsumption {
            at: WallMs(ranged(at)?),
            consumer_operation_id,
            principal,
        }),
        _ => return Err(corrupt()),
    };
    // A record that has lost all three could be consumed once more.
    if text(11)? != handback_state(consumed.is_some()) {
        return Err(corrupt());
    }
    Ok(HandbackMeta {
        handback_id: parse::<HandbackId>(&text(0)?)?,
        swarm: parse::<SwarmId>(&text(1)?)?,
        transition: r
            .get::<_, Option<String>>(2)
            .map_err(g)?
            .as_deref()
            .map(parse::<TransitionId>)
            .transpose()?,
        digest: text(3)?,
        created_at: WallMs(number(4)?),
        consumed,
        lineage: number(5)?,
        intents: number(6)?,
        deliveries: number(7)?,
    })
}

fn handback_in(
    c: &Connection,
    swarm: &SwarmId,
    id: &HandbackId,
) -> Result<Option<HandbackMeta>, StoreError> {
    let found = c
        .query_row(
            &format!("SELECT {HANDBACK_COLUMNS} FROM paseo_handbacks WHERE handback_id = ?1"),
            [id.to_string()],
            |r| {
                let owner: String = r.get(1)?;
                Ok((owner, handback_from(r)))
            },
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    match found {
        // Whose it is comes first: to anybody else it does not exist.
        Some((owner, meta)) if parse::<SwarmId>(&owner)? == *swarm => meta.map(Some),
        _ => Ok(None),
    }
}

pub(crate) const HANDED_BACK_COLUMNS: &str =
    "swarm_id, handback_id, mode_revision, node, last_origin_seq";

/// The row of [`HANDED_BACK_COLUMNS`], or `None` when a value of it cannot be read.
pub(crate) fn handed_back_from(r: &rusqlite::Row<'_>) -> Option<HandedBack> {
    let text = |i| r.get::<_, String>(i).ok();
    let number = |i| uint(r.get::<_, i64>(i).ok()?).ok();
    Some(HandedBack {
        handback_id: text(1)?.parse().ok()?,
        mode_revision: number(2)?,
        node: text(3)?.parse().ok()?,
        last_origin_seq: number(4)?,
    })
}

/// Writes a hand-back record, one row per item, and what stays when it is lost
/// ([`HandedBack`]), inside the commit transaction.
fn insert_handback(
    tx: &Connection,
    h: &HandbackRecord,
    change: &ModeChange,
    counter: &OwnCounter,
) -> Result<(), StoreError> {
    let m = &h.meta;
    let count = |items: &[Vec<u8>]| u64::try_from(items.len()).map_err(|_| corrupt());
    if m.consumed.is_some()
        || m.lineage != count(&h.lineage)?
        || m.intents != count(&h.intents)?
        || m.deliveries != count(&h.deliveries)?
    {
        return Err(StoreError::Conflict);
    }
    tx.execute(
        "INSERT INTO paseo_handbacks (handback_id, swarm_id, transition_id, digest, created_at,
           lineage_count, intents_count, deliveries_count, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open')",
        params![
            m.handback_id.to_string(),
            m.swarm.to_string(),
            m.transition.map(|t| t.to_string()),
            m.digest,
            int(m.created_at.0)?,
            int(m.lineage)?,
            int(m.intents)?,
            int(m.deliveries)?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    tx.execute(
        "INSERT OR REPLACE INTO paseo_handed_back
           (swarm_id, handback_id, mode_revision, node, last_origin_seq)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            m.swarm.to_string(),
            m.handback_id.to_string(),
            int(change.mode_revision)?,
            counter.node.to_string(),
            int(counter.after)?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    let mut stmt = tx
        .prepare(
            "INSERT INTO paseo_handback_items (handback_id, part, seq, canonical)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .map_err(|e| sql_err(&e))?;
    let id = m.handback_id.to_string();
    let single = [
        (HandbackPart::Header, &h.header),
        (HandbackPart::Policy, &h.policy),
    ];
    for (part, item) in single {
        stmt.execute(params![id, part.as_str(), 0_i64, item])
            .map_err(|e| sql_err(&e))?;
    }
    for (part, items) in [
        (HandbackPart::Lineage, &h.lineage),
        (HandbackPart::Intents, &h.intents),
        (HandbackPart::Deliveries, &h.deliveries),
    ] {
        for (seq, item) in items.iter().enumerate() {
            let seq = i64::try_from(seq).map_err(|_| corrupt())?;
            stmt.execute(params![id, part.as_str(), seq, item])
                .map_err(|e| sql_err(&e))?;
        }
    }
    Ok(())
}

/// The detail of a switch; `None` if unknown.
fn detail(c: &Connection, id: &TransitionId) -> Result<Option<TransitionDetail>, StoreError> {
    type DetailRow = (
        String,
        String,
        Option<String>,
        Vec<u8>,
        [i64; 4],
        Option<i64>,
        Option<String>,
        Option<String>,
    );
    let row: Option<(TransitionRow, DetailRow)> = c
        .query_row(
            &format!(
                "SELECT {TRANSITION_COLUMNS}, swarm_id, principal, grant_id, begin_params,
                    mode_revision, policy_revision, lineage_revision, placement_revision,
                    closed_at, abort_reason, begin_policy_digest
                 FROM paseo_swarm_transitions WHERE transition_id = ?1"
            ),
            [id.to_string()],
            |r| {
                Ok((
                    transition_row(r)?,
                    (
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        [r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?],
                        r.get(17)?,
                        r.get(18)?,
                        r.get(19)?,
                    ),
                ))
            },
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let Some((t, (swarm, principal, grant, params, revisions, closed, reason, policy_digest))) =
        row
    else {
        return Ok(None);
    };
    let record = transition(t)?;
    let to_native = record.to == Authority::Native;
    if closed.is_some() == record.phase.is_open() || policy_digest.is_some() != to_native {
        return Err(corrupt());
    }
    let [mode, policy, lineage, placement] = revisions;
    Ok(Some(TransitionDetail {
        swarm: parse::<SwarmId>(&swarm)?,
        record,
        principal: OperatorId::parse(&principal).map_err(|_| corrupt())?,
        grant: grant
            .map(|g| GrantId::parse(&g).ok_or_else(corrupt))
            .transpose()?,
        begin_params: params,
        revisions: Revisions {
            mode: ranged(mode)?,
            policy: ranged(policy)?,
            lineage: ranged(lineage)?,
            placement: ranged(placement)?,
        },
        policy_digest,
        closed_at: closed.map(ranged).transpose()?.map(WallMs),
        abort_reason: reason,
    }))
}

/// The Swarm's current revisions, `policy` from its committed policy (0 if none).
fn revisions_of(tx: &Connection, record: &AuthorityRecord) -> Result<Revisions, StoreError> {
    let policy: Option<i64> = tx
        .query_row(
            "SELECT revision FROM policies WHERE swarm_id = ?1",
            [record.swarm.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    Ok(Revisions {
        mode: record.ext.mode_revision,
        policy: policy.map(uint).transpose()?.unwrap_or(0),
        lineage: record.lineage_revision,
        placement: record.placement_revision,
    })
}

/// The open switch `id` of `swarm`, or `Conflict`.
fn open_detail(
    tx: &Connection,
    swarm: &SwarmId,
    id: &TransitionId,
) -> Result<TransitionDetail, StoreError> {
    match detail(tx, id)? {
        Some(d) if d.swarm == *swarm && d.record.phase.is_open() => Ok(d),
        _ => Err(StoreError::Conflict),
    }
}

fn insert_detail(tx: &Connection, d: &TransitionDetail) -> Result<(), StoreError> {
    let t = &d.record;
    tx.execute(
        &format!(
            "INSERT INTO paseo_swarm_transitions (swarm_id, {TRANSITION_COLUMNS}, principal, grant_id,
               begin_params, mode_revision, policy_revision, lineage_revision,
               placement_revision, begin_policy_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
               ?18)"
        ),
        params![
            d.swarm.to_string(),
            t.transition_id.to_string(),
            t.operation_id.as_str(),
            t.from.as_str(),
            t.to.as_str(),
            t.phase.as_str(),
            int(t.started_at.0)?,
            int(t.drain_deadline.0)?,
            t.committed_at.map(|c| int(c.0)).transpose()?,
            t.auth_method.map(AuthMethod::as_str),
            d.principal.to_string(),
            d.grant.map(|g| g.to_string()),
            d.begin_params,
            int(d.revisions.mode)?,
            int(d.revisions.policy)?,
            int(d.revisions.lineage)?,
            int(d.revisions.placement)?,
            d.policy_digest,
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

fn close_transition(
    tx: &Connection,
    id: &TransitionId,
    phase: TransitionPhase,
    at: WallMs,
    reason: Option<&str>,
) -> Result<(), StoreError> {
    let committed = (phase == TransitionPhase::Committed).then_some(at);
    let changed = tx
        .execute(
            "UPDATE paseo_swarm_transitions SET phase = ?2, committed_at = ?3, closed_at = ?4,
               abort_reason = ?5
             WHERE transition_id = ?1 AND phase IN ('fencing_in', 'draining_out')",
            params![
                id.to_string(),
                phase.as_str(),
                committed.map(|c| int(c.0)).transpose()?,
                int(at.0)?,
                reason
            ],
        )
        .map_err(|e| sql_err(&e))?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::Conflict)
    }
}

/// Checks and raises the own node's message counter (SPEC §14.9), see [`OwnCounter`].
fn counter_in(tx: &Connection, swarm: &SwarmId, c: &OwnCounter) -> Result<(), StoreError> {
    let last: Option<i64> = tx
        .query_row(
            "SELECT last FROM seqs WHERE swarm = ?1 AND node = ?2",
            params![swarm.to_string(), c.node.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    if last.map(uint).transpose()?.unwrap_or(0) != c.before || c.after < c.before {
        return Err(StoreError::Conflict);
    }
    if c.after > c.before {
        tx.execute(
            "INSERT INTO seqs (swarm, node, last) VALUES (?1, ?2, ?3)
             ON CONFLICT (swarm, node) DO UPDATE SET last = excluded.last",
            params![swarm.to_string(), c.node.to_string(), int(c.after)?],
        )
        .map_err(|e| sql_err(&e))?;
    }
    Ok(())
}

fn commit_in(
    tx: &crate::Tx<'_>,
    faults: &dyn FaultInjector,
    w: &SwitchWrite,
    c: &SwitchCommit,
) -> Result<(), StoreError> {
    let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
    open_detail(tx, &w.swarm, &c.transition)?;
    if revisions_of(tx, &current)? != c.expected
        || c.change.mode_revision != current.ext.mode_revision.saturating_add(1)
        || c.change.driver_epoch <= current.driver_epoch
    {
        return Err(StoreError::Conflict);
    }
    faults.check(points::SWITCH_AFTER_CAS)?;
    if c.change.authority == Authority::Kernel {
        may_leave(tx, &w.swarm)?;
        // An approved launch is of the kernel period it was approved in. `NOT INDEXED`: a row
        // that has lost its index entry is found, and SQLite then refuses the switch.
        tx.execute(
            "DELETE FROM member_launch NOT INDEXED WHERE swarm_id = ?1",
            [w.swarm.to_string()],
        )
        .map_err(|e| sql_err(&e))?;
    }
    // Policy, lineage, deliveries, placement, audit and the operation record.
    crate::lifecycle::commit_in(tx, faults, &c.lifecycle)?;
    for session in &c.sessions {
        if session.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        bind_session_in(tx, faults, session, false, w.at)?;
    }
    counter_in(tx, &w.swarm, &c.counter)?;
    tx.execute(
        "UPDATE swarm_authority SET authority = ?2, driver_epoch = ?3 WHERE swarm_id = ?1",
        params![
            w.swarm.to_string(),
            c.change.authority.as_str(),
            int(c.change.driver_epoch)?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    set_mode(tx, &w.swarm, c.change.native_mode, c.change.mode_revision)?;
    if let Some(operation_id) = &c.close_window {
        tx.execute(
            "UPDATE paseo_shadow_windows SET state = 'closed', closed_at = ?2, close_operation = ?3
             WHERE swarm_id = ?1 AND state = 'open'",
            params![w.swarm.to_string(), int(w.at.0)?, operation_id],
        )
        .map_err(|e| sql_err(&e))?;
    }
    if let Some(h) = &c.handback {
        if h.meta.swarm != w.swarm || h.meta.transition != Some(c.transition) {
            return Err(StoreError::Conflict);
        }
        // The items say which messages were exposed when the record was made, and nothing here
        // compares that with the marks of the deliveries. It is right as long as one thread
        // carries out every request: a second writer could expose a message in between.
        insert_handback(tx, h, &c.change, &c.counter)?;
    }
    close_transition(tx, &c.transition, TransitionPhase::Committed, w.at, None)?;
    // The stored record must still be one the kernel can act on.
    if read(tx, &w.swarm)?.is_none() {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

/// The offline downgrade (SPEC §12.5): the compare-and-set on the authority record,
/// the open transition and the operator, then every write in this transaction.
fn offline_in(
    tx: &crate::Tx<'_>,
    faults: &dyn FaultInjector,
    w: &SwitchWrite,
    o: &OfflineDowngrade,
) -> Result<(), StoreError> {
    let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
    let open = current
        .ext
        .transition
        .as_ref()
        .map(|t| (t.transition_id, t.phase));
    let expected_open = o.abort.map(|id| (id, TransitionPhase::DrainingOut));
    if current.authority != Authority::Kernel
        || o.change.authority != Authority::Native
        || revisions_of(tx, &current)? != o.expected
        || current.driver_epoch != o.expected_driver_epoch
        || open != expected_open
        || Some(o.change.mode_revision) != current.ext.mode_revision.checked_add(1)
        || o.change.driver_epoch <= current.driver_epoch
        || o.lifecycle.swarm != w.swarm
    {
        return Err(StoreError::Conflict);
    }
    crate::operator::check_approval(tx, &o.operator, o.operator_epoch, &o.by)?;
    faults.check(points::SWITCH_AFTER_CAS)?;
    if let Some(id) = &o.abort {
        open_detail(tx, &w.swarm, id)?;
        close_transition(
            tx,
            id,
            TransitionPhase::Aborted,
            w.at,
            Some(OFFLINE_ABORT_REASON),
        )?;
    }
    crate::lifecycle::commit_in(tx, faults, &o.lifecycle)?;
    counter_in(tx, &w.swarm, &o.counter)?;
    tx.execute(
        "UPDATE swarm_authority SET authority = ?2, driver_epoch = ?3 WHERE swarm_id = ?1",
        params![
            w.swarm.to_string(),
            o.change.authority.as_str(),
            int(o.change.driver_epoch)?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    set_mode(tx, &w.swarm, o.change.native_mode, o.change.mode_revision)?;
    let h = &o.handback;
    if h.meta.swarm != w.swarm || h.meta.transition.is_some() {
        return Err(StoreError::Conflict);
    }
    insert_handback(tx, h, &o.change, &o.counter)?;
    if read(tx, &w.swarm)?.is_none_or(|r| r.ext.transition.is_some()) {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

/// The offline adoption (SPEC §12.6): the compare-and-set, then the scopes and
/// the transition. No authority, revision or epoch changes.
fn adopt_in(
    tx: &Connection,
    faults: &dyn FaultInjector,
    w: &SwitchWrite,
    a: &Adoption,
) -> Result<(), StoreError> {
    let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
    let open = current
        .ext
        .transition
        .as_ref()
        .map(|t| (t.transition_id, t.phase));
    if current.authority != a.authority
        || revisions_of(tx, &current)? != a.expected
        || current.driver_epoch != a.expected_driver_epoch
        || open != a.open
    {
        return Err(StoreError::Conflict);
    }
    crate::operator::check_approval(tx, &a.operator, a.operator_epoch, &a.by)?;
    let swarm = w.swarm.to_string();
    let held: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM principals p CROSS JOIN grants g
                 ON g.principal = p.principal_id AND g.swarm_id = ?1
               WHERE p.kind = 'operator' AND p.revoked = 0)",
            [&swarm],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    let operator = a.operator.to_string();
    let live: BTreeSet<String> = tx
        .prepare("SELECT principal_id FROM principals WHERE operator = ?1 AND revoked = 0")
        .map_err(|e| sql_err(&e))?
        .query_map([&operator], |r| r.get(0))
        .map_err(|e| sql_err(&e))?
        .collect::<Result<_, _>>()
        .map_err(|e| sql_err(&e))?;
    let granted: BTreeSet<String> = a.granted.iter().map(ToString::to_string).collect();
    if held || live != granted {
        return Err(StoreError::Conflict);
    }
    faults.check(points::SWITCH_AFTER_CAS)?;
    for who in std::iter::once(&operator).chain(&granted) {
        tx.execute(
            "INSERT OR IGNORE INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds) VALUES (?1, ?2, 0, 0, '')",
            params![who, swarm],
        )
        .map_err(|e| sql_err(&e))?;
    }
    if let Some((id, _)) = &a.open {
        open_detail(tx, &w.swarm, id)?;
        close_transition(
            tx,
            id,
            TransitionPhase::Aborted,
            w.at,
            Some(ADOPTED_ABORT_REASON),
        )?;
    }
    Ok(())
}

/// A created Swarm never switches (SPEC §15.12), whatever transition rows the
/// ledger holds for it. Reads the origin alone: a stray open transition makes the
/// whole record unreadable, and the refusal must not depend on that (Lead #334 H1).
fn refuse_created(tx: &Connection, swarm: &SwarmId) -> Result<(), StoreError> {
    let origin: Option<String> = tx
        .query_row(
            "SELECT origin FROM swarm_authority WHERE swarm_id = ?1",
            [swarm.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    match origin.as_deref() {
        Some("created") => Err(StoreError::CreatedSwarm),
        _ => Ok(()),
    }
}

fn switch_in(
    tx: &crate::Tx<'_>,
    faults: &dyn FaultInjector,
    w: &SwitchWrite,
) -> Result<(), StoreError> {
    if !matches!(w.step, SwitchStep::Adopt(_)) {
        refuse_created(tx, &w.swarm)?;
    }
    match &w.step {
        SwitchStep::Begin {
            detail: d,
            expected_driver_epoch,
            manifest,
            lifecycle,
        } => {
            let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
            if d.swarm != w.swarm
                || current.ext.transition.is_some()
                || current.authority != d.record.from
                || current.driver_epoch != *expected_driver_epoch
                || revisions_of(tx, &current)? != d.revisions
                || d.record.phase != TransitionPhase::FencingIn
                    && d.record.phase != TransitionPhase::DrainingOut
            {
                return Err(StoreError::Conflict);
            }
            faults.check(points::SWITCH_AFTER_CAS)?;
            insert_detail(tx, d)?;
            for item in manifest {
                tx.execute(
                    "INSERT INTO paseo_switch_manifest (transition_id, item_ref, kind, state,
                       outcome_unknown) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        d.record.transition_id.to_string(),
                        item.item_ref,
                        item.kind.as_str(),
                        item.state,
                        i64::from(item.outcome_unknown)
                    ],
                )
                .map_err(|e| sql_err(&e))?;
            }
            if let Some(lw) = lifecycle {
                crate::lifecycle::commit_in(tx, faults, lw)?;
            }
        }
        SwitchStep::Settle { transition, items } => {
            let d = open_detail(tx, &w.swarm, transition)?;
            if d.record.phase != TransitionPhase::FencingIn {
                return Err(StoreError::Conflict);
            }
            faults.check(points::SWITCH_AFTER_CAS)?;
            for item in items {
                tx.execute(
                    "INSERT INTO paseo_switch_settlements (transition_id, item_ref, kind, disposition,
                       recorded_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        transition.to_string(),
                        item.item_ref,
                        item.kind.as_str(),
                        item.disposition.as_str(),
                        int(item.recorded_at.0)?
                    ],
                )
                .map_err(|e| sql_err(&e))?;
            }
        }
        SwitchStep::Abort { transition, reason } => {
            open_detail(tx, &w.swarm, transition)?;
            faults.check(points::SWITCH_AFTER_CAS)?;
            close_transition(
                tx,
                transition,
                TransitionPhase::Aborted,
                w.at,
                Some(reason.as_str()),
            )?;
        }
        SwitchStep::Commit(c) => commit_in(tx, faults, w, c)?,
        SwitchStep::Offline(o) => offline_in(tx, faults, w, o)?,
        SwitchStep::Adopt(a) => adopt_in(tx, faults, w, a)?,
    }
    crate::credential::settle_in(tx, &w.swarm, w.at, &BTreeSet::new(), false)?;
    faults.check(points::SWITCH_AFTER_ROWS)?;
    for event in &w.audit {
        let ctx = AuditCtx {
            at: w.at,
            swarm: Some(&w.swarm),
            delivery: None,
        };
        push_audit(tx, ctx, event)?;
    }
    if let Some(op) = &w.operation {
        record_operation(tx, op)?;
    }
    Ok(())
}

/// Inserts `t` with what a kernel would have written beside it: the request that began it and
/// the revisions that it named (test-only).
#[cfg(feature = "test-fixtures")]
pub(crate) fn insert_transition(
    tx: &Connection,
    swarm: &SwarmId,
    t: &TransitionRecord,
) -> Result<(), StoreError> {
    tx.execute(
        &format!(
            "INSERT INTO paseo_swarm_transitions (swarm_id, {TRANSITION_COLUMNS}, principal,
                begin_params, mode_revision, policy_revision, lineage_revision,
                placement_revision, closed_at, begin_policy_digest)
             SELECT swarm_id, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                'op_00000000000000000000000000',
                CAST(json_patch(iif(?5 = 'kernel', '{{\"last_native_seq\":0}}', '{{}}'),
                    json_object('swarm_id', swarm_id, 'operation_id', ?3, 'to', ?5,
                    'drain_timeout_ms', ?8 - ?7, 'expected_mode_revision', mode,
                    'expected_policy_revision', policy, 'expected_lineage_revision',
                    lineage_revision, 'expected_placement_revision', placement_revision)) AS BLOB),
                mode, policy, lineage_revision, placement_revision,
                iif(?6 IN ('fencing_in', 'draining_out'), NULL, coalesce(?9, ?7)),
                iif(?5 = 'native', coalesce((SELECT policy_digest FROM policies AS p
                    WHERE p.swarm_id = ?1), 'none'), NULL)
             FROM (SELECT *, max(mode_revision - (?6 = 'committed'), 0) AS mode,
                    coalesce((SELECT revision FROM policies AS p WHERE p.swarm_id = ?1), 0)
                        AS policy
                 FROM swarm_authority JOIN paseo_swarms USING (swarm_id) WHERE swarm_id = ?1)"
        ),
        params![
            swarm.to_string(),
            t.transition_id.to_string(),
            t.operation_id.as_str(),
            t.from.as_str(),
            t.to.as_str(),
            t.phase.as_str(),
            int(t.started_at.0)?,
            int(t.drain_deadline.0)?,
            t.committed_at.map(|c| int(c.0)).transpose()?,
            t.auth_method.map(AuthMethod::as_str),
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// When the authority over `swarm` last changed by a switch: 0 when it never did, and a time
/// after every other one when a row does not say it readably. So nothing that must have
/// happened after the change is taken to have.
pub(crate) fn last_authority_change(c: &Connection, swarm: &SwarmId) -> Result<i64, StoreError> {
    c.query_row(
        "SELECT ifnull(max(iif(typeof(committed_at) = 'integer', committed_at, ?2)), 0)
         FROM paseo_swarm_transitions NOT INDEXED WHERE swarm_id = ?1 AND phase = 'committed'",
        params![swarm.to_string(), i64::MAX],
        |r| r.get(0),
    )
    .map_err(|e| sql_err(&e))
}

/// Manifest rows of `id` after `after` (bytewise; `""` from the start), by
/// `item_ref`, at most `limit`: a range on the primary key.
fn manifest_rows(
    c: &rusqlite::Connection,
    id: &TransitionId,
    after: &str,
    limit: i64,
) -> Result<Vec<ManifestItem>, StoreError> {
    let mut stmt = c
        .prepare(
            "SELECT item_ref, kind, state, outcome_unknown FROM paseo_switch_manifest
             WHERE transition_id = ?1 AND item_ref > ?2 ORDER BY item_ref LIMIT ?3",
        )
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map(rusqlite::params![id.to_string(), after, limit], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(|e| sql_err(&e))?;
    let mut out = Vec::new();
    for row in rows {
        let (item_ref, kind, state, unknown) = row.map_err(|e| sql_err(&e))?;
        out.push(ManifestItem {
            item_ref,
            kind: SettlementKind::parse(&kind).ok_or_else(corrupt)?,
            state,
            outcome_unknown: match unknown {
                0 => false,
                1 => true,
                _ => return Err(corrupt()),
            },
        });
    }
    Ok(out)
}

/// Settlement rows of `id` after `after`, by `item_ref`, at most `limit`.
fn settlement_rows(
    c: &rusqlite::Connection,
    id: &TransitionId,
    after: &str,
    limit: i64,
) -> Result<Vec<SettlementRecord>, StoreError> {
    let mut stmt = c
        .prepare(
            "SELECT item_ref, kind, disposition, recorded_at FROM paseo_switch_settlements
             WHERE transition_id = ?1 AND item_ref > ?2 ORDER BY item_ref LIMIT ?3",
        )
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map(rusqlite::params![id.to_string(), after, limit], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(|e| sql_err(&e))?;
    let mut out = Vec::new();
    for row in rows {
        let (item_ref, kind, disposition, at) = row.map_err(|e| sql_err(&e))?;
        out.push(SettlementRecord {
            item_ref,
            kind: SettlementKind::parse(&kind).ok_or_else(corrupt)?,
            disposition: Disposition::parse(&disposition).ok_or_else(corrupt)?,
            recorded_at: WallMs(ranged(at)?),
        });
    }
    Ok(out)
}

/// Whether the counter `?3` of node `?2` in Swarm `?1` is below a number that it had: one of a
/// stored message, of the last hand-back or of a host that a switch took it over from. A switch
/// that does not say its number is damaged and never read as 0.
const BELOW_A_NUMBER: &str = "SELECT
    EXISTS (SELECT 1 FROM messages WHERE swarm = ?1 AND node = ?2 AND seq > ?3)
    OR EXISTS (SELECT 1 FROM paseo_handed_back
        WHERE swarm_id = ?1 AND node = ?2 AND last_origin_seq > ?3)
    OR EXISTS (SELECT 1 FROM paseo_swarm_transitions
        WHERE swarm_id = ?1 AND phase = 'committed' AND to_authority = 'kernel'
            AND CASE WHEN json_valid(CAST(begin_params AS TEXT)) THEN
                coalesce(json_extract(CAST(begin_params AS TEXT), '$.last_native_seq') > ?3, 1)
                ELSE 1 END)";

impl SwitchStore for SqliteStore {
    fn may_leave_native(&self, swarm: &SwarmId) -> Result<(), StoreError> {
        // First and on its own: a message that names no Swarm marks none.
        self.read(Of::Nobody("delivery"), no_open_delivery_without_swarm)?;
        self.read_for(swarm, "authority", |c| may_leave(c, swarm))
    }

    fn last_transition(&self, swarm: &SwarmId) -> Result<Option<TransitionRecord>, StoreError> {
        self.read_for(swarm, "transition", |c| {
            // `mode_revision` is the one at begin, which every commit raises: it orders
            // the switches whatever the wall clock did.
            c.query_row(
                &format!(
                    "SELECT {TRANSITION_COLUMNS} FROM paseo_swarm_transitions
                     WHERE swarm_id = ?1 AND phase = 'committed'
                     ORDER BY mode_revision DESC, committed_at DESC, transition_id DESC
                     LIMIT 1"
                ),
                [swarm.to_string()],
                transition_row,
            )
            .optional()
            .map_err(|e| sql_err(&e))?
            .map(transition)
            .transpose()
        })
    }

    fn transition_detail(&self, id: &TransitionId) -> Result<Option<TransitionDetail>, StoreError> {
        let row = self.read_by_id("transition", TRANSITION_SWARM, &id.to_string(), |c| {
            detail(c, id)
        })?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn settlements(&self, id: &TransitionId) -> Result<Vec<SettlementRecord>, StoreError> {
        self.read_by_id("settlement", TRANSITION_SWARM, &id.to_string(), |c| {
            settlement_rows(c, id, "", i64::MAX)
        })
    }

    fn settlements_page(
        &self,
        id: &TransitionId,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SettlementRecord>, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = self.read_by_id("settlement", TRANSITION_SWARM, &id.to_string(), |c| {
            settlement_rows(c, id, after.unwrap_or(""), limit)
        })?;
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn settlement_count(&self, id: &TransitionId) -> Result<u64, StoreError> {
        self.read(
            Of::Row("settlement", TRANSITION_SWARM, &id.to_string()),
            |c| {
                let n: i64 = c
                    .query_row(
                        "SELECT count(*) FROM paseo_switch_settlements WHERE transition_id = ?1",
                        [id.to_string()],
                        |r| r.get(0),
                    )
                    .map_err(|e| sql_err(&e))?;
                u64::try_from(n).map_err(|_| corrupt())
            },
        )
    }

    fn manifest_page(
        &self,
        id: &TransitionId,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ManifestItem>, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = self.read_by_id("manifest item", TRANSITION_SWARM, &id.to_string(), |c| {
            manifest_rows(c, id, after.unwrap_or(""), limit)
        })?;
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn switch(&mut self, write: SwitchWrite) -> Result<(), StoreError> {
        self.write(
            points::SWITCH,
            points::SWITCH_COMMIT,
            Of::Swarm(&write.swarm, "authority, transition or member"),
            |tx, faults| switch_in(tx, faults, &write),
        )
    }

    fn previous_operator(&self, swarm: &SwarmId) -> Result<Option<OperatorId>, StoreError> {
        self.read(Of::Nobody("audit"), |c| {
            // The kernel is stopped when this runs: a scan of the audit is fine.
            let mut stmt = c
                .prepare(
                    "SELECT swarm, kind, actor, detail FROM audit NOT INDEXED ORDER BY id DESC",
                )
                .map_err(|e| sql_err(&e))?;
            let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
            while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
                let text = |i| row.get::<_, String>(i).ok();
                let of = text(0).and_then(|s| s.parse::<SwarmId>().ok());
                let kind = text(1);
                match gave(swarm, of, kind.as_deref()) {
                    Handover::No => {}
                    Handover::Doubt => return Ok(None),
                    Handover::Yes => {
                        let (Some(kind), Some(actor), Some(detail)) = (kind, text(2), text(3))
                        else {
                            return Ok(None);
                        };
                        return Ok(operator_given(&kind, &actor, &detail));
                    }
                }
            }
            Ok(None)
        })
    }

    fn handed_back(&self, swarm: &SwarmId) -> Result<Option<HandedBack>, StoreError> {
        self.read(Of::Nobody("handback number"), |c| {
            let swarm = swarm.to_string();
            let sql =
                format!("SELECT {HANDED_BACK_COLUMNS} FROM paseo_handed_back WHERE swarm_id = ?1");
            let left = c
                .query_row(&sql, [&swarm], |r| Ok(handed_back_from(r)))
                .optional()
                .map_err(|e| sql_err(&e))?;
            let Some(left) = left.flatten() else {
                return Ok(None);
            };
            let node = left.node.to_string();
            // 0 for no row, `None` for a value that is no number.
            let highest = |sql: &str| -> Result<Option<u64>, StoreError> {
                let row = c
                    .query_row(sql, [&swarm, &node], |r| Ok(r.get::<_, i64>(0).ok()))
                    .optional()
                    .map_err(|e| sql_err(&e))?;
                Ok(row.map_or(Some(0), |n| uint(n?).ok()))
            };
            let counter = highest("SELECT last FROM seqs WHERE swarm = ?1 AND node = ?2")?;
            let stored = highest(
                "SELECT seq FROM messages WHERE swarm = ?1 AND node = ?2 ORDER BY seq DESC LIMIT 1",
            )?;
            let certain = counter == Some(left.last_origin_seq)
                && stored.is_some_and(|highest| highest <= left.last_origin_seq);
            Ok(certain.then_some(left))
        })
    }

    fn message_counter(&self, swarm: &SwarmId, node: &NodeId) -> Result<u64, StoreError> {
        self.read(Of::Swarm(swarm, "message counter"), |c| {
            let (swarm, node) = (swarm.to_string(), node.to_string());
            let last: Option<i64> = c
                .query_row(
                    "SELECT last FROM seqs WHERE swarm = ?1 AND node = ?2",
                    [&swarm, &node],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            // 0 is no number of a message, and nobody writes it here.
            let last = (last.map(uint).transpose()?)
                .map(Seq::new)
                .transpose()
                .map_err(|_| StoreError::corrupt())?;
            let last = last.map_or(0, Seq::get);
            let below: bool = c
                .query_row(BELOW_A_NUMBER, params![swarm, node, int(last)?], |r| {
                    r.get(0)
                })
                .map_err(|e| sql_err(&e))?;
            if below {
                Err(StoreError::corrupt())
            } else {
                Ok(last)
            }
        })
    }

    fn manifest(&self, id: &TransitionId) -> Result<Vec<ManifestItem>, StoreError> {
        self.read_by_id("manifest item", TRANSITION_SWARM, &id.to_string(), |c| {
            manifest_rows(c, id, "", i64::MAX)
        })
    }

    fn handback(
        &self,
        swarm: &SwarmId,
        id: &HandbackId,
    ) -> Result<Option<HandbackMeta>, StoreError> {
        // Found by its ID alone: a damaged one belongs to the Swarm its row names, not to
        // the one the request names.
        self.read_by_id(
            "handback",
            HANDBACK_SWARM,
            &id.to_string(),
            |c| match handback_in(c, swarm, id)? {
                Some(h) if self.outdated.ext.handback(&h) => Err(corrupt()),
                found => Ok(found),
            },
        )
    }

    fn authority_is_older(&self, swarm: &SwarmId) -> Result<bool, StoreError> {
        Ok(self.outdated.ext.authority(swarm))
    }

    fn was_switched(&self, swarm: &SwarmId) -> Result<bool, StoreError> {
        self.read_for(swarm, "transition or handback", |c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM paseo_swarm_transitions NOT INDEXED
                                WHERE swarm_id = ?1 AND phase = 'committed')
                     OR EXISTS (SELECT 1 FROM paseo_handbacks NOT INDEXED WHERE swarm_id = ?1)",
                [swarm.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))
        })
    }

    fn handbacks_of(&self, swarm: &SwarmId) -> Result<Vec<HandbackId>, StoreError> {
        self.read_for(swarm, "handback", |c| {
            let mut stmt = c
                .prepare(
                    "SELECT handback_id FROM paseo_handbacks WHERE swarm_id = ?1 ORDER BY rowid DESC",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([swarm.to_string()], |r| Ok(r.get::<_, String>(0).ok()))
                .map_err(|e| sql_err(&e))?;
            // One without a readable ID can be asked for by nobody.
            let mut out = Vec::new();
            for row in rows {
                match row.map_err(|e| sql_err(&e))?.map(|id| id.parse()) {
                    Some(Ok(id)) => out.push(id),
                    _ => self.damaged(Some(*swarm), "handback"),
                }
            }
            Ok(out)
        })
    }

    fn handback_items(
        &self,
        id: &HandbackId,
        part: HandbackPart,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.read(
            Of::Row("handback item", HANDBACK_SWARM, &id.to_string()),
            |c| {
                let mut stmt = c
                    .prepare(
                        "SELECT seq, canonical FROM paseo_handback_items
                     WHERE handback_id = ?1 AND part = ?2 AND seq >= ?3
                     ORDER BY seq LIMIT ?4",
                    )
                    .map_err(|e| sql_err(&e))?;
                let rows = stmt
                    .query_map(
                        params![id.to_string(), part.as_str(), int(from)?, limit],
                        |r| Ok((r.get::<_, i64>(0)?, r.get(1)?)),
                    )
                    .map_err(|e| sql_err(&e))?;
                // The items of a part are numbered without a gap: one that is missing or
                // has another number is never passed over.
                (from..)
                    .zip(rows)
                    .map(|(expected, r)| match r.map_err(|e| sql_err(&e))? {
                        (seq, item) if uint(seq)? == expected => Ok(item),
                        _ => Err(corrupt()),
                    })
                    .collect()
            },
        )
    }

    fn drains_at_start(&self) -> Result<Vec<DrainAtStart>, StoreError> {
        self.open_drains()
    }

    fn handbacks_at_start(&self) -> Result<Vec<HandbackMeta>, StoreError> {
        // One that does not read was marked by the check of the ledger.
        self.read(Of::All("handback"), |c| {
            let sql = format!("SELECT {HANDBACK_COLUMNS} FROM paseo_handbacks NOT INDEXED");
            let mut stmt = c.prepare(&sql).map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([], |r| Ok(handback_from(r)))
                .map_err(|e| sql_err(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.extend(row.map_err(|e| sql_err(&e))?.ok());
            }
            Ok(out)
        })
    }

    fn consume_handback(&mut self, w: HandbackConsume) -> Result<(), StoreError> {
        self.write(
            points::HANDBACK_CONSUME,
            points::HANDBACK_CONSUME_COMMIT,
            Of::Swarm(&w.swarm, "handback"),
            |tx, _| {
                let changed = tx
                    .execute(
                        "UPDATE paseo_handbacks SET consumed_at = ?4, consumer_operation_id = ?5,
                           consumer = ?6, state = 'consumed'
                         WHERE handback_id = ?1 AND swarm_id = ?2 AND digest = ?3
                           AND state = 'open' AND consumed_at IS NULL",
                        params![
                            w.handback_id.to_string(),
                            w.swarm.to_string(),
                            w.digest,
                            int(w.consumption.at.0)?,
                            w.consumption.consumer_operation_id,
                            w.consumption.principal
                        ],
                    )
                    .map_err(|e| sql_err(&e))?;
                if changed != 1 {
                    return Err(StoreError::Conflict);
                }
                for event in &w.audit {
                    let ctx = AuditCtx {
                        at: w.consumption.at,
                        swarm: Some(&w.swarm),
                        delivery: None,
                    };
                    push_audit(tx, ctx, event)?;
                }
                Ok(())
            },
        )
    }
}

/// The columns [`handback_from`] reads.
pub(super) const HANDBACK_COLUMNS: &str = "handback_id, swarm_id, transition_id, digest,
    created_at, lineage_count, intents_count, deliveries_count, consumed_at,
    consumer_operation_id, consumer, state";

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
    /// Gives each registered Swarm with a seeded authority the switch and the settlement
    /// that a kernel would have written, once (test-only). Without them a start finds
    /// that the authority contradicts the ledger.
    pub fn seed_switches(&mut self) -> Result<(), StoreError> {
        let seeded = std::mem::take(&mut self.seeded);
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        for swarm in seeded {
            let id = TransitionId::from_u128(swarm.as_u128() ^ 1);
            let missing: Option<String> = tx
                .query_row(
                    "SELECT authority FROM swarm_authority JOIN paseo_swarms USING (swarm_id)
                     WHERE swarm_id = ?1 AND origin = 'registered'
                       AND (authority = 'kernel' OR mode_revision > 0)
                       AND swarm_id IN (SELECT swarm_id FROM swarms)
                       AND NOT EXISTS (SELECT 1 FROM paseo_swarm_transitions AS t
                         WHERE t.swarm_id = ?1 AND t.phase = 'committed')",
                    [swarm.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            let Some(to) = missing.as_deref().and_then(Authority::parse) else {
                continue;
            };
            let from = match to {
                Authority::Kernel => Authority::Native,
                Authority::Native => Authority::Kernel,
            };
            let t = TransitionRecord {
                transition_id: id,
                operation_id: parse::<OperationId>("op-seeded-switch")?,
                from,
                to,
                phase: TransitionPhase::Committed,
                started_at: WallMs(0),
                drain_deadline: WallMs(0),
                committed_at: Some(WallMs(0)),
                auth_method: None,
            };
            insert_transition(&tx, &swarm, &t)?;
            let id = id.to_string();
            tx.execute(
                "INSERT INTO paseo_switch_settlements
                   (transition_id, item_ref, kind, disposition, recorded_at)
                 SELECT transition_id, 'seeded', 'message', 'delivered', 0
                 FROM paseo_swarm_transitions WHERE transition_id = ?1",
                [id],
            )
            .map_err(|e| sql_err(&e))?;
        }
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Inserts a switch record exactly as given (test-only).
    pub fn seed_transition(
        &mut self,
        swarm: &SwarmId,
        t: &TransitionRecord,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        insert_transition(&tx, swarm, t)?;
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Replaces the stored begin params of a switch (test-only).
    pub fn set_begin_params(&mut self, id: &TransitionId, params: &[u8]) -> Result<(), StoreError> {
        self.conn
            .execute(
                "UPDATE paseo_swarm_transitions SET begin_params = ?2 WHERE transition_id = ?1",
                params![id.to_string(), params],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Replaces the stored header of a hand-back record and its digest (test-only).
    pub fn set_handback_header(
        &mut self,
        id: &HandbackId,
        header: &[u8],
        digest: &str,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        tx.execute(
            "UPDATE paseo_handback_items SET canonical = ?2 WHERE handback_id = ?1 AND part = 'header'",
            params![id.to_string(), header],
        )
        .map_err(|e| sql_err(&e))?;
        tx.execute(
            "UPDATE paseo_handbacks SET digest = ?2 WHERE handback_id = ?1",
            params![id.to_string(), digest],
        )
        .map_err(|e| sql_err(&e))?;
        tx.commit().map_err(|e| sql_err(&e))
    }
}
