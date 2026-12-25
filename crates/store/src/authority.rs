//! The per-Swarm authority record and switch records (SPEC §14.2, store v6).
//!
//! Every value is validated on read: an unknown name, an out-of-range integer, a
//! half-present optional group or a missing row of a registered Swarm is
//! [`StoreError::Corrupt`], so every caller refuses (fail closed).

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::authority::{
    ADOPTED_ABORT_REASON, ADOPTED_EVENT, Adoption, AttachmentRecord, AuthMethod, Authority,
    AuthorityRecord, CreatedRegistration, Disposition, HandbackConsume, HandbackConsumption,
    HandbackMeta, HandbackPart, HandbackRecord, ManifestItem, NativeMode, OFFLINE_ABORT_REASON,
    OfflineDowngrade, OwnCounter, Placement, Registration, Revisions, SettlementKind,
    SettlementRecord, SwarmOrigin, SwitchCommit, SwitchStep, SwitchWrite, TransitionDetail,
    TransitionPhase, TransitionRecord, adopter_in, validate_binding_kinds,
};
use swarm_kernel_core::ids::{
    BindingKind, DriverId, HandbackId, MAX_SAFE_INTEGER, OperationId, OperatorId, SwarmId,
    TransitionId,
};
use swarm_kernel_core::operator::GrantId;
use swarm_kernel_core::traits::{
    AttachWrite, AuditEvent, AuthorityStore, DrainAtStart, FaultInjector, StoreError, WallMs,
};

use crate::codec::{corrupt, int, missing, parse, sql_err, uint};
use crate::damage::Of;
use crate::{
    AuditCtx, SqliteStore, bind_session_in, points, push_audit, record_operation, upsert_operation,
};

fn ranged(value: i64) -> Result<u64, StoreError> {
    let v = uint(value)?;
    if v <= MAX_SAFE_INTEGER {
        Ok(v)
    } else {
        Err(corrupt())
    }
}

fn pair(a: Option<String>, b: Option<String>) -> Result<Option<(String, String)>, StoreError> {
    match (a, b) {
        (Some(a), Some(b)) => Ok(Some((a, b))),
        (None, None) => Ok(None),
        _ => Err(corrupt()),
    }
}

/// Inserts the record of a newly registered Swarm (inside the registration
/// transaction).
pub(crate) fn insert(tx: &Connection, r: &AuthorityRecord) -> Result<(), StoreError> {
    let (rp, rw, rt) = match &r.registration {
        Some(g) => (
            Some(g.project_ref.as_str()),
            Some(g.workspace_ref.as_str()),
            Some(g.team_title.as_str()),
        ),
        None => (None, None, None),
    };
    let (pp, pw) = match &r.placement {
        Some(p) => (Some(p.project_ref.as_str()), Some(p.workspace_ref.as_str())),
        None => (None, None),
    };
    let (ct, cp) = match &r.origin {
        SwarmOrigin::Created(c) => (c.title.as_deref(), c.placement.as_deref()),
        SwarmOrigin::Registered => (None, None),
    };
    tx.execute(
        "INSERT INTO swarm_authority (swarm_id, authority, native_mode, mode_revision,
            driver_epoch, worker_generation, placement_revision, placement_project,
            placement_workspace, registration_project, registration_workspace,
            registration_title, registration_revision, registered_at, lineage_revision,
            origin, created_title, created_placement)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18)",
        params![
            r.swarm.to_string(),
            r.authority.as_str(),
            r.native_mode.as_str(),
            int(r.mode_revision)?,
            int(r.driver_epoch)?,
            int(r.worker_generation)?,
            int(r.placement_revision)?,
            pp,
            pw,
            rp,
            rw,
            rt,
            int(r.registration_revision)?,
            int(r.registered_at.0)?,
            int(r.lineage_revision)?,
            r.origin.as_str(),
            ct,
            cp,
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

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

fn open_transition(
    c: &Connection,
    swarm: &SwarmId,
) -> Result<Option<TransitionRecord>, StoreError> {
    let mut stmt = c
        .prepare(&format!(
            "SELECT {TRANSITION_COLUMNS} FROM swarm_transitions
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

type AuthorityRow = (
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    [Option<String>; 5],
    i64,
    i64,
    i64,
    (String, Option<String>, Option<String>),
);

/// What [`authority_row`] reads; the Swarm is the last one.
pub(crate) const AUTHORITY_COLUMNS: &str = "authority, native_mode, mode_revision, driver_epoch, \
    worker_generation, placement_revision, placement_project, placement_workspace, \
    registration_project, registration_workspace, registration_title, registration_revision, \
    registered_at, lineage_revision, origin, created_title, created_placement, swarm_id";

fn authority_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuthorityRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        [r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?],
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        (r.get(14)?, r.get(15)?, r.get(16)?),
    ))
}

/// Whether a stored row reads, without the open switch of its Swarm.
pub(crate) fn authority_reads(r: &rusqlite::Row<'_>) -> bool {
    let swarm = r.get::<_, String>(17).ok().and_then(|s| s.parse().ok());
    match (swarm, authority_row(r)) {
        (Some(swarm), Ok(row)) => authority_from(&swarm, row, None).is_ok(),
        _ => false,
    }
}

/// The record of `swarm`; `None` if the Swarm is not registered, corrupt if it is
/// registered without a valid record.
pub(crate) fn read(c: &Connection, swarm: &SwarmId) -> Result<Option<AuthorityRecord>, StoreError> {
    let registered: Option<String> = c
        .query_row(
            "SELECT swarm_id FROM swarms WHERE swarm_id = ?1",
            [swarm.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    if registered.is_none() {
        return Ok(None);
    }
    let row: Option<AuthorityRow> = c
        .query_row(
            &format!("SELECT {AUTHORITY_COLUMNS} FROM swarm_authority WHERE swarm_id = ?1"),
            [swarm.to_string()],
            authority_row,
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let row = row.ok_or_else(missing)?;
    authority_from(swarm, row, open_transition(c, swarm)?).map(Some)
}

fn authority_from(
    swarm: &SwarmId,
    row: AuthorityRow,
    transition: Option<TransitionRecord>,
) -> Result<AuthorityRecord, StoreError> {
    let (
        authority,
        mode,
        revision,
        epoch,
        generation,
        placement_revision,
        refs,
        reg_rev,
        at,
        lin,
        (origin, title, created_placement),
    ) = row;
    let origin = match origin.as_str() {
        "registered" if title.is_none() && created_placement.is_none() => SwarmOrigin::Registered,
        "created" => SwarmOrigin::Created(CreatedRegistration {
            title,
            placement: created_placement,
        }),
        _ => return Err(corrupt()),
    };
    let [pp, pw, rp, rw, rt] = refs;
    let placement = pair(pp, pw)?.map(|(project_ref, workspace_ref)| Placement {
        project_ref,
        workspace_ref,
    });
    let registration = match (rp, rw, rt) {
        (Some(project_ref), Some(workspace_ref), Some(team_title)) => Some(Registration {
            project_ref,
            workspace_ref,
            team_title,
        }),
        (None, None, None) => None,
        _ => return Err(corrupt()),
    };
    let record = AuthorityRecord {
        swarm: *swarm,
        origin,
        authority: Authority::parse(&authority).ok_or_else(corrupt)?,
        native_mode: NativeMode::parse(&mode).ok_or_else(corrupt)?,
        mode_revision: ranged(revision)?,
        driver_epoch: ranged(epoch)?,
        worker_generation: ranged(generation)?,
        placement_revision: ranged(placement_revision)?,
        placement,
        transition,
        registration,
        registration_revision: ranged(reg_rev)?,
        registered_at: WallMs(ranged(at)?),
        lineage_revision: ranged(lin)?,
    };
    if record.is_consistent() {
        Ok(record)
    } else {
        Err(corrupt())
    }
}

fn attach_in(
    tx: &Connection,
    faults: &dyn FaultInjector,
    w: &AttachWrite,
) -> Result<(), StoreError> {
    crate::fence_driver(tx, &w.driver)?;
    let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
    let unchanged = current.driver_epoch == w.expected_driver_epoch
        && current.worker_generation == w.expected_worker_generation
        && current.mode_revision == w.expected_mode_revision;
    if !unchanged || w.driver_epoch <= current.driver_epoch {
        return Err(StoreError::Conflict);
    }
    tx.execute(
        "UPDATE swarm_authority SET driver_epoch = ?2, worker_generation = ?3
         WHERE swarm_id = ?1",
        params![
            w.swarm.to_string(),
            int(w.driver_epoch)?,
            int(w.worker_generation)?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    // The principal's own attachment (SPEC §15.4): a compare-and-set on its stored
    // `attach_epoch`, which only ever rises.
    let stored = attachment_in(tx, &w.swarm, &w.driver)?;
    let own_unchanged = stored.as_ref().map(|a| a.attach_epoch) == w.expected_attach_epoch;
    let rises = w.attachment.attach_epoch > w.expected_attach_epoch.unwrap_or(0);
    if !own_unchanged || !rises || w.attachment.kinds.is_empty() {
        return Err(StoreError::Conflict);
    }
    tx.execute(
        "INSERT INTO driver_attachments (swarm_id, driver, attach_epoch, worker_generation, kinds)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (swarm_id, driver) DO UPDATE SET attach_epoch = excluded.attach_epoch,
           worker_generation = excluded.worker_generation, kinds = excluded.kinds",
        params![
            w.swarm.to_string(),
            w.driver.to_string(),
            int(w.attachment.attach_epoch)?,
            int(w.attachment.worker_generation)?,
            join_kinds(&w.attachment.kinds),
        ],
    )
    .map_err(|e| sql_err(&e))?;
    faults.check(points::ATTACH_AFTER_CAS)?;
    let ctx = AuditCtx {
        at: w.operation.at,
        swarm: Some(&w.swarm),
        delivery: None,
    };
    push_audit(tx, ctx, &w.audit)?;
    crate::availability::write_in(tx, &w.availability)?;
    faults.check(points::ATTACH_AFTER_AUDIT)?;
    upsert_operation(tx, &w.operation)
}

/// Kinds are stored comma-separated: the kind pattern has no comma (SPEC §15.4).
fn join_kinds(kinds: &[BindingKind]) -> String {
    kinds
        .iter()
        .map(BindingKind::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

/// Decodes a stored attachment row. A row no kernel writes (epoch 0, kinds that
/// an attach refuses: none, empty, `none`, duplicates, more than 8) is corrupt.
fn attachment_row(
    epoch: i64,
    generation: i64,
    kinds: &str,
) -> Result<AttachmentRecord, StoreError> {
    let kinds = kinds
        .split(',')
        .map(|k| BindingKind::parse(k).map_err(|_| corrupt()))
        .collect::<Result<Vec<_>, _>>()?;
    let epoch = ranged(epoch)?;
    if epoch == 0 || validate_binding_kinds(&kinds).is_err() {
        return Err(corrupt());
    }
    Ok(AttachmentRecord {
        attach_epoch: epoch,
        worker_generation: ranged(generation)?,
        kinds,
    })
}

pub(crate) fn attachment_in(
    c: &Connection,
    swarm: &SwarmId,
    driver: &DriverId,
) -> Result<Option<AttachmentRecord>, StoreError> {
    let row: Option<(i64, i64, String)> = c
        .query_row(
            "SELECT attach_epoch, worker_generation, kinds FROM driver_attachments
             WHERE swarm_id = ?1 AND driver = ?2",
            params![swarm.to_string(), driver.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    row.map(|(epoch, generation, kinds)| attachment_row(epoch, generation, &kinds))
        .transpose()
}

fn attachments_in(
    c: &Connection,
    swarm: &SwarmId,
) -> Result<Vec<(DriverId, AttachmentRecord)>, StoreError> {
    let mut stmt = c
        .prepare(
            "SELECT driver, attach_epoch, worker_generation, kinds FROM driver_attachments
             WHERE swarm_id = ?1 ORDER BY driver",
        )
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map([swarm.to_string()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| sql_err(&e))?;
    let mut out = Vec::new();
    for row in rows {
        let (driver, epoch, generation, kinds) = row.map_err(|e| sql_err(&e))?;
        let driver = DriverId::parse(&driver).map_err(|_| corrupt())?;
        out.push((driver, attachment_row(epoch, generation, &kinds)?));
    }
    Ok(out)
}

/// The Swarm of a transition, and so of its manifest and settlements.
const TRANSITION_SWARM: &str = "SELECT swarm_id FROM swarm_transitions WHERE transition_id = ?1";
const HANDBACK_SWARM: &str = "SELECT swarm_id FROM handbacks WHERE handback_id = ?1";

impl AuthorityStore for SqliteStore {
    fn authority(&self, swarm: &SwarmId) -> Result<Option<AuthorityRecord>, StoreError> {
        let row = "SELECT swarm_id FROM swarm_authority WHERE swarm_id = ?1";
        self.read_by_id("authority", row, &swarm.to_string(), |c| read(c, swarm))
    }

    fn last_transition(&self, swarm: &SwarmId) -> Result<Option<TransitionRecord>, StoreError> {
        self.read_for(swarm, "transition", |c| {
            // `mode_revision` is the one at begin, which every commit raises: it orders
            // the switches whatever the wall clock did. NULL (a row from before schema
            // V9) sorts below every number.
            c.query_row(
                &format!(
                    "SELECT {TRANSITION_COLUMNS} FROM swarm_transitions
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

    fn attach(&mut self, write: AttachWrite) -> Result<(), StoreError> {
        self.write(
            points::ATTACH,
            points::ATTACH_COMMIT,
            Of::Swarm(&write.swarm, "authority or attachment"),
            |tx, faults| attach_in(tx, faults, &write),
        )
    }

    fn attachment(
        &self,
        swarm: &SwarmId,
        driver: &DriverId,
    ) -> Result<Option<AttachmentRecord>, StoreError> {
        self.read_for(swarm, "attachment", |c| attachment_in(c, swarm, driver))
    }

    fn attachments(
        &self,
        swarm: &SwarmId,
    ) -> Result<Vec<(DriverId, AttachmentRecord)>, StoreError> {
        self.read_for(swarm, "attachment", |c| attachments_in(c, swarm))
    }

    fn authority_audit(
        &mut self,
        swarm: &SwarmId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(
            points::AUTHORITY_AUDIT,
            points::AUTHORITY_AUDIT_COMMIT,
            Of::Swarm(swarm, "authority"),
            |tx, _| {
                read(tx, swarm)?.ok_or(StoreError::Conflict)?;
                let ctx = AuditCtx {
                    at,
                    swarm: Some(swarm),
                    delivery: None,
                };
                push_audit(tx, ctx, &audit)
            },
        )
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
                        "SELECT count(*) FROM switch_settlements WHERE transition_id = ?1",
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
            let adopted: Option<String> = c
                .query_row(
                    "SELECT detail FROM audit WHERE swarm = ?1 AND kind = ?2
                     ORDER BY id DESC LIMIT 1",
                    params![swarm.to_string(), ADOPTED_EVENT],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            if let Some(detail) = adopted {
                return Ok(adopter_in(&detail));
            }
            // The kernel is stopped when this runs: a scan of the registrations is fine.
            let registered: Option<String> = c
                .query_row(
                    "SELECT principal FROM operations
                     WHERE method = 'swarm.register' AND instr(CAST(result AS TEXT), ?1) > 0
                     ORDER BY at, rowid LIMIT 1",
                    [swarm.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            Ok(registered.and_then(|p| p.parse().ok()))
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
        self.read_by_id("handback", HANDBACK_SWARM, &id.to_string(), |c| {
            handback_in(c, swarm, id)
        })
    }

    fn was_switched(&self, swarm: &SwarmId) -> Result<bool, StoreError> {
        self.read_for(swarm, "transition or handback", |c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM swarm_transitions NOT INDEXED
                                WHERE swarm_id = ?1 AND phase = 'committed')
                     OR EXISTS (SELECT 1 FROM handbacks NOT INDEXED WHERE swarm_id = ?1)",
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
                    "SELECT handback_id FROM handbacks WHERE swarm_id = ?1 ORDER BY rowid DESC",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([swarm.to_string()], |r| r.get::<_, String>(0))
                .map_err(|e| sql_err(&e))?;
            rows.map(|r| parse(&r.map_err(|e| sql_err(&e))?)).collect()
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
                        "SELECT seq, canonical FROM handback_items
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
            let sql = format!("SELECT {HANDBACK_COLUMNS} FROM handbacks NOT INDEXED");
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
                        "UPDATE handbacks SET consumed_at = ?4, consumer_operation_id = ?5,
                           consumer = ?6
                         WHERE handback_id = ?1 AND swarm_id = ?2 AND digest = ?3
                           AND consumed_at IS NULL",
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
pub(crate) const HANDBACK_COLUMNS: &str = "handback_id, swarm_id, transition_id, digest,
    created_at, lineage_count, intents_count, deliveries_count, consumed_at,
    consumer_operation_id, consumer";

pub(crate) fn handback_from(r: &rusqlite::Row<'_>) -> Result<HandbackMeta, StoreError> {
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
            &format!("SELECT {HANDBACK_COLUMNS} FROM handbacks WHERE handback_id = ?1"),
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

/// Writes a hand-back record, one row per item, inside the commit transaction.
fn insert_handback(tx: &Connection, h: &HandbackRecord) -> Result<(), StoreError> {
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
        "INSERT INTO handbacks (handback_id, swarm_id, transition_id, digest, created_at,
           lineage_count, intents_count, deliveries_count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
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
    let mut stmt = tx
        .prepare(
            "INSERT INTO handback_items (handback_id, part, seq, canonical)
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

/// The detail of a switch; `None` if unknown, corrupt if it lacks the V9 columns.
fn detail(c: &Connection, id: &TransitionId) -> Result<Option<TransitionDetail>, StoreError> {
    type DetailRow = (
        String,
        Option<String>,
        Option<String>,
        Option<Vec<u8>>,
        [Option<i64>; 4],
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
                 FROM swarm_transitions WHERE transition_id = ?1"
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
    // The V9 columns are there (below), so a closed switch says when it was closed.
    if closed.is_some() == record.phase.is_open() {
        return Err(corrupt());
    }
    let [mode, policy, lineage, placement] = revisions;
    let rev = |v: Option<i64>| v.ok_or_else(corrupt).and_then(ranged);
    Ok(Some(TransitionDetail {
        swarm: parse::<SwarmId>(&swarm)?,
        record,
        principal: OperatorId::parse(&principal.ok_or_else(corrupt)?).map_err(|_| corrupt())?,
        grant: grant
            .map(|g| GrantId::parse(&g).ok_or_else(corrupt))
            .transpose()?,
        begin_params: params.ok_or_else(corrupt)?,
        revisions: Revisions {
            mode: rev(mode)?,
            policy: rev(policy)?,
            lineage: rev(lineage)?,
            placement: rev(placement)?,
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
        mode: record.mode_revision,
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
            "INSERT INTO swarm_transitions (swarm_id, {TRANSITION_COLUMNS}, principal, grant_id,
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
            "UPDATE swarm_transitions SET phase = ?2, committed_at = ?3, closed_at = ?4,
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
    tx: &Connection,
    faults: &dyn FaultInjector,
    w: &SwitchWrite,
    c: &SwitchCommit,
) -> Result<(), StoreError> {
    let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
    open_detail(tx, &w.swarm, &c.transition)?;
    if revisions_of(tx, &current)? != c.expected
        || c.change.mode_revision != current.mode_revision.saturating_add(1)
        || c.change.driver_epoch <= current.driver_epoch
    {
        return Err(StoreError::Conflict);
    }
    faults.check(points::SWITCH_AFTER_CAS)?;
    // Policy, lineage, deliveries, placement, audit and the operation record.
    crate::lifecycle::commit_in(tx, faults, &c.lifecycle)?;
    for session in &c.sessions {
        if session.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        bind_session_in(tx, faults, session, w.at)?;
    }
    counter_in(tx, &w.swarm, &c.counter)?;
    tx.execute(
        "UPDATE swarm_authority SET authority = ?2, native_mode = ?3, mode_revision = ?4,
           driver_epoch = ?5 WHERE swarm_id = ?1",
        params![
            w.swarm.to_string(),
            c.change.authority.as_str(),
            c.change.native_mode.as_str(),
            int(c.change.mode_revision)?,
            int(c.change.driver_epoch)?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    if let Some(operation_id) = &c.close_window {
        tx.execute(
            "UPDATE shadow_windows SET state = 'closed', closed_at = ?2, close_operation = ?3
             WHERE swarm_id = ?1 AND state = 'open'",
            params![w.swarm.to_string(), int(w.at.0)?, operation_id],
        )
        .map_err(|e| sql_err(&e))?;
    }
    if let Some(h) = &c.handback {
        if h.meta.swarm != w.swarm || h.meta.transition != Some(c.transition) {
            return Err(StoreError::Conflict);
        }
        insert_handback(tx, h)?;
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
    tx: &Connection,
    faults: &dyn FaultInjector,
    w: &SwitchWrite,
    o: &OfflineDowngrade,
) -> Result<(), StoreError> {
    let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
    let open = current
        .transition
        .as_ref()
        .map(|t| (t.transition_id, t.phase));
    let expected_open = o.abort.map(|id| (id, TransitionPhase::DrainingOut));
    if current.authority != Authority::Kernel
        || o.change.authority != Authority::Native
        || revisions_of(tx, &current)? != o.expected
        || current.driver_epoch != o.expected_driver_epoch
        || open != expected_open
        || Some(o.change.mode_revision) != current.mode_revision.checked_add(1)
        || o.change.driver_epoch <= current.driver_epoch
        || o.lifecycle.swarm != w.swarm
    {
        return Err(StoreError::Conflict);
    }
    crate::operator::check_operator(tx, &o.operator, o.operator_epoch)?;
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
    // The passphrase was verified: the attempt counter resets, as for a grant.
    crate::operator::reset_attempts(tx)?;
    crate::lifecycle::commit_in(tx, faults, &o.lifecycle)?;
    counter_in(tx, &w.swarm, &o.counter)?;
    tx.execute(
        "UPDATE swarm_authority SET authority = ?2, native_mode = ?3, mode_revision = ?4,
           driver_epoch = ?5 WHERE swarm_id = ?1",
        params![
            w.swarm.to_string(),
            o.change.authority.as_str(),
            o.change.native_mode.as_str(),
            int(o.change.mode_revision)?,
            int(o.change.driver_epoch)?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    let h = &o.handback;
    if h.meta.swarm != w.swarm || h.meta.transition.is_some() {
        return Err(StoreError::Conflict);
    }
    insert_handback(tx, h)?;
    if read(tx, &w.swarm)?.is_none_or(|r| r.transition.is_some()) {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

/// The offline adoption (SPEC §12.6): the compare-and-set, then the scopes, the
/// transition and the attempt counter. No authority, revision or epoch changes.
fn adopt_in(
    tx: &Connection,
    faults: &dyn FaultInjector,
    w: &SwitchWrite,
    a: &Adoption,
) -> Result<(), StoreError> {
    let current = read(tx, &w.swarm)?.ok_or(StoreError::Conflict)?;
    let open = current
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
    crate::operator::check_operator(tx, &a.operator, a.operator_epoch)?;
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
            "INSERT OR IGNORE INTO grants (principal, swarm_id) VALUES (?1, ?2)",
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
    // The passphrase was verified: the attempt counter resets, as for a grant.
    crate::operator::reset_attempts(tx)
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
    tx: &Connection,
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
                || current.transition.is_some()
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
                    "INSERT INTO switch_manifest (transition_id, item_ref, kind, state,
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
                    "INSERT INTO switch_settlements (transition_id, item_ref, kind, disposition,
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

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
    /// Gives each registered Swarm with a seeded authority the switch and the settlement
    /// that a kernel would have written, once (test-only). Without them a start finds
    /// that the authority contradicts the ledger.
    pub fn seed_switches(&mut self) -> Result<(), StoreError> {
        let seeded = std::mem::take(&mut self.seeded);
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        for swarm in seeded {
            let id = TransitionId::from_u128(swarm.as_u128() ^ 1).to_string();
            let swarm = swarm.to_string();
            tx.execute(
                "INSERT INTO swarm_transitions
                   (transition_id, swarm_id, operation_id, from_authority, to_authority, phase,
                    started_at, drain_deadline, committed_at, closed_at, mode_revision)
                 SELECT ?1, swarm_id, 'op-seeded-switch',
                    iif(authority = 'kernel', 'native', 'kernel'), authority, 'committed', 0, 0,
                    0, iif(mode_revision > 0, 0, NULL),
                    -- Revision 0 is what a switch of an old schema would have left.
                    iif(mode_revision > 0, mode_revision - 1, NULL)
                 FROM swarm_authority WHERE swarm_id = ?2 AND origin = 'registered'
                   AND (authority = 'kernel' OR mode_revision > 0)
                   AND swarm_id IN (SELECT swarm_id FROM swarms)
                   AND NOT EXISTS (SELECT 1 FROM swarm_transitions AS t
                     WHERE t.swarm_id = ?2 AND t.phase = 'committed')",
                params![id, swarm],
            )
            .map_err(|e| sql_err(&e))?;
            tx.execute(
                "INSERT INTO switch_settlements
                   (transition_id, item_ref, kind, disposition, recorded_at)
                 SELECT transition_id, 'seeded', 'message', 'delivered', 0
                 FROM swarm_transitions WHERE transition_id = ?1",
                [id],
            )
            .map_err(|e| sql_err(&e))?;
        }
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Replaces the Swarm's authority record and its open switch exactly as given
    /// (test-only: the only way a fixture gets a `kernel` Swarm before P3-10).
    pub fn seed_authority(&mut self, r: &AuthorityRecord) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        tx.execute(
            "DELETE FROM swarm_authority WHERE swarm_id = ?1",
            [r.swarm.to_string()],
        )
        .map_err(|e| sql_err(&e))?;
        tx.execute(
            "DELETE FROM swarm_transitions WHERE swarm_id = ?1
               AND phase IN ('fencing_in', 'draining_out')",
            [r.swarm.to_string()],
        )
        .map_err(|e| sql_err(&e))?;
        self.seeded.insert(r.swarm);
        insert(&tx, r)?;
        if let Some(t) = &r.transition {
            insert_transition(&tx, &r.swarm, t)?;
        }
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Stores a driver principal's attachment record exactly as given (test-only).
    pub fn seed_attachment(
        &mut self,
        swarm: &SwarmId,
        driver: &DriverId,
        a: &AttachmentRecord,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO driver_attachments
                   (swarm_id, driver, attach_epoch, worker_generation, kinds)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    swarm.to_string(),
                    driver.to_string(),
                    int(a.attach_epoch)?,
                    int(a.worker_generation)?,
                    join_kinds(&a.kinds),
                ],
            )
            .map(drop)
            .map_err(|e| sql_err(&e))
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

    /// Replaces the stored begin params of a switch (test-only: a transition begun by
    /// an earlier kernel).
    pub fn set_begin_params(&mut self, id: &TransitionId, params: &[u8]) -> Result<(), StoreError> {
        self.conn
            .execute(
                "UPDATE swarm_transitions SET begin_params = ?2 WHERE transition_id = ?1",
                params![id.to_string(), params],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Replaces the stored header of a hand-back record and its digest (test-only: a
    /// record written by an earlier kernel).
    pub fn set_handback_header(
        &mut self,
        id: &HandbackId,
        header: &[u8],
        digest: &str,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        tx.execute(
            "UPDATE handback_items SET canonical = ?2 WHERE handback_id = ?1 AND part = 'header'",
            params![id.to_string(), header],
        )
        .map_err(|e| sql_err(&e))?;
        tx.execute(
            "UPDATE handbacks SET digest = ?2 WHERE handback_id = ?1",
            params![id.to_string(), digest],
        )
        .map_err(|e| sql_err(&e))?;
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Deletes the Swarm's authority record, leaving the Swarm registered
    /// (test-only: the missing-row fail-closed case).
    pub fn remove_authority(&mut self, swarm: &SwarmId) -> Result<(), StoreError> {
        self.conn
            .execute(
                "DELETE FROM swarm_authority WHERE swarm_id = ?1",
                [swarm.to_string()],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Deletes a principal's row, which nothing in the kernel does (test-only: the
    /// missing-issuer fail-closed case).
    pub fn remove_principal(
        &mut self,
        who: &swarm_kernel_core::traits::PrincipalRef,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "DELETE FROM principals WHERE principal_id = ?1",
                [who.to_string()],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Overwrites one column of the Swarm's authority row with raw text
    /// (test-only: the unreadable-row fail-closed case).
    pub fn corrupt_authority(&mut self, swarm: &SwarmId) -> Result<(), StoreError> {
        self.conn
            .execute(
                "UPDATE swarm_authority SET authority = 'kernel_primary' WHERE swarm_id = ?1",
                [swarm.to_string()],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }
}

#[cfg(feature = "test-fixtures")]
fn insert_transition(
    tx: &Connection,
    swarm: &SwarmId,
    t: &TransitionRecord,
) -> Result<(), StoreError> {
    tx.execute(
        &format!(
            "INSERT INTO swarm_transitions (swarm_id, {TRANSITION_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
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
            "SELECT item_ref, kind, state, outcome_unknown FROM switch_manifest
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
            "SELECT item_ref, kind, disposition, recorded_at FROM switch_settlements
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
