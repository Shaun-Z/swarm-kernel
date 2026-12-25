//! The per-Swarm authority record and switch records (SPEC §14.2, store v6).
//!
//! Every value is validated on read: an unknown name, an out-of-range integer, a
//! half-present optional group or a missing row of a registered Swarm is
//! [`StoreError::Corrupt`], so every caller refuses (fail closed).

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::authority::{
    AttachmentRecord, Authority, AuthorityRecord, CreatedRegistration, SwarmOrigin,
    validate_binding_kinds,
};
use swarm_kernel_core::ext_paseo::switch::{
    ADOPTED_EVENT, HandbackConsume, HandbackMeta, HandbackPart, ManifestItem, NativeMode,
    Placement, Registration, SettlementRecord, SwitchState, SwitchWrite, TransitionDetail,
    TransitionRecord, adopter_in,
};
use swarm_kernel_core::ids::{
    BindingKind, DriverId, HandbackId, MAX_SAFE_INTEGER, OperatorId, SwarmId, TransitionId,
};
use swarm_kernel_core::traits::{
    AttachWrite, AuditEvent, AuthorityStore, DrainAtStart, FaultInjector, StoreError, WallMs,
};

use crate::codec::{corrupt, int, missing, parse, sql_err, uint};
use crate::damage::Of;
#[cfg(feature = "test-fixtures")]
use crate::ext_paseo::switch::insert_transition;
use crate::ext_paseo::switch::{
    HANDBACK_SWARM, TRANSITION_COLUMNS, TRANSITION_SWARM, detail, handback_from, handback_in,
    manifest_rows, open_transition, settlement_rows, switch_in, transition, transition_row,
};
use crate::{AuditCtx, SqliteStore, points, push_audit, upsert_operation};

pub(crate) fn ranged(value: i64) -> Result<u64, StoreError> {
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
    let (rp, rw, rt) = match &r.ext.registration {
        Some(g) => (
            Some(g.project_ref.as_str()),
            Some(g.workspace_ref.as_str()),
            Some(g.team_title.as_str()),
        ),
        None => (None, None, None),
    };
    let (pp, pw) = match &r.ext.placement {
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
            r.ext.native_mode.as_str(),
            int(r.ext.mode_revision)?,
            int(r.driver_epoch)?,
            int(r.worker_generation)?,
            int(r.placement_revision)?,
            pp,
            pw,
            rp,
            rw,
            rt,
            int(r.ext.registration_revision)?,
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
        driver_epoch: ranged(epoch)?,
        worker_generation: ranged(generation)?,
        placement_revision: ranged(placement_revision)?,
        registered_at: WallMs(ranged(at)?),
        lineage_revision: ranged(lin)?,
        ext: SwitchState {
            native_mode: NativeMode::parse(&mode).ok_or_else(corrupt)?,
            mode_revision: ranged(revision)?,
            placement,
            transition,
            registration,
            registration_revision: ranged(reg_rev)?,
        },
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
        && current.ext.mode_revision == w.expected_mode_revision;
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
                     WHERE method = 'paseo.swarm.register' AND instr(CAST(result AS TEXT), ?1) > 0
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

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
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
        if let Some(t) = &r.ext.transition {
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
