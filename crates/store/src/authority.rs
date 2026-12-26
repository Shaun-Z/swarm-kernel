//! The per-Swarm authority record and switch records (SPEC §14.2, store v6).
//!
//! Every value is validated on read: an unknown name, an out-of-range integer, a
//! half-present optional group or a missing row of a registered Swarm is
//! [`StoreError::Corrupt`], so every caller refuses (fail closed).

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::authority::{
    AttachmentRecord, Authority, AuthorityRecord, CreatedRegistration, PlacementOrigin,
    SwarmOrigin, validate_binding_kinds,
};
use swarm_kernel_core::ext_paseo::switch::{
    NativeMode, Placement, Registration, SwitchState, TransitionRecord,
};
use swarm_kernel_core::ids::{BindingKind, DriverId, MAX_SAFE_INTEGER, SwarmId};
use swarm_kernel_core::traits::{
    AttachWrite, AuditEvent, AuthorityStore, FaultInjector, StoreError, WallMs,
};

use crate::codec::{corrupt, int, missing, sql_err, uint};
use crate::damage::Of;
#[cfg(feature = "test-fixtures")]
use crate::ext_paseo::switch::insert_transition;
use crate::ext_paseo::switch::open_transition;
use crate::{AuditCtx, SqliteStore, points, push_audit, upsert_operation};

pub(crate) fn ranged(value: i64) -> Result<u64, StoreError> {
    let v = uint(value)?;
    if v <= MAX_SAFE_INTEGER {
        Ok(v)
    } else {
        Err(corrupt())
    }
}

/// Who set a placement, as its column says.
pub(crate) fn origin_from(by: Option<String>) -> Result<Option<PlacementOrigin>, StoreError> {
    by.map(|t| PlacementOrigin::parse(&t).ok_or_else(corrupt))
        .transpose()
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
            origin, created_title, created_placement, placed_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19)",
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
            r.ext.placed_by.map(|by| by.to_string()),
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
    (String, [Option<String>; 3]),
);

/// What [`authority_row`] reads; the Swarm is the last one.
pub(crate) const AUTHORITY_COLUMNS: &str = "authority, native_mode, mode_revision, driver_epoch, \
    worker_generation, placement_revision, placement_project, placement_workspace, \
    registration_project, registration_workspace, registration_title, registration_revision, \
    registered_at, lineage_revision, origin, created_title, created_placement, placed_by, \
    swarm_id";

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
        (r.get(14)?, [r.get(15)?, r.get(16)?, r.get(17)?]),
    ))
}

/// Whether a stored row reads, without the open switch of its Swarm.
pub(crate) fn authority_reads(r: &rusqlite::Row<'_>) -> bool {
    let swarm = r.get::<_, String>(18).ok().and_then(|s| s.parse().ok());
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
        (origin, [title, created_placement, placed_by]),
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
            placed_by: origin_from(placed_by)?,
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
    if store_attachment(tx, &w.swarm, &w.driver, &w.attachment)? != 1 {
        return Err(StoreError::Conflict);
    }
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

/// The attachment is part of the row that gives the driver the Swarm. Returns the number of
/// rows: without a grant there is nothing to attach to.
fn store_attachment(
    c: &Connection,
    swarm: &SwarmId,
    driver: &DriverId,
    a: &AttachmentRecord,
) -> Result<usize, StoreError> {
    c.execute(
        "UPDATE grants SET attach_epoch = ?3, worker_generation = ?4, kinds = ?5
         WHERE principal = ?2 AND swarm_id = ?1",
        params![
            swarm.to_string(),
            driver.to_string(),
            int(a.attach_epoch)?,
            int(a.worker_generation)?,
            join_kinds(&a.kinds),
        ],
    )
    .map_err(|e| sql_err(&e))
}

/// Kinds are stored comma-separated: the kind pattern has no comma (SPEC §15.4).
fn join_kinds(kinds: &[BindingKind]) -> String {
    kinds
        .iter()
        .map(BindingKind::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

/// Decodes the attachment in a grant; `None` is a driver that never attached. A row no kernel
/// writes (epoch 0 beside anything else, kinds that an attach refuses: none, empty, `none`,
/// duplicates, more than 8) is corrupt.
fn attachment_row(
    epoch: i64,
    generation: i64,
    kinds: &str,
) -> Result<Option<AttachmentRecord>, StoreError> {
    if (epoch, generation, kinds) == (0, 0, "") {
        return Ok(None);
    }
    let kinds = kinds
        .split(',')
        .map(|k| BindingKind::parse(k).map_err(|_| corrupt()))
        .collect::<Result<Vec<_>, _>>()?;
    let epoch = ranged(epoch)?;
    if epoch == 0 || validate_binding_kinds(&kinds).is_err() {
        return Err(corrupt());
    }
    Ok(Some(AttachmentRecord {
        attach_epoch: epoch,
        worker_generation: ranged(generation)?,
        kinds,
    }))
}

pub(crate) fn attachment_in(
    c: &Connection,
    swarm: &SwarmId,
    driver: &DriverId,
) -> Result<Option<AttachmentRecord>, StoreError> {
    let row: Option<(i64, i64, String)> = c
        .query_row(
            "SELECT attach_epoch, worker_generation, kinds FROM grants
             WHERE swarm_id = ?1 AND principal = ?2",
            params![swarm.to_string(), driver.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    row.map(|(epoch, generation, kinds)| attachment_row(epoch, generation, &kinds))
        .transpose()
        .map(Option::flatten)
}

fn attachments_in(
    c: &Connection,
    swarm: &SwarmId,
) -> Result<Vec<(DriverId, AttachmentRecord)>, StoreError> {
    let mut stmt = c
        .prepare(
            "SELECT principal, attach_epoch, worker_generation, kinds FROM grants
             WHERE swarm_id = ?1 AND (attach_epoch <> 0 OR worker_generation <> 0 OR kinds <> '')
             ORDER BY principal",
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
        // The condition left out those that never attached.
        let record = attachment_row(epoch, generation, &kinds)?.ok_or_else(corrupt)?;
        out.push((driver, record));
    }
    Ok(out)
}

impl AuthorityStore for SqliteStore {
    fn authority(&self, swarm: &SwarmId) -> Result<Option<AuthorityRecord>, StoreError> {
        let row = "SELECT swarm_id FROM swarm_authority WHERE swarm_id = ?1";
        self.read_by_id("authority", row, &swarm.to_string(), |c| read(c, swarm))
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
}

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
        self.seed_scope(
            &swarm_kernel_core::traits::PrincipalRef::Driver(*driver),
            swarm,
        )?;
        store_attachment(&self.conn, swarm, driver, a).map(drop)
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
