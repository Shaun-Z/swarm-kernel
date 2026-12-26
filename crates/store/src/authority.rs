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
use swarm_kernel_core::ext_paseo::switch::{SwitchState, TransitionRecord};
use swarm_kernel_core::ids::{BindingKind, DriverId, MAX_SAFE_INTEGER, SwarmId};
use swarm_kernel_core::traits::{
    AttachWrite, AuditEvent, AuthorityStore, FaultInjector, StoreError, WallMs,
};

use crate::codec::{corrupt, int, missing, sql_err, uint};
use crate::damage::Of;
use crate::ext_paseo::intents::some;
use crate::ext_paseo::swarms;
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

/// Inserts the record of a newly registered Swarm (inside the registration
/// transaction).
pub(crate) fn insert(tx: &Connection, r: &AuthorityRecord) -> Result<(), StoreError> {
    let (title, placement) = match &r.origin {
        SwarmOrigin::Created(c) => (c.title.as_deref(), c.placement.as_deref()),
        SwarmOrigin::Registered => (None, None),
    };
    tx.execute(
        &format!(
            "INSERT INTO swarm_authority ({CORE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
        ),
        params![
            r.authority.as_str(),
            int(r.driver_epoch)?,
            int(r.worker_generation)?,
            int(r.placement_revision)?,
            int(r.registered_at.0)?,
            int(r.lineage_revision)?,
            r.origin.as_str(),
            title.unwrap_or_default(),
            placement.unwrap_or_default(),
            r.swarm.to_string(),
        ],
    )
    .map_err(|e| sql_err(&e))?;
    // A created Swarm has the default, and no row.
    if matches!(r.origin, SwarmOrigin::Registered) || r.ext != SwitchState::default() {
        swarms::insert(tx, &r.swarm, &r.ext)?;
    }
    Ok(())
}

/// The columns of `swarm_authority` itself; the Swarm is the last one.
const CORE_COLUMNS: &str = "authority, driver_epoch, worker_generation, placement_revision, \
    registered_at, lineage_revision, origin, created_title, created_placement, swarm_id";

/// Where the Swarm is in [`authority_columns`].
pub(crate) const AUTHORITY_SWARM: usize = 9;

/// What [`authority_from`] reads, of the two tables joined.
pub(crate) fn authority_columns() -> String {
    format!("{CORE_COLUMNS}, {}", swarms::STATE_COLUMNS)
}

/// Whether a stored row reads, without the open switch of its Swarm.
pub(crate) fn authority_reads(r: &rusqlite::Row<'_>) -> bool {
    let swarm = r.get::<_, String>(AUTHORITY_SWARM);
    let swarm = swarm.ok().and_then(|s| s.parse().ok());
    swarm.is_some_and(|swarm| matches!(authority_from(&swarm, r, None), Ok(Ok(_))))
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
    let transition = open_transition(c, swarm)?;
    let sql = format!(
        "SELECT {} FROM swarm_authority LEFT JOIN paseo_swarms USING (swarm_id)
         WHERE swarm_id = ?1",
        authority_columns()
    );
    c.query_row(&sql, [swarm.to_string()], |r| {
        authority_from(swarm, r, transition)
    })
    .optional()
    .map_err(|e| sql_err(&e))?
    .ok_or_else(missing)?
    .map(Some)
}

fn authority_from(
    swarm: &SwarmId,
    r: &rusqlite::Row<'_>,
    transition: Option<TransitionRecord>,
) -> rusqlite::Result<Result<AuthorityRecord, StoreError>> {
    let authority: String = r.get(0)?;
    let numbers: [i64; 5] = [r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?];
    let origin: String = r.get(6)?;
    let (title, placement) = (some(r.get(7)?), some(r.get(8)?));
    let ext = swarms::state_from(r, AUTHORITY_SWARM.saturating_add(1))?;
    Ok((|| {
        let (origin, ext) = match (origin.as_str(), ext?) {
            ("registered", Some(ext)) if title.is_none() && placement.is_none() => {
                (SwarmOrigin::Registered, ext)
            }
            ("created", None) => {
                let created = CreatedRegistration { title, placement };
                (SwarmOrigin::Created(created), SwitchState::default())
            }
            _ => return Err(corrupt()),
        };
        let [epoch, generation, placement_revision, at, lineage] = numbers;
        let record = AuthorityRecord {
            swarm: *swarm,
            origin,
            authority: Authority::parse(&authority).ok_or_else(corrupt)?,
            driver_epoch: ranged(epoch)?,
            worker_generation: ranged(generation)?,
            placement_revision: ranged(placement_revision)?,
            registered_at: WallMs(ranged(at)?),
            lineage_revision: ranged(lineage)?,
            ext: SwitchState { transition, ..ext },
        };
        if record.is_consistent() {
            Ok(record)
        } else {
            Err(corrupt())
        }
    })())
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
        for table in ["paseo_swarms", "swarm_authority"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE swarm_id = ?1"),
                [r.swarm.to_string()],
            )
            .map_err(|e| sql_err(&e))?;
        }
        tx.execute(
            "DELETE FROM paseo_swarm_transitions WHERE swarm_id = ?1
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
