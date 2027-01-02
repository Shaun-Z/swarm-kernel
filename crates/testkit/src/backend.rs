//! The store backends a [`Harness`](crate::harness::Harness) can run on, so the same
//! service tests and vectors exercise both `MemoryStore` and `SqliteStore`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use serde_json::Value;
use swarm_kernel_core::asked::Used;
use swarm_kernel_core::authority::{AttachmentRecord, AuthorityRecord};
use swarm_kernel_core::ext_paseo::switch::TransitionRecord;
use swarm_kernel_core::ids::{
    CredentialId, DeliveryId, DriverId, HandbackId, MemberId, OperatorId, SwarmId, TransitionId,
};
use swarm_kernel_core::lineage::{Intent, IntentUpsert, LifecycleWrite, LineageMember, Proposal};
use swarm_kernel_core::traits::{
    Actor, DeliveryRecord, FaultInjector, OperationRecord, PolicyRecord, PrincipalRef,
    SessionRecord, StoreError, SwarmRecord, WallMs,
};
use swarm_kernel_server::Store;
pub use swarm_kernel_store::SqliteStore;
use swarm_kernel_store::{DB_FILE, points as sql_points};

use crate::fakes::Failpoints;
use crate::store::MemoryStore;

/// An audit event of a fixture.
#[derive(Clone, Debug)]
pub struct SeededEvent {
    pub at: WallMs,
    pub swarm: Option<SwarmId>,
    pub delivery: Option<DeliveryId>,
    pub kind: String,
    pub actor: Actor,
    pub detail: String,
}

/// The column of an audit event, by the name of its field in `audit show`.
fn event_column(field: &str) -> Option<&'static str> {
    Some(match field {
        "at_ms" => "at",
        "swarm_id" => "swarm",
        "kind" => "kind",
        "actor" => "actor",
        "detail" => "detail",
        "delivery_id" => "delivery_id",
        _ => return None,
    })
}

/// As [`event_column`] for `credential show`.
fn credential_column(field: &str) -> Option<&'static str> {
    Some(match field {
        "credential_id" => "credential_id",
        "swarm_id" => "swarm_id",
        "member_id" => "member",
        "session_id" => "session_id",
        "epoch" => "epoch",
        "ceiling" => "ceiling",
        "issued_by" => "issued_by",
        "issued_at_ms" => "issued_at",
        "expires_at_ms" => "expires_at",
        "state" => "state",
        "token_hash" => "token_hash",
        _ => return None,
    })
}

/// `value` in SQL: a number, a text, or `{"blob": "<text>"}`.
fn literal(value: &Value) -> Result<String, String> {
    let quoted = |t: &str| format!("'{}'", t.replace('\'', "''"));
    match (value, value.get("blob").and_then(Value::as_str)) {
        (Value::Number(n), _) => Ok(n.to_string()),
        (Value::String(t), _) => Ok(quoted(t)),
        (_, Some(t)) => Ok(format!("CAST({} AS BLOB)", quoted(t))),
        _ => Err(format!("not a value of a column: {value}")),
    }
}

/// Binds `session` at the epoch after its member's latest one, as the bind of an intent does.
pub fn bind_session<S: Store>(
    store: &mut S,
    session: SessionRecord,
    operation: OperationRecord,
) -> Result<(), StoreError> {
    let authority = store.authority(&session.swarm)?;
    let revision = authority.ok_or(StoreError::Conflict)?.lineage_revision;
    let mut write = LifecycleWrite::new(session.swarm, operation.at, revision);
    write.session = Some(session);
    write.operation = Some(operation);
    store.commit_lifecycle(write)
}

/// Commits `policy` as `policy.commit` does for one that ends no member.
pub fn commit_policy<S: Store>(
    store: &mut S,
    policy: PolicyRecord,
    operation: OperationRecord,
) -> Result<(), StoreError> {
    let authority = store.authority(&policy.swarm)?;
    let revision = authority.ok_or(StoreError::Conflict)?.lineage_revision;
    let mut write = LifecycleWrite::new(policy.swarm, operation.at, revision);
    write.policy = Some(policy);
    write.operation = Some(operation);
    store.commit_lifecycle(write)
}

/// Fixture seeding and inspection that bypass the protocol, for tests.
pub trait FixtureStore: Store + Sized {
    /// A fresh, empty store using `faults`.
    fn create(faults: Arc<Failpoints>) -> Result<Self, String>;
    /// The same data as after a process restart (SQLite: reopen the file).
    fn reopen(self, faults: Arc<Failpoints>) -> Result<Self, String>;
    fn seed_swarm(&mut self, s: SwarmRecord) -> Result<(), String>;
    fn seed_policy(&mut self, p: PolicyRecord) -> Result<(), String>;
    fn seed_operation(&mut self, op: OperationRecord) -> Result<(), String>;
    fn seed_session(&mut self, s: SessionRecord) -> Result<(), String>;
    fn seed_message(
        &mut self,
        d: DeliveryRecord,
        at: WallMs,
        content: Vec<u8>,
    ) -> Result<(), String>;
    fn remove_member_sessions(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String>;
    /// Adds the lineage records of ended members with their used IDs, in one step.
    fn seed_ended_lineage(&mut self, members: Vec<LineageMember>) -> Result<(), String>;
    /// Stores an intent as it is, also one that no request could issue any more.
    fn seed_intent(&mut self, u: IntentUpsert) -> Result<(), String>;
    /// What is stored with a used member ID.
    fn used_row(&self, swarm: &SwarmId, member: &MemberId) -> Result<Option<Used>, String>;
    /// Records a member that a fixture names, unless it has a record: any driver of the store
    /// may have asked for it.
    fn seed_used(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String>;
    /// Nobody can say who asked for the member, as when its list was lost.
    fn forget_askers(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String>;
    /// Inserts a shadow window record exactly as given, closing nothing.
    fn seed_window(
        &mut self,
        w: swarm_kernel_core::ext_paseo::shadow::WindowRecord,
    ) -> Result<(), String>;
    /// Records who committed the swarm's current policy (shadow fixtures).
    fn seed_policy_committer(
        &mut self,
        swarm: &SwarmId,
        who: swarm_kernel_core::traits::PrincipalRef,
    ) -> Result<(), String>;
    /// Inserts a gap row whatever the window's state (shadow fixtures).
    fn seed_gap(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        key: &str,
        row: swarm_kernel_core::ext_paseo::shadow::GapRow,
    ) -> Result<(), String>;
    /// Sets a window's capture summary for one run (shadow fixtures).
    fn seed_capture(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        row: swarm_kernel_core::ext_paseo::shadow::CaptureRow,
    ) -> Result<(), String>;
    /// Replaces a Swarm's authority record and its open switch exactly as given
    /// (0.3 fixtures: the only way a test gets a `kernel` Swarm before P3-10).
    fn seed_authority(&mut self, r: AuthorityRecord) -> Result<(), String>;
    /// Stores a driver principal's attachment record (SPEC §15.4) exactly as given.
    fn seed_attachment(
        &mut self,
        swarm: &SwarmId,
        driver: &DriverId,
        a: AttachmentRecord,
    ) -> Result<(), String>;
    /// Records a closed switch (`last_transition` fixtures).
    fn seed_transition(&mut self, swarm: &SwarmId, t: TransitionRecord) -> Result<(), String>;
    /// Replaces the stored begin params of a switch.
    fn set_begin_params(&mut self, id: &TransitionId, params: Vec<u8>) -> Result<(), String>;
    /// Replaces the stored header and digest of a hand-back record.
    fn set_handback_header(
        &mut self,
        id: &HandbackId,
        header: Vec<u8>,
        digest: &str,
    ) -> Result<(), String>;
    /// Deletes a registered Swarm's authority record (fail-closed fixtures).
    fn remove_authority(&mut self, swarm: &SwarmId) -> Result<(), String>;
    /// Drops a principal's record, which the kernel never does (fail-closed fixtures).
    fn remove_principal(&mut self, who: &PrincipalRef) -> Result<(), String>;
    /// Makes a registered Swarm's authority record unreadable (fail-closed fixtures).
    fn corrupt_authority(&mut self, swarm: &SwarmId) -> Result<(), String>;
    /// Makes a driver row of a Swarm unreadable.
    fn corrupt_driver_row(&mut self, swarm: &SwarmId) -> Result<(), String>;
    /// Appends an audit event as it is.
    fn seed_event(&mut self, e: SeededEvent) -> Result<(), String>;
    /// Writes `value` over `field` of the newest audit event of `kind`, past every check.
    /// The name of the field is that of `audit show`, and the value has to be damage there.
    fn damage_event(&mut self, kind: &str, field: &str, value: &Value) -> Result<(), String>;
    /// [`Self::damage_event`] for a credential and the fields of `credential show`.
    fn damage_credential(
        &mut self,
        id: &CredentialId,
        field: &str,
        value: &Value,
    ) -> Result<(), String>;
    /// Inserts a grant exactly as given (SPEC §12.4 fixtures).
    fn seed_grant(&mut self, g: &swarm_kernel_core::operator::Grant) -> Result<(), String>;
    /// Grants `swarm` to the stored principal `who`, as registration does.
    fn seed_scope(&mut self, who: PrincipalRef, swarm: SwarmId) -> Result<(), String>;
    /// The audit event of a registration of `swarm` by `operator`. A Swarm that a fixture seeds
    /// has none, and nobody adopts it then (SPEC §12.6).
    fn seed_given(&mut self, swarm: &SwarmId, operator: OperatorId) -> Result<(), String>;
    /// Stores a passphrase record without checks (gating fixtures).
    fn seed_passphrase(
        &mut self,
        r: &swarm_kernel_core::operator::PassphraseRecord,
    ) -> Result<(), String>;
    /// Every grant, consumed or not, in issue order.
    fn all_grants(&self) -> Result<Vec<swarm_kernel_core::operator::Grant>, String>;
    /// Every lineage record of the Swarm, terminated or not (assertions only; the
    /// service reads are bounded, P3-10b3).
    fn all_lineage(&self, swarm: &SwarmId) -> Result<Vec<LineageMember>, String>;
    /// Every intent of the Swarm in issue order (assertions only).
    fn all_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, String>;
    /// Every proposal of the Swarm by `created_at`, then ID (assertions only).
    fn all_proposals(&self, swarm: &SwarmId) -> Result<Vec<Proposal>, String>;
    /// Lineage, proposal, intent and session rows the store reads have returned
    /// since creation or reopen (P3-10b3 bounded-read checks).
    fn rows_read(&self) -> u64;
    /// The backend's failpoint for a SQLite write point name: the point itself, or
    /// for the memory store the write method it belongs to (any fault inside a
    /// memory transaction rolls all of it back). `None` for unknown names.
    fn write_point(name: &str) -> Option<&'static str>;
    /// Every row, for before/after comparisons.
    fn snapshot_text(&self) -> String;
    /// Every delivery, control and audit row: neither principals nor shadow rows.
    fn delivery_snapshot_text(&self) -> String;
    /// Number of audit events.
    fn audit_len(&self) -> usize {
        self.audit_view().len()
    }
    /// Audit events `(at, swarm, delivery_id, kind)` in commit order.
    fn audit_view(&self) -> Vec<swarm_kernel_store::AuditView>;
    /// Audit `(kind, detail)` in commit order.
    fn audit_details(&self) -> Vec<(String, String)>;
    /// The number of the last audit event.
    fn audit_mark(&self) -> i64;
    /// The rows that a start compares with the log. The memory store has no start.
    fn giving(&self) -> Option<swarm_kernel_store::Giving> {
        None
    }
    /// The rows that ended since `before`, and the events that a start could know them by.
    fn ends_since(&self, before: swarm_kernel_store::Giving) -> swarm_kernel_store::Ends {
        drop(before);
        swarm_kernel_store::Ends::default()
    }
    /// Audit `(kind, actor, detail)` of the events after `mark`, in commit order.
    fn audit_after(&self, mark: i64) -> Vec<(String, String, String)>;
    /// Simulates an integrity failure on every call while `on`.
    fn set_corrupt(&mut self, faults: &Failpoints, on: bool);
    /// A temporary directory holding the store's files, removed by the harness.
    fn temp_dir(&self) -> Option<PathBuf> {
        None
    }
}

/// Removes a temporary store directory when dropped.
#[derive(Debug)]
pub struct DirGuard(pub PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every named SQLite write point, by name.
fn sql_point(name: &str) -> Option<&'static str> {
    sql_points::WRITE_POINTS
        .iter()
        .chain(sql_points::SHADOW_WRITE_POINTS.iter())
        .chain(sql_points::AUTHORITY_WRITE_POINTS.iter())
        .chain(sql_points::OPERATOR_WRITE_POINTS.iter())
        .chain(sql_points::LIFECYCLE_WRITE_POINTS.iter())
        .chain(sql_points::SWITCH_WRITE_POINTS.iter())
        .chain(sql_points::AVAILABILITY_WRITE_POINTS.iter())
        .chain(sql_points::CREDENTIAL_WRITE_POINTS.iter())
        .copied()
        .find(|p| *p == name)
}

impl FixtureStore for MemoryStore {
    fn all_lineage(&self, swarm: &SwarmId) -> Result<Vec<LineageMember>, String> {
        MemoryStore::all_lineage(self, swarm).map_err(|e| e.to_string())
    }
    fn all_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, String> {
        MemoryStore::all_intents(self, swarm).map_err(|e| e.to_string())
    }
    fn all_proposals(&self, swarm: &SwarmId) -> Result<Vec<Proposal>, String> {
        MemoryStore::all_proposals(self, swarm).map_err(|e| e.to_string())
    }
    fn rows_read(&self) -> u64 {
        MemoryStore::rows_read(self)
    }
    fn seed_grant(&mut self, g: &swarm_kernel_core::operator::Grant) -> Result<(), String> {
        MemoryStore::seed_grant(self, g).map_err(|e| e.to_string())
    }
    fn seed_passphrase(
        &mut self,
        r: &swarm_kernel_core::operator::PassphraseRecord,
    ) -> Result<(), String> {
        MemoryStore::seed_passphrase(self, r).map_err(|e| e.to_string())
    }
    fn seed_scope(&mut self, who: PrincipalRef, swarm: SwarmId) -> Result<(), String> {
        MemoryStore::seed_scope(self, who, swarm);
        Ok(())
    }
    fn seed_given(&mut self, swarm: &SwarmId, operator: OperatorId) -> Result<(), String> {
        MemoryStore::seed_given(self, swarm, operator);
        Ok(())
    }
    fn all_grants(&self) -> Result<Vec<swarm_kernel_core::operator::Grant>, String> {
        MemoryStore::all_grants(self).map_err(|e| e.to_string())
    }
    fn seed_authority(&mut self, r: AuthorityRecord) -> Result<(), String> {
        MemoryStore::seed_authority(self, r);
        Ok(())
    }
    fn seed_attachment(
        &mut self,
        swarm: &SwarmId,
        driver: &DriverId,
        a: AttachmentRecord,
    ) -> Result<(), String> {
        MemoryStore::seed_attachment(self, *swarm, *driver, a);
        Ok(())
    }
    fn seed_transition(&mut self, swarm: &SwarmId, t: TransitionRecord) -> Result<(), String> {
        MemoryStore::seed_transition(self, *swarm, t);
        Ok(())
    }
    fn set_begin_params(&mut self, id: &TransitionId, params: Vec<u8>) -> Result<(), String> {
        MemoryStore::set_begin_params(self, id, params);
        Ok(())
    }
    fn set_handback_header(
        &mut self,
        id: &HandbackId,
        header: Vec<u8>,
        digest: &str,
    ) -> Result<(), String> {
        MemoryStore::set_handback_header(self, id, header, digest);
        Ok(())
    }
    fn remove_authority(&mut self, swarm: &SwarmId) -> Result<(), String> {
        MemoryStore::remove_authority(self, swarm);
        Ok(())
    }
    fn remove_principal(&mut self, who: &PrincipalRef) -> Result<(), String> {
        MemoryStore::remove_principal(self, who);
        Ok(())
    }
    fn corrupt_authority(&mut self, swarm: &SwarmId) -> Result<(), String> {
        MemoryStore::corrupt_authority(self, *swarm);
        Ok(())
    }
    fn corrupt_driver_row(&mut self, swarm: &SwarmId) -> Result<(), String> {
        MemoryStore::corrupt_driver_row(self, *swarm);
        Ok(())
    }
    fn seed_event(&mut self, e: SeededEvent) -> Result<(), String> {
        MemoryStore::seed_event(self, e);
        Ok(())
    }
    fn damage_event(&mut self, kind: &str, field: &str, _: &Value) -> Result<(), String> {
        event_column(field).ok_or("no such field")?;
        MemoryStore::damage_event(self, kind, field)
    }
    fn damage_credential(
        &mut self,
        id: &CredentialId,
        field: &str,
        _: &Value,
    ) -> Result<(), String> {
        credential_column(field).ok_or("no such field")?;
        MemoryStore::damage_credential(self, id, field)
    }
    fn write_point(name: &str) -> Option<&'static str> {
        let sql = sql_point(name)?;
        crate::store::points::ALL
            .iter()
            .chain(crate::store::points::SHADOW.iter())
            .chain(crate::store::points::AUTHORITY.iter())
            .chain(crate::store::points::OPERATOR.iter())
            .chain(crate::store::points::LIFECYCLE_POINTS.iter())
            .chain(crate::store::points::SWITCH_POINTS.iter())
            .chain(crate::store::points::AVAILABILITY_POINTS.iter())
            .chain(crate::store::points::CREDENTIAL_POINTS.iter())
            .copied()
            .filter(|p| {
                sql == *p
                    || sql
                        .strip_prefix(*p)
                        .is_some_and(|rest| rest.starts_with('.'))
            })
            .max_by_key(|p| p.len())
    }
    fn create(faults: Arc<Failpoints>) -> Result<Self, String> {
        Ok(MemoryStore::new(faults))
    }
    fn reopen(self, _faults: Arc<Failpoints>) -> Result<Self, String> {
        Ok(self)
    }
    fn seed_swarm(&mut self, s: SwarmRecord) -> Result<(), String> {
        MemoryStore::seed_swarm(self, s);
        Ok(())
    }
    fn seed_policy(&mut self, p: PolicyRecord) -> Result<(), String> {
        MemoryStore::seed_policy(self, p);
        Ok(())
    }
    fn seed_operation(&mut self, op: OperationRecord) -> Result<(), String> {
        MemoryStore::seed_operation(self, op);
        Ok(())
    }
    fn seed_capture(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        row: swarm_kernel_core::ext_paseo::shadow::CaptureRow,
    ) -> Result<(), String> {
        MemoryStore::seed_capture(self, window, row);
        Ok(())
    }
    fn seed_gap(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        key: &str,
        row: swarm_kernel_core::ext_paseo::shadow::GapRow,
    ) -> Result<(), String> {
        MemoryStore::seed_gap(self, window, key, row);
        Ok(())
    }
    fn seed_policy_committer(
        &mut self,
        swarm: &SwarmId,
        who: swarm_kernel_core::traits::PrincipalRef,
    ) -> Result<(), String> {
        MemoryStore::seed_policy_committer(self, swarm, who);
        Ok(())
    }
    fn seed_window(
        &mut self,
        w: swarm_kernel_core::ext_paseo::shadow::WindowRecord,
    ) -> Result<(), String> {
        MemoryStore::seed_window(self, w);
        Ok(())
    }
    fn seed_ended_lineage(&mut self, members: Vec<LineageMember>) -> Result<(), String> {
        MemoryStore::seed_ended_lineage(self, members);
        Ok(())
    }
    fn seed_intent(&mut self, u: IntentUpsert) -> Result<(), String> {
        MemoryStore::seed_intent(self, &u).map_err(err)
    }
    fn used_row(&self, swarm: &SwarmId, member: &MemberId) -> Result<Option<Used>, String> {
        Ok(MemoryStore::used_row(self, swarm, member))
    }
    fn forget_askers(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String> {
        MemoryStore::forget_askers(self, swarm, member);
        Ok(())
    }
    fn seed_used(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String> {
        MemoryStore::seed_used(self, (*swarm, member.clone()));
        Ok(())
    }
    fn seed_session(&mut self, s: SessionRecord) -> Result<(), String> {
        MemoryStore::seed_session(self, s);
        Ok(())
    }
    fn seed_message(
        &mut self,
        d: DeliveryRecord,
        at: WallMs,
        content: Vec<u8>,
    ) -> Result<(), String> {
        MemoryStore::seed_message(self, d, at, content);
        Ok(())
    }
    fn remove_member_sessions(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String> {
        MemoryStore::remove_member_sessions(self, swarm, member);
        Ok(())
    }
    fn snapshot_text(&self) -> String {
        format!("{:?}", self.snapshot())
    }
    fn delivery_snapshot_text(&self) -> String {
        format!("{:?}", self.delivery_snapshot())
    }
    fn audit_details(&self) -> Vec<(String, String)> {
        self.audit()
            .iter()
            .map(|r| (r.event.kind.to_owned(), r.event.detail.clone()))
            .collect()
    }

    fn audit_mark(&self) -> i64 {
        i64::try_from(self.audit().len()).unwrap_or(i64::MAX)
    }
    fn audit_after(&self, mark: i64) -> Vec<(String, String, String)> {
        self.audit()
            .iter()
            .skip(usize::try_from(mark).unwrap_or(usize::MAX))
            .map(|r| {
                (
                    r.event.kind.to_owned(),
                    r.actor.to_string(),
                    r.event.detail.clone(),
                )
            })
            .collect()
    }

    fn audit_view(&self) -> Vec<swarm_kernel_store::AuditView> {
        self.audit()
            .iter()
            .map(|r| {
                (
                    r.at.0,
                    r.swarm.map(|s| s.to_string()),
                    r.delivery.map(|d| d.to_string()),
                    r.event.kind.to_owned(),
                )
            })
            .collect()
    }
    fn set_corrupt(&mut self, _faults: &Failpoints, on: bool) {
        MemoryStore::set_corrupt(self, on);
    }
}

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// A fresh owner-only directory under the system temp directory.
pub fn temp_store_dir() -> Result<PathBuf, String> {
    let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("swarm-kernel-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    make_private_dir(&dir)?;
    Ok(dir)
}

/// Writes an empty ledger of the newest schema into `dir`. Making the tables takes most of the
/// time of a small test, so that runs once per process, and every test gets a copy of the file.
/// The file has no ID, time or other value that belongs to one ledger; `durability.rs` compares
/// a copy with a ledger that was made on its own.
fn copy_empty_ledger(dir: &Path) -> Result<(), String> {
    static EMPTY: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
    let empty = EMPTY.get_or_init(|| {
        let dir = temp_store_dir()?;
        // The last connection that closes moves everything into the one file.
        drop(SqliteStore::open(&dir, Arc::new(Failpoints::new())).map_err(err)?);
        let bytes = std::fs::read(dir.join(DB_FILE)).map_err(err);
        std::fs::remove_dir_all(&dir).map_err(err)?;
        bytes
    });
    write_ledger(dir, empty.as_ref().map_err(Clone::clone)?)
}

/// Closes the store and returns its whole ledger and what the store knew beside it. The last
/// connection that closes moves everything into the one file, so none may be left.
pub(crate) fn closed(
    store: SqliteStore,
) -> Result<(Vec<u8>, swarm_kernel_store::StoreMemory), String> {
    let dir = store.dir().ok_or("store directory")?.to_path_buf();
    let memory = store.into_memory();
    if dir.join(format!("{DB_FILE}-wal")).exists() {
        return Err("another connection has the ledger open".to_owned());
    }
    Ok((std::fs::read(dir.join(DB_FILE)).map_err(err)?, memory))
}

pub(crate) fn write_ledger(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        file.mode(0o600);
    }
    let mut file = file.open(dir.join(DB_FILE)).map_err(err)?;
    std::io::Write::write_all(&mut file, bytes).map_err(err)
}

#[cfg(unix)]
pub fn make_private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)
        .map_err(|e| e.to_string())
}

#[cfg(not(unix))]
pub fn make_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl FixtureStore for SqliteStore {
    fn all_lineage(&self, swarm: &SwarmId) -> Result<Vec<LineageMember>, String> {
        SqliteStore::all_lineage(self, swarm).map_err(err)
    }
    fn all_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, String> {
        SqliteStore::all_intents(self, swarm).map_err(err)
    }
    fn all_proposals(&self, swarm: &SwarmId) -> Result<Vec<Proposal>, String> {
        SqliteStore::all_proposals(self, swarm).map_err(err)
    }
    fn rows_read(&self) -> u64 {
        SqliteStore::rows_read(self)
    }
    fn seed_grant(&mut self, g: &swarm_kernel_core::operator::Grant) -> Result<(), String> {
        SqliteStore::seed_grant(self, g).map_err(err)
    }
    fn seed_passphrase(
        &mut self,
        r: &swarm_kernel_core::operator::PassphraseRecord,
    ) -> Result<(), String> {
        SqliteStore::seed_passphrase(self, r).map_err(err)
    }
    fn seed_scope(&mut self, who: PrincipalRef, swarm: SwarmId) -> Result<(), String> {
        SqliteStore::seed_scope(self, &who, &swarm).map_err(err)
    }
    fn seed_given(&mut self, swarm: &SwarmId, operator: OperatorId) -> Result<(), String> {
        SqliteStore::seed_given(self, swarm, operator).map_err(err)
    }
    fn all_grants(&self) -> Result<Vec<swarm_kernel_core::operator::Grant>, String> {
        SqliteStore::all_grants(self).map_err(err)
    }
    fn create(faults: Arc<Failpoints>) -> Result<Self, String> {
        let dir = temp_store_dir()?;
        copy_empty_ledger(&dir)?;
        SqliteStore::open(&dir, faults as Arc<dyn FaultInjector>).map_err(err)
    }
    fn reopen(mut self, faults: Arc<Failpoints>) -> Result<Self, String> {
        // A ledger that a test damaged may refuse this; the start then says why.
        let _ = self.seed_switches();
        let dir = self.dir().ok_or("store directory")?.to_path_buf();
        drop(self);
        SqliteStore::open_to_serve(&dir, faults as Arc<dyn FaultInjector>).map_err(err)
    }
    fn seed_swarm(&mut self, s: SwarmRecord) -> Result<(), String> {
        SqliteStore::seed_swarm(self, &s).map_err(err)
    }
    fn seed_policy(&mut self, p: PolicyRecord) -> Result<(), String> {
        SqliteStore::seed_policy(self, &p).map_err(err)
    }
    fn seed_operation(&mut self, op: OperationRecord) -> Result<(), String> {
        SqliteStore::seed_operation(self, &op).map_err(err)
    }
    fn seed_capture(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        row: swarm_kernel_core::ext_paseo::shadow::CaptureRow,
    ) -> Result<(), String> {
        SqliteStore::seed_capture(self, window, &row).map_err(err)
    }
    fn seed_gap(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        key: &str,
        row: swarm_kernel_core::ext_paseo::shadow::GapRow,
    ) -> Result<(), String> {
        SqliteStore::seed_gap(self, window, key, &row).map_err(err)
    }
    fn seed_policy_committer(
        &mut self,
        swarm: &SwarmId,
        who: swarm_kernel_core::traits::PrincipalRef,
    ) -> Result<(), String> {
        SqliteStore::seed_policy_committer(self, swarm, &who).map_err(err)
    }
    fn seed_window(
        &mut self,
        w: swarm_kernel_core::ext_paseo::shadow::WindowRecord,
    ) -> Result<(), String> {
        SqliteStore::seed_window(self, &w).map_err(err)
    }
    fn seed_ended_lineage(&mut self, members: Vec<LineageMember>) -> Result<(), String> {
        SqliteStore::seed_ended_lineage(self, &members).map_err(err)
    }
    fn seed_intent(&mut self, u: IntentUpsert) -> Result<(), String> {
        SqliteStore::seed_intent(self, &u).map_err(err)
    }
    fn used_row(&self, swarm: &SwarmId, member: &MemberId) -> Result<Option<Used>, String> {
        SqliteStore::used_row(self, swarm, member).map_err(err)
    }
    fn forget_askers(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String> {
        SqliteStore::forget_askers(self, swarm, member).map_err(err)
    }
    fn seed_used(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String> {
        SqliteStore::seed_used(self, swarm, member).map_err(err)
    }
    fn seed_session(&mut self, s: SessionRecord) -> Result<(), String> {
        SqliteStore::seed_session(self, &s).map_err(err)
    }
    fn seed_message(
        &mut self,
        d: DeliveryRecord,
        at: WallMs,
        content: Vec<u8>,
    ) -> Result<(), String> {
        SqliteStore::seed_message(self, d, at, content).map_err(err)
    }
    fn remove_member_sessions(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), String> {
        SqliteStore::remove_member_sessions(self, swarm, member).map_err(err)
    }
    fn snapshot_text(&self) -> String {
        self.snapshot()
            .unwrap_or_else(|e| format!("snapshot failed: {e}"))
    }
    fn delivery_snapshot_text(&self) -> String {
        self.delivery_snapshot()
            .unwrap_or_else(|e| format!("snapshot failed: {e}"))
    }
    fn audit_details(&self) -> Vec<(String, String)> {
        SqliteStore::audit_details(self).unwrap_or_default()
    }

    fn audit_mark(&self) -> i64 {
        SqliteStore::audit_mark(self).unwrap_or(i64::MAX)
    }
    fn giving(&self) -> Option<swarm_kernel_store::Giving> {
        SqliteStore::giving(self)
    }
    fn ends_since(&self, before: swarm_kernel_store::Giving) -> swarm_kernel_store::Ends {
        SqliteStore::ends_since(self, before)
    }
    fn audit_after(&self, mark: i64) -> Vec<(String, String, String)> {
        SqliteStore::audit_after(self, mark).unwrap_or_default()
    }

    fn audit_view(&self) -> Vec<swarm_kernel_store::AuditView> {
        self.audit_rows().unwrap_or_default()
    }
    fn temp_dir(&self) -> Option<PathBuf> {
        self.dir().map(Path::to_path_buf)
    }
    fn seed_authority(&mut self, r: AuthorityRecord) -> Result<(), String> {
        SqliteStore::seed_authority(self, &r).map_err(err)
    }
    fn seed_attachment(
        &mut self,
        swarm: &SwarmId,
        driver: &DriverId,
        a: AttachmentRecord,
    ) -> Result<(), String> {
        SqliteStore::seed_attachment(self, swarm, driver, &a).map_err(err)
    }
    fn seed_transition(&mut self, swarm: &SwarmId, t: TransitionRecord) -> Result<(), String> {
        SqliteStore::seed_transition(self, swarm, &t).map_err(err)
    }
    fn set_begin_params(&mut self, id: &TransitionId, params: Vec<u8>) -> Result<(), String> {
        SqliteStore::set_begin_params(self, id, &params).map_err(err)
    }
    fn set_handback_header(
        &mut self,
        id: &HandbackId,
        header: Vec<u8>,
        digest: &str,
    ) -> Result<(), String> {
        SqliteStore::set_handback_header(self, id, &header, digest).map_err(err)
    }
    fn remove_authority(&mut self, swarm: &SwarmId) -> Result<(), String> {
        SqliteStore::remove_authority(self, swarm).map_err(err)
    }
    fn remove_principal(&mut self, who: &PrincipalRef) -> Result<(), String> {
        SqliteStore::remove_principal(self, who).map_err(err)
    }
    fn corrupt_authority(&mut self, swarm: &SwarmId) -> Result<(), String> {
        SqliteStore::corrupt_authority(self, swarm).map_err(err)
    }
    fn corrupt_driver_row(&mut self, swarm: &SwarmId) -> Result<(), String> {
        let sql = format!(
            "UPDATE grants SET kinds = 'no kind' WHERE swarm_id = '{swarm}' AND attach_epoch > 0"
        );
        match self.change_silently(&sql).map_err(err)? {
            0 => Err("no driver row".to_owned()),
            _ => Ok(()),
        }
    }
    fn seed_event(&mut self, e: SeededEvent) -> Result<(), String> {
        let text = |t: Option<String>| t.map_or(Ok("NULL".into()), |t| literal(&Value::String(t)));
        let sql = format!(
            "INSERT INTO audit (at, swarm, delivery_id, kind, actor, detail)
             VALUES ({}, {}, {}, {}, {}, {})",
            e.at.0,
            text(e.swarm.map(|s| s.to_string()))?,
            text(e.delivery.map(|d| d.to_string()))?,
            text(Some(e.kind))?,
            text(Some(e.actor.to_string()))?,
            text(Some(e.detail))?,
        );
        self.change_silently(&sql).map_err(err).map(drop)
    }
    fn damage_event(&mut self, kind: &str, field: &str, value: &Value) -> Result<(), String> {
        let column = event_column(field).ok_or("no such field")?;
        // The ledger takes no change of an event, so the rule goes for as long as this takes.
        let rule = self.audit_rule().map_err(err)?;
        self.change_silently("DROP TRIGGER audit_no_update")
            .map_err(err)?;
        let changed = self.change_silently(&format!(
            "UPDATE audit SET {column} = {}
             WHERE id = (SELECT max(id) FROM audit WHERE kind = {})",
            literal(value)?,
            literal(&Value::String(kind.to_owned()))?
        ));
        self.change_silently(&rule).map_err(err)?;
        match changed.map_err(err)? {
            1 => Ok(()),
            n => Err(format!("{n} events of {kind}")),
        }
    }
    fn damage_credential(
        &mut self,
        id: &CredentialId,
        field: &str,
        value: &Value,
    ) -> Result<(), String> {
        let column = credential_column(field).ok_or("no such field")?;
        let sql = format!(
            "UPDATE credentials SET {column} = {} WHERE credential_id = '{id}'",
            literal(value)?
        );
        match self.change_silently(&sql).map_err(err)? {
            1 => Ok(()),
            n => Err(format!("{n} credentials {id}")),
        }
    }
    fn write_point(name: &str) -> Option<&'static str> {
        sql_point(name)
    }
    fn set_corrupt(&mut self, faults: &Failpoints, on: bool) {
        if on {
            faults.arm(sql_points::INTEGRITY, u32::MAX);
        } else {
            faults.disarm(sql_points::INTEGRITY);
        }
    }
}
