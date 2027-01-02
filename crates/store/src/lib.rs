//! The durable SQLite store of the swarm communication kernel (ADR 034151 §5): the
//! append-only ledger, the transactional outbox and the control state, behind the
//! store traits of `swarm_kernel_core::traits`.
//!
//! - One database file in a directory the caller passes; the crate never picks a
//!   path. On Unix the directory must be a real, owner-only directory.
//! - WAL, `synchronous=FULL`, `fullfsync` on macOS, foreign keys on.
//! - Every trait method is one `BEGIN IMMEDIATE` transaction: either all of its rows
//!   (state, audit event, operation record, lane order) commit, or none do.
//! - Schema versions move forward only (`user_version`); a newer database is refused.
//! - Integrity failures are reported as [`StoreError::Corrupt`], never repaired by
//!   discarding rows. Errors carry no message content, tokens or paths.
//!
//! Calls are blocking; the threading model belongs to the transport (P1-8).

mod authority;
mod availability;
mod codec;
mod credential;
mod damage;
mod ext_paseo;
mod leaked;
mod lifecycle;
mod live;
mod logged;
mod one_commit;
mod open;
mod opening;
mod operator;
mod schema;
mod sessions;
mod shown;
mod start;
mod used;
mod written;

use damage::Of;
use live::{Over, To};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::damage::served;
use opening::Found;
use rusqlite::config::DbConfig;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use swarm_kernel_core::authority::{AuthMethod, AuthorityRecord};
use swarm_kernel_core::availability::AvailabilityWrite;
use swarm_kernel_core::binding::{
    DeliveryDomain, SessionEndReason, SessionOwner, owner_fits_bytes,
};
use swarm_kernel_core::credential::Leaked;
use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus, lease_open_after};
use swarm_kernel_core::ext_paseo::switch::Registration;
use swarm_kernel_core::ids::{
    BindingKind, DeliveryId, DriverId, Handle, MemberId, MessageId, NodeId, ProjectId, Seq,
    SessionId, SwarmId, TeamId,
};
use swarm_kernel_core::leaked::StoredForms;
use swarm_kernel_core::lineage::lifecycle_unsettled;
use swarm_kernel_core::operator::{Auth, GrantId};
use swarm_kernel_core::traits::{
    Actor, Admission, AdmitOutcome, AdmittedOnce, AuditEvent, BoundSession, ControlStore, Damage,
    DamagedSession, DeliveryRecord, ExposeWrite, FaultInjector, LEFT_PRINCIPALS_LISTED,
    LedgerStore, Lookups, MessageStore, ORPHANED_SWARMS_LISTED, OperationKey, OperationRecord,
    OutboxStore, PolicyRecord, PrincipalRecord, PrincipalRef, PrincipalStore, PruneReport,
    Revocation, SessionKey, SessionRecord, SessionsOf, StoreError, StoredMessage, StoredPrincipal,
    StoredPrincipals, SwarmRecord, TransitionWrite, WallMs, Whose,
};

use codec::{Row, corrupt, int, missing, parse, principal, sql_err, uint};

pub use leaked::Shown;
#[cfg(feature = "test-fixtures")]
pub use logged::ends::{Ends, Giving, Silent};
pub use opening::{OldLedger, OldSwarm, OldSwarms};
pub use operator::{Holder, NobodysLeft};
pub use schema::VERSION as SCHEMA_VERSION;
pub use sessions::ShownSession;
pub use swarm_kernel_core::shown::ShownCredential;

/// An audit row as tests see it: `(at, swarm, delivery_id, kind)`.
pub type AuditView = (u64, Option<String>, Option<String>, String);

/// The database file name inside the directory passed to [`SqliteStore::open`].
pub const DB_FILE: &str = "ledger.sqlite3";

/// Failpoints: `<method>` before the transaction begins, the inner points while it
/// is open (a fault there rolls the whole transaction back), and `<method>.commit`
/// right before `COMMIT`.
pub mod points {
    /// Between the look at a file and its opening for writing. No write happens
    /// there.
    pub const OPEN_AFTER_LOOK: &str = "store.open.after_look";
    pub const ADMIT: &str = "store.admit";
    pub const ADMIT_AFTER_SEQ: &str = "store.admit.after_seq";
    pub const ADMIT_AFTER_MESSAGE: &str = "store.admit.after_message";
    pub const ADMIT_AFTER_DELIVERY: &str = "store.admit.after_delivery";
    pub const ADMIT_AFTER_AUDIT: &str = "store.admit.after_audit";
    pub const ADMIT_COMMIT: &str = "store.admit.commit";
    pub const APPLY: &str = "store.apply";
    pub const APPLY_AFTER_CAS: &str = "store.apply.after_cas";
    pub const APPLY_AFTER_AUDIT: &str = "store.apply.after_audit";
    pub const APPLY_COMMIT: &str = "store.apply.commit";
    pub const AUDIT: &str = "store.audit";
    pub const AUDIT_COMMIT: &str = "store.audit.commit";
    pub const REGISTER_SWARM: &str = "store.register_swarm";
    pub const REGISTER_AFTER_SWARM: &str = "store.register_swarm.after_swarm";
    pub const REGISTER_COMMIT: &str = "store.register_swarm.commit";
    pub const POLICY_AFTER_CAS: &str = "store.commit_policy.after_cas";
    pub const BIND_AFTER_EPOCH: &str = "store.bind_session.after_epoch";
    pub const PRUNE: &str = "store.prune";
    pub const PRUNE_COMMIT: &str = "store.prune.commit";
    pub const PRINCIPAL: &str = "store.principal";
    pub const PRINCIPAL_COMMIT: &str = "store.principal.commit";
    /// Before each read while writes are held. A fault here also rolls them back, as SQLite does
    /// by itself after a failed read of the file.
    pub const HELD_READ: &str = "store.held.read";
    /// Before the commit of held writes.
    pub const HELD_COMMIT: &str = "store.held.commit";
    pub const REVOKE_AFTER_ATTACHMENTS: &str = "store.principal.revoke.after_attachments";
    pub const SHADOW_WINDOW: &str = "store.shadow_window";
    pub const SHADOW_WINDOW_COMMIT: &str = "store.shadow_window.commit";
    pub const SHADOW_RECORD: &str = "store.shadow_record";
    pub const SHADOW_RECORD_AFTER_ROWS: &str = "store.shadow_record.after_rows";
    pub const SHADOW_RECORD_COMMIT: &str = "store.shadow_record.commit";
    pub const SHADOW_PRUNE: &str = "store.shadow_prune";
    pub const SHADOW_PRUNE_COMMIT: &str = "store.shadow_prune.commit";
    pub const REGISTER_AFTER_AUTHORITY: &str = "store.register_swarm.after_authority";
    pub const ATTACH: &str = "store.attach";
    pub const ATTACH_AFTER_CAS: &str = "store.attach.after_cas";
    pub const ATTACH_AFTER_AUDIT: &str = "store.attach.after_audit";
    pub const ATTACH_COMMIT: &str = "store.attach.commit";
    pub const AUTHORITY_AUDIT: &str = "store.authority_audit";
    pub const AUTHORITY_AUDIT_COMMIT: &str = "store.authority_audit.commit";
    pub const PASSPHRASE: &str = "store.passphrase";
    pub const PASSPHRASE_COMMIT: &str = "store.passphrase.commit";
    pub const GRANT: &str = "store.grant";
    pub const GRANT_AFTER_ROW: &str = "store.grant.after_row";
    pub const GRANT_COMMIT: &str = "store.grant.commit";
    pub const GRANT_CONSUME: &str = "store.grant_consume";
    pub const GRANT_CONSUME_AFTER_CAS: &str = "store.grant_consume.after_cas";
    pub const GRANT_CONSUME_COMMIT: &str = "store.grant_consume.commit";
    pub const LIFECYCLE: &str = "store.lifecycle";
    /// After the Swarm of a `swarm.create` is written, before the lifecycle CAS.
    pub const LIFECYCLE_AFTER_CREATE: &str = "store.lifecycle.after_create";
    pub const LIFECYCLE_AFTER_CAS: &str = "store.lifecycle.after_cas";
    pub const LIFECYCLE_AFTER_ROWS: &str = "store.lifecycle.after_rows";
    pub const LIFECYCLE_AFTER_DELIVERIES: &str = "store.lifecycle.after_deliveries";
    pub const LIFECYCLE_COMMIT: &str = "store.lifecycle.commit";
    pub const LIFECYCLE_PRUNE: &str = "store.lifecycle_prune";
    pub const LIFECYCLE_PRUNE_COMMIT: &str = "store.lifecycle_prune.commit";
    pub const SWITCH: &str = "store.switch";
    pub const SWITCH_AFTER_CAS: &str = "store.switch.after_cas";
    pub const SWITCH_AFTER_ROWS: &str = "store.switch.after_rows";
    pub const SWITCH_COMMIT: &str = "store.switch.commit";
    pub const HANDBACK_CONSUME: &str = "store.handback_consume";
    pub const HANDBACK_CONSUME_COMMIT: &str = "store.handback_consume.commit";
    pub const AVAILABILITY: &str = "store.availability";
    pub const AVAILABILITY_AFTER_ROW: &str = "store.availability.after_row";
    pub const AVAILABILITY_COMMIT: &str = "store.availability.commit";
    /// Every point inside the write of one availability record (SPEC §14.15).
    pub const AVAILABILITY_WRITE_POINTS: [&str; 3] =
        [AVAILABILITY, AVAILABILITY_AFTER_ROW, AVAILABILITY_COMMIT];
    pub const CREDENTIAL: &str = "store.credential";
    pub const CREDENTIAL_AFTER_ROW: &str = "store.credential.after_row";
    /// After each row that `principal rotate --leaked` changes beside the credentials.
    pub const LEAKED_AFTER_ROW: &str = "store.principal.leaked.after_row";
    pub const ACCEPT: &str = "store.session.accept";
    pub const ACCEPT_AFTER_ROW: &str = "store.session.accept.after_row";
    pub const ACCEPT_COMMIT: &str = "store.session.accept.commit";
    pub const CREDENTIAL_COMMIT: &str = "store.credential.commit";
    /// Every point inside a credential write (SPEC §15.3, V17).
    pub const CREDENTIAL_WRITE_POINTS: [&str; 3] =
        [CREDENTIAL, CREDENTIAL_AFTER_ROW, CREDENTIAL_COMMIT];
    /// Simulated integrity failure: when it fires, the call fails with `Corrupt`.
    pub const INTEGRITY: &str = "store.integrity";
    /// Checked by every read outside a write transaction: a fault there is a read
    /// that failed but may work later, where [`INTEGRITY`] is a damaged row.
    pub const READ: &str = "store.read";

    /// Every point inside a write transaction, for crash matrices.
    pub const WRITE_POINTS: [&str; 18] = [
        ADMIT,
        ADMIT_AFTER_SEQ,
        ADMIT_AFTER_MESSAGE,
        ADMIT_AFTER_DELIVERY,
        ADMIT_AFTER_AUDIT,
        ADMIT_COMMIT,
        APPLY,
        APPLY_AFTER_CAS,
        APPLY_AFTER_AUDIT,
        APPLY_COMMIT,
        AUDIT,
        AUDIT_COMMIT,
        REGISTER_SWARM,
        REGISTER_AFTER_SWARM,
        REGISTER_COMMIT,
        POLICY_AFTER_CAS,
        BIND_AFTER_EPOCH,
        PRUNE,
    ];

    /// Every point inside an authority write transaction (SPEC §14.2, V6), for crash
    /// tests: registration with its authority record, `driver.attach`, and the
    /// audit-only write of a refused `stale_worker` attach.
    pub const AUTHORITY_WRITE_POINTS: [&str; 10] = [
        REGISTER_SWARM,
        REGISTER_AFTER_SWARM,
        REGISTER_AFTER_AUTHORITY,
        REGISTER_COMMIT,
        ATTACH,
        ATTACH_AFTER_CAS,
        ATTACH_AFTER_AUDIT,
        ATTACH_COMMIT,
        AUTHORITY_AUDIT,
        AUTHORITY_AUDIT_COMMIT,
    ];

    /// Every point inside an operator write transaction (SPEC §12.4, V7), for crash
    /// tests: passphrase records and the counter, grant issue/delete/purge, and
    /// grant consumption.
    pub const OPERATOR_WRITE_POINTS: [&str; 8] = [
        PASSPHRASE,
        PASSPHRASE_COMMIT,
        GRANT,
        GRANT_AFTER_ROW,
        GRANT_COMMIT,
        GRANT_CONSUME,
        GRANT_CONSUME_AFTER_CAS,
        GRANT_CONSUME_COMMIT,
    ];

    /// Every point inside a lifecycle write transaction (SPEC §14.4–§14.7, V8), for
    /// crash tests (ATK-016): spawn, approve, reject, terminate, intent leases, binds
    /// completing intents, the tick's expiries, and retention.
    pub const LIFECYCLE_WRITE_POINTS: [&str; 8] = [
        LIFECYCLE,
        LIFECYCLE_AFTER_CREATE,
        LIFECYCLE_AFTER_CAS,
        LIFECYCLE_AFTER_ROWS,
        LIFECYCLE_AFTER_DELIVERIES,
        LIFECYCLE_COMMIT,
        LIFECYCLE_PRUNE,
        LIFECYCLE_PRUNE_COMMIT,
    ];

    /// Every point inside a switch write transaction (SPEC §14.9, V9), for crash
    /// tests: begin, settle, abort and commit (with its lifecycle points).
    pub const SWITCH_WRITE_POINTS: [&str; 6] = [
        SWITCH,
        SWITCH_AFTER_CAS,
        SWITCH_AFTER_ROWS,
        SWITCH_COMMIT,
        HANDBACK_CONSUME,
        HANDBACK_CONSUME_COMMIT,
    ];

    /// Every point inside a shadow write transaction (SPEC §13), for crash tests.
    pub const SHADOW_WRITE_POINTS: [&str; 7] = [
        SHADOW_WINDOW,
        SHADOW_WINDOW_COMMIT,
        SHADOW_RECORD,
        SHADOW_RECORD_AFTER_ROWS,
        SHADOW_RECORD_COMMIT,
        SHADOW_PRUNE,
        SHADOW_PRUNE_COMMIT,
    ];
}

/// Why the store could not be opened.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenError {
    /// [`SqliteStore::open_read_only`] found no ledger; it creates none.
    Missing,
    /// The directory is missing, not a directory, a symlink, or not owner-only.
    UnsafeDirectory(&'static str),
    /// An existing database file (or its `-wal`/`-shm`) is a symlink, not a regular
    /// file, or grants group or other access.
    UnsafeFile(&'static str),
    /// The schema is older and migrating was not allowed: only the process holding the
    /// instance lock may migrate (SPEC §12.3).
    NeedsMigration(u32),
    /// The database was written by a newer kernel (`user_version` above ours).
    NewerVersion(i64),
    /// A ledger from before protocol 0.4: this kernel neither reads nor upgrades it
    /// (SPEC §15.13).
    Incompatible(OldLedger),
    /// The tables are the ones this kernel makes, but the number of their version, this one,
    /// is not.
    WrongNumber(i64),
    /// The integrity check failed, or the file is not a database.
    Corrupt,
    /// The schema is this old, and an upgrade needs a ledger without damage.
    DamagedUpgrade(u32),
    /// A stored passphrase names no operator that is stored and not revoked, and an operator
    /// has none: nobody can say who has to be asked for an approval (SPEC §15.11).
    NobodysPassphrase,
    /// The tables, indexes or triggers are not the ones that this kernel makes.
    OtherSchema,
    /// A process died in the middle of a write, and SQLite has to take that write back
    /// before anybody can read. [`SqliteStore::open_read_only`] writes nothing, so it cannot.
    Unfinished,
    /// SQLite or the file system refused; no details are exposed.
    Unavailable,
    /// The `audit` table has a row number after which no more can follow, so no write
    /// would succeed ([`SqliteStore::open_to_serve`]).
    AuditNumbers,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Missing => f.write_str("there is no ledger"),
            OpenError::UnsafeDirectory(why) => write!(f, "unsafe store directory: {why}"),
            OpenError::UnsafeFile(why) => write!(f, "unsafe database file: {why}"),
            OpenError::NewerVersion(v) => write!(
                f,
                "the ledger has schema version {v}, which is newer than that of this kernel"
            ),
            OpenError::NeedsMigration(v) => write!(
                f,
                "the ledger has schema version {v}, which is older than that of this kernel"
            ),
            OpenError::Corrupt => f.write_str("the database failed an integrity check"),
            OpenError::DamagedUpgrade(v) => write!(
                f,
                "the ledger is damaged: a stored value is broken, and a ledger with schema \
                 version {v} is upgraded only without damage"
            ),
            OpenError::Incompatible(old) => old.fmt(f),
            OpenError::WrongNumber(n) => write!(
                f,
                "the ledger is damaged: its tables are those of schema version {v}, but the \
                 stored version is {n}. To repair it, set the version back with a SQLite tool \
                 while no kernel runs: `PRAGMA user_version={v}`",
                v = schema::VERSION
            ),
            OpenError::NobodysPassphrase => f.write_str(
                "the ledger is damaged: a row of the table operator_passphrase names no operator \
                 that is stored and not revoked, and an operator has no passphrase. To repair it, \
                 put the ID of its operator back into principal_id, or delete the row if that \
                 operator is gone. Or give an operator without a passphrase a new token with \
                 `swarm-kernel principal rotate --id <op_id>`: it deletes the row if every other \
                 operator has a passphrase",
            ),
            OpenError::OtherSchema => f.write_str(
                "the tables of the ledger are not the ones this kernel makes: the ledger is \
                 damaged, or another build of the kernel made it",
            ),
            OpenError::Unfinished => f.write_str(
                "a write to the ledger was interrupted, and this command only reads. Run \
                 `swarm-kernel principal list` while no kernel runs, or start the kernel: \
                 either takes the unfinished write back",
            ),
            OpenError::Unavailable => f.write_str("the database could not be opened"),
            OpenError::AuditNumbers => f.write_str(
                "a row number of the audit table is damaged: after it nothing more can be written",
            ),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<StoreError> for OpenError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Corrupt(_) => OpenError::Corrupt,
            _ => OpenError::Unavailable,
        }
    }
}

/// The SQLite store.
pub struct SqliteStore {
    conn: Connection,
    faults: Arc<dyn FaultInjector>,
    path: PathBuf,
    reads: one_commit::Reads,
    written: written::Notes,
    /// Lifecycle rows (lineage, proposals, intents) returned by reads since open,
    /// so tests can show that reads stay bounded (P3-10b3).
    rows_counter: std::sync::atomic::AtomicU64,
    /// A `BEGIN IMMEDIATE` held by [`PrincipalStore::hold_writes`] (Lead #224 B3):
    /// reads see it, and each write runs in a savepoint inside it.
    held: bool,
    /// The principal every write re-checks in its transaction (Lead #275 D1).
    fence: Option<swarm_kernel_core::traits::WriteFence>,
    /// Who writes while no fence is set.
    actor: Actor,
    /// The kernel writes for itself, whatever the fence says.
    kernel_acts: bool,
    /// The sessions the current request's authorization relied on.
    relied: Vec<swarm_kernel_core::traits::ReliedSession>,
    /// A write was refused by [`Self::fence`].
    fence_tripped: bool,
    /// Damaged rows met by reads since [`DamageStore::take_damage`].
    damage: std::cell::RefCell<BTreeSet<swarm_kernel_core::traits::Damage>>,
    /// Lines for the log about it ([`DamageStore::take_details`]).
    details: std::cell::RefCell<BTreeSet<String>>,
    /// The Swarms the lists over all Swarms and the retention passes leave out: a JSON
    /// array of their IDs, bound as a parameter.
    left_out: String,
    lookups: Lookups,
    /// Whose request the reads serve ([`DamageStore::read_as`]).
    reader: Option<swarm_kernel_core::traits::Reader>,
    /// Log lines of the check of a serving start.
    start_notes: Vec<String>,
    /// What that check found older than the log, and that marks no Swarm.
    outdated: logged::Outdated,
    /// The Swarms whose authority a test wrote, see [`Self::seed_switches`].
    #[cfg(feature = "test-fixtures")]
    seeded: BTreeSet<SwarmId>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

#[cfg(unix)]
fn check_directory(dir: &Path) -> Result<(), OpenError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(dir).map_err(|_| OpenError::UnsafeDirectory("missing"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(OpenError::UnsafeDirectory("not a real directory"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(OpenError::UnsafeDirectory("group or other access"));
    }
    // The owner must be this process's user: a file we create carries our uid. The
    // probe name is unique and created with `create_new`, so an existing file is
    // never touched; only the file created here is removed.
    static PROBE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut created = None;
    for _ in 0..16 {
        let n = PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let probe = dir.join(format!(
            ".swarm-kernel-owner-probe-{}-{n}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
        {
            Ok(file) => {
                created = Some((probe, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(OpenError::UnsafeDirectory("not writable")),
        }
    }
    let (probe, file) = created.ok_or(OpenError::UnsafeDirectory("not writable"))?;
    let ours = file.metadata().map(|m| m.uid());
    drop(file);
    let _ = std::fs::remove_file(&probe);
    if ours.map_err(|_| OpenError::Unavailable)? != meta.uid() {
        return Err(OpenError::UnsafeDirectory("owned by another user"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_directory(dir: &Path) -> Result<(), OpenError> {
    // Windows ACL checks belong to the platform crate (P1-8); require a directory.
    let meta = std::fs::symlink_metadata(dir).map_err(|_| OpenError::UnsafeDirectory("missing"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(OpenError::UnsafeDirectory("not a real directory"));
    }
    Ok(())
}

/// Refuses an existing database file, or its `-wal`, `-shm` or `-journal`, that is a symlink, not a
/// regular file, or (on Unix) grants group or other access. Missing files are fine.
fn check_files(db: &Path) -> Result<(), OpenError> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let path = PathBuf::from(format!("{}{suffix}", db.display()));
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(OpenError::Unavailable),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(OpenError::UnsafeFile("not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(OpenError::UnsafeFile("group or other access"));
            }
        }
    }
    Ok(())
}

/// For [`SqliteStore::open_read_only`]: the ledger exists, and its owner can write it
/// and its existing `-wal` and `-shm`.
fn check_writable(db: &Path) -> Result<(), OpenError> {
    for suffix in ["", "-wal", "-shm"] {
        match std::fs::symlink_metadata(format!("{}{suffix}", db.display())) {
            Ok(meta) if meta.permissions().readonly() => {
                return Err(OpenError::UnsafeFile("not writable by its owner"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if suffix.is_empty() {
                    return Err(OpenError::Missing);
                }
            }
            Err(_) => return Err(OpenError::Unavailable),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_owner_only(path: &Path) -> Result<(), OpenError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map(drop)
        .map_err(|_| OpenError::Unavailable)
}

#[cfg(not(unix))]
fn create_owner_only(_path: &Path) -> Result<(), OpenError> {
    Ok(())
}

impl SqliteStore {
    /// SQL after the name of a table that a lookup reads ([`Lookups`]).
    fn by(&self) -> &'static str {
        match self.lookups {
            Lookups::Indexed => "",
            Lookups::Tables | Lookups::Revocation | Lookups::PastDamage => "NOT INDEXED",
        }
    }

    /// Why the lookups look for a session. Only a revocation and a request that does nothing
    /// but take power away go on where a session is current and over at once.
    fn to(&self) -> To {
        match self.lookups {
            Lookups::Indexed | Lookups::Tables => To::Act,
            Lookups::Revocation | Lookups::PastDamage => To::End,
        }
    }

    /// The current session of `member`, as the lookups want it.
    fn current_in(
        &self,
        c: &Connection,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, StoreError> {
        live::of(c, self.to(), swarm, member)?
            .map(|s| self.met_past_too(c, s))
            .transpose()
    }

    /// The session `s`, and a mark for its Swarm when it is current and over at once: what takes
    /// power away goes on past that ([`To::End`]).
    fn met_past_too(&self, c: &Connection, s: SessionRecord) -> Result<SessionRecord, StoreError> {
        if self.to() == To::End && live::is_also_past(c, &s)? && !self.hides(Some(s.swarm))? {
            self.damaged(Some(s.swarm), "session");
        }
        Ok(s)
    }

    /// Opens or creates the database in `dir`, migrating it forward.
    pub fn open(dir: &Path, faults: Arc<dyn FaultInjector>) -> Result<Self, OpenError> {
        Self::open_with(dir, faults, true)
    }

    /// Opens the database; when `migrate` is false an older schema is refused with
    /// [`OpenError::NeedsMigration`] instead of being upgraded. What the log says is over
    /// counts here as little as for a kernel (`logged.rs`).
    pub fn open_with(
        dir: &Path,
        faults: Arc<dyn FaultInjector>,
        migrate: bool,
    ) -> Result<Self, OpenError> {
        Self::unchecked(dir, faults, migrate)?.checked(Self::check_to_command)
    }

    /// As [`Self::open`], for a kernel that will serve: a broken value stops only what
    /// rests on it (SPEC §15.11). See `start.rs`.
    pub fn open_to_serve(dir: &Path, faults: Arc<dyn FaultInjector>) -> Result<Self, OpenError> {
        Self::serving(Self::unchecked(dir, faults, true)?)
    }

    fn serving(mut store: Self) -> Result<Self, OpenError> {
        store.actor = Actor::Kernel;
        // An offline command may run beside the start.
        store.checked(Self::check_to_serve)
    }

    /// For an operator's command that a broken value elsewhere must not stop: it takes
    /// every ledger that a kernel would serve, and the damage it found is recorded as by
    /// [`Self::open_to_serve`]. A kernel may run beside it, so the whole check reads one
    /// commit. `migrate` as for [`Self::open_with`].
    pub fn open_beside_damage(
        dir: &Path,
        faults: Arc<dyn FaultInjector>,
        migrate: bool,
    ) -> Result<Self, OpenError> {
        Self::unchecked(dir, faults, migrate)?.checked(Self::check_to_serve)
    }

    /// As [`Self::open_beside_damage`], for the rotation of an operator: it also takes a ledger
    /// that a kernel refuses only with [`OpenError::NobodysPassphrase`], because the rotation
    /// is the way out of that (SPEC §12.4).
    pub fn open_to_rotate(
        dir: &Path,
        faults: Arc<dyn FaultInjector>,
        migrate: bool,
    ) -> Result<Self, OpenError> {
        Self::unchecked(dir, faults, migrate)?.checked(Self::check_to_rotate)
    }

    /// As [`Self::open_beside_damage`], for a revocation, which must work wherever it can:
    /// a kernel that runs may still serve a ledger that none would start with. No broken
    /// value stops it, only a broken file or another schema (SPEC §15.4).
    pub fn open_to_revoke(
        dir: &Path,
        faults: Arc<dyn FaultInjector>,
        migrate: bool,
    ) -> Result<Self, OpenError> {
        Self::unchecked(dir, faults, migrate)?.checked(|s| s.check_to_revoke())
    }

    /// Runs `check` on one commit.
    fn checked(
        mut self,
        check: impl FnOnce(&mut Self) -> Result<(), OpenError>,
    ) -> Result<Self, OpenError> {
        let run = |sql, store: &Self| {
            let done = store.conn.execute_batch(sql);
            done.map_err(|e| OpenError::from(sql_err(&e)))
        };
        run("BEGIN", &self)?;
        self.reads.keep(true);
        check(&mut self)?;
        run("COMMIT", &self)?;
        self.reads.keep(false);
        Ok(self)
    }

    /// Opens the ledger, or makes a new one, without a look at its rows. Nothing is written
    /// before the file is known to be one that this kernel goes on with (SPEC §15.13).
    fn unchecked(
        dir: &Path,
        faults: Arc<dyn FaultInjector>,
        migrate: bool,
    ) -> Result<Self, OpenError> {
        check_directory(dir)?;
        let path = dir.join(DB_FILE);
        check_files(&path)?;
        if std::fs::symlink_metadata(&path).is_ok() {
            let c = opening::untouched(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            match opening::look_at_one_commit(&c) {
                // A kernel died while it made this file. SQLite takes that write back on the
                // connection below, and the look there decides.
                Ok(_) | Err(OpenError::Unfinished) => {}
                Err(e) => return Err(e),
            }
        }
        faults
            .check(points::OPEN_AFTER_LOOK)
            .map_err(|_| OpenError::Unavailable)?;
        create_owner_only(&path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let conn = opening::untouched(&path, flags)?;
        // The file can have been exchanged since. This connection keeps the one it looks at.
        let found = opening::look_at_one_commit(&conn)?;
        let mut store = Self::over(conn, faults, path);
        store.configure()?;
        store.migrate(found, migrate)?;
        store
            .conn
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)
            .map_err(|e| OpenError::from(sql_err(&e)))?;
        Ok(store)
    }

    fn over(conn: Connection, faults: Arc<dyn FaultInjector>, path: PathBuf) -> Self {
        Self {
            conn,
            faults,
            path,
            reads: one_commit::Reads::default(),
            rows_counter: std::sync::atomic::AtomicU64::new(0),
            held: false,
            fence: None,
            actor: Actor::LocalCli,
            kernel_acts: false,
            relied: Vec::new(),
            fence_tripped: false,
            damage: Default::default(),
            details: Default::default(),
            left_out: "[]".to_owned(),
            lookups: Lookups::Indexed,
            reader: None,
            start_notes: Vec::new(),
            written: written::Notes::default(),
            outdated: logged::Outdated::default(),
            #[cfg(feature = "test-fixtures")]
            seeded: BTreeSet::new(),
        }
    }

    /// Opens an existing ledger so that its bytes cannot change (SPEC §12.5, "What
    /// stays unchanged"): no creation, no migration, no checkpoint, and every write of
    /// this store fails. It may run beside a `serve`.
    ///
    /// One read transaction starts here and lasts as long as the store: every read, from
    /// the schema version on, sees the same commit, whatever other processes write.
    ///
    /// After a crash the newest commits are only in the `-wal` file, and this reads
    /// them. (`immutable=1` would skip that file and read old values.) SQLite writes
    /// only the index, `-shm`, and creates an empty `-wal` when there is none. Both get
    /// the ledger's mode, so a file that its owner cannot write is refused: it would
    /// leave a `-wal` that no later kernel can write either.
    pub fn open_read_only(dir: &Path, faults: Arc<dyn FaultInjector>) -> Result<Self, OpenError> {
        let mut store = Self::read_only(dir, faults)?;
        store.check_to_command()?;
        Ok(store)
    }

    /// As [`Self::open_read_only`], for a command that shows one record: a broken value
    /// elsewhere does not stop it (SPEC §15.11). It takes the ledgers of
    /// [`Self::open_to_rotate`], because it asks nobody for a passphrase.
    pub fn open_to_show(dir: &Path, faults: Arc<dyn FaultInjector>) -> Result<Self, OpenError> {
        let mut store = Self::read_only(dir, faults)?;
        store.check_to_rotate()?;
        Ok(store)
    }

    /// As [`Self::open_read_only`], for a command that shows rows one by one and says what is
    /// damaged of each: it asks nothing of any row, so it reads a ledger that no kernel would
    /// serve. Only the schema has to be known.
    pub fn open_to_look(dir: &Path, faults: Arc<dyn FaultInjector>) -> Result<Self, OpenError> {
        Self::read_only(dir, faults)
    }

    /// The read-only connection, without a look at the rows.
    fn read_only(dir: &Path, faults: Arc<dyn FaultInjector>) -> Result<Self, OpenError> {
        check_directory(dir)?;
        let path = dir.join(DB_FILE);
        // A missing ledger first: it says more than a leftover file beside it.
        check_writable(&path)?;
        check_files(&path)?;
        let conn = opening::untouched(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let store = Self::over(conn, faults, path);
        store
            .conn
            .execute_batch("PRAGMA query_only=ON; BEGIN")
            .map_err(|e| OpenError::from(sql_err(&e)))?;
        store.reads.keep(true);
        match opening::look(&store.conn)? {
            // An empty file: a kernel stopped before it wrote the first schema.
            Found::New => return Err(OpenError::Missing),
            Found::Ledger(v) if v < schema::VERSION => return Err(OpenError::NeedsMigration(v)),
            Found::Ledger(_) => {}
        }
        Ok(store)
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory the store was opened in.
    pub fn dir(&self) -> Option<&Path> {
        self.path.parent()
    }

    /// Sets how long a write on this connection waits for another connection's
    /// write lock (the kernel keeps 5 s). Test fixtures only: with 0 a write that
    /// meets a held lock fails at once, so a test can show the lock without sleeps.
    #[doc(hidden)]
    pub fn set_busy_timeout_ms(&self, ms: u64) -> Result<(), StoreError> {
        self.conn
            .busy_timeout(std::time::Duration::from_millis(ms))
            .map_err(|e| sql_err(&e))
    }

    /// The fault injector, for reopening the same store.
    pub fn faults(&self) -> Arc<dyn FaultInjector> {
        self.faults.clone()
    }

    fn configure(&self) -> Result<(), OpenError> {
        let c = &self.conn;
        let mode: String = c
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(|e| OpenError::from(sql_err(&e)))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(OpenError::Unavailable);
        }
        let pragmas = [
            "PRAGMA synchronous=FULL",
            "PRAGMA foreign_keys=ON",
            #[cfg(target_os = "macos")]
            "PRAGMA fullfsync=ON",
            #[cfg(target_os = "macos")]
            "PRAGMA checkpoint_fullfsync=ON",
        ];
        for p in pragmas {
            c.execute_batch(p)
                .map_err(|e| OpenError::from(sql_err(&e)))?;
        }
        Ok(())
    }

    /// Brings the ledger to the version of this kernel, one step in one transaction.
    fn migrate(&mut self, found: Found, allowed: bool) -> Result<(), OpenError> {
        let version = match found {
            // A fresh file is initialised by whoever creates it.
            Found::New => 0,
            Found::Ledger(schema::VERSION) => return Ok(()),
            Found::Ledger(v) if !allowed => return Err(OpenError::NeedsMigration(v)),
            Found::Ledger(v) => {
                // No upgrade beside damage: a step rewrites tables, and what it makes of a
                // broken value nobody could tell from a sound one.
                self.integrity().map_err(|e| match e {
                    OpenError::Corrupt => OpenError::DamagedUpgrade(v),
                    e => e,
                })?;
                v
            }
        };
        for (next, sql) in schema::steps_after(version) {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Exclusive)
                .map_err(|e| OpenError::from(sql_err(&e)))?;
            // Another process can have made the tables of a new file since the look. Their
            // version is not looked at, because there is only one so far. With a second one this
            // place has to: an older binary can have made them.
            if found == Found::New && next == schema::FIRST && opening::look(&tx)? != found {
                return Ok(());
            }
            for part in sql {
                tx.execute_batch(part).map_err(|e| match sql_err(&e) {
                    // A broken value that the check of the older schema allows.
                    StoreError::Corrupt(_) | StoreError::Conflict => {
                        OpenError::DamagedUpgrade(version)
                    }
                    e => OpenError::from(e),
                })?;
            }
            tx.execute_batch(&format!("PRAGMA user_version={next}"))
                .map_err(|e| OpenError::from(sql_err(&e)))?;
            tx.commit().map_err(|e| OpenError::from(sql_err(&e)))?;
        }
        Ok(())
    }

    /// `PRAGMA quick_check`: anything but `ok` is corruption.
    fn integrity(&self) -> Result<(), OpenError> {
        let result: String = self
            .conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| OpenError::from(sql_err(&e)))?;
        if result == "ok" {
            Ok(())
        } else {
            Err(OpenError::Corrupt)
        }
    }

    /// Settings as observed from SQLite, for verification evidence.
    pub fn pragmas(&self) -> Result<Vec<(String, String)>, StoreError> {
        let mut out = Vec::new();
        for name in [
            "journal_mode",
            "synchronous",
            "foreign_keys",
            "user_version",
        ] {
            let v: String = self
                .conn
                .query_row(&format!("PRAGMA {name}"), [], |r| {
                    r.get::<_, rusqlite::types::Value>(0)
                        .map(|v| format!("{v:?}"))
                })
                .map_err(|e| sql_err(&e))?;
            out.push((name.to_owned(), v));
        }
        Ok(out)
    }

    /// A checkpoint of the WAL into the database file (maintenance).
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .map_err(|e| sql_err(&e))
    }

    fn check_integrity_point(&self) -> Result<(), StoreError> {
        self.faults
            .check(points::INTEGRITY)
            .map_err(|_| self.ledger_refused())
    }

    /// The whole ledger is refused, whatever was asked for.
    fn ledger_refused(&self) -> StoreError {
        self.damage.borrow_mut().insert(Damage {
            whose: Whose::All,
            kind: "ledger",
        });
        corrupt()
    }

    /// Every read of the store, from one commit (`one_commit.rs`). `of` says whose the damage is
    /// that `f` may meet.
    fn read<T: Default>(
        &self,
        of: Of<'_>,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.check_integrity_point()?;
        self.faults.check(points::READ)?;
        if self.held
            && let Err(fault) = self.faults.check(points::HELD_READ)
        {
            let _ = self.conn.execute_batch("ROLLBACK");
            return Err(fault.into());
        }
        self.look(|c| self.recorded(of, f(c)))?
    }

    /// The principal that `find` finds; an unreadable grant of it is noted as damage
    /// that names no Swarm.
    fn principal_found(
        &self,
        find: impl FnOnce(&Connection) -> Result<Option<FoundPrincipal>, StoreError>,
    ) -> Result<Option<PrincipalRecord>, StoreError> {
        Ok(self
            .read(Of::Nobody("principal"), find)?
            .map(|found| self.principal_record(found)))
    }

    /// The node that this ledger belongs to, for a reader that writes nothing: `None` when no
    /// kernel has written one, or it cannot be read.
    pub fn stored_node(&self) -> Result<Option<NodeId>, StoreError> {
        self.read(Of::Nobody("meta"), |c| {
            let sql = "SELECT value FROM meta WHERE key = 'node_id'";
            let node = c
                .query_row(sql, [], |r| Ok(r.get::<_, String>(0).ok()))
                .optional()
                .map_err(|e| sql_err(&e))?;
            Ok(node.flatten().and_then(|n| n.parse().ok()))
        })
    }

    /// Every row of `principals`, in the order of their creation, also the damaged ones.
    /// Only a failed read is an error.
    fn principal_rows(&self) -> Result<Vec<PrincipalFound>, StoreError> {
        self.read(Of::Nobody("principal"), |c| {
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {PRINCIPAL_COLUMNS} FROM principals ORDER BY rowid"
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([], |r| {
                    let id: Option<String> = r.get(0).ok();
                    let operator: Option<String> = r.get(1).ok().flatten();
                    Ok((id, operator, principal_row(r)))
                })
                .map_err(|e| sql_err(&e))?;
            let mut out = Vec::new();
            for row in rows {
                let (id, operator, row) = row.map_err(|e| sql_err(&e))?;
                let found = match row
                    .map_err(|e| sql_err(&e))
                    .and_then(|r| principal_from(c, r))
                {
                    Err(e) if !matches!(e, StoreError::Corrupt(_)) => return Err(e),
                    found => found,
                };
                out.push(PrincipalFound {
                    id: id.and_then(|t| parse_principal(&t).ok()),
                    operator: operator.and_then(|t| t.parse().ok()),
                    found,
                });
            }
            Ok(out)
        })
    }

    fn principal_record(&self, found: FoundPrincipal) -> PrincipalRecord {
        if found.unreadable_grant {
            self.damaged(None, "grant");
        }
        found.record
    }

    /// Runs `f` in one `BEGIN IMMEDIATE` transaction. `point` fires before it begins
    /// and `commit` right before `COMMIT`; any error rolls everything back. While
    /// writes are held, `f` runs in a savepoint of the held transaction instead. `of`
    /// says whose the damage is that `f` may meet.
    fn write<T>(
        &mut self,
        point: &'static str,
        commit: &'static str,
        of: Of<'_>,
        f: impl FnOnce(&Tx<'_>, &dyn FaultInjector) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.check_integrity_point()?;
        let mut fenced = false;
        let out = self.write_unrecorded(point, commit, &mut fenced, f);
        if out.is_ok() {
            self.note_written(written::by(point, &of));
        }
        // The caller itself, not what it writes.
        let of = if fenced {
            of
        } else {
            Of::Nobody("principal or credential")
        };
        self.recorded_write(of, out)
    }

    /// [`Self::write`] without the record of damage. `fenced` is set once the caller may
    /// write.
    fn write_unrecorded<T>(
        &mut self,
        point: &'static str,
        commit: &'static str,
        fenced: &mut bool,
        f: impl FnOnce(&Tx<'_>, &dyn FaultInjector) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.faults.check(point)?;
        let faults = self.faults.clone();
        let fence = self.fence;
        let actor = match fence {
            _ if self.kernel_acts => Actor::Kernel,
            Some(f) => Actor::Principal(f.principal),
            None => self.actor,
        };
        let relied = self.relied.clone();
        self.still_held()?;
        if self.held {
            // Inside the held transaction: a savepoint, so a failed write leaves the
            // rest of it as it was; the held transaction commits it.
            let conn = &self.conn;
            let mut tripped = false;
            let out = self.within_held(|| {
                check_fence(conn, fence.as_ref(), &relied)
                    .inspect_err(|e| tripped = *e == StoreError::Revoked)?;
                *fenced = true;
                let out = f(&Tx { conn, actor }, faults.as_ref())?;
                faults.check(commit)?;
                Ok(out)
            });
            self.fence_tripped |= tripped;
            return out;
        }
        self.end_reads()?;
        let begun = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate);
        let tx = match begun {
            Ok(tx) => tx,
            Err(e) => return Err(self.not_begun(&e)),
        };
        // The fence is read under the write lock, so a revocation or rotation that
        // committed while this write waited for the lock is seen here.
        if let Err(e) = check_fence(&tx, fence.as_ref(), &relied) {
            self.fence_tripped |= e == StoreError::Revoked;
            return Err(e);
        }
        *fenced = true;
        let out = f(&Tx { conn: &tx, actor }, faults.as_ref())?;
        faults.check(commit)?;
        tx.commit().map_err(|e| sql_err(&e))?;
        Ok(out)
    }
}

/// [`swarm_kernel_core::traits::WriteFence`] inside a write transaction: the
/// principal's stored row, read again under the write lock, then the sessions the
/// request's authorization relied on.
fn check_fence(
    tx: &Connection,
    fence: Option<&swarm_kernel_core::traits::WriteFence>,
    relied: &[swarm_kernel_core::traits::ReliedSession],
) -> Result<(), StoreError> {
    check_principal(tx, fence)?;
    for s in relied {
        if !credential::session_in_force_in(tx, &s.swarm, &s.session_id, s.epoch)? {
            return Err(StoreError::NotLive);
        }
    }
    Ok(())
}

fn check_principal(
    tx: &Connection,
    fence: Option<&swarm_kernel_core::traits::WriteFence>,
) -> Result<(), StoreError> {
    let Some(fence) = fence else {
        return Ok(());
    };
    // A session credential has no `principals` row: it is live while its own row,
    // its session and its issuer are (SPEC §15.3).
    if let PrincipalRef::Session(id) = &fence.principal {
        return if credential::credential_usable_in(tx, id)? {
            Ok(())
        } else {
            Err(StoreError::Revoked)
        };
    }
    let row: Option<i64> = tx
        .query_row(
            "SELECT epoch FROM principals WHERE principal_id = ?1",
            [principal(&fence.principal)],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let stored = match row {
        Some(epoch) => {
            let live = principal_live_in(tx, &fence.principal)? == Some(true);
            Some((!live, uint(epoch)?))
        }
        None => None,
    };
    if fence.admits(stored) {
        Ok(())
    } else {
        Err(StoreError::Revoked)
    }
}

// ---------------------------------------------------------------- helpers

fn counter_next(tx: &Connection, name: &str) -> Result<u64, StoreError> {
    // The counters are made with the tables: a missing one is damage.
    let current: Option<i64> = tx
        .query_row("SELECT value FROM counters WHERE name = ?1", [name], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| sql_err(&e))?;
    let next = uint(current.ok_or_else(corrupt)?)?
        .checked_add(1)
        .ok_or(StoreError::Exhausted)?;
    tx.execute(
        "UPDATE counters SET value = ?2 WHERE name = ?1",
        params![name, int(next)?],
    )
    .map_err(|e| sql_err(&e))?;
    Ok(next)
}

/// The open transaction of a write, and who writes. An audit event is written through it
/// only, so none is without its actor.
struct Tx<'a> {
    conn: &'a Connection,
    actor: Actor,
}

impl std::ops::Deref for Tx<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn
    }
}

/// Context of an audit row: the transaction's wall time (kernel clock), its swarm and
/// its delivery.
#[derive(Clone, Copy)]
struct AuditCtx<'a> {
    at: WallMs,
    swarm: Option<&'a SwarmId>,
    delivery: Option<&'a DeliveryId>,
}

fn push_audit(tx: &Tx<'_>, ctx: AuditCtx<'_>, audit: &AuditEvent) -> Result<(), StoreError> {
    push_audit_of(tx, tx.actor.of(audit.kind), ctx, audit)
}

fn push_audit_of(
    tx: &Tx<'_>,
    actor: Actor,
    ctx: AuditCtx<'_>,
    audit: &AuditEvent,
) -> Result<(), StoreError> {
    let mut insert = tx.prepare(PUSH_AUDIT).map_err(|e| sql_err(&e))?;
    push_audit_with(&mut insert, actor, ctx, audit)
}

const PUSH_AUDIT: &str = "INSERT INTO audit (at, swarm, delivery_id, kind, detail, actor)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)";

/// `insert` is [`PUSH_AUDIT`], so that a write of many rows prepares it once.
fn push_audit_with(
    insert: &mut rusqlite::Statement<'_>,
    actor: Actor,
    ctx: AuditCtx<'_>,
    audit: &AuditEvent,
) -> Result<(), StoreError> {
    insert
        .execute(params![
            int(ctx.at.0)?,
            ctx.swarm.map(ToString::to_string),
            ctx.delivery.map(ToString::to_string),
            audit.kind,
            audit.detail,
            actor.to_string()
        ])
        .map_err(|e| sql_err(&e))
        .map(drop)
}

/// The stored word of an operation that no approval or passphrase was asked for.
const UNGATED: &str = "none";

/// Records an operation that is evaluated afresh on every call (`driver.attach`, SPEC
/// §14.2): a repeat with the same params replaces the stored result, so lookup shows
/// the latest commit; different params are a conflict.
pub(crate) fn upsert_operation(tx: &Connection, op: &OperationRecord) -> Result<(), StoreError> {
    let written = tx
        .execute(
            "INSERT INTO operations (principal, method, operation_id, params_digest, result, at,
                request_digest, auth_method, grant_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT (principal, method, operation_id) DO UPDATE
                SET result = excluded.result, at = excluded.at,
                    request_digest = excluded.request_digest,
                    auth_method = excluded.auth_method, grant_id = excluded.grant_id
                WHERE operations.params_digest = excluded.params_digest",
            params![
                principal(&op.key.principal),
                op.key.method,
                op.key.operation_id.as_str(),
                &op.params_digest[..],
                op.result,
                int(op.at.0)?,
                op.request_digest.as_ref().map_or(&[][..], |d| &d[..]),
                op.auth.map_or(UNGATED, |a| a.method.as_str()),
                (op.auth.and_then(|a| a.grant)).map_or_else(String::new, |g| g.to_string()),
            ],
        )
        .map_err(|e| sql_err(&e))?;
    if written == 1 {
        Ok(())
    } else {
        Err(StoreError::Conflict)
    }
}

fn record_operation(tx: &Connection, op: &OperationRecord) -> Result<(), StoreError> {
    let inserted = tx
        .execute(
            "INSERT INTO operations (principal, method, operation_id, params_digest, result, at,
                request_digest, auth_method, grant_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT DO NOTHING",
            params![
                principal(&op.key.principal),
                op.key.method,
                op.key.operation_id.as_str(),
                &op.params_digest[..],
                op.result,
                int(op.at.0)?,
                op.request_digest.as_ref().map_or(&[][..], |d| &d[..]),
                op.auth.map_or(UNGATED, |a| a.method.as_str()),
                (op.auth.and_then(|a| a.grant)).map_or_else(String::new, |g| g.to_string()),
            ],
        )
        .map_err(|e| sql_err(&e))?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::Conflict)
    }
}

const DELIVERY_COLUMNS: &str = "delivery_id, swarm, node, seq, sender, recipient, state,
    outcome_unknown, lease_epoch, lease_open, holder, holder_idempotent, expires_at,
    admission_order, holder_driver_epoch, held_remaining, hard_end, holder_attach_epoch,
    domain_driver, domain_kind, domain_handle, stranded, lease_session_id, lease_session_epoch,
    in_history, withdrawn, hold, exposed";

fn query_deliveries(
    c: &Connection,
    sql_tail: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<DeliveryRecord>, StoreError> {
    let mut read = c
        .prepare(&deliveries_sql(sql_tail))
        .map_err(|e| sql_err(&e))?;
    read_deliveries(&mut read, args)
}

fn deliveries_sql(sql_tail: &str) -> String {
    format!("SELECT {DELIVERY_COLUMNS}, terminal_at FROM deliveries {sql_tail}")
}

/// `read` is of [`deliveries_sql`].
fn read_deliveries(
    read: &mut rusqlite::Statement<'_>,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<DeliveryRecord>, StoreError> {
    let rows = read
        .query_map(args, |r| Ok(Row::delivery(r)))
        .map_err(|e| sql_err(&e))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| sql_err(&e))??);
    }
    Ok(out)
}

/// The Swarm of a delivery, for [`Of::Row`].
pub(crate) const DELIVERY_SWARM: &str = "SELECT swarm FROM deliveries WHERE delivery_id = ?1";

pub(crate) fn delivery_by_id(
    c: &Connection,
    id: &DeliveryId,
) -> Result<Option<DeliveryRecord>, StoreError> {
    Ok(
        query_deliveries(c, "WHERE delivery_id = ?1", &[&id.to_string()])?
            .into_iter()
            .next(),
    )
}

/// The message of `d`, or `None` when its row is missing.
fn stored_message(c: &Connection, d: DeliveryRecord) -> Result<Option<StoredMessage>, StoreError> {
    let m = d.message_id;
    let row: Option<(i64, Vec<u8>)> = c
        .query_row(
            "SELECT admitted_at, content FROM messages WHERE swarm = ?1 AND node = ?2 AND seq = ?3",
            params![
                m.swarm.to_string(),
                m.origin_node.to_string(),
                int(m.origin_seq.get())?
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let Some((admitted_at, content)) = row else {
        return Ok(None);
    };
    Ok(Some(StoredMessage {
        delivery: d,
        admitted_at: WallMs(uint(admitted_at)?),
        content,
    }))
}

fn insert_delivery(
    tx: &Connection,
    d: &DeliveryRecord,
    terminal_at: Option<WallMs>,
) -> Result<(), StoreError> {
    let m = d.message_id;
    tx.execute(
        &format!(
            "INSERT INTO deliveries ({DELIVERY_COLUMNS}, terminal_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29)"
        ),
        params![
            d.delivery_id.to_string(),
            m.swarm.to_string(),
            m.origin_node.to_string(),
            int(m.origin_seq.get())?,
            d.sender.as_str(),
            d.recipient.as_str(),
            d.status.state.as_str(),
            d.status.outcome_unknown,
            int(d.lease_epoch)?,
            d.lease_open,
            d.lease_holder.map(|h| h.driver.to_string()),
            d.lease_holder.is_some_and(|h| h.idempotent_deliver),
            int(d.expires_at.0)?,
            int(d.admission_order)?,
            d.lease_holder
                .map(|h| h.driver_epoch)
                .map(int)
                .transpose()?,
            d.hold.and_then(|h| h.remaining_ms).map(int).transpose()?,
            d.hold.map(|h| int(h.hard_end.0)).transpose()?,
            d.lease_holder
                .map(|h| h.attach_epoch)
                .map(int)
                .transpose()?,
            d.domain.domain.as_ref().map(|x| x.principal.to_string()),
            d.domain.domain.as_ref().map(|x| x.kind.as_str().to_owned()),
            d.domain
                .domain
                .as_ref()
                .map(|x| x.handle.as_str().to_owned()),
            d.domain.stranded,
            d.domain.session.map(|l| l.session_id.to_string()),
            d.domain.session.map(|l| int(l.epoch)).transpose()?,
            d.in_history,
            d.withdrawn,
            codec::hold_word(d.hold),
            d.exposed,
            terminal_at.map(|t| int(t.0)).transpose()?,
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

// ---------------------------------------------------------------- ledger

impl LedgerStore for SqliteStore {
    fn uncertain_deliveries(
        &self,
        swarm: &SwarmId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(DeliveryRecord, WallMs)>, StoreError> {
        let limit = i64::try_from(limit).map_err(|_| corrupt())?;
        let rows =
            self.read_for(swarm, "delivery", |c| {
                let deliveries = query_deliveries(
                    c,
                    "INDEXED BY deliveries_by_state
                 WHERE swarm = ?1 AND state = 'uncertain' AND admission_order > ?2
                 ORDER BY admission_order LIMIT ?3",
                    &[&swarm.to_string(), &int(after)?, &limit],
                )?;
                let mut times = c.prepare(
                "SELECT admitted_at FROM messages WHERE swarm = ?1 AND node = ?2 AND seq = ?3"
            ).map_err(|e| sql_err(&e))?;
                deliveries
                    .into_iter()
                    .map(|d| {
                        let m = d.message_id;
                        let at: i64 = times
                            .query_row(
                                params![
                                    swarm.to_string(),
                                    m.origin_node.to_string(),
                                    int(m.origin_seq.get())?
                                ],
                                |r| r.get(0),
                            )
                            .optional()
                            .map_err(|e| sql_err(&e))?
                            .ok_or_else(corrupt)?;
                        Ok((d, WallMs(uint(at)?)))
                    })
                    .collect::<Result<Vec<_>, _>>()
            })?;
        self.count_rows(rows.len());
        Ok(rows)
    }
    fn admit(&mut self, a: Admission) -> Result<AdmitOutcome, StoreError> {
        self.write(points::ADMIT, points::ADMIT_COMMIT, Of::Swarm(&a.swarm, "message, session or message counter"), |tx, faults| {
            let key = (a.swarm.to_string(), a.sender.as_str().to_owned(), a.idempotency_key.as_str().to_owned());
            let existing: Option<(Vec<u8>, String, i64, String, i64)> = tx
                .query_row(
                    "SELECT fingerprint, node, seq, delivery_id, admitted_at FROM idempotency
                     WHERE swarm = ?1 AND sender = ?2 AND key = ?3",
                    params![key.0, key.1, key.2],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            if let Some((fp, node, seq, dlv, at)) = existing
                && WallMs(uint(at)?) >= a.remember_since
            {
                if fp != a.fingerprint.0 {
                    return Ok(AdmitOutcome::FingerprintConflict);
                }
                return Ok(AdmitOutcome::Duplicate {
                    message_id: MessageId {
                        swarm: a.swarm,
                        origin_node: parse(&node)?,
                        origin_seq: Seq::new(uint(seq)?).map_err(|_| StoreError::corrupt())?,
                    },
                    delivery_id: parse(&dlv)?,
                });
            }
            if !within_limits(tx, &a)? {
                return Ok(AdmitOutcome::QueueFull);
            }
            let swarm = a.swarm.to_string();
            let node = a.origin_node.to_string();
            let last: Option<i64> = tx
                .query_row(
                    "SELECT last FROM seqs WHERE swarm = ?1 AND node = ?2",
                    params![swarm, node],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            let seq = match last {
                None => Seq::FIRST,
                Some(l) => Seq::new(uint(l)?)
                    .map_err(|_| StoreError::corrupt())?
                    .next()
                    .ok_or(StoreError::Exhausted)?,
            };
            tx.execute(
                "INSERT INTO seqs (swarm, node, last) VALUES (?1, ?2, ?3)
                 ON CONFLICT (swarm, node) DO UPDATE SET last = excluded.last",
                params![swarm, node, int(seq.get())?],
            )
            .map_err(|e| sql_err(&e))?;
            faults.check(points::ADMIT_AFTER_SEQ)?;
            let message_id = MessageId {
                swarm: a.swarm,
                origin_node: a.origin_node,
                origin_seq: seq,
            };
            tx.execute(
                "INSERT INTO messages (swarm, node, seq, delivery_id, admitted_at, content)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    swarm,
                    node,
                    int(seq.get())?,
                    a.delivery_id.to_string(),
                    int(a.admitted_at.0)?,
                    a.content
                ],
            )
            .map_err(|e| sql_err(&e))?;
            faults.check(points::ADMIT_AFTER_MESSAGE)?;
            let order = counter_next(tx, "admission_order")?;
            // `queued` from the start, in the transaction that admits it (SPEC §7.1).
            let record = DeliveryRecord {
                delivery_id: a.delivery_id,
                message_id,
                sender: a.sender.clone(),
                recipient: a.recipient.clone(),
                status: DeliveryStatus::new(DeliveryState::Queued, false),
                in_history: false,
                exposed: false,
                lease_epoch: 0,
                lease_open: false,
                lease_holder: None,
                admission_order: order,
                expires_at: a.expires_at,
                hold: a.hold,
                domain: DeliveryDomain::default(),
                withdrawn: false,
            };
            insert_delivery(tx, &record, None)?;
            faults.check(points::ADMIT_AFTER_DELIVERY)?;
            tx.execute(
                "INSERT INTO idempotency (swarm, sender, key, fingerprint, node, seq, delivery_id, admitted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (swarm, sender, key) DO UPDATE SET fingerprint = excluded.fingerprint,
                   node = excluded.node, seq = excluded.seq, delivery_id = excluded.delivery_id,
                   admitted_at = excluded.admitted_at",
                params![
                    key.0,
                    key.1,
                    key.2,
                    &a.fingerprint.0[..],
                    node,
                    int(seq.get())?,
                    a.delivery_id.to_string(),
                    int(a.admitted_at.0)?
                ],
            )
            .map_err(|e| sql_err(&e))?;
            push_audit(
                tx,
                AuditCtx {
                    at: a.admitted_at,
                    swarm: Some(&a.swarm),
                    delivery: Some(&a.delivery_id),
                },
                &AuditEvent {
                    kind: "message.admitted",
                    detail: a.audit_detail(&message_id),
                },
            )?;
            faults.check(points::ADMIT_AFTER_AUDIT)?;
            Ok(AdmitOutcome::Admitted {
                message_id,
                delivery_id: a.delivery_id,
            })
        })
    }

    fn last_seq(&self, swarm: &SwarmId, node: &NodeId) -> Result<Option<Seq>, StoreError> {
        self.read(Of::Swarm(swarm, "message counter"), |c| {
            let last: Option<i64> = c
                .query_row(
                    "SELECT last FROM seqs WHERE swarm = ?1 AND node = ?2",
                    params![swarm.to_string(), node.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            last.map(|l| Seq::new(uint(l)?).map_err(|_| StoreError::corrupt()))
                .transpose()
        })
    }

    fn prune(
        &mut self,
        terminal_before: WallMs,
        admitted_before: WallMs,
        max: u64,
        at: WallMs,
    ) -> Result<PruneReport, StoreError> {
        let left_out = self.left_out.clone();
        let mut damaged = BTreeSet::new();
        let report = self.write(
            points::PRUNE,
            points::PRUNE_COMMIT,
            Of::All("message"),
            |tx, _| {
                // Read before anything is deleted, so a Swarm with a damaged row keeps all.
                let mut doomed: Vec<Doomed> = Vec::new();
                damaged = {
                    let mut stmt = tx
                        .prepare(&format!(
                            "SELECT {DELIVERY_COLUMNS}, terminal_at, message_at
                             FROM (SELECT d.*, m.admitted_at AS message_at
                                 FROM deliveries d JOIN messages m
                                     ON m.swarm = d.swarm AND m.node = d.node AND m.seq = d.seq
                                 WHERE d.terminal_at IS NOT NULL AND d.terminal_at < ?1
                                     AND m.admitted_at < ?2 AND {})
                             ORDER BY terminal_at, admission_order",
                            served!("d.swarm", "?3")
                        ))
                        .map_err(|e| sql_err(&e))?;
                    let rows = stmt
                        .query_map(
                            params![int(terminal_before.0)?, int(admitted_before.0)?, left_out],
                            |r| Ok((r.get(1).ok(), doomed_row(r))),
                        )
                        .map_err(|e| sql_err(&e))?;
                    let max = usize::try_from(max).unwrap_or(usize::MAX);
                    damage::split(rows, max, &mut doomed)?
                };
                doomed.retain(|d| !damaged.contains(&Some(d.swarm)));
                let mut ranges: BTreeMap<(SwarmId, NodeId), (Seq, Seq)> = BTreeMap::new();
                for d in &doomed {
                    tx.execute(
                        "DELETE FROM deliveries WHERE delivery_id = ?1",
                        [&d.delivery],
                    )
                    .map_err(|e| sql_err(&e))?;
                    tx.execute(
                        "DELETE FROM messages WHERE swarm = ?1 AND node = ?2 AND seq = ?3",
                        params![d.swarm.to_string(), d.node.to_string(), int(d.seq.get())?],
                    )
                    .map_err(|e| sql_err(&e))?;
                    tx.execute(
                        "DELETE FROM idempotency WHERE delivery_id = ?1",
                        [&d.delivery],
                    )
                    .map_err(|e| sql_err(&e))?;
                    let r = ranges.entry((d.swarm, d.node)).or_insert((d.seq, d.seq));
                    r.0 = r.0.min(d.seq);
                    r.1 = r.1.max(d.seq);
                }
                let report = PruneReport {
                    messages: u64::try_from(doomed.len()).map_err(|_| StoreError::Exhausted)?,
                    ranges: ranges
                        .into_iter()
                        .map(|((s, n), (lo, hi))| (s, n, lo, hi))
                        .collect(),
                };
                // A pass that removed nothing writes no event (SPEC §8, b7513bd).
                if report.messages > 0 {
                    push_audit(
                        tx,
                        AuditCtx {
                            at,
                            swarm: None,
                            delivery: None,
                        },
                        &AuditEvent {
                            kind: "retention.pruned",
                            detail: prune_detail(&report),
                        },
                    )?;
                }
                Ok(report)
            },
        )?;
        for swarm in damaged {
            self.damaged(swarm, "delivery");
        }
        Ok(report)
    }
}

/// A message the retention pass removes.
struct Doomed {
    delivery: String,
    swarm: SwarmId,
    node: NodeId,
    seq: Seq,
}

/// A row with a retention time whose delivery is not terminal contradicts itself: a
/// message that was never settled must not go. Nothing else reads a settled delivery all the
/// time, so this reads the whole of it: damage that goes with its row could never be found.
fn doomed_row(r: &rusqlite::Row<'_>) -> Result<Doomed, StoreError> {
    let d = Row::delivery(r)?;
    r.get::<_, i64>("message_at")
        .map_err(|e| sql_err(&e))
        .and_then(uint)?;
    if !d.status.state.is_terminal() {
        return Err(corrupt());
    }
    Ok(Doomed {
        delivery: d.delivery_id.to_string(),
        swarm: d.message_id.swarm,
        node: d.message_id.origin_node,
        seq: d.message_id.origin_seq,
    })
}

/// The audit detail of a retention pass: counts and ranges, never content.
pub fn prune_detail(report: &PruneReport) -> String {
    let ranges: Vec<String> = report
        .ranges
        .iter()
        .map(|(s, n, lo, hi)| format!("{s}/{n}:{}-{}", lo.get(), hi.get()))
        .collect();
    format!("{} messages; {}", report.messages, ranges.join(", "))
}

fn within_limits(tx: &Connection, a: &Admission) -> Result<bool, StoreError> {
    let count = |sql: &str, args: &[&dyn rusqlite::ToSql]| -> Result<u64, StoreError> {
        let n: i64 = tx
            .query_row(sql, args, |r| r.get(0))
            .map_err(|e| sql_err(&e))?;
        uint(n)
    };
    let swarm = a.swarm.to_string();
    let checks = [
        (count(open::OF_KERNEL, &[])?, a.limits.per_kernel),
        (count(open::OF_SWARM, &[&swarm])?, a.limits.per_swarm),
        (
            count(open::OF_SENDER, &[&swarm, &a.sender.as_str()])?,
            a.limits.per_sender,
        ),
        (
            count(open::OF_RECIPIENT, &[&swarm, &a.recipient.as_str()])?,
            a.limits.per_recipient,
        ),
    ];
    Ok(checks.iter().all(|(n, cap)| *n < u64::from(*cap)))
}

impl MessageStore for SqliteStore {
    fn admissions_at_start(&self, each: &mut dyn FnMut(AdmittedOnce)) -> Result<(), StoreError> {
        self.open_admissions(each)
    }

    fn admitted_at(&self, id: &MessageId) -> Result<Option<WallMs>, StoreError> {
        self.read_for(&id.swarm, "message", |c| {
            c.query_row(
                "SELECT admitted_at FROM messages WHERE swarm = ?1 AND node = ?2 AND seq = ?3",
                params![
                    id.swarm.to_string(),
                    id.origin_node.to_string(),
                    int(id.origin_seq.get())?
                ],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| sql_err(&e))?
            .map(|at| uint(at).map(WallMs))
            .transpose()
        })
    }

    fn message(&self, id: &MessageId) -> Result<Option<StoredMessage>, StoreError> {
        self.read_for(&id.swarm, "message", |c| {
            let d = query_deliveries(
                c,
                "WHERE swarm = ?1 AND node = ?2 AND seq = ?3",
                &[
                    &id.swarm.to_string(),
                    &id.origin_node.to_string(),
                    &int(id.origin_seq.get())?,
                ],
            )?
            .into_iter()
            .next();
            d.map(|d| stored_message(c, d)?.ok_or_else(missing))
                .transpose()
        })
    }

    fn messages_after(
        &self,
        swarm: &SwarmId,
        after: Option<&MessageId>,
        max: usize,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        self.read_for(swarm, "message", |c| {
            let (node, seq) = match after {
                Some(a) => (a.origin_node.to_string(), int(a.origin_seq.get())?),
                None => (String::new(), 0),
            };
            let ds = query_deliveries(c, open::PAGE, &[&swarm.to_string(), &node, &seq, &max])?;
            ds.into_iter()
                .map(|d| stored_message(c, d)?.ok_or_else(missing))
                .collect()
        })
    }
}

// ---------------------------------------------------------------- outbox

impl OutboxStore for SqliteStore {
    fn delivery(&self, id: &DeliveryId) -> Result<Option<DeliveryRecord>, StoreError> {
        let row = self.read_by_id("delivery", DELIVERY_SWARM, &id.to_string(), |c| {
            delivery_by_id(c, id)
        })?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn stranded_with_its_sender(&self, id: &DeliveryId) -> Result<bool, StoreError> {
        self.read(Of::Nobody("audit"), |c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM audit INDEXED BY audit_by_delivery
                     WHERE delivery_id = ?1 AND kind = 'delivery.stranded'
                         AND detail LIKE '% ' || ?2)",
                params![id.to_string(), swarm_kernel_core::delivery::SENDER_ENDED],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))
        })
    }

    fn deliveries_in(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError> {
        let sql = format!(
            "SELECT {DELIVERY_COLUMNS}, terminal_at FROM deliveries {}
             WHERE swarm = ?1 ORDER BY admission_order",
            self.by()
        );
        let row = |r: &rusqlite::Row<'_>| Ok(Row::delivery(r));
        let all = self.list_of(swarm, "delivery", &sql, &[&swarm.to_string()], row)?;
        Ok(all
            .into_iter()
            .filter(|d| states.contains(&d.status.state))
            .collect())
    }

    fn deliveries_open(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError> {
        debug_assert!(!states.iter().any(|s| s.is_terminal()), "not read here");
        let sql = open::of_swarm(self.by());
        let row = |r: &rusqlite::Row<'_>| Ok(Row::delivery(r));
        let all = self.list_of(swarm, "delivery", &sql, &[&swarm.to_string()], row)?;
        Ok(all
            .into_iter()
            .filter(|d| states.contains(&d.status.state))
            .collect())
    }

    fn deliveries_due(&self, now: WallMs) -> Result<Vec<DeliveryRecord>, StoreError> {
        self.read(Of::All("delivery"), |c| {
            let mut stmt = c.prepare(&open::due()).map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![int(now.0)?, self.left_out], |r| {
                    Ok((r.get(1).ok(), Row::delivery(r)))
                })
                .map_err(|e| sql_err(&e))?;
            self.readable("delivery", rows, usize::MAX)
        })
    }

    fn lane_order(
        &self,
        swarm: &SwarmId,
        recipient: &MemberId,
    ) -> Result<BTreeMap<MemberId, u64>, StoreError> {
        self.read_for(swarm, "lane", |c| {
            let mut stmt = c
                .prepare("SELECT sender, position FROM lanes WHERE swarm = ?1 AND recipient = ?2")
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![swarm.to_string(), recipient.as_str()], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(|e| sql_err(&e))?;
            let mut out = BTreeMap::new();
            for row in rows {
                let (sender, pos) = row.map_err(|e| sql_err(&e))?;
                out.insert(parse(&sender)?, uint(pos)?);
            }
            Ok(out)
        })
    }

    fn apply(
        &mut self,
        writes: &[TransitionWrite],
        availability: &[AvailabilityWrite],
        operation: Option<OperationRecord>,
    ) -> Result<(), StoreError> {
        self.write(
            points::APPLY,
            points::APPLY_COMMIT,
            Of::Deliveries(writes.iter().map(|w| w.delivery_id).collect()),
            |tx, faults| {
                apply_transitions(tx, faults, writes)?;
                availability::write_in(tx, availability)?;
                if let Some(op) = &operation {
                    record_operation(tx, op)?;
                }
                Ok(())
            },
        )
    }

    fn inbox(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        after: Option<&MessageId>,
        max: usize,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        self.read_for(swarm, "message", |c| {
            let start = match after {
                None => 0,
                Some(a) => c
                    .query_row(
                        "SELECT admission_order FROM deliveries
                         WHERE swarm = ?1 AND node = ?2 AND seq <= ?3 ORDER BY seq DESC LIMIT 1",
                        params![
                            swarm.to_string(),
                            a.origin_node.to_string(),
                            int(a.origin_seq.get())?
                        ],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| sql_err(&e))?
                    .unwrap_or(0),
            };
            // The states of the index `deliveries_inbox`.
            let found = query_deliveries(
                c,
                "WHERE swarm = ?1 AND recipient = ?2 AND admission_order > ?3
                   AND state IN ('queued', 'dispatching', 'handed_off', 'uncertain')
                 ORDER BY admission_order LIMIT ?4",
                &[&swarm.to_string(), &member.as_str(), &start, &max],
            )?;
            self.count_rows(found.len());
            found
                .into_iter()
                .map(|d| stored_message(c, d)?.ok_or_else(missing))
                .collect()
        })
    }

    fn expose(
        &mut self,
        exposed: &[ExposeWrite],
        settled: &[TransitionWrite],
    ) -> Result<(), StoreError> {
        let exposed_ids = exposed.iter().map(|w| w.delivery_id);
        let ids = exposed_ids
            .chain(settled.iter().map(|w| w.delivery_id))
            .collect();
        self.write(
            points::APPLY,
            points::APPLY_COMMIT,
            Of::Deliveries(ids),
            |tx, faults| {
                for w in exposed {
                    let record = delivery_by_id(tx, &w.delivery_id)?.ok_or(StoreError::Conflict)?;
                    if record.status != w.expected {
                        return Err(StoreError::Conflict);
                    }
                    tx.execute(
                        "UPDATE deliveries SET in_history = 1, exposed = 1 WHERE delivery_id = ?1",
                        [w.delivery_id.to_string()],
                    )
                    .map_err(|e| sql_err(&e))?;
                    faults.check(points::APPLY_AFTER_CAS)?;
                    let ctx = AuditCtx {
                        at: w.at,
                        swarm: Some(&record.message_id.swarm),
                        delivery: Some(&w.delivery_id),
                    };
                    push_audit(tx, ctx, &w.audit)?;
                    faults.check(points::APPLY_AFTER_AUDIT)?;
                }
                apply_transitions(tx, faults, settled)
            },
        )
    }

    fn write_audit(
        &mut self,
        id: &DeliveryId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(
            points::AUDIT,
            points::AUDIT_COMMIT,
            Of::Row("delivery", DELIVERY_SWARM, &id.to_string()),
            |tx, _| {
                let d = delivery_by_id(tx, id)?.ok_or(StoreError::Conflict)?;
                let ctx = AuditCtx {
                    at,
                    swarm: Some(&d.message_id.swarm),
                    delivery: Some(id),
                };
                push_audit(tx, ctx, &audit)
            },
        )
    }
}

// ---------------------------------------------------------------- control

fn swarm_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, String, String, String)> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn swarm_record(row: (String, String, String, String)) -> Result<SwarmRecord, StoreError> {
    Ok(SwarmRecord {
        swarm_id: parse(&row.0)?,
        project_id: parse::<ProjectId>(&row.1)?,
        locator: row.2,
        team_id: parse::<TeamId>(&row.3)?,
    })
}

/// The parts of a stored binding that [`binding_reads`] looks at, NULL when it is no JSON.
macro_rules! binding_parts {
    ($column:literal) => {
        concat!(
            "CASE WHEN json_valid(CAST(",
            $column,
            " AS TEXT))
                THEN json_extract(CAST(",
            $column,
            " AS TEXT), '$.kind') END,
             CASE WHEN json_valid(CAST(",
            $column,
            " AS TEXT))
                THEN json_extract(CAST(",
            $column,
            " AS TEXT), '$.handle') END,
             CASE WHEN json_valid(CAST(",
            $column,
            " AS TEXT))
                THEN (SELECT COUNT(*) FROM json_each(CAST(",
            $column,
            " AS TEXT))) END"
        )
    };
}
pub(crate) use binding_parts;

/// Whether the parts of a stored binding, from the column `first` on, are `{kind, handle}`.
pub(crate) fn binding_reads(r: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<bool> {
    let kind: Option<String> = r.get(first)?;
    let handle: Option<String> = r.get(first.saturating_add(1))?;
    let fields: Option<i64> = r.get(first.saturating_add(2))?;
    Ok(fields == Some(2)
        && kind.is_some_and(|k| BindingKind::parse(&k).is_ok())
        && handle.is_some_and(|h| Handle::parse(&h).is_ok()))
}

/// Ends the open sessions of a revoked `owner` that its planned endings left, because
/// their rows are damaged: whatever else cannot be read, the stored owner is `owner`
/// (SPEC §15.4 "Damaged records", Lead #399). A row that can be read was made after the
/// endings were planned: `Conflict`.
fn end_damaged_sessions(
    tx: &Tx<'_>,
    owner: &SessionOwner,
    at: WallMs,
    revocation: &mut Revocation,
) -> Result<(), StoreError> {
    let (damaged, readable) = live::damaged(tx, To::End, "s.driver = ?1", &[&owner.to_string()])?;
    if readable {
        return Err(StoreError::Conflict);
    }
    for live::DamagedRow { swarm, session } in damaged {
        live::end_damaged(tx, &session, swarm.as_ref(), SessionEndReason::Revoked, at)?;
        let ctx = AuditCtx {
            at,
            swarm: swarm.as_ref(),
            delivery: None,
        };
        push_audit(tx, ctx, &lifecycle_unsettled(1))?;
        match swarm {
            Some(swarm) => revocation.unsettled.push(swarm),
            None => {
                revocation.unsettled_unnamed = revocation.unsettled_unnamed.saturating_add(1);
            }
        }
    }
    Ok(())
}

/// Whether the row of a session that [`ControlStore::damaged_sessions`] returned is still the
/// same and still damaged. What changed since is a `Conflict`.
pub(crate) fn still_damaged_in(
    tx: &Tx<'_>,
    swarm: &SwarmId,
    end: &swarm_kernel_core::lineage::DamagedEnd,
) -> Result<(), StoreError> {
    let (rows, _) = live::damaged(
        tx,
        To::End,
        "s.rowid = ?1 AND s.swarm_id = ?2",
        &[&end.session.row, &swarm.to_string()],
    )?;
    if !matches!(&rows[..], [row] if row.session == end.session) {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

/// Commits one Swarm's part of a revocation. A record that turns out to be damaged
/// only here undoes that part, and the sessions end alone. Whether they did.
fn commit_ending(
    tx: &crate::Tx<'_>,
    faults: &dyn FaultInjector,
    w: &swarm_kernel_core::lineage::LifecycleWrite,
) -> Result<bool, StoreError> {
    if w.sessions_only {
        return lifecycle::end_sessions_in(tx, w).map(|()| true);
    }
    let batch = |sql: &str| tx.execute_batch(sql).map_err(|e| sql_err(&e));
    batch("SAVEPOINT ending")?;
    match lifecycle::commit_in(tx, faults, w) {
        Ok(()) => batch("RELEASE ending").map(|()| false),
        // `Exhausted`: a stored number at its limit, which no kernel reaches.
        Err(StoreError::Corrupt(_) | StoreError::Exhausted) => {
            batch("ROLLBACK TO ending; RELEASE ending")?;
            lifecycle::end_sessions_in(tx, &w.sessions_alone()).map(|()| true)
        }
        // The caller rolls the whole revocation back, this savepoint with it.
        Err(e) => Err(e),
    }
}

/// Whether a principal or a scope cannot be read, so that an operator's orphaned
/// Swarms may be more than the ledger still shows.
fn principals_damaged(tx: &Connection) -> Result<bool, StoreError> {
    let unreadable = |sql: &str, bad: fn(&rusqlite::Row<'_>) -> bool| -> Result<bool, StoreError> {
        let mut stmt = tx.prepare(sql).map_err(|e| sql_err(&e))?;
        let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
        while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
            if bad(r) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let scopes = unreadable("SELECT principal, swarm_id FROM grants NOT INDEXED", |r| {
        stored_principal(r, 0).is_none()
            || !r
                .get::<_, String>(1)
                .is_ok_and(|s| s.parse::<SwarmId>().is_ok())
    })?;
    let principals = unreadable(
        "SELECT principal_id, operator, revoked FROM principals NOT INDEXED",
        |r| {
            stored_principal(r, 0).is_none()
                || !(matches!(r.get(1), Ok(None::<String>)) || stored_principal(r, 1).is_some())
                || !matches!(r.get(2), Ok(0_i64 | 1))
        },
    )?;
    Ok(scopes || principals)
}

/// The drivers and observers that no operator's revocation reaches, because the operator
/// stored for them cannot be read or has no record (Lead #406).
fn principals_left(tx: &Connection, revocation: &mut Revocation) -> Result<(), StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT p.principal_id, p.operator,
               EXISTS (SELECT 1 FROM principals o WHERE o.principal_id = p.operator)
             FROM principals p NOT INDEXED WHERE p.revoked IS NOT 1 ORDER BY p.principal_id",
        )
        .map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        let id = stored_principal(r, 0);
        let under = matches!(stored_principal(r, 1), Some(PrincipalRef::Operator(_)))
            && r.get(2).map_err(|e| sql_err(&e))?;
        let none = matches!(r.get(1), Ok(None::<String>));
        match id {
            // An operator is under nobody.
            Some(PrincipalRef::Operator(_)) => {}
            None if none => {}
            _ if under => {}
            Some(id) if revocation.left.len() < LEFT_PRINCIPALS_LISTED => revocation.left.push(id),
            Some(_) => revocation.left_more = revocation.left_more.saturating_add(1),
            None => revocation.left_unnamed = revocation.left_unnamed.saturating_add(1),
        }
    }
    Ok(())
}

fn stored_principal(r: &rusqlite::Row<'_>, i: usize) -> Option<PrincipalRef> {
    parse_principal(&r.get::<_, String>(i).ok()?).ok()
}

impl ControlStore for SqliteStore {
    fn operation(&self, key: &OperationKey) -> Result<Option<OperationRecord>, StoreError> {
        let row = self.operation_row(key)?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn lost_answers(&self, who: &PrincipalRef, method: &str) -> bool {
        self.outdated.answers(who, method)
    }

    fn swarm(&self, id: &SwarmId) -> Result<Option<SwarmRecord>, StoreError> {
        self.read_for(id, "swarm", |c| {
            c.query_row(
                "SELECT swarm_id, project_id, locator, team_id FROM swarms WHERE swarm_id = ?1",
                [id.to_string()],
                swarm_row,
            )
            .optional()
            .map_err(|e| sql_err(&e))?
            .map(swarm_record)
            .transpose()
        })
    }

    fn swarms(&self) -> Result<Vec<SwarmRecord>, StoreError> {
        self.read(Of::All("swarm"), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT swarm_id, project_id, locator, team_id FROM swarms ORDER BY swarm_id",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([], |r| {
                    let row = swarm_row(r).map_err(|e| sql_err(&e));
                    Ok((r.get(0).ok(), row.and_then(swarm_record)))
                })
                .map_err(|e| sql_err(&e))?;
            self.readable("swarm", rows, usize::MAX)
        })
    }

    fn swarms_with_work(&self) -> Result<BTreeSet<SwarmId>, StoreError> {
        let mut found = BTreeSet::new();
        for (kind, sql) in open::with_work() {
            self.read(Of::All(kind), |c| {
                let mut stmt = c.prepare(sql).map_err(|e| sql_err(&e))?;
                let rows = stmt
                    .query_map([], |r| Ok(r.get::<_, String>(0).ok()))
                    .map_err(|e| sql_err(&e))?;
                for row in rows {
                    // A row that names no Swarm is found by the start.
                    let swarm = row.map_err(|e| sql_err(&e))?;
                    found.extend(swarm.and_then(|s| s.parse::<SwarmId>().ok()));
                }
                Ok(())
            })?;
        }
        Ok(found)
    }

    fn take_written(&mut self) -> swarm_kernel_core::traits::Written {
        self.written_since()
    }

    fn swarm_id_by_key(&self, locator: &str, team: &TeamId) -> Result<Option<SwarmId>, StoreError> {
        self.read(Of::Nobody("swarm"), |c| {
            // The row says readably which key it has, but not which Swarm it is.
            c.query_row(
                "SELECT swarm_id FROM swarms WHERE locator = ?1 AND team_id = ?2",
                params![locator, team.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| sql_err(&e))
            .and_then(|id| id.map(|id| parse(&id)).transpose())
        })
    }

    fn project_by_locator(&self, locator: &str) -> Result<Option<ProjectId>, StoreError> {
        self.read(Of::Nobody("swarm"), |c| project_of(c, locator))
    }

    fn register_swarm(
        &mut self,
        swarm: SwarmRecord,
        registration: Option<Registration>,
        scope_to: PrincipalRef,
        operation: OperationRecord,
    ) -> Result<(), StoreError> {
        self.write(points::REGISTER_SWARM, points::REGISTER_COMMIT, Of::Nobody("principal or swarm"), |tx, faults| {
            // `principal revoke` runs in another process and may have committed since
            // this request's credential was checked; the Swarm would then belong to
            // nobody and be missing from what the revocation reported (SPEC §12.2).
            // An operator without a row is refused as well: its identity is uncertain.
            let revoked: Option<bool> = tx
                .query_row(
                    "SELECT revoked FROM principals WHERE principal_id = ?1",
                    [principal(&scope_to)],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            if revoked != Some(false) {
                return Err(StoreError::Revoked);
            }
            settle_project(tx, &swarm)?;
            let inserted = tx
                .execute(
                    "INSERT INTO swarms (swarm_id, project_id, locator, team_id) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT DO NOTHING",
                    params![
                        swarm.swarm_id.to_string(),
                        swarm.project_id.to_string(),
                        swarm.locator,
                        swarm.team_id.as_str()
                    ],
                )
                .map_err(|e| sql_err(&e))?;
            if inserted != 1 {
                return Err(StoreError::Conflict);
            }
            faults.check(points::REGISTER_AFTER_SWARM)?;
            let record = AuthorityRecord::registered(swarm.swarm_id, operation.at, registration);
            authority::insert(tx, &record)?;
            faults.check(points::REGISTER_AFTER_AUTHORITY)?;
            tx.execute(
                "INSERT INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds) VALUES (?1, ?2, 0, 0, '')",
                params![principal(&scope_to), swarm.swarm_id.to_string()],
            )
            .map_err(|e| sql_err(&e))?;
            // The registering operator's live drivers gain the swarm too (SPEC §12.2).
            if let PrincipalRef::Operator(_) = scope_to {
                tx.execute(
                    "INSERT OR IGNORE INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds)
                     SELECT principal_id, ?2, 0, 0, '' FROM principals
                     WHERE operator = ?1 AND revoked = 0",
                    params![principal(&scope_to), swarm.swarm_id.to_string()],
                )
                .map_err(|e| sql_err(&e))?;
            }
            push_audit(
                tx,
                AuditCtx {
                    at: operation.at,
                    swarm: Some(&swarm.swarm_id),
                    delivery: None,
                },
                &AuditEvent {
                    kind: "swarm.registered",
                    detail: format!("{}{}", swarm.swarm_id, Auth::note(operation.auth.as_ref())),
                },
            )?;
            record_operation(tx, &operation)
        })
    }

    fn granted_swarms(&self, who: PrincipalRef) -> Result<Vec<SwarmId>, StoreError> {
        self.read(Of::All("grant"), |c| {
            let mut stmt = c
                .prepare("SELECT swarm_id FROM grants WHERE principal = ?1")
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([principal(&who)], |r| {
                    let swarm: Option<String> = r.get(0).ok();
                    let id = swarm.as_deref().ok_or_else(corrupt).and_then(parse);
                    Ok((swarm, id))
                })
                .map_err(|e| sql_err(&e))?;
            // A grant that names no Swarm grants nothing.
            self.readable("grant", rows, usize::MAX)
        })
    }

    fn policy(&self, swarm: &SwarmId) -> Result<Option<PolicyRecord>, StoreError> {
        self.read_for(swarm, "policy", |c| {
            let row: Option<(i64, String, String, Vec<u8>, i64)> = c
                .query_row(
                    "SELECT revision, digest, policy_digest, policy, committed_at FROM policies
                     WHERE swarm_id = ?1",
                    [swarm.to_string()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            row.map(|(revision, digest, policy_digest, policy, at)| {
                Ok(PolicyRecord {
                    swarm: *swarm,
                    revision: uint(revision)?,
                    digest,
                    policy_digest,
                    policy,
                    committed_at: WallMs(uint(at)?),
                })
            })
            .transpose()
        })
    }

    fn session(&self, id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        let row = self.read_by_id(
            "session",
            "SELECT swarm_id FROM sessions WHERE session_id = ?1
             UNION ALL SELECT swarm_id FROM past_sessions WHERE session_id = ?1 LIMIT 1",
            &id.to_string(),
            |c| match live::with_id(c, self.to(), &id.to_string())? {
                None => live::past_with_id(c, &id.to_string()),
                Some(s) => self.met_past_too(c, s).map(Some),
            },
        )?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn damaged_sessions(
        &self,
        swarm: &SwarmId,
        of: SessionsOf<'_>,
    ) -> Result<Vec<DamagedSession>, StoreError> {
        let (filter, key) = match of {
            SessionsOf::One(id) => ("s.swarm_id = ?1 AND s.session_id = ?2", id.to_string()),
            SessionsOf::Member(m) => ("s.swarm_id = ?1 AND s.member = ?2", m.to_string()),
            SessionsOf::Owner(o) => ("s.swarm_id = ?1 AND s.driver = ?2", o.to_string()),
            SessionsOf::Nobody | SessionsOf::All => ("s.swarm_id = ?1 AND ?2 = ''", String::new()),
        };
        let rows: Vec<DamagedSession> = self.read_for(swarm, "session", |c| {
            let (rows, _) = live::damaged(
                c,
                if matches!(of, SessionsOf::All) {
                    To::Act
                } else {
                    To::End
                },
                filter,
                &[&swarm.to_string(), &key],
            )?;
            let rows = rows.into_iter().map(|r| r.session);
            if !matches!(of, SessionsOf::Nobody) {
                return Ok(rows.collect());
            }
            let mut rows: Vec<_> = rows.filter(|s| s.member.is_none()).collect();
            rows.extend(live::without_record(c, swarm)?);
            Ok(rows)
        })?;
        if !rows.is_empty() {
            self.damaged(Some(*swarm), "session");
        }
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn open_session_without_swarm(&self) -> Result<bool, StoreError> {
        self.read(Of::Nobody("session"), |c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM sessions AS s
                     WHERE NOT EXISTS (SELECT 1 FROM swarms AS w WHERE w.swarm_id = s.swarm_id))",
                [],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))
        })
    }

    fn sessions_without_swarm(&self) -> Result<BTreeMap<MemberId, bool>, StoreError> {
        self.read(Of::Nobody("session"), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT s.member, s.driver FROM sessions AS s
                     WHERE NOT EXISTS (SELECT 1 FROM swarms AS w WHERE w.swarm_id = s.swarm_id)",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0).ok(), r.get::<_, String>(1).ok()))
                })
                .map_err(|e| sql_err(&e))?;
            let mut found = BTreeMap::new();
            for row in rows {
                let (member, owner) = row.map_err(|e| sql_err(&e))?;
                // A row that names nobody either says nothing about any member.
                let Some(member) = member.and_then(|m| m.parse().ok()) else {
                    continue;
                };
                let pull_only =
                    owner.is_some_and(|o| o.parse::<swarm_kernel_core::ids::OperatorId>().is_ok());
                *found.entry(member).or_insert(false) |= !pull_only;
            }
            Ok(found)
        })
    }

    fn look_up(&mut self, how: Lookups) {
        self.lookups = how;
    }

    fn session_key(&self, id: &SessionId) -> Result<Option<SessionKey>, StoreError> {
        let row = self.read(Of::Nobody("session"), |c| live::key(c, id))?;
        if let Some(k) = &row
            && (k.swarm.is_none() || k.epoch.is_none() || k.owner.is_none())
        {
            if self.hides(k.swarm)? {
                return Ok(None);
            }
            self.damaged(k.swarm, "session");
        }
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn current_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, StoreError> {
        let row = self.read_for(swarm, "session", |c| self.current_in(c, swarm, member))?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn current_sessions(
        &self,
        swarm: &SwarmId,
        members: &[&MemberId],
    ) -> Result<Vec<Option<SessionRecord>>, StoreError> {
        let rows: Vec<Option<SessionRecord>> = self.read_for(swarm, "session", |c| {
            // A damaged row fails the read only when it is of a member that is asked for.
            (live::of_members(c, self.to(), swarm, members)?.into_iter())
                .map(|s| s?.map(|s| self.met_past_too(c, s)).transpose())
                .collect()
        })?;
        self.count_rows(rows.iter().flatten().count());
        Ok(rows)
    }

    fn open_sessions(&self, swarm: &SwarmId) -> Result<Vec<SessionRecord>, StoreError> {
        let rows: Vec<SessionRecord> = self.read_for(swarm, "session", |c| {
            let rows = live::all_with(c, self.to(), "swarm_id", &swarm.to_string())?;
            (rows.into_iter())
                .map(|s| self.met_past_too(c, s?))
                .collect()
        })?;
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn count_open_sessions(&self, swarm: &SwarmId) -> Result<usize, StoreError> {
        let open = self.read_for(swarm, "session", |c| {
            let sql = "SELECT COUNT(*) FROM sessions WHERE swarm_id = ?1";
            let open = c.query_row(sql, [swarm.to_string()], |r| r.get::<_, i64>(0));
            usize::try_from(open.map_err(|e| sql_err(&e))?).map_err(|_| corrupt())
        })?;
        self.count_rows(1);
        Ok(open)
    }

    fn latest_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, StoreError> {
        let row = self.read_for(swarm, "session", |c| {
            match live::latest(c, self.to(), swarm, member)? {
                Some(s) if s.ended.is_none() => self.met_past_too(c, s).map(Some),
                latest => Ok(latest),
            }
        })?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn open_sessions_owned_by(
        &self,
        owner: &SessionOwner,
    ) -> Result<Vec<SessionRecord>, StoreError> {
        let rows: Vec<SessionRecord> = self.read(Of::All("session"), |c| {
            let rows = live::all_with(c, self.to(), "driver", &owner.to_string())?;
            // One that cannot be read is found by `damaged_sessions`.
            (rows.into_iter())
                .filter(|s| !matches!(s, Err(StoreError::Corrupt(_))))
                .map(|s| self.met_past_too(c, s?))
                .collect()
        })?;
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn bindings_of(&self, driver: &DriverId) -> Result<Vec<BoundSession>, StoreError> {
        let rows = self.read(Of::All("session"), |c| {
            let mut stmt = c
                .prepare("SELECT session_id, binding, swarm_id FROM sessions WHERE driver = ?1")
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([driver.to_string()], |r| {
                    Ok((
                        r.get::<_, String>(0).ok(),
                        r.get::<_, Vec<u8>>(1).ok(),
                        r.get::<_, String>(2).ok(),
                    ))
                })
                .map_err(|e| sql_err(&e))?;
            let mut read = Vec::new();
            for row in rows {
                if let (Some(id), Some(binding), swarm) = row.map_err(|e| sql_err(&e))?
                    && let Ok(session) = id.parse()
                {
                    read.push(BoundSession {
                        session,
                        swarm: swarm.and_then(|s| s.parse().ok()),
                        binding,
                    });
                }
            }
            Ok(read)
        })?;
        self.count_rows(rows.len());
        Ok(rows)
    }
}

/// Writes a delivery's deduplication domain and stranded mark (SPEC §15.9). The
/// mark is permanent: a write that would clear it is refused as corrupt.
fn write_domain(
    tx: &Connection,
    id: &DeliveryId,
    domain: &DeliveryDomain,
) -> Result<(), StoreError> {
    let changed = tx
        .execute(
            "UPDATE deliveries SET domain_driver = ?2, domain_kind = ?3, domain_handle = ?4,
               stranded = ?5, lease_session_id = ?6, lease_session_epoch = ?7
             WHERE delivery_id = ?1 AND (stranded = 0 OR ?5 = 1)",
            params![
                id.to_string(),
                domain.domain.as_ref().map(|x| x.principal.to_string()),
                domain.domain.as_ref().map(|x| x.kind.as_str().to_owned()),
                domain.domain.as_ref().map(|x| x.handle.as_str().to_owned()),
                domain.stranded,
                domain.session.map(|l| l.session_id.to_string()),
                domain.session.map(|l| int(l.epoch)).transpose()?,
            ],
        )
        .map_err(|e| sql_err(&e))?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::corrupt())
    }
}

/// The compare-and-set delivery transitions of [`OutboxStore::apply`], inside a
/// caller's transaction (also used by lifecycle settlements).
pub(crate) fn apply_transitions(
    tx: &Tx<'_>,
    faults: &dyn FaultInjector,
    writes: &[TransitionWrite],
) -> Result<(), StoreError> {
    if writes.is_empty() {
        return Ok(());
    }
    // A driver that goes away ends thousands of leases in one call.
    let mut read = tx
        .prepare(&deliveries_sql("WHERE delivery_id = ?1"))
        .map_err(|e| sql_err(&e))?;
    let mut update = tx
        .prepare(
            "UPDATE deliveries SET state = ?2, outcome_unknown = ?3, lease_epoch = ?4,
               lease_open = ?5, holder = ?6, holder_idempotent = ?7,
               terminal_at = COALESCE(?8, terminal_at), holder_driver_epoch = ?9,
               holder_attach_epoch = ?10, in_history = ?11
             WHERE delivery_id = ?1",
        )
        .map_err(|e| sql_err(&e))?;
    let mut insert = tx.prepare(PUSH_AUDIT).map_err(|e| sql_err(&e))?;
    for w in writes {
        let record = read_deliveries(&mut read, &[&w.delivery_id.to_string()])?
            .into_iter()
            .next()
            .ok_or(StoreError::Conflict)?;
        if record.status != w.expected || record.lease_epoch != w.expected_lease {
            return Err(StoreError::Conflict);
        }
        if w.revives(&record.domain) {
            return Err(StoreError::Conflict);
        }
        let swarm = &record.message_id.swarm;
        if w.needs_session(&record.domain) && !live::has_one(tx, swarm, &record.recipient)? {
            return Err(StoreError::Conflict);
        }
        let lease_open =
            !w.close_lease && lease_open_after(record.lease_open, w.expected.state, w.next.state);
        let (epoch, holder) = match w.lease {
            Some((epoch, holder)) => (epoch.get(), Some(holder)),
            None => (record.lease_epoch, record.lease_holder),
        };
        let terminal_at = w.next.state.is_terminal().then_some(w.at);
        // An open lease always has a domain (a rule of the table), so a new lease stores it
        // first.
        let (before, after) = if w.lease.is_some() {
            (w.domain.as_ref(), None)
        } else {
            (None, w.domain.as_ref())
        };
        if let Some(domain) = before {
            write_domain(tx, &w.delivery_id, domain)?;
        }
        update
            .execute(params![
                w.delivery_id.to_string(),
                w.next.state.as_str(),
                w.next.outcome_unknown,
                int(epoch)?,
                lease_open,
                holder.map(|h| h.driver.to_string()),
                holder.is_some_and(|h| h.idempotent_deliver),
                terminal_at.map(|t| int(t.0)).transpose()?,
                holder.map(|h| h.driver_epoch).map(int).transpose()?,
                holder.map(|h| h.attach_epoch).map(int).transpose()?,
                record.in_history || w.enters_history(),
            ])
            .map_err(|e| sql_err(&e))?;
        if let Some(domain) = after {
            write_domain(tx, &w.delivery_id, domain)?;
        }
        if let Some(d) = &w.deadline {
            availability::set_deadline(tx, &w.delivery_id, d)?;
        }
        if w.lease.is_some() {
            let position = counter_next(tx, "lease_order")?;
            let m = record.message_id;
            tx.execute(
                "INSERT INTO lanes (swarm, recipient, sender, position) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (swarm, recipient, sender) DO UPDATE SET position = excluded.position",
                params![
                    m.swarm.to_string(),
                    record.recipient.as_str(),
                    record.sender.as_str(),
                    int(position)?
                ],
            )
            .map_err(|e| sql_err(&e))?;
        }
        faults.check(points::APPLY_AFTER_CAS)?;
        let ctx = AuditCtx {
            at: w.at,
            swarm: Some(&record.message_id.swarm),
            delivery: Some(&w.delivery_id),
        };
        for line in [Some(&w.audit), w.also_audit.as_ref()]
            .into_iter()
            .flatten()
        {
            push_audit_with(&mut insert, tx.actor.of(line.kind), ctx, line)?;
        }
        faults.check(points::APPLY_AFTER_AUDIT)?;
    }
    Ok(())
}

/// The compare-and-set policy write of `commit_lifecycle`, for `operation`: the revision
/// must be the stored one + 1 (1 if there is none).
/// With `keep_committer` the revision keeps the committer of the one it replaces.
pub(crate) fn commit_policy_in(
    tx: &Tx<'_>,
    faults: &dyn FaultInjector,
    policy: &PolicyRecord,
    at: WallMs,
    operation: &OperationRecord,
    keep_committer: bool,
) -> Result<(), StoreError> {
    let current: Option<i64> = tx
        .query_row(
            "SELECT revision FROM policies WHERE swarm_id = ?1",
            [policy.swarm.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let current = current.map(uint).transpose()?.unwrap_or(0);
    if current.checked_add(1) != Some(policy.revision) {
        return Err(StoreError::Conflict);
    }
    faults.check(points::POLICY_AFTER_CAS)?;
    // The policy of Stop All names nobody new. It is written whatever is damaged.
    if !keep_committer {
        used::record_policy_in(tx, &policy.swarm, &policy.policy)?;
    }
    tx.execute(
        "INSERT INTO policies (swarm_id, revision, digest, policy_digest, policy, committed_at,
           committed_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (swarm_id) DO UPDATE SET revision = excluded.revision,
           digest = excluded.digest, policy_digest = excluded.policy_digest,
           policy = excluded.policy, committed_at = excluded.committed_at,
           committed_by = iif(?8, policies.committed_by, excluded.committed_by)",
        params![
            policy.swarm.to_string(),
            int(policy.revision)?,
            policy.digest,
            policy.policy_digest,
            policy.policy,
            int(policy.committed_at.0)?,
            principal(&operation.key.principal),
            keep_committer
        ],
    )
    .map_err(|e| sql_err(&e))?;
    push_audit(
        tx,
        AuditCtx {
            at,
            swarm: Some(&policy.swarm),
            delivery: None,
        },
        &AuditEvent {
            kind: "policy.committed",
            detail: format!(
                "{} revision {} digest {}{}",
                policy.swarm,
                policy.revision,
                policy.policy_digest,
                Auth::note(operation.auth.as_ref())
            ),
        },
    )?;
    Ok(())
}

/// Ends `end.session_id` (SPEC §15.4 "A session ends"): a compare-and-set on its
/// being its member's latest session, not ended yet.
pub(crate) fn end_session_in(
    tx: &Connection,
    end: &swarm_kernel_core::lineage::SessionEnd,
    at: WallMs,
) -> Result<(), StoreError> {
    let current = live::of(tx, To::End, &end.swarm, &end.member)?;
    if !current.is_some_and(|s| s.session_id == end.session_id && s.epoch == end.epoch) {
        return Err(StoreError::Conflict);
    }
    let row = live::row_of(tx, &end.session_id)?;
    live::end_row(tx, row, &Over::Ended(end.reason), at)
}

/// The compare-and-set epoch write of a bind (`LifecycleWrite::session`), inside a
/// caller's transaction (also used by intent-completing binds).
/// Refuses with [`StoreError::Revoked`] when `driver` is a stored principal that is
/// revoked (Lead #224 B3): `principal revoke` runs in another process and may have
/// committed since the request's credential was checked, so a bind, a switch import
/// and an attach check it again inside their own write transaction, before any
/// write. A principal without a row is an in-process caller, which the credential
/// check lets through as well.
/// Refuses a write for a principal that is stored and not live.
pub(crate) fn fence_principal(tx: &Connection, who: &PrincipalRef) -> Result<(), StoreError> {
    if principal_live_in(tx, who)? == Some(false) {
        return Err(StoreError::Revoked);
    }
    Ok(())
}

pub(crate) fn fence_driver(
    tx: &Connection,
    driver: &swarm_kernel_core::ids::DriverId,
) -> Result<(), StoreError> {
    fence_principal(tx, &PrincipalRef::Driver(*driver))
}

/// The Project already registered for `locator`.
fn project_of(c: &Connection, locator: &str) -> Result<Option<ProjectId>, StoreError> {
    let p: Option<String> = c
        .query_row(
            "SELECT project_id FROM swarms WHERE locator = ?1 LIMIT 1",
            [locator],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    p.map(|p| parse(&p)).transpose()
}

/// Before a new Swarm is written: its locator has no Project yet, or has the one
/// `swarm` names. Another connection may have written the locator's first Swarm
/// since the caller looked, and one locator would then have two Projects.
fn settle_project(tx: &Connection, swarm: &SwarmRecord) -> Result<(), StoreError> {
    match project_of(tx, &swarm.locator)? {
        Some(project) if project != swarm.project_id => Err(StoreError::Conflict),
        _ => Ok(()),
    }
}

/// Writes the Swarm of a `swarm.create` (SPEC §15.5 steps 0 and 3), first in its
/// lifecycle transaction. The calling operator is read again here: `principal
/// revoke` or `principal rotate` may have committed in another process since the
/// request authenticated, and the Swarm would then belong to nobody. A revoked or
/// rotated operator, or one without a row (identity uncertain), is
/// [`StoreError::Revoked`] before any write; a natural-key hit, or another Project
/// for the same locator, is [`StoreError::Conflict`].
pub(crate) fn create_swarm_in(
    tx: &Tx<'_>,
    faults: &dyn FaultInjector,
    c: &swarm_kernel_core::traits::NewSwarm,
    at: WallMs,
    auth: Option<&Auth>,
) -> Result<(), StoreError> {
    let operator = PrincipalRef::Operator(c.operator);
    let row: Option<(bool, i64)> = tx
        .query_row(
            "SELECT revoked, epoch FROM principals WHERE principal_id = ?1",
            [principal(&operator)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let live = match (row, c.credential_epoch) {
        (Some((false, _)), None) => true,
        (Some((false, epoch)), Some(want)) => uint(epoch)? == want,
        _ => false,
    };
    if !live {
        return Err(StoreError::Revoked);
    }
    let swarm = &c.swarm;
    settle_project(tx, swarm)?;
    let inserted = tx
        .execute(
            "INSERT INTO swarms (swarm_id, project_id, locator, team_id) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT DO NOTHING",
            params![
                swarm.swarm_id.to_string(),
                swarm.project_id.to_string(),
                swarm.locator,
                swarm.team_id.as_str()
            ],
        )
        .map_err(|e| sql_err(&e))?;
    if inserted != 1 || c.authority.swarm != swarm.swarm_id || !c.authority.is_created() {
        return Err(StoreError::Conflict);
    }
    authority::insert(tx, &c.authority)?;
    // The operator and every live principal created under it (SPEC §12.2).
    tx.execute(
        "INSERT INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds) VALUES (?1, ?2, 0, 0, '')",
        params![principal(&operator), swarm.swarm_id.to_string()],
    )
    .map_err(|e| sql_err(&e))?;
    tx.execute(
        "INSERT OR IGNORE INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds)
         SELECT principal_id, ?2, 0, 0, '' FROM principals WHERE operator = ?1 AND revoked = 0",
        params![principal(&operator), swarm.swarm_id.to_string()],
    )
    .map_err(|e| sql_err(&e))?;
    push_audit(
        tx,
        AuditCtx {
            at,
            swarm: Some(&swarm.swarm_id),
            delivery: None,
        },
        &AuditEvent {
            kind: "swarm.created",
            detail: format!("{} origin created{}", swarm.swarm_id, Auth::note(auth)),
        },
    )?;
    faults.check(points::LIFECYCLE_AFTER_CREATE)?;
    Ok(())
}

pub(crate) fn bind_session_in(
    tx: &Tx<'_>,
    faults: &dyn FaultInjector,
    session: &SessionRecord,
    same_agent: bool,
    at: WallMs,
) -> Result<(), StoreError> {
    if !owner_fits_bytes(&session.owner, &session.session_id, &session.binding) {
        return Err(StoreError::corrupt());
    }
    match session.owner {
        SessionOwner::Driver(d) => fence_driver(tx, &d)?,
        SessionOwner::Operator(o) => fence_principal(tx, &PrincipalRef::Operator(o))?,
    }
    let previous = live::latest(tx, To::Act, &session.swarm, &session.member)?;
    let current = previous.as_ref().map_or(0, |s| s.epoch.get());
    if current.checked_add(1) != Some(session.epoch.get()) {
        return Err(StoreError::Conflict);
    }
    // The new epoch is the revocation: the previous session stays readable but is no longer
    // current.
    if let Some(live) = live::of(tx, To::Act, &session.swarm, &session.member)? {
        let row = live::row_of(tx, &live.session_id)?;
        live::end_row(tx, row, &Over::Replaced, at)?;
    }
    let suspended = previous.filter(|_| same_agent).and_then(|s| s.suspended);
    // The tables refuse no second row with one ID.
    if live::key(tx, &session.session_id)?.is_some() {
        return Err(StoreError::Conflict);
    }
    tx.execute(
        "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding, suspended)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            session.session_id.to_string(),
            session.swarm.to_string(),
            session.member.as_str(),
            int(session.epoch.get())?,
            session.owner.to_string(),
            session.binding,
            int(suspended.or(session.suspended).unwrap_or(0))?
        ],
    )
    .map_err(|e| sql_err(&e))?;
    used::set_last_epoch(tx, &session.swarm, &session.member, session.epoch)?;
    faults.check(points::BIND_AFTER_EPOCH)?;
    push_audit(
        tx,
        AuditCtx {
            at,
            swarm: Some(&session.swarm),
            delivery: None,
        },
        &AuditEvent {
            kind: "session.bound",
            detail: session.audit_detail(),
        },
    )?;
    Ok(())
}

// ---------------------------------------------------------------- principals

fn parse_principal(text: &str) -> Result<PrincipalRef, StoreError> {
    if text.starts_with("op_") {
        Ok(PrincipalRef::Operator(parse(text)?))
    } else if text.starts_with("obs_") {
        Ok(PrincipalRef::Observer(parse(text)?))
    } else if text.starts_with("cred_") {
        Ok(PrincipalRef::Session(parse(text)?))
    } else {
        Ok(PrincipalRef::Driver(parse(text)?))
    }
}

const PRINCIPAL_COLUMNS: &str = "principal_id, operator, epoch, token_hash, revoked, kind";

type PrincipalRow = (String, Option<String>, i64, Option<Vec<u8>>, bool, String);

fn principal_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PrincipalRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
    ))
}

/// A principal and whether one of its grants could not be read. Such a grant names no
/// Swarm and is left out of the record (SPEC §15.11). That is right where the principal
/// acts: it keeps its other Swarms. Who asks which principal holds a Swarm must refuse
/// instead ([`PrincipalStore::principals`]), because the unreadable grant may be the one.
struct FoundPrincipal {
    record: PrincipalRecord,
    unreadable_grant: bool,
}

/// A row of `principals`: what it holds, and what can be read of a damaged one.
struct PrincipalFound {
    id: Option<PrincipalRef>,
    operator: Option<swarm_kernel_core::ids::OperatorId>,
    found: Result<FoundPrincipal, StoreError>,
}

fn principal_from(c: &Connection, row: PrincipalRow) -> Result<FoundPrincipal, StoreError> {
    let (id, operator, epoch, hash, revoked, kind) = row;
    let mut stmt = c
        .prepare("SELECT swarm_id FROM grants WHERE principal = ?1")
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map([&id], |r| Ok(r.get::<_, String>(0).ok()))
        .map_err(|e| sql_err(&e))?;
    let mut scopes = BTreeSet::new();
    let mut unreadable_grant = false;
    for row in rows {
        match row.map_err(|e| sql_err(&e))?.map(|s| s.parse()) {
            Some(Ok(swarm)) => {
                scopes.insert(swarm);
            }
            _ => unreadable_grant = true,
        }
    }
    let record = PrincipalRecord {
        id: parse_principal(&id)?,
        operator: operator.map(|o| parse(&o)).transpose()?,
        scopes,
        epoch: uint(epoch)?,
        token_hash: hash
            .map(|h| <[u8; 32]>::try_from(h.as_slice()).map_err(|_| corrupt()))
            .transpose()?,
        revoked,
    };
    // The ID says the kind, and only an operator is under nobody. A revocation takes the
    // token hash away, and nothing else does.
    if kind != record.id.kind()
        || matches!(record.id, PrincipalRef::Operator(_)) != record.operator.is_none()
        || record.revoked == record.token_hash.is_some()
    {
        return Err(corrupt());
    }
    Ok(FoundPrincipal {
        record,
        unreadable_grant,
    })
}

/// Whether the stored principal `who` may act now (SPEC §12.2): not revoked and, for a
/// driver or an observer, under an operator that is stored and not revoked. `None`: no
/// record. The one rule for authentication, every request, every write, every event and
/// every credential the principal issued. A record whose operator is gone is refused
/// while that lasts; nothing marks it as ended, so a repair brings it back (Lead #423).
/// Only a revocation takes the token hash away, so a record without one is not live
/// whatever its mark says (SPEC §15.11).
pub(crate) fn principal_live_in(
    c: &Connection,
    who: &PrincipalRef,
) -> Result<Option<bool>, StoreError> {
    c.query_row(
        "SELECT p.revoked = 0 AND p.token_hash IS NOT NULL AND p.kind = ?2 AND CASE ?2
             WHEN 'operator' THEN p.operator IS NULL
             ELSE EXISTS (SELECT 1 FROM principals AS o
                WHERE o.principal_id = p.operator AND o.kind = 'operator'
                  AND o.operator IS NULL AND o.revoked = 0 AND o.token_hash IS NOT NULL) END
         FROM principals AS p WHERE p.principal_id = ?1",
        params![principal(who), who.kind()],
        |r| r.get(0),
    )
    .optional()
    .map_err(|e| sql_err(&e))
}

/// The record of `who`, if [`principal_live_in`] lets it act.
pub(crate) fn live_principal_in(
    c: &Connection,
    who: &PrincipalRef,
) -> Result<Option<FoundPrincipal>, StoreError> {
    match principal_in(c, who)? {
        Some(p) if principal_live_in(c, who)? == Some(true) => Ok(Some(p)),
        _ => Ok(None),
    }
}

pub(crate) fn principal_in(
    c: &Connection,
    id: &PrincipalRef,
) -> Result<Option<FoundPrincipal>, StoreError> {
    c.query_row(
        &format!("SELECT {PRINCIPAL_COLUMNS} FROM principals WHERE principal_id = ?1"),
        [principal(id)],
        principal_row,
    )
    .optional()
    .map_err(|e| sql_err(&e))?
    .map(|row| principal_from(c, row))
    .transpose()
}

/// How often the log up to the event `up_to` has a rotation of a principal.
#[derive(Clone, Copy, Default)]
struct Rotations {
    count: i64,
    up_to: i64,
}

/// Reads the whole log, which takes about 0.5 s with 3,000,000 events. So it runs before the
/// write lock is taken, and [`rotate_in`] adds what came after it.
fn rotations_in(c: &Connection, id: &PrincipalRef) -> Result<Rotations, StoreError> {
    c.query_row(
        "SELECT count(*) FILTER (WHERE kind = 'principal.rotated' AND detail = ?1),
             coalesce(max(id), 0) FROM audit NOT INDEXED",
        [principal(id)],
        |r| {
            Ok(Rotations {
                count: r.get(0)?,
                up_to: r.get(1)?,
            })
        },
    )
    .map_err(|e| sql_err(&e))
}

/// The rotation of `id` in its transaction: its new epoch, or `None` if it is unknown or
/// revoked.
fn rotate_in(
    tx: &Tx<'_>,
    id: &PrincipalRef,
    token_hash: [u8; 32],
    at: WallMs,
    logged: Rotations,
) -> Result<Option<u64>, StoreError> {
    // A new token would bring a revoked principal back whose mark is damaged.
    principal_in(tx, id)?;
    let changed = tx
        .execute(
            // Above the number of its rotations in the log, also when the row is older than that.
            "UPDATE principals SET token_hash = ?2, epoch = 1 + max(epoch, 1 + ?3 + (
                 SELECT count(*) FROM audit NOT INDEXED
                 WHERE id > ?4 AND kind = 'principal.rotated' AND detail = ?1))
             WHERE principal_id = ?1 AND revoked = 0",
            params![principal(id), &token_hash[..], logged.count, logged.up_to],
        )
        .map_err(|e| sql_err(&e))?;
    if changed != 1 {
        return Ok(None);
    }
    // A rotated operator must set its passphrase again (SPEC §12.4).
    if let PrincipalRef::Operator(op) = id {
        operator::forget_operator(tx, op, at)?;
    }
    let epoch: i64 = tx
        .query_row(
            "SELECT epoch FROM principals WHERE principal_id = ?1",
            [principal(id)],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    principal_audit(tx, "principal.rotated", id, at)?;
    Ok(Some(uint(epoch)?))
}

fn principal_audit(
    tx: &Tx<'_>,
    kind: &'static str,
    id: &PrincipalRef,
    at: WallMs,
) -> Result<(), StoreError> {
    push_audit(
        tx,
        AuditCtx {
            at,
            swarm: None,
            delivery: None,
        },
        &AuditEvent {
            kind,
            detail: principal(id),
        },
    )
}

/// The Swarms left without a live operator once `id` is revoked; call it before the
/// revocation deletes the scopes. A stored ID that does not parse is counted but not
/// named, so it cannot block the revocation.
fn orphaned_by(tx: &Connection, id: &PrincipalRef) -> Result<Revocation, StoreError> {
    if !matches!(id, PrincipalRef::Operator(_)) {
        return Ok(Revocation::default());
    }
    // CROSS JOIN fixes the join order, so every inner step is a primary-key lookup.
    let from = "FROM grants g WHERE g.principal = ?1 AND NOT EXISTS (
                    SELECT 1 FROM principals p CROSS JOIN grants o
                        ON o.principal = p.principal_id AND o.swarm_id = g.swarm_id
                    WHERE p.kind = 'operator' AND p.revoked = 0 AND p.principal_id <> ?1)";
    let count: i64 = tx
        .query_row(&format!("SELECT COUNT(*) {from}"), [principal(id)], |r| {
            r.get(0)
        })
        .map_err(|e| sql_err(&e))?;
    let mut stmt = tx
        .prepare(&format!(
            "SELECT g.swarm_id {from} ORDER BY g.swarm_id LIMIT {ORPHANED_SWARMS_LISTED}"
        ))
        .map_err(|e| sql_err(&e))?;
    let names: Vec<Option<SwarmId>> = stmt
        .query_map([principal(id)], |r| {
            Ok(r.get::<_, String>(0).ok().and_then(|s| s.parse().ok()))
        })
        .map_err(|e| sql_err(&e))?
        .collect::<Result<_, _>>()
        .map_err(|e| sql_err(&e))?;
    let mut revocation = Revocation {
        orphaned_count: uint(count)?,
        orphaned: names.into_iter().flatten().collect(),
        incomplete: principals_damaged(tx)?,
        ..Revocation::default()
    };
    principals_left(tx, &mut revocation)?;
    Ok(revocation)
}

impl PrincipalStore for SqliteStore {
    fn revoked_in_log(&self, id: &PrincipalRef) -> bool {
        self.outdated.revoked(id)
    }

    fn act_as(&mut self, actor: Actor) {
        self.actor = actor;
    }

    fn kernel_acts(&mut self, on: bool) {
        self.kernel_acts = on;
    }

    fn set_write_fence(&mut self, fence: Option<swarm_kernel_core::traits::WriteFence>) {
        self.fence = fence;
        self.kernel_acts = false;
        self.relied.clear();
    }

    fn rely_on_sessions(&mut self, sessions: Vec<swarm_kernel_core::traits::ReliedSession>) {
        self.relied = sessions;
    }

    fn take_fence_tripped(&mut self) -> bool {
        std::mem::take(&mut self.fence_tripped)
    }

    fn hold_writes(&mut self) -> Result<(), StoreError> {
        if self.held {
            return Err(StoreError::Conflict);
        }
        self.check_integrity_point()?;
        self.end_reads()?;
        if let Err(e) = self.conn.execute_batch("BEGIN IMMEDIATE") {
            return Err(self.not_begun(&e));
        }
        self.held = true;
        Ok(())
    }

    fn release_writes(&mut self, commit: bool) -> Result<(), StoreError> {
        if !self.held {
            return Ok(());
        }
        let still_held = self.still_held();
        self.held = false;
        if still_held.is_ok() && commit {
            let done = self
                .faults
                .check(points::HELD_COMMIT)
                .map_err(StoreError::from);
            let done = done.and_then(|()| {
                let done = self.conn.execute_batch("COMMIT");
                done.map_err(|e| sql_err(&e))
            });
            // Nothing of it may stay half done. What fails here is tried again before the next
            // read or write.
            let _ = self.end_left_over();
            return done;
        }
        let undone = self.end_left_over();
        if commit { still_held } else { undone }
    }

    fn principal(&self, id: &PrincipalRef) -> Result<Option<PrincipalRecord>, StoreError> {
        self.principal_found(|c| principal_in(c, id))
    }

    fn is_revoked(&self, id: &PrincipalRef) -> Result<bool, StoreError> {
        self.read(Of::Nobody("principal"), |c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM principals NOT INDEXED
                     WHERE principal_id = ?1 AND revoked = 1 AND token_hash IS NULL)",
                [principal(id)],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))
        })
    }

    fn live_principal(&self, id: &PrincipalRef) -> Result<Option<PrincipalRecord>, StoreError> {
        self.principal_found(|c| live_principal_in(c, id))
    }

    fn callers_readable(&self) -> Result<(), StoreError> {
        // Every table: a list of those that a login needs would be out of date one day.
        self.read_at_login("ledger", |c| {
            let mut stmt = c
                .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")
                .map_err(|e| sql_err(&e))?;
            let names = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|e| sql_err(&e))?;
            for table in names {
                let table = table.replace('"', "\"\"");
                let sql = format!("SELECT EXISTS (SELECT 1 FROM \"{table}\" NOT INDEXED)");
                c.query_row(&sql, [], |r| r.get::<_, bool>(0))
                    .map_err(|e| sql_err(&e))?;
            }
            Ok(())
        })
    }

    fn last_failure(&self) -> Option<i32> {
        codec::LAST_FAILURE.get()
    }

    fn principal_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<PrincipalRecord>, StoreError> {
        let found = self.read_at_login("principal", |c| {
            c.query_row(
                &format!(
                    "SELECT {PRINCIPAL_COLUMNS} FROM principals
                     WHERE token_hash = ?1 AND revoked = 0"
                ),
                [&token_hash[..]],
                principal_row,
            )
            .optional()
            .map_err(|e| sql_err(&e))?
            .map(|row| {
                let found = principal_from(c, row)?;
                // The log knows of a later token, or of its revocation.
                let old = self.outdated.principal(&found.record);
                if old { Err(corrupt()) } else { Ok(found) }
            })
            .transpose()
        })?;
        Ok(found.map(|found| self.principal_record(found)))
    }

    fn principals(&self) -> Result<Vec<PrincipalRecord>, StoreError> {
        let found: Vec<FoundPrincipal> = self.read(Of::Nobody("principal"), |c| {
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {PRINCIPAL_COLUMNS} FROM principals ORDER BY rowid"
                ))
                .map_err(|e| sql_err(&e))?;
            let rows: Vec<PrincipalRow> = stmt
                .query_map([], principal_row)
                .map_err(|e| sql_err(&e))?
                .collect::<Result<_, _>>()
                .map_err(|e| sql_err(&e))?;
            rows.into_iter().map(|r| principal_from(c, r)).collect()
        })?;
        // The list answers who holds a Swarm (SPEC §12.5, §12.6).
        if found.iter().any(|p| p.unreadable_grant) {
            self.damaged(None, "grant");
            return Err(corrupt());
        }
        Ok(found.into_iter().map(|p| p.record).collect())
    }

    fn stored_principals(&self) -> Result<StoredPrincipals, StoreError> {
        let mut out = StoredPrincipals::default();
        for row in self.principal_rows()? {
            match (row.id, row.found) {
                (_, Ok(found)) => out.principals.push(StoredPrincipal::Record {
                    record: found.record,
                    damaged: found.unreadable_grant,
                }),
                (Some(id), Err(_)) => out.principals.push(StoredPrincipal::Damaged(id)),
                (None, Err(_)) => out.unreadable = out.unreadable.saturating_add(1),
            }
        }
        Ok(out)
    }

    fn principals_to_adopt(
        &self,
        swarm: &SwarmId,
        operator: &swarm_kernel_core::ids::OperatorId,
    ) -> Result<Vec<PrincipalRecord>, StoreError> {
        let mut sound = Vec::new();
        for row in self.principal_rows()? {
            match row.found {
                Ok(found) => sound.push(found.record),
                // Neither the adopter nor anybody who may be under it.
                Err(_)
                    if match row.id {
                        Some(PrincipalRef::Operator(id)) => id != *operator,
                        _ => row.operator.is_some_and(|o| o != *operator),
                    } => {}
                Err(_) => {
                    self.damaged(None, "principal");
                    return Err(corrupt());
                }
            }
        }
        let known: BTreeSet<String> = sound.iter().map(|p| principal(&p.id)).collect();
        self.read(Of::Nobody("grant"), |c| {
            let mut stmt = c
                .prepare("SELECT principal, swarm_id FROM grants")
                .map_err(|e| sql_err(&e))?;
            let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
            while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
                let of: String = row.get(1).map_err(|e| sql_err(&e))?;
                if parse::<SwarmId>(&of)? != *swarm {
                    continue;
                }
                let holder: String = row.get(0).map_err(|e| sql_err(&e))?;
                if !known.contains(&holder) {
                    return Err(corrupt());
                }
            }
            Ok(())
        })?;
        Ok(sound)
    }

    fn create_principal(
        &mut self,
        id: PrincipalRef,
        operator: Option<swarm_kernel_core::ids::OperatorId>,
        token_hash: [u8; 32],
        at: WallMs,
    ) -> Result<(), StoreError> {
        if operator.is_some_and(|op| self.outdated.revoked(&PrincipalRef::Operator(op))) {
            return Err(corrupt());
        }
        self.write(points::PRINCIPAL, points::PRINCIPAL_COMMIT, Of::Nobody("principal"), |tx, _| {
            let (kind, parent) = match (id, operator) {
                (PrincipalRef::Operator(_), None) => ("operator", None),
                (PrincipalRef::Driver(_) | PrincipalRef::Observer(_), Some(op)) => {
                    let op = PrincipalRef::Operator(op);
                    let live: Option<bool> = tx
                        .query_row(
                            "SELECT revoked = 0 FROM principals WHERE principal_id = ?1",
                            [principal(&op)],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| sql_err(&e))?;
                    if live != Some(true) {
                        return Err(StoreError::Conflict);
                    }
                    (id.kind(), Some(principal(&op)))
                }
                _ => return Err(StoreError::Conflict),
            };
            let inserted = tx
                .execute(
                    "INSERT INTO principals (principal_id, kind, operator, epoch, token_hash,
                         revoked, has_passphrase)
                     VALUES (?1, ?2, ?3, 1, ?4, 0, 0) ON CONFLICT DO NOTHING",
                    params![principal(&id), kind, parent, &token_hash[..]],
                )
                .map_err(|e| sql_err(&e))?;
            if inserted != 1 {
                return Err(StoreError::Conflict);
            }
            if let Some(parent) = parent {
                tx.execute(
                    "INSERT OR IGNORE INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds)
                     SELECT ?1, swarm_id, 0, 0, '' FROM grants WHERE principal = ?2",
                    params![principal(&id), parent],
                )
                .map_err(|e| sql_err(&e))?;
            }
            principal_audit(tx, "principal.created", &id, at)
        })
    }

    fn rotate_principal(
        &mut self,
        id: &PrincipalRef,
        token_hash: [u8; 32],
        at: WallMs,
    ) -> Result<Option<u64>, StoreError> {
        let logged = self.read(Of::Nobody("principal"), |c| rotations_in(c, id))?;
        self.write(
            points::PRINCIPAL,
            points::PRINCIPAL_COMMIT,
            Of::Nobody("principal"),
            |tx, _| rotate_in(tx, id, token_hash, at, logged),
        )
    }

    fn rotate_leaked(
        &mut self,
        id: &PrincipalRef,
        token_hash: [u8; 32],
        at: WallMs,
        forms: &dyn StoredForms,
    ) -> Result<Option<Leaked>, StoreError> {
        let logged = self.read(Of::Nobody("principal"), |c| rotations_in(c, id))?;
        self.write(
            points::PRINCIPAL,
            points::PRINCIPAL_COMMIT,
            Of::Nobody("principal"),
            |tx, faults| {
                if rotate_in(tx, id, token_hash, at, logged)?.is_none() {
                    return Ok(None);
                }
                leaked::end_leaked(tx, faults, id, at, forms, false).map(Some)
            },
        )
    }

    fn end_leaked(
        &mut self,
        id: &PrincipalRef,
        at: WallMs,
        forms: &dyn StoredForms,
    ) -> Result<Option<Leaked>, StoreError> {
        self.write(
            points::PRINCIPAL,
            points::PRINCIPAL_COMMIT,
            Of::Nobody("principal"),
            |tx, faults| {
                // Both marks, as a revocation leaves them.
                let sql = "SELECT EXISTS (SELECT 1 FROM principals NOT INDEXED
                    WHERE principal_id = ?1 AND revoked = 1 AND token_hash IS NULL)";
                let revoked: bool = tx
                    .query_row(sql, [principal(id)], |r| r.get(0))
                    .map_err(|e| sql_err(&e))?;
                if !revoked {
                    return Ok(None);
                }
                leaked::end_leaked(tx, faults, id, at, forms, true).map(Some)
            },
        )
    }

    fn revoke_principal(
        &mut self,
        id: &PrincipalRef,
        at: WallMs,
        endings: &[swarm_kernel_core::lineage::LifecycleWrite],
    ) -> Result<Option<Revocation>, StoreError> {
        self.write(
            points::PRINCIPAL,
            points::PRINCIPAL_COMMIT,
            Of::Nobody("principal, session or credential"),
            |tx, faults| {
                // By row: neither a damaged ID nor an index that lost a row hides one.
                let targets: Vec<(i64, Option<PrincipalRef>)> = {
                    let mut stmt = tx
                        .prepare(
                            "SELECT rowid, principal_id FROM principals NOT INDEXED
                         WHERE principal_id = ?1 OR operator = ?1 ORDER BY principal_id",
                        )
                        .map_err(|e| sql_err(&e))?;
                    stmt.query_map([principal(id)], |r| Ok((r.get(0)?, stored_principal(r, 1))))
                        .map_err(|e| sql_err(&e))?
                        .collect::<Result<_, _>>()
                        .map_err(|e| sql_err(&e))?
                };
                let revoked: Vec<PrincipalRef> = targets.iter().filter_map(|t| t.1).collect();
                if !revoked.contains(id) {
                    return Ok(None);
                }
                let mut revocation = orphaned_by(tx, id)?;
                let drivers: Vec<_> = revoked
                    .iter()
                    .filter_map(|p| match p {
                        PrincipalRef::Driver(d) => Some(*d),
                        _ => None,
                    })
                    .collect();
                for (row, target) in &targets {
                    // Revoking a revoked principal changes nothing (SPEC §12.2).
                    let changed = tx
                        .execute(
                            // A damaged epoch stops no revocation. It becomes the largest number:
                            // no connection of this principal can have a later one.
                            "UPDATE principals SET revoked = 1, token_hash = NULL,
                             epoch = CASE WHEN epoch BETWEEN 0 AND ?2 - 1 THEN epoch + 1
                                          ELSE ?2 END
                         WHERE rowid = ?1 AND (revoked IS NOT 1 OR token_hash IS NOT NULL)",
                            params![row, int(codec::MAX_NUMBER)?],
                        )
                        .map_err(|e| sql_err(&e))?;
                    if changed == 0 {
                        continue;
                    }
                    // A row whose ID cannot be read has no scopes and no passphrase: both are
                    // found by the ID.
                    let Some(target) = target else {
                        continue;
                    };
                    let text = principal(target);
                    tx.execute(
                        "DELETE FROM grants NOT INDEXED WHERE principal = ?1",
                        [&text],
                    )
                    .map_err(|e| sql_err(&e))?;
                    if let PrincipalRef::Operator(op) = target {
                        operator::forget_operator(tx, op, at)?;
                    }
                    principal_audit(tx, "principal.revoked", target, at)?;
                }
                // SPEC §15.4 "Revoking a driver principal": its attachments went with its grants
                // (which frees their slots, Lead #160), and every session it owns ends, in this
                // transaction.
                faults.check(points::REVOKE_AFTER_ATTACHMENTS)?;
                for w in endings {
                    if commit_ending(tx, faults, w)? {
                        revocation.unsettled.push(w.swarm);
                    }
                }
                let operator = match id {
                    PrincipalRef::Operator(o) => Some(SessionOwner::Operator(*o)),
                    _ => None,
                };
                let owners = drivers.iter().map(|d| SessionOwner::Driver(*d));
                for owner in owners.chain(operator) {
                    end_damaged_sessions(tx, &owner, at, &mut revocation)?;
                }
                revocation.unsettled.sort();
                revocation.unsettled.dedup();
                // The credentials the targets issued, and those of the sessions that ended.
                let mut swarms: std::collections::BTreeSet<SwarmId> =
                    endings.iter().map(|w| w.swarm).collect();
                swarms.extend(&revocation.unsettled);
                credential::settle_revoked_in(tx, &revoked, &swarms, at)?;
                Ok(Some(revocation))
            },
        )
    }

    fn drivers_revoked_with(
        &self,
        id: &PrincipalRef,
    ) -> Result<Vec<swarm_kernel_core::ids::DriverId>, StoreError> {
        self.read(Of::Nobody("principal"), |c| {
            let mut stmt = c
                .prepare(
                    "SELECT principal_id FROM principals NOT INDEXED
                     WHERE principal_id = ?1 OR operator = ?1",
                )
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([principal(id)], |r| Ok(stored_principal(r, 0)))
                .map_err(|e| sql_err(&e))?;
            let mut drivers = Vec::new();
            for row in rows {
                if let Some(PrincipalRef::Driver(d)) = row.map_err(|e| sql_err(&e))? {
                    drivers.push(d);
                }
            }
            Ok(drivers)
        })
    }

    fn node_id(&mut self, fresh: NodeId) -> Result<NodeId, StoreError> {
        self.write(
            points::PRINCIPAL,
            points::PRINCIPAL_COMMIT,
            Of::All("meta"),
            |tx, _| {
                // Only a kernel with an identity takes a Swarm. One that is gone was
                // damaged, and a new one would give every later message another origin.
                let lost: bool = tx
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM swarms)
                           AND NOT EXISTS (SELECT 1 FROM meta WHERE key = 'node_id')",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| sql_err(&e))?;
                if lost {
                    return Err(corrupt());
                }
                tx.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('node_id', ?1)",
                    [fresh.to_string()],
                )
                .map_err(|e| sql_err(&e))?;
                let stored: String = tx
                    .query_row("SELECT value FROM meta WHERE key = 'node_id'", [], |r| {
                        r.get(0)
                    })
                    .map_err(|e| sql_err(&e))?;
                parse(&stored)
            },
        )
    }
}

// ---------------------------------------------------------------- fixtures

/// What an open store knows that its ledger does not say (test-only).
#[cfg(feature = "test-fixtures")]
#[derive(Clone, Debug)]
pub struct StoreMemory {
    actor: Actor,
    relied: Vec<swarm_kernel_core::traits::ReliedSession>,
    fence_tripped: bool,
    damage: BTreeSet<swarm_kernel_core::traits::Damage>,
    details: BTreeSet<String>,
    left_out: String,
    lookups: Lookups,
    start_notes: Vec<String>,
    outdated: logged::Outdated,
    seeded: BTreeSet<SwarmId>,
}

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
    /// Closes the store between two requests, and says what it knew.
    pub fn into_memory(self) -> StoreMemory {
        // Every field stands here, so that a new one does not compile before somebody has
        // decided whether a copy needs it.
        let Self {
            conn: _,
            faults: _,
            path: _,
            reads,
            // It counts since the store was opened, and a copy is opened anew.
            rows_counter: _,
            // The copy says that anything can have been written.
            written: _,
            held,
            fence,
            actor,
            kernel_acts,
            relied,
            fence_tripped,
            damage,
            details,
            left_out,
            lookups,
            reader,
            start_notes,
            outdated,
            seeded,
        } = self;
        debug_assert!(reads.idle() && !held && fence.is_none() && !kernel_acts && reader.is_none());
        StoreMemory {
            actor,
            relied,
            fence_tripped,
            damage: damage.into_inner(),
            details: details.into_inner(),
            left_out,
            lookups,
            start_notes,
            outdated,
            seeded,
        }
    }

    /// Goes on over a copy of the ledger as the store of `memory` would have, without the
    /// checks of a start.
    pub fn open_as(
        dir: &Path,
        faults: Arc<dyn FaultInjector>,
        memory: StoreMemory,
    ) -> Result<Self, OpenError> {
        let mut store = Self::unchecked(dir, faults, false)?;
        store.actor = memory.actor;
        store.relied = memory.relied;
        store.fence_tripped = memory.fence_tripped;
        store.damage = memory.damage.into();
        store.details = memory.details.into();
        store.left_out = memory.left_out;
        store.lookups = memory.lookups;
        store.start_notes = memory.start_notes;
        store.outdated = memory.outdated;
        store.seeded = memory.seeded;
        Ok(store)
    }
}

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
    /// Grants `swarm` to the stored principal `who`, as registration does (test-only).
    pub fn seed_scope(&mut self, who: &PrincipalRef, swarm: &SwarmId) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds) VALUES (?1, ?2, 0, 0, '')",
                params![principal(who), swarm.to_string()],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Writes the audit event of a registration of `swarm` by `operator` (test-only).
    pub fn seed_given(
        &mut self,
        swarm: &SwarmId,
        operator: swarm_kernel_core::ids::OperatorId,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT INTO audit (at, swarm, kind, detail, actor)
                 VALUES (0, ?1, 'swarm.registered', ?1, ?2)",
                params![swarm.to_string(), operator.to_string()],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Inserts the Swarm with the record of a never-switched Swarm (`native`, `off`,
    /// revision 0), as registration and the v6 migration create it.
    pub fn seed_swarm(&mut self, s: &SwarmRecord) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO swarms (swarm_id, project_id, locator, team_id) VALUES (?1, ?2, ?3, ?4)",
                params![s.swarm_id.to_string(), s.project_id.to_string(), s.locator, s.team_id.as_str()],
            )
            .map_err(|e| sql_err(&e))?;
        let known: bool = self
            .conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM swarm_authority WHERE swarm_id = ?1)",
                [s.swarm_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))?;
        if known {
            return Ok(());
        }
        let never_switched = AuthorityRecord::registered(s.swarm_id, WallMs(0), None);
        authority::insert(&self.conn, &never_switched)
    }

    /// Counts from now on the steps that the virtual machine of SQLite does for the store.
    /// Unlike a time, their number is the same on every machine.
    pub fn count_steps(&mut self) -> Result<Arc<std::sync::atomic::AtomicU64>, StoreError> {
        let count = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let new = Arc::clone(&count);
        let handler = move || {
            new.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            false
        };
        (self.conn.progress_handler(1, Some(handler))).map_err(|e| sql_err(&e))?;
        Ok(count)
    }

    /// The statement that makes the rule against changes of audit events.
    pub fn audit_rule(&self) -> Result<String, StoreError> {
        let sql = "SELECT sql FROM sqlite_schema WHERE name = 'audit_no_update'";
        (self.conn.query_row(sql, [], |r| r.get(0))).map_err(|e| sql_err(&e))
    }

    /// Runs `sql` on the own connection, past [`Self::write`]: a change that nothing announces, as
    /// damage of the file.
    pub fn change_silently(&mut self, sql: &str) -> Result<usize, StoreError> {
        let checks = |on: u8| format!("PRAGMA ignore_check_constraints = {on}");
        (self.conn.execute_batch(&checks(1))).map_err(|e| sql_err(&e))?;
        let rows = self.conn.execute(sql, []).map_err(|e| sql_err(&e));
        (self.conn.execute_batch(&checks(0))).map_err(|e| sql_err(&e))?;
        rows
    }

    /// Ends the open transaction past the store, as SQLite does by itself after some errors.
    pub fn lose_transaction(&mut self) -> Result<(), StoreError> {
        let done = self.conn.execute_batch("ROLLBACK");
        done.map_err(|e| sql_err(&e))
    }

    /// Calls `handler` before each step of the virtual machine of SQLite. `true` stops the
    /// statement that it is in. The handler may use another connection, but not this one.
    pub fn at_each_step(
        &mut self,
        handler: impl FnMut() -> bool + Send + 'static,
    ) -> Result<(), StoreError> {
        (self.conn.progress_handler(1, Some(handler))).map_err(|e| sql_err(&e))
    }

    /// [`Self::open_to_serve`] with [`Self::at_each_step`] for the checks of the start.
    pub fn open_to_serve_with(
        dir: &Path,
        faults: Arc<dyn FaultInjector>,
        handler: impl FnMut() -> bool + Send + 'static,
    ) -> Result<Self, OpenError> {
        let mut store = Self::unchecked(dir, faults, true)?;
        store.at_each_step(handler)?;
        Self::serving(store)
    }

    /// Stops the virtual machine of SQLite once, when it has done as many more steps as the
    /// returned number says; 0 stops nothing. The statement that it is in then fails.
    pub fn stop_at_step(&mut self) -> Result<Arc<std::sync::atomic::AtomicU64>, StoreError> {
        use std::sync::atomic::Ordering::Relaxed;
        let left = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let of = Arc::clone(&left);
        let handler = move || of.try_update(Relaxed, Relaxed, |n| n.checked_sub(1)) == Ok(1);
        (self.conn.progress_handler(1, Some(handler))).map_err(|e| sql_err(&e))?;
        Ok(left)
    }

    pub fn seed_policy(&mut self, p: &PolicyRecord) -> Result<(), StoreError> {
        // A fixture may plant a policy that cannot be read; it names nobody.
        let _ = used::record_policy_in(&self.conn, &p.swarm, &p.policy);
        self.conn
            .execute(
                "INSERT OR REPLACE INTO policies (swarm_id, revision, digest, policy_digest, policy, committed_at,
                    committed_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'op_00000000000000000000000000')",
                params![p.swarm.to_string(), int(p.revision)?, p.digest, p.policy_digest, p.policy, int(p.committed_at.0)?],
            )
            .map_err(|e| sql_err(&e))?;
        Ok(())
    }

    /// Records a member that a fixture names, unless it has a record: any driver of the store
    /// may have asked for it.
    pub fn seed_used(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), StoreError> {
        used::record_in(&self.conn, swarm, member, &used::every_driver(&self.conn)?)
    }

    pub fn seed_session(&mut self, s: &SessionRecord) -> Result<(), StoreError> {
        self.seed_used(&s.swarm, &s.member)?;
        let sql = |sql: &str, args: &[&dyn rusqlite::ToSql]| {
            (self.conn.execute(sql, args)).map_err(|e| sql_err(&e))
        };
        let (id, swarm, member) = (s.session_id.to_string(), s.swarm.to_string(), &s.member);
        let epoch = int(s.epoch.get())?;
        for table in ["sessions", "past_sessions"] {
            sql(
                &format!(
                    "DELETE FROM {table} WHERE session_id = ?1
                         OR (swarm_id = ?2 AND member = ?3 AND epoch = ?4)"
                ),
                params![id, swarm, member.as_str(), epoch],
            )?;
        }
        sql(
            "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding, suspended)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                swarm,
                member.as_str(),
                epoch,
                s.owner.to_string(),
                s.binding,
                int(s.suspended.unwrap_or(0))?,
            ],
        )?;
        if let Some(e) = s.ended {
            let row = live::row_of(&self.conn, &s.session_id)?;
            live::end_row(&self.conn, row, &Over::Ended(e.reason), e.at)?;
        }
        // As a bind would have left it: only the latest session can be current.
        sql(
            "UPDATE used_members SET last_epoch = max(last_epoch, ?3)
             WHERE swarm_id = ?1 AND member_id = ?2",
            params![swarm, member.as_str(), epoch],
        )?;
        let mut stmt = (self.conn)
            .prepare(
                "SELECT s.rowid FROM sessions AS s WHERE s.swarm_id = ?1 AND s.member = ?2
                   AND s.epoch < (SELECT last_epoch FROM used_members
                                    WHERE swarm_id = ?1 AND member_id = ?2)",
            )
            .map_err(|e| sql_err(&e))?;
        let earlier: Result<Vec<i64>, _> = stmt
            .query_map(params![swarm, member.as_str()], |r| r.get(0))
            .map_err(|e| sql_err(&e))?
            .collect();
        for row in earlier.map_err(|e| sql_err(&e))? {
            live::end_row(&self.conn, row, &Over::Replaced, WallMs(0))?;
        }
        // A fixture names only the sessions it needs. The epochs before them had one too.
        for before in 1..epoch.min(64) {
            sql(
                "INSERT INTO past_sessions
                     SELECT ?5, ?1, ?2, ?3, ?6, ?7, 0, NULL, NULL, 0
                     WHERE NOT EXISTS (SELECT 1 FROM past_sessions
                             WHERE swarm_id = ?1 AND member = ?2 AND epoch = ?3)
                         AND NOT EXISTS (SELECT 1 FROM sessions
                             WHERE swarm_id = ?1 AND member = ?2 AND epoch = ?3)
                         AND ?3 < ?4",
                params![
                    swarm,
                    member.as_str(),
                    before,
                    epoch,
                    self.filler_id(before)?,
                    s.owner.to_string(),
                    s.binding,
                ],
            )?;
        }
        Ok(())
    }

    /// The ID of a session that no fixture names.
    fn filler_id(&self, epoch: i64) -> Result<String, StoreError> {
        let rows: i64 = (self.conn)
            .query_row(
                "SELECT coalesce(max(rowid), 0) FROM past_sessions",
                [],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))?;
        let n = (u128::from(rows.unsigned_abs()) << 64) | u128::from(epoch.unsigned_abs());
        Ok(SessionId::from_u128((0x7e57 << 112) | n).to_string())
    }

    pub fn remove_member_sessions(
        &mut self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<(), StoreError> {
        for sql in [
            "DELETE FROM sessions WHERE swarm_id = ?1 AND member = ?2",
            "DELETE FROM past_sessions WHERE swarm_id = ?1 AND member = ?2",
            "UPDATE used_members SET last_epoch = 0 WHERE swarm_id = ?1 AND member_id = ?2",
        ] {
            let of = params![swarm.to_string(), member.as_str()];
            self.conn.execute(sql, of).map_err(|e| sql_err(&e))?;
        }
        Ok(())
    }

    /// Records who committed the swarm's current policy (shadow `baseline_trusted`).
    pub fn seed_policy_committer(
        &mut self,
        swarm: &SwarmId,
        who: &PrincipalRef,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "UPDATE policies SET committed_by = ?2 WHERE swarm_id = ?1",
                params![swarm.to_string(), principal(who)],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Inserts a gap row as a fixture writes it, whatever the window's state; an
    /// observer gap is keyed by `key`, a kernel gap by its reason.
    pub fn seed_gap(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        key: &str,
        g: &swarm_kernel_core::ext_paseo::shadow::GapRow,
    ) -> Result<(), StoreError> {
        let (gap_id, digest) = if g.source == "observer" {
            (format!("observer:{key}"), Some(vec![0u8; 32]))
        } else {
            (format!("kernel:{}", g.reason), None)
        };
        self.conn
            .execute(
                "INSERT INTO paseo_shadow_gaps (window_id, gap_id, source, digest, reason, count,
                   from_ms, to_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    window.to_string(),
                    gap_id,
                    g.source,
                    digest,
                    g.reason,
                    int(g.count)?,
                    int(g.from.0)?,
                    int(g.to.0)?
                ],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Sets a window's capture summary for one run, as a fixture writes it.
    pub fn seed_capture(
        &mut self,
        window: &swarm_kernel_core::ids::WindowId,
        c: &swarm_kernel_core::ext_paseo::shadow::CaptureRow,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO paseo_shadow_captures
                   (window_id, run_id, count, min_ordinal, max_ordinal, duplicates, last_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    window.to_string(),
                    c.run_id,
                    int(c.count)?,
                    int(c.min_ordinal)?,
                    int(c.max_ordinal)?,
                    int(c.duplicates)?,
                    int(c.last_at.0)?
                ],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    pub fn seed_operation(&mut self, op: &OperationRecord) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        record_operation(&tx, op)?;
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Inserts a message and its delivery; assigns the next local admission order and
    /// advances the sequence counter to at least the message's `origin_seq`.
    pub fn seed_message(
        &mut self,
        mut d: DeliveryRecord,
        admitted_at: WallMs,
        content: Vec<u8>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        let m = d.message_id;
        let askers = used::every_driver(&tx)?;
        used::record_in(&tx, &m.swarm, &d.sender, &askers)?;
        used::record_in(&tx, &m.swarm, &d.recipient, &askers)?;
        tx.execute(
            "INSERT INTO seqs (swarm, node, last) VALUES (?1, ?2, ?3)
             ON CONFLICT (swarm, node) DO UPDATE SET last = MAX(last, excluded.last)",
            params![
                m.swarm.to_string(),
                m.origin_node.to_string(),
                int(m.origin_seq.get())?
            ],
        )
        .map_err(|e| sql_err(&e))?;
        tx.execute(
            "INSERT INTO messages (swarm, node, seq, delivery_id, admitted_at, content) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![m.swarm.to_string(), m.origin_node.to_string(), int(m.origin_seq.get())?, d.delivery_id.to_string(), int(admitted_at.0)?, content],
        )
        .map_err(|e| sql_err(&e))?;
        d.admission_order = counter_next(&tx, "admission_order")?;
        let terminal = d.status.state.is_terminal().then_some(admitted_at);
        insert_delivery(&tx, &d, terminal)?;
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Every row of every table, in a fixed order, for before/after comparisons.
    pub fn snapshot(&self) -> Result<String, StoreError> {
        let mut out = self.delivery_snapshot()?;
        out.push_str(&self.snapshot_of(&[
            "principals",
            "paseo_shadow_windows",
            "paseo_shadow_observations",
            "paseo_shadow_attempts",
            "paseo_shadow_aliases",
            "paseo_shadow_aggregates",
            "paseo_shadow_captures",
            "paseo_shadow_proposals",
            "paseo_shadow_scope_changes",
            "paseo_shadow_lineage",
            "paseo_shadow_gaps",
            "operator_passphrase",
            "operator_grants",
            "intents",
            "credentials",
        ])?);
        Ok(out)
    }

    /// Every row of the delivery, control and audit tables: everything but the
    /// principals and the shadow tables (SPEC §13.3: shadow writes never touch these).
    pub fn delivery_snapshot(&self) -> Result<String, StoreError> {
        self.snapshot_of(&[
            "counters",
            "seqs",
            "messages",
            "deliveries",
            "idempotency",
            "audit",
            "operations",
            "swarms",
            "grants",
            "policies",
            "sessions",
            "past_sessions",
            "lanes",
            "swarm_authority",
            "paseo_swarm_transitions",
            "availability",
        ])
    }

    fn snapshot_of(&self, tables: &[&str]) -> Result<String, StoreError> {
        let mut out = String::new();
        for &t in tables {
            let mut stmt = self
                .conn
                .prepare(&format!("SELECT * FROM {t} ORDER BY 1, 2"))
                .map_err(|e| sql_err(&e))?;
            let n = stmt.column_count();
            let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
            out.push_str(t);
            out.push('\n');
            while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
                for i in 0..n {
                    let v: rusqlite::types::Value = row.get(i).map_err(|e| sql_err(&e))?;
                    out.push_str(&format!("{v:?}|"));
                }
                out.push('\n');
            }
        }
        Ok(out)
    }

    /// Audit rows `(at, swarm, delivery_id, kind)` in commit order.
    pub fn audit_rows(&self) -> Result<Vec<AuditView>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT at, swarm, delivery_id, kind FROM audit ORDER BY id")
            .map_err(|e| sql_err(&e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(|e| sql_err(&e))?;
        let mut out = Vec::new();
        for row in rows {
            let (at, swarm, delivery, kind) = row.map_err(|e| sql_err(&e))?;
            out.push((uint(at)?, swarm, delivery, kind));
        }
        Ok(out)
    }

    /// The number of the last audit row, for [`Self::audit_after`].
    pub fn audit_mark(&self) -> Result<i64, StoreError> {
        self.conn
            .query_row("SELECT coalesce(max(id), 0) FROM audit", [], |r| r.get(0))
            .map_err(|e| sql_err(&e))
    }

    /// Audit `(kind, actor, detail)` of the rows after `mark`, in commit order, for tests.
    pub fn audit_after(&self, mark: i64) -> Result<Vec<(String, String, String)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT kind, actor, detail FROM audit WHERE id > ?1 ORDER BY id")
            .map_err(|e| sql_err(&e))?;
        let rows = stmt
            .query_map([mark], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| sql_err(&e))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| sql_err(&e))
    }

    /// Audit `(kind, detail)` in commit order, for tests that check what a row holds
    /// (P3-11b: `capability.check` stores the scope's SHA-256, never the scope).
    pub fn audit_details(&self) -> Result<Vec<(String, String)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT kind, detail FROM audit ORDER BY id")
            .map_err(|e| sql_err(&e))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| sql_err(&e))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| sql_err(&e))
    }
}

impl SqliteStore {
    /// The `operations` row of `key`, uncounted ([`ControlStore::operation`] counts it).
    fn operation_row(&self, key: &OperationKey) -> Result<Option<OperationRecord>, StoreError> {
        self.read(Of::Nobody("operation"), |c| {
            type OpRow = (Vec<u8>, Vec<u8>, i64, Vec<u8>, String, String);
            let row: Option<OpRow> = c
                .query_row(
                    "SELECT params_digest, result, at, request_digest, auth_method, grant_id
                     FROM operations
                     WHERE principal = ?1 AND method = ?2 AND operation_id = ?3",
                    params![
                        principal(&key.principal),
                        key.method,
                        key.operation_id.as_str()
                    ],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            row.map(|(digest, result, at, request, method, grant)| {
                let grant = match grant.as_str() {
                    "" => None,
                    g => Some(GrantId::parse(g).ok_or_else(corrupt)?),
                };
                let auth = match (method.as_str(), grant) {
                    (UNGATED, None) => None,
                    (m, grant) => Some(Auth {
                        method: AuthMethod::parse(m).ok_or_else(corrupt)?,
                        grant,
                    }),
                };
                Ok(OperationRecord {
                    key: key.clone(),
                    params_digest: <[u8; 32]>::try_from(digest.as_slice())
                        .map_err(|_| corrupt())?,
                    request_digest: match request.as_slice() {
                        [] => None,
                        d => Some(<[u8; 32]>::try_from(d).map_err(|_| corrupt())?),
                    },
                    result,
                    at: WallMs(uint(at)?),
                    auth,
                })
            })
            .transpose()
        })
    }
}
