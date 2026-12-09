//! The store backends a [`Harness`](crate::harness::Harness) can run on, so the same
//! service tests and vectors exercise both `MemoryStore` and `SqliteStore`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::traits::{
    DeliveryRecord, FaultInjector, OperationRecord, PolicyRecord, SessionRecord, SwarmRecord,
    WallMs,
};
use swarm_kernel_server::Store;
use swarm_kernel_store::{SqliteStore, points as sql_points};

use crate::fakes::Failpoints;
use crate::store::MemoryStore;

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
    /// Every row, for before/after comparisons.
    fn snapshot_text(&self) -> String;
    /// Number of audit events.
    fn audit_len(&self) -> usize {
        self.audit_view().len()
    }
    /// Audit events `(at, swarm, delivery_id, kind)` in commit order.
    fn audit_view(&self) -> Vec<swarm_kernel_store::AuditView>;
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

impl FixtureStore for MemoryStore {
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
    fn create(faults: Arc<Failpoints>) -> Result<Self, String> {
        let dir = temp_store_dir()?;
        SqliteStore::open(&dir, faults as Arc<dyn FaultInjector>).map_err(err)
    }
    fn reopen(self, faults: Arc<Failpoints>) -> Result<Self, String> {
        let dir = self.dir().ok_or("store directory")?.to_path_buf();
        drop(self);
        SqliteStore::open(&dir, faults as Arc<dyn FaultInjector>).map_err(err)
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
    fn audit_view(&self) -> Vec<swarm_kernel_store::AuditView> {
        self.audit_rows().unwrap_or_default()
    }
    fn temp_dir(&self) -> Option<PathBuf> {
        self.dir().map(Path::to_path_buf)
    }
    fn set_corrupt(&mut self, faults: &Failpoints, on: bool) {
        if on {
            faults.arm(sql_points::INTEGRITY, u32::MAX);
        } else {
            faults.disarm(sql_points::INTEGRITY);
        }
    }
}
