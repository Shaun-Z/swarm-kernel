//! The I/O seams of the kernel. `core` defines them; concrete implementations live in
//! the store, transport and binary crates, and deterministic ones in `testkit`.

use crate::delivery::{DeliveryState, DeliveryStatus};
use crate::fingerprint::Fingerprint;
use crate::ids::{
    DeliveryId, Epoch, IdempotencyKey, LeaseEpoch, MemberId, MessageId, NodeId, Seq, SwarmId,
};

/// Milliseconds since the Unix epoch, UTC. Only for persisted deadlines and display.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WallMs(pub u64);

/// Milliseconds on a monotonic clock with an arbitrary per-process origin.
/// Never persisted: its origin resets with the process (ADR 034151 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoMs(pub u64);

/// Two clocks, so tests can drive wall-clock jumps and monotonic time independently.
pub trait Clock: Send + Sync {
    /// UTC wall clock. May jump in either direction.
    fn wall(&self) -> WallMs;
    /// Monotonic clock. Never goes backwards within a process.
    fn monotonic(&self) -> MonoMs;
}

/// Failure of the randomness source. Callers must refuse the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the randomness source failed")]
pub struct RandomError;

/// Cryptographically secure randomness for tokens, nonces and identifiers.
pub trait RandomSource: Send + Sync {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError>;
}

/// A fault injected by a [`FaultInjector`] at a named failpoint.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("injected fault at failpoint {point}")]
pub struct InjectedFault {
    pub point: &'static str,
}

/// Named failpoints around every durable write and driver call (phase-1 crash tests).
/// Production uses [`NoFaults`].
pub trait FaultInjector: Send + Sync {
    fn check(&self, point: &'static str) -> Result<(), InjectedFault>;
}

/// The production injector: never fails.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFaults;

impl FaultInjector for NoFaults {
    fn check(&self, _point: &'static str) -> Result<(), InjectedFault> {
        Ok(())
    }
}

/// Storage failures. Details stay internal; the wire sees `corrupt_store` or `internal`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("stored data failed an integrity check")]
    Corrupt,
    #[error("the expected state did not match the stored state")]
    Conflict,
    #[error("a sequence space is exhausted")]
    Exhausted,
    #[error(transparent)]
    Injected(#[from] InjectedFault),
    #[error("storage is unavailable")]
    Unavailable,
}

/// A message being admitted. The store allocates `origin_seq` and the delivery in one
/// transaction (ADR 034151 §1, §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub swarm: SwarmId,
    pub origin_node: NodeId,
    pub sender: MemberId,
    pub recipient: MemberId,
    pub idempotency_key: IdempotencyKey,
    pub fingerprint: Fingerprint,
    pub delivery_id: DeliveryId,
    pub admitted_at: WallMs,
    pub expires_at: WallMs,
    /// Opaque, already-validated message content as the store should keep it.
    pub content: Vec<u8>,
}

/// Result of [`LedgerStore::admit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitOutcome {
    /// Newly admitted; the delivery is `queued`.
    Admitted {
        message_id: MessageId,
        delivery_id: DeliveryId,
    },
    /// The idempotency key was seen with the same fingerprint: the original result.
    Duplicate {
        message_id: MessageId,
        delivery_id: DeliveryId,
    },
    /// The idempotency key was seen with a different fingerprint.
    FingerprintConflict,
}

/// A persisted delivery as the outbox sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub delivery_id: DeliveryId,
    pub message_id: MessageId,
    pub sender: MemberId,
    pub recipient: MemberId,
    pub status: DeliveryStatus,
    /// 0 until the first lease.
    pub lease_epoch: u64,
    /// The current lease is open (SPEC §7.1). Stored, never inferred: stores maintain
    /// it on every transition with [`crate::delivery::lease_open_after`].
    pub lease_open: bool,
    pub expires_at: WallMs,
}

/// An audit line written in the same transaction as a state change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub kind: &'static str,
    pub detail: String,
}

/// The append-only ledger of admitted messages (ADR 034151 §5).
pub trait LedgerStore {
    /// Admits a message atomically: idempotency lookup, `origin_seq` allocation, the
    /// message row, its delivery (`queued`) and the audit event.
    fn admit(&mut self, admission: Admission) -> Result<AdmitOutcome, StoreError>;

    /// The highest allocated `origin_seq` for (swarm, node), if any.
    fn last_seq(&self, swarm: &SwarmId, node: &NodeId) -> Result<Option<Seq>, StoreError>;
}

/// The delivery table derived from the ledger (transactional outbox).
pub trait OutboxStore {
    fn delivery(&self, id: &DeliveryId) -> Result<Option<DeliveryRecord>, StoreError>;

    /// Deliveries of a swarm in the given states, in admission order.
    fn deliveries_in(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError>;

    /// Compare-and-set: applies `next` only if the stored status and lease epoch still
    /// equal `expected` / `expected_lease`. Writes `audit` in the same transaction.
    fn transition(
        &mut self,
        id: &DeliveryId,
        expected: DeliveryStatus,
        expected_lease: u64,
        next: DeliveryStatus,
        next_lease: Option<LeaseEpoch>,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;

    /// Writes an audit event for `id` that changes no state, such as a `driver.report`
    /// refused with `conflict` on a terminal delivery (SPEC §7.1).
    fn write_audit(&mut self, id: &DeliveryId, audit: AuditEvent) -> Result<(), StoreError>;
}

/// A bound session as seen by stores and authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub swarm: SwarmId,
    pub member: MemberId,
    pub epoch: Epoch,
}
