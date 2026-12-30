//! The I/O seams of the kernel. `core` defines them; concrete implementations live in
//! the store, transport and binary crates, and deterministic ones in `testkit`.

use crate::authority::AuthorityRecord;
use crate::availability::{AvailabilityWrite, Deadline, Hold};
use crate::delivery::{DeliveryState, DeliveryStatus};
use crate::ext_paseo::switch::{Registration, damages_a_record_only};
use crate::fingerprint::Fingerprint;
use crate::ids::{
    CredentialId, DeliveryId, DriverId, Epoch, IdempotencyKey, LeaseEpoch, MemberId, MessageId,
    NodeId, ObserverId, OperationId, OperatorId, ProjectId, Seq, SessionId, SwarmId, TeamId,
};
use std::collections::BTreeSet;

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

/// Can only be made by [`StoreError::corrupt`] and [`StoreError::missing`]: `clippy.toml`
/// refuses those outside the stores, which record whose the damage is (SPEC §15.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsound {
    missing: bool,
    unproven: Option<CredentialId>,
    epochs: Option<Epochs>,
}

/// What a ledger says of the epochs of one member, in three places that must agree (SPEC §15.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Epochs {
    pub member: MemberId,
    /// Of its open session.
    pub live: Option<u64>,
    /// The highest one of its sessions that are over.
    pub past: Option<u64>,
    /// The one stored with its ID. `None`: the ID has no record, or the number does not read.
    pub last: Option<u64>,
}

impl std::fmt::Display for Epochs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = |n: Option<u64>| n.map_or_else(|| "none".to_owned(), |n| n.to_string());
        write!(
            f,
            "the stored session epochs of member {} do not agree: open session {}, highest past \
             session {}, last_epoch {}; no new session until they do",
            self.member,
            shown(self.live),
            shown(self.past),
            shown(self.last)
        )
    }
}

impl StoreError {
    /// Only for a store that met a row it cannot use, and for tests.
    pub const fn corrupt() -> Self {
        StoreError::Corrupt(Unsound {
            missing: false,
            unproven: None,
            epochs: None,
        })
    }

    /// Only for a store that did not find a row that another row needs. The caller gets
    /// the same answer as for damage, but nothing says which of the two rows is wrong, so
    /// it is nobody's damage (SPEC §15.11).
    pub const fn missing() -> Self {
        StoreError::Corrupt(Unsound {
            missing: true,
            unproven: None,
            epochs: None,
        })
    }

    /// The same error, met because nothing proves the end of `credential`, which is to end
    /// in the refused write: the operator's log names it (SPEC §15.11).
    #[must_use]
    pub fn unproven(self, credential: Option<CredentialId>) -> Self {
        match self {
            StoreError::Corrupt(u) => StoreError::Corrupt(Unsound {
                unproven: credential,
                ..u
            }),
            other => other,
        }
    }

    /// The same error, met because the epochs of a member do not agree: the operator's log
    /// names them.
    #[must_use]
    pub fn with_epochs(self, epochs: Epochs) -> Self {
        match self {
            StoreError::Corrupt(u) => StoreError::Corrupt(Unsound {
                epochs: Some(epochs),
                ..u
            }),
            other => other,
        }
    }

    pub const fn epochs(&self) -> Option<&Epochs> {
        match self {
            StoreError::Corrupt(u) => u.epochs.as_ref(),
            _ => None,
        }
    }

    pub const fn unproven_credential(&self) -> Option<CredentialId> {
        match self {
            StoreError::Corrupt(u) => u.unproven,
            _ => None,
        }
    }

    pub const fn is_missing(&self) -> bool {
        matches!(self, StoreError::Corrupt(Unsound { missing: true, .. }))
    }
}

/// Storage failures. Details stay internal; the wire sees `corrupt_store` or `internal`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("stored data failed an integrity check")]
    Corrupt(Unsound),
    #[error("the expected state did not match the stored state")]
    Conflict,
    /// The acting principal is unknown, or was revoked after its credential was checked.
    #[error("the principal is unknown or revoked")]
    Revoked,
    /// A session an authorization relied on is no longer current
    /// ([`PrincipalStore::rely_on_sessions`]). Nothing was written.
    #[error("a session the authorization relied on has ended")]
    NotLive,
    /// The secret that approved this is no longer the operator's
    /// ([`OperatorStore::rely_on_secret`](crate::operator::OperatorStore::rely_on_secret)).
    /// Nothing was written.
    #[error("the passphrase was changed meanwhile")]
    SecretChanged,
    #[error("a sequence space is exhausted")]
    Exhausted,
    /// A lifecycle write would issue a credential above the limits of
    /// [`NewCredential`](crate::credential::NewCredential). Nothing was written.
    #[error("the credential limit is reached")]
    CredentialLimit,
    /// A switch step on a created Swarm, which never switches (SPEC §15.12).
    #[error("a created swarm never switches")]
    CreatedSwarm,
    /// A switch to `kernel` while messages from before the hand-back wait or are leased (SPEC
    /// §14.9). `until` is the latest end of their time. Nothing was written.
    #[error("{count} messages from before the hand-back are open")]
    OpenDeliveries { count: u64, until: WallMs },
    #[error(transparent)]
    Injected(#[from] InjectedFault),
    /// Another process of this kernel home kept the write lock for the whole time that a write
    /// waits. The write has not begun.
    #[error("another process is writing to the ledger")]
    Locked,
    /// A read or a write failed for a reason that says nothing about the stored data: the disk,
    /// the memory, another process. It can work the next time.
    #[error("storage is unavailable")]
    Unavailable,
    /// SQLite refused for a reason that nobody expects here. It can be damage.
    #[error("storage failed for an unexpected reason")]
    Unplaced,
}

impl StoreError {
    /// Whether this only says that the ledger could not be read just now. Then nobody knows who
    /// is calling. Whatever cannot be placed counts as damage (SPEC §15.3).
    #[must_use]
    pub const fn is_passing(&self) -> bool {
        matches!(self, Self::Unavailable | Self::Locked | Self::Injected(_))
    }
}

/// A message being admitted. The store allocates `origin_seq` and the delivery in one
/// transaction (ADR 034151 §1, §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub swarm: SwarmId,
    pub origin_node: NodeId,
    pub sender: MemberId,
    /// The sender's session, for the audit event.
    pub sender_session: (SessionId, Epoch),
    pub recipient: MemberId,
    pub idempotency_key: IdempotencyKey,
    pub fingerprint: Fingerprint,
    pub delivery_id: DeliveryId,
    pub admitted_at: WallMs,
    pub expires_at: WallMs,
    /// The recipient cannot work: the message starts held (SPEC §14.15).
    pub hold: Option<Hold>,
    /// Opaque, already-validated message content as the store should keep it.
    pub content: Vec<u8>,
    /// Queue caps checked in the admission transaction, after the idempotency lookup.
    pub limits: QueueLimits,
    /// Idempotency keys admitted before this time are outside the window (SPEC §8)
    /// and no longer match.
    pub remember_since: WallMs,
}

impl Admission {
    /// The detail of `message.admitted`: what stays of the message after retention.
    pub fn audit_detail(&self, message: &MessageId) -> String {
        let (session, epoch) = &self.sender_session;
        format!(
            "origin_node {} origin_seq {} from {} session {session} epoch {} to {}",
            message.origin_node,
            message.origin_seq.get(),
            self.sender,
            epoch.get(),
            self.recipient
        )
    }
}

/// Caps on non-terminal deliveries (`queued`, `dispatching`, `uncertain`) (SPEC §7.1
/// `message.send` rule 6, ATK-010). Admission beyond any cap is refused with `busy`.
/// Sender and recipient caps count within the message's swarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLimits {
    pub per_sender: u32,
    pub per_recipient: u32,
    pub per_swarm: u32,
    pub per_kernel: u32,
}

impl QueueLimits {
    /// The highest `per_swarm` a configuration may set: the hand-back record's
    /// delivery cap and the `to: native` manifest bound rest on it (SPEC §14.10,
    /// Lead ruling #1519).
    pub const MAX_PER_SWARM: u32 = 4_096;

    /// States that occupy queue capacity.
    pub const OCCUPYING: [DeliveryState; 3] = [
        DeliveryState::Queued,
        DeliveryState::Dispatching,
        DeliveryState::Uncertain,
    ];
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
    /// A queue cap is reached; nothing was written and no `origin_seq` was used.
    QueueFull,
}

/// A persisted delivery as the outbox sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub delivery_id: DeliveryId,
    pub message_id: MessageId,
    pub sender: MemberId,
    pub recipient: MemberId,
    pub status: DeliveryStatus,
    /// It is in the history of its recipient: it was leased, listed by `message.inbox` or
    /// acknowledged (SPEC §15.9). Set in that transaction and never cleared. A lease that its
    /// driver gave back leaves it, so it does not say that the recipient could read the message.
    pub in_history: bool,
    /// The kernel itself gave the message to its recipient, in an answer to
    /// `message.inbox`, `message.get` or `message.list` (SPEC §15.9). Written before that
    /// answer and never cleared. Only a delivery `in_history` has it.
    pub exposed: bool,
    /// 0 until the first lease.
    pub lease_epoch: u64,
    /// The current lease is open (SPEC §7.1). Stored, never inferred: stores maintain
    /// it on every transition with [`crate::delivery::lease_open_after`].
    pub lease_open: bool,
    /// The driver that holds or last held the lease; `None` until the first lease.
    pub lease_holder: Option<DriverRef>,
    /// Local admission order: the position of this admission among every admission
    /// this kernel committed, across swarms (SPEC §7.1 `driver.lease`). Assigned and
    /// persisted by the store at admission; equals `origin_seq` order within one
    /// (swarm, origin node).
    pub admission_order: u64,
    pub expires_at: WallMs,
    /// Set from the first time the message waited for a member that cannot work (SPEC
    /// §14.15).
    pub hold: Option<Hold>,
    /// Its deduplication domain and the stranded mark (SPEC §15.9).
    pub domain: crate::binding::DeliveryDomain,
    /// A stolen token vouched for its sender (SPEC §12.2 "A leaked token"), and it was
    /// `handed_off` then: it is not in the inbox any more, and nobody acknowledges it.
    pub withdrawn: bool,
}

impl DeliveryRecord {
    pub fn deadline(&self) -> Deadline {
        Deadline {
            expires_at: self.expires_at,
            hold: self.hold,
        }
    }
}

/// An audit line written in the same transaction as a state change. Stores persist it
/// with the transaction's wall time (`at`, UTC ms from the kernel clock, never the
/// database's), the swarm it concerns and, if any, the delivery (SPEC §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub kind: &'static str,
    pub detail: String,
}

/// Who made the call that wrote an audit event (SPEC §8). It is a record: nothing decides
/// on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    /// The principal of the connection, or the operator whose secret an offline command
    /// verified.
    Principal(PrincipalRef),
    /// An offline command that verified no operator.
    LocalCli,
    /// The kernel itself: its start, its timers and its retention.
    Kernel,
}

/// The events that are the kernel's own, whoever makes the call that writes them: a time
/// that ran out or an authorization that was lost, which a call can be the first to notice,
/// and what the kernel cleans up by itself. An event that a call can also cause is not here,
/// like the lapse of a lease ([`PrincipalStore::kernel_acts`]).
const KERNELS_OWN: [&str; 7] = [
    "credential.expired",
    "delivery.authorization_lost",
    "delivery.deadline",
    "intent.expired",
    "member.proposal_expired",
    "operator.grant.purged",
    "operator.passphrase.nobodys_deleted",
];

impl Actor {
    /// The actor of an event of `kind` that a write of `self` records. Both stores ask
    /// here, because one transaction can hold events of the caller and of the kernel.
    pub fn of(self, kind: &str) -> Actor {
        if KERNELS_OWN.contains(&kind) {
            Actor::Kernel
        } else {
            self
        }
    }

    /// The actor once an offline command has verified `operator`.
    #[must_use]
    pub fn verified(self, operator: OperatorId) -> Actor {
        match self {
            Actor::LocalCli => Actor::Principal(PrincipalRef::Operator(operator)),
            actor => actor,
        }
    }
}

impl std::fmt::Display for Actor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Actor::Principal(id) => id.fmt(f),
            Actor::LocalCli => f.write_str("local:cli"),
            Actor::Kernel => f.write_str("kernel"),
        }
    }
}

/// An unreadable or contradictory stored row that a read met.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Damage {
    pub whose: Whose,
    /// The kind of row, for the operator's log.
    pub kind: &'static str,
}

impl Damage {
    /// Damage of a `kind` row of `swarm`: of the Swarm, or only of one record of it.
    pub fn of(swarm: SwarmId, kind: &'static str) -> Self {
        let whose = if damages_a_record_only(kind) {
            Whose::Record(swarm)
        } else {
            Whose::Swarm(swarm)
        };
        Self { whose, kind }
    }
}

/// Whose a damaged row is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Whose {
    Swarm(SwarmId),
    /// One record of the Swarm that stands for itself. Nothing decides with it who may send, so the record
    /// is not shown and the Swarm goes on (SPEC §15.11).
    Record(SwarmId),
    /// The row belongs to no Swarm, or its Swarm cannot be read either.
    Nobody,
    /// Something every Swarm needs: a list that cannot be read on, or a shared number.
    All,
    /// A login met the row. Nobody is authenticated yet, so no Swarm is held to account,
    /// whatever the row says (SPEC §15.11).
    Login,
    /// A write of the Swarm was refused because a row that would prove the end of this
    /// credential is missing. That marks no Swarm, but the log names the credential.
    Unproven(SwarmId, CredentialId),
}

/// Damage to one Swarm's rows, so the service can stop serving that Swarm alone (SPEC
/// §15.11 "A damaged Swarm").
pub trait DamageStore {
    /// The damaged rows reads have met since the last call. Never a missing row, a
    /// failed write or a value of a request.
    fn take_damage(&self) -> BTreeSet<Damage>;

    /// The lists over all Swarms and the retention passes leave out `swarms` from now
    /// on. The expiry of credentials keeps them: it only removes power.
    fn leave_out(&mut self, swarms: &BTreeSet<SwarmId>);

    /// Whose request the reads serve until the next call; `None` for the kernel's own
    /// work. To a reader without the Swarm of a damaged row, that row is a missing one:
    /// the read finds nothing and records no damage (SPEC §15.11). Sound rows are read
    /// as always, so a forgotten reader refuses and never gives access.
    fn read_as(&mut self, reader: Option<Reader>);

    /// Whether damage of `swarm` must look like a missing row to the current reader.
    /// Also when that cannot be read.
    fn conceals(&self, swarm: &SwarmId) -> bool;

    /// What else the log says of the damage met since the last call, one line each.
    fn take_details(&self) -> BTreeSet<String> {
        BTreeSet::new()
    }

    /// With `true`, all reads from now on see the same commit, until a write, and the reads after
    /// it see the next one. So what another process changes between two reads is no contradiction.
    /// `false` ends that. Returns what it was before.
    fn read_together(&self, _together: bool) -> bool {
        false
    }

    /// Runs `read`, whose reads all see the same commit ([`Self::read_together`]).
    fn as_one_read<T>(&self, read: impl FnOnce() -> T) -> T
    where
        Self: Sized,
    {
        /// Puts back what was there before, also when `read` unwinds.
        struct Before<'a, S: DamageStore>(&'a S, bool);
        impl<S: DamageStore> Drop for Before<'_, S> {
            fn drop(&mut self) {
                self.0.read_together(self.1);
            }
        }
        let _before = Before(self, self.read_together(true));
        read()
    }

    /// Records what an earlier [`Self::take_damage`] took.
    fn put_damage(&self, damage: BTreeSet<Damage>);

    /// Runs `login`, which nobody is authenticated for yet: damage it meets in any row
    /// marks no Swarm ([`Whose::Login`]). A login that succeeds has passed the damage
    /// over, so a row that names no Swarm is logged as one, not as the reason of a refusal.
    fn at_login<T>(&self, login: impl FnOnce() -> Option<T>) -> Option<T>
    where
        Self: Sized,
    {
        let mut all = self.take_damage();
        let out = self.as_one_read(login);
        all.extend(self.take_damage().into_iter().map(|d| match d.whose {
            Whose::Nobody if out.is_some() => d,
            _ => Damage {
                whose: Whose::Login,
                ..d
            },
        }));
        self.put_damage(all);
        out
    }
}

/// The Swarms a request may touch: `scopes`, and the stored grants of `principal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    pub principal: PrincipalRef,
    pub scopes: BTreeSet<SwarmId>,
}

/// The append-only ledger of admitted messages (ADR 034151 §5).
pub trait LedgerStore {
    /// Uncertain deliveries after the given admission order, oldest first.
    /// Includes message admission time without loading its content.
    fn uncertain_deliveries(
        &self,
        swarm: &SwarmId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(DeliveryRecord, WallMs)>, StoreError>;
    /// Admits a message in one transaction, in this order: idempotency lookup (keys
    /// admitted before `remember_since` no longer match), queue caps (refusal writes
    /// nothing), then `origin_seq` allocation, the next local `admission_order`, the
    /// message row, its delivery (`queued`) and the audit event. On any error nothing
    /// is written and no `origin_seq` is used.
    fn admit(&mut self, admission: Admission) -> Result<AdmitOutcome, StoreError>;

    /// The (swarm, node) sequence counter: the highest allocated `origin_seq`, or the
    /// host's number the node's kernel took over at a switch when that is higher
    /// (SPEC §14.9), if any.
    fn last_seq(&self, swarm: &SwarmId, node: &NodeId) -> Result<Option<Seq>, StoreError>;

    /// One bounded retention pass (SPEC §8, 20fa43a), in one transaction. Deletes at
    /// most `max` messages, oldest terminal first, each together with its delivery
    /// row and its idempotency row, and only when both hold: its delivery became
    /// terminal before `terminal_before`, and it was admitted before
    /// `admitted_before` (callers pass a time at least the idempotency window ago).
    /// Never touches non-terminal deliveries, sequence counters, local admission
    /// order or audit events. Adds one audit event with the count and the
    /// `origin_seq` ranges, never content, at wall time `at` — only when it removed at
    /// least one message (SPEC §8, b7513bd).
    fn prune(
        &mut self,
        terminal_before: WallMs,
        admitted_before: WallMs,
        max: u64,
        at: WallMs,
    ) -> Result<PruneReport, StoreError>;
}

/// What a retention pass removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub messages: u64,
    /// Removed `origin_seq` range (lowest, highest) per (swarm, origin node).
    pub ranges: Vec<(SwarmId, NodeId, Seq, Seq)>,
}

/// One compare-and-set delivery change inside [`OutboxStore::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionWrite {
    pub delivery_id: DeliveryId,
    /// The stored status and lease epoch must still equal these.
    pub expected: DeliveryStatus,
    pub expected_lease: u64,
    pub next: DeliveryStatus,
    /// The change closes the current lease whatever state it reaches (Lead #224
    /// N1): a retryable refusal, `not_attempted` or an idempotent lapse whose
    /// delivery strands straight to `uncertain`. Otherwise stores keep `lease_open`
    /// by [`crate::delivery::lease_open_after`].
    pub close_lease: bool,
    /// A new lease: the epoch (current + 1) and the driver that holds it.
    pub lease: Option<(LeaseEpoch, DriverRef)>,
    /// The delivery returns to a queue that is held (SPEC §14.15): its new deadline.
    pub deadline: Option<Deadline>,
    /// A new deduplication domain record (SPEC §15.9): set by a lease, released, or
    /// stranded. `None` keeps the stored one.
    pub domain: Option<crate::binding::DeliveryDomain>,
    pub audit: AuditEvent,
    /// A second audit event of the same change, recorded with the same delivery
    /// (Lead #243): the `delivery.stranded` of a strand merged into another
    /// settlement of the delivery in one write.
    pub also_audit: Option<AuditEvent>,
    /// Effective wall time of the change; stores record it as the time a delivery
    /// became terminal (retention, SPEC §8).
    pub at: WallMs,
}

impl TransitionWrite {
    /// Whether the change rests on the recipient's having a session (SPEC §15.9): a lease ends
    /// in `uncertain`, and the delivery is not stranded. The store requires that the recipient
    /// still has one, inside the transaction: `principal revoke` can end it in another process
    /// after the plan, and strands no delivery whose lease is open.
    #[must_use]
    pub fn needs_session(&self, stored: &crate::binding::DeliveryDomain) -> bool {
        self.expected.state == DeliveryState::Dispatching
            && self.next.state == DeliveryState::Uncertain
            && !self.domain.as_ref().unwrap_or(stored).stranded
    }

    /// Whether the change would hand out a stranded delivery again, or let it wait for that
    /// (SPEC §15.9). `principal revoke` can strand it in another process after the plan, which
    /// changes neither its state nor its lease.
    #[must_use]
    pub fn revives(&self, stored: &crate::binding::DeliveryDomain) -> bool {
        stored.stranded
            && matches!(
                self.next.state,
                DeliveryState::Queued | DeliveryState::Dispatching
            )
    }

    /// Whether the change puts the message into the history of its recipient (SPEC §15.9): a
    /// lease and an acknowledgement.
    #[must_use]
    pub fn enters_history(&self) -> bool {
        self.lease.is_some() || self.next.state == DeliveryState::Consumed
    }
}

/// The first time that the kernel gives a message to its recipient (SPEC §15.9): the mark
/// `exposed`, with `in_history`, and nothing else about the delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExposeWrite {
    pub delivery_id: DeliveryId,
    /// The stored status must still equal this one.
    pub expected: DeliveryStatus,
    pub audit: AuditEvent,
    pub at: WallMs,
}

/// The delivery table derived from the ledger (transactional outbox).
pub trait OutboxStore {
    fn delivery(&self, id: &DeliveryId) -> Result<Option<DeliveryRecord>, StoreError>;

    /// Whether the log says that the delivery was stranded because its sender ended
    /// ([`SENDER_ENDED`](crate::delivery::SENDER_ENDED)). It only tells a human why.
    fn stranded_with_its_sender(&self, id: &DeliveryId) -> Result<bool, StoreError>;

    /// Deliveries of a swarm in the given states, in admission order.
    fn deliveries_in(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError>;

    /// As [`Self::deliveries_in`], for `states` that are not terminal, and without reading a
    /// settled delivery. What this costs does not grow with the history. A damaged row of a
    /// settled delivery stays unnoticed here (SPEC §15.11), so it is for the reads that the
    /// kernel makes all the time, not for one that decides about a whole Swarm.
    fn deliveries_open(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError>;

    /// `queued` and `dispatching` deliveries of every swarm whose `expires_at` is at
    /// or before `now`, and stranded `uncertain` ones (SPEC §15.9 "The deadline
    /// settles a stranded delivery"), in local admission order (stores index
    /// `expires_at`).
    fn deliveries_due(&self, now: WallMs) -> Result<Vec<DeliveryRecord>, StoreError>;

    /// Applies every write in one transaction, all or nothing: each is a compare-and-set
    /// on status and lease epoch (any mismatch fails the whole call with
    /// [`StoreError::Conflict`]), maintains `lease_open` with
    /// [`crate::delivery::lease_open_after`], and writes its audit event. The
    /// `availability` changes (SPEC §14.15) and `operation`, if given, are recorded in
    /// the same transaction.
    fn apply(
        &mut self,
        writes: &[TransitionWrite],
        availability: &[AvailabilityWrite],
        operation: Option<OperationRecord>,
    ) -> Result<(), StoreError>;

    /// The first `max` messages to `member` whose delivery is `queued`, `dispatching`,
    /// `handed_off` or `uncertain`, in local admission order, starting after the message
    /// `after`. When retention removed that one, they start after the last message of its
    /// node before it: everything admitted earlier was handled or is listed again.
    fn inbox(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        after: Option<&MessageId>,
        max: usize,
    ) -> Result<Vec<StoredMessage>, StoreError>;

    /// Commits what one read of a session does, in one transaction and all or nothing:
    /// `settled` as [`Self::apply`] does, and the marks of `exposed`, each a
    /// compare-and-set on the status ([`StoreError::Conflict`]) with its audit event.
    fn expose(
        &mut self,
        exposed: &[ExposeWrite],
        settled: &[TransitionWrite],
    ) -> Result<(), StoreError>;

    /// The lease service order of one recipient lane: for each sender, the position
    /// of its most recent lease to `recipient` (higher is more recent). Stores record
    /// it in the transaction of every write that issues a lease (SPEC §7.1 fairness).
    fn lane_order(
        &self,
        swarm: &SwarmId,
        recipient: &MemberId,
    ) -> Result<std::collections::BTreeMap<MemberId, u64>, StoreError>;

    /// Writes an audit event for `id`, at wall time `at`, that changes no state, such
    /// as a `driver.report` refused with `conflict` on a terminal delivery (SPEC §7.1).
    fn write_audit(
        &mut self,
        id: &DeliveryId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError>;
}

/// The driver principal that holds or last held a lease, with the `idempotent_deliver`
/// capability it declared when it took the lease (it decides the lapse rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverRef {
    pub driver: DriverId,
    pub idempotent_deliver: bool,
    /// The Swarm's `driver_epoch` the lease was issued under (SPEC §14.2).
    pub driver_epoch: u64,
    /// The leasing principal's `attach_epoch` (SPEC §15.4).
    pub attach_epoch: u64,
}

/// A message as stored: its delivery plus the opaque content given at admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMessage {
    pub delivery: DeliveryRecord,
    pub admitted_at: WallMs,
    pub content: Vec<u8>,
}

/// Reads of the ledger (committed data only). Separate from [`LedgerStore`] so read
/// paths need no `&mut`.
pub trait MessageStore {
    /// When the message was admitted, without reading its content.
    fn admitted_at(&self, id: &MessageId) -> Result<Option<WallMs>, StoreError>;

    fn message(&self, id: &MessageId) -> Result<Option<StoredMessage>, StoreError>;

    /// The first `max` messages of a swarm ordered by (`origin_node`, `origin_seq`),
    /// starting after `after` (exclusive) when given. Fewer than `max` are the last ones.
    fn messages_after(
        &self,
        swarm: &SwarmId,
        after: Option<&MessageId>,
        max: usize,
    ) -> Result<Vec<StoredMessage>, StoreError>;

    /// Gives `each` every unsettled message whose admission the ledger still remembers,
    /// for the check of a start (SPEC §15.11). A sender that used the key again after the
    /// idempotency window has replaced what was remembered of the older message.
    fn admissions_at_start(&self, each: &mut dyn FnMut(AdmittedOnce)) -> Result<(), StoreError>;
}

/// What the ledger says twice about an unsettled message.
#[derive(Clone, Debug)]
pub struct AdmittedOnce {
    pub swarm: SwarmId,
    /// The sender of the delivery is the one that the message was admitted from.
    pub same_sender: bool,
    /// As text: the row may be damaged.
    pub recipient: String,
    pub content: Vec<u8>,
    /// The fingerprint of the admitted request.
    pub fingerprint: Vec<u8>,
}

/// Who performed an idempotent operation: the authenticated principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalRef {
    Operator(OperatorId),
    Driver(DriverId),
    /// 0.2 (SPEC §13.2): submits shadow observations only.
    Observer(ObserverId),
    /// 0.4 (SPEC §15.2, §15.3): a session credential, acting for one member's
    /// session with at most the member's rights.
    Session(crate::ids::CredentialId),
}

impl PrincipalRef {
    /// Whether the principal is created under an operator (drivers and observers).
    pub fn has_operator(&self) -> bool {
        matches!(self, PrincipalRef::Driver(_) | PrincipalRef::Observer(_))
    }

    /// The principal kind as written in audit details and the store.
    pub fn kind(&self) -> &'static str {
        match self {
            PrincipalRef::Operator(_) => "operator",
            PrincipalRef::Driver(_) => "driver",
            PrincipalRef::Observer(_) => "observer",
            PrincipalRef::Session(_) => "session",
        }
    }
}

impl std::fmt::Display for PrincipalRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrincipalRef::Operator(id) => id.fmt(f),
            PrincipalRef::Driver(id) => id.fmt(f),
            PrincipalRef::Observer(id) => id.fmt(f),
            PrincipalRef::Session(id) => id.fmt(f),
        }
    }
}

/// Key of an idempotent operation (SPEC §7.1): (principal, method, `operation_id`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationKey {
    pub principal: PrincipalRef,
    pub method: &'static str,
    pub operation_id: OperationId,
}

/// A committed operation: the digest of its params and its encoded result, returned
/// again for an identical retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRecord {
    pub key: OperationKey,
    pub params_digest: [u8; 32],
    /// The SPEC §12.4 request digest of the params as received (`operation.lookup`,
    /// SPEC §14.2); `None` for operations committed before store version 6.
    pub request_digest: Option<[u8; 32]>,
    pub result: Vec<u8>,
    /// Wall time of the operation; also the time of the audit event written with it.
    pub at: WallMs,
    /// How a gated operation was authorized (SPEC §12.4 "Recording"); `None` for
    /// methods that are never gated.
    pub auth: Option<crate::operator::Auth>,
}

/// A registered swarm (SPEC §7.1 `paseo.swarm.register`). `locator` is opaque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmRecord {
    pub swarm_id: SwarmId,
    pub project_id: ProjectId,
    pub locator: String,
    pub team_id: TeamId,
}

/// A Swarm `swarm.create` makes, written first in its lifecycle transaction (SPEC
/// §15.5 steps 0 and 3): the store re-reads the calling operator and refuses with
/// [`StoreError::Revoked`] when it was revoked, or rotated past `credential_epoch`,
/// since the request authenticated; a natural-key hit, or another Project for the
/// same locator, is [`StoreError::Conflict`].
/// The Swarm joins the scopes of the operator and of every live principal created
/// under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSwarm {
    pub swarm: SwarmRecord,
    pub authority: AuthorityRecord,
    pub operator: crate::ids::OperatorId,
    /// The operator's credential epoch at authentication; `None` only for
    /// in-process callers in tests, which skip the rotation check.
    pub credential_epoch: Option<u64>,
}

/// A committed policy snapshot. `policy` is its canonical JSON (JCS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRecord {
    pub swarm: SwarmId,
    pub revision: u64,
    pub digest: String,
    pub policy_digest: String,
    pub policy: Vec<u8>,
    pub committed_at: WallMs,
}

/// The `policy_digest` of a policy (SPEC §7.1), from its canonical JSON as stored.
pub fn policy_digest(canonical: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    let mut text = "sha256:".to_owned();
    for byte in sha2::Sha256::digest(canonical) {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Whose a stored session is, whatever the rest of its row holds. `None` stands for a
/// value that cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionKey {
    pub swarm: Option<SwarmId>,
    pub epoch: Option<Epoch>,
    pub owner: Option<crate::binding::SessionOwner>,
}

/// Which damaged sessions of a Swarm to look for ([`ControlStore::damaged_sessions`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionsOf<'a> {
    One(&'a SessionId),
    Member(&'a MemberId),
    Owner(&'a crate::binding::SessionOwner),
    /// Of nobody that can be read, and not replaced. An open one whose member the Swarm never
    /// had is one of them.
    Nobody,
    /// Of everybody, and of nobody that can be read.
    All,
}

/// A session that has no readable end and whose row cannot be read: what the row still
/// says. `None` stands for a value that cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamagedSession {
    /// Names the row to the store that returned it, and to nobody else.
    pub row: i64,
    pub session_id: Option<SessionId>,
    pub member: Option<MemberId>,
    pub epoch: Option<Epoch>,
    pub owner: Option<crate::binding::SessionOwner>,
}

/// A bound member session. Sessions of earlier epochs stay readable so a stale
/// reference gets `conflict` rather than `not_found` (SPEC §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: SessionId,
    pub swarm: SwarmId,
    pub member: MemberId,
    pub epoch: Epoch,
    /// The principal that owns the session (SPEC §15.4): the driver that bound
    /// it, or for a pull-only session (`binding_kind` `none`) the operator that
    /// opened it.
    pub owner: crate::binding::SessionOwner,
    /// The driver binding as canonical JSON (native IDs live only here, SPEC §2).
    pub binding: Vec<u8>,
    /// Set when the session ended without a new bind (SPEC §15.4 "A session ends"):
    /// its epoch is no longer current, and no later session exists yet.
    pub ended: Option<SessionEnded>,
    /// Set when the token of its driver was stolen (SPEC §12.2 "A leaked token"): the number
    /// of the rotation that said so. The session stays its member's current one, but gives no
    /// power and gets nothing until a human accepts it.
    pub suspended: Option<u64>,
}

impl SessionRecord {
    /// The detail of `session.bound`.
    pub fn audit_detail(&self) -> String {
        format!(
            "session {} member {} epoch {} kind {} driver {}",
            self.session_id,
            self.member,
            self.epoch.get(),
            crate::binding::stored_kind(&self.binding).unwrap_or("unknown"),
            self.owner
        )
    }

    /// Whether this session, while it is its member's current one, gives the member power
    /// and gets its messages. The one place that decides it: whoever asks whether a member
    /// may act or receive asks this, and whoever only asks which session a member has
    /// (binding, ending, occupancy, status) does not.
    pub fn in_force(&self) -> bool {
        self.ended.is_none() && self.suspended.is_none()
    }

    /// Whether only its suspension keeps this session from being in force: it is so again
    /// when a human accepts it.
    pub fn only_suspended(&self) -> bool {
        self.ended.is_none() && self.suspended.is_some()
    }
}

/// When and why a session ended (SPEC §15.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEnded {
    pub at: WallMs,
    pub reason: crate::binding::SessionEndReason,
}

/// Whether a Swarm has used a member ID (SPEC §14.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsedId {
    No,
    Yes,
    /// It has no record, but the policy, the lineage or a session of the Swarm has the ID. So it
    /// is used, and its record is lost.
    Lost,
    /// Not found, but a record of the Swarm cannot be read, and it may be the one.
    Unreadable,
    /// Not found, but a record with this ID names no Swarm of the ledger.
    WithoutSwarm,
}

/// What a start would find in the unsettled sessions, deliveries, proposals, intents and
/// generated members of one Swarm ([`crate::lineage::LifecycleStore::open_rows`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenRows {
    Sound,
    /// It would mark the Swarm for a row of this kind.
    Damaged(&'static str),
    /// It would refuse the ledger for a row of this kind, which names no Swarm.
    WithoutSwarm(&'static str),
}

/// How a store finds sessions, credentials, lineage, intents, proposals and open deliveries
/// (SPEC §15.11).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lookups {
    /// In whatever way is fast.
    #[default]
    Indexed,
    /// In the tables, for a request that takes power away: an index that lost a row leaves
    /// nothing alive.
    Tables,
    /// As [`Self::Tables`], for a revocation. A session that is current and over at once stops
    /// it as little as it stops [`Self::PastDamage`].
    Revocation,
    /// As [`Self::Tables`], for a request that does nothing else. The lists of intents,
    /// proposals and deliveries pass over a row that cannot be read, and record it. Such a
    /// row gives nobody power, and it waits for the repair.
    PastDamage,
}

/// Where commits changed something that can end a member: its Swarm's policy, authority or
/// lineage, or a principal ([`ControlStore::take_written`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Written {
    /// In these Swarms.
    Swarms(BTreeSet<SwarmId>),
    /// It can be any Swarm.
    Anywhere,
}

impl Default for Written {
    fn default() -> Self {
        Self::Swarms(BTreeSet::new())
    }
}

impl Written {
    pub fn add(&mut self, more: Self) {
        match (&mut *self, more) {
            (Self::Swarms(have), Self::Swarms(more)) => have.extend(more),
            _ => *self = Self::Anywhere,
        }
    }
}

/// Swarms, policies, sessions, scopes and operation records. Every write is one
/// all-or-nothing transaction that also writes its audit event and its operation
/// record; a failed write leaves no trace. Reads see only committed writes.
pub trait ControlStore {
    fn operation(&self, key: &OperationKey) -> Result<Option<OperationRecord>, StoreError>;
    /// Whether the start found that stored answers of `who` to `method` were lost. An operation
    /// that is not found may then have been carried out all the same (SPEC §15.11).
    fn lost_answers(&self, _who: &PrincipalRef, _method: &str) -> bool {
        false
    }

    fn swarm(&self, id: &SwarmId) -> Result<Option<SwarmRecord>, StoreError>;
    fn swarms(&self) -> Result<Vec<SwarmRecord>, StoreError>;
    /// The Swarms for which a timer pass can have something to do: with a delivery at a driver,
    /// an intent that is not over, a pending proposal or an admitted member. A row whose state
    /// cannot be read counts, so that a pass finds it.
    fn swarms_with_work(&self) -> Result<BTreeSet<SwarmId>, StoreError>;
    /// What was written since the last call, by this store and by other processes. The first
    /// call, and one that cannot tell, says [`Written::Anywhere`]. A caller that then reads the
    /// Swarms misses nothing: a later commit is in the next answer.
    fn take_written(&mut self) -> Written;
    /// The swarm with natural key (`locator`, `team_id`) on this node. Only its ID, so
    /// that the caller's scope is checked before the rest of the record is read.
    fn swarm_id_by_key(&self, locator: &str, team: &TeamId) -> Result<Option<SwarmId>, StoreError>;
    /// The record of [`Self::swarm_id_by_key`].
    fn swarm_by_key(
        &self,
        locator: &str,
        team: &TeamId,
    ) -> Result<Option<SwarmRecord>, StoreError> {
        match self.swarm_id_by_key(locator, team)? {
            Some(id) => self.swarm(&id),
            None => Ok(None),
        }
    }
    /// The Project already registered for `locator` on this node.
    fn project_by_locator(&self, locator: &str) -> Result<Option<ProjectId>, StoreError>;
    /// Creates the swarm and grants it to `scope_to` (the registering principal) and,
    /// when `scope_to` is an operator, to every live driver created under it, in the
    /// same transaction (SPEC §12.2).
    /// [`StoreError::Conflict`] if the natural key or the swarm ID exists, or the
    /// locator already has another Project (one locator, one Project on this node);
    /// [`StoreError::Revoked`], before any write, unless `scope_to` is stored and not
    /// revoked (a rotation is not checked here).
    /// The Swarm's authority record starts `native`, `off`, revision 0, with
    /// `registration` (SPEC §14.2) and `operation.at` as its registration time.
    fn register_swarm(
        &mut self,
        swarm: SwarmRecord,
        registration: Option<Registration>,
        scope_to: PrincipalRef,
        operation: OperationRecord,
    ) -> Result<(), StoreError>;
    /// Swarms granted to `principal` by registration (on top of its `auth` scopes).
    fn granted_swarms(&self, principal: PrincipalRef) -> Result<Vec<SwarmId>, StoreError>;

    fn policy(&self, swarm: &SwarmId) -> Result<Option<PolicyRecord>, StoreError>;

    fn session(&self, id: &SessionId) -> Result<Option<SessionRecord>, StoreError>;
    /// How the lookups work from now on ([`Lookups`]). A store without indexes that can
    /// differ from its rows, and without unreadable rows, has nothing to do.
    fn look_up(&mut self, _how: Lookups) {}

    /// Whose the session `id` is. Only for what takes power away: a damaged row must not
    /// keep its credentials alive (SPEC §15.3 "Revocation").
    fn session_key(&self, id: &SessionId) -> Result<Option<SessionKey>, StoreError>;
    /// The sessions of `swarm` whose rows cannot be read and that are their member's latest
    /// or were never replaced, without those that say readably that they ended. Only for
    /// what takes power away: [`crate::lineage::LifecycleWrite::damaged_ends`] ends them
    /// (SPEC §15.4 "Damaged records"). A store that holds no unreadable rows has none.
    fn damaged_sessions(
        &self,
        _swarm: &SwarmId,
        _of: SessionsOf<'_>,
    ) -> Result<Vec<DamagedSession>, StoreError> {
        Ok(Vec::new())
    }
    /// Whether a session row that is not over names no Swarm of the ledger, whatever else of it
    /// can be read. A row whose end cannot be read is not over. It reads the table. A store
    /// without unreadable rows has none.
    fn open_session_without_swarm(&self) -> Result<bool, StoreError> {
        Ok(false)
    }
    /// The members that a session row names which is marked neither as ended nor as replaced
    /// and names no Swarm of the ledger, and whether something native may be behind one of
    /// them: not behind a pull-only one. It reads the table. A store without unreadable rows
    /// has none.
    fn sessions_without_swarm(
        &self,
    ) -> Result<std::collections::BTreeMap<MemberId, bool>, StoreError> {
        Ok(std::collections::BTreeMap::new())
    }
    /// The current session of `member` in `swarm`: its highest-epoch session, unless
    /// that one has ended (SPEC §15.4 "A session ends").
    fn current_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, StoreError>;
    /// [`Self::current_session`] of each of `members`, in their order. A store may read them
    /// together; an error of one is the error of all. Empty where a store is without the
    /// Swarm because of its damage.
    fn current_sessions(
        &self,
        swarm: &SwarmId,
        members: &[&MemberId],
    ) -> Result<Vec<Option<SessionRecord>>, StoreError> {
        (members.iter())
            .map(|m| self.current_session(swarm, m))
            .collect()
    }
    /// The highest-epoch session of `member` in `swarm`, ended or not: the epoch a
    /// new bind follows.
    fn latest_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, StoreError>;
    /// The current sessions `owner` owns, in every Swarm: each member's latest
    /// session that has not ended (SPEC §15.4 "Revoking a driver principal", and an
    /// operator's pull-only sessions). Only principal revocation (`Service::revoke_principal`)
    /// and `driver.detach` may call it: they are the exceptions to the
    /// no-whole-Swarm-session-read rule (P3-10b3, Lead #1546; approved for revocation in
    /// Lead #186), because they must end every session the principal owns in their
    /// transaction. It reads the whole table, so that no index can hide one.
    /// A row that cannot be read is left out: [`PrincipalStore::revoke_principal`] ends
    /// it (Lead #399).
    fn open_sessions_owned_by(
        &self,
        owner: &crate::binding::SessionOwner,
    ) -> Result<Vec<SessionRecord>, StoreError>;
    /// [`Self::open_sessions_owned_by`] for a driver.
    fn open_sessions_of(&self, driver: &DriverId) -> Result<Vec<SessionRecord>, StoreError> {
        self.open_sessions_owned_by(&crate::binding::SessionOwner::Driver(*driver))
    }
    /// Every current session that `driver` owns, in every Swarm, with what it is bound to.
    /// Only an `archive` that is about to be leased asks (SPEC §14.7): it must not end what
    /// one of them uses. A row whose ID or binding cannot be read says nothing and is left
    /// out, unrecorded: it may be another Swarm's, and the start marks that one. For the same
    /// reason no other column of the row can make the answer fail.
    fn bindings_of(&self, driver: &DriverId) -> Result<Vec<BoundSession>, StoreError>;
    // There is no whole-Swarm session read: sessions are kept per member ever bound,
    // so every read names its member or session (P3-10b3, Lead ruling #1546).
    /// The current sessions of `swarm`, by member (SPEC §15.4). A change of authority ends
    /// them (§14.9). It reads the whole table, so that no index can hide one; a row that
    /// cannot be read is an error.
    fn open_sessions(&self, swarm: &SwarmId) -> Result<Vec<SessionRecord>, StoreError>;
    /// How many [`Self::open_sessions`] returns, without reading them one by one. A row that
    /// cannot be read may be counted.
    fn count_open_sessions(&self, swarm: &SwarmId) -> Result<usize, StoreError>;
}

/// What [`ControlStore::bindings_of`] says of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundSession {
    pub session: SessionId,
    /// `None` when the row does not say it readably.
    pub swarm: Option<SwarmId>,
    /// The stored binding, as JSON.
    pub binding: Vec<u8>,
}

/// An accepted `driver.attach` (SPEC §14.2): a compare-and-set on the authority
/// record's `driver_epoch` and `worker_generation` in a Swarm of the kernel, written with
/// its audit event and operation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachWrite {
    pub swarm: SwarmId,
    pub expected_driver_epoch: u64,
    pub expected_worker_generation: u64,
    pub driver_epoch: u64,
    pub worker_generation: u64,
    /// The attaching principal and its new attachment record (SPEC §15.4), a
    /// compare-and-set on its stored `attach_epoch` (`None`: it never attached).
    pub driver: DriverId,
    pub expected_attach_epoch: Option<u64>,
    pub attachment: crate::authority::AttachmentRecord,
    /// Records that end because the Driver cannot report availability (SPEC §14.15).
    pub availability: Vec<crate::availability::AvailabilityWrite>,
    pub audit: AuditEvent,
    pub operation: OperationRecord,
}

/// The per-Swarm authority records (SPEC §14.2). Every registered Swarm has exactly
/// one; a registered Swarm whose record is missing or unreadable is
/// [`StoreError::Corrupt`], so every caller refuses (fail closed).
pub trait AuthorityStore {
    /// `None` when the Swarm is not registered.
    fn authority(&self, swarm: &SwarmId) -> Result<Option<AuthorityRecord>, StoreError>;
    /// Applies an accepted attach; [`StoreError::Conflict`] if the record changed.
    fn attach(&mut self, write: AttachWrite) -> Result<(), StoreError>;
    /// The stored attachment record of one driver principal in a Swarm (SPEC §15.4),
    /// `None` if it never attached.
    fn attachment(
        &self,
        swarm: &SwarmId,
        driver: &DriverId,
    ) -> Result<Option<crate::authority::AttachmentRecord>, StoreError>;
    /// Every stored attachment record of `swarm`, by driver ID (SPEC §15.11
    /// `swarm.status` `drivers`). Records stay after their connection closes.
    fn attachments(
        &self,
        swarm: &SwarmId,
    ) -> Result<Vec<(DriverId, crate::authority::AttachmentRecord)>, StoreError>;
    /// Writes an audit event about `swarm` that changes no state (a refused
    /// `stale_worker` attach).
    fn authority_audit(
        &mut self,
        swarm: &SwarmId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError>;
}

/// A principal of SPEC §12.2: an operator, or a driver created under one operator.
/// Scopes are the swarms granted to it (by creation, for a driver, or by
/// `paseo.swarm.register`). Tokens exist only as their SHA-256 hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalRecord {
    pub id: PrincipalRef,
    /// The operator a driver was created under; `None` for operators.
    pub operator: Option<OperatorId>,
    pub scopes: std::collections::BTreeSet<SwarmId>,
    /// Raised by every rotation; requests are re-validated against it.
    pub epoch: u64,
    /// SHA-256 of the current token; `None` once revoked.
    pub token_hash: Option<[u8; 32]>,
    pub revoked: bool,
}

/// What the ledger says of one principal, for `principal list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredPrincipal {
    /// Its record. `damaged`: a grant of it cannot be read and is left out of the scopes.
    Record {
        record: PrincipalRecord,
        damaged: bool,
    },
    /// Only its ID can be read, or the rest contradicts itself.
    Damaged(PrincipalRef),
}

/// Every stored principal, also a damaged one (SPEC §12.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredPrincipals {
    /// In the order of their creation.
    pub principals: Vec<StoredPrincipal>,
    /// The rows whose ID cannot be read.
    pub unreadable: u64,
}

/// How many orphaned Swarms a [`Revocation`] names; its count is not capped.
pub const ORPHANED_SWARMS_LISTED: usize = 100;

/// How many principals a [`Revocation`] names as left; the others are counted.
pub const LEFT_PRINCIPALS_LISTED: usize = 20;

/// What a revocation leaves behind (SPEC §12.2), read in its own transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revocation {
    /// The Swarms the revoked operator had that no other live operator has. Always 0
    /// for a driver or an observer.
    pub orphaned_count: u64,
    /// The first [`ORPHANED_SWARMS_LISTED`] of them, by ID.
    pub orphaned: Vec<SwarmId>,
    /// Swarms whose damaged records left the lifecycle work of an ended session
    /// unsettled (Lead #380), in order and without repeats.
    pub unsettled: Vec<SwarmId>,
    /// How many of the ended sessions name a Swarm that cannot be read (Lead #399).
    pub unsettled_unnamed: u64,
    /// Some stored principal or scope cannot be read, so the orphaned Swarms may be
    /// incomplete. Always false for a driver or an observer.
    pub incomplete: bool,
    /// After the revocation of an operator: the first [`LEFT_PRINCIPALS_LISTED`]
    /// drivers and observers, by ID, that are not revoked and whose stored operator
    /// cannot be read or does not exist. Each may be one of this operator (Lead #406).
    pub left: Vec<PrincipalRef>,
    /// How many more there are than `left` names.
    pub left_more: u64,
    /// How many such principals have no readable ID.
    pub left_unnamed: u64,
}

/// Principals and node identity (SPEC §12). Every write is one transaction with its
/// audit event (`principal.*`, no secrets).
/// The principal on whose behalf the writes of one request are made (Lead #275 D1,
/// SPEC §12.2). `principal revoke` and `principal rotate` run in another process
/// and may commit after the request's credential check; every write transaction
/// made while a fence is set reads the principal again, inside that transaction,
/// and refuses with [`StoreError::Revoked`] before writing anything when it is no
/// longer live:
///
/// - a stored principal that is revoked, or whose operator is not stored or revoked, is
///   never live;
/// - with a `credential_epoch` (an authenticated connection), the principal must be
///   stored, not revoked, and at that epoch (a rotation ends it);
/// - without one (an in-process caller, which the credential check lets through as
///   well), a principal without a row is live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteFence {
    pub principal: PrincipalRef,
    pub credential_epoch: Option<u64>,
}

/// A session that was current when an authorization decision relied on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReliedSession {
    pub swarm: SwarmId,
    pub session_id: SessionId,
    pub epoch: Epoch,
}

impl WriteFence {
    /// Whether the principal is live given its stored `(may not act, epoch)`, if any.
    ///
    /// The two cases without an epoch, `(None, None)` and `(Some(not revoked),
    /// None)`, are reached only by in-process callers: every connection the
    /// transport authenticates carries `Some(credential_epoch)`, because
    /// `Connection::set_credential_epoch` takes a plain epoch and the transport
    /// refuses an authentication that recorded none (Lead #292; test
    /// `a_handshake_always_records_the_credential_epoch` in the transport).
    pub fn admits(&self, stored: Option<(bool, u64)>) -> bool {
        match (stored, self.credential_epoch) {
            (Some((true, _)), _) => false,
            (Some((false, epoch)), Some(want)) => epoch == want,
            (Some((false, _)), None) | (None, None) => true,
            (None, Some(_)) => false,
        }
    }
}

pub trait PrincipalStore {
    /// Holds the store's write lock until [`Self::release_writes`] (Lead #224 B3):
    /// reads in between see one state that no other connection can change, and the
    /// writes in between commit or roll back together. Revocation computes its
    /// settlements under it, so a change by another process cannot land between
    /// what it read and what it writes. A store with one in-process writer needs
    /// nothing here.
    fn hold_writes(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
    /// Ends [`Self::hold_writes`]: commits everything written since, or rolls it
    /// back. Without a hold it does nothing. When the store lost what was held on the way,
    /// every read and write since then is refused, and a commit is an error.
    fn release_writes(&mut self, _commit: bool) -> Result<(), StoreError> {
        Ok(())
    }
    /// Whether the log says that `id` was revoked although its row does not (SPEC §15.11).
    /// Nobody acts as it.
    fn revoked_in_log(&self, _id: &PrincipalRef) -> bool {
        false
    }
    /// Names who writes while no [`WriteFence`] is set. A store starts as
    /// [`Actor::LocalCli`]; a service that serves makes it [`Actor::Kernel`].
    fn act_as(&mut self, actor: Actor);
    /// While `on`, the writes are the kernel's own although a request makes them: it met a
    /// lease that had lapsed before. The [`WriteFence`] still holds for them. Setting or
    /// clearing the fence ends it.
    fn kernel_acts(&mut self, on: bool);
    /// Sets or clears the [`WriteFence`] that every following write checks inside its
    /// own transaction (Lead #275 D1). The service sets it for the duration of one
    /// request; writes made for nobody (the tick, recovery) run without one. Its
    /// principal is the [`Actor`] of the audit events of these writes.
    /// Also forgets the sessions of [`Self::rely_on_sessions`].
    fn set_write_fence(&mut self, fence: Option<WriteFence>);
    /// Names the sessions the authorization of the current request relied on (its
    /// live chain, SPEC §15.6), replacing any named before (Lead #364). `principal
    /// revoke` can end them in another process after the decision, so every write
    /// until the fence is set again or cleared requires each to be current, inside
    /// its own transaction and after the [`WriteFence`], and otherwise refuses with
    /// [`StoreError::NotLive`] before writing anything.
    fn rely_on_sessions(&mut self, sessions: Vec<ReliedSession>);
    /// Whether a write was refused by the fence since the last call; resets it.
    fn take_fence_tripped(&mut self) -> bool;
    fn principal(&self, id: &PrincipalRef) -> Result<Option<PrincipalRecord>, StoreError>;
    /// Whether the record of `id` itself says readably that it was revoked: it is marked and
    /// has no token. It reads nothing else of the principal, and no damage fails it.
    fn is_revoked(&self, id: &PrincipalRef) -> Result<bool, StoreError>;
    /// The record of `id` if it may act now (SPEC §12.2): stored, not revoked and, for a
    /// driver or an observer, under an operator that is stored and not revoked. The write
    /// fence asks the same. [`Self::principal`] and [`Self::principals`] show the record
    /// whether or not it may act.
    fn live_principal(&self, id: &PrincipalRef) -> Result<Option<PrincipalRecord>, StoreError>;
    /// Reads a little from each table that a login can need. An `auth` that is about to be
    /// refused asks this, so that a failing ledger gives every token the same answer: otherwise
    /// one that is found would fail in a later read, and one that is not would be refused.
    fn callers_readable(&self) -> Result<(), StoreError>;
    /// SQLite's number of the last failure of [`StoreError::is_passing`], for the log.
    fn last_failure(&self) -> Option<i32> {
        None
    }
    /// The live (not revoked) principal whose current token hashes to `token_hash`.
    fn principal_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<PrincipalRecord>, StoreError>;
    /// Every principal.
    ///
    /// It also answers who holds a Swarm, so a grant that cannot be read makes the list
    /// `Corrupt`: it may be the one that is asked for. Every other read of a principal
    /// leaves such a grant out, and the principal keeps its other Swarms (SPEC §15.11).
    fn principals(&self) -> Result<Vec<PrincipalRecord>, StoreError>;
    /// Every principal, with the damaged ones named or counted: for a human who looks for
    /// the damage. Nothing decides with it.
    fn stored_principals(&self) -> Result<StoredPrincipals, StoreError>;
    /// The principals for an adoption of `swarm` by `operator` (SPEC §12.6). It is `Corrupt`
    /// when damage leaves open who holds the Swarm or who would get it: a grant names no
    /// Swarm, a grant of `swarm` is of no principal that can be read, or a principal that
    /// cannot be read is `operator` or may be under it. Any other damaged principal is left
    /// out.
    fn principals_to_adopt(
        &self,
        swarm: &SwarmId,
        operator: &OperatorId,
    ) -> Result<Vec<PrincipalRecord>, StoreError>;
    /// Creates a principal at epoch 1. A driver needs a live `operator` and starts with
    /// that operator's current scopes; [`StoreError::Conflict`] if the ID exists or the
    /// operator is unknown or revoked.
    fn create_principal(
        &mut self,
        id: PrincipalRef,
        operator: Option<OperatorId>,
        token_hash: [u8; 32],
        at: WallMs,
    ) -> Result<(), StoreError>;
    /// Replaces the token and raises the epoch; `None` if unknown or revoked. A rotated
    /// operator loses its passphrase and its grants. With them goes every passphrase that is
    /// nobody's, unless it could be the one of another operator, which has none; so does a
    /// revocation (SPEC §12.4).
    fn rotate_principal(
        &mut self,
        id: &PrincipalRef,
        token_hash: [u8; 32],
        at: WallMs,
    ) -> Result<Option<u64>, StoreError>;
    /// [`Self::rotate_principal`] for a principal whose token was stolen, and in the same
    /// transaction the end of every credential that it issued (SPEC §12.2 "A leaked token").
    /// The `worker_generation` in each of a driver's attachment records goes back to 0.
    /// For a driver it also does what [`crate::leaked::plan`] says; `forms` reads what the
    /// store keeps without knowing its form.
    fn rotate_leaked(
        &mut self,
        id: &PrincipalRef,
        token_hash: [u8; 32],
        at: WallMs,
        forms: &dyn crate::leaked::StoredForms,
    ) -> Result<Option<crate::credential::Leaked>, StoreError>;
    /// What [`Self::rotate_leaked`] ends, for a principal that is revoked already and gets no
    /// token. `None` if `id` is not stored as revoked. It can be repeated.
    fn end_leaked(
        &mut self,
        id: &PrincipalRef,
        at: WallMs,
        forms: &dyn crate::leaked::StoredForms,
    ) -> Result<Option<crate::credential::Leaked>, StoreError>;
    /// Revokes: the token stops working, the scopes are emptied and the epoch rises.
    /// Revoking an operator also revokes every driver and observer under it. `None` if
    /// unknown.
    ///
    /// In the same transaction (SPEC §15.4 "Revoking a driver principal"): every
    /// revoked driver's attachment records are deleted in every Swarm, and `endings`
    /// (one lifecycle write per Swarm, built by the service: the session ends, the
    /// stale resets and the strands) are committed as [`LifecycleStore::commit_lifecycle`]
    /// would; one marked `sessions_only` applies its session ends and audit alone, and
    /// so does one whose commit meets a damaged record. An open session of a revoked
    /// driver or operator that is left after them ends here when its row is damaged.
    /// When it can be read, it was made after `endings` were built: nothing is committed
    /// and the result is `Conflict`, and the caller builds `endings` again.
    ///
    /// Only a damaged row of a principal that is to be revoked may stop this
    /// (SPEC §15.4 "Damaged records", Lead #399).
    ///
    /// [`LifecycleStore::commit_lifecycle`]: crate::lineage::LifecycleStore::commit_lifecycle
    fn revoke_principal(
        &mut self,
        id: &PrincipalRef,
        at: WallMs,
        endings: &[crate::lineage::LifecycleWrite],
    ) -> Result<Option<Revocation>, StoreError>;
    /// The driver principals that revoking `id` revokes: `id` itself when it is a
    /// driver, the drivers created under it when it is an operator. Already revoked
    /// ones are included. Reads no other principal's row.
    fn drivers_revoked_with(&self, id: &PrincipalRef) -> Result<Vec<DriverId>, StoreError>;
    /// The node's persisted `node_id`, storing `fresh` the first time (SPEC §12.1).
    fn node_id(&mut self, fresh: NodeId) -> Result<NodeId, StoreError>;
}
