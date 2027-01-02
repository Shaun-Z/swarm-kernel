//! In-memory implementation of every store trait, with failpoints, for tests that need
//! the store contract without SQLite. It follows the rules the SQLite store must:
//! every write is one all-or-nothing transaction (here: a copy of the tables that
//! replaces the original only on success), admission is idempotent per (swarm, sender,
//! key), and delivery changes are compare-and-set with their audit event.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use swarm_kernel_core::asked::{self, Used};
use swarm_kernel_core::authority::{AttachmentRecord, Authority, AuthorityRecord};
use swarm_kernel_core::availability::{
    AvailabilityRecord, AvailabilityStore, AvailabilityWrite, Deadline,
};
use swarm_kernel_core::binding::{DeliveryDomain, SessionOwner, owner_fits_bytes};
use swarm_kernel_core::credential::{
    Credential, CredentialState, CredentialStore, DEAD_PER_SWARM, EndCause, LEAKED_LISTED, Leaked,
    LeakedSwarm, NewCredential, NotCovered, PER_SESSION, PER_SWARM, Revoke, ended_event,
    leaked_event,
};
use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus, lease_open_after};
use swarm_kernel_core::ext_paseo::switch::{
    ADOPTED_ABORT_REASON, DrainAtStart, HandbackConsume, HandbackMeta, HandbackPart,
    HandbackRecord, HandedBack, Handover, ManifestItem, ModeChange, OFFLINE_ABORT_REASON,
    OwnCounter, Registration, Revisions, SettlementRecord, SwitchStep, SwitchStore, SwitchWrite,
    TransitionDetail, TransitionPhase, TransitionRecord, gave, operator_given,
};
use swarm_kernel_core::fingerprint::Fingerprint;
use swarm_kernel_core::ids::{
    CredentialId, DeliveryId, Epoch, IdempotencyKey, MemberId, MessageId, NodeId, OperatorId,
    ProjectId, Seq, SessionId, SwarmId, TeamId, TransitionId,
};
use swarm_kernel_core::ids::{DriverId, HandbackId, IntentId, ProposalId};
use swarm_kernel_core::leaked::{
    self, Change, CredentialRow, DeliveryRow, Found, IntentRow, LastLease, MemberRow, ProposalRow,
    SessionRow, StoredForms, WorkRow,
};
use swarm_kernel_core::lineage::{
    ApprovedLaunch, Intent, IntentFilter, IntentKind, IntentState, IntentUpsert, LifecycleStore,
    LifecycleWrite, LineageMember, LineageState, Proposal, ProposalState, SpawnHistoryRow,
    TerminationReason, is_stop_all, proposed_in,
};
use swarm_kernel_core::operator::{
    Acceptance, Attempts, Auth, Booking, Grant, GrantId, GrantKind, GrantWithdrawal, OperatorStore,
    PassphraseRecord, Secret, SeenSession, StoredHash, Verified,
};
use swarm_kernel_core::shown::{
    CredentialPage, EventPage, ShownCredential, ShownEvent, ShownStore, cut,
};
use swarm_kernel_core::traits::{
    Actor, Admission, AdmitOutcome, AttachWrite, AuditEvent, AuthorityStore, BoundSession,
    ControlStore, DeliveryRecord, ExposeWrite, FaultInjector, LedgerStore, MessageStore, NoFaults,
    ORPHANED_SWARMS_LISTED, OperationKey, OperationRecord, OutboxStore, PolicyRecord,
    PrincipalRecord, PrincipalRef, PrincipalStore, PruneReport, QueueLimits, Revocation,
    SessionKey, SessionRecord, StoreError, StoredMessage, StoredPrincipal, StoredPrincipals,
    SwarmRecord, TransitionWrite, WallMs, Written,
};

mod shadow;

/// Failpoint names checked by [`MemoryStore`], one per write method. Each is checked
/// before the write, so an injected fault leaves no trace.
pub mod points {
    pub const ADMIT: &str = "store.admit";
    pub const APPLY: &str = "store.apply";
    pub const AUDIT: &str = "store.audit";
    pub const REGISTER_SWARM: &str = "store.register_swarm";
    pub const PRUNE: &str = "store.prune";
    pub const PRINCIPAL: &str = "store.principal";
    pub const HELD_COMMIT: &str = "store.held.commit";
    pub const SHADOW_WINDOW: &str = "store.shadow_window";
    pub const SHADOW_RECORD: &str = "store.shadow_record";
    pub const SHADOW_PRUNE: &str = "store.shadow_prune";
    pub const ATTACH: &str = "store.attach";
    pub const AUTHORITY_AUDIT: &str = "store.authority_audit";
    pub const PASSPHRASE: &str = "store.passphrase";
    pub const GRANT: &str = "store.grant";
    pub const ACCEPT: &str = "store.session.accept";
    pub const GRANT_CONSUME: &str = "store.grant_consume";
    pub const LIFECYCLE: &str = "store.lifecycle";
    pub const LIFECYCLE_PRUNE: &str = "store.lifecycle_prune";
    pub const SWITCH: &str = "store.switch";
    pub const HANDBACK_CONSUME: &str = "store.handback_consume";
    /// The write of one availability record (SPEC §14.15).
    pub const AVAILABILITY: &str = "store.availability";
    pub const AVAILABILITY_POINTS: [&str; 1] = [AVAILABILITY];
    /// The credential write (SPEC §15.3).
    pub const CREDENTIAL: &str = "store.credential";
    pub const CREDENTIAL_POINTS: [&str; 1] = [CREDENTIAL];
    /// The lifecycle write points (SPEC §14.4–§14.7).
    pub const LIFECYCLE_POINTS: [&str; 2] = [LIFECYCLE, LIFECYCLE_PRUNE];
    /// The switch write point (SPEC §14.9).
    pub const SWITCH_POINTS: [&str; 2] = [SWITCH, HANDBACK_CONSUME];
    /// The operator write points (SPEC §12.4, store v7).
    pub const OPERATOR: [&str; 3] = [PASSPHRASE, GRANT, GRANT_CONSUME];
    /// The authority write points (SPEC §14.2, store v6).
    pub const AUTHORITY: [&str; 3] = [REGISTER_SWARM, ATTACH, AUTHORITY_AUDIT];
    /// The shadow write points (SPEC §13).
    pub const SHADOW: [&str; 3] = [SHADOW_WINDOW, SHADOW_RECORD, SHADOW_PRUNE];
    pub const ALL: [&str; 6] = [ADMIT, APPLY, AUDIT, REGISTER_SWARM, PRUNE, PRINCIPAL];
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Idem {
    admitted_at: WallMs,
    fingerprint: Fingerprint,
    message_id: MessageId,
    delivery_id: DeliveryId,
}

/// An audit event as stored: the transaction's time, its swarm and delivery, and who
/// made the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRow {
    pub at: WallMs,
    pub swarm: Option<SwarmId>,
    pub delivery: Option<DeliveryId>,
    pub event: AuditEvent,
    pub actor: Actor,
}

/// An audit event of an open write; [`MemoryStore::write`] adds the actor to each.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Noted {
    at: WallMs,
    swarm: Option<SwarmId>,
    delivery: Option<DeliveryId>,
    event: AuditEvent,
    /// See [`LifecycleWrite::found`].
    found: bool,
}

fn row(
    at: WallMs,
    swarm: Option<SwarmId>,
    delivery: Option<DeliveryId>,
    kind: &'static str,
    detail: String,
) -> Noted {
    Noted {
        at,
        swarm,
        delivery,
        event: AuditEvent { kind, detail },
        found: false,
    }
}

/// Everything the store holds. Compared whole by tests that check a failed call left
/// no partial state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tables {
    seqs: BTreeMap<(SwarmId, NodeId), Seq>,
    idempotency: BTreeMap<(SwarmId, MemberId, IdempotencyKey), Idem>,
    deliveries: BTreeMap<DeliveryId, DeliveryRecord>,
    /// Delivery ids in admission order (`deliveries_in` returns this order).
    admitted: Vec<DeliveryId>,
    messages: BTreeMap<MessageId, (DeliveryId, WallMs, Vec<u8>)>,
    audit: Vec<AuditRow>,
    /// The events of the open write; empty outside of one.
    noted: Vec<Noted>,
    operations: BTreeMap<OperationKey, OperationRecord>,
    swarms: BTreeMap<SwarmId, SwarmRecord>,
    grants: BTreeSet<(PrincipalRef, SwarmId)>,
    policies: BTreeMap<SwarmId, PolicyRecord>,
    /// Every member ID that a Swarm has used, and who asked for the member.
    used: BTreeMap<(SwarmId, MemberId), Used>,
    sessions: BTreeMap<SessionId, SessionRecord>,
    current: BTreeMap<(SwarmId, MemberId), SessionId>,
    /// Lease service order per (swarm, recipient, sender), from `lease_counter`.
    lanes: BTreeMap<(SwarmId, MemberId, MemberId), u64>,
    lease_counter: u64,
    admission_counter: u64,
    /// When each terminal delivery became terminal (retention).
    terminal_at: BTreeMap<DeliveryId, WallMs>,
    principals: BTreeMap<PrincipalRef, Principal>,
    node_id: Option<NodeId>,
    shadow: shadow::ShadowTables,
    /// Authority records (SPEC §14.2), with their open switch.
    authority: BTreeMap<SwarmId, AuthorityRecord>,
    /// Swarms whose record a fixture made unreadable.
    unreadable_authority: BTreeSet<SwarmId>,
    /// Swarms with a driver row that a fixture made unreadable.
    unreadable_drivers: BTreeSet<SwarmId>,
    /// Closed switch records per Swarm, in insertion order.
    transitions: Vec<(SwarmId, TransitionRecord)>,
    /// Operator passphrases, the attempt counter and grants (SPEC §12.4).
    passphrases: BTreeMap<OperatorId, PassphraseRecord>,
    /// Of the operators in `passphrases`; one that is missing here has none yet.
    attempts: BTreeMap<OperatorId, Attempts>,
    operator_grants: BTreeMap<GrantId, Grant>,
    /// Lineage generations, proposals, spawn history, intents and approved launches
    /// (SPEC §14.4–§14.7).
    lineage: BTreeMap<(SwarmId, MemberId, u64), LineageMember>,
    proposals: BTreeMap<ProposalId, Proposal>,
    spawn_history: Vec<SpawnHistoryRow>,
    intents: BTreeMap<IntentId, Intent>,
    launches: BTreeMap<(SwarmId, MemberId, u64), ApprovedLaunch>,
    /// Switch details (SPEC §14.9) and the host's settlement rows.
    switch_details: BTreeMap<TransitionId, TransitionDetail>,
    settlement_rows: BTreeMap<(TransitionId, String), SettlementRecord>,
    manifest_rows: BTreeMap<(TransitionId, String), ManifestItem>,
    handbacks: BTreeMap<HandbackId, HandbackRecord>,
    handed_back: BTreeMap<SwarmId, HandedBack>,
    /// Availability records (SPEC §14.15).
    availability: BTreeMap<(SwarmId, MemberId), AvailabilityRecord>,
    /// One attachment record per (Swarm, driver principal) that ever attached (SPEC
    /// §15.4, store v14).
    attachments: BTreeMap<(SwarmId, DriverId), AttachmentRecord>,
    /// Session credentials with their token hashes (SPEC §15.3, store v17).
    credentials: BTreeMap<CredentialId, (Credential, [u8; 32])>,
    /// Every credential in the order in which it was stored, also those that are gone.
    credential_order: Vec<CredentialId>,
    /// The fields that a fixture damaged, by the number of the event.
    damaged_events: BTreeMap<i64, BTreeSet<String>>,
    /// As `damaged_events`, for credentials.
    damaged_credentials: BTreeMap<CredentialId, BTreeSet<String>>,
    /// The number of the last rotation that suspended a session (store v22).
    suspension: u64,
}

/// The authority record of a registered Swarm; corrupt when it is missing, made
/// unreadable or inconsistent (fail closed, as the SQLite store).
fn authority_of(t: &Tables, swarm: &SwarmId) -> Result<Option<AuthorityRecord>, StoreError> {
    if !t.swarms.contains_key(swarm) {
        return Ok(None);
    }
    if t.unreadable_authority.contains(swarm) {
        return Err(StoreError::corrupt());
    }
    match t.authority.get(swarm) {
        Some(r) if r.is_consistent() => Ok(Some(r.clone())),
        _ => Err(StoreError::corrupt()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Principal {
    /// Creation order (`principal list`).
    order: usize,
    operator: Option<OperatorId>,
    epoch: u64,
    token_hash: Option<[u8; 32]>,
    revoked: bool,
}

/// The in-memory store.
pub struct MemoryStore {
    faults: Arc<dyn FaultInjector>,
    corrupt: bool,
    unread: bool,
    t: Tables,
    /// The tables as they were when the writes were held.
    held: Option<Box<Tables>>,
    /// Lineage, proposal, intent and session rows returned by reads (P3-10b3), as
    /// `SqliteStore` counts them.
    rows_counter: std::sync::atomic::AtomicU64,
    /// The principal every write re-checks (Lead #275 D1), as `SqliteStore` does.
    fence: Option<swarm_kernel_core::traits::WriteFence>,
    /// Who writes while no fence is set.
    actor: Actor,
    /// The kernel writes for itself, whatever the fence says.
    kernel_acts: bool,
    relied: Vec<swarm_kernel_core::traits::ReliedSession>,
    /// The secret that approves the next act of an operator.
    fence_tripped: bool,
    /// The Swarms the service stopped serving, as `SqliteStore` leaves them out.
    left_out: BTreeSet<SwarmId>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore")
            .field("deliveries", &self.t.deliveries.len())
            .finish_non_exhaustive()
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new(Arc::new(NoFaults))
    }
}

impl MemoryStore {
    pub fn new(faults: Arc<dyn FaultInjector>) -> Self {
        Self {
            faults,
            corrupt: false,
            unread: false,
            t: Tables::default(),
            rows_counter: std::sync::atomic::AtomicU64::new(0),
            fence: None,
            actor: Actor::LocalCli,
            kernel_acts: false,
            relied: Vec::new(),
            held: None,
            fence_tripped: false,
            left_out: BTreeSet::new(),
        }
    }

    /// A copy of every table, to compare before and after a failed call.
    pub fn snapshot(&self) -> Tables {
        self.t.clone()
    }

    /// A copy of the delivery, control and audit tables (no principals, no shadow
    /// rows; the policy committers are shadow bookkeeping here).
    pub fn delivery_snapshot(&self) -> Tables {
        let mut t = self.t.clone();
        t.shadow = shadow::ShadowTables::default();
        t.principals = BTreeMap::new();
        t
    }

    /// Simulates a tampered or truncated database: every call fails with
    /// [`StoreError::Corrupt`] and nothing changes.
    pub fn set_corrupt(&mut self, corrupt: bool) {
        self.corrupt = corrupt;
    }

    /// Every read fails with [`StoreError::Unavailable`], as on a busy disk.
    pub fn set_unread(&mut self, unread: bool) {
        self.unread = unread;
    }

    /// Audit events in commit order (`None`: not tied to a delivery).
    pub fn audit(&self) -> &[AuditRow] {
        &self.t.audit
    }

    fn read(&self) -> Result<&Tables, StoreError> {
        let fault = self.faults.check(swarm_kernel_store::points::INTEGRITY);
        if self.corrupt || fault.is_err() {
            Err(StoreError::corrupt())
        } else if self.unread {
            Err(StoreError::Unavailable)
        } else {
            Ok(&self.t)
        }
    }

    /// Runs `f` on a copy of the tables and keeps the copy only if `f` succeeds.
    fn write<T>(
        &mut self,
        point: &'static str,
        f: impl FnOnce(&mut Tables) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if self.corrupt {
            return Err(StoreError::corrupt());
        }
        self.faults.check(point)?;
        if let Some(fence) = self.fence {
            let stored = self.t.principals.get(&fence.principal).map(|p| {
                let live = principal_live(&self.t, &fence.principal) == Some(true);
                (!live, p.epoch)
            });
            let live = match &fence.principal {
                PrincipalRef::Session(id) => credential_usable(&self.t, id),
                _ => fence.admits(stored),
            };
            if !live {
                self.fence_tripped = true;
                return Err(StoreError::Revoked);
            }
        }
        if !self
            .relied
            .iter()
            .all(|s| session_current_t(&self.t, &s.swarm, &s.session_id, s.epoch))
        {
            return Err(StoreError::NotLive);
        }
        let mut next = self.t.clone();
        let out = f(&mut next)?;
        let actor = match self.fence {
            _ if self.kernel_acts => Actor::Kernel,
            Some(f) => Actor::Principal(f.principal),
            None => self.actor,
        };
        for n in std::mem::take(&mut next.noted) {
            next.audit.push(AuditRow {
                actor: if n.found {
                    Actor::Kernel
                } else {
                    actor.of(n.event.kind)
                },
                at: n.at,
                swarm: n.swarm,
                delivery: n.delivery,
                event: n.event,
            });
        }
        self.t = next;
        Ok(out)
    }

    // ------------------------------------------------------------ fixtures

    /// Adds the lineage records of ended members with their used IDs.
    pub fn seed_ended_lineage(&mut self, members: Vec<LineageMember>) {
        for m in members {
            let id = (m.swarm, m.member_id.clone());
            self.seed_used(id);
            self.t
                .lineage
                .insert((m.swarm, m.member_id.clone(), m.generation), m);
        }
    }

    pub fn seed_intent(&mut self, u: &IntentUpsert) -> Result<(), StoreError> {
        upsert_intent(&mut self.t, u)
    }

    pub fn used_row(&self, swarm: &SwarmId, member: &MemberId) -> Option<Used> {
        self.t.used.get(&(*swarm, member.clone())).cloned()
    }

    pub fn forget_askers(&mut self, swarm: &SwarmId, member: &MemberId) {
        let used = self.t.used.entry((*swarm, member.clone()));
        *used.or_default() = Used::default();
    }

    /// Inserts a delivery and its message as a fixture, bypassing admission. Advances
    /// the (swarm, node) sequence to at least the message's `origin_seq`.
    pub fn seed_message(
        &mut self,
        mut delivery: DeliveryRecord,
        admitted_at: WallMs,
        content: Vec<u8>,
    ) {
        let id = delivery.message_id;
        for name in [&delivery.sender, &delivery.recipient] {
            self.seed_used((id.swarm, name.clone()));
        }
        let seq = self
            .t
            .seqs
            .entry((id.swarm, id.origin_node))
            .or_insert(id.origin_seq);
        if *seq < id.origin_seq {
            *seq = id.origin_seq;
        }
        self.t
            .messages
            .insert(id, (delivery.delivery_id, admitted_at, content));
        self.t.admission_counter = self.t.admission_counter.saturating_add(1);
        delivery.admission_order = self.t.admission_counter;
        if delivery.status.state.is_terminal() {
            self.t.terminal_at.insert(delivery.delivery_id, admitted_at);
        }
        self.t.admitted.push(delivery.delivery_id);
        self.t.deliveries.insert(delivery.delivery_id, delivery);
    }

    /// Records a member that a fixture names, unless it has a record: every driver that the
    /// store has may have asked for it.
    pub fn seed_used(&mut self, member: (SwarmId, MemberId)) {
        let drivers = self.t.principals.keys().filter_map(|p| match p {
            PrincipalRef::Driver(d) => Some(*d),
            _ => None,
        });
        let every = Used {
            asked_by: Some(drivers.collect()),
            restored: None,
        };
        self.t.used.entry(member).or_insert(every);
    }

    /// Replaces a delivery record as a fixture (state, lease, holder).
    pub fn seed_delivery(&mut self, delivery: DeliveryRecord) {
        self.t.deliveries.insert(delivery.delivery_id, delivery);
    }

    /// Inserts a session as a fixture; it becomes current if its epoch is the highest.
    pub fn seed_session(&mut self, session: SessionRecord) {
        let key = (session.swarm, session.member.clone());
        self.seed_used(key.clone());
        let newer = match self
            .t
            .current
            .get(&key)
            .and_then(|id| self.t.sessions.get(id))
        {
            Some(cur) => cur.epoch <= session.epoch,
            None => true,
        };
        if newer {
            self.t.current.insert(key, session.session_id);
        }
        self.t.sessions.insert(session.session_id, session);
    }

    /// Inserts the Swarm with the record of a never-switched Swarm, unless it has one.
    pub fn seed_swarm(&mut self, swarm: SwarmRecord) {
        self.t
            .authority
            .entry(swarm.swarm_id)
            .or_insert_with(|| AuthorityRecord::registered(swarm.swarm_id, WallMs(0), None));
        self.t.swarms.insert(swarm.swarm_id, swarm);
    }

    /// Replaces the Swarm's authority record exactly as given (test-only: the only way
    /// a fixture gets a `kernel` Swarm before P3-10).
    pub fn seed_authority(&mut self, record: AuthorityRecord) {
        self.t.unreadable_authority.remove(&record.swarm);
        self.t.authority.insert(record.swarm, record);
    }

    /// Stores a driver principal's attachment record exactly as given.
    pub fn seed_attachment(&mut self, swarm: SwarmId, driver: DriverId, a: AttachmentRecord) {
        self.t.attachments.insert((swarm, driver), a);
    }

    /// Records a closed switch (fixtures for `last_transition`).
    pub fn seed_transition(&mut self, swarm: SwarmId, t: TransitionRecord) {
        self.t.transitions.push((swarm, t));
    }

    /// Replaces the stored begin params of a switch.
    pub fn set_begin_params(&mut self, id: &TransitionId, params: Vec<u8>) {
        if let Some(d) = self.t.switch_details.get_mut(id) {
            d.begin_params = params;
        }
    }

    /// Replaces the stored header of a hand-back record and its digest.
    pub fn set_handback_header(&mut self, id: &HandbackId, header: Vec<u8>, digest: &str) {
        if let Some(h) = self.t.handbacks.get_mut(id) {
            h.header = header;
            digest.clone_into(&mut h.meta.digest);
        }
    }

    /// Deletes the Swarm's record, leaving it registered (missing-row case).
    pub fn remove_authority(&mut self, swarm: &SwarmId) {
        self.t.authority.remove(swarm);
    }

    /// Drops a principal's record (missing-issuer case).
    pub fn remove_principal(&mut self, who: &PrincipalRef) {
        self.t.principals.remove(who);
    }

    /// Makes the Swarm's record unreadable (corrupt-row case).
    pub fn corrupt_authority(&mut self, swarm: SwarmId) {
        self.t.unreadable_authority.insert(swarm);
    }

    /// Makes a driver row of the Swarm unreadable (corrupt-row case).
    pub fn corrupt_driver_row(&mut self, swarm: SwarmId) {
        self.t.unreadable_drivers.insert(swarm);
    }

    pub fn seed_policy(&mut self, policy: PolicyRecord) {
        record_used(&mut self.t, &policy);
        self.t.policies.insert(policy.swarm, policy);
    }

    /// Removes every session of `member` (an unbound member, as a fixture).
    pub fn remove_member_sessions(&mut self, swarm: &SwarmId, member: &MemberId) {
        self.t.current.remove(&(*swarm, member.clone()));
        self.t
            .sessions
            .retain(|_, s| !(s.swarm == *swarm && s.member == *member));
    }

    pub fn seed_operation(&mut self, operation: OperationRecord) {
        self.t.operations.insert(operation.key.clone(), operation);
    }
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

/// See the SQLite `upsert_operation`: same params replace, different params conflict.
fn upsert_operation(t: &mut Tables, op: OperationRecord) -> Result<(), StoreError> {
    if t.operations
        .get(&op.key)
        .is_some_and(|old| old.params_digest != op.params_digest)
    {
        return Err(StoreError::Conflict);
    }
    t.operations.insert(op.key.clone(), op);
    Ok(())
}

fn record_operation(t: &mut Tables, op: OperationRecord) -> Result<(), StoreError> {
    if t.operations.contains_key(&op.key) {
        return Err(StoreError::Conflict);
    }
    t.operations.insert(op.key.clone(), op);
    Ok(())
}

impl swarm_kernel_core::traits::DamageStore for MemoryStore {
    /// Records in memory always decode.
    fn take_damage(&self) -> BTreeSet<swarm_kernel_core::traits::Damage> {
        BTreeSet::new()
    }

    fn leave_out(&mut self, swarms: &BTreeSet<SwarmId>) {
        self.left_out.clone_from(swarms);
    }

    fn read_as(&mut self, _: Option<swarm_kernel_core::traits::Reader>) {}

    fn conceals(&self, _: &SwarmId) -> bool {
        false
    }

    fn put_damage(&self, _: std::collections::BTreeSet<swarm_kernel_core::traits::Damage>) {}
}

impl ShownStore for MemoryStore {
    fn event_page(&self, which: &EventPage) -> Result<Vec<ShownEvent>, StoreError> {
        let t = self.read()?;
        let mut rows: Vec<(i64, &AuditRow)> = (1i64..).zip(&t.audit).collect();
        rows.reverse();
        let limit = which.detail.unwrap_or(usize::MAX);
        let bad = |n: i64, field: &str| t.damaged_events.get(&n).is_some_and(|d| d.contains(field));
        Ok(rows
            .into_iter()
            .filter(|(n, r)| {
                which.before.is_none_or(|before| *n < before)
                    && which
                        .swarm
                        .is_none_or(|s| r.swarm == Some(s) && !bad(*n, "swarm_id"))
            })
            .take(which.limit)
            .map(|(number, r)| {
                let bad = |field| bad(number, field);
                ShownEvent {
                    number,
                    at: (!bad("at_ms")).then_some(r.at),
                    swarm: r.swarm.filter(|_| !bad("swarm_id")),
                    delivery: r.delivery.filter(|_| !bad("delivery_id")),
                    kind: (!bad("kind")).then(|| r.event.kind.to_owned()),
                    actor: (!bad("actor")).then_some(r.actor),
                    detail: cut(r.event.detail.as_bytes(), limit)
                        .map(str::to_owned)
                        .filter(|_| !bad("detail")),
                    detail_truncated: r.event.detail.len() > limit && !bad("detail"),
                    damaged: [
                        "at_ms",
                        "swarm_id",
                        "kind",
                        "actor",
                        "detail",
                        "delivery_id",
                    ]
                    .into_iter()
                    .filter(|f| bad(f))
                    .collect(),
                }
            })
            .collect())
    }

    fn credential_page(
        &self,
        which: &CredentialPage,
    ) -> Result<Vec<(i64, ShownCredential)>, StoreError> {
        let t = self.read()?;
        let rows = (1i64..).zip(&t.credential_order);
        Ok(rows
            .filter(|(n, _)| which.after.is_none_or(|after| *n > after))
            .filter_map(|(n, id)| Some((n, &t.credentials.get(id)?.0)))
            .filter(|(_, c)| c.swarm == which.swarm)
            .map(|(n, c)| {
                let fields = t.damaged_credentials.get(&c.credential_id);
                let unnamed = named_member(t, c).is_none();
                let bad = |field: &str| {
                    fields.is_some_and(|d| d.contains(field)) || field == "member_id" && unnamed
                };
                let shown = ShownCredential {
                    credential_id: (!bad("credential_id")).then_some(c.credential_id),
                    swarm: (!bad("swarm_id")).then_some(c.swarm),
                    member: (!bad("member_id")).then(|| c.member.clone()),
                    session: (!bad("session_id")).then_some(c.session),
                    epoch: (!bad("epoch")).then_some(c.epoch),
                    ceiling: c.ceiling.clone().filter(|_| !bad("ceiling")),
                    issued_by: (!bad("issued_by")).then_some(c.issued_by),
                    issuer_unknown: !bad("issued_by") && !t.principals.contains_key(&c.issued_by),
                    issued_at: (!bad("issued_at_ms")).then_some(c.issued_at),
                    expires_at: (!bad("expires_at_ms")).then_some(c.expires_at),
                    state: (!bad("state")).then_some(c.state),
                    damaged: [
                        "credential_id",
                        "swarm_id",
                        "member_id",
                        "session_id",
                        "epoch",
                        "ceiling",
                        "issued_by",
                        "issued_at_ms",
                        "expires_at_ms",
                        "state",
                        "token_hash",
                    ]
                    .into_iter()
                    .filter(|f| bad(f))
                    .collect(),
                };
                (n, shown)
            })
            .filter(|(_, c)| c.swarm.is_some())
            // What is stored as anything but live is in the list of all only.
            .filter(|(_, c)| which.all || c.state.is_some() && !c.is_over(which.now))
            .take(which.limit)
            .collect())
    }

    fn another_operator_has(
        &self,
        swarm: &SwarmId,
        operator: PrincipalRef,
    ) -> Result<bool, StoreError> {
        let t = self.read()?;
        Ok(t.grants.iter().any(|(who, s)| {
            matches!(who, PrincipalRef::Operator(_))
                && s == swarm
                && *who != operator
                && t.principals.get(who).is_some_and(|p| !p.revoked)
        }))
    }
}

impl LedgerStore for MemoryStore {
    fn uncertain_deliveries(
        &self,
        swarm: &SwarmId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(DeliveryRecord, WallMs)>, StoreError> {
        let tables = self.read()?;
        let mut rows: Vec<_> = tables
            .deliveries
            .values()
            .filter(|d| {
                &d.message_id.swarm == swarm
                    && d.status.state == DeliveryState::Uncertain
                    && d.admission_order > after
            })
            .collect();
        rows.sort_by_key(|d| d.admission_order);
        rows.into_iter()
            .take(limit)
            .map(|d| {
                let (_, at, _) = tables
                    .messages
                    .get(&d.message_id)
                    .ok_or_else(StoreError::corrupt)?;
                Ok((d.clone(), *at))
            })
            .collect()
    }
    fn admit(&mut self, a: Admission) -> Result<AdmitOutcome, StoreError> {
        self.write(points::ADMIT, |t| {
            let key = (a.swarm, a.sender.clone(), a.idempotency_key.clone());
            if let Some(existing) = t
                .idempotency
                .get(&key)
                .filter(|e| e.admitted_at >= a.remember_since)
            {
                return Ok(if existing.fingerprint == a.fingerprint {
                    AdmitOutcome::Duplicate {
                        message_id: existing.message_id,
                        delivery_id: existing.delivery_id,
                    }
                } else {
                    AdmitOutcome::FingerprintConflict
                });
            }
            if t.deliveries.contains_key(&a.delivery_id) {
                return Err(StoreError::Conflict);
            }
            let occupying: Vec<&DeliveryRecord> = t
                .deliveries
                .values()
                .filter(|d| QueueLimits::OCCUPYING.contains(&d.status.state))
                .collect();
            let count =
                |f: &dyn Fn(&DeliveryRecord) -> bool| occupying.iter().filter(|d| f(d)).count();
            let in_swarm = |d: &DeliveryRecord| d.message_id.swarm == a.swarm;
            let full = |n: usize, cap: u32| u32::try_from(n).map_or(true, |n| n >= cap);
            if full(occupying.len(), a.limits.per_kernel)
                || full(count(&in_swarm), a.limits.per_swarm)
                || full(
                    count(&|d| in_swarm(d) && d.sender == a.sender),
                    a.limits.per_sender,
                )
                || full(
                    count(&|d| in_swarm(d) && d.recipient == a.recipient),
                    a.limits.per_recipient,
                )
            {
                return Ok(AdmitOutcome::QueueFull);
            }
            let seq = match t.seqs.get(&(a.swarm, a.origin_node)) {
                None => Seq::FIRST,
                Some(last) => last.next().ok_or(StoreError::Exhausted)?,
            };
            let message_id = MessageId {
                swarm: a.swarm,
                origin_node: a.origin_node,
                origin_seq: seq,
            };
            let detail = a.audit_detail(&message_id);
            t.seqs.insert((a.swarm, a.origin_node), seq);
            t.idempotency.insert(
                key,
                Idem {
                    admitted_at: a.admitted_at,
                    fingerprint: a.fingerprint,
                    message_id,
                    delivery_id: a.delivery_id,
                },
            );
            // `admitted` → `queued` in the same step (SPEC §7.1 admission).
            t.deliveries.insert(
                a.delivery_id,
                DeliveryRecord {
                    delivery_id: a.delivery_id,
                    message_id,
                    sender: a.sender,
                    recipient: a.recipient,
                    status: DeliveryStatus::new(DeliveryState::Queued, false),
                    in_history: false,
                    exposed: false,
                    withdrawn: false,
                    lease_epoch: 0,
                    lease_open: false,
                    lease_holder: None,
                    admission_order: t
                        .admission_counter
                        .checked_add(1)
                        .ok_or(StoreError::Exhausted)?,
                    expires_at: a.expires_at,
                    hold: a.hold,
                    domain: DeliveryDomain::default(),
                },
            );
            t.admission_counter = t.admission_counter.saturating_add(1);
            t.admitted.push(a.delivery_id);
            t.messages
                .insert(message_id, (a.delivery_id, a.admitted_at, a.content));
            t.noted.push(row(
                a.admitted_at,
                Some(a.swarm),
                Some(a.delivery_id),
                "message.admitted",
                detail,
            ));
            Ok(AdmitOutcome::Admitted {
                message_id,
                delivery_id: a.delivery_id,
            })
        })
    }

    fn last_seq(&self, swarm: &SwarmId, node: &NodeId) -> Result<Option<Seq>, StoreError> {
        Ok(self.read()?.seqs.get(&(*swarm, *node)).copied())
    }

    fn prune(
        &mut self,
        terminal_before: WallMs,
        admitted_before: WallMs,
        max: u64,
        at: WallMs,
    ) -> Result<PruneReport, StoreError> {
        let left_out = self.left_out.clone();
        self.write(points::PRUNE, |t| {
            let mut candidates: Vec<(WallMs, u64, DeliveryId)> = t
                .terminal_at
                .iter()
                .filter(|(_, at)| **at < terminal_before)
                .filter_map(|(id, at)| {
                    let d = t.deliveries.get(id)?;
                    let (_, admitted, _) = t.messages.get(&d.message_id)?;
                    (*admitted < admitted_before && !left_out.contains(&d.message_id.swarm))
                        .then_some((*at, d.admission_order, *id))
                })
                .collect();
            candidates.sort();
            let limit = usize::try_from(max).unwrap_or(usize::MAX);
            let doomed: BTreeSet<DeliveryId> = candidates
                .into_iter()
                .take(limit)
                .map(|(_, _, id)| id)
                .collect();
            let mut ranges: BTreeMap<(SwarmId, NodeId), (Seq, Seq)> = BTreeMap::new();
            for id in &doomed {
                if let Some(d) = t.deliveries.remove(id) {
                    let m = d.message_id;
                    t.messages.remove(&m);
                    let r = ranges
                        .entry((m.swarm, m.origin_node))
                        .or_insert((m.origin_seq, m.origin_seq));
                    r.0 = r.0.min(m.origin_seq);
                    r.1 = r.1.max(m.origin_seq);
                }
                t.terminal_at.remove(id);
            }
            t.admitted.retain(|id| !doomed.contains(id));
            t.idempotency
                .retain(|_, e| !doomed.contains(&e.delivery_id));
            let report = PruneReport {
                messages: u64::try_from(doomed.len()).unwrap_or(u64::MAX),
                ranges: ranges
                    .into_iter()
                    .map(|((s, n), (lo, hi))| (s, n, lo, hi))
                    .collect(),
            };
            // A pass that removed nothing writes no event (SPEC §8, b7513bd).
            if report.messages > 0 {
                t.noted.push(row(
                    at,
                    None,
                    None,
                    "retention.pruned",
                    prune_detail(&report),
                ));
            }
            Ok(report)
        })
    }
}

impl MessageStore for MemoryStore {
    /// Nothing in memory is damaged from outside, but the read can fail.
    fn admissions_at_start(
        &self,
        _each: &mut dyn FnMut(swarm_kernel_core::traits::AdmittedOnce),
    ) -> Result<(), StoreError> {
        Ok(self.faults.check(swarm_kernel_store::points::READ)?)
    }

    fn admitted_at(&self, id: &MessageId) -> Result<Option<WallMs>, StoreError> {
        Ok(self.read()?.messages.get(id).map(|(_, at, _)| *at))
    }

    fn message(&self, id: &MessageId) -> Result<Option<StoredMessage>, StoreError> {
        let t = self.read()?;
        let Some((dlv, admitted_at, content)) = t.messages.get(id) else {
            return Ok(None);
        };
        let delivery = t.deliveries.get(dlv).ok_or(StoreError::corrupt())?;
        Ok(Some(StoredMessage {
            delivery: delivery.clone(),
            admitted_at: *admitted_at,
            content: content.clone(),
        }))
    }

    fn messages_after(
        &self,
        swarm: &SwarmId,
        after: Option<&MessageId>,
        max: usize,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let t = self.read()?;
        t.messages
            .iter()
            .filter(|(id, _)| id.swarm == *swarm && after.is_none_or(|a| *id > a))
            .take(max)
            .map(|(_, (dlv, admitted_at, content))| {
                let delivery = t.deliveries.get(dlv).ok_or(StoreError::corrupt())?;
                Ok(StoredMessage {
                    delivery: delivery.clone(),
                    admitted_at: *admitted_at,
                    content: content.clone(),
                })
            })
            .collect()
    }
}

impl OutboxStore for MemoryStore {
    fn delivery(&self, id: &DeliveryId) -> Result<Option<DeliveryRecord>, StoreError> {
        let row = self.read()?.deliveries.get(id).cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn stranded_with_its_sender(&self, id: &DeliveryId) -> Result<bool, StoreError> {
        let ended = swarm_kernel_core::delivery::SENDER_ENDED;
        Ok(self.read()?.audit.iter().any(|r| {
            r.delivery == Some(*id)
                && r.event.kind == "delivery.stranded"
                && r.event.detail.ends_with(ended)
        }))
    }

    fn deliveries_in(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError> {
        let t = self.read()?;
        Ok(t.admitted
            .iter()
            .filter_map(|id| t.deliveries.get(id))
            .filter(|d| d.message_id.swarm == *swarm && states.contains(&d.status.state))
            .cloned()
            .collect())
    }

    fn deliveries_open(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError> {
        debug_assert!(!states.iter().any(|s| s.is_terminal()), "not read here");
        let mut open = self.deliveries_in(swarm, states)?;
        open.retain(|d| !d.status.state.is_terminal());
        Ok(open)
    }

    fn deliveries_due(&self, now: WallMs) -> Result<Vec<DeliveryRecord>, StoreError> {
        let t = self.read()?;
        Ok(t.admitted
            .iter()
            .filter_map(|id| t.deliveries.get(id))
            .filter(|d| {
                (matches!(
                    d.status.state,
                    DeliveryState::Queued | DeliveryState::Dispatching
                ) || (d.status.state == DeliveryState::Uncertain && d.domain.stranded))
                    && d.expires_at <= now
                    && !self.left_out.contains(&d.message_id.swarm)
            })
            .cloned()
            .collect())
    }

    fn apply(
        &mut self,
        writes: &[TransitionWrite],
        availability: &[AvailabilityWrite],
        operation: Option<OperationRecord>,
    ) -> Result<(), StoreError> {
        self.write(points::APPLY, |t| {
            apply_transitions(t, writes)?;
            availability_in(t, availability)?;
            if let Some(op) = operation {
                record_operation(t, op)?;
            }
            Ok(())
        })
    }

    fn lane_order(
        &self,
        swarm: &SwarmId,
        recipient: &MemberId,
    ) -> Result<BTreeMap<MemberId, u64>, StoreError> {
        Ok(self
            .read()?
            .lanes
            .iter()
            .filter(|((s, r, _), _)| s == swarm && r == recipient)
            .map(|((_, _, sender), order)| (sender.clone(), *order))
            .collect())
    }

    fn inbox(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        after: Option<&MessageId>,
        max: usize,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let t = self.read()?;
        let start = after.and_then(|a| {
            let same_node = |d: &&DeliveryRecord| {
                d.message_id.swarm == *swarm
                    && d.message_id.origin_node == a.origin_node
                    && d.message_id.origin_seq <= a.origin_seq
            };
            let last = t.deliveries.values().filter(same_node);
            last.max_by_key(|d| d.message_id.origin_seq)
                .map(|d| d.admission_order)
        });
        let listed = [
            DeliveryState::Queued,
            DeliveryState::Dispatching,
            DeliveryState::HandedOff,
            DeliveryState::Uncertain,
        ];
        let found: Vec<DeliveryRecord> = t
            .admitted
            .iter()
            .filter_map(|id| t.deliveries.get(id))
            .filter(|d| {
                d.message_id.swarm == *swarm
                    && d.recipient == *member
                    && listed.contains(&d.status.state)
                    && d.admission_order > start.unwrap_or(0)
            })
            .take(max)
            .cloned()
            .collect();
        self.counted(found)
            .into_iter()
            .map(|delivery| {
                let (_, admitted_at, content) = t
                    .messages
                    .get(&delivery.message_id)
                    .ok_or(StoreError::Unavailable)?;
                Ok(StoredMessage {
                    delivery,
                    admitted_at: *admitted_at,
                    content: content.clone(),
                })
            })
            .collect()
    }

    fn expose(
        &mut self,
        exposed: &[ExposeWrite],
        settled: &[TransitionWrite],
    ) -> Result<(), StoreError> {
        self.write(points::APPLY, |t| {
            for w in exposed {
                let record = t
                    .deliveries
                    .get_mut(&w.delivery_id)
                    .ok_or(StoreError::Conflict)?;
                if record.status != w.expected {
                    return Err(StoreError::Conflict);
                }
                record.in_history = true;
                record.exposed = true;
                t.noted.push(Noted {
                    at: w.at,
                    swarm: Some(record.message_id.swarm),
                    delivery: Some(w.delivery_id),
                    event: w.audit.clone(),
                    found: false,
                });
            }
            apply_transitions(t, settled)
        })
    }

    fn write_audit(
        &mut self,
        id: &DeliveryId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(points::AUDIT, |t| {
            let swarm = t
                .deliveries
                .get(id)
                .ok_or(StoreError::Conflict)?
                .message_id
                .swarm;
            t.noted.push(Noted {
                at,
                swarm: Some(swarm),
                delivery: Some(*id),
                event: audit,
                found: false,
            });
            Ok(())
        })
    }
}

impl AuthorityStore for MemoryStore {
    fn authority(&self, swarm: &SwarmId) -> Result<Option<AuthorityRecord>, StoreError> {
        authority_of(self.read()?, swarm)
    }

    fn attach(&mut self, w: AttachWrite) -> Result<(), StoreError> {
        self.write(points::ATTACH, |t| {
            let current = authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
            let unchanged = current.driver_epoch == w.expected_driver_epoch
                && current.worker_generation == w.expected_worker_generation
                && current.authority == Authority::Kernel;
            if !unchanged || w.driver_epoch <= current.driver_epoch {
                return Err(StoreError::Conflict);
            }
            // The principal's own attachment: a compare-and-set on its stored
            // `attach_epoch`, which only ever rises (SPEC §15.4).
            let key = (w.swarm, w.driver);
            let stored = t.attachments.get(&key).map(|a| a.attach_epoch);
            if stored != w.expected_attach_epoch
                || w.attachment.attach_epoch <= w.expected_attach_epoch.unwrap_or(0)
                || w.attachment.kinds.is_empty()
            {
                return Err(StoreError::Conflict);
            }
            t.attachments.insert(key, w.attachment.clone());
            let record = t.authority.get_mut(&w.swarm).ok_or(StoreError::Conflict)?;
            record.driver_epoch = w.driver_epoch;
            record.worker_generation = w.worker_generation;
            t.noted.push(Noted {
                at: w.operation.at,
                swarm: Some(w.swarm),
                delivery: None,
                event: w.audit,
                found: false,
            });
            availability_in(t, &w.availability)?;
            upsert_operation(t, w.operation)
        })
    }

    fn attachment(
        &self,
        swarm: &SwarmId,
        driver: &DriverId,
    ) -> Result<Option<AttachmentRecord>, StoreError> {
        Ok(self.read()?.attachments.get(&(*swarm, *driver)).cloned())
    }

    fn attachments(
        &self,
        swarm: &SwarmId,
    ) -> Result<Vec<(DriverId, AttachmentRecord)>, StoreError> {
        let t = self.read()?;
        if t.unreadable_drivers.contains(swarm) {
            return Err(StoreError::corrupt());
        }
        Ok(t.attachments
            .iter()
            .filter(|((s, _), _)| s == swarm)
            .map(|((_, d), a)| (*d, a.clone()))
            .collect())
    }

    fn authority_audit(
        &mut self,
        swarm: &SwarmId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(points::AUTHORITY_AUDIT, |t| {
            authority_of(t, swarm)?.ok_or(StoreError::Conflict)?;
            t.noted.push(Noted {
                at,
                swarm: Some(*swarm),
                delivery: None,
                event: audit,
                found: false,
            });
            Ok(())
        })
    }
}

/// As the SQLite `may_leave`.
fn may_leave(t: &Tables, swarm: &SwarmId) -> Result<(), StoreError> {
    let a = authority_of(t, swarm)?.ok_or(StoreError::Conflict)?;
    if a.ext.mode_revision == 0 {
        let numbers = a.driver_epoch == 0
            && a.worker_generation == 0
            && a.lineage_revision == 0
            && a.placement_revision == 0;
        let rows = t.sessions.values().any(|s| s.swarm == *swarm)
            || t.credentials.values().any(|(c, _)| c.swarm == *swarm)
            || t.availability.keys().any(|k| k.0 == *swarm)
            || t.lanes.keys().any(|k| k.0 == *swarm)
            || t.seqs.keys().any(|k| k.0 == *swarm)
            || t.messages.keys().any(|k| k.swarm == *swarm)
            || t.deliveries.values().any(|d| d.message_id.swarm == *swarm)
            || t.idempotency.keys().any(|k| k.0 == *swarm)
            || t.lineage.keys().any(|k| k.0 == *swarm)
            || t.launches.keys().any(|k| k.0 == *swarm)
            || t.spawn_history.iter().any(|s| s.swarm == *swarm)
            || t.proposals.values().any(|p| p.swarm == *swarm)
            || t.intents.values().any(|i| i.swarm == *swarm)
            || t.handbacks.values().any(|h| h.meta.swarm == *swarm)
            || t.attachments.keys().any(|k| k.0 == *swarm);
        if rows || !numbers {
            return Err(StoreError::corrupt());
        }
    }
    let open = t.deliveries.values().filter(|d| {
        d.message_id.swarm == *swarm
            && matches!(
                d.status.state,
                DeliveryState::Queued | DeliveryState::Dispatching
            )
    });
    let (count, until) = open.fold((0u64, None), |(n, until), d| {
        (n.saturating_add(1), until.max(Some(d.expires_at)))
    });
    until.map_or(Ok(()), |until| {
        Err(StoreError::OpenDeliveries { count, until })
    })
}

impl SwitchStore for MemoryStore {
    fn may_leave_native(&self, swarm: &SwarmId) -> Result<(), StoreError> {
        may_leave(self.read()?, swarm)
    }

    fn last_transition(&self, swarm: &SwarmId) -> Result<Option<TransitionRecord>, StoreError> {
        let t = self.read()?;
        // The revision at begin, as the SQLite store; a seeded switch has none.
        let revision = |id| t.switch_details.get(id).map(|d| d.revisions.mode);
        Ok(t.transitions
            .iter()
            .filter(|(s, t)| s == swarm && t.phase == TransitionPhase::Committed)
            .max_by_key(|(_, t)| (revision(&t.transition_id), t.committed_at, t.transition_id))
            .map(|(_, t)| t.clone()))
    }

    fn transition_detail(&self, id: &TransitionId) -> Result<Option<TransitionDetail>, StoreError> {
        let row = self.read()?.switch_details.get(id).cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn settlements(&self, id: &TransitionId) -> Result<Vec<SettlementRecord>, StoreError> {
        Ok(self
            .read()?
            .settlement_rows
            .range((*id, String::new())..)
            .take_while(|((t, _), _)| t == id)
            .map(|(_, r)| r.clone())
            .collect())
    }

    fn switch(&mut self, w: SwitchWrite) -> Result<(), StoreError> {
        self.write(points::SWITCH, |t| {
            switch_in(t, &w)?;
            settle_credentials(t, &w.swarm, w.at)
        })
    }

    fn manifest_page(
        &self,
        id: &TransitionId,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ManifestItem>, StoreError> {
        let rows = page_after(&self.read()?.manifest_rows, id, after, limit);
        Ok(self.counted(rows))
    }

    fn settlements_page(
        &self,
        id: &TransitionId,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SettlementRecord>, StoreError> {
        let rows = page_after(&self.read()?.settlement_rows, id, after, limit);
        Ok(self.counted(rows))
    }

    fn settlement_count(&self, id: &TransitionId) -> Result<u64, StoreError> {
        let n = self
            .read()?
            .settlement_rows
            .range((*id, String::new())..)
            .take_while(|((t, _), _)| t == id)
            .count();
        Ok(u64::try_from(n).unwrap_or(u64::MAX))
    }

    fn previous_operator(&self, swarm: &SwarmId) -> Result<Option<OperatorId>, StoreError> {
        let t = self.read()?;
        let said = |r: &AuditRow| gave(swarm, r.swarm, Some(r.event.kind));
        let last = t.audit.iter().rev().find(|r| said(r) != Handover::No);
        Ok(last
            .filter(|r| said(r) == Handover::Yes)
            .and_then(|r| operator_given(r.event.kind, &r.actor.to_string(), &r.event.detail)))
    }

    fn handed_back(&self, swarm: &SwarmId) -> Result<Option<HandedBack>, StoreError> {
        let t = self.read()?;
        let Some(h) = t.handed_back.get(swarm).copied() else {
            return Ok(None);
        };
        let counter = t.seqs.get(&(*swarm, h.node)).map_or(0, |s| s.get());
        let above = t.messages.keys().any(|m| {
            m.swarm == *swarm && m.origin_node == h.node && m.origin_seq.get() > h.last_origin_seq
        });
        Ok((counter == h.last_origin_seq && !above).then_some(h))
    }

    fn message_counter(&self, swarm: &SwarmId, node: &NodeId) -> Result<u64, StoreError> {
        let t = self.read()?;
        let last = t.seqs.get(&(*swarm, *node)).map_or(0, |s| s.get());
        let message = t
            .messages
            .keys()
            .any(|m| m.swarm == *swarm && m.origin_node == *node && m.origin_seq.get() > last);
        let handed_back =
            (t.handed_back.get(swarm)).is_some_and(|h| h.node == *node && h.last_origin_seq > last);
        let took_over = t.transitions.iter().any(|(s, r)| {
            let said = |d: &TransitionDetail| {
                let p = serde_json::from_slice::<serde_json::Value>(&d.begin_params).ok()?;
                p.get("last_native_seq")?.as_u64()
            };
            s == swarm
                && (r.phase, r.to) == (TransitionPhase::Committed, Authority::Kernel)
                && (t.switch_details.get(&r.transition_id))
                    .is_some_and(|d| said(d).is_none_or(|n| n > last))
        });
        if message || handed_back || took_over {
            Err(StoreError::corrupt())
        } else {
            Ok(last)
        }
    }

    fn manifest(&self, id: &TransitionId) -> Result<Vec<ManifestItem>, StoreError> {
        Ok(self
            .read()?
            .manifest_rows
            .range((*id, String::new())..)
            .take_while(|((t, _), _)| t == id)
            .map(|(_, r)| r.clone())
            .collect())
    }

    fn handback(
        &self,
        swarm: &SwarmId,
        id: &HandbackId,
    ) -> Result<Option<HandbackMeta>, StoreError> {
        Ok(self
            .read()?
            .handbacks
            .get(id)
            .filter(|h| h.meta.swarm == *swarm)
            .map(|h| h.meta.clone()))
    }

    /// Nothing in memory is damaged from outside.
    fn drains_at_start(&self) -> Result<Vec<DrainAtStart>, StoreError> {
        Ok(Vec::new())
    }

    /// Nothing in memory is damaged from outside.
    fn handbacks_at_start(
        &self,
    ) -> Result<Vec<swarm_kernel_core::ext_paseo::switch::HandbackMeta>, StoreError> {
        Ok(Vec::new())
    }

    fn was_switched(&self, swarm: &SwarmId) -> Result<bool, StoreError> {
        let t = self.read()?;
        let mut switches = t.transitions.iter().filter(|(of, _)| of == swarm);
        Ok(switches.any(|(_, x)| x.phase == TransitionPhase::Committed)
            || t.handbacks.values().any(|h| h.meta.swarm == *swarm))
    }

    fn handbacks_of(&self, swarm: &SwarmId) -> Result<Vec<HandbackId>, StoreError> {
        Ok(self
            .read()?
            .handbacks
            .values()
            .filter(|h| h.meta.swarm == *swarm)
            .map(|h| h.meta.handback_id)
            .collect())
    }

    fn handback_items(
        &self,
        id: &HandbackId,
        part: HandbackPart,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let t = self.read()?;
        let Some(h) = t.handbacks.get(id) else {
            return Ok(Vec::new());
        };
        let items: Vec<&Vec<u8>> = match part {
            HandbackPart::Header => vec![&h.header],
            HandbackPart::Policy => vec![&h.policy],
            HandbackPart::Lineage => h.lineage.iter().collect(),
            HandbackPart::Intents => h.intents.iter().collect(),
            HandbackPart::Deliveries => h.deliveries.iter().collect(),
        };
        let from = usize::try_from(from).unwrap_or(usize::MAX);
        Ok(items.into_iter().skip(from).take(limit).cloned().collect())
    }

    fn consume_handback(&mut self, w: HandbackConsume) -> Result<(), StoreError> {
        self.write(points::HANDBACK_CONSUME, |t| {
            let h = t
                .handbacks
                .get_mut(&w.handback_id)
                .ok_or(StoreError::Conflict)?;
            let m = &mut h.meta;
            if m.swarm != w.swarm || m.digest != w.digest || m.consumed.is_some() {
                return Err(StoreError::Conflict);
            }
            m.consumed = Some(w.consumption.clone());
            for event in &w.audit {
                t.noted.push(Noted {
                    at: w.consumption.at,
                    swarm: Some(w.swarm),
                    delivery: None,
                    event: event.clone(),
                    found: false,
                });
            }
            Ok(())
        })
    }
}

fn revisions_of(t: &Tables, record: &AuthorityRecord) -> Revisions {
    Revisions {
        mode: record.ext.mode_revision,
        policy: t.policies.get(&record.swarm).map_or(0, |p| p.revision),
        lineage: record.lineage_revision,
        placement: record.placement_revision,
    }
}

fn open_detail(
    t: &Tables,
    swarm: &SwarmId,
    id: &TransitionId,
) -> Result<TransitionDetail, StoreError> {
    match t.switch_details.get(id) {
        Some(d) if d.swarm == *swarm && d.record.phase.is_open() => Ok(d.clone()),
        _ => Err(StoreError::Conflict),
    }
}

/// Closes the open switch `id`: its detail, the closed-switch list and the record.
fn close_switch(
    t: &mut Tables,
    swarm: &SwarmId,
    id: &TransitionId,
    phase: TransitionPhase,
    at: WallMs,
    reason: Option<String>,
) -> Result<(), StoreError> {
    let d = t.switch_details.get_mut(id).ok_or(StoreError::Conflict)?;
    d.record.phase = phase;
    d.record.committed_at = (phase == TransitionPhase::Committed).then_some(at);
    d.closed_at = Some(at);
    d.abort_reason = reason;
    let closed = d.record.clone();
    t.transitions.push((*swarm, closed));
    let a = t.authority.get_mut(swarm).ok_or(StoreError::Conflict)?;
    a.ext.transition = None;
    Ok(())
}

fn handed_back(m: &HandbackMeta, change: &ModeChange, counter: &OwnCounter) -> HandedBack {
    HandedBack {
        handback_id: m.handback_id,
        mode_revision: change.mode_revision,
        node: counter.node,
        last_origin_seq: counter.after,
    }
}

/// As the SQLite `counter_in`.
fn counter_in(t: &mut Tables, swarm: &SwarmId, c: &OwnCounter) -> Result<(), StoreError> {
    let key = (*swarm, c.node);
    if t.seqs.get(&key).map_or(0, |s| s.get()) != c.before || c.after < c.before {
        return Err(StoreError::Conflict);
    }
    if c.after > c.before {
        let after = Seq::new(c.after).map_err(|_| StoreError::corrupt())?;
        t.seqs.insert(key, after);
    }
    Ok(())
}

fn switch_in(t: &mut Tables, w: &SwitchWrite) -> Result<(), StoreError> {
    // As the SQLite `refuse_created`: only an adoption touches a created Swarm.
    if !matches!(w.step, SwitchStep::Adopt(_))
        && t.authority.get(&w.swarm).is_some_and(|a| a.is_created())
    {
        return Err(StoreError::CreatedSwarm);
    }
    match &w.step {
        SwitchStep::Begin {
            detail,
            expected_driver_epoch,
            manifest,
            lifecycle,
        } => {
            let current = authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
            if detail.swarm != w.swarm
                || current.ext.transition.is_some()
                || current.authority != detail.record.from
                || current.driver_epoch != *expected_driver_epoch
                || revisions_of(t, &current) != detail.revisions
                || !detail.record.phase.is_open()
                || t.switch_details.contains_key(&detail.record.transition_id)
            {
                return Err(StoreError::Conflict);
            }
            t.switch_details
                .insert(detail.record.transition_id, (**detail).clone());
            for item in manifest {
                let key = (detail.record.transition_id, item.item_ref.clone());
                if t.manifest_rows.insert(key, item.clone()).is_some() {
                    return Err(StoreError::Conflict);
                }
            }
            if let Some(lw) = lifecycle {
                commit_lifecycle_in(t, lw)?;
            }
            let a = t.authority.get_mut(&w.swarm).ok_or(StoreError::Conflict)?;
            a.ext.transition = Some(detail.record.clone());
        }
        SwitchStep::Settle { transition, items } => {
            let d = open_detail(t, &w.swarm, transition)?;
            if d.record.phase != TransitionPhase::FencingIn {
                return Err(StoreError::Conflict);
            }
            for item in items {
                let key = (*transition, item.item_ref.clone());
                if t.settlement_rows.insert(key, item.clone()).is_some() {
                    return Err(StoreError::Conflict);
                }
            }
        }
        SwitchStep::Abort { transition, reason } => {
            open_detail(t, &w.swarm, transition)?;
            close_switch(
                t,
                &w.swarm,
                transition,
                TransitionPhase::Aborted,
                w.at,
                Some(reason.clone()),
            )?;
        }
        SwitchStep::Commit(c) => {
            let current = authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
            open_detail(t, &w.swarm, &c.transition)?;
            if revisions_of(t, &current) != c.expected
                || Some(c.change.mode_revision) != current.ext.mode_revision.checked_add(1)
                || c.change.driver_epoch <= current.driver_epoch
            {
                return Err(StoreError::Conflict);
            }
            if c.change.authority == Authority::Kernel {
                may_leave(t, &w.swarm)?;
                t.launches.retain(|(swarm, _, _), _| *swarm != w.swarm);
            }
            commit_lifecycle_in(t, &c.lifecycle)?;
            for session in &c.sessions {
                if session.swarm != w.swarm {
                    return Err(StoreError::Conflict);
                }
                bind_in(t, session.clone(), false, w.at)?;
            }
            counter_in(t, &w.swarm, &c.counter)?;
            let a = t.authority.get_mut(&w.swarm).ok_or(StoreError::Conflict)?;
            a.authority = c.change.authority;
            a.ext.native_mode = c.change.native_mode;
            a.ext.mode_revision = c.change.mode_revision;
            a.driver_epoch = c.change.driver_epoch;
            if let Some(operation_id) = &c.close_window {
                t.shadow.close_open_window(&w.swarm, w.at, operation_id);
            }
            if let Some(h) = &c.handback {
                let m = &h.meta;
                if m.swarm != w.swarm
                    || m.transition != Some(c.transition)
                    || m.consumed.is_some()
                    || t.handbacks.insert(m.handback_id, h.clone()).is_some()
                {
                    return Err(StoreError::Conflict);
                }
                t.handed_back
                    .insert(m.swarm, handed_back(m, &c.change, &c.counter));
            }
            close_switch(
                t,
                &w.swarm,
                &c.transition,
                TransitionPhase::Committed,
                w.at,
                None,
            )?;
            authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
        }
        SwitchStep::Offline(o) => {
            // SPEC §12.5: as the SQLite `offline_in`.
            let current = authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
            let open = current
                .ext
                .transition
                .as_ref()
                .map(|x| (x.transition_id, x.phase));
            if current.authority != Authority::Kernel
                || o.change.authority != Authority::Native
                || revisions_of(t, &current) != o.expected
                || current.driver_epoch != o.expected_driver_epoch
                || open != o.abort.map(|id| (id, TransitionPhase::DrainingOut))
                || Some(o.change.mode_revision) != current.ext.mode_revision.checked_add(1)
                || o.change.driver_epoch <= current.driver_epoch
                || o.lifecycle.swarm != w.swarm
            {
                return Err(StoreError::Conflict);
            }
            check_approval(t, &o.operator, o.operator_epoch, &o.by)?;
            if let Some(id) = &o.abort {
                open_detail(t, &w.swarm, id)?;
                close_switch(
                    t,
                    &w.swarm,
                    id,
                    TransitionPhase::Aborted,
                    w.at,
                    Some(OFFLINE_ABORT_REASON.to_owned()),
                )?;
            }
            commit_lifecycle_in(t, &o.lifecycle)?;
            counter_in(t, &w.swarm, &o.counter)?;
            let a = t.authority.get_mut(&w.swarm).ok_or(StoreError::Conflict)?;
            a.authority = o.change.authority;
            a.ext.native_mode = o.change.native_mode;
            a.ext.mode_revision = o.change.mode_revision;
            a.driver_epoch = o.change.driver_epoch;
            let h = &o.handback;
            let count = |items: &[Vec<u8>]| u64::try_from(items.len()).ok();
            if h.meta.swarm != w.swarm
                || h.meta.transition.is_some()
                || h.meta.consumed.is_some()
                || Some(h.meta.lineage) != count(&h.lineage)
                || Some(h.meta.intents) != count(&h.intents)
                || Some(h.meta.deliveries) != count(&h.deliveries)
                || t.handbacks.insert(h.meta.handback_id, h.clone()).is_some()
            {
                return Err(StoreError::Conflict);
            }
            t.handed_back
                .insert(h.meta.swarm, handed_back(&h.meta, &o.change, &o.counter));
            authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
        }
        SwitchStep::Adopt(a) => {
            // SPEC §12.6: as the SQLite `adopt_in`.
            let current = authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
            let open = current
                .ext
                .transition
                .as_ref()
                .map(|x| (x.transition_id, x.phase));
            let held = t.principals.iter().any(|(id, p)| {
                matches!(id, PrincipalRef::Operator(_))
                    && !p.revoked
                    && t.grants.contains(&(*id, w.swarm))
            });
            let live: BTreeSet<PrincipalRef> = t
                .principals
                .iter()
                .filter(|(_, p)| !p.revoked && p.operator == Some(a.operator))
                .map(|(id, _)| *id)
                .collect();
            if current.authority != a.authority
                || revisions_of(t, &current) != a.expected
                || current.driver_epoch != a.expected_driver_epoch
                || open != a.open
                || held
                || live != a.granted
            {
                return Err(StoreError::Conflict);
            }
            check_approval(t, &a.operator, a.operator_epoch, &a.by)?;
            t.grants
                .insert((PrincipalRef::Operator(a.operator), w.swarm));
            for id in &a.granted {
                t.grants.insert((*id, w.swarm));
            }
            if let Some((id, _)) = &a.open {
                open_detail(t, &w.swarm, id)?;
                close_switch(
                    t,
                    &w.swarm,
                    id,
                    TransitionPhase::Aborted,
                    w.at,
                    Some(ADOPTED_ABORT_REASON.to_owned()),
                )?;
            }
        }
    }
    for event in &w.audit {
        t.noted.push(Noted {
            at: w.at,
            swarm: Some(w.swarm),
            delivery: None,
            event: event.clone(),
            found: false,
        });
    }
    if let Some(op) = &w.operation {
        record_operation(t, op.clone())?;
    }
    Ok(())
}

impl ControlStore for MemoryStore {
    fn operation(&self, key: &OperationKey) -> Result<Option<OperationRecord>, StoreError> {
        let row = self.read()?.operations.get(key).cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn swarm(&self, id: &SwarmId) -> Result<Option<SwarmRecord>, StoreError> {
        Ok(self.read()?.swarms.get(id).cloned())
    }

    fn swarms(&self) -> Result<Vec<SwarmRecord>, StoreError> {
        Ok(self.read()?.swarms.values().cloned().collect())
    }

    /// It does not know which: every pass looks at every Swarm.
    fn swarms_with_work(&self) -> Result<BTreeSet<SwarmId>, StoreError> {
        Ok(self.read()?.swarms.keys().copied().collect())
    }

    fn take_written(&mut self) -> Written {
        Written::Anywhere
    }

    fn swarm_id_by_key(&self, locator: &str, team: &TeamId) -> Result<Option<SwarmId>, StoreError> {
        Ok(self
            .read()?
            .swarms
            .values()
            .find(|s| s.locator == locator && s.team_id == *team)
            .map(|s| s.swarm_id))
    }

    fn project_by_locator(&self, locator: &str) -> Result<Option<ProjectId>, StoreError> {
        Ok(self
            .read()?
            .swarms
            .values()
            .find(|s| s.locator == locator)
            .map(|s| s.project_id))
    }

    fn register_swarm(
        &mut self,
        swarm: SwarmRecord,
        registration: Option<Registration>,
        scope_to: PrincipalRef,
        operation: OperationRecord,
    ) -> Result<(), StoreError> {
        self.write(points::REGISTER_SWARM, |t| {
            if t.principals.get(&scope_to).is_none_or(|p| p.revoked) {
                return Err(StoreError::Revoked);
            }
            let taken = t.swarms.contains_key(&swarm.swarm_id)
                || t.swarms
                    .values()
                    .any(|s| s.locator == swarm.locator && s.team_id == swarm.team_id);
            if taken || other_project(t, &swarm) {
                return Err(StoreError::Conflict);
            }
            t.grants.insert((scope_to, swarm.swarm_id));
            // The registering operator's live drivers gain the swarm too (SPEC §12.2).
            if let PrincipalRef::Operator(op) = scope_to {
                let drivers: Vec<PrincipalRef> = t
                    .principals
                    .iter()
                    .filter(|(_, p)| p.operator == Some(op) && !p.revoked)
                    .map(|(id, _)| *id)
                    .collect();
                for d in drivers {
                    t.grants.insert((d, swarm.swarm_id));
                }
            }
            t.noted.push(row(
                operation.at,
                Some(swarm.swarm_id),
                None,
                "swarm.registered",
                format!("{}{}", swarm.swarm_id, Auth::note(operation.auth.as_ref())),
            ));
            t.authority.insert(
                swarm.swarm_id,
                AuthorityRecord::registered(swarm.swarm_id, operation.at, registration),
            );
            t.swarms.insert(swarm.swarm_id, swarm);
            record_operation(t, operation)
        })
    }

    fn granted_swarms(&self, principal: PrincipalRef) -> Result<Vec<SwarmId>, StoreError> {
        Ok(self
            .read()?
            .grants
            .iter()
            .filter(|(p, _)| *p == principal)
            .map(|(_, s)| *s)
            .collect())
    }

    fn policy(&self, swarm: &SwarmId) -> Result<Option<PolicyRecord>, StoreError> {
        Ok(self.read()?.policies.get(swarm).cloned())
    }

    fn session(&self, id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        let row = self.read()?.sessions.get(id).cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn session_key(&self, id: &SessionId) -> Result<Option<SessionKey>, StoreError> {
        Ok(self.session(id)?.map(|s| SessionKey {
            swarm: Some(s.swarm),
            epoch: Some(s.epoch),
            owner: Some(s.owner),
        }))
    }

    fn current_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, StoreError> {
        let t = self.read()?;
        let row = t
            .current
            .get(&(*swarm, member.clone()))
            .and_then(|id| t.sessions.get(id))
            .filter(|s| s.ended.is_none())
            .cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn open_sessions_owned_by(
        &self,
        owner: &SessionOwner,
    ) -> Result<Vec<SessionRecord>, StoreError> {
        let rows = open_sessions_in(self.read()?, owner);
        Ok(self.counted(rows))
    }

    fn bindings_of(&self, driver: &DriverId) -> Result<Vec<BoundSession>, StoreError> {
        let rows = open_sessions_in(self.read()?, &SessionOwner::Driver(*driver));
        let rows = self.counted(rows).into_iter();
        let bound = |s: SessionRecord| BoundSession {
            session: s.session_id,
            swarm: Some(s.swarm),
            binding: s.binding,
        };
        Ok(rows.map(bound).collect())
    }

    fn count_open_sessions(&self, swarm: &SwarmId) -> Result<usize, StoreError> {
        let t = self.read()?;
        let current = t.current.values().filter_map(|id| t.sessions.get(id));
        let open = current.filter(|s| s.swarm == *swarm && s.ended.is_none());
        let open = open.count();
        // One row, as the SQLite store.
        self.counted(vec![()]);
        Ok(open)
    }

    fn open_sessions(&self, swarm: &SwarmId) -> Result<Vec<SessionRecord>, StoreError> {
        let t = self.read()?;
        let mut rows: Vec<SessionRecord> = t
            .current
            .values()
            .filter_map(|id| t.sessions.get(id))
            .filter(|s| s.swarm == *swarm && s.ended.is_none())
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.member.cmp(&b.member));
        Ok(self.counted(rows))
    }

    fn latest_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, StoreError> {
        let t = self.read()?;
        let row = t
            .current
            .get(&(*swarm, member.clone()))
            .and_then(|id| t.sessions.get(id))
            .cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }
}

impl Tables {
    /// Whether `s` is the session of its member now. `current` keeps one that has ended, for its
    /// epoch.
    fn is_current(&self, s: &SessionRecord) -> bool {
        s.ended.is_none() && self.current.get(&(s.swarm, s.member.clone())) == Some(&s.session_id)
    }

    /// Whether `member` still has a current session.
    fn has_one(&self, swarm: &SwarmId, member: &MemberId) -> bool {
        let id = self.current.get(&(*swarm, member.clone()));
        id.and_then(|id| self.sessions.get(id))
            .is_some_and(|s| self.is_current(s))
    }
}

/// The compare-and-set delivery transitions of `apply`, on the write's copy (also
/// used by lifecycle settlements).
fn apply_transitions(t: &mut Tables, writes: &[TransitionWrite]) -> Result<(), StoreError> {
    for w in writes {
        let known = t.deliveries.get(&w.delivery_id);
        if known.is_some_and(|d| {
            w.revives(&d.domain)
                || w.needs_session(&d.domain) && !t.has_one(&d.message_id.swarm, &d.recipient)
        }) {
            return Err(StoreError::Conflict);
        }
        let record = t
            .deliveries
            .get_mut(&w.delivery_id)
            .ok_or(StoreError::Conflict)?;
        if record.status != w.expected || record.lease_epoch != w.expected_lease {
            return Err(StoreError::Conflict);
        }
        record.lease_open =
            !w.close_lease && lease_open_after(record.lease_open, w.expected.state, w.next.state);
        if w.next.state.is_terminal() {
            t.terminal_at.insert(w.delivery_id, w.at);
        }
        record.status = w.next;
        record.in_history |= w.enters_history();
        if let Some(d) = &w.deadline {
            set_deadline(record, d)?;
        }
        if let Some(domain) = &w.domain {
            // The stranded mark is permanent (SPEC §15.9), as the SQLite store.
            if record.domain.stranded && !domain.stranded {
                return Err(StoreError::corrupt());
            }
            record.domain = domain.clone();
        }
        if let Some((epoch, holder)) = w.lease {
            record.lease_epoch = epoch.get();
            record.lease_holder = Some(holder);
            let lane = (
                record.message_id.swarm,
                record.recipient.clone(),
                record.sender.clone(),
            );
            t.lease_counter = t
                .lease_counter
                .checked_add(1)
                .ok_or(StoreError::Exhausted)?;
            t.lanes.insert(lane, t.lease_counter);
        }
        t.noted.push(Noted {
            at: w.at,
            swarm: Some(record.message_id.swarm),
            delivery: Some(w.delivery_id),
            event: w.audit.clone(),
            found: false,
        });
        if let Some(also) = &w.also_audit {
            t.noted.push(Noted {
                at: w.at,
                swarm: Some(record.message_id.swarm),
                delivery: Some(w.delivery_id),
                event: also.clone(),
                found: false,
            });
        }
    }
    Ok(())
}

fn set_deadline(record: &mut DeliveryRecord, d: &Deadline) -> Result<(), StoreError> {
    if !d.is_consistent() {
        return Err(StoreError::Conflict);
    }
    record.expires_at = d.expires_at;
    record.hold = d.hold;
    Ok(())
}

/// The compare-and-set record writes of SPEC §14.15 with their audit events.
fn availability_in(t: &mut Tables, writes: &[AvailabilityWrite]) -> Result<(), StoreError> {
    for w in writes {
        let key = (w.swarm, w.member.clone());
        if t.availability.get(&key) != w.expected.as_ref() {
            return Err(StoreError::Conflict);
        }
        match &w.next {
            Some(n) => {
                if n.swarm != w.swarm || n.member != w.member || !n.is_consistent() {
                    return Err(StoreError::Conflict);
                }
                t.availability.insert(key, n.clone());
            }
            None => {
                t.availability.remove(&key);
            }
        }
        for d in &w.deadlines {
            let record = t
                .deliveries
                .get_mut(&d.delivery)
                .ok_or(StoreError::Conflict)?;
            if record.deadline() != d.expected {
                return Err(StoreError::Conflict);
            }
            set_deadline(record, &d.next)?;
        }
        t.noted.extend(w.audit.iter().map(|event| Noted {
            at: w.at,
            swarm: Some(w.swarm),
            delivery: None,
            event: event.clone(),
            found: false,
        }));
    }
    Ok(())
}

impl AvailabilityStore for MemoryStore {
    fn availability(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<AvailabilityRecord>, StoreError> {
        let key = (*swarm, member.clone());
        Ok(self.read()?.availability.get(&key).cloned())
    }

    fn availabilities(&self, swarm: &SwarmId) -> Result<Vec<AvailabilityRecord>, StoreError> {
        let rows = self.read()?.availability.values();
        Ok(rows.filter(|r| r.swarm == *swarm).cloned().collect())
    }

    fn waiting(&self, due: Option<WallMs>) -> Result<Vec<AvailabilityRecord>, StoreError> {
        let mut rows: Vec<(WallMs, AvailabilityRecord)> = self
            .read()?
            .availability
            .values()
            .filter_map(|r| Some((r.wait_end?, r.clone())))
            .filter(|(end, _)| due.is_none_or(|d| *end <= d))
            .filter(|(_, r)| !self.left_out.contains(&r.swarm))
            .collect();
        // Stable: equal ends stay in (Swarm, member) order.
        rows.sort_by_key(|(end, _)| *end);
        Ok(rows.into_iter().map(|(_, r)| r).collect())
    }

    fn write_availability(&mut self, write: AvailabilityWrite) -> Result<(), StoreError> {
        self.write(points::AVAILABILITY, |t| {
            availability_in(t, std::slice::from_ref(&write))
        })
    }
}

fn commit_policy_in(
    t: &mut Tables,
    policy: PolicyRecord,
    at: WallMs,
    by: Option<PrincipalRef>,
    auth: Option<&Auth>,
) -> Result<(), StoreError> {
    let current = t.policies.get(&policy.swarm).map_or(0, |p| p.revision);
    if current.checked_add(1) != Some(policy.revision) {
        return Err(StoreError::Conflict);
    }
    t.noted.push(row(
        at,
        Some(policy.swarm),
        None,
        "policy.committed",
        format!(
            "{} revision {} digest {}{}",
            policy.swarm,
            policy.revision,
            policy.policy_digest,
            Auth::note(auth)
        ),
    ));
    if let Some(by) = by {
        t.shadow.committers.insert(policy.swarm, by);
    }
    record_used(t, &policy);
    t.policies.insert(policy.swarm, policy);
    Ok(())
}

/// Records the members of `policy` as used IDs, with the lists that it gives them.
fn record_used(t: &mut Tables, policy: &PolicyRecord) {
    let value: serde_json::Value = serde_json::from_slice(&policy.policy).unwrap_or_default();
    let id = |m: &serde_json::Value, name: &str| m.get(name)?.as_str()?.parse::<MemberId>().ok();
    let members = value.get("members").and_then(|m| m.as_array());
    let members = members.into_iter().flatten();
    let members = members.filter_map(|m| Some((id(m, "member_id")?, id(m, "parent_member_id"))));
    let used = |id: &MemberId| t.used.get(&(policy.swarm, id.clone())).cloned();
    for (member, asked_by) in asked::of_policy(&members.collect(), used) {
        // What an operator brought back stays so.
        t.used.entry((policy.swarm, member)).or_default().asked_by = asked_by;
    }
}

/// SPEC §15.4 "A session ends": the named session must be its member's latest and
/// not ended.
fn end_in(
    t: &mut Tables,
    end: &swarm_kernel_core::lineage::SessionEnd,
    at: WallMs,
) -> Result<(), StoreError> {
    let latest = t.current.get(&(end.swarm, end.member.clone())).copied();
    let session = t
        .sessions
        .get_mut(&end.session_id)
        .filter(|s| latest == Some(s.session_id) && s.epoch == end.epoch && s.ended.is_none())
        .ok_or(StoreError::Conflict)?;
    session.ended = Some(swarm_kernel_core::traits::SessionEnded {
        at,
        reason: end.reason,
    });
    Ok(())
}

fn bind_in(
    t: &mut Tables,
    mut session: SessionRecord,
    same_agent: bool,
    at: WallMs,
) -> Result<(), StoreError> {
    if !owner_fits_bytes(&session.owner, &session.session_id, &session.binding) {
        return Err(StoreError::corrupt());
    }
    let key = (session.swarm, session.member.clone());
    let previous = t.current.get(&key).and_then(|id| t.sessions.get(id));
    let current = previous.map_or(0, |s| s.epoch.get());
    let suspended = previous.filter(|_| same_agent).and_then(|s| s.suspended);
    session.suspended = suspended.or(session.suspended);
    if current.checked_add(1) != Some(session.epoch.get())
        || t.sessions.contains_key(&session.session_id)
    {
        return Err(StoreError::Conflict);
    }
    t.noted.push(row(
        at,
        Some(session.swarm),
        None,
        "session.bound",
        session.audit_detail(),
    ));
    t.current.insert(key, session.session_id);
    t.sessions.insert(session.session_id, session);
    Ok(())
}

impl PrincipalStore for MemoryStore {
    fn hold_writes(&mut self) -> Result<(), StoreError> {
        if self.held.is_some() {
            return Err(StoreError::Conflict);
        }
        self.held = Some(Box::new(self.t.clone()));
        Ok(())
    }

    fn release_writes(&mut self, commit: bool) -> Result<(), StoreError> {
        let Some(before) = self.held.take() else {
            return Ok(());
        };
        let done = if commit {
            self.faults
                .check(points::HELD_COMMIT)
                .map_err(StoreError::from)
        } else {
            Ok(())
        };
        if !commit || done.is_err() {
            self.t = *before;
        }
        done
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

    fn principal(&self, id: &PrincipalRef) -> Result<Option<PrincipalRecord>, StoreError> {
        let t = self.read()?;
        Ok(t.principals.get(id).map(|p| principal_record(t, *id, p)))
    }

    fn is_revoked(&self, id: &PrincipalRef) -> Result<bool, StoreError> {
        Ok(self.read()?.principals.get(id).is_some_and(|p| p.revoked))
    }

    fn live_principal(&self, id: &PrincipalRef) -> Result<Option<PrincipalRecord>, StoreError> {
        let t = self.read()?;
        let live = principal_live(t, id) == Some(true);
        Ok(t.principals
            .get(id)
            .filter(|_| live)
            .map(|p| principal_record(t, *id, p)))
    }

    fn callers_readable(&self) -> Result<(), StoreError> {
        self.read().map(|_| ())
    }

    fn principal_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<PrincipalRecord>, StoreError> {
        let t = self.read()?;
        Ok(t.principals
            .iter()
            .find(|(_, p)| !p.revoked && p.token_hash.as_ref() == Some(token_hash))
            .map(|(id, p)| principal_record(t, *id, p)))
    }

    fn principals(&self) -> Result<Vec<PrincipalRecord>, StoreError> {
        let t = self.read()?;
        let mut all: Vec<_> = t.principals.iter().collect();
        all.sort_by_key(|(_, p)| p.order);
        Ok(all
            .into_iter()
            .map(|(id, p)| principal_record(t, *id, p))
            .collect())
    }

    fn stored_principals(&self) -> Result<StoredPrincipals, StoreError> {
        let record = |record| StoredPrincipal::Record {
            record,
            damaged: false,
        };
        Ok(StoredPrincipals {
            principals: self.principals()?.into_iter().map(record).collect(),
            unreadable: 0,
        })
    }

    fn principals_to_adopt(
        &self,
        _: &SwarmId,
        _: &OperatorId,
    ) -> Result<Vec<PrincipalRecord>, StoreError> {
        self.principals()
    }

    fn create_principal(
        &mut self,
        id: PrincipalRef,
        operator: Option<OperatorId>,
        token_hash: [u8; 32],
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(points::PRINCIPAL, |t| {
            if t.principals.contains_key(&id) {
                return Err(StoreError::Conflict);
            }
            let inherited: Vec<SwarmId> = match (id, operator) {
                (PrincipalRef::Driver(_) | PrincipalRef::Observer(_), Some(op)) => {
                    t.principals
                        .get(&PrincipalRef::Operator(op))
                        .filter(|p| !p.revoked)
                        .ok_or(StoreError::Conflict)?;
                    t.grants
                        .iter()
                        .filter(|(p, _)| *p == PrincipalRef::Operator(op))
                        .map(|(_, s)| *s)
                        .collect()
                }
                (PrincipalRef::Operator(_), None) => Vec::new(),
                _ => return Err(StoreError::Conflict),
            };
            for s in inherited {
                t.grants.insert((id, s));
            }
            let order = t.principals.len();
            t.principals.insert(
                id,
                Principal {
                    order,
                    operator,
                    epoch: 1,
                    token_hash: Some(token_hash),
                    revoked: false,
                },
            );
            t.noted.push(row(
                at,
                None,
                None,
                "principal.created",
                principal_name(&id),
            ));
            Ok(())
        })
    }

    fn rotate_principal(
        &mut self,
        id: &PrincipalRef,
        token_hash: [u8; 32],
        at: WallMs,
    ) -> Result<Option<u64>, StoreError> {
        self.write(points::PRINCIPAL, |t| rotate(t, id, token_hash, at))
    }

    fn rotate_leaked(
        &mut self,
        id: &PrincipalRef,
        token_hash: [u8; 32],
        at: WallMs,
        forms: &dyn StoredForms,
    ) -> Result<Option<Leaked>, StoreError> {
        self.write(points::PRINCIPAL, |t| {
            match rotate(t, id, token_hash, at)? {
                Some(_) => end_leaked(t, id, at, forms, false).map(Some),
                None => Ok(None),
            }
        })
    }

    fn end_leaked(
        &mut self,
        id: &PrincipalRef,
        at: WallMs,
        forms: &dyn StoredForms,
    ) -> Result<Option<Leaked>, StoreError> {
        self.write(points::PRINCIPAL, |t| {
            if !t.principals.get(id).is_some_and(|p| p.revoked) {
                return Ok(None);
            }
            end_leaked(t, id, at, forms, true).map(Some)
        })
    }

    fn revoke_principal(
        &mut self,
        id: &PrincipalRef,
        at: WallMs,
        endings: &[LifecycleWrite],
    ) -> Result<Option<Revocation>, StoreError> {
        self.write(points::PRINCIPAL, |t| {
            if !t.principals.contains_key(id) {
                return Ok(None);
            }
            let mut revocation = orphaned_by(t, id)?;
            let mut targets = vec![*id];
            if let PrincipalRef::Operator(op) = id {
                targets.extend(
                    t.principals
                        .iter()
                        .filter(|(_, p)| p.operator == Some(*op))
                        .map(|(d, _)| *d),
                );
            }
            let drivers: Vec<DriverId> = targets
                .iter()
                .filter_map(|p| match p {
                    PrincipalRef::Driver(d) => Some(*d),
                    _ => None,
                })
                .collect();
            let mut swarms: BTreeSet<SwarmId> = t
                .credentials
                .values()
                .filter(|(c, _)| c.state == CredentialState::Live && targets.contains(&c.issued_by))
                .map(|(c, _)| c.swarm)
                .chain(endings.iter().map(|w| w.swarm))
                .collect();
            for target in targets {
                // Revoking a revoked principal changes nothing (SPEC §12.2).
                let Some(p) = t.principals.get_mut(&target).filter(|p| !p.revoked) else {
                    continue;
                };
                p.epoch = p.epoch.checked_add(1).ok_or(StoreError::Exhausted)?;
                p.revoked = true;
                p.token_hash = None;
                t.grants.retain(|(p, _)| *p != target);
                forget_operator(t, &target);
                t.noted.push(row(
                    at,
                    None,
                    None,
                    "principal.revoked",
                    principal_name(&target),
                ));
            }
            // SPEC §15.4 "Revoking a driver principal", as the SQLite store does.
            t.attachments.retain(|(_, d), _| !drivers.contains(d));
            for w in endings {
                if w.sessions_only {
                    end_sessions_only(t, w)?;
                    revocation.unsettled.push(w.swarm);
                } else {
                    commit_lifecycle_in(t, w)?;
                }
            }
            while let Some(swarm) = swarms.pop_first() {
                settle_revoked_credentials(t, &swarm, at);
            }
            let owners = drivers.iter().map(|d| SessionOwner::Driver(*d));
            let operator = match id {
                PrincipalRef::Operator(o) => Some(SessionOwner::Operator(*o)),
                _ => None,
            };
            if owners
                .chain(operator)
                .any(|o| !open_sessions_in(t, &o).is_empty())
            {
                return Err(StoreError::Conflict);
            }
            Ok(Some(revocation))
        })
    }

    fn drivers_revoked_with(&self, id: &PrincipalRef) -> Result<Vec<DriverId>, StoreError> {
        let all = self.read()?.principals.iter();
        Ok(all
            .filter_map(|(p, row)| match (p, id) {
                (PrincipalRef::Driver(d), PrincipalRef::Driver(_)) if p == id => Some(*d),
                (PrincipalRef::Driver(d), PrincipalRef::Operator(op)) => {
                    (row.operator == Some(*op)).then_some(*d)
                }
                _ => None,
            })
            .collect())
    }

    fn node_id(&mut self, fresh: NodeId) -> Result<NodeId, StoreError> {
        if let Some(id) = self.read()?.node_id {
            return Ok(id);
        }
        self.write(points::PRINCIPAL, |t| Ok(*t.node_id.get_or_insert(fresh)))
    }
}

/// Deletes the passphrase and every grant of a rotated or revoked operator.
fn forget_operator(t: &mut Tables, id: &PrincipalRef) {
    if let PrincipalRef::Operator(op) = id {
        t.passphrases.remove(op);
        t.attempts.remove(op);
        t.operator_grants.retain(|_, g| g.principal != *op);
    }
}

/// The operator must exist, be live and still be at `epoch`.
fn check_operator(t: &Tables, op: &OperatorId, epoch: u64) -> Result<(), StoreError> {
    match t.principals.get(&PrincipalRef::Operator(*op)) {
        Some(p) if !p.revoked && p.epoch == epoch => Ok(()),
        _ => Err(StoreError::Conflict),
    }
}

/// [`check_operator`], and it still has the passphrase that approved this
/// ([`OperatorStore::rely_on_secret`]). A recovery code approves nothing but a new passphrase.
fn check_approval(
    t: &Tables,
    op: &OperatorId,
    epoch: u64,
    by: &Verified,
) -> Result<(), StoreError> {
    check_operator(t, op, epoch)?;
    if by.operator == *op && by.secret == Secret::Passphrase {
        check_secret(t, by)
    } else {
        Err(StoreError::SecretChanged)
    }
}

fn stored_hash(t: &Tables, op: &OperatorId, secret: Secret) -> Option<StoredHash> {
    let hash = t.passphrases.get(op).map(|r| match secret {
        Secret::Passphrase => &r.phc,
        Secret::Recovery => &r.recovery_phc,
    });
    hash.cloned().map(StoredHash)
}

fn check_secret(t: &Tables, by: &Verified) -> Result<(), StoreError> {
    if stored_hash(t, &by.operator, by.secret) == Some(by.hash.clone()) {
        Ok(())
    } else {
        Err(StoreError::SecretChanged)
    }
}

impl OperatorStore for MemoryStore {
    fn has_passphrase(&self, operator: &OperatorId) -> Result<bool, StoreError> {
        Ok(self.read()?.passphrases.contains_key(operator))
    }

    fn passphrase(&self, operator: &OperatorId) -> Result<Option<PassphraseRecord>, StoreError> {
        Ok(self.read()?.passphrases.get(operator).cloned())
    }

    fn attempts(&self, operator: &OperatorId) -> Result<Option<Attempts>, StoreError> {
        let t = self.read()?;
        let of = |_| t.attempts.get(operator).copied().unwrap_or_default();
        Ok(t.passphrases.get(operator).map(of))
    }

    fn set_passphrase(
        &mut self,
        record: PassphraseRecord,
        expected_epoch: u64,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.write(points::PASSPHRASE, |t| {
            check_operator(t, &record.principal, expected_epoch)?;
            if t.passphrases.contains_key(&record.principal) {
                return Err(StoreError::Conflict);
            }
            t.noted.push(Noted {
                at: record.set_at,
                swarm: None,
                delivery: None,
                event: audit,
                found: false,
            });
            t.passphrases.insert(record.principal, record);
            Ok(())
        })
    }

    fn replace_passphrase(
        &mut self,
        phc: String,
        recovery_phc: Option<String>,
        expected_epoch: u64,
        by: Verified,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(points::PASSPHRASE, |t| {
            let operator = &by.operator;
            check_operator(t, operator, expected_epoch)?;
            check_secret(t, &by)?;
            let r = t
                .passphrases
                .get_mut(operator)
                .ok_or(StoreError::Conflict)?;
            r.phc = phc;
            if let Some(rc) = recovery_phc {
                r.recovery_phc = rc;
            }
            r.changed_at = at;
            t.operator_grants
                .retain(|_, g| g.principal != *operator || g.consumed_at.is_some());
            t.noted.push(Noted {
                at,
                swarm: None,
                delivery: None,
                event: audit,
                found: false,
            });
            Ok(())
        })
    }

    fn book_attempt(
        &mut self,
        operator: &OperatorId,
        secret: Secret,
        command: &str,
        now: &dyn Fn() -> WallMs,
    ) -> Result<Booking, StoreError> {
        self.write(points::PASSPHRASE, |t| {
            let Some(hash) = stored_hash(t, operator, secret) else {
                return Ok(Booking::Nothing);
            };
            let now = now();
            let b = match t.attempts.entry(*operator).or_default().book(now) {
                Ok(b) => b,
                Err(ms) => return Ok(Booking::Wait(ms)),
            };
            t.noted.push(Noted {
                at: now,
                swarm: None,
                delivery: None,
                event: b.booked_by(operator, command),
                found: false,
            });
            Ok(Booking::Booked(b, Some(hash)))
        })
    }

    fn rely_on_secret(&mut self, attempt: u64, by: &Verified) -> Result<(), StoreError> {
        self.write(points::PASSPHRASE, |t| {
            check_secret(t, by)?;
            let attempts = t.attempts.entry(by.operator).or_default();
            *attempts = attempts.after_success(attempt);
            Ok(())
        })?;
        self.actor = self.actor.verified(by.operator);
        Ok(())
    }

    fn issue_grant(
        &mut self,
        grant: Grant,
        expected_epoch: u64,
        by: Verified,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.write(points::GRANT, |t| {
            check_approval(t, &grant.principal, expected_epoch, &by)?;
            if t.operator_grants.contains_key(&grant.grant_id) {
                return Err(StoreError::Conflict);
            }
            t.noted.push(Noted {
                at: grant.issued_at,
                swarm: None,
                delivery: None,
                event: audit,
                found: false,
            });
            t.operator_grants.insert(grant.grant_id, grant);
            Ok(())
        })
    }

    fn accept_sessions(
        &mut self,
        operator: &OperatorId,
        expected_epoch: u64,
        by: Verified,
        swarm: &SwarmId,
        seen: &[SeenSession],
        at: WallMs,
    ) -> Result<Acceptance, StoreError> {
        self.write(points::ACCEPT, |t| {
            check_approval(t, operator, expected_epoch, &by)?;
            let who = PrincipalRef::Operator(*operator);
            if !t.grants.contains(&(who, *swarm)) {
                return Err(StoreError::Conflict);
            }
            let is_seen = |s: &&SeenSession| {
                t.current
                    .get(&(*swarm, s.member.clone()))
                    .and_then(|id| t.sessions.get(id))
                    .is_some_and(|now| {
                        now.ended.is_none()
                            && now.session_id == s.session
                            && now.epoch == s.epoch
                            && now.suspended == Some(s.suspended)
                    })
            };
            let changed: Vec<MemberId> = seen
                .iter()
                .filter(|s| !is_seen(s))
                .map(|s| s.member.clone())
                .collect();
            if !changed.is_empty() {
                return Ok(Acceptance::Changed(changed));
            }
            for s in seen {
                let now = t.sessions.get_mut(&s.session);
                now.ok_or(StoreError::Conflict)?.suspended = None;
                t.noted.push(Noted {
                    at,
                    swarm: Some(*swarm),
                    delivery: None,
                    event: s.accepted_by(operator),
                    found: false,
                });
            }
            let now = t.current.iter().filter(|((of, _), _)| of == swarm);
            let left = now
                .filter_map(|(_, id)| t.sessions.get(id))
                .filter(|s| s.ended.is_none() && s.suspended.is_some());
            Ok(Acceptance::Done {
                still_suspended: u64::try_from(left.count()).unwrap_or(u64::MAX),
            })
        })
    }

    fn delete_grant(
        &mut self,
        grant: &GrantId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<GrantWithdrawal, StoreError> {
        self.write(points::GRANT, |t| {
            match t.operator_grants.get(grant) {
                None => return Ok(GrantWithdrawal::Missing),
                Some(grant) if grant.consumed_at.is_some() => return Ok(GrantWithdrawal::Used),
                Some(_) => {}
            }
            t.operator_grants.remove(grant);
            t.noted.push(Noted {
                at,
                swarm: None,
                delivery: None,
                event: audit,
                found: false,
            });
            Ok(GrantWithdrawal::Withdrawn)
        })
    }

    fn purge_grants(
        &mut self,
        instance: swarm_kernel_core::ids::KernelInstanceId,
        at: WallMs,
    ) -> Result<u64, StoreError> {
        self.write(points::GRANT, |t| {
            let before = t.operator_grants.len();
            t.operator_grants.retain(|_, g| g.instance == instance);
            let removed = u64::try_from(before.saturating_sub(t.operator_grants.len()))
                .map_err(|_| StoreError::Exhausted)?;
            t.noted.push(row(
                at,
                None,
                None,
                "operator.grant.purged",
                format!("kernel_instance_id {instance} count {removed}"),
            ));
            Ok(removed)
        })
    }

    fn operation_grants(
        &self,
        operator: &OperatorId,
        request_digest: &[u8; 32],
    ) -> Result<Vec<Grant>, StoreError> {
        Ok(open_grants(self.read()?, operator, |g| {
            g.kind == GrantKind::Operation && g.request_digest.as_ref() == Some(request_digest)
        }))
    }

    fn read_grants(
        &self,
        operator: &OperatorId,
        swarm: &SwarmId,
    ) -> Result<Vec<Grant>, StoreError> {
        Ok(open_grants(self.read()?, operator, |g| {
            g.kind == GrantKind::Read && g.swarm == Some(*swarm)
        }))
    }

    fn consume_grant(
        &mut self,
        grant: &GrantId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(points::GRANT_CONSUME, |t| {
            let g = t
                .operator_grants
                .get_mut(grant)
                .filter(|g| g.consumed_at.is_none() && g.kind == GrantKind::Operation)
                .ok_or(StoreError::Conflict)?;
            g.consumed_at = Some(at);
            t.noted.push(Noted {
                at,
                swarm: None,
                delivery: None,
                event: audit,
                found: false,
            });
            Ok(())
        })
    }

    fn operator_audit(&mut self, audit: AuditEvent, at: WallMs) -> Result<(), StoreError> {
        self.write(points::AUDIT, |t| {
            t.noted.push(Noted {
                at,
                swarm: None,
                delivery: None,
                event: audit,
                found: false,
            });
            Ok(())
        })
    }
}

/// Unconsumed grants of `operator` matching `keep`, oldest first (as SQLite).
fn open_grants(t: &Tables, operator: &OperatorId, keep: impl Fn(&Grant) -> bool) -> Vec<Grant> {
    let mut out: Vec<Grant> = t
        .operator_grants
        .values()
        .filter(|g| g.principal == *operator && g.consumed_at.is_none() && keep(g))
        .cloned()
        .collect();
    out.sort_by_key(|g| (g.issued_at, g.grant_id));
    out
}

impl MemoryStore {
    /// Grants `swarm` to the principal `who`, as registration does (test-only).
    pub fn seed_scope(&mut self, who: PrincipalRef, swarm: SwarmId) {
        self.t.grants.insert((who, swarm));
    }

    /// Writes the audit event of a registration of `swarm` by `operator` (test-only).
    pub fn seed_given(&mut self, swarm: &SwarmId, operator: OperatorId) {
        self.t.audit.push(AuditRow {
            at: WallMs(0),
            swarm: Some(*swarm),
            delivery: None,
            event: AuditEvent {
                kind: "swarm.registered",
                detail: swarm.to_string(),
            },
            actor: Actor::Principal(PrincipalRef::Operator(operator)),
        });
    }

    /// Appends an audit event exactly as given (test-only).
    pub fn seed_event(&mut self, e: crate::backend::SeededEvent) {
        // The kind of an event is a word of the program, and a test makes only a few.
        let kind: &'static str = Box::leak(e.kind.into_boxed_str());
        self.t.audit.push(AuditRow {
            at: e.at,
            swarm: e.swarm,
            delivery: e.delivery,
            event: AuditEvent {
                kind,
                detail: e.detail,
            },
            actor: e.actor,
        });
    }

    /// Damages `field` of the newest event of `kind` (test-only).
    pub fn damage_event(&mut self, kind: &str, field: &str) -> Result<(), String> {
        let mut rows = (1i64..).zip(&self.t.audit);
        let found = rows.by_ref().filter(|(_, r)| r.event.kind == kind).last();
        let (n, _) = found.ok_or(format!("0 events of {kind}"))?;
        let fields = self.t.damaged_events.entry(n).or_default();
        fields.insert(field.to_owned());
        Ok(())
    }

    /// Damages `field` of a credential (test-only).
    pub fn damage_credential(&mut self, id: &CredentialId, field: &str) -> Result<(), String> {
        if !self.t.credentials.contains_key(id) {
            return Err(format!("0 credentials {id}"));
        }
        let fields = self.t.damaged_credentials.entry(*id).or_default();
        fields.insert(field.to_owned());
        Ok(())
    }

    /// Inserts a grant exactly as given (test-only, as the SQLite fixture).
    pub fn seed_grant(&mut self, g: &Grant) -> Result<(), StoreError> {
        self.t.operator_grants.insert(g.grant_id, g.clone());
        Ok(())
    }

    /// Stores a passphrase record without checks (test-only).
    pub fn seed_passphrase(&mut self, r: &PassphraseRecord) -> Result<(), StoreError> {
        self.t.passphrases.insert(r.principal, r.clone());
        Ok(())
    }

    /// Every grant, consumed or not, in issue order.
    pub fn all_grants(&self) -> Result<Vec<Grant>, StoreError> {
        let mut out: Vec<Grant> = self.read()?.operator_grants.values().cloned().collect();
        out.sort_by_key(|g| (g.issued_at, g.grant_id));
        Ok(out)
    }
}

fn principal_name(id: &PrincipalRef) -> String {
    id.to_string()
}

/// As the SQLite store's: the Swarms `id` has that no other live operator has.
fn orphaned_by(t: &Tables, id: &PrincipalRef) -> Result<Revocation, StoreError> {
    if !matches!(id, PrincipalRef::Operator(_)) {
        return Ok(Revocation::default());
    }
    let mut orphaned: Vec<SwarmId> = t
        .grants
        .iter()
        .filter(|(p, _)| p == id)
        .map(|(_, s)| *s)
        .filter(|s| {
            !t.principals.iter().any(|(other, p)| {
                matches!(other, PrincipalRef::Operator(_))
                    && other != id
                    && !p.revoked
                    && t.grants.contains(&(*other, *s))
            })
        })
        .collect();
    let orphaned_count = u64::try_from(orphaned.len()).map_err(|_| StoreError::Exhausted)?;
    orphaned.truncate(ORPHANED_SWARMS_LISTED);
    Ok(Revocation {
        orphaned_count,
        orphaned,
        ..Revocation::default()
    })
}

fn principal_record(t: &Tables, id: PrincipalRef, p: &Principal) -> PrincipalRecord {
    PrincipalRecord {
        id,
        operator: p.operator,
        scopes: t
            .grants
            .iter()
            .filter(|(g, _)| *g == id)
            .map(|(_, s)| *s)
            .collect(),
        epoch: p.epoch,
        token_hash: p.token_hash,
        revoked: p.revoked,
    }
}

impl MemoryStore {
    /// Rows returned by the counted reads since the store was created: lineage,
    /// proposal, intent and session reads (P3-10b3), and the delivery, operation and
    /// transition point reads and manifest and settlement pages (P3-17).
    pub fn rows_read(&self) -> u64 {
        self.rows_counter.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn counted<T>(&self, rows: Vec<T>) -> Vec<T> {
        let n = u64::try_from(rows.len()).unwrap_or(u64::MAX);
        self.rows_counter
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        rows
    }

    /// Every lineage record of the Swarm, unbounded: for test assertions only.
    pub fn all_lineage(&self, swarm: &SwarmId) -> Result<Vec<LineageMember>, StoreError> {
        Ok(self
            .read()?
            .lineage
            .iter()
            .filter(|((s, _, _), _)| s == swarm)
            .map(|(_, m)| m.clone())
            .collect())
    }

    /// Every proposal of the Swarm by `created_at`, then ID, unbounded: for test
    /// assertions only.
    pub fn all_proposals(&self, swarm: &SwarmId) -> Result<Vec<Proposal>, StoreError> {
        let mut out: Vec<Proposal> = self
            .read()?
            .proposals
            .values()
            .filter(|p| &p.swarm == swarm)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.proposal_id.to_string().cmp(&b.proposal_id.to_string()))
        });
        Ok(out)
    }

    /// Every intent of the Swarm by sequence, unbounded: for test assertions only.
    pub fn all_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, StoreError> {
        let mut out: Vec<Intent> = self
            .read()?
            .intents
            .values()
            .filter(|i| &i.swarm == swarm)
            .cloned()
            .collect();
        out.sort_by_key(|i| i.seq);
        Ok(out)
    }
}

impl LifecycleStore for MemoryStore {
    fn live_lineage(&self, swarm: &SwarmId) -> Result<Vec<LineageMember>, StoreError> {
        let rows = self
            .read()?
            .lineage
            .iter()
            .filter(|((s, _, _), m)| s == swarm && m.state != LineageState::Terminated)
            .map(|(_, m)| m.clone())
            .collect();
        Ok(self.counted(rows))
    }

    fn used_ids(
        &self,
        swarm: &SwarmId,
        members: &[&MemberId],
    ) -> Result<Vec<swarm_kernel_core::traits::UsedId>, StoreError> {
        let t = self.read()?;
        let used = |m: &&MemberId| t.used.contains_key(&(*swarm, (*m).clone()));
        let is = |m| {
            if used(m) {
                swarm_kernel_core::traits::UsedId::Yes
            } else {
                swarm_kernel_core::traits::UsedId::No
            }
        };
        Ok(members.iter().map(is).collect())
    }

    fn latest_lineage(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<LineageMember>, StoreError> {
        let row = self
            .read()?
            .lineage
            .iter()
            .filter(|((s, m, _), _)| s == swarm && m == member)
            .max_by_key(|((_, _, g), _)| *g)
            .map(|(_, m)| m.clone());
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn sessions_left_over(&self, swarm: &SwarmId) -> Result<Vec<SessionRecord>, StoreError> {
        let t = self.read()?;
        let of = t.current.iter().filter(|((s, _), _)| s == swarm);
        let rows = of.filter_map(|(_, id)| t.sessions.get(id));
        let left = rows.filter(|s| {
            let own = t.lineage.values().filter(|m| {
                (m.swarm, &m.member_id) == (*swarm, &s.member)
                    && m.activated_epoch
                        .is_some_and(|bound| bound <= s.epoch.get())
            });
            let over = own.max_by_key(|m| m.generation).is_some_and(|m| {
                let switched = t.transitions.iter().any(|(of, x)| {
                    of == swarm && x.committed_at.is_some_and(|at| Some(at) > m.terminated_at)
                });
                m.is_terminated()
                    && m.terminated_reason != Some(TerminationReason::SwitchRetired)
                    && !switched
            });
            let owner = t.principals.get(&s.owner.principal());
            s.ended.is_none() && (over || owner.is_some_and(|p| p.revoked))
        });
        Ok(left.cloned().collect())
    }

    fn lineage_generations(
        &self,
        swarm: &SwarmId,
        pairs: &[(MemberId, u64)],
    ) -> Result<Vec<LineageMember>, StoreError> {
        let t = self.read()?;
        let rows = pairs
            .iter()
            .filter_map(|(m, g)| t.lineage.get(&(*swarm, m.clone(), *g)).cloned())
            .collect();
        Ok(self.counted(rows))
    }

    fn pending_proposals(&self, swarm: &SwarmId) -> Result<Vec<Proposal>, StoreError> {
        let mut out: Vec<Proposal> = self
            .read()?
            .proposals
            .values()
            .filter(|p| &p.swarm == swarm && p.state == ProposalState::Pending)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.proposal_id.to_string().cmp(&b.proposal_id.to_string()))
        });
        Ok(self.counted(out))
    }

    fn proposals_at_start(&self) -> Result<Vec<Proposal>, StoreError> {
        let t = self.read()?;
        let pending = t.proposals.values();
        let pending = pending.filter(|p| p.state == ProposalState::Pending);
        Ok(pending.cloned().collect())
    }

    fn proposed_since_stop(&self) -> Result<BTreeMap<SwarmId, BTreeSet<ProposalId>>, StoreError> {
        let mut out: BTreeMap<SwarmId, BTreeSet<ProposalId>> = BTreeMap::new();
        for row in &self.read()?.audit {
            let (Some(swarm), detail) = (row.swarm, &row.event.detail) else {
                continue;
            };
            if row.event.kind == "member.terminate" && is_stop_all(Some(detail)) {
                out.insert(swarm, BTreeSet::new());
            } else if row.event.kind == "member.spawn"
                && let (Some(since), Some(id)) = (out.get_mut(&swarm), proposed_in(detail))
            {
                since.insert(id);
            }
        }
        Ok(out)
    }

    fn proposals_page(
        &self,
        swarm: &SwarmId,
        state: Option<ProposalState>,
        before: Option<(WallMs, &str)>,
        limit: usize,
    ) -> Result<Vec<Proposal>, StoreError> {
        let mut out: Vec<(u64, String, Proposal)> = self
            .read()?
            .proposals
            .values()
            .filter(|p| &p.swarm == swarm && state.is_none_or(|s| s == p.state))
            .map(|p| (p.created_at.0, p.proposal_id.to_string(), p.clone()))
            .filter(|(at, id, _)| {
                before.is_none_or(|(b_at, b_id)| (*at, id.as_str()) < (b_at.0, b_id))
            })
            .collect();
        out.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
        out.truncate(limit);
        Ok(self.counted(out.into_iter().map(|(_, _, p)| p).collect()))
    }

    fn proposal(&self, id: &ProposalId) -> Result<Option<Proposal>, StoreError> {
        let row = self.read()?.proposals.get(id).cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn spawns_since(&self, swarm: &SwarmId, since: WallMs) -> Result<usize, StoreError> {
        Ok(self
            .read()?
            .spawn_history
            .iter()
            .filter(|h| &h.swarm == swarm && h.at >= since)
            .count())
    }

    fn spawn_since_at(
        &self,
        swarm: &SwarmId,
        since: WallMs,
        older: usize,
    ) -> Result<Option<WallMs>, StoreError> {
        let mut times: Vec<WallMs> = self
            .read()?
            .spawn_history
            .iter()
            .filter(|h| &h.swarm == swarm && h.at >= since)
            .map(|h| h.at)
            .collect();
        times.sort_unstable();
        Ok(times.get(older).copied())
    }

    fn open_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, StoreError> {
        let mut out: Vec<Intent> = self
            .read()?
            .intents
            .values()
            .filter(|i| &i.swarm == swarm && !i.state.is_terminal())
            .cloned()
            .collect();
        out.sort_by_key(|i| i.seq);
        Ok(self.counted(out))
    }

    fn intent_max_seq(&self, swarm: &SwarmId) -> Result<Option<u64>, StoreError> {
        Ok(self
            .read()?
            .intents
            .values()
            .filter(|i| &i.swarm == swarm)
            .map(|i| i.seq)
            .max())
    }

    fn intents_page(
        &self,
        swarm: &SwarmId,
        filter: &IntentFilter,
        limit: usize,
    ) -> Result<Vec<Intent>, StoreError> {
        let mut out: Vec<Intent> = self
            .read()?
            .intents
            .values()
            .filter(|i| &i.swarm == swarm)
            .filter(|i| filter.before.is_none_or(|b| i.seq < b))
            .filter(|i| filter.after.is_none_or(|a| i.seq > a))
            .filter(|i| !(filter.kernel_only && i.is_extension()))
            .filter(|i| filter.state.is_none_or(|s| s == i.state))
            .filter(|i| {
                filter
                    .member
                    .as_ref()
                    .is_none_or(|m| i.member.as_ref() == Some(m))
            })
            .cloned()
            .collect();
        if filter.after.is_some() {
            out.sort_by_key(|i| i.seq);
        } else {
            out.sort_by_key(|i| std::cmp::Reverse(i.seq));
        }
        out.truncate(limit);
        Ok(self.counted(out))
    }

    fn intent(&self, id: &IntentId) -> Result<Option<Intent>, StoreError> {
        let row = self.read()?.intents.get(id).cloned();
        Ok(self.counted(row.into_iter().collect()).pop())
    }

    fn approved_launch(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        generation: u64,
    ) -> Result<Option<ApprovedLaunch>, StoreError> {
        Ok(self
            .read()?
            .launches
            .get(&(*swarm, member.clone(), generation))
            .cloned())
    }

    fn commit_lifecycle(&mut self, w: LifecycleWrite) -> Result<(), StoreError> {
        self.write(points::LIFECYCLE, |t| {
            commit_lifecycle_in(t, &w)?;
            settle_credentials(t, &w.swarm, w.at)
        })
    }

    fn prune_lifecycle(
        &mut self,
        before: WallMs,
        history_before: WallMs,
        max: usize,
    ) -> Result<usize, StoreError> {
        let left_out = self.left_out.clone();
        self.write(points::LIFECYCLE_PRUNE, |t| {
            let mut removed = 0usize;
            let proposals: Vec<_> = t
                .proposals
                .iter()
                .filter(|(_, p)| {
                    !left_out.contains(&p.swarm)
                        && p.state != ProposalState::Pending
                        && p.decided_at.is_some_and(|at| at < before)
                })
                .map(|(k, _)| *k)
                .take(max.saturating_sub(removed))
                .collect();
            for k in proposals {
                t.proposals.remove(&k);
                removed = removed.saturating_add(1);
            }
            let due = |i: &Intent| i.settled_at.is_some_and(|at| at < before);
            let bound = |i: &Intent| {
                i.state == IntentState::Done
                    && matches!(i.kind, IntentKind::Create | IntentKind::Reset)
            };
            // The newest bound launch of a member stays as long as an older one does.
            let older_stays = |i: &Intent| {
                bound(i)
                    && t.intents.values().any(|o| {
                        bound(o)
                            && !due(o)
                            && o.seq < i.seq
                            && (o.swarm, &o.member, o.generation)
                                == (i.swarm, &i.member, i.generation)
                    })
            };
            let mut intents: Vec<_> = t
                .intents
                .iter()
                .filter(|(_, i)| {
                    !left_out.contains(&i.swarm)
                        && i.state.is_terminal()
                        && due(i)
                        && !older_stays(i)
                })
                .map(|(k, i)| (i.seq, *k))
                .collect();
            intents.sort_unstable();
            let intents: Vec<_> = intents
                .into_iter()
                .map(|(_, k)| k)
                .take(max.saturating_sub(removed))
                .collect();
            for k in intents {
                t.intents.remove(&k);
                removed = removed.saturating_add(1);
            }
            let lineage: Vec<_> = t
                .lineage
                .iter()
                .filter(|(_, m)| {
                    !left_out.contains(&m.swarm)
                        && m.state == LineageState::Terminated
                        && m.terminated_at.is_some_and(|at| at < before)
                        // Its spawn still counts for the rate.
                        && !t.spawn_history.iter().any(|h| {
                            (h.swarm, &h.member_id, h.at) == (m.swarm, &m.member_id, m.admitted_at)
                        })
                        // Its `create` would speak for a later member with its name.
                        && !t.intents.values().any(|i| {
                            i.kind == IntentKind::Create
                                && (i.swarm, i.member.as_ref(), i.generation)
                                    == (m.swarm, Some(&m.member_id), Some(m.generation))
                        })
                        // A start ends the child, and must still know the parent.
                        && (t.lineage.values().any(|n| {
                            (n.swarm, &n.member_id) == (m.swarm, &m.member_id)
                                && n.generation > m.generation
                        }) || !t.lineage.values().any(|c| {
                            c.state != LineageState::Terminated
                                && (c.swarm, &c.parent) == (m.swarm, &m.member_id)
                        }))
                })
                .map(|(k, _)| k.clone())
                .take(max.saturating_sub(removed))
                .collect();
            for k in lineage {
                t.lineage.remove(&k);
                removed = removed.saturating_add(1);
            }
            let mut left = max.saturating_sub(removed);
            t.spawn_history.retain(|h| {
                if left > 0 && !left_out.contains(&h.swarm) && h.at < history_before {
                    left = left.saturating_sub(1);
                    removed = removed.saturating_add(1);
                    false
                } else {
                    true
                }
            });
            Ok(removed)
        })
    }
}

/// One lifecycle transaction on the write's copy (`commit_lifecycle`, and the
/// lifecycle part of a switch commit).
/// The latest session of each member that `driver` bound and that has not ended.
fn open_sessions_in(t: &Tables, owner: &SessionOwner) -> Vec<SessionRecord> {
    t.current
        .values()
        .filter_map(|id| t.sessions.get(id))
        .filter(|s| s.owner == *owner && s.ended.is_none())
        .cloned()
        .collect()
}

/// As the SQLite store's `settle_project`: the locator already has another Project.
fn other_project(t: &Tables, swarm: &SwarmRecord) -> bool {
    t.swarms
        .values()
        .find(|s| s.locator == swarm.locator)
        .is_some_and(|s| s.project_id != swarm.project_id)
}

/// The memory twin of the SQLite `create_swarm_in` (SPEC §15.5 steps 0 and 3).
fn create_swarm_in(
    t: &mut Tables,
    c: &swarm_kernel_core::traits::NewSwarm,
    at: WallMs,
    auth: Option<&Auth>,
) -> Result<(), StoreError> {
    let operator = PrincipalRef::Operator(c.operator);
    let live = t
        .principals
        .get(&operator)
        .is_some_and(|p| !p.revoked && c.credential_epoch.is_none_or(|e| p.epoch == e));
    if !live {
        return Err(StoreError::Revoked);
    }
    let swarm = &c.swarm;
    let taken = t.swarms.contains_key(&swarm.swarm_id)
        || t.swarms
            .values()
            .any(|s| s.locator == swarm.locator && s.team_id == swarm.team_id);
    if taken
        || other_project(t, swarm)
        || c.authority.swarm != swarm.swarm_id
        || !c.authority.is_created()
    {
        return Err(StoreError::Conflict);
    }
    t.grants.insert((operator, swarm.swarm_id));
    let under: Vec<PrincipalRef> = t
        .principals
        .iter()
        .filter(|(_, p)| p.operator == Some(c.operator) && !p.revoked)
        .map(|(id, _)| *id)
        .collect();
    for d in under {
        t.grants.insert((d, swarm.swarm_id));
    }
    t.noted.push(row(
        at,
        Some(swarm.swarm_id),
        None,
        "swarm.created",
        format!("{} origin created{}", swarm.swarm_id, Auth::note(auth)),
    ));
    t.authority.insert(swarm.swarm_id, c.authority.clone());
    t.swarms.insert(swarm.swarm_id, swarm.clone());
    Ok(())
}

/// As the SQLite store's `issue_in`.
fn issue_credential_in(t: &mut Tables, new: &NewCredential, now: WallMs) -> Result<(), StoreError> {
    let c = &new.credential;
    if c.state != CredentialState::Live || c.expires_at.0 <= c.issued_at.0 {
        return Err(StoreError::Conflict);
    }
    if principal_live(t, &c.issued_by) != Some(true) {
        return Err(StoreError::Revoked);
    }
    if !session_current_t(t, &c.swarm, &c.session, c.epoch) {
        return Err(StoreError::Conflict);
    }
    let live = |key: &dyn Fn(&Credential) -> bool| {
        t.credentials
            .values()
            .filter(|(x, _)| key(x) && counted(t, x, now))
            .count() as u64
    };
    if live(&|x| x.session == c.session) >= PER_SESSION
        || live(&|x| x.swarm == c.swarm) >= PER_SWARM
    {
        return Err(StoreError::CredentialLimit);
    }
    if t.credentials.contains_key(&c.credential_id)
        || t.credentials.values().any(|(_, h)| *h == new.token_hash)
    {
        return Err(StoreError::Conflict);
    }
    t.credentials
        .insert(c.credential_id, (c.clone(), new.token_hash));
    t.credential_order.push(c.credential_id);
    credential_audit(t, c.issued_at, c.swarm, new.audit.clone());
    if let Some(op) = &new.operation {
        record_operation(t, op.clone())?;
    }
    Ok(())
}

/// As the SQLite store's `end_sessions_in`.
fn end_sessions_only(t: &mut Tables, w: &LifecycleWrite) -> Result<(), StoreError> {
    for end in &w.ended_sessions {
        end_in(t, end, w.at)?;
    }
    lifecycle_audit(t, w);
    Ok(())
}

fn lifecycle_audit(t: &mut Tables, w: &LifecycleWrite) {
    for (events, found) in [(&w.found, true), (&w.audit, false)] {
        t.noted.extend(events.iter().map(|event| Noted {
            at: w.at,
            swarm: Some(w.swarm),
            delivery: None,
            event: event.clone(),
            found,
        }));
    }
}

fn upsert_intent(t: &mut Tables, u: &IntentUpsert) -> Result<(), StoreError> {
    let i = &u.intent;
    let stored = t
        .intents
        .get(&i.intent_id)
        .map(|s| (s.state, s.lease_epoch));
    let taken = |o: &Intent| o.swarm == i.swarm && o.seq == i.seq;
    if stored != u.expected || u.expected.is_none() && t.intents.values().any(taken) {
        return Err(StoreError::Conflict);
    }
    t.intents.insert(i.intent_id, i.clone());
    Ok(())
}

fn commit_lifecycle_in(t: &mut Tables, w: &LifecycleWrite) -> Result<(), StoreError> {
    if w.sessions_only {
        return Err(StoreError::Conflict);
    }
    if let Some(create) = &w.create {
        if create.swarm.swarm_id != w.swarm || w.expected_lineage_revision != 0 {
            return Err(StoreError::Conflict);
        }
        let auth = w.operation.as_ref().and_then(|o| o.auth.as_ref());
        create_swarm_in(t, create, w.at, auth)?;
    }
    let record = authority_of(t, &w.swarm)?.ok_or(StoreError::Conflict)?;
    if record.lineage_revision != w.expected_lineage_revision
        || w.lineage_revision < w.expected_lineage_revision
    {
        return Err(StoreError::Conflict);
    }
    if let Some(a) = t.authority.get_mut(&w.swarm) {
        a.lineage_revision = w.lineage_revision;
    }
    for m in &w.lineage {
        if m.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        let askers = w.asked.get(&m.member_id).cloned().flatten();
        let parent = t.used.get(&(m.swarm, m.parent.clone()));
        let asked_by = asked::below(&askers, parent);
        if let Entry::Vacant(new) = t.used.entry((m.swarm, m.member_id.clone())) {
            // Nobody comes in below a member that nobody can say this of. An end goes on.
            if asked_by.is_some() {
                new.insert(Used {
                    asked_by,
                    restored: None,
                });
            } else if m.state != LineageState::Terminated {
                return Err(StoreError::corrupt());
            }
        }
        t.lineage
            .insert((m.swarm, m.member_id.clone(), m.generation), m.clone());
    }
    let order = t.admission_counter;
    for member in &w.restored {
        if let Some(used) = t.used.get_mut(&(w.swarm, member.clone()))
            && used.asked_by != Some(BTreeSet::new())
        {
            used.restored.get_or_insert(order);
        }
    }
    for p in &w.proposals {
        if p.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        let mut p = p.clone();
        if p.state == ProposalState::Pending {
            p.asked_by = asked::below(&p.asked_by, t.used.get(&(p.swarm, p.parent.clone())));
            if p.asked_by.is_none() {
                return Err(StoreError::corrupt());
            }
        }
        let stored = t.proposals.get(&p.proposal_id);
        if stored.is_some_and(|s| s.state != ProposalState::Pending) {
            return Err(StoreError::Conflict);
        }
        t.proposals.insert(p.proposal_id, p);
    }
    t.spawn_history.extend(w.spawn_history.iter().cloned());
    for u in &w.intents {
        if u.intent.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        if u.needs_session().is_some_and(|pin| {
            !(t.sessions.get(&pin.session_id))
                .is_some_and(|s| s.epoch.get() == pin.epoch && t.is_current(s))
        }) {
            return Err(StoreError::Conflict);
        }
        upsert_intent(t, u)?;
    }
    if let Some(l) = &w.launch {
        t.launches
            .retain(|(swarm, member, _), _| (swarm, member) != (&l.swarm, &l.member_id));
        t.launches
            .insert((l.swarm, l.member_id.clone(), l.generation), l.clone());
    }
    if let Some(pw) = &w.placement {
        let a = t.authority.get_mut(&w.swarm).ok_or(StoreError::Conflict)?;
        if a.placement_revision != pw.expected {
            return Err(StoreError::Conflict);
        }
        a.placement_revision = pw.expected.checked_add(1).ok_or(StoreError::Exhausted)?;
        a.ext.placement = Some(pw.placement.clone());
        a.ext.placed_by = Some(pw.by);
    }
    apply_transitions(t, &w.deliveries)?;
    for end in &w.ended_sessions {
        end_in(t, end, w.at)?;
    }
    // This store never returns one.
    if !w.damaged_ends.is_empty() {
        return Err(StoreError::Conflict);
    }
    if let Some(session) = &w.session {
        bind_in(t, session.clone(), w.same_agent, w.at)?;
    }
    if let Some(new) = &w.credential {
        issue_credential_in(t, new, w.at)?;
    }
    if let Some(policy) = &w.policy {
        let by = w
            .operation
            .as_ref()
            .map(|o| o.key.principal)
            .ok_or(StoreError::Conflict)?;
        let by = (!w.keep_policy_committer).then_some(by);
        let auth = w.operation.as_ref().and_then(|o| o.auth.as_ref());
        commit_policy_in(t, policy.clone(), w.at, by, auth)?;
    }
    availability_in(t, &w.availability)?;
    lifecycle_audit(t, w);
    if let Some(op) = &w.operation {
        record_operation(t, op.clone())?;
    }
    Ok(())
}

/// Rows of `id` whose key is bytewise after `after` (`String` order is bytewise, as
/// SQLite's BINARY collation), at most `limit` (P3-17 pages).
fn page_after<T: Clone>(
    rows: &BTreeMap<(TransitionId, String), T>,
    id: &TransitionId,
    after: Option<&str>,
    limit: usize,
) -> Vec<T> {
    use std::ops::Bound;
    let lower = match after {
        Some(a) => Bound::Excluded((*id, a.to_owned())),
        None => Bound::Included((*id, String::new())),
    };
    rows.range((lower, Bound::Unbounded))
        .take_while(|((t, _), _)| t == id)
        .take(limit)
        .map(|(_, r)| r.clone())
        .collect()
}

// ---------------------------------------------------------------- credentials

/// As `SqliteStore`: the member's latest session, at `epoch`, in force.
fn session_current_t(t: &Tables, swarm: &SwarmId, session: &SessionId, epoch: Epoch) -> bool {
    t.sessions.get(session).is_some_and(|s| {
        s.swarm == *swarm
            && s.epoch == epoch
            && s.in_force()
            && t.current.get(&(s.swarm, s.member.clone())) == Some(session)
    })
}

/// As `SqliteStore`: whether the stored principal may act, `None` without a record.
fn principal_live(t: &Tables, who: &PrincipalRef) -> Option<bool> {
    let p = t.principals.get(who)?;
    let operator = match who {
        PrincipalRef::Operator(_) => p.operator.is_none(),
        _ => p.operator.is_some_and(|o| {
            t.principals
                .get(&PrincipalRef::Operator(o))
                .is_some_and(|o| !o.revoked)
        }),
    };
    Some(!p.revoked && operator)
}

/// As [`CredentialStore::named_member`] says.
fn named_member(t: &Tables, c: &Credential) -> Option<MemberId> {
    let session = t.sessions.get(&c.session).filter(|s| s.swarm == c.swarm);
    let named = match session {
        Some(s) => s.member == c.member,
        None => t.used.contains_key(&(c.swarm, c.member.clone())),
    };
    named.then(|| c.member.clone())
}

/// As `SqliteStore`: whether what the credential rests on holds now.
fn credential_stands(t: &Tables, c: &Credential) -> bool {
    session_current_t(t, &c.swarm, &c.session, c.epoch)
        && t.sessions
            .get(&c.session)
            .is_some_and(|s| s.member == c.member)
        && principal_live(t, &c.issued_by) == Some(true)
}

/// An issuer without a record is uncertain, so it counts as gone (SPEC §15.3).
fn issuer_stored(t: &Tables, issuer: &PrincipalRef) -> bool {
    t.principals.get(issuer).is_some_and(|p| !p.revoked)
}

/// The memory twin of the SQLite `credential::settle_in` (SPEC §15.3).
fn settle_credentials(t: &mut Tables, swarm: &SwarmId, at: WallMs) -> Result<(), StoreError> {
    let configured: Option<BTreeSet<String>> = match t.policies.get(swarm) {
        _ if live_credentials(t, swarm).is_empty() => return Ok(()),
        None => None,
        Some(p) => Some(
            serde_json::from_slice::<serde_json::Value>(&p.policy)
                .map_err(|_| StoreError::corrupt())?
                .get("members")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("member_id")?.as_str().map(str::to_owned))
                .collect(),
        ),
    };
    let kernel = t
        .authority
        .get(swarm)
        .is_some_and(AuthorityRecord::is_kernel);
    settle_by(t, swarm, at, |t, c| {
        let member = configured
            .as_ref()
            .is_some_and(|m| m.contains(c.member.as_str()))
            || t.lineage.values().any(|m| {
                m.swarm == *swarm && m.member_id == c.member && m.owns_epoch(c.epoch.get())
            });
        if !kernel {
            Some(EndCause::AuthorityLeft)
        } else if !issuer_stored(t, &c.issued_by) {
            Some(EndCause::IssuerRevoked)
        } else if !member {
            Some(EndCause::MemberEnded)
        } else {
            session_ended(t, c)
        }
    });
    Ok(())
}

/// The memory twin of the SQLite `credential::settle_revoked_in`: only what a
/// revocation can end, without the policy, the authority or the lineage.
fn settle_revoked_credentials(t: &mut Tables, swarm: &SwarmId, at: WallMs) {
    settle_by(t, swarm, at, |t, c| {
        if issuer_stored(t, &c.issued_by) {
            session_ended(t, c)
        } else {
            Some(EndCause::IssuerRevoked)
        }
    });
}

fn session_ended(t: &Tables, c: &Credential) -> Option<EndCause> {
    (!session_current_t(t, &c.swarm, &c.session, c.epoch)).then_some(EndCause::SessionEnded)
}

fn live_credentials(t: &Tables, swarm: &SwarmId) -> Vec<Credential> {
    t.credentials
        .values()
        .filter(|(c, _)| c.swarm == *swarm && c.state == CredentialState::Live)
        .map(|(c, _)| c.clone())
        .collect()
}

fn settle_by(
    t: &mut Tables,
    swarm: &SwarmId,
    at: WallMs,
    cause_of: impl Fn(&Tables, &Credential) -> Option<EndCause>,
) {
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for c in live_credentials(t, swarm) {
        let Some(cause) = cause_of(t, &c) else {
            continue;
        };
        let expired = c.expired_at(at);
        if let Some((row, _)) = t.credentials.get_mut(&c.credential_id) {
            row.state = if expired {
                CredentialState::Expired { at }
            } else {
                CredentialState::Revoked { at, cause }
            };
        }
        if expired {
            let member = named_member(t, &c);
            credential_audit(t, at, *swarm, c.expired_event(member.as_ref()));
            continue;
        }
        // Only a leaked token ends credentials here with this cause.
        if cause == EndCause::Revoked {
            let member = named_member(t, &c);
            let (id, session) = (Some(&c.credential_id), Some(&c.session));
            let event = leaked_event(id, member.as_ref(), session, Some(c.epoch));
            credential_audit(t, at, *swarm, event);
            continue;
        }
        let n = counts.entry(cause.as_str()).or_default();
        *n = n.saturating_add(1);
    }
    if let Some(event) = ended_event(&counts) {
        credential_audit(t, at, *swarm, event);
    }
}

fn rotate(
    t: &mut Tables,
    id: &PrincipalRef,
    token_hash: [u8; 32],
    at: WallMs,
) -> Result<Option<u64>, StoreError> {
    let Some(p) = t.principals.get_mut(id).filter(|p| !p.revoked) else {
        return Ok(None);
    };
    p.epoch = p.epoch.checked_add(1).ok_or(StoreError::Exhausted)?;
    p.token_hash = Some(token_hash);
    let epoch = p.epoch;
    forget_operator(t, id);
    t.noted
        .push(row(at, None, None, "principal.rotated", principal_name(id)));
    Ok(Some(epoch))
}

/// The memory twin of the SQLite `leaked::end_leaked`. Its rows have no damage; only a
/// principal without a record can be missing.
fn end_leaked(
    t: &mut Tables,
    id: &PrincipalRef,
    at: WallMs,
    forms: &dyn StoredForms,
    revoked: bool,
) -> Result<Leaked, StoreError> {
    let unknown = |t: &Tables, c: &Credential| !t.principals.contains_key(&c.issued_by);
    let mut out = Leaked::default();
    let mut ended: BTreeMap<Option<SwarmId>, LeakedSwarm> = BTreeMap::new();
    let theirs = match id {
        PrincipalRef::Driver(d) => {
            let found = leaked_found(t, forms);
            let (plan, theirs) = leaked::plan(*d, at, &found, forms, &mut out)?;
            for (swarm, also) in &plan.counts {
                ended.entry(*swarm).or_default().also = *also;
            }
            leaked_apply(t, plan, at)?;
            Some(theirs)
        }
        _ => None,
    };
    let of_theirs = |c: &Credential| theirs.as_ref().is_some_and(|t| t.ends(Some(&c.session)));
    let ends = |t: &Tables, c: &Credential| c.issued_by == *id || unknown(t, c) || of_theirs(c);
    let swarms: BTreeSet<SwarmId> = t.credentials.values().map(|(c, _)| c.swarm).collect();
    for swarm in swarms {
        let works: Vec<Credential> = live_credentials(t, &swarm)
            .into_iter()
            .filter(|c| !c.expired_at(at) && ends(t, c))
            .collect();
        settle_by(t, &swarm, at, |t, c| {
            ends(t, c).then_some(EndCause::Revoked)
        });
        if works.is_empty() {
            continue;
        }
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let nobodys = count(works.iter().filter(|c| unknown(t, c)).count());
        let own = count(works.iter().filter(|c| c.issued_by == *id).count());
        let all = count(works.len());
        out.unknown_issuer = out.unknown_issuer.saturating_add(nobodys);
        out.issued = out.issued.saturating_add(own);
        let others = all.saturating_sub(nobodys).saturating_sub(own);
        out.for_sessions = out.for_sessions.saturating_add(others);
        let sessions: BTreeSet<_> = works.iter().map(|c| c.session).collect();
        let entry = ended.entry(Some(swarm)).or_default();
        entry.ended = all;
        entry.sessions = count(sessions.len());
    }
    out.list(
        ended
            .into_iter()
            .map(|(swarm, s)| LeakedSwarm { swarm, ..s }),
    );
    if let PrincipalRef::Operator(op) = id {
        for (who, p) in &t.principals {
            if (p.revoked && !revoked) || p.operator != Some(*op) {
                continue;
            }
            out.not_covered_count = out.not_covered_count.saturating_add(1);
            if out.not_covered.len() < LEAKED_LISTED {
                let mut live = t.credentials.values();
                let live = live.try_fold(0u64, |n, (c, _)| {
                    let counts = c.issued_by == *who
                        && c.state == CredentialState::Live
                        && !c.expired_at(at);
                    n.checked_add(u64::from(counts))
                });
                out.not_covered.push(NotCovered {
                    principal: Some(*who),
                    operator_known: true,
                    live_credentials: live,
                });
            }
        }
    }
    let mut attachments = 0usize;
    for ((_, driver), a) in &mut t.attachments {
        if PrincipalRef::Driver(*driver) == *id {
            a.worker_generation = 0;
            attachments = attachments.saturating_add(1);
        }
    }
    let detail = format!(
        "{} credentials {} unknown_issuer {} attachments {attachments}",
        principal_name(id),
        out.issued,
        out.unknown_issuer
    );
    t.noted
        .push(row(at, None, None, "principal.leaked", detail));
    Ok(out)
}

/// How [`leaked_apply`] finds a row of [`leaked_found`] again.
#[derive(Clone, Debug)]
enum Key {
    Session(SessionId),
    Delivery(DeliveryId),
    Intent(IntentId),
    Member(SwarmId, MemberId, u64),
    Proposal(ProposalId),
}

fn last_lease(i: &Intent) -> LastLease {
    let by = i.lease.map(|l| l.principal);
    by.map_or(LastLease::None, LastLease::By)
}

/// The rows of `found` in the SQLite store. All of them can be read.
fn leaked_found(t: &Tables, forms: &dyn StoredForms) -> Found<Key> {
    let current = |s: &SessionRecord| {
        s.ended.is_none() && t.current.get(&(s.swarm, s.member.clone())) == Some(&s.session_id)
    };
    let mut sessions: Vec<&SessionRecord> = t.sessions.values().collect();
    sessions.sort_by_key(|s| (s.swarm, s.member.clone(), s.epoch));
    let mut intents: Vec<&Intent> = t.intents.values().collect();
    intents.sort_by_key(|i| (i.swarm, i.seq));
    let mut last_seq: BTreeMap<SwarmId, u64> = BTreeMap::new();
    for i in &intents {
        last_seq.insert(i.swarm, i.seq);
    }
    let mut deliveries: Vec<&DeliveryRecord> = t.deliveries.values().collect();
    deliveries.sort_by_key(|d| (d.message_id.swarm, d.admission_order));
    let mut proposals: Vec<&Proposal> = t.proposals.values().collect();
    proposals.sort_by_key(|p| (p.swarm, p.created_at, p.proposal_id));
    let placed = t.authority.iter();
    let placed = placed
        .filter(|(_, a)| a.ext.placement.is_some())
        .map(|(s, a)| (*s, a.ext.placed_by))
        .collect();
    Found {
        principals: t.principals.keys().copied().collect(),
        authority: t.authority.iter().map(|(s, a)| (*s, a.authority)).collect(),
        policies: t
            .policies
            .iter()
            .filter_map(|(s, p)| Some((*s, forms.policy_members(&p.policy)?)))
            .collect(),
        sessions: sessions
            .into_iter()
            .map(|s| SessionRow {
                key: Key::Session(s.session_id),
                id: Some(s.session_id),
                swarm: Some(s.swarm),
                member: Some(s.member.clone()),
                epoch: Some(s.epoch),
                owner: Some(s.owner),
                current: current(s),
            })
            .collect(),
        credentials: t
            .credentials
            .iter()
            .map(|(id, (c, _))| {
                let stored = t.principals.contains_key(&c.issued_by);
                let row = CredentialRow {
                    issuer: stored.then_some(c.issued_by),
                    session: Some(c.session),
                };
                (*id, row)
            })
            .collect(),
        deliveries: deliveries
            .into_iter()
            .filter(|d| !d.status.state.is_terminal() || d.status.state == DeliveryState::HandedOff)
            .filter(|d| d.status.state != DeliveryState::HandedOff || !d.withdrawn)
            .map(|d| DeliveryRow {
                key: Key::Delivery(d.delivery_id),
                id: Some(d.delivery_id),
                swarm: Some(d.message_id.swarm),
                from: Some(d.sender.clone()),
                recipient: Some(d.recipient.clone()),
                state: Some(d.status.state),
                outcome_unknown: Some(d.status.outcome_unknown),
                stranded: Some(d.domain.stranded),
                sender: t
                    .messages
                    .get(&d.message_id)
                    .and_then(|m| forms.sender(&m.2)),
                admission_order: Some(d.admission_order),
            })
            .collect(),
        last_seq,
        intents: intents
            .iter()
            .filter(|i| i.is_open())
            .map(|i| IntentRow {
                key: Key::Intent(i.intent_id),
                id: Some(i.intent_id),
                swarm: Some(i.swarm),
                kind: Some(i.kind),
                origin: Some(i.origin),
                state: Some(i.state),
                outcome_unknown: Some(i.outcome_unknown),
                lease_epoch: Some(i.lease_epoch),
                lease: last_lease(i),
                pin: i.pin.clone(),
                member: i.member.clone(),
                generation: Some(i.generation),
                replay_key: Some(i.replay_key.clone()),
                binding_kind: Some(i.binding_kind.clone()),
                session: i.expected_session.map(|p| p.session_id),
                depends_on: Some(i.depends_on.clone()),
                placed: i.placement.as_ref().into(),
            })
            .collect(),
        work: intents
            .iter()
            .map(|i| {
                let row = WorkRow {
                    state: Some(i.state),
                    lease_epoch: Some(i.lease_epoch),
                    lease: last_lease(i),
                    depends_on: Some(i.depends_on.clone()),
                };
                (i.intent_id, row)
            })
            .collect(),
        members: t
            .lineage
            .values()
            .map(|m| MemberRow {
                key: Key::Member(m.swarm, m.member_id.clone(), m.generation),
                swarm: Some(m.swarm),
                member: Some(m.member_id.clone()),
                generation: Some(m.generation),
                parent: Some(m.parent.clone()),
                state: Some(m.state),
                bound: Some(m.activated_epoch.is_some()),
            })
            .collect(),
        proposals: proposals
            .into_iter()
            .map(|p| ProposalRow {
                key: Key::Proposal(p.proposal_id),
                id: Some(p.proposal_id),
                swarm: Some(p.swarm),
                member: Some(p.member_id.clone()),
                parent: Some(p.parent.clone()),
                state: Some(p.state),
                asked_by: p.asked_by.clone(),
            })
            .collect(),
        used: t.used.clone(),
        used_unreadable: false,
        placed,
    }
}

fn leaked_apply(t: &mut Tables, plan: leaked::Plan<Key>, at: WallMs) -> Result<(), StoreError> {
    fn of<'a, K: Ord, V>(rows: &'a mut BTreeMap<K, V>, key: &K) -> Result<&'a mut V, StoreError> {
        rows.get_mut(key).ok_or(StoreError::Conflict)
    }
    let mut number = None;
    for step in plan.steps {
        match step.change {
            Change::Suspend(Key::Session(id)) => {
                let n = *number.get_or_insert_with(|| {
                    t.suspension = t.suspension.saturating_add(1);
                    t.suspension
                });
                of(&mut t.sessions, &id)?.suspended = Some(n);
            }
            Change::Expire(Key::Delivery(id), status) => {
                let d = of(&mut t.deliveries, &id)?;
                d.status = status;
                t.terminal_at.insert(id, at);
            }
            Change::Withdraw(Key::Delivery(id)) => of(&mut t.deliveries, &id)?.withdrawn = true,
            Change::SettleIntent(Key::Intent(id), state, reason) => {
                let i = of(&mut t.intents, &id)?;
                (i.state, i.reason, i.settled_at) = (state, Some(reason), Some(at));
            }
            Change::IssueIntent(intent) => {
                t.intents.insert(intent.intent_id, *intent);
            }
            Change::Terminate(Key::Member(swarm, member, generation), reason) => {
                let m = of(&mut t.lineage, &(swarm, member, generation))?;
                m.state = LineageState::Terminated;
                m.terminated_at = Some(at);
                m.terminated_reason = Some(reason);
                m.terminated_by = Some("kernel".to_owned());
            }
            Change::Reject(Key::Proposal(id)) => {
                let p = of(&mut t.proposals, &id)?;
                (p.state, p.decided_at) = (ProposalState::Rejected, Some(at));
            }
            _ => return Err(StoreError::Conflict),
        }
        t.noted.push(Noted {
            at,
            swarm: step.swarm,
            delivery: step.delivery,
            event: step.event,
            found: false,
        });
    }
    for swarm in plan.lineage {
        let a = of(&mut t.authority, &swarm)?;
        a.lineage_revision = a.lineage_revision.saturating_add(1);
    }
    Ok(())
}

fn credential_usable(t: &Tables, id: &CredentialId) -> bool {
    t.credentials
        .get(id)
        .is_some_and(|(c, _)| c.state == CredentialState::Live && credential_stands(t, c))
}

fn counted(t: &Tables, c: &Credential, now: WallMs) -> bool {
    c.state == CredentialState::Live
        && c.expires_at.0 > now.0
        && session_current_t(t, &c.swarm, &c.session, c.epoch)
        && issuer_stored(t, &c.issued_by)
}

fn credential_audit(t: &mut Tables, at: WallMs, swarm: SwarmId, event: AuditEvent) {
    t.noted.push(Noted {
        at,
        swarm: Some(swarm),
        delivery: None,
        event,
        found: false,
    });
}

impl CredentialStore for MemoryStore {
    fn credential(&self, id: &CredentialId) -> Result<Option<Credential>, StoreError> {
        Ok(self.read()?.credentials.get(id).map(|(c, _)| c.clone()))
    }

    fn credential_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<(Credential, [u8; 32])>, StoreError> {
        Ok(self
            .read()?
            .credentials
            .values()
            .find(|(_, h)| h == token_hash)
            .cloned())
    }

    fn session_current(
        &self,
        swarm: &SwarmId,
        session: &SessionId,
        epoch: Epoch,
    ) -> Result<bool, StoreError> {
        Ok(session_current_t(self.read()?, swarm, session, epoch))
    }

    fn named_member(&self, credential: &Credential) -> Result<Option<MemberId>, StoreError> {
        Ok(named_member(self.read()?, credential))
    }

    fn credential_stands(&self, credential: &Credential) -> Result<bool, StoreError> {
        Ok(credential_stands(self.read()?, credential))
    }

    fn issue_credential(&mut self, new: NewCredential, now: WallMs) -> Result<(), StoreError> {
        self.write(points::CREDENTIAL, |t| {
            issue_credential_in(t, &new, now).map_err(|e| match e {
                StoreError::CredentialLimit => StoreError::Exhausted,
                e => e,
            })
        })
    }

    fn revoke_credentials(
        &mut self,
        swarm: &SwarmId,
        which: Revoke,
        at: WallMs,
        audit: &dyn Fn(&Credential) -> AuditEvent,
    ) -> Result<Vec<CredentialId>, StoreError> {
        self.write(points::CREDENTIAL, |t| {
            let named: Vec<CredentialId> = t
                .credentials
                .values()
                .filter(|(c, _)| {
                    c.swarm == *swarm
                        && c.state == CredentialState::Live
                        && match which {
                            Revoke::One(id) => c.credential_id == id,
                            Revoke::Session(s) => c.session == s,
                        }
                })
                .map(|(c, _)| c.credential_id)
                .collect();
            let mut moved = Vec::new();
            for id in named {
                let member = t.credentials.get(&id).and_then(|(c, _)| named_member(t, c));
                let event = {
                    let Some((c, _)) = t.credentials.get_mut(&id) else {
                        return Err(StoreError::Conflict);
                    };
                    if c.expired_at(at) {
                        c.state = CredentialState::Expired { at };
                        c.expired_event(member.as_ref())
                    } else {
                        c.state = CredentialState::Revoked {
                            at,
                            cause: EndCause::Revoked,
                        };
                        moved.push(id);
                        audit(c)
                    }
                };
                credential_audit(t, at, *swarm, event);
            }
            Ok(moved)
        })
    }

    fn expire_credential(
        &mut self,
        id: &CredentialId,
        at: WallMs,
        audit: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.write(points::CREDENTIAL, |t| {
            let Some((c, _)) = t.credentials.get_mut(id) else {
                return Ok(false);
            };
            if c.state != CredentialState::Live || !c.expired_at(at) {
                return Ok(false);
            }
            c.state = CredentialState::Expired { at };
            let swarm = c.swarm;
            credential_audit(t, at, swarm, audit);
            Ok(true)
        })
    }

    fn live_credentials(
        &self,
        swarm: &SwarmId,
        session: &SessionId,
    ) -> Result<Vec<Credential>, StoreError> {
        let mut live: Vec<Credential> = self
            .read()?
            .credentials
            .values()
            .filter(|(c, _)| {
                c.state == CredentialState::Live && c.swarm == *swarm && c.session == *session
            })
            .map(|(c, _)| c.clone())
            .collect();
        live.sort_by_key(|c| c.credential_id);
        Ok(live)
    }

    fn credentials_expiring(&self, now: WallMs, max: usize) -> Result<Vec<Credential>, StoreError> {
        let mut due: Vec<Credential> = self
            .read()?
            .credentials
            .values()
            .filter(|(c, _)| c.state == CredentialState::Live && c.expired_at(now))
            .map(|(c, _)| c.clone())
            .collect();
        due.sort_by_key(|c| (c.expires_at.0, c.credential_id));
        due.truncate(max);
        Ok(due)
    }

    fn prune_credentials(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError> {
        let left_out = self.left_out.clone();
        self.write(points::PRUNE, |t| {
            let dead_at = |c: &Credential| match c.state {
                CredentialState::Live => None,
                CredentialState::Revoked { at, .. } | CredentialState::Expired { at } => Some(at.0),
            };
            let mut old: Vec<(u64, CredentialId)> = t
                .credentials
                .values()
                .filter(|(c, _)| !left_out.contains(&c.swarm))
                .filter_map(|(c, _)| {
                    dead_at(c)
                        .filter(|at| *at < before.0)
                        .map(|at| (at, c.credential_id))
                })
                .collect();
            old.sort();
            old.truncate(max);
            for (_, id) in &old {
                t.credentials.remove(id);
            }
            let mut left = max.saturating_sub(old.len());
            let mut per_swarm: BTreeMap<SwarmId, Vec<(u64, CredentialId)>> = BTreeMap::new();
            for (c, _) in t.credentials.values() {
                if left_out.contains(&c.swarm) {
                    continue;
                }
                if let Some(at) = dead_at(c) {
                    per_swarm
                        .entry(c.swarm)
                        .or_default()
                        .push((at, c.credential_id));
                }
            }
            let mut over: Vec<(u64, CredentialId)> = Vec::new();
            for mut rows in per_swarm.into_values() {
                // Newest first; everything past the cap goes, oldest first.
                rows.sort_by(|a, b| b.cmp(a));
                let cap = usize::try_from(DEAD_PER_SWARM).unwrap_or(usize::MAX);
                over.extend(rows.into_iter().skip(cap));
            }
            over.sort();
            let mut removed = old.len();
            for (_, id) in over {
                if left == 0 {
                    break;
                }
                t.credentials.remove(&id);
                left = left.saturating_sub(1);
                removed = removed.saturating_add(1);
            }
            Ok(removed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakes::Failpoints;
    use swarm_kernel_core::fingerprint::{SendFields, send_fingerprint};
    use swarm_kernel_core::ids::{DriverId, LeaseEpoch};
    use swarm_kernel_core::traits::DriverRef;

    fn admission(key: &str, body: &str, dlv: u128) -> Admission {
        let to: MemberId = "bob".parse().unwrap();
        let thread = "t".parse().unwrap();
        let fields = SendFields {
            to: &to,
            thread_id: &thread,
            thread_title: None,
            reply_to: None,
            summary: "s",
            tag: None,
            body,
        };
        Admission {
            swarm: SwarmId::from_u128(1),
            origin_node: NodeId::from_u128(2),
            sender: "alice".parse().unwrap(),
            sender_session: (SessionId::from_u128(3), Epoch::new(1).unwrap()),
            recipient: "bob".parse().unwrap(),
            idempotency_key: key.parse().unwrap(),
            fingerprint: send_fingerprint(&fields),
            delivery_id: DeliveryId::from_u128(dlv),
            admitted_at: WallMs(0),
            expires_at: WallMs(1_800_000),
            hold: None,
            content: body.as_bytes().to_vec(),
            limits: QueueLimits {
                per_sender: 100,
                per_recipient: 100,
                per_swarm: 100,
                per_kernel: 100,
            },
            remember_since: WallMs(0),
        }
    }

    fn holder() -> DriverRef {
        DriverRef {
            driver: DriverId::from_u128(7),
            idempotent_deliver: false,
            driver_epoch: 1,
            attach_epoch: 1,
        }
    }

    fn audit(kind: &'static str) -> AuditEvent {
        AuditEvent {
            kind,
            detail: String::new(),
        }
    }

    fn write(
        id: DeliveryId,
        from: (DeliveryState, u64),
        to: DeliveryState,
        lease: Option<LeaseEpoch>,
    ) -> TransitionWrite {
        TransitionWrite {
            close_lease: false,
            also_audit: None,
            delivery_id: id,
            expected: DeliveryStatus::new(from.0, from.0 != DeliveryState::Queued),
            expected_lease: from.1,
            next: DeliveryStatus::new(to, true),
            lease: lease.map(|e| (e, holder())),
            deadline: None,
            domain: None,
            audit: audit("t"),
            at: WallMs(0),
        }
    }

    #[test]
    fn admission_is_idempotent_and_sequenced() {
        let mut s = MemoryStore::default();
        let AdmitOutcome::Admitted { message_id, .. } = s.admit(admission("k1", "hi", 1)).unwrap()
        else {
            panic!()
        };
        assert_eq!(message_id.origin_seq, Seq::FIRST);
        assert!(
            matches!(s.admit(admission("k1", "hi", 9)).unwrap(), AdmitOutcome::Duplicate { message_id: m, .. } if m == message_id)
        );
        assert_eq!(
            s.admit(admission("k1", "other", 9)).unwrap(),
            AdmitOutcome::FingerprintConflict
        );
        let AdmitOutcome::Admitted {
            message_id: second, ..
        } = s.admit(admission("k2", "hi", 2)).unwrap()
        else {
            panic!()
        };
        assert_eq!(second.origin_seq.get(), 2);
        assert_eq!(
            s.last_seq(&SwarmId::from_u128(1), &NodeId::from_u128(2))
                .unwrap(),
            Some(second.origin_seq)
        );
        let stored = s.message(&message_id).unwrap().unwrap();
        assert_eq!(stored.content, b"hi");
        let after = s
            .messages_after(&SwarmId::from_u128(1), Some(&message_id), 9)
            .unwrap();
        assert_eq!(after.len(), 1);
    }

    #[test]
    fn apply_is_compare_and_set_and_all_or_nothing() {
        let mut s = MemoryStore::default();
        s.admit(admission("a", "hi", 1)).unwrap();
        s.admit(admission("b", "hi", 2)).unwrap();
        let (one, two) = (DeliveryId::from_u128(1), DeliveryId::from_u128(2));
        let lease = Some(LeaseEpoch::FIRST);
        let before = s.snapshot();
        // The second write's expectation is wrong: nothing may change.
        let bad = [
            write(
                one,
                (DeliveryState::Queued, 0),
                DeliveryState::Dispatching,
                lease,
            ),
            write(
                two,
                (DeliveryState::Dispatching, 0),
                DeliveryState::Queued,
                None,
            ),
        ];
        assert_eq!(s.apply(&bad, &[], None), Err(StoreError::Conflict));
        assert_eq!(s.snapshot(), before);
        let good = [
            write(
                one,
                (DeliveryState::Queued, 0),
                DeliveryState::Dispatching,
                lease,
            ),
            write(
                two,
                (DeliveryState::Queued, 0),
                DeliveryState::Dispatching,
                lease,
            ),
        ];
        s.apply(&good, &[], None).unwrap();
        let rec = s.delivery(&one).unwrap().unwrap();
        assert_eq!((rec.lease_epoch, rec.lease_open), (1, true));
        assert_eq!(rec.lease_holder, Some(holder()));
        assert_eq!(s.apply(&good, &[], None), Err(StoreError::Conflict));
    }

    #[test]
    fn queue_caps_refuse_without_using_a_sequence_number() {
        let mut s = MemoryStore::default();
        let capped = |key: &str, dlv: u128| {
            let mut a = admission(key, "hi", dlv);
            a.limits.per_recipient = 2;
            a
        };
        s.admit(capped("a", 1)).unwrap();
        s.admit(capped("b", 2)).unwrap();
        let before = s.snapshot();
        assert_eq!(s.admit(capped("c", 3)).unwrap(), AdmitOutcome::QueueFull);
        assert_eq!(s.snapshot(), before);
        // An identical retry is still answered as a duplicate when the queue is full.
        assert!(matches!(
            s.admit(capped("a", 9)).unwrap(),
            AdmitOutcome::Duplicate { .. }
        ));
    }

    #[test]
    fn deliveries_in_returns_admission_order() {
        let mut s = MemoryStore::default();
        // Delivery ids deliberately sort opposite to admission order.
        for (key, dlv) in [("a", 30), ("b", 20), ("c", 10)] {
            s.admit(admission(key, "hi", dlv)).unwrap();
        }
        let ids: Vec<u128> = s
            .deliveries_in(&SwarmId::from_u128(1), &[DeliveryState::Queued])
            .unwrap()
            .iter()
            .map(|d| d.delivery_id.as_u128())
            .collect();
        assert_eq!(ids, [30, 20, 10]);
    }

    #[test]
    fn lease_open_is_stored_and_audit_only_events_change_no_state() {
        let mut s = MemoryStore::default();
        s.admit(admission("k", "hi", 1)).unwrap();
        // Without a session of the recipient, only a stranded delivery changes like this.
        let a = admission("k", "hi", 1);
        s.seed_session(SessionRecord {
            session_id: "sess_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
            swarm: a.swarm,
            member: a.recipient,
            epoch: Epoch::FIRST,
            owner: SessionOwner::Driver(DriverId::from_u128(7)),
            binding: Vec::new(),
            ended: None,
            suspended: None,
        });
        let id = DeliveryId::from_u128(1);
        assert!(!s.delivery(&id).unwrap().unwrap().lease_open);
        let lease = Some(LeaseEpoch::FIRST);
        s.apply(
            &[write(
                id,
                (DeliveryState::Queued, 0),
                DeliveryState::Dispatching,
                lease,
            )],
            &[],
            None,
        )
        .unwrap();
        assert!(s.delivery(&id).unwrap().unwrap().lease_open);
        let steps = [
            (DeliveryState::Dispatching, DeliveryState::Uncertain, true),
            (DeliveryState::Uncertain, DeliveryState::Queued, false),
            (DeliveryState::Queued, DeliveryState::Uncertain, false),
        ];
        for (from, to, open) in steps {
            let mut w = write(id, (from, 1), to, None);
            w.expected = DeliveryStatus::new(from, true);
            s.apply(&[w], &[], None).unwrap();
            assert_eq!(s.delivery(&id).unwrap().unwrap().lease_open, open);
        }
        let before = s.delivery(&id).unwrap();
        let audits = s.audit().len();
        s.write_audit(&id, audit("conflict"), WallMs(5)).unwrap();
        assert_eq!(s.delivery(&id).unwrap(), before);
        assert_eq!(s.audit().len(), audits.saturating_add(1));
        assert_eq!(
            s.write_audit(&DeliveryId::from_u128(9), audit("x"), WallMs(5)),
            Err(StoreError::Conflict)
        );
    }

    #[test]
    fn injected_faults_and_corruption_leave_no_trace() {
        let faults = Arc::new(Failpoints::new());
        let mut s = MemoryStore::new(faults.clone());
        faults.arm(points::ADMIT, 1);
        assert!(matches!(
            s.admit(admission("k", "hi", 1)),
            Err(StoreError::Injected(_))
        ));
        assert_eq!(s.snapshot(), Tables::default());
        s.set_corrupt(true);
        assert_eq!(s.admit(admission("k", "hi", 1)), Err(StoreError::corrupt()));
        assert_eq!(
            s.delivery(&DeliveryId::from_u128(1)),
            Err(StoreError::corrupt())
        );
        s.set_corrupt(false);
        assert!(matches!(
            s.admit(admission("k", "hi", 1)).unwrap(),
            AdmitOutcome::Admitted { .. }
        ));
    }

    /// As in the SQLite store, where the tests of the service change the rows.
    #[test]
    fn a_number_that_is_not_certain_is_not_given() {
        let (swarm, node) = (SwarmId::from_u128(1), NodeId::from_u128(2));
        let left = HandedBack {
            handback_id: HandbackId::from_u128(3),
            mode_revision: 4,
            node,
            last_origin_seq: 1,
        };
        let mut s = MemoryStore::new(Arc::new(Failpoints::new()));
        s.t.handed_back.insert(swarm, left);
        // No counter is 0, and the hand-back says 1.
        assert_eq!(s.handed_back(&swarm), Ok(None));
        s.admit(admission("a", "x", 1)).unwrap();
        assert_eq!(s.handed_back(&swarm), Ok(Some(left)));
        assert_eq!(s.handed_back(&SwarmId::from_u128(9)), Ok(None));
        s.admit(admission("b", "x", 2)).unwrap();
        assert_eq!(s.handed_back(&swarm), Ok(None));
        // The counter is right again, and a message is above it.
        s.t.seqs.insert((swarm, node), Seq::FIRST);
        assert_eq!(s.handed_back(&swarm), Ok(None));
        s.t.messages.retain(|m, _| m.origin_seq == Seq::FIRST);
        assert_eq!(s.handed_back(&swarm), Ok(Some(left)));
    }
}
