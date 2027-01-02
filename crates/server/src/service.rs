//! The request service: one synchronous entry point per request ([`Service::handle`])
//! and one for timers ([`Service::tick`]).
//!
//! Durable state lives only in the store; every state change is one store call that
//! also writes its audit event and, for methods with `operation_id`, the operation
//! record. Volatile state here (lease timers, occupancy, the
//! policy cache, event pacing) is rebuilt or safely reset on restart; the lease service
//! order for fairness is persisted by the store.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use swarm_kernel_core::authz::Liveness;
use swarm_kernel_core::availability::AvailabilityStore;
use swarm_kernel_core::binding::{DedupDomain, DeliveryDomain, DomainCheck, check_domain};
use swarm_kernel_core::credential::CredentialStore;
use swarm_kernel_core::deadline::EffectiveWall;
use swarm_kernel_core::delivery::{
    DeliveryEvent, DeliveryState, DeliveryStatus, DriverTraits, LossReason, transition,
};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{
    DeliveryId, DriverId, Epoch, MemberId, OperationId, SessionId, SwarmId,
};
use swarm_kernel_core::lineage::LifecycleStore;
use swarm_kernel_core::operator::{Auth, OperatorStore};
use swarm_kernel_core::policy::Policy;
use swarm_kernel_core::shown::ShownStore;
use swarm_kernel_core::traits::{
    Actor, AuditEvent, AuthorityStore, Clock, ControlStore, DamageStore, DeliveryRecord,
    FaultInjector, LedgerStore, Lookups, MessageStore, MonoMs, OperationKey, OperationRecord,
    OutboxStore, PrincipalStore, RandomSource, Reader, ReliedSession, SessionRecord, StoreError,
    TransitionWrite, WallMs, WriteFence,
};
use swarm_kernel_proto::envelope::{Method, Params};
use swarm_kernel_proto::ext_paseo::visible::{carries_extension, shown_of_stored};
use swarm_kernel_proto::sealed::Key;
use swarm_kernel_proto::wire::{OccupancyState, PolicyWire, SessionRef};

use crate::caller::{Caller, ConnectionId};
use crate::config::Config;
use crate::content::{SenderAuth, StoredContent, state_params};
use crate::damage::only_removes_power;
use crate::event::{Event, Reply};
use crate::ext_paseo::{ExtState, ExtStore};
use crate::members::Members;
use crate::methods::page::{ENVELOPE, encoded_len};
use crate::pass::{Pass, Step, Timer};
use crate::turns::{AT_LEAST, Turns};

/// The capability recorded with a delivery's lease (SPEC §7.1, 4523b0d).
pub(crate) fn holder_traits(d: &DeliveryRecord) -> DriverTraits {
    DriverTraits {
        idempotent_deliver: d.lease_holder.is_some_and(|h| h.idempotent_deliver),
    }
}

/// `delivery.available` pacing for one driver: when one was last sent, and the Swarms
/// with pending work. Bounded by the Swarms with sessions of the driver.
#[derive(Clone, Debug, Default)]
struct Available {
    last: Option<MonoMs>,
    pending: BTreeSet<SwarmId>,
}

/// Every store trait the service needs.
pub trait Store:
    LedgerStore
    + MessageStore
    + OutboxStore
    + ControlStore
    + PrincipalStore
    + AuthorityStore
    + ExtStore
    + OperatorStore
    + LifecycleStore
    + AvailabilityStore
    + CredentialStore
    + DamageStore
    + ShownStore
{
}
impl<
    T: LedgerStore
        + LifecycleStore
        + AvailabilityStore
        + MessageStore
        + OutboxStore
        + ControlStore
        + PrincipalStore
        + AuthorityStore
        + ExtStore
        + OperatorStore
        + CredentialStore
        + DamageStore
        + ShownStore,
> Store for T
{
}

/// So many missed wake-ups are tried again in one step of the timer.
const WAKES_AT_ONCE: usize = 128;

/// So long no check of a caller may have failed before the log says that the ledger can be read
/// again.
const CALLERS_READ_AGAIN_MS: u64 = 10_000;

/// Whose driver a missed `delivery.available` is for. At most one entry per queued
/// delivery and per member.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Wake {
    /// The recipient of this delivery, which could not be read.
    Delivery(DeliveryId),
    Member(SwarmId, MemberId),
}

impl Wake {
    pub(crate) fn of(&self) -> Option<SwarmId> {
        match self {
            Self::Delivery(_) => None,
            Self::Member(swarm, _) => Some(*swarm),
        }
    }
}

impl std::fmt::Display for Wake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Delivery(d) => write!(f, "delivery {d}"),
            Self::Member(swarm, member) => write!(f, "member {member} of {swarm}"),
        }
    }
}

/// Failpoint checked after a state change committed and before its result is
/// returned: a fault there loses the response, never the change (SPEC §7.1, results
/// only after commit; retries are idempotent).
pub const AFTER_COMMIT: &str = "service.after_commit";

/// The digest under which an operation's params are recorded (SPEC §7.1 operation
/// idempotency), for the methods that take `operation_id`; `None` for the others.
pub fn operation_digest(params: &Params) -> Option<[u8; 32]> {
    fn digest<T: Serialize>(p: &T) -> Option<[u8; 32]> {
        serde_json::to_vec(p)
            .ok()
            .map(|b| Sha256::digest(&b).into())
    }
    match params {
        Params::Extension(p) => {
            if crate::ext_paseo::takes_operation_id(p) {
                digest(p)
            } else {
                None
            }
        }
        Params::SwarmCreate(p) => digest(&**p),
        Params::PolicyCommit(p) => digest(&**p),
        Params::SessionBind(p) => digest(p),
        Params::DeliveryResolve(p) => digest(p),
        Params::MemberSpawn(p) => digest(&**p),
        Params::MemberApprove(p) => digest(p),
        Params::MemberReject(p) => digest(p),
        Params::MemberTerminate(p) => digest(p),
        Params::IntentResolve(p) => digest(p),
        Params::MemberReset(p) => digest(p),
        Params::MemberRelease(p) => digest(p),
        _ => None,
    }
}

/// The `operation_id` a request names, for the operational note of an oversized
/// response.
fn operation_name(params: &Params) -> Option<OperationId> {
    let id = match params {
        Params::Extension(p) => return p.operation().cloned(),
        Params::SwarmCreate(p) => &p.operation_id,
        Params::PolicyCommit(p) => &p.operation_id,
        Params::SessionBind(p) => &p.operation_id,
        Params::DeliveryResolve(p) => &p.operation_id,
        Params::OperationLookup(p) => &p.operation_id,
        Params::DriverAttach(p) => &p.operation_id,
        Params::MemberSpawn(p) => &p.operation_id,
        Params::MemberApprove(p) => &p.operation_id,
        Params::MemberReject(p) => &p.operation_id,
        Params::MemberTerminate(p) => &p.operation_id,
        Params::IntentResolve(p) => &p.operation_id,
        Params::MemberReset(p) => &p.operation_id,
        Params::MemberRelease(p) => &p.operation_id,
        _ => return None,
    };
    Some(id.0.clone())
}

/// Occupancy a driver reported for a current session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Occupancy {
    /// The session's Swarm, so a lease reads only its own Swarm's entries.
    pub swarm: SwarmId,
    pub epoch: Epoch,
    pub state: OccupancyState,
    /// Set by a `handed_off` report, not by the driver's occupancy report: the
    /// session counts as occupied but does not bypass the provider cap (SPEC §7.1).
    pub held: bool,
}

impl Occupancy {
    pub fn busy(self) -> bool {
        !matches!(self.state, OccupancyState::Idle)
    }

    /// The driver last reported the session `running` or `awaiting_permission`: a
    /// delivery joins that run without a slot (the plugin's `running` test).
    pub fn in_run(self) -> bool {
        !self.held
            && matches!(
                self.state,
                OccupancyState::Running | OccupancyState::AwaitingPermission
            )
    }
}

/// The request service.
pub struct Service<S: Store> {
    pub(crate) store: S,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) random: Arc<dyn RandomSource>,
    pub(crate) faults: Arc<dyn FaultInjector>,
    pub(crate) config: Config,
    wall: EffectiveWall,
    /// Lease timers of the deliveries.
    pub(crate) leases: BTreeMap<DeliveryId, Timer>,
    pub(crate) occupancy: BTreeMap<SessionId, Occupancy>,
    policies: BTreeMap<SwarmId, (u64, Arc<Policy>)>,
    /// `delivery.available` pacing per driver: last sent, and what is pending.
    available: BTreeMap<DriverId, Available>,
    /// Wake-ups for the next timer pass: those that a failed read lost after a commit
    /// (EVENTS-AUDIT, Lead #336, #342), and those of members to whom a waiting delivery
    /// ended, so that the next one of its pair can go (SPEC §7.1).
    missed_wakes: BTreeSet<Wake>,
    /// A timer pass is at work ([`Self::wake_waiting`]).
    pub(crate) in_pass: bool,
    /// `lifecycle.available` pacing per `kernel` Swarm (SPEC §14.7), apart for the
    /// connections with the `ext.paseo` echo (`true`) and without: who has no echo cannot
    /// tell from a hint, or from one that comes late, that the extension has work.
    pub(crate) lifecycle_available: BTreeMap<(SwarmId, bool), (Option<MonoMs>, bool)>,
    /// `inbox.available` pacing per member (SPEC §15.9): last sent, and whether one is
    /// pending. An entry is dropped when nothing is pending and its interval has passed.
    inbox_available: BTreeMap<(SwarmId, MemberId), (Option<MonoMs>, bool)>,
    /// Lease timers of the intents (SPEC §14.7, lease TTL as §8). Volatile: a restart drops
    /// attachments, and the revocation pass lapses every lease of an earlier attachment.
    pub(crate) intent_leases: BTreeMap<swarm_kernel_core::ids::IntentId, Timer>,
    /// When the last retention pass committed.
    last_prune: Option<MonoMs>,
    /// The last lifecycle retention pass (SPEC §14.4).
    pub(crate) last_lifecycle_prune: Option<MonoMs>,
    /// The place of the timer among the Swarms without work.
    pub(crate) turns: Turns,
    /// What a closed connection leaves to do.
    pub(crate) unsettled: crate::settle::Unsettled,
    /// The timer pass that a slice did not finish.
    pub(crate) under_way: Option<Pass>,
    /// The Swarm whose turn was the last one, for each kind of timer that a pass shares out.
    pub(crate) settled_last: BTreeMap<Step, SwarmId>,
    /// When a check of a caller last failed because the ledger could not be read.
    callers_unread: Option<MonoMs>,
    /// The last pass that pruned revoked or expired credentials (SPEC §15.3).
    pub(crate) last_credential_prune: Option<MonoMs>,
    /// Diagnostics gathered while handling the current request.
    pub(crate) notes: Vec<String>,
    pub(crate) ext: ExtState,
    /// Attached Driver connections per `kernel` Swarm (SPEC §14.2).
    pub(crate) attachments: crate::methods::authority::Attachments,
    /// The SPEC §12.4 request digest of the request being handled, recorded with its
    /// operation (`operation.lookup`).
    pub(crate) request_digest: Option<[u8; 32]>,
    /// How the request being handled was authorized (SPEC §12.4), recorded with its
    /// operation.
    pub(crate) auth: Option<Auth>,
    /// The facts that the used grant of the request being handled is bound to (SPEC §12.4).
    pub(crate) approved: Option<crate::methods::operator::ApprovedFacts>,
    /// `capability.check` budgets (SPEC §14.11, §15.3).
    pub(crate) check_budget: crate::rate::Budget<crate::rate::CheckKey>,
    /// The budget of `session.members`, for each member.
    pub(crate) list_budget: crate::rate::Budget<(SwarmId, MemberId)>,
    /// `unavailable` reports per (Swarm, member) (SPEC §14.15).
    pub(crate) report_budget: crate::rate::Budget<(SwarmId, MemberId)>,
    /// The stored waits were checked against the clock since the start (SPEC §14.15).
    pub(crate) waits_checked: bool,
    /// [`Service::start`] succeeded.
    pub(crate) started: bool,
    /// A failed correction of waits has its log line.
    pub(crate) waits_noted: bool,
    /// Deliveries a committed lifecycle write stranded (SPEC §15.9): their
    /// `message.state` events go out with the reply or the timer pass.
    pub(crate) stranded: Vec<crate::methods::domain::Stranded>,
    /// The Swarms this process no longer serves (SPEC §15.11 "A damaged Swarm").
    pub(crate) damaged: crate::damage::Damaged,
    /// The key of the sealed cursors, made when the first one is asked for. It is nowhere else,
    /// so these cursors end with the process.
    cursor_key: Option<Key>,
    #[cfg(feature = "test-fixtures")]
    pub selection_test: crate::methods::SelectionTest,
}

/// A second service for tests.
#[cfg(feature = "test-fixtures")]
impl<S: Store> Service<S> {
    /// A service over `store` that remembers what this one does: the attachments, the timers
    /// and the damage it has met. `store` has to hold the same ledger, and the clock has to
    /// show the same time.
    pub fn copy_over<T: Store>(
        &self,
        store: T,
        clock: Arc<dyn Clock>,
        random: Arc<dyn RandomSource>,
        faults: Arc<dyn FaultInjector>,
    ) -> Service<T> {
        Service {
            store,
            clock,
            random,
            faults,
            config: self.config,
            wall: self.wall,
            leases: self.leases.clone(),
            occupancy: self.occupancy.clone(),
            policies: self.policies.clone(),
            available: self.available.clone(),
            missed_wakes: self.missed_wakes.clone(),
            in_pass: false,
            lifecycle_available: self.lifecycle_available.clone(),
            inbox_available: self.inbox_available.clone(),
            intent_leases: self.intent_leases.clone(),
            last_prune: self.last_prune,
            last_lifecycle_prune: self.last_lifecycle_prune,
            turns: self.turns.clone(),
            unsettled: self.unsettled.clone(),
            under_way: self.under_way.clone(),
            settled_last: self.settled_last.clone(),
            callers_unread: self.callers_unread,
            last_credential_prune: self.last_credential_prune,
            notes: self.notes.clone(),
            ext: self.ext.clone(),
            attachments: self.attachments.clone(),
            request_digest: self.request_digest,
            auth: self.auth,
            approved: self.approved.clone(),
            check_budget: self.check_budget.clone(),
            list_budget: self.list_budget.clone(),
            report_budget: self.report_budget.clone(),
            waits_checked: self.waits_checked,
            started: self.started,
            waits_noted: self.waits_noted,
            stranded: self.stranded.clone(),
            damaged: self.damaged.clone(),
            cursor_key: self.cursor_key.clone(),
            selection_test: self.selection_test.clone(),
        }
    }
}

/// Holds the service while a request's [`WriteFence`] and [`Reader`] are set, and clears them
/// when dropped, also when the request unwinds, so neither the tick nor any later
/// write runs under a stale fence (Lead #307).
struct Fenced<'a, S: Store>(&'a mut Service<S>);

/// A service whose reads see one commit up to a write, and one after it
/// ([`DamageStore::read_together`](swarm_kernel_core::traits::DamageStore::read_together)): a
/// request compares what several reads say, and `principal revoke` runs beside it. Inside another
/// one it ends nothing.
pub(crate) struct Together<'a, S: Store>(pub(crate) &'a mut Service<S>, bool);

impl<'a, S: Store> Together<'a, S> {
    pub(crate) fn new(service: &'a mut Service<S>) -> Self {
        let before = service.store.read_together(true);
        Self(service, before)
    }
}

impl<S: Store> Drop for Together<'_, S> {
    fn drop(&mut self) {
        self.0.store.read_together(self.1);
    }
}

/// How a request finds what it ends: an answer that a session, a credential, a member or a
/// lease has ended must be true (SPEC §15.11).
fn lookups(params: &Params) -> Lookups {
    match params {
        _ if only_removes_power(params) => Lookups::PastDamage,
        Params::MemberTerminate(_) | Params::PolicyCommit(_) => Lookups::Tables,
        Params::Extension(p) if crate::ext_paseo::ends_sessions(p) => Lookups::Tables,
        _ => Lookups::Indexed,
    }
}

impl<S: Store> std::ops::Deref for Fenced<'_, S> {
    type Target = Service<S>;
    fn deref(&self) -> &Service<S> {
        self.0
    }
}

impl<S: Store> std::ops::DerefMut for Fenced<'_, S> {
    fn deref_mut(&mut self) -> &mut Service<S> {
        self.0
    }
}

impl<S: Store> Drop for Fenced<'_, S> {
    fn drop(&mut self) {
        self.0.store.set_write_fence(None);
        self.0.store.read_as(None);
        self.0.store.look_up(Lookups::Indexed);
    }
}

impl<S: Store> std::fmt::Debug for Service<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service")
            .field("config", &self.config)
            .field("leases", &self.leases.len())
            .finish_non_exhaustive()
    }
}

pub(crate) fn audit(kind: &'static str, detail: String) -> AuditEvent {
    AuditEvent { kind, detail }
}

pub(crate) fn not_found() -> KernelError {
    KernelError::NotFound
}

/// Data of the migration extension in the params of a method of the kernel, from a caller
/// without the `ext.paseo` echo or for a created Swarm (SPEC §15.12).
pub(crate) fn extension_data() -> KernelError {
    invalid("params hold data of an extension that is not in use here")
}

pub(crate) fn invalid(reason: &str) -> KernelError {
    KernelError::InvalidParams(reason.to_owned())
}

pub(crate) fn to_object<T: Serialize>(value: &T) -> Result<Map<String, Value>, KernelError> {
    match serde_json::to_value(value) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(KernelError::Internal),
    }
}

/// Sessions with a current epoch, for [`swarm_kernel_core::authz::authorize`].
/// It remembers which sessions a decision relied on, so that the write that follows
/// can require them again ([`Service::rely_on`]).
#[derive(Clone, Default)]
pub(crate) struct Live {
    /// Shared, because each question of a request takes another member as live.
    sessions: Arc<BTreeMap<MemberId, ReliedSession>>,
    /// The members whose session is only suspended (SPEC §12.2 "A leaked token").
    suspended: Arc<BTreeSet<MemberId>>,
    /// A member taken as live without a session (the sender at lease time, §7.1).
    assumed: Option<MemberId>,
    relied: RefCell<BTreeMap<MemberId, ReliedSession>>,
}

impl Live {
    /// The same sessions, with `member` taken as live and nothing relied on yet.
    pub(crate) fn assuming(&self, member: &MemberId) -> Self {
        Self {
            sessions: self.sessions.clone(),
            suspended: self.suspended.clone(),
            assumed: Some(member.clone()),
            relied: RefCell::default(),
        }
    }

    /// Whether the session of `member` is only suspended.
    pub(crate) fn is_suspended(&self, member: &MemberId) -> bool {
        self.suspended.contains(member)
    }

    /// Whether a suspended session answered: with it accepted, the decision would be the one
    /// that [`Suspended`] gives.
    pub(crate) fn once_accepted(&self) -> Suspended<'_> {
        Suspended(self)
    }

    pub(crate) fn relied(&self) -> Vec<ReliedSession> {
        self.relied.borrow().values().copied().collect()
    }
}

/// [`Live`], with every suspended session taken as accepted. It decides only whether mail
/// waits, and never gives power.
pub(crate) struct Suspended<'a>(&'a Live);

impl Liveness for Suspended<'_> {
    fn is_live(&self, member: &MemberId) -> bool {
        self.0.suspended.contains(member) || self.0.is_live(member)
    }
}

impl Liveness for Live {
    fn is_live(&self, member: &MemberId) -> bool {
        if self.assumed.as_ref() == Some(member) {
            return true;
        }
        let Some(session) = self.sessions.get(member) else {
            return false;
        };
        self.relied.borrow_mut().insert(member.clone(), *session);
        true
    }
}

impl<S: Store> Service<S> {
    /// Starts the service over `store`. No lease from before the start belongs to a
    /// current attachment, so the first timer pass lapses it (SPEC §14.2).
    pub fn new(
        store: S,
        clock: Arc<dyn Clock>,
        random: Arc<dyn RandomSource>,
        faults: Arc<dyn FaultInjector>,
        config: Config,
    ) -> Result<Self, KernelError> {
        let mut service = Self::without_leases(store, clock, random, faults, config);
        service.store.act_as(Actor::Kernel);
        for swarm in service.store.swarms()? {
            service.leased_before(&swarm.swarm_id)?;
        }
        Ok(service)
    }

    /// As [`Self::new`], for a kernel that will serve: a Swarm whose leases cannot be
    /// read is marked (SPEC §15.11).
    pub fn to_serve(
        store: S,
        clock: Arc<dyn Clock>,
        random: Arc<dyn RandomSource>,
        faults: Arc<dyn FaultInjector>,
        config: Config,
    ) -> Result<Self, KernelError> {
        let mut service = Self::without_leases(store, clock, random, faults, config);
        service.store.act_as(Actor::Kernel);
        service.leased_at_start()?;
        Ok(service)
    }

    /// The deliveries that an earlier kernel leased, with lease epoch and Swarm. A Swarm whose own row or whose
    /// leases cannot be read is marked.
    pub(crate) fn leased_at_start(
        &mut self,
    ) -> Result<BTreeMap<DeliveryId, (u64, SwarmId)>, KernelError> {
        let mut pending = BTreeMap::new();
        for swarm in self.store.swarms()? {
            let leased = self.leased_before(&swarm.swarm_id);
            let leased = self.contained(leased)?.unwrap_or_default().into_iter();
            pending.extend(leased.map(|(id, epoch)| (id, (epoch, swarm.swarm_id))));
        }
        Ok(pending)
    }

    /// The deliveries of `swarm` that an earlier kernel leased, with their lease epochs.
    fn leased_before(&self, swarm: &SwarmId) -> Result<BTreeMap<DeliveryId, u64>, KernelError> {
        let leased = self
            .store
            .deliveries_in(swarm, &[DeliveryState::Dispatching])?;
        Ok(leased
            .into_iter()
            .map(|d| (d.delivery_id, d.lease_epoch))
            .collect())
    }

    /// A service for one offline act that neither leases nor settles a lease, such as
    /// `principal revoke`. It reads nothing at the start, so no damaged delivery or
    /// Swarm stops the act (Lead #399).
    pub fn without_leases(
        store: S,
        clock: Arc<dyn Clock>,
        random: Arc<dyn RandomSource>,
        faults: Arc<dyn FaultInjector>,
        config: Config,
    ) -> Self {
        let wall = EffectiveWall::start(clock.wall(), clock.monotonic());
        Self {
            store,
            clock,
            random,
            faults,
            config,
            wall,
            leases: BTreeMap::new(),
            occupancy: BTreeMap::new(),
            policies: BTreeMap::new(),
            available: BTreeMap::new(),
            missed_wakes: BTreeSet::new(),
            in_pass: false,
            lifecycle_available: BTreeMap::new(),
            inbox_available: BTreeMap::new(),
            intent_leases: BTreeMap::new(),
            last_prune: None,
            last_credential_prune: None,
            last_lifecycle_prune: None,
            turns: Turns::default(),
            unsettled: crate::settle::Unsettled::default(),
            under_way: None,
            settled_last: BTreeMap::new(),
            callers_unread: None,
            notes: Vec::new(),
            ext: ExtState::default(),
            attachments: Default::default(),
            request_digest: None,
            auth: None,
            approved: None,
            check_budget: Default::default(),
            list_budget: Default::default(),
            report_budget: Default::default(),
            waits_checked: false,
            started: false,
            waits_noted: false,
            stranded: Vec::new(),
            damaged: Default::default(),
            cursor_key: None,
            #[cfg(feature = "test-fixtures")]
            selection_test: Default::default(),
        }
    }

    /// Treats every delivery that is `dispatching` in the store as a live lease issued by
    /// this process at `issued_at`: its lease TTL runs from `issued_at`. For a store
    /// handed over in-process without a restart (tests, fixtures).
    pub fn adopt_leases(&mut self, issued_at: MonoMs) {
        let deadline = MonoMs(issued_at.0.saturating_add(self.config.lease_ttl_ms));
        for (id, (epoch, swarm)) in self.leased_at_start().unwrap_or_default() {
            let timer = Timer {
                epoch,
                ends: deadline,
                swarm,
            };
            self.leases.insert(id, timer);
        }
    }

    /// The randomness source (handshake nonces, identifiers).
    pub fn random(&self) -> &dyn RandomSource {
        self.random.as_ref()
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// Stops the service and returns its store (restart tests).
    pub fn into_store(self) -> S {
        self.store
    }

    /// Mutable access for fixtures in tests; production code never needs it.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The key of the cursors that hide their number.
    pub(crate) fn cursor_key(&mut self) -> Result<Key, KernelError> {
        if self.cursor_key.is_none() {
            let mut key = [0; 32];
            (self.random.fill(&mut key)).map_err(|_| KernelError::Internal)?;
            self.cursor_key = Some(Key::new(key));
        }
        self.cursor_key.clone().ok_or(KernelError::Internal)
    }

    /// The effective wall clock: never earlier than a previous reading (ADR 034151 §4).
    pub(crate) fn now(&mut self) -> WallMs {
        let (now, _jump) = self.wall.observe(self.clock.wall(), self.clock.monotonic());
        now
    }

    /// Observes the kernel wall clock (the transport's `auth`, which verifies
    /// session credentials against it, SPEC §15.3).
    pub fn observe_wall(&mut self) -> WallMs {
        self.now()
    }

    /// The effective wall time last observed (by this request or tick).
    pub(crate) fn wall_now(&self) -> WallMs {
        self.wall.now()
    }

    /// The time for a command that only reads: it does not observe the clock, and a command
    /// runs right after its start.
    pub fn wall(&self) -> WallMs {
        self.wall_now().max(self.clock.wall())
    }

    pub(crate) fn mono(&self) -> MonoMs {
        self.clock.monotonic()
    }

    // ------------------------------------------------------------ dispatch

    /// Executes one authenticated request. The role check is the connection's job
    /// ([`crate::conn::Connection`]); it is repeated here so the service never runs a
    /// method for a role that may not call it.
    pub fn handle(&mut self, caller: &Caller, method: Method, params: Params) -> Reply {
        self.handle_request(caller, method, params, None)
    }

    /// [`Self::handle`] with the SPEC §12.4 request digest of the params as received
    /// ([`crate::conn::Connection::request_digest`]); without it, the digest of the
    /// typed params is recorded.
    pub fn handle_request(
        &mut self,
        caller: &Caller,
        method: Method,
        params: Params,
        request_digest: Option<[u8; 32]>,
    ) -> Reply {
        let service = Together::new(self);
        (service.0).request(caller, method, params, request_digest, true)
    }

    /// [`Self::handle_request`] for a request that has asked [`Self::waits_for`] and need not
    /// wait any more.
    pub fn handle_waited(
        &mut self,
        caller: &Caller,
        method: Method,
        params: Params,
        request_digest: Option<[u8; 32]>,
    ) -> Reply {
        let service = Together::new(self);
        (service.0).request(caller, method, params, request_digest, false)
    }

    fn request(
        &mut self,
        caller: &Caller,
        method: Method,
        params: Params,
        request_digest: Option<[u8; 32]>,
        new: bool,
    ) -> Reply {
        if !method.allowed(caller.role()) || method.is_extension() && !caller.extension {
            return Reply::error(KernelError::Forbidden);
        }
        self.request_digest = request_digest.or_else(|| match serde_json::to_value(&params) {
            Ok(Value::Object(map)) => {
                swarm_kernel_proto::canonical::request_digest_bytes(method.as_str(), &map).ok()
            }
            _ => None,
        });
        // The principal's credential must still be current (SPEC §12.2): a rotated
        // or revoked principal gets `unauthenticated`, and the connection closes.
        // A session credential is checked against the kernel clock of this request,
        // and an expiry seen for the first time is recorded (SPEC §15.3).
        if let Some(id) = caller.credential_id() {
            let now = self.now();
            self.record_expiry(&id, now);
        }
        if let Err(e) = self.caller_stands(caller) {
            return self.refused(e);
        }
        // Observe the clock once, so every write of this request carries its time.
        self.now();
        let mut before = Vec::new();
        if let Err(e) = self.settled_for(caller, &params, new, &mut before) {
            let mut reply = self.refused(e);
            reply.events = before;
            return reply;
        }
        let operation = operation_name(&params);
        // Every write of this request reads the principal again inside its own
        // transaction (Lead #275 D1): a revocation or rotation committed by another
        // process after the check above refuses it as at authentication, nothing of
        // it is written, and the connection closes (SPEC §12.2).
        self.store.take_fence_tripped();
        self.store.set_write_fence(Some(WriteFence {
            principal: caller.principal,
            credential_epoch: caller.credential_epoch,
        }));
        let out = {
            let mut fenced = Fenced(self);
            fenced.store.read_as(Some(Reader {
                principal: caller.principal,
                scopes: caller.scopes.clone(),
            }));
            fenced.store.look_up(lookups(&params));
            fenced.gated(caller, method, params)
        };
        let mut reply = match out {
            Ok((result, events)) => {
                before.extend(events);
                Reply {
                    result: Ok(result),
                    events: before,
                    notes: Vec::new(),
                }
            }
            Err(e) => Reply {
                events: before,
                ..Reply::error(e)
            },
        };
        if self.store.take_fence_tripped() {
            reply.result = Err(KernelError::Unauthenticated);
        }
        let stranded = std::mem::take(&mut self.stranded);
        reply.events.extend(self.stranded_events(&stranded));
        self.contain_damage();
        reply.events.extend(self.flush_available());
        self.keep_served(&mut reply.events);
        self.fit_frame(method, operation, &mut reply);
        reply.notes = std::mem::take(&mut self.notes);
        reply
    }

    /// A request that ends before its method. The stored rows it could not read still
    /// mark their Swarm at once.
    fn refused(&mut self, error: KernelError) -> Reply {
        self.contain_damage();
        let mut reply = Reply::error(error);
        reply.notes = std::mem::take(&mut self.notes);
        reply
    }

    /// The gates and the method of one request, under its [`WriteFence`].
    fn gated(
        &mut self,
        caller: &Caller,
        method: Method,
        params: Params,
    ) -> crate::methods::Outcome {
        // Before anything stored is read, so the answer tells nothing (SPEC §15.12).
        if !caller.extension && carries_extension(&params) {
            return Err(extension_data());
        }
        self.authority_gate(caller, method, &params)?;
        // The shape and scope checks of `session.credential.issue` come before its
        // replay and its gate (SPEC §15.3 checks 1–2).
        self.credential_pre_gate(caller, &params)?;
        // Role authorization is done; the grant comes before any resource check
        // (SPEC §12.4 check order).
        self.operator_gate(caller, method, &params)?;
        match params {
            Params::Extension(p) => self.extension(caller, p),
            Params::SwarmCreate(p) => self.swarm_create(caller, *p),
            Params::PolicyCommit(p) => self.policy_commit(caller, *p),
            Params::PolicyGet(p) => self.policy_get(caller, p),
            Params::SessionBind(p) => self.session_bind(caller, p),
            Params::MessageSend(p) => self.message_send(caller, *p),
            Params::SessionMessageSend(p) => self.session_message_send(caller, *p),
            Params::MessageGet(p) => self.message_get(caller, p),
            Params::MessageList(p) => self.message_list(caller, p),
            Params::DriverLease(p) => self.driver_lease(caller, p),
            Params::DriverReport(p) => self.driver_report(caller, p),
            Params::DriverReconcile(p) => self.driver_reconcile(caller, p),
            Params::DriverOccupancy(p) => self.driver_occupancy(caller, p),
            Params::DriverAvailability(p) => self.driver_availability(caller, p),
            Params::DeliveryResolve(p) => self.delivery_resolve(caller, p),
            Params::SwarmList(p) => self.swarm_list(caller, p),
            Params::OperationLookup(p) => self.operation_lookup(caller, p),
            Params::DriverAttach(p) => self.driver_attach(caller, p),
            Params::DriverDetach(p) => self.driver_detach(caller, p),
            Params::SessionEnd(p) => self.session_end(caller, p),
            Params::SessionOpen(p) => self.session_open(caller, *p),
            Params::SessionCredentialIssue(p) => self.session_credential_issue(caller, *p),
            Params::SessionCredentialRevoke(p) => self.session_credential_revoke(caller, p),
            Params::MemberSpawn(p) => self.member_spawn(caller, *p),
            Params::MemberApprove(p) => self.member_approve(caller, p),
            Params::MemberReject(p) => self.member_reject(caller, p),
            Params::MemberTerminate(p) => self.member_terminate(caller, p),
            Params::LineageGet(p) => self.lineage_get(caller, p),
            Params::MemberProposals(p) => self.member_proposals(caller, p),
            Params::DriverIntents(p) => self.driver_intents(caller, p),
            Params::DriverIntentReport(p) => self.driver_intent_report(caller, p),
            Params::IntentResolve(p) => self.intent_resolve(caller, p),
            Params::IntentList(p) => self.intent_list(caller, p),
            Params::ApprovalList(p) => self.approval_list(caller, p),
            Params::AuditList(p) => self.audit_list(caller, p),
            Params::CredentialList(p) => self.credential_list(caller, p),
            Params::MemberReset(p) => self.member_reset(caller, p),
            Params::MemberRelease(p) => self.member_release(caller, p),
            Params::CapabilityCheck(p) => self.capability_check(caller, p),
            Params::SessionCapabilityCheck(p) => self.session_capability_check(caller, p),
            Params::SessionInfo(_) => self.session_info(caller),
            Params::SessionMembers(p) => self.session_members(caller, &p),
            Params::MessageAck(p) => self.message_ack(caller, &p),
            Params::MessageInbox(p) => self.message_inbox(caller, &p),
            Params::SwarmStatus(p) => self.swarm_status(caller, p),
        }
    }

    /// A result too large for one frame is answered `internal` with a note, and the
    /// connection stays open (SPEC §7.1): the transport could only close it. This runs
    /// after the commit and leaves the events alone: a change the method committed
    /// stands, and its `operation_id` keeps the result for a retry that fits.
    fn fit_frame(&mut self, method: Method, operation: Option<OperationId>, reply: &mut Reply) {
        let Ok(result) = &reply.result else {
            return;
        };
        let len = encoded_len(result).map(|n| n.saturating_add(ENVELOPE));
        if len.as_ref().is_ok_and(|n| *n <= self.config.max_frame) {
            return;
        }
        self.notes.push(format!(
            "{} (operation_id {:?}): the response takes {} bytes, above max_frame {}: answered internal; a committed change stands",
            method.as_str(),
            operation.as_ref().map_or("-", OperationId::as_str),
            len.map_or_else(|_| "unknown".to_owned(), |n| n.to_string()),
            self.config.max_frame
        ));
        reply.result = Err(KernelError::Internal);
    }

    // ------------------------------------------------------------ scopes

    /// `not_found` unless `swarm` is in the caller's scopes (SPEC §7.1) and registered.
    pub(crate) fn in_scope(&self, caller: &Caller, swarm: &SwarmId) -> Result<(), KernelError> {
        if !self.is_granted(caller, swarm)? || self.store.swarm(swarm)?.is_none() {
            Err(not_found())
        } else {
            self.served(swarm)
        }
    }

    pub(crate) fn is_granted(&self, caller: &Caller, swarm: &SwarmId) -> Result<bool, KernelError> {
        Ok(caller.scopes.contains(swarm)
            || self.store.granted_swarms(caller.principal)?.contains(swarm))
    }

    /// As [`Self::in_scope`], for a request that only removes power: damage of the
    /// Swarm does not refuse it (SPEC §15.11 "A damaged Swarm").
    pub(crate) fn in_scope_to_end(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
    ) -> Result<(), KernelError> {
        if !self.is_granted(caller, swarm)? {
            return Err(not_found());
        }
        match self.store.swarm(swarm) {
            // An unreadable record still says that the Swarm exists.
            Ok(Some(_)) | Err(StoreError::Corrupt(_)) => Ok(()),
            Ok(None) => Err(not_found()),
            Err(e) => Err(e.into()),
        }
    }

    /// The scope of a diagnostic read ([`Self::diagnostic`]): the caller has a grant for a Swarm
    /// that is stored, whatever is damaged of it, and no other live operator has one. With two,
    /// nobody can say whose it is, and neither sees anything.
    pub(crate) fn in_scope_to_look(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
    ) -> Result<(), KernelError> {
        self.in_scope_to_end(caller, swarm)?;
        if self.store.another_operator_has(swarm, caller.principal)? {
            return Err(self.damaged(swarm, "grant"));
        }
        Ok(())
    }

    /// Notes that a stored message no longer fits `max_frame` (SPEC §7, 865d532).
    pub(crate) fn note_oversized(&mut self, message: &DeliveryRecord, bytes: usize) {
        self.notes.push(format!(
            "message {}/{}/{} (delivery {}) encodes to {bytes} bytes, above max_frame {}",
            message.message_id.swarm,
            message.message_id.origin_node,
            message.message_id.origin_seq.get(),
            message.delivery_id,
            self.config.max_frame
        ));
    }

    /// Whether the credential `caller` authenticated with is still the principal's
    /// current one: neither rotated nor revoked since, and its operator may act (SPEC
    /// §12.2).
    ///
    /// Refuse when uncertain: one whose records cannot be read is not current, and its
    /// connection closes (SPEC §15.11). It works again after a repair.
    pub fn credential_current(&self, caller: &Caller) -> Result<bool, KernelError> {
        let read = (self.store).as_one_read(|| self.credential_reads_current(caller));
        match read {
            Err(KernelError::CorruptStore(_)) => Ok(false),
            other => other,
        }
    }

    /// The check of a caller at `auth` and before each request (SPEC §15.3). Refuse when
    /// uncertain: a credential that cannot be read consistently is `unauthenticated`, never a
    /// partial answer. Only a read that failed for a reason that passes says nothing about the
    /// credential: nothing of the request has begun, and the caller tries again.
    pub(crate) fn caller_stands(&mut self, caller: &Caller) -> Result<(), KernelError> {
        let current = self.credential_current(caller);
        let unread = current.as_ref().is_err_and(KernelError::is_passing);
        self.callers_read(!unread);
        match current {
            Ok(true) => Ok(()),
            _ if unread => Err(KernelError::NOT_READ),
            _ => Err(KernelError::Unauthenticated),
        }
    }

    /// Says in the log once when nobody can read who is calling, and once when that is over:
    /// the callers only hear that they shall come later. It is over when a check succeeds and
    /// none has failed for a while, so that a failure that comes and goes is no line each time.
    pub fn callers_read(&mut self, read: bool) {
        let now = self.mono();
        match (read, self.callers_unread) {
            (false, before) => {
                self.callers_unread = Some(now);
                if before.is_none() {
                    let number = self.store.last_failure();
                    let number =
                        number.map_or_else(String::new, |n| format!(" (SQLite error {n})"));
                    self.notes.push(format!(
                        "the ledger cannot be read{number}, so nobody can check who is calling; \
                         until that is over, callers get `busy`"
                    ));
                }
            }
            (true, Some(last)) if now.0 >= last.0.saturating_add(CALLERS_READ_AGAIN_MS) => {
                self.callers_unread = None;
                self.notes
                    .push("the ledger can be read again; callers are checked as before".to_owned());
            }
            (true, _) => {}
        }
    }

    fn credential_reads_current(&self, caller: &Caller) -> Result<bool, KernelError> {
        // A session credential has no principal row: every row of the SPEC §15.3
        // revocation table is read instead.
        if let Some(id) = caller.credential_id() {
            return self.session_live(&id, caller.credential_epoch);
        }
        let Some(epoch) = caller.credential_epoch else {
            return Ok(true);
        };
        let principal = self.store.live_principal(&caller.principal)?;
        Ok(principal.is_some_and(|p| p.epoch == epoch))
    }

    /// Whether `caller` may see events of `swarm` (event routing, SPEC §7.1).
    pub fn caller_sees_swarm(&self, caller: &Caller, swarm: &SwarmId) -> bool {
        self.in_scope(caller, swarm).is_ok()
    }

    /// Every registered swarm the caller may act on.
    pub(crate) fn scoped_swarms(&self, caller: &Caller) -> Result<Vec<SwarmId>, KernelError> {
        let granted: BTreeSet<SwarmId> = self
            .store
            .granted_swarms(caller.principal)?
            .into_iter()
            .chain(caller.scopes.iter().copied())
            .collect();
        Ok(self
            .store
            .swarms()?
            .into_iter()
            .map(|s| s.swarm_id)
            .filter(|s| granted.contains(s))
            .collect())
    }

    // ------------------------------------------------------------ operations

    pub(crate) fn op_key(
        caller: &Caller,
        method: Method,
        operation_id: &OperationId,
    ) -> OperationKey {
        OperationKey {
            principal: caller.principal,
            method: method.as_str(),
            operation_id: operation_id.clone(),
        }
    }

    pub(crate) fn params_digest<T: Serialize>(params: &T) -> Result<[u8; 32], KernelError> {
        let bytes = serde_json::to_vec(params).map_err(|_| KernelError::Internal)?;
        Ok(Sha256::digest(&bytes).into())
    }

    /// The original result for an identical retry, `conflict` for the same
    /// `operation_id` with other params, `None` for a new operation.
    pub(crate) fn replay(
        &self,
        caller: &Caller,
        key: &OperationKey,
        digest: &[u8; 32],
    ) -> Result<Option<Map<String, Value>>, KernelError> {
        match self.store.operation(key)? {
            None => Ok(None),
            Some(op) if op.params_digest == *digest => {
                let method = Method::parse(key.method).ok_or(KernelError::Internal)?;
                match self.stored_answer(caller, method, &op.result)? {
                    // As for an ID that names nothing. The gate and the method answer so
                    // before they look for a repeat.
                    None => Err(not_found()),
                    answer => Ok(answer),
                }
            }
            // Used with other params (SPEC §7.1).
            Some(_) => Err(KernelError::Refused(Reason::OperationConflict)),
        }
    }

    /// The stored answer to an operation of `method`, as `caller` gets it, `None` if it is
    /// about something that `caller` does not see. Every operation
    /// answers with something, so an empty one is damage.
    pub(crate) fn stored_answer(
        &self,
        caller: &Caller,
        method: Method,
        result: &[u8],
    ) -> Result<Option<Map<String, Value>>, KernelError> {
        match serde_json::from_slice(result) {
            Ok(Value::Object(map)) if !map.is_empty() => {
                shown_of_stored(method, map, caller.extension)
                    .map_err(|_| self.damaged_unnamed("operation"))
            }
            _ => Err(self.damaged_unnamed("operation")),
        }
    }

    pub(crate) fn operation(
        &self,
        key: OperationKey,
        digest: [u8; 32],
        result: &Map<String, Value>,
    ) -> Result<OperationRecord, KernelError> {
        Ok(OperationRecord {
            key,
            params_digest: digest,
            request_digest: self.request_digest,
            result: serde_json::to_vec(result).map_err(|_| KernelError::Internal)?,
            at: self.wall_now(),
            auth: self.auth,
        })
    }

    /// The after-commit failpoint: the change is durable, the response is lost.
    pub(crate) fn committed(&self) -> Result<(), KernelError> {
        self.faults
            .check(AFTER_COMMIT)
            .map_err(|_| KernelError::Internal)
    }

    // ------------------------------------------------------------ policy and sessions

    /// The current policy of `swarm` without touching the cache: the cached parse
    /// when it is of the stored revision, else a fresh one.
    pub(crate) fn policy_now(&self, swarm: &SwarmId) -> Result<Option<Arc<Policy>>, KernelError> {
        let Some(record) = self.store.policy(swarm)? else {
            return Ok(None);
        };
        if let Some((revision, policy)) = self.policies.get(swarm)
            && *revision == record.revision
        {
            return Ok(Some(policy.clone()));
        }
        let wire: PolicyWire =
            self.decoded(swarm, "policy", serde_json::from_slice(&record.policy))?;
        Ok(Some(Arc::new(self.decoded(
            swarm,
            "policy",
            wire.to_core(),
        )?)))
    }

    /// The current policy of `swarm`, parsed once per revision.
    pub(crate) fn policy(&mut self, swarm: &SwarmId) -> Result<Option<Arc<Policy>>, KernelError> {
        let Some(record) = self.store.policy(swarm)? else {
            return Ok(None);
        };
        if let Some((revision, policy)) = self.policies.get(swarm)
            && *revision == record.revision
        {
            return Ok(Some(policy.clone()));
        }
        let Some(policy) = self.committed_policy(swarm)?.map(Arc::new) else {
            return Ok(None);
        };
        self.policies
            .insert(*swarm, (record.revision, policy.clone()));
        Ok(Some(policy))
    }

    /// The committed policy, decoded without the cache.
    pub fn committed_policy(&self, swarm: &SwarmId) -> Result<Option<Policy>, KernelError> {
        let Some(record) = self.store.policy(swarm)? else {
            return Ok(None);
        };
        let wire: PolicyWire =
            self.decoded(swarm, "policy", serde_json::from_slice(&record.policy))?;
        self.decoded(swarm, "policy", wire.to_core()).map(Some)
    }

    /// The current session of `member`, if it is in force ([`SessionRecord::in_force`]):
    /// the member may act and receive through it. `current_session` of the store answers
    /// the other question, which session the member has.
    pub(crate) fn acting_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<SessionRecord>, KernelError> {
        let current = self.store.current_session(swarm, member)?;
        Ok(current.filter(SessionRecord::in_force))
    }

    /// Members with a current session in force; on a `kernel` Swarm only sessions of an
    /// `active` lineage generation count (SPEC §14.3).
    ///
    /// Only policy members and live lineage members are read, one indexed point
    /// read each (P3-10b3): liveness is asked only of members of the effective
    /// membership ([`authorize`](swarm_kernel_core::authz::authorize) resolves a
    /// member before its liveness), so other members' sessions never mattered.
    /// Without a committed policy no member is live; every caller requires a
    /// policy first.
    pub(crate) fn live(&mut self, swarm: &SwarmId) -> Result<Live, KernelError> {
        let Some(members) = self.members(swarm)? else {
            // Unreachable: every caller resolves a committed policy first. Kept
            // deliberately empty (deny by default) if that ever changes.
            debug_assert!(false, "live() reached without a committed policy");
            return Ok(Live::default());
        };
        self.live_among(swarm, &members)
    }

    /// As [`Self::live`], for the `members` that the caller has read.
    pub(crate) fn live_among(
        &self,
        swarm: &SwarmId,
        members: &Members,
    ) -> Result<Live, KernelError> {
        let ids: Vec<MemberId> = members
            .policy
            .members()
            .map(|m| m.id.clone())
            .chain(members.latest.keys().cloned())
            .collect();
        let mut sessions = BTreeMap::new();
        let mut suspended = BTreeSet::new();
        let current = self
            .store
            .current_sessions(swarm, &ids.iter().collect::<Vec<_>>())?;
        for (id, s) in ids.into_iter().zip(current) {
            let Some(s) = s else {
                continue;
            };
            if !members.owns(&s) {
                continue;
            }
            if s.only_suspended() {
                suspended.insert(id);
            } else if s.in_force() {
                let relied = ReliedSession {
                    swarm: *swarm,
                    session_id: s.session_id,
                    epoch: s.epoch,
                };
                sessions.insert(id, relied);
            }
        }
        Ok(Live {
            sessions: Arc::new(sessions),
            suspended: Arc::new(suspended),
            ..Live::default()
        })
    }

    /// The writes that follow in this request require every session the decisions on
    /// `live` relied on, and the one of `actor`, to be current still (Lead #364). When
    /// one is not, the store writes nothing and answers [`StoreError::NotLive`].
    pub(crate) fn rely_on(&mut self, live: &Live, actor: &MemberId) {
        live.is_live(actor);
        self.store.rely_on_sessions(live.relied());
    }

    /// Whether every one of `sessions` is in force at this read. Only to find out which
    /// one a refused write relied on: the write itself asks inside its transaction.
    pub(crate) fn all_in_force(&self, sessions: &[ReliedSession]) -> Result<bool, KernelError> {
        for s in sessions {
            if !self
                .store
                .session_current(&s.swarm, &s.session_id, s.epoch)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The current sessions of `ids`, by member.
    pub(crate) fn current_sessions_of<'a>(
        &self,
        swarm: &SwarmId,
        ids: impl IntoIterator<Item = &'a MemberId>,
    ) -> Result<BTreeMap<MemberId, SessionRecord>, KernelError> {
        let ids: Vec<&MemberId> = ids.into_iter().collect();
        let current = self.store.current_sessions(swarm, &ids)?;
        Ok((ids.into_iter().zip(current))
            .filter_map(|(id, s)| Some((id.clone(), s?)))
            .collect())
    }

    /// [`Self::current_sessions_of`] for what takes power away: a session whose row cannot
    /// be read is passed over, and its Swarm is marked by the read. The caller ends it
    /// through [`swarm_kernel_core::traits::ControlStore::damaged_sessions`].
    pub(crate) fn readable_sessions_of<'a>(
        &self,
        swarm: &SwarmId,
        ids: impl IntoIterator<Item = &'a MemberId>,
    ) -> Result<BTreeMap<MemberId, SessionRecord>, KernelError> {
        let mut out = BTreeMap::new();
        for id in ids {
            match self.store.current_session(swarm, id) {
                Ok(Some(s)) => {
                    out.insert(id.clone(), s);
                }
                Ok(None) | Err(StoreError::Corrupt(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }

    /// A session reference by which a driver acts for a member ([`Self::owned_session`]).
    /// One that is current but not in force is `forbidden` / `not_live`.
    pub(crate) fn attested_session(
        &mut self,
        caller: &Caller,
        swarm: &SwarmId,
        reference: &SessionRef,
    ) -> Result<SessionRecord, KernelError> {
        let session = self.owned_session(caller, swarm, reference)?;
        if session.in_force() {
            Ok(session)
        } else {
            Err(KernelError::Refused(Reason::NotLive))
        }
    }

    /// Resolves a session reference that a driver names (SPEC §7.1): unknown, in
    /// another swarm, bound by another driver, or of a kind the caller's attachment
    /// does not declare (§15.4) → `not_found`; known but not current → `conflict`.
    pub(crate) fn owned_session(
        &mut self,
        caller: &Caller,
        swarm: &SwarmId,
        reference: &SessionRef,
    ) -> Result<SessionRecord, KernelError> {
        let session = self
            .store
            .session(&reference.session_id.0)?
            .filter(|s| {
                s.swarm == *swarm
                    && s.owner
                        .driver()
                        .is_some_and(|d| Some(d) == caller.driver_id())
            })
            .filter(|s| !self.kind_undeclared(caller, swarm, s))
            .ok_or_else(not_found)?;
        let current = self.store.current_session(swarm, &session.member)?;
        let is_current = current.is_some_and(|c| c.session_id == session.session_id);
        if !is_current || session.epoch.get() != reference.epoch.get() {
            return Err(KernelError::Conflict("the session epoch is not current"));
        }
        // A terminated lineage member's epochs are revoked (SPEC §14.3, §14.6): a
        // stale epoch, `conflict`. A member in neither the policy nor the lineage
        // (no generation at all) is `forbidden` / `not_live` (§14.12
        // `lineage_unknown`, Lead ruling #1661). `owns` fails only on `kernel`
        // Swarms; the extra read is one indexed point read.
        if let Some(members) = self.members(swarm)?
            && !members.owns(&session)
        {
            if self.store.latest_lineage(swarm, &session.member)?.is_none() {
                return Err(KernelError::Refused(
                    swarm_kernel_core::error::Reason::NotLive,
                ));
            }
            return Err(KernelError::Conflict("the session epoch is not current"));
        }
        Ok(session)
    }

    // ------------------------------------------------------------ transitions

    /// A compare-and-set write for `event` on `record`, or `None` if the event leaves
    /// the status unchanged. A refused transition is an internal error: the service
    /// only attempts transitions it has checked.
    pub(crate) fn plan(
        &self,
        record: &DeliveryRecord,
        event: DeliveryEvent,
        driver: DriverTraits,
        audit_event: AuditEvent,
    ) -> Result<Option<TransitionWrite>, KernelError> {
        self.plan_beside(record, event, driver, audit_event, false, || {
            self.recipient_domain(record)
        })
    }

    /// [`Self::plan`]. With `past_damage` it goes on when the recipient's session cannot be
    /// read: nothing shows the delivery to be in its domain then, so it is stranded.
    /// `recipient` gives the domain of the recipient's current session.
    pub(crate) fn plan_beside(
        &self,
        record: &DeliveryRecord,
        event: DeliveryEvent,
        driver: DriverTraits,
        audit_event: AuditEvent,
        past_damage: bool,
        recipient: impl FnOnce() -> Result<Option<DedupDomain>, KernelError>,
    ) -> Result<Option<TransitionWrite>, KernelError> {
        let t = transition(record.status, event, driver).map_err(|_| KernelError::Internal)?;
        let mut next = t.next;
        // A retryable refusal, `not_attempted` and an idempotent lapse end the lease
        // by returning the delivery to `queued`; that stays so when the domain check
        // below strands it straight to `uncertain` instead (Lead #224 N1). Only a
        // direct `dispatching` → `uncertain` lapse leaves the lease open.
        let close_lease = t.next.state == DeliveryState::Queued;
        let mut domain = None;
        let mut audit_event = audit_event;
        // SPEC §15.9: every exit from `dispatching` that does not reach a terminal
        // state checks the delivery against its recipient's current session, so a
        // lease still open when the session changed is caught when it ends.
        if record.status.state == DeliveryState::Dispatching
            && next.state != DeliveryState::Dispatching
            && !next.state.is_terminal()
        {
            let (current, unread) = match recipient() {
                Err(KernelError::CorruptStore(_)) if past_damage => (None, true),
                read => (read?, false),
            };
            match check_domain(next, &record.domain, current.as_ref()) {
                DomainCheck::Strand => {
                    next = transition(next, DeliveryEvent::Strand, driver)
                        .map_err(|_| KernelError::Internal)?
                        .next;
                    domain = Some(DeliveryDomain {
                        domain: record.domain.domain.clone(),
                        session: record.domain.session,
                        stranded: true,
                    });
                    audit_event
                        .detail
                        .push_str(" stranded reason owner_changed");
                    if unread {
                        audit_event.detail.push_str(" session unreadable");
                    }
                }
                DomainCheck::Release => domain = Some(DeliveryDomain::default()),
                DomainCheck::Keep => {}
            }
        }
        if next == record.status && domain.is_none() {
            return Ok(None);
        }
        let deadline = self.deadline_after(record, next.state)?;
        Ok(Some(TransitionWrite {
            delivery_id: record.delivery_id,
            expected: record.status,
            expected_lease: record.lease_epoch,
            close_lease,
            also_audit: None,
            next,
            lease: None,
            deadline,
            domain,
            audit: audit_event,
            at: self.wall.now(),
        }))
    }

    /// Plans authorization loss (SPEC §8) for `record`, the one settlement every
    /// caller uses (member termination, the switch commits, the offline downgrade):
    /// `None` when it changes nothing. An `uncertain` delivery waits for evidence and
    /// stays as it is (SPEC §14.9; verifier BUG_REPORT #1463), so it is skipped here
    /// rather than refused by the state machine. `past_damage` is for what only removes
    /// power: the session of the recipient need not be readable (SPEC §15.11).
    pub(crate) fn plan_loss(
        &self,
        record: &DeliveryRecord,
        reason: LossReason,
        audit_event: AuditEvent,
        past_damage: bool,
    ) -> Result<Option<TransitionWrite>, KernelError> {
        if record.status.state == DeliveryState::Uncertain {
            return Ok(None);
        }
        let event = DeliveryEvent::AuthorizationLoss { reason };
        self.plan_beside(
            record,
            event,
            holder_traits(record),
            audit_event,
            past_damage,
            || self.recipient_domain(record),
        )
    }

    /// `message.state` for a delivery whose stored record is now `delivery`, sent to
    /// the swarm's operators and the driver that attested the sender, if one did.
    pub(crate) fn state_event(&self, delivery: &DeliveryRecord) -> Result<Event, KernelError> {
        let message = self
            .store
            .message(&delivery.message_id)?
            .ok_or_else(|| self.missing("message"))?;
        let content = StoredContent::decode(&message.content);
        let content = self.decoded(&delivery.message_id.swarm, "message", content)?;
        Ok(Event::MessageState {
            swarm: delivery.message_id.swarm,
            driver: match self.decoded(
                &delivery.message_id.swarm,
                "message",
                content.sender_auth(),
            )? {
                SenderAuth::Driver(d) => Some(d),
                SenderAuth::Session(_) => None,
            },
            params: state_params(delivery.message_id, delivery)?,
        })
    }

    /// Events for writes that just committed: `message.state` for each, and a pending
    /// `delivery.available` when a delivery became `queued`.
    pub(crate) fn committed_events(&mut self, writes: &[TransitionWrite]) -> Vec<Event> {
        let mut events = Vec::with_capacity(writes.len());
        for w in writes {
            match self.committed_event(w) {
                Ok(event) => events.push(event),
                Err(e) => self.not_sent(&w.delivery_id, &e),
            }
        }
        events
    }

    /// The event of one committed write, and the timers that follow it. The wake-up of
    /// the recipient's driver does not depend on the event: either can fail alone.
    fn committed_event(&mut self, w: &TransitionWrite) -> Result<Event, KernelError> {
        let queued = w.next.state == DeliveryState::Queued;
        let record = self
            .store
            .delivery(&w.delivery_id)
            .map_err(KernelError::from)
            .and_then(|r| r.ok_or_else(|| self.missing("delivery")));
        let record = match record {
            Ok(record) => record,
            Err(e) => {
                if queued {
                    self.missed(Wake::Delivery(w.delivery_id), &e);
                }
                return Err(e);
            }
        };
        if record.status.state != DeliveryState::Dispatching {
            self.leases.remove(&w.delivery_id);
        }
        if record.status.state == DeliveryState::Queued {
            self.became_queued(&record.message_id.swarm, &record.recipient);
        } else if w.expected.state == DeliveryState::Queued
            && w.next.state == DeliveryState::Uncertain
        {
            // An answer may have left it out until this change settled it.
            self.hint_inbox(&record.message_id.swarm, &record.recipient);
        }
        if w.expected.state == DeliveryState::Queued
            && !matches!(
                record.status.state,
                DeliveryState::Queued | DeliveryState::Dispatching
            )
        {
            // The next message of the pair waited for this one (SPEC §7.1). The next timer
            // pass looks once for all that ended, whether one waits.
            self.missed_wakes.insert(Wake::Member(
                record.message_id.swarm,
                record.recipient.clone(),
            ));
        }
        self.state_event(&record)
    }

    /// A write committed but its `message.state` could not be built (EVENTS-AUDIT):
    /// the request keeps its result, because the change is in the ledger and readers
    /// see it on their next `message.get`, `message.list` or `swarm.status`; the
    /// operator's log says which event was not sent.
    pub(crate) fn not_sent(&mut self, delivery: &DeliveryId, e: &KernelError) {
        self.notes.push(format!(
            "message.state of {delivery} not sent ({}); the ledger has the change",
            e.code()
        ));
    }

    // ------------------------------------------------------------ delivery.available

    /// `member` has a newly `queued` delivery: `inbox.available` becomes pending, whatever
    /// holds back a push (SPEC §15.9, §14.15), and `delivery.available` for its driver.
    pub(crate) fn became_queued(&mut self, swarm: &SwarmId, member: &MemberId) {
        self.hint_inbox(swarm, member);
        self.wake_member(swarm, member);
    }

    /// Marks `inbox.available` for `member`: `message.inbox` lists something it did not
    /// list before (SPEC §15.9 "Events").
    pub(crate) fn hint_inbox(&mut self, swarm: &SwarmId, member: &MemberId) {
        self.inbox_available
            .entry((*swarm, member.clone()))
            .or_default()
            .1 = true;
    }

    /// Marks `delivery.available` for the driver of `delivery`'s recipient.
    pub(crate) fn wake_recipient(&mut self, delivery: &DeliveryRecord) {
        self.wake_member(&delivery.message_id.swarm, &delivery.recipient);
    }

    /// Marks `delivery.available` for the driver of `member`, which has a delivery
    /// waiting. Called after the commit that made it wait, so a failed read never
    /// becomes the caller's error: the next ticks try the wake-up again.
    pub(crate) fn wake_member(&mut self, swarm: &SwarmId, member: &MemberId) {
        if let Err(e) = self.mark_member(swarm, member) {
            self.missed(Wake::Member(*swarm, member.clone()), &e);
        }
    }

    /// As [`Self::wake_member`], when it is not known that a delivery waits.
    pub(crate) fn wake_if_waiting(&mut self, swarm: &SwarmId, member: &MemberId) {
        self.wake_waiting(swarm, [member.clone()].into());
    }

    /// [`Self::wake_if_waiting`] for `members`. This reads all that waits in the Swarm, once for
    /// all of them. A timer pass, in which many members come one after the other, therefore
    /// collects them and wakes them together.
    pub(crate) fn wake_waiting(&mut self, swarm: &SwarmId, members: BTreeSet<MemberId>) {
        let these = members.into_iter().map(|m| Wake::Member(*swarm, m));
        if self.in_pass {
            self.missed_wakes.extend(these);
        } else {
            self.wake(Some(swarm), these.collect());
        }
    }

    /// A wake-up did not complete because a read failed with `e`. It is kept for the
    /// next tick, except when the stored row is damaged: that read fails on every
    /// tick, so the log says it once and the Driver's own polling remains.
    fn missed(&mut self, wake: Wake, e: &KernelError) {
        if matches!(e, KernelError::CorruptStore(_)) {
            self.notes
                .push(format!("no delivery.available for {wake} ({})", e.code()));
        } else {
            self.missed_wakes.insert(wake);
        }
    }

    /// The missed wake-ups in portions, each of one Swarm or of deliveries.
    pub(crate) fn wakes_missed(&self) -> Vec<BTreeSet<Wake>> {
        let mut of: BTreeMap<Option<SwarmId>, Vec<BTreeSet<Wake>>> = BTreeMap::new();
        for wake in &self.missed_wakes {
            let portions = of.entry(wake.of()).or_default();
            match portions.last_mut() {
                Some(last) if last.len() < WAKES_AT_ONCE => {
                    last.insert(wake.clone());
                }
                _ => portions.push([wake.clone()].into()),
            }
        }
        of.into_values().flatten().collect()
    }

    /// Tries a portion of [`Self::wakes_missed`] again. One that still has a delivery waiting is
    /// marked; one whose read fails again stays ([`Self::missed`]).
    pub(crate) fn retry_wakes(&mut self, these: BTreeSet<Wake>) {
        self.missed_wakes.retain(|w| !these.contains(w));
        let of = these.first().and_then(Wake::of);
        self.wake(of.as_ref(), these);
    }

    /// All of `these` are of the Swarm `of`, or of deliveries without one. The Swarm is read once,
    /// however many of its members are named.
    fn wake(&mut self, of: Option<&SwarmId>, these: BTreeSet<Wake>) {
        let waiting = of.map(|swarm| {
            let queued = self.store.deliveries_open(swarm, &[DeliveryState::Queued]);
            queued.map(|q| q.into_iter().map(|d| d.recipient).collect::<BTreeSet<_>>())
        });
        for wake in these {
            let woken = match (&wake, &waiting) {
                (Wake::Delivery(id), _) => match self.store.delivery(id) {
                    Ok(Some(d)) if d.status.state == DeliveryState::Queued => {
                        self.became_queued(&d.message_id.swarm, &d.recipient);
                        Ok(())
                    }
                    Ok(_) => Ok(()),
                    Err(e) => Err(e.into()),
                },
                (Wake::Member(swarm, member), Some(Ok(waiting))) if waiting.contains(member) => {
                    self.mark_member(swarm, member)
                }
                (Wake::Member(..), Some(Err(e))) => Err(e.clone().into()),
                (Wake::Member(..), _) => Ok(()),
            };
            if let Err(e) = woken {
                self.missed(wake, &e);
            }
        }
    }

    /// Marks `delivery.available` pending for the driver of `member`'s session. Not
    /// for a member that cannot get a message now (SPEC §14.15). Nothing is marked
    /// when it fails.
    fn mark_member(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), KernelError> {
        if self.is_damaged(swarm) {
            return Ok(());
        }
        if self.is_blocked(swarm, member)? {
            return Ok(());
        }
        if let Some(driver) = self
            .acting_session(swarm, member)?
            .and_then(|s| s.owner.driver())
        {
            self.mark_available_for(driver, swarm);
        }
        Ok(())
    }

    /// Marks `delivery.available` pending for `driver` because of work in `swarm`.
    pub(crate) fn mark_available_for(&mut self, driver: DriverId, swarm: &SwarmId) {
        let entry = self.available.entry(driver).or_default();
        entry.pending.insert(*swarm);
    }

    /// Pending `delivery.available` events whose driver was not sent one in the last
    /// `available_interval_ms` (at most one per driver per interval, SPEC §7.1).
    pub(crate) fn flush_available(&mut self) -> Vec<Event> {
        let now = self.mono();
        let interval = self.config.available_interval_ms;
        let mut events = Vec::new();
        for (driver, a) in &mut self.available {
            // Nothing is sent for the work of a damaged Swarm (SPEC §15.11).
            a.pending.retain(|s| !self.damaged.contains(s));
            let due = a.last.is_none_or(|l| now.0 >= l.0.saturating_add(interval));
            if !a.pending.is_empty() && due {
                a.pending.clear();
                a.last = Some(now);
                events.push(Event::DeliveryAvailable { driver: *driver });
            }
        }
        // Hints of a Swarm come after the events of what a closed connection left there.
        let open: BTreeSet<SwarmId> = self.unsettled.open().collect();
        // Of a damaged Swarm, `keep_served` drops them.
        for ((swarm, member), (last, pending)) in &mut self.inbox_available {
            let now_due = *pending && !open.contains(swarm);
            if now_due && last.is_none_or(|l| now.0 >= l.0.saturating_add(interval)) {
                *pending = false;
                *last = Some(now);
                events.push(Event::InboxAvailable {
                    swarm: *swarm,
                    member: member.clone(),
                });
            }
        }
        self.inbox_available.retain(|_, (last, pending)| {
            *pending || last.is_some_and(|l| now.0 < l.0.saturating_add(interval))
        });
        events.extend(self.flush_lifecycle(now, &open));
        events
    }

    /// The due `lifecycle.available` events. They go to the Swarm's attached connections
    /// only; with no attachment the hint is dropped (an attach leases from the store). A
    /// connection without the `ext.paseo` echo gets one only for work that it can lease
    /// (SPEC §15.12).
    fn flush_lifecycle(&mut self, now: MonoMs, open: &BTreeSet<SwarmId>) -> Vec<Event> {
        let interval = self.config.available_interval_ms;
        let mut events = Vec::new();
        for ((swarm, _), (_, pending)) in &mut self.lifecycle_available {
            *pending &= !self.damaged.contains(swarm);
        }
        let due: Vec<(SwarmId, bool)> = self
            .lifecycle_available
            .iter()
            .filter(|((swarm, _), (last, pending))| {
                *pending
                    && !open.contains(swarm)
                    && last.is_none_or(|l| now.0 >= l.0.saturating_add(interval))
            })
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            let (swarm, extension) = key;
            let to: Vec<(DriverId, ConnectionId)> = self
                .attachments
                .by_swarm
                .get(&swarm)
                .into_iter()
                .flatten()
                .filter(|(_, a)| a.extension == extension)
                .map(|(d, a)| (*d, a.connection))
                .collect();
            let mut sent = false;
            let mut unread = false;
            for (driver, connection) in to {
                let tell = extension
                    || self.has_kernel_work(&driver, &swarm).unwrap_or_else(|_| {
                        unread = true;
                        false
                    });
                if tell {
                    events.push(Event::LifecycleAvailable { connection });
                    sent = true;
                }
            }
            if let Some((last, pending)) = self.lifecycle_available.get_mut(&key) {
                // What could not be read is tried again, but nobody is told twice.
                *pending = unread && !sent;
                if sent {
                    *last = Some(now);
                }
            }
        }
        self.contain_damage();
        events
    }

    // ------------------------------------------------------------ timers

    /// The Swarms that this pass looks at one by one: those with work, those where something was
    /// written that can have ended a member, and some of the others. When nobody can say which
    /// have work, all of them.
    pub(crate) fn in_turn(&mut self, mono: MonoMs) -> BTreeSet<SwarmId> {
        // First: what somebody commits after it is in the answer to the next pass.
        let written = self.store.take_written();
        self.turns.note(written);
        let Ok(all) = self.store.swarms() else {
            return BTreeSet::new();
        };
        let all: BTreeSet<SwarmId> = all.into_iter().map(|s| s.swarm_id).collect();
        self.turns.only(&all);
        let sound: BTreeSet<SwarmId> = (all.into_iter()).filter(|s| !self.is_damaged(s)).collect();
        // So few have their turn in every pass, with work or without.
        if sound.len() <= AT_LEAST {
            return sound;
        }
        match self.store.swarms_with_work() {
            Ok(with_work) => self.turns.take(&sound, &with_work, mono),
            Err(_) => sound,
        }
    }

    /// A retention pass when a period is configured and the last pass is at least
    /// `retention_interval_ms` old (SPEC §8). A failed pass is retried next tick.
    pub(crate) fn retention(&mut self, now: WallMs, mono: MonoMs) {
        let Some(period) = self.config.retention_ms else {
            return;
        };
        let due = self
            .last_prune
            .is_none_or(|last| mono.0 >= last.0.saturating_add(self.config.retention_interval_ms));
        if !due {
            return;
        }
        let terminal_before = WallMs(now.0.saturating_sub(period));
        let admitted_before = WallMs(now.0.saturating_sub(self.config.idempotency_window_ms));
        let max = self.config.retention_batch;
        match self.store.prune(terminal_before, admitted_before, max, now) {
            // A full batch leaves more to prune: the next tick runs another pass.
            Ok(report) if report.messages >= max => self.last_prune = None,
            Ok(_) => self.last_prune = Some(mono),
            Err(_) => {}
        }
        self.contain_damage();
    }

    /// The lapse rule for a lease that ended without a report, if the delivery is
    /// still `dispatching` under that lease.
    pub(crate) fn lapse(
        &self,
        id: &DeliveryId,
        epoch: u64,
    ) -> Result<Option<TransitionWrite>, KernelError> {
        let Some(d) = self.store.delivery(id)? else {
            return Ok(None);
        };
        if d.status.state != DeliveryState::Dispatching || d.lease_epoch != epoch {
            return Ok(None);
        }
        // Nothing is settled in a Swarm that is not served. Once it is served again, its
        // lease is revoked.
        if self.is_damaged(&d.message_id.swarm) {
            return Ok(None);
        }
        let driver = DriverTraits {
            idempotent_deliver: d.lease_holder.is_some_and(|h| h.idempotent_deliver),
        };
        self.plan(
            &d,
            DeliveryEvent::LeaseLapsed,
            driver,
            audit("delivery.lapsed", d.delivery_id.to_string()),
        )
    }

    /// Statuses of deliveries for tests and diagnostics.
    pub fn delivery_status(&self, id: &DeliveryId) -> Result<Option<DeliveryStatus>, KernelError> {
        Ok(self.store.delivery(id)?.map(|d| d.status))
    }

    /// How this request was authorized, at the end of an audit detail (SPEC §12.4).
    pub(crate) fn authorized(&self) -> String {
        Auth::note(self.auth.as_ref())
    }

    /// `PrincipalRef` of the caller, for audit details.
    pub(crate) fn who(caller: &Caller) -> String {
        caller.principal.to_string()
    }
}
