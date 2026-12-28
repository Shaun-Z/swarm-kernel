//! `driver.lease`, `driver.report`, `driver.reconcile`, `driver.occupancy` and
//! `delivery.resolve` (SPEC §7.1, §8).

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authz::{Action, authorize};
use swarm_kernel_core::availability::AvailabilityRecord;
use swarm_kernel_core::binding::{
    DeliveryDomain, LeaseSession, may_give_delivery_evidence, may_lease_delivery, may_requeue,
};
use swarm_kernel_core::deadline::passed;
use swarm_kernel_core::delivery::{
    DeliveryEvent, DeliveryState, DeliveryStatus, DriverTraits, ReportContext, ReportGate,
    gate_report, transition,
};
use swarm_kernel_core::error::{ErrorCode, KernelError, Reason};
use swarm_kernel_core::fifo::{FifoEntry, eligible};
use swarm_kernel_core::ids::{
    BindingKind, IntentId, LeaseEpoch, MemberId, PoolId, SessionId, SwarmId,
};
use swarm_kernel_core::traits::{
    DeliveryRecord, MonoMs, ReliedSession, SessionRecord, TransitionWrite,
};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Positive, Str, Uint53};
use swarm_kernel_proto::wire::{
    DeliveryResolveParams, DriverBinding, DriverLeaseParams, DriverLeaseResult,
    DriverOccupancyParams, DriverReconcileParams, DriverReconcileResult, DriverReportParams, Empty,
    Lease, LeaseRecipient, Outcome as ReportOutcome, ResolveAction, ResolvedDelivery,
    SessionOccupancy, SessionRef,
};

use super::Outcome;
use super::domain::session_domain;
use super::intents::session_kind;
use super::lifecycle::{check, refused};
use super::page::{ENVELOPE, encoded_len};
use crate::approval::Facts;
use crate::caller::Caller;
use crate::content::{record, told};
use crate::members::Members;
use crate::methods::authority::{DriverAccess, DriverRefusal};
use crate::service::{Live, Occupancy, Service, Store, audit, invalid, not_found, to_object};

fn traits(caller: &Caller) -> DriverTraits {
    DriverTraits {
        idempotent_deliver: caller.idempotent_deliver,
    }
}

/// The capability recorded with the delivery's lease. It governs every later
/// transition of that lease, whatever the driver declares after reconnecting
/// (SPEC §7.1, 4523b0d).
fn leased_traits(d: &DeliveryRecord) -> DriverTraits {
    DriverTraits {
        idempotent_deliver: d.lease_holder.is_some_and(|h| h.idempotent_deliver),
    }
}

fn session_ref(s: &SessionRecord) -> Result<SessionRef, KernelError> {
    Ok(SessionRef {
        session_id: Str(s.session_id),
        epoch: Positive::try_from(s.epoch.get()).map_err(|_| KernelError::Internal)?,
    })
}

/// Bytes reserved for the response envelope around a result's items:
/// `{"id":…,"result":{"leases":[…]}}` or the `message.list` equivalent with its
/// cursor (at most 256 bytes).
pub(crate) const RESPONSE_OVERHEAD: usize = 512;

/// One swarm's lease state during a `driver.lease` call, updated after each selection.
/// The lease view's counts for `swarm.status`.
pub(crate) struct StatusView {
    pub members: Members,
    /// `queued` and `dispatching` deliveries.
    pub pending: Vec<DeliveryRecord>,
    /// Occupied current sessions per pool, as `driver.lease` counts them.
    pub occupied: BTreeMap<PoolId, u64>,
}

struct SwarmView {
    members: Members,
    /// Every current session, including a terminated lineage member's that still
    /// occupies its pool until archived; only owned ones in force are lease targets.
    sessions: Vec<SessionRecord>,
    live: Live,
    /// `queued` and `dispatching` deliveries in local admission order.
    pending: Vec<DeliveryRecord>,
    occupied: BTreeSet<SessionId>,
    /// Sessions the driver last reported `running` or `awaiting_permission`.
    in_run: BTreeSet<SessionId>,
    /// Lease service order per recipient: sender → position (higher is more recent).
    lanes: BTreeMap<MemberId, BTreeMap<MemberId, u64>>,
    /// Indexes into `pending` skipped in this call: they can never fit, are outside a
    /// drain's manifest, or reached their deadline.
    skipped: BTreeSet<usize>,
    /// The records of members that cannot work (SPEC §14.15).
    outages: BTreeMap<MemberId, AvailabilityRecord>,
    /// The kinds the caller's attachment declared, on a `kernel` Swarm (SPEC §15.4);
    /// `None` where no attachment applies.
    declared: Option<Vec<BindingKind>>,
    /// The binding kind of each of `sessions`.
    kinds: BTreeMap<SessionId, BindingKind>,
}

impl SwarmView {
    /// Whether the caller's attachment declares `session`'s binding kind (SPEC
    /// §15.4): a session of an undeclared kind waits as if its owner were detached.
    fn declares(&self, session: &SessionRecord) -> bool {
        let Some(declared) = &self.declared else {
            return true;
        };
        self.kinds
            .get(&session.session_id)
            .is_some_and(|kind| declared.contains(kind))
    }

    /// Eligible FIFO heads (indexes into `pending`) grouped by recipient.
    fn heads(&self) -> BTreeMap<&MemberId, Vec<usize>> {
        let entries: Vec<FifoEntry<usize>> = self
            .pending
            .iter()
            .enumerate()
            .map(|(i, d)| FifoEntry {
                key: i,
                sender: d.sender.clone(),
                recipient: d.recipient.clone(),
                seq: d.message_id.origin_seq,
                state: d.status.state,
            })
            .collect();
        let mut out: BTreeMap<&MemberId, Vec<usize>> = BTreeMap::new();
        for i in eligible(&entries) {
            if let Some(d) = self.pending.get(i) {
                out.entry(&d.recipient).or_default().push(i);
            }
        }
        out
    }

    /// The session that a lease for `member` goes to.
    fn session_of(&self, member: &MemberId) -> Option<&SessionRecord> {
        self.sessions
            .iter()
            .find(|s| s.member == *member && s.in_force() && self.members.owns(s))
    }

    fn pool_of(&self, s: &SessionRecord) -> Option<swarm_kernel_core::ids::PoolId> {
        self.members.pool_of(&s.member).flatten()
    }

    /// A recipient the driver last reported `running` or `awaiting_permission`
    /// needs no extra slot (the harness queues the delivery into its run). Any other
    /// recipient, including an `initializing` one or one occupied only by a
    /// `dispatching` or `handed_off` hold, needs its pool's occupied count, which
    /// counts itself when occupied, below the cap (SPEC §7.1, f5aedfd, §15.6). A
    /// member without a pool, and a pool absent from the caps, is uncapped.
    fn has_slot(&self, session: &SessionRecord) -> bool {
        if self.in_run.contains(&session.session_id) {
            return true;
        }
        let pool = self.pool_of(session);
        let Some(cap) = pool
            .as_ref()
            .and_then(|p| self.members.policy.concurrency().pools.get(p).copied())
        else {
            return true;
        };
        let used = self
            .sessions
            .iter()
            .filter(|s| self.occupied.contains(&s.session_id) && self.pool_of(s) == pool)
            .count();
        u32::try_from(used).is_ok_and(|u| u < cap)
    }

    /// [`sender_allowed`] for this Swarm.
    fn allowed(&self, d: &DeliveryRecord) -> SenderCheck {
        sender_allowed(&self.members, &self.live, d)
    }
}

/// The check before a message is shown to its recipient, at member level: the sender's
/// grants allow the recipient and a generated sender's ancestor chain is active; the
/// sender itself need not have a current session (SPEC §7.1, e2f9a6e, §15.9).
///
/// What a chain that only a suspension breaks says is no answer yet: a human accepts the
/// session or replaces it (SPEC §12.2 "A leaked token"). The same holds for a sender whose own
/// session is only suspended. When another link is lost, that one decides.
pub(super) fn sender_allowed(members: &Members, live: &Live, d: &DeliveryRecord) -> SenderCheck {
    let chain = live.assuming(&d.sender);
    let to = Action::MessageSend { to: &d.recipient };
    if !members.reachable(&d.recipient) {
        return SenderCheck::Lost;
    }
    let effective = members.effective();
    if !live.is_suspended(&d.sender) && authorize(&effective, &chain, &d.sender, to).is_allowed() {
        return SenderCheck::Allowed(chain.relied());
    }
    if authorize(&effective, &chain.once_accepted(), &d.sender, to).is_allowed() {
        return SenderCheck::Waits;
    }
    SenderCheck::Lost
}

/// The answer of [`sender_allowed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SenderCheck {
    /// Allowed, resting on these sessions of the sender's ancestors.
    Allowed(Vec<ReliedSession>),
    /// The message is neither shown nor settled now.
    Waits,
    Lost,
}

/// Occupancy to record per session once the request's transaction has committed.
type OccupancyUpdates = Vec<(SessionId, Occupancy)>;

/// What [`Service::plan_occupancy`] found in the entries of one request.
struct OccupancyPlan {
    updates: OccupancyUpdates,
    /// The entries that are no current session of the caller.
    stale: Vec<SessionRef>,
    /// The members whose current session is reported `idle`.
    idle: BTreeSet<(SwarmId, MemberId)>,
}

/// What a `driver.reconcile` stored, and its answer.
struct Reconciled {
    writes: Vec<TransitionWrite>,
    /// The intents whose lease ends.
    intents: Vec<IntentId>,
    occupancy: OccupancyUpdates,
    result: serde_json::Map<String, serde_json::Value>,
}

/// A delivery chosen for a lease, before the transaction.
struct Grant {
    record: DeliveryRecord,
    session: SessionRecord,
    /// The sessions of the sender's ancestors that allow it.
    relied: Vec<ReliedSession>,
}

/// A chosen delivery as its lease commits it.
struct Planned {
    lease: Lease,
    epoch: LeaseEpoch,
    next: DeliveryStatus,
    record: DeliveryRecord,
    domain: DeliveryDomain,
    relied: Vec<ReliedSession>,
}

/// What an entry of `driver.reconcile` or `driver.occupancy` names, or `None` when the entry is
/// ignored: it is unknown or of another driver, this connection may not act in its Swarm (SPEC
/// §14.2), or the records of its Swarm are damaged (§15.11). These are named one by one. Any
/// other error, such as a read that failed, says nothing about the entry and ends the call:
/// otherwise the driver would take evidence for stored that is not.
pub(crate) fn unless_ignored<T>(found: Result<T, KernelError>) -> Result<Option<T>, KernelError> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(
            KernelError::NotFound
            | KernelError::CorruptStore(_)
            | KernelError::Refused(
                Reason::NotKernelAuthority | Reason::NotAttached | Reason::AttachmentRevoked,
            ),
        ) => Ok(None),
        Err(e) => Err(e),
    }
}

impl<S: Store> Service<S> {
    /// The delivery as the calling driver may see it: it must exist, be in the
    /// caller's scopes and have been leased to the caller; otherwise `not_found`.
    fn leased_to_caller(
        &self,
        caller: &Caller,
        id: &swarm_kernel_core::ids::DeliveryId,
    ) -> Result<DeliveryRecord, KernelError> {
        let d = self.store.delivery(id)?.ok_or_else(not_found)?;
        self.in_scope(caller, &d.message_id.swarm)?;
        match d.lease_holder {
            Some(h) if Some(h.driver) == caller.driver_id() && d.lease_epoch > 0 => Ok(d),
            _ => Err(not_found()),
        }
    }

    // ------------------------------------------------------------ driver.lease

    pub(crate) fn driver_lease(&mut self, caller: &Caller, p: DriverLeaseParams) -> Outcome {
        caller.driver_id().ok_or(KernelError::Forbidden)?;
        let max = usize::from(p.max.unwrap_or(DriverLeaseParams::DEFAULT_MAX));
        if !(1..=usize::from(DriverLeaseParams::MAX)).contains(&max) {
            return Err(invalid("max must be 1-64"));
        }
        let (grants, lost) = self.select_leases(caller, max)?;
        let mono = self.mono();
        let ttl = self.config.lease_ttl_ms;
        // Build each lease as it will be after the commit, and keep the prefix whose
        // encoded result fits in `max_frame` (at least one, SPEC §7.1).
        let mut leases = Vec::with_capacity(grants.len());
        let mut used = RESPONSE_OVERHEAD;
        for g in &grants {
            let (lease, epoch, next) = self.lease_item(caller, &g.record, &g.session)?;
            let size = serde_json::to_vec(&lease)
                .map_err(|_| KernelError::Internal)?
                .len()
                .saturating_add(1);
            if !leases.is_empty() && used.saturating_add(size) > self.config.max_frame {
                break;
            }
            used = used.saturating_add(size);
            // The lease records its deduplication domain (SPEC §15.9).
            let domain = DeliveryDomain {
                domain: Some(
                    self.decoded(&g.session.swarm, "session", session_domain(&g.session))?
                        .ok_or(KernelError::Internal)?,
                ),
                session: Some(LeaseSession {
                    session_id: g.session.session_id,
                    epoch: g.session.epoch.get(),
                }),
                stranded: false,
            };
            leases.push(Planned {
                lease,
                epoch,
                next,
                record: g.record.clone(),
                domain,
                relied: g.relied.clone(),
            });
        }
        // A strand that no change of a session made: the call only finds it, so it commits on
        // its own as the kernel's.
        let (stranded, lost): (Vec<_>, Vec<_>) = lost
            .into_iter()
            .partition(|w| w.audit.kind == "delivery.stranded");
        if !stranded.is_empty() {
            self.as_kernel(|s| s.commit_transitions(&stranded, Vec::new(), None))?;
        }
        // Lost authorization and new leases commit together, before the response.
        let mut left_out: Vec<DeliveryRecord> = Vec::new();
        let (writes, all) = loop {
            let writes = self.lease_writes(caller, &leases)?;
            let all: Vec<TransitionWrite> = lost.iter().chain(writes.iter()).cloned().collect();
            if all.is_empty() {
                break (writes, all);
            }
            let relied = leases.iter().flat_map(|l| l.relied.iter().copied());
            self.store.rely_on_sessions(relied.collect());
            let probes = self.probes_of(leases.iter().map(|l| &l.record))?;
            match self.commit_transitions(&all, probes, None) {
                Ok(()) => break (writes, all),
                // The session of a sender's ancestor ended since the selection, and
                // nothing was written. Its deliveries stay as they are (all of that
                // sender's, so FIFO holds); the next lease settles them. A session
                // never becomes current again, so every round leaves out at least one.
                Err(KernelError::Refused(Reason::NotLive)) => {
                    let before = left_out.len();
                    let mut kept = Vec::with_capacity(leases.len());
                    for l in leases {
                        if self.all_in_force(&l.relied)? {
                            kept.push(l);
                        } else {
                            left_out.push(l.record);
                        }
                    }
                    leases = kept;
                    if left_out.len() == before {
                        return Err(KernelError::Internal);
                    }
                }
                Err(e) => return Err(e),
            }
        };
        // A failed read never costs the leases.
        for d in &left_out {
            self.wake_recipient(d);
        }
        // Timers start with the commit, not with the response: a lease whose response
        // is lost still lapses after its TTL.
        for w in &writes {
            if let Some((epoch, _)) = w.lease {
                self.leases.insert(
                    w.delivery_id,
                    (epoch.get(), MonoMs(mono.0.saturating_add(ttl))),
                );
            }
        }
        self.committed()?;
        let mut events = self.committed_events(&stranded);
        events.extend(self.committed_events(&all));
        let leases: Vec<Lease> = leases.into_iter().map(|l| l.lease).collect();
        Ok((to_object(&DriverLeaseResult { leases })?, events))
    }

    /// The writes that commit `leases`.
    fn lease_writes(
        &self,
        caller: &Caller,
        leases: &[Planned],
    ) -> Result<Vec<TransitionWrite>, KernelError> {
        let mut writes = Vec::with_capacity(leases.len());
        for l in leases {
            let record = &l.record;
            // Each lease records the capability and, for a `kernel` Swarm, the
            // attachment epoch it was issued under (SPEC §14.2).
            let access = self.driver_access(caller, &record.message_id.swarm);
            let attach_epoch = self.attach_epoch_of(caller, &record.message_id.swarm);
            let holder =
                Self::holder_for(caller, access, attach_epoch).ok_or(KernelError::Internal)?;
            writes.push(TransitionWrite {
                close_lease: false,
                also_audit: None,
                delivery_id: record.delivery_id,
                expected: record.status,
                expected_lease: record.lease_epoch,
                next: l.next,
                lease: Some((l.epoch, holder)),
                deadline: None,
                domain: Some(l.domain.clone()),
                at: self.wall_now(),
                audit: audit(
                    "delivery.leased",
                    format!("{} epoch {}", Self::who(caller), l.epoch.get()),
                ),
            });
        }
        Ok(writes)
    }

    /// The lease of `record` to `session` as it will be after the commit, with its new
    /// epoch and status.
    fn lease_item(
        &self,
        caller: &Caller,
        delivery: &DeliveryRecord,
        session: &SessionRecord,
    ) -> Result<(Lease, LeaseEpoch, DeliveryStatus), KernelError> {
        // A stored epoch without a next one was never issued.
        let epoch = LeaseEpoch::new(delivery.lease_epoch.saturating_add(1));
        let epoch = self.decoded(&session.swarm, "delivery", epoch)?;
        let wire_epoch =
            self.decoded(&session.swarm, "delivery", Positive::try_from(epoch.get()))?;
        let next = transition(delivery.status, DeliveryEvent::Lease, traits(caller))
            .map_err(|_| KernelError::Internal)?
            .next;
        let stored = self
            .store
            .message(&delivery.message_id)?
            .ok_or_else(|| self.missing("message"))?;
        let (mut message, _) = self.decoded(&session.swarm, "message", record(&stored))?;
        let told = told(next, stored.delivery.exposed);
        message.delivery.state = told.state;
        message.delivery.outcome_unknown = told.outcome_unknown;
        message.delivery.exposed = told.exposed;
        let binding: DriverBinding = self.decoded(
            &session.swarm,
            "session",
            serde_json::from_slice(&session.binding),
        )?;
        // Only an attached driver is given work (SPEC §14.8).
        let attach_epoch = self
            .attach_epoch_of(caller, &session.swarm)
            .ok_or(KernelError::Internal)?;
        let lease = Lease {
            attach_epoch: super::lifecycle::uint(attach_epoch)?,
            delivery_id: Str(delivery.delivery_id),
            lease_epoch: wire_epoch,
            lease_ttl_ms: Uint53::try_from(self.config.lease_ttl_ms)
                .map_err(|_| KernelError::Internal)?,
            message,
            recipient: LeaseRecipient {
                member_id: Str(session.member.clone()),
                session: session_ref(session)?,
                binding,
            },
        };
        Ok((lease, epoch, next))
    }

    /// The encoded size of a lease item in a `driver.lease` result.
    fn lease_size(
        &self,
        caller: &Caller,
        record: &DeliveryRecord,
        session: &SessionRecord,
    ) -> Result<usize, KernelError> {
        let (lease, ..) = self.lease_item(caller, record, session)?;
        Ok(serde_json::to_vec(&lease)
            .map_err(|_| KernelError::Internal)?
            .len()
            .saturating_add(1))
    }

    /// Selects the deliveries of a lease ([`Self::select_from`]) and the writes for
    /// lost authorization. A Swarm with damaged or missing records leases nothing, and
    /// the selection starts again without it, so the others get what they would get if
    /// nothing waited there. A Swarm drops out at most once.
    fn select_leases(
        &mut self,
        caller: &Caller,
        max: usize,
    ) -> Result<(Vec<Grant>, Vec<TransitionWrite>), KernelError> {
        let mut left_out: BTreeSet<SwarmId> = BTreeSet::new();
        let noted = self.notes.len();
        let selected = loop {
            self.contain_damage();
            let mut grants = Vec::new();
            let mut lost = Vec::new();
            match self.select_from(caller, max, &mut left_out, &mut grants, &mut lost)? {
                None => break (grants, lost),
                Some(swarm) => {
                    left_out.insert(swarm);
                }
            }
        };
        // A round after the first says again what it finds.
        let mut said = BTreeSet::new();
        let mut notes = self.notes.split_off(noted.min(self.notes.len()));
        notes.retain(|n| said.insert(n.clone()));
        self.notes.append(&mut notes);
        self.contain_damage();
        for swarm in left_out {
            if !self.is_damaged(&swarm) {
                self.notes
                    .push(format!("swarm {swarm}: records missing; not leased"));
            }
        }
        Ok(selected)
    }

    /// Selects deliveries one at a time (SPEC §7.1 `driver.lease`, e2f9a6e) until `max`
    /// or nothing is eligible. A recipient's candidate is its round-robin choice: the
    /// eligible FIFO head whose sender was leased to that recipient least recently
    /// (never counts as least recent), ties by local admission order. Among all
    /// recipients' candidates the earliest in local admission order wins; a recipient
    /// blocked by its pool cap is skipped. Everything is re-evaluated after each
    /// selection. Heads whose sender lost authorization are planned to leave `queued`.
    ///
    /// Returns the Swarm of an item whose records are damaged or missing: the selection
    /// then counts for nothing. A Swarm whose view cannot be read joins `left_out`.
    fn select_from(
        &mut self,
        caller: &Caller,
        max: usize,
        left_out: &mut BTreeSet<SwarmId>,
        grants: &mut Vec<Grant>,
        lost: &mut Vec<TransitionWrite>,
    ) -> Result<Option<SwarmId>, KernelError> {
        let mut views = Vec::new();
        for swarm in self.scoped_swarms(caller)? {
            if self.is_damaged(&swarm) || left_out.contains(&swarm) {
                continue;
            }
            // Only Swarms this connection may lease from (SPEC §14.2): a `kernel` Swarm
            // that it is attached to, and nothing from an unreadable record.
            let access = self.driver_access(caller, &swarm);
            if let DriverAccess::Refused(r) = &access {
                if matches!(r, DriverRefusal::Unread(_)) {
                    self.notes.push(format!(
                        "swarm {swarm}: authority record unreadable; not leased"
                    ));
                }
                continue;
            }
            let view = self.swarm_view(swarm);
            let Some(view) = self.contained(view)? else {
                left_out.insert(swarm);
                continue;
            };
            if let Some(mut view) = view {
                if let DriverAccess::Attached(_) = access {
                    let own = caller
                        .driver_id()
                        .and_then(|d| self.attachments.get(&swarm, &d));
                    view.declared = Some(own.map(|a| a.kinds.clone()).unwrap_or_default());
                }
                views.push(view);
            }
        }
        let driver = caller.driver_id();
        // A local service counter above every stored lane position.
        let mut served = views
            .iter()
            .flat_map(|v| v.lanes.values().flat_map(|l| l.values().copied()))
            .max()
            .unwrap_or(0);
        while grants.len() < max {
            // (view index, delivery index) of the best candidate so far.
            let mut best: Option<(usize, usize, u64)> = None;
            let mut denied: Option<(usize, usize)> = None;
            let mut waiting: Option<(usize, usize)> = None;
            'views: for (vi, v) in views.iter().enumerate() {
                for (recipient, heads) in v.heads() {
                    let Some(session) = v.session_of(recipient) else {
                        continue;
                    };
                    if session.owner.driver() != driver
                        || !v.declares(session)
                        || !v.has_slot(session)
                    {
                        continue;
                    }
                    // A member that cannot work, or whose one probe is open, has no
                    // eligible delivery (SPEC §14.15).
                    if v.outages.get(recipient).is_some_and(|r| !r.may_lease()) {
                        continue;
                    }
                    let lane = v.lanes.get(recipient);
                    let Some((di, d)) = heads
                        .iter()
                        .filter(|di| !v.skipped.contains(di))
                        .filter_map(|&di| v.pending.get(di).map(|d| (di, d)))
                        .min_by_key(|(_, d)| {
                            let order = lane.and_then(|l| l.get(&d.sender)).copied();
                            (order.unwrap_or(0), d.admission_order)
                        })
                    else {
                        continue;
                    };
                    match v.allowed(d) {
                        SenderCheck::Allowed(_) => {}
                        SenderCheck::Waits => {
                            waiting = Some((vi, di));
                            break 'views;
                        }
                        SenderCheck::Lost => {
                            denied = Some((vi, di));
                            break 'views;
                        }
                    }
                    if best.is_none_or(|(_, _, order)| d.admission_order < order) {
                        best = Some((vi, di, d.admission_order));
                    }
                }
            }
            if let Some((vi, di)) = waiting {
                let v = views.get_mut(vi).ok_or(KernelError::Internal)?;
                v.skipped.insert(di);
                continue;
            }
            if let Some((vi, di)) = denied {
                let slot = views.get_mut(vi).and_then(|v| v.pending.get_mut(di));
                let d = slot.ok_or(KernelError::Internal)?;
                let holder = DriverTraits {
                    idempotent_deliver: d.lease_holder.is_some_and(|h| h.idempotent_deliver),
                };
                let note = audit("delivery.authorization_lost", d.delivery_id.to_string());
                match self.plan(d, DeliveryEvent::AuthorizationLost, holder, note) {
                    Ok(Some(w)) => {
                        d.status = w.next;
                        lost.push(w);
                    }
                    Ok(None) => return Err(KernelError::Internal),
                    Err(KernelError::CorruptStore(_)) => return Ok(Some(d.message_id.swarm)),
                    Err(e) => return Err(e),
                }
                continue;
            }
            let Some((vi, di, _)) = best else {
                break;
            };
            let v = views.get(vi).ok_or(KernelError::Internal)?;
            let d = v.pending.get(di).ok_or(KernelError::Internal)?.clone();
            let session = v
                .session_of(&d.recipient)
                .ok_or(KernelError::Internal)?
                .clone();
            // A bound delivery is leased only in its own domain (SPEC §15.9). One the
            // session changes did not strand (a record without a domain, from before
            // store version 14) is stranded here, never leased into a guessed one.
            let swarm = d.message_id.swarm;
            let target = match self.decoded(&swarm, "session", session_domain(&session)) {
                Ok(target) => target.ok_or(KernelError::Internal)?,
                Err(_) => return Ok(Some(swarm)),
            };
            if !may_lease_delivery(d.status, &d.domain, &target) {
                let w = match self.strand_write(&d, self.wall_now(), "lease") {
                    Ok(w) => w,
                    Err(KernelError::CorruptStore(_)) => return Ok(Some(swarm)),
                    Err(e) => return Err(e),
                };
                if let Some(v) = views.get_mut(vi) {
                    if let Some(slot) = v.pending.get_mut(di) {
                        slot.status = w.next;
                    }
                    v.skipped.insert(di);
                }
                lost.push(w);
                continue;
            }
            // An item that could never fit (max_frame lowered after its admission) is
            // skipped without counting against `max`. It stays queued in `pending`, so
            // its pair's later messages stay behind it (FIFO, SPEC §7, f416c6e).
            let size = match self.lease_size(caller, &d, &session) {
                Ok(size) => size,
                Err(KernelError::CorruptStore(_)) => return Ok(Some(swarm)),
                Err(e) => return Err(e),
            };
            if size.saturating_add(RESPONSE_OVERHEAD) > self.config.max_frame {
                self.note_oversized(&d, size);
                if let Some(v) = views.get_mut(vi) {
                    v.skipped.insert(di);
                }
                continue;
            }
            let v = views.get_mut(vi).ok_or(KernelError::Internal)?;
            let SenderCheck::Allowed(relied) = v.allowed(&d) else {
                return Err(KernelError::Internal);
            };
            served = served.checked_add(1).ok_or(KernelError::Internal)?;
            v.lanes
                .entry(d.recipient.clone())
                .or_default()
                .insert(d.sender.clone(), served);
            v.occupied.insert(session.session_id);
            if let Some(r) = v.outages.get_mut(&d.recipient) {
                *r = r.with_probe(d.delivery_id);
            }
            if let Some(slot) = v.pending.get_mut(di) {
                slot.status =
                    DeliveryStatus::new(DeliveryState::Dispatching, d.status.outcome_unknown);
            }
            grants.push(Grant {
                record: d,
                session,
                relied,
            });
        }
        Ok(None)
    }

    /// What `swarm.status` reports from the lease view (SPEC §14.11: "computed as
    /// for `driver.lease`"): the members, the `queued` and `dispatching` deliveries,
    /// and the occupied current sessions per pool, exactly as a lease counts
    /// them. `None` without a policy. Bounded like the lease view (P3-10b3).
    pub(crate) fn status_view(
        &mut self,
        swarm: SwarmId,
    ) -> Result<Option<StatusView>, KernelError> {
        let Some(view) = self.swarm_view(swarm)? else {
            return Ok(None);
        };
        let mut occupied: BTreeMap<PoolId, u64> = BTreeMap::new();
        for s in view
            .sessions
            .iter()
            .filter(|s| view.occupied.contains(&s.session_id))
        {
            if let Some(p) = view.pool_of(s) {
                let n = occupied.entry(p).or_default();
                *n = n.saturating_add(1);
            }
        }
        Ok(Some(StatusView {
            members: view.members,
            pending: view.pending,
            occupied,
        }))
    }

    /// The lease-relevant state of one swarm, or `None` without a policy.
    fn swarm_view(&mut self, swarm: SwarmId) -> Result<Option<SwarmView>, KernelError> {
        let Some(mut members) = self.members(&swarm)? else {
            return Ok(None);
        };
        let live = self.live(&swarm)?;
        let open = [DeliveryState::Queued, DeliveryState::Dispatching];
        let pending = self.store.deliveries_open(&swarm, &open)?;
        // The current sessions a lease consults (P3-10b3): the pending recipients'
        // (lease targets, and the `dispatching` holds) and those this Swarm's
        // occupancy reports mark busy (the pool counts). No other current
        // session is a target or occupied, so none other is read.
        let recipients: BTreeSet<MemberId> = pending.iter().map(|d| d.recipient.clone()).collect();
        let mut by_id: BTreeMap<SessionId, SessionRecord> = self
            .current_sessions_of(&swarm, &recipients)?
            .into_values()
            .map(|s| (s.session_id, s))
            .collect();
        let reported: Vec<SessionId> = self
            .occupancy
            .iter()
            .filter(|(id, o)| o.swarm == swarm && o.busy() && !by_id.contains_key(*id))
            .map(|(id, _)| *id)
            .collect();
        for id in reported {
            let current = match self.store.session(&id)? {
                Some(s) => self
                    .store
                    .current_session(&swarm, &s.member)?
                    .filter(|c| c.session_id == id),
                None => None,
            };
            match current {
                Some(c) => {
                    by_id.insert(id, c);
                }
                // Sessions are never rebound under the same ID, so a report for a
                // session that is no longer current can never match again.
                None => {
                    self.occupancy.remove(&id);
                }
            }
        }
        let sessions: Vec<SessionRecord> = by_id.into_values().collect();
        let mut kinds = BTreeMap::new();
        for s in &sessions {
            let kind = self.decoded(&swarm, "session", session_kind(s))?;
            kinds.insert(s.session_id, kind);
        }
        let mut occupied: BTreeSet<SessionId> = sessions
            .iter()
            .filter(|s| {
                self.occupancy
                    .get(&s.session_id)
                    .is_some_and(|o| o.epoch == s.epoch && o.busy())
            })
            .map(|s| s.session_id)
            .collect();
        let in_run: BTreeSet<SessionId> = sessions
            .iter()
            .filter(|s| {
                self.occupancy
                    .get(&s.session_id)
                    .is_some_and(|o| o.epoch == s.epoch && o.in_run())
            })
            .map(|s| s.session_id)
            .collect();
        // A dispatching delivery holds the session its lease was issued for, never a
        // replacement (Lead #224 B1). A lease that names no session holds none: it is never
        // guessed onto the recipient's current one, also not one in the same domain (SPEC
        // §15.9, Lead #275 D2).
        for d in pending
            .iter()
            .filter(|d| d.status.state == DeliveryState::Dispatching)
        {
            let Some(l) = d.domain.session else {
                continue;
            };
            let held = sessions
                .iter()
                .find(|s| s.session_id == l.session_id && s.epoch.get() == l.epoch);
            if let Some(s) = held {
                occupied.insert(s.session_id);
            }
        }
        // A terminated lineage member's occupied session still counts against its
        // pool; `members()` reads live generations only, so its pool comes
        // from one point read of its latest generation (P3-10b3).
        if members.kernel {
            for s in sessions.iter().filter(|s| occupied.contains(&s.session_id)) {
                if members.pool_of(&s.member).is_none()
                    && let Some(m) = self.latest_lineage(&swarm, &s.member)?
                {
                    members.retired.insert(s.member.clone(), m.pool);
                }
            }
        }
        let mut lanes = BTreeMap::new();
        for recipient in pending
            .iter()
            .map(|d| d.recipient.clone())
            .collect::<BTreeSet<_>>()
        {
            let order = self.store.lane_order(&swarm, &recipient)?;
            lanes.insert(recipient, order);
        }
        // A `draining_out` switch leases only its frozen manifest (SPEC §14.9). Items
        // outside it stay in `pending`, skipped, so their pair's later messages stay
        // behind them; admission is closed, so none is expected.
        let mut skipped = BTreeSet::new();
        if let Some(record) = self.store.authority(&swarm)?
            && let Some(frozen) = self.drain_manifest(&record)?
        {
            for (i, d) in pending.iter().enumerate() {
                if !frozen.contains(&d.delivery_id.to_string()) {
                    skipped.insert(i);
                }
            }
        }
        // A delivery whose time is over goes to nobody, also before the timer pass has
        // settled it (SPEC §7.1). Until then it stays at the head of its pair.
        let now = self.wall_now();
        for (i, d) in pending.iter().enumerate() {
            if d.status.state == DeliveryState::Queued && passed(now, d.expires_at) {
                skipped.insert(i);
            }
        }
        let outages = self
            .store
            .availabilities(&swarm)?
            .into_iter()
            .map(|r| (r.member.clone(), r))
            .collect();
        Ok(Some(SwarmView {
            members,
            sessions,
            live,
            pending,
            occupied,
            in_run,
            lanes,
            skipped,
            outages,
            declared: None,
            kinds,
        }))
    }

    // ------------------------------------------------------------ driver.report

    pub(crate) fn driver_report(&mut self, caller: &Caller, p: DriverReportParams) -> Outcome {
        self.once_more(|s| s.report_once(caller, &p))
    }

    fn report_once(&mut self, caller: &Caller, p: &DriverReportParams) -> Outcome {
        let d = self.leased_to_caller(caller, &p.delivery_id.0)?;
        self.lease_gate(caller, &d.message_id.swarm, d.lease_holder, true)?;
        // A stranded delivery past its deadline expires first (SPEC §15.9): the
        // report then meets the terminal rule.
        let d = self.expire_stranded_first(d)?;
        self.driver_report_on(caller, p, d)
    }

    /// `driver.report` on the stored record `d` (SPEC §7.1).
    fn driver_report_on(
        &mut self,
        caller: &Caller,
        p: &DriverReportParams,
        d: DeliveryRecord,
    ) -> Outcome {
        let event = match &p.outcome {
            ReportOutcome::HandedOff {} => DeliveryEvent::ReportHandedOff,
            ReportOutcome::Refused { retryable, .. } => DeliveryEvent::ReportRefused {
                retryable: *retryable,
            },
            ReportOutcome::Uncertain { .. } => DeliveryEvent::ReportUncertain,
        };
        let context = ReportContext {
            status: d.status,
            lease_epoch: d.lease_epoch,
            lease_open: d.lease_open,
        };
        let state = |status: DeliveryStatus| to_object(&told(status, d.exposed));
        match gate_report(context, p.lease_epoch.get(), event) {
            Ok(ReportGate::Repeat) => Ok((state(d.status)?, Vec::new())),
            Ok(ReportGate::Apply) => {
                let note = audit(
                    "driver.report",
                    format!("{} epoch {}", Self::who(caller), d.lease_epoch),
                );
                let Some(mut w) = self.plan(&d, event, leased_traits(&d), note)? else {
                    return Ok((state(d.status)?, Vec::new()));
                };
                says_state(&mut w);
                self.commit_transitions(std::slice::from_ref(&w), Vec::new(), None)?;
                // The report committed: what follows only reads, and a failed read
                // keeps the reply (EVENTS-AUDIT).
                if w.next.state == DeliveryState::HandedOff {
                    self.hold_leased_session(&d);
                }
                self.committed()?;
                let events = self.committed_events(std::slice::from_ref(&w));
                Ok((state(w.next)?, events))
            }
            Err(ErrorCode::Conflict) => {
                // A contradicting report on a terminal delivery is evidence: audit it.
                self.store.write_audit(
                    &d.delivery_id,
                    audit(
                        "driver.report.conflict",
                        format!("{} epoch {}", Self::who(caller), d.lease_epoch),
                    ),
                    self.wall_now(),
                )?;
                Err(KernelError::Conflict(
                    "the delivery is already in another final state",
                ))
            }
            Err(ErrorCode::StaleLease) => Err(KernelError::StaleLease),
            Err(_) => Err(KernelError::Internal),
        }
    }

    /// After a `handed_off` report, or an acknowledgement before the report, the
    /// recipient's session counts as `running` until the driver's next occupancy report
    /// for it, so the slot does not look free before that report (SPEC §7.1, e2f9a6e,
    /// §15.9; the plugin's `reserved` flag). `d` is the delivery before the change. A
    /// failed read costs only the hold: the change is committed.
    ///
    /// Only for the exact session the lease was issued for, while it is still the
    /// member's current session and owned by the lease holder (Lead #224 B1). A late
    /// handoff after a reset, to another owner or to a new epoch of the same owner,
    /// settles the delivery and nothing else: the replacement's occupancy is its own
    /// driver's report.
    pub(super) fn hold_leased_session(&mut self, d: &DeliveryRecord) {
        let (Some(leased), Some(holder)) = (d.domain.session, d.lease_holder) else {
            return;
        };
        let current = match self
            .store
            .current_session(&d.message_id.swarm, &d.recipient)
        {
            Ok(current) => current,
            Err(e) => {
                self.notes.push(format!(
                    "occupancy after the handoff of {} not held ({})",
                    d.delivery_id,
                    KernelError::from(e).code()
                ));
                return;
            }
        };
        if let Some(s) = current.filter(|s| {
            s.session_id == leased.session_id
                && s.epoch.get() == leased.epoch
                && s.owner.driver() == Some(holder.driver)
        }) {
            self.occupancy.insert(
                s.session_id,
                Occupancy {
                    swarm: s.swarm,
                    epoch: s.epoch,
                    state: swarm_kernel_proto::wire::OccupancyState::Running,
                    held: true,
                },
            );
        }
    }

    // ------------------------------------------------------------ driver.reconcile

    /// Records occupancy for current sessions the caller bound; returns the entries
    /// that are not such a session.
    /// Occupancy updates for current sessions the caller bound, and the entries that
    /// are not such a session. Reads only: the caller applies the updates with
    /// [`Self::apply_occupancy`] after its store transaction commits.
    fn plan_occupancy(
        &self,
        caller: &Caller,
        entries: &[SessionOccupancy],
    ) -> Result<OccupancyPlan, KernelError> {
        let mut idle = BTreeSet::new();
        let mut updates = Vec::new();
        let mut stale = Vec::new();
        for e in entries {
            let current = match self.reportable(caller, &e.session) {
                // The session's Swarm is damaged: it is served to nobody.
                Err(KernelError::CorruptStore(_)) => None,
                current => current?,
            };
            match current {
                Some(s) => {
                    if e.state == swarm_kernel_proto::wire::OccupancyState::Idle {
                        idle.insert((s.swarm, s.member.clone()));
                    }
                    updates.push((
                        s.session_id,
                        Occupancy {
                            swarm: s.swarm,
                            epoch: s.epoch,
                            state: e.state,
                            held: false,
                        },
                    ));
                }
                None => stale.push(e.session),
            }
        }
        Ok(OccupancyPlan {
            updates,
            stale,
            idle,
        })
    }

    /// The session `named` of an occupancy entry, when it is a current session the
    /// caller bound in a Swarm it may act in.
    fn reportable(
        &self,
        caller: &Caller,
        named: &SessionRef,
    ) -> Result<Option<SessionRecord>, KernelError> {
        let Some(s) = self.store.session(&named.session_id.0)? else {
            return Ok(None);
        };
        let may_act = s
            .owner
            .driver()
            .is_some_and(|d| Some(d) == caller.driver_id())
            && !self.kind_undeclared(caller, &s.swarm, &s)
            && self.scoped(caller, &s.swarm)?
            && unless_ignored(self.lease_gate(caller, &s.swarm, None, false))?.is_some();
        if !may_act {
            return Ok(None);
        }
        let current = self.store.current_session(&s.swarm, &s.member)?;
        Ok(current.filter(|c| c.session_id == s.session_id && c.epoch.get() == named.epoch.get()))
    }

    /// Drops what a call planned for Swarms whose damage it met on the way.
    fn keep_served_occupancy(&mut self, plan: &mut OccupancyPlan) {
        self.contain_damage();
        plan.updates.retain(|(_, o)| !self.is_damaged(&o.swarm));
        plan.idle.retain(|(swarm, _)| !self.is_damaged(swarm));
    }

    fn apply_occupancy(&mut self, updates: OccupancyUpdates) {
        self.occupancy.extend(updates);
    }

    fn scoped(&self, caller: &Caller, swarm: &SwarmId) -> Result<bool, KernelError> {
        match self.in_scope(caller, swarm) {
            Ok(()) => Ok(true),
            Err(KernelError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// With evidence about intents the store's write lock is held from the first read to the
    /// commit: everything is stored together or nothing is. The answer names each delivery that
    /// the call changed, and the repeat of a call that failed could not name one again.
    pub(crate) fn driver_reconcile(
        &mut self,
        caller: &Caller,
        p: DriverReconcileParams,
    ) -> Outcome {
        if p.intents.as_ref().is_none_or(Vec::is_empty) {
            let done = self.reconcile_once(caller, &p)?;
            return self.reconciled(done);
        }
        let told = self.stranded.len();
        self.store.hold_writes()?;
        let done = self.reconcile_once(caller, &p);
        let kept = self.store.release_writes(done.is_ok());
        if done.is_err() || kept.is_err() {
            // What these deliveries became is not stored.
            self.stranded.truncate(told);
        }
        let done = done?;
        kept?;
        self.reconciled(done)
    }

    /// What follows the commit, never a failed call.
    fn reconciled(&mut self, done: Reconciled) -> Outcome {
        for id in &done.intents {
            self.intent_leases.remove(id);
        }
        self.apply_occupancy(done.occupancy);
        self.committed()?;
        let events = self.committed_events(&done.writes);
        Ok((done.result, events))
    }

    fn reconcile_once(
        &mut self,
        caller: &Caller,
        p: &DriverReconcileParams,
    ) -> Result<Reconciled, KernelError> {
        let mut occupancy = self.plan_occupancy(caller, &p.sessions)?;
        // Apply entries in order on a working copy, so two entries for one delivery
        // compose; all changes then commit in one transaction.
        let mut working: BTreeMap<_, DeliveryRecord> = BTreeMap::new();
        let mut writes: Vec<TransitionWrite> = Vec::new();
        for e in &p.deliveries {
            let id = e.delivery_id.0;
            let d = match working.get(&id) {
                Some(d) => d.clone(),
                None => {
                    let found = self.leased_to_caller(caller, &id).and_then(|d| {
                        self.lease_gate(caller, &d.message_id.swarm, d.lease_holder, false)?;
                        Ok(d)
                    });
                    let Some(d) = unless_ignored(found)? else {
                        continue;
                    };
                    // Expiry first (SPEC §15.9): evidence cannot win after the deadline of a
                    // stranded delivery.
                    let settled = self.expire_stranded_first(d);
                    let Some(d) = self.contained(settled)? else {
                        continue;
                    };
                    d
                }
            };
            // Evidence counts only from the principal of the delivery's domain, from
            // an attachment that declares the domain's kind, for its open lease (SPEC
            // §15.4 "Who may give evidence"). Entries for anything else are ignored.
            let declared = caller
                .driver_id()
                .and_then(|x| self.attachments.get(&d.message_id.swarm, &x))
                .map(|a| a.kinds.clone());
            let from_domain = caller.driver_id().is_some_and(|principal| {
                may_give_delivery_evidence(&d.domain, d.lease_open, &principal, declared.as_deref())
            });
            if !from_domain {
                continue;
            }
            let live_lease = d.lease_epoch == e.lease_epoch.get()
                && d.lease_open
                && matches!(
                    d.status.state,
                    DeliveryState::Dispatching | DeliveryState::Uncertain
                );
            if !live_lease {
                continue;
            }
            let note = audit(
                "driver.reconcile",
                format!("{} epoch {}", Self::who(caller), d.lease_epoch),
            );
            let planned = self.plan(&d, e.evidence.event(), leased_traits(&d), note);
            if let Some(Some(w)) = self.contained(planned)? {
                let mut next = d.clone();
                next.lease_open = !w.close_lease
                    && swarm_kernel_core::delivery::lease_open_after(
                        d.lease_open,
                        d.status.state,
                        w.next.state,
                    );
                next.status = w.next;
                working.insert(id, next);
                match writes.iter_mut().find(|x| x.delivery_id == id) {
                    // A second change to one delivery: keep the first expectation.
                    Some(existing) => {
                        existing.next = w.next;
                        existing.close_lease |= w.close_lease;
                        existing.deadline = w.deadline.or(existing.deadline);
                    }
                    None => writes.push(w),
                }
            }
        }
        // Deliveries first, then sessions: an `idle` in the same call as the evidence
        // of a probe closes it (SPEC §14.15).
        self.keep_served_occupancy(&mut occupancy);
        let mut closed = self.probes_closed_by_idle(&occupancy.idle, &writes)?;
        // Nothing is settled in a Swarm whose damage a later entry met.
        self.keep_served_occupancy(&mut occupancy);
        writes.retain(|w| {
            let swarm = working.get(&w.delivery_id).map(|d| d.message_id.swarm);
            !swarm.is_some_and(|s| self.is_damaged(&s))
        });
        writes.iter_mut().for_each(says_state);
        closed.retain(|w| !self.is_damaged(&w.swarm));
        let resolved = writes.iter().map(|w| {
            let exposed = working.get(&w.delivery_id).is_some_and(|d| d.exposed);
            let told = told(w.next, exposed);
            ResolvedDelivery {
                delivery_id: Str(w.delivery_id),
                state: told.state,
                outcome_unknown: told.outcome_unknown,
                exposed: told.exposed,
            }
        });
        let result = to_object(&DriverReconcileResult {
            resolved: resolved.collect(),
            stale_sessions: std::mem::take(&mut occupancy.stale),
        })?;
        // With both marks an entry can be longer than its evidence was. Nothing repeats this
        // answer, so it has to arrive.
        if encoded_len(&result)?.saturating_add(ENVELOPE) > self.config.max_frame {
            return Err(invalid(
                "the answer would not fit one frame: send fewer deliveries in one call",
            ));
        }
        if !writes.is_empty() || !closed.is_empty() {
            self.commit_transitions(&writes, closed, None)?;
        }
        let intents = match &p.intents {
            Some(intents) => self.reconcile_intents(caller, intents)?,
            None => Vec::new(),
        };
        Ok(Reconciled {
            writes,
            intents,
            occupancy: occupancy.updates,
            result,
        })
    }

    // ------------------------------------------------------------ driver.occupancy

    pub(crate) fn driver_occupancy(
        &mut self,
        caller: &Caller,
        p: DriverOccupancyParams,
    ) -> Outcome {
        // Entries for stale or unknown sessions are ignored (SPEC §7.1).
        // The only store write ends an open probe (SPEC §14.15); the occupancy is
        // applied after it, never for a failed call. Every read that can fail the call
        // comes before the write, so a stored change is never answered with an error.
        let mut occupancy = self.plan_occupancy(caller, &p.sessions)?;
        self.keep_served_occupancy(&mut occupancy);
        let mut closed = self.probes_closed_by_idle(&occupancy.idle, &[])?;
        self.keep_served_occupancy(&mut occupancy);
        closed.retain(|w| !self.is_damaged(&w.swarm));
        // A session that became idle may take queued work: the hint is tagged by
        // the Swarm of each current idle session (stale entries name no Swarm the
        // caller may act in, so they raise none), unless its member cannot work. A
        // member whose probe ends here can get one more.
        let mut idle: BTreeSet<SwarmId> = BTreeSet::new();
        for (swarm, member) in &occupancy.idle {
            let ends = closed
                .iter()
                .any(|w| w.swarm == *swarm && w.member == *member);
            let blocked = self.is_blocked(swarm, member);
            if ends || self.contained(blocked)? == Some(false) {
                idle.insert(*swarm);
            }
        }
        if !closed.is_empty() {
            self.commit_transitions(&[], closed, None)?;
            self.committed()?;
        }
        self.apply_occupancy(occupancy.updates);
        if let Some(driver) = caller.driver_id() {
            for swarm in &idle {
                self.mark_available_for(driver, swarm);
            }
        }
        Ok((to_object(&Empty {})?, Vec::new()))
    }

    // ------------------------------------------------------------ delivery.resolve

    pub(crate) fn delivery_resolve(
        &mut self,
        caller: &Caller,
        p: DeliveryResolveParams,
    ) -> Outcome {
        self.once_more(|s| s.resolve_once(caller, &p))
    }

    /// Refuses with what [`sender_allowed`] finds lost, because the next lease would only end
    /// the delivery again. A sender without a session, or with a suspended one, may still send.
    pub(crate) fn sender_may_still(
        &self,
        d: &DeliveryRecord,
        members: &Members,
    ) -> Result<(), KernelError> {
        let live = self.live_among(&d.message_id.swarm, members)?;
        if sender_allowed(members, &live, d) != SenderCheck::Lost {
            return Ok(());
        }
        if !members.reachable(&d.recipient) {
            return Err(not_found());
        }
        let chain = live.assuming(&d.sender);
        let to = Action::MessageSend { to: &d.recipient };
        check(authorize(
            &members.effective(),
            &chain.once_accepted(),
            &d.sender,
            to,
        ))
    }

    fn resolve_once(&mut self, caller: &Caller, p: &DeliveryResolveParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let key = Self::op_key(caller, Method::DeliveryResolve, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let d = self
            .store
            .delivery(&p.delivery_id.0)?
            .filter(|d| d.message_id.swarm == swarm)
            .ok_or_else(not_found)?;
        self.still_approved(&Facts::of_delivery(&d))?;
        let event = match (p.action, p.accept_duplicate) {
            (ResolveAction::Abandon | ResolveAction::Cancel, Some(_)) => {
                return Err(invalid("accept_duplicate applies only to requeue"));
            }
            (ResolveAction::Abandon, None) => DeliveryEvent::OperatorAbandon,
            (ResolveAction::Cancel, None) => DeliveryEvent::OperatorCancel,
            (ResolveAction::Requeue, accept) => DeliveryEvent::OperatorRequeue {
                accept_duplicate: accept.unwrap_or(false),
            },
        };
        // Expiry first (SPEC §15.9): a stranded delivery past its deadline is
        // `expired`, and the resolve then gets `conflict`.
        let d = self.expire_stranded_first(d)?;
        if p.action == ResolveAction::Cancel {
            // A driver that leased it first has won.
            if d.status.state != DeliveryState::Queued {
                return Err(KernelError::Conflict(
                    "only a waiting delivery can be canceled",
                ));
            }
        } else if d.status.state != DeliveryState::Uncertain {
            return Err(KernelError::Conflict(
                "only an uncertain delivery can be abandoned or queued again",
            ));
        }
        // No cross-domain requeue (SPEC §15.9): only an unstranded delivery whose
        // recipient's current session is in its domain, `accept_duplicate` or not.
        if p.action == ResolveAction::Requeue {
            let current = self.recipient_domain(&d)?;
            if !may_requeue(&d.domain, current.as_ref()) {
                return Err(refused(Reason::OwnerChanged));
            }
            // Not for a sender that the next lease would refuse (SPEC §8).
            let members = self.members(&swarm)?.ok_or_else(not_found)?;
            self.sender_may_still(&d, &members)?;
        }
        let last = DriverTraits {
            idempotent_deliver: d.lease_holder.is_some_and(|h| h.idempotent_deliver),
        };
        let next = transition(d.status, event, last).map_err(|_| {
            KernelError::Conflict("requeue without idempotent_deliver needs accept_duplicate")
        })?;
        let w = TransitionWrite {
            close_lease: false,
            also_audit: None,
            delivery_id: d.delivery_id,
            expected: d.status,
            expected_lease: d.lease_epoch,
            next: next.next,
            lease: None,
            deadline: self.deadline_after(&d, next.next.state)?,
            domain: None,
            at: self.wall_now(),
            audit: audit(
                "delivery.resolved",
                format!("{} {:?}{}", Self::who(caller), p.action, self.authorized()),
            ),
        };
        let result = to_object(&told(w.next, d.exposed))?;
        let op = self.operation(key, digest, &result)?;
        self.commit_transitions(std::slice::from_ref(&w), Vec::new(), Some(op))?;
        self.committed()?;
        let events = self.committed_events(std::slice::from_ref(&w));
        Ok((result, events))
    }
}

/// Adds to the event of a driver's evidence what the delivery is now, before what stranded it. A
/// start knows an older row by it, also one that was `uncertain` before (SPEC §15.11).
fn says_state(w: &mut TransitionWrite) {
    let detail = &mut w.audit.detail;
    let at = detail.find(" stranded ").unwrap_or(detail.len());
    detail.insert_str(at, &format!(" state {}", w.next.state.as_str()));
}
