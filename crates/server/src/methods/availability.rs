//! Member availability (SPEC §14.15): `driver.availability`, `member.release`, the
//! end of a wait, and
//! the changes other transactions cause (a new session, a termination, a removal, a
//! Driver without the capability, the end of kernel authority).
//!
//! The service decides every change and hands it to the store as a compare-and-set,
//! in the transaction of its cause, so no cause commits without it.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::availability::{
    AvailabilityRecord, AvailabilityState, AvailabilityWrite, AvailableCause, Deadline,
    DeadlineWrite, OutageReport, OutageState, ProbingCause, ReportRef,
};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{DeliveryId, DriverId, MemberId, SwarmId};
use swarm_kernel_core::traits::{
    AuditEvent, DeliveryRecord, OperationRecord, QueueLimits, StoreError, TransitionWrite, WallMs,
};
use swarm_kernel_proto::availability::{
    DriverAvailabilityParams, DriverAvailabilityResult, MemberReleaseParams, MemberReleaseResult,
    RecipientAvailability, ReportedState,
};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Str, Uint53};

use super::Outcome;
use crate::caller::Caller;
use crate::rate::CheckRate;
use crate::service::{Service, Store, Together, audit, invalid, not_found, to_object};

fn result(state: AvailabilityState, duplicate: bool) -> Outcome {
    let result = to_object(&DriverAvailabilityResult {
        state: Str(state),
        duplicate,
    })?;
    Ok((result, Vec::new()))
}

/// The states in which the delivery of a probe ends it without an `idle` session.
const fn ends_probe(state: DeliveryState) -> bool {
    matches!(state, DeliveryState::Queued | DeliveryState::Failed)
}

/// What `message.send` tells `caller` about a recipient with the record `r`.
pub(super) fn recipient_availability(
    caller: &Caller,
    r: Option<&AvailabilityRecord>,
    now: WallMs,
) -> Result<Option<RecipientAvailability>, KernelError> {
    let Some(r) = r.filter(|_| caller.availability) else {
        return Ok(None);
    };
    let left = r.wait_left(now).map(Uint53::try_from);
    Ok(Some(RecipientAvailability {
        state: Str(r.state),
        retry_after_ms: left.transpose().map_err(|_| KernelError::Internal)?,
    }))
}

fn probing_event(r: &AvailabilityRecord, cause: ProbingCause) -> AuditEvent {
    audit(
        "member.probing",
        format!("member {} epoch {} cause {cause}", r.member, r.epoch),
    )
}

/// The change of `previous` to `next`, which is `probing` for `cause`. It moves no
/// deadline.
fn to_probing(
    previous: AvailabilityRecord,
    next: AvailabilityRecord,
    cause: ProbingCause,
    at: WallMs,
) -> AvailabilityWrite {
    AvailabilityWrite {
        swarm: next.swarm,
        member: next.member.clone(),
        audit: vec![probing_event(&next, cause)],
        expected: Some(previous),
        next: Some(next),
        deadlines: Vec::new(),
        at,
    }
}

/// `record` with no probe open: the next lease may give one more.
fn probe_closed(record: AvailabilityRecord, at: WallMs) -> AvailabilityWrite {
    let next = record.probing();
    AvailabilityWrite {
        swarm: next.swarm,
        member: next.member.clone(),
        expected: Some(record),
        next: Some(next),
        deadlines: Vec::new(),
        audit: Vec::new(),
        at,
    }
}

impl<S: Store> Service<S> {
    // ------------------------------------------------------------ driver.availability

    /// SPEC §14.15. Order: scope, authority and attachment (the gate), capability,
    /// session, repeat, budget.
    pub(crate) fn driver_availability(
        &mut self,
        caller: &Caller,
        p: DriverAvailabilityParams,
    ) -> Outcome {
        self.once_more(|s| s.availability_once(caller, &p))
    }

    fn availability_once(&mut self, caller: &Caller, p: &DriverAvailabilityParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let record = self.kernel_record(&swarm)?;
        self.check_attached(caller, &record)?;
        if !caller.availability {
            return Err(KernelError::Forbidden);
        }
        let session = self.owned_session(caller, &swarm, &p.session)?;
        let previous = self.store.availability(&swarm, &session.member)?;
        let digest = Self::params_digest(p)?;
        if let Some(r) = &previous
            && let Some(last) = &r.report
            && last.id == p.report_id.0
        {
            return if last.digest == digest {
                result(r.state.into(), true)
            } else {
                Err(KernelError::Refused(Reason::OperationConflict))
            };
        }
        let now = self.now();
        match p.state {
            ReportedState::Available => {
                // Nothing to end: no write and no audit event.
                if let Some(r) = previous {
                    let write = self.ended(r, AvailableCause::Turn)?;
                    self.store.write_availability(write.clone())?;
                    self.committed()?;
                    self.mark_leasable(&[write]);
                }
                result(AvailabilityState::Available, false)
            }
            ReportedState::Unavailable => {
                let reason = p.reason.ok_or_else(|| invalid("reason is required"))?.0;
                let retry_after_ms = p.retry_after_ms.map(Uint53::get);
                let mono = self.mono();
                let key = (swarm, session.member.clone());
                self.report_budget
                    .check(CheckRate::AVAILABILITY, &key, mono)
                    .map_err(|wait| KernelError::Busy {
                        retry_after_ms: wait.max(1),
                    })?;
                let next = AvailabilityRecord::reported(
                    swarm,
                    session.member.clone(),
                    previous.as_ref(),
                    OutageReport {
                        epoch: session.epoch.get(),
                        report: ReportRef {
                            id: p.report_id.0.clone(),
                            digest,
                        },
                        reason,
                        retry_after_ms,
                        at: now,
                    },
                );
                let queued =
                    self.deliveries_to(&swarm, &session.member, &[DeliveryState::Queued])?;
                let held = queued.len();
                let mut deadlines = Vec::new();
                for d in queued {
                    if let Some(next) = self.hold(&d)? {
                        deadlines.push(DeadlineWrite {
                            delivery: d.delivery_id,
                            expected: d.deadline(),
                            next,
                        });
                    }
                }
                let mut events = vec![audit(
                    "member.unavailable",
                    format!(
                        "member {} epoch {} reason {reason} retry_after_ms {} held {held}",
                        next.member,
                        next.epoch,
                        retry_after_ms.map_or_else(|| "-".to_owned(), |ms| ms.to_string()),
                    ),
                )];
                let state = next.state;
                if state == OutageState::Probing {
                    events.push(probing_event(&next, ProbingCause::Time));
                }
                let write = AvailabilityWrite {
                    swarm,
                    member: session.member,
                    expected: previous,
                    next: Some(next),
                    deadlines,
                    audit: events,
                    at: now,
                };
                self.store.write_availability(write.clone())?;
                // Only a stored change costs a call. It does so also when the answer
                // is lost after the commit: the retry is then a repeat.
                let _ = self.report_budget.take(CheckRate::AVAILABILITY, key, mono);
                self.committed()?;
                self.mark_leasable(&[write]);
                result(state.into(), false)
            }
        }
    }

    // ------------------------------------------------------------ member.release

    /// SPEC §14.15. Order: scope, capability, repeat, authority, member.
    pub(crate) fn member_release(&mut self, caller: &Caller, p: MemberReleaseParams) -> Outcome {
        self.once_more(|s| s.release_once(caller, &p))
    }

    fn release_once(&mut self, caller: &Caller, p: &MemberReleaseParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        if !caller.availability {
            return Err(KernelError::Forbidden);
        }
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::MemberRelease, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        self.kernel_record(&swarm)?;
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        if !self.known_member(&swarm, &members, &p.member_id.0)? {
            return Err(not_found());
        }
        let record = self.store.availability(&swarm, &p.member_id.0)?;
        let write = record
            .filter(|r| r.state == OutageState::Unavailable)
            .map(|r| {
                let next = r.probing();
                let mut write = to_probing(r, next, ProbingCause::Operator, self.wall_now());
                for event in &mut write.audit {
                    event.detail.push_str(&format!(" by {operator}"));
                }
                write
            });
        let result = to_object(&MemberReleaseResult {
            released: write.is_some(),
        })?;
        let op = self.operation(key, digest, &result)?;
        self.commit_transitions(&[], write.into_iter().collect(), Some(op))?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    /// The deliveries to `member` in `states`, in admission order.
    pub(crate) fn deliveries_to(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, KernelError> {
        let mut found = self.store.deliveries_open(swarm, states)?;
        found.retain(|d| d.recipient == *member);
        Ok(found)
    }

    // ------------------------------------------------------------ deadlines

    /// The deadline of `d` while its recipient cannot work; `None` when nothing
    /// changes.
    fn hold(&self, d: &DeliveryRecord) -> Result<Option<Deadline>, KernelError> {
        if d.deadline().is_held() {
            return Ok(None);
        }
        let admitted_at = self
            .store
            .admitted_at(&d.message_id)?
            .ok_or_else(|| self.missing("message"))?;
        Ok(d.deadline().held(admitted_at, self.wall_now()))
    }

    /// The new deadline of `d` when it moves to `next`: it is held when it returns to
    /// the queue of a member that cannot work.
    pub(crate) fn deadline_after(
        &self,
        d: &DeliveryRecord,
        next: DeliveryState,
    ) -> Result<Option<Deadline>, KernelError> {
        if next != DeliveryState::Queued
            || d.status.state == DeliveryState::Queued
            || self
                .store
                .availability(&d.message_id.swarm, &d.recipient)?
                .is_none()
        {
            return Ok(None);
        }
        self.hold(d)
    }

    /// The end of `record`: its member is `available`, and the time of its held
    /// deliveries runs again.
    fn ended(
        &self,
        record: AvailabilityRecord,
        cause: AvailableCause,
    ) -> Result<AvailabilityWrite, KernelError> {
        let open = QueueLimits::OCCUPYING;
        let held = self.deliveries_to(&record.swarm, &record.member, &open)?;
        Ok(self.ended_with(record, &held, cause))
    }

    /// The ends of `records`, all of `swarm`, which is read once for all of them.
    fn all_ended(
        &self,
        swarm: &SwarmId,
        records: Vec<AvailabilityRecord>,
        cause: AvailableCause,
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let mut held: BTreeMap<MemberId, Vec<DeliveryRecord>> = BTreeMap::new();
        for d in (self.store).deliveries_open(swarm, &QueueLimits::OCCUPYING)? {
            held.entry(d.recipient.clone()).or_default().push(d);
        }
        let ends = records.into_iter().map(|r| {
            let held = held.remove(&r.member).unwrap_or_default();
            self.ended_with(r, &held, cause)
        });
        Ok(ends.collect())
    }

    /// [`Self::ended`], when `held` are the open deliveries to the member.
    fn ended_with(
        &self,
        record: AvailabilityRecord,
        held: &[DeliveryRecord],
        cause: AvailableCause,
    ) -> AvailabilityWrite {
        let now = self.wall_now();
        let deadlines = (held.iter())
            .filter_map(|d| {
                Some(DeadlineWrite {
                    delivery: d.delivery_id,
                    expected: d.deadline(),
                    next: d.deadline().released(now)?,
                })
            })
            .collect();
        AvailabilityWrite {
            swarm: record.swarm,
            member: record.member.clone(),
            audit: vec![audit(
                "member.available",
                format!(
                    "member {} epoch {} cause {cause}",
                    record.member, record.epoch
                ),
            )],
            expected: Some(record),
            next: None,
            deadlines,
            at: now,
        }
    }

    // ------------------------------------------------------------ the probe

    /// Whether `member` cannot get a delivery now.
    pub(crate) fn is_blocked(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<bool, KernelError> {
        let record = self.store.availability(swarm, member)?;
        Ok(record.is_some_and(|r| !r.may_lease()))
    }

    /// The open probes that the leases of `records` start.
    pub(super) fn probes_of<'a>(
        &self,
        records: impl Iterator<Item = &'a DeliveryRecord>,
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        let mut writes = Vec::new();
        for d in records {
            if let Some(r) = self.store.availability(&d.message_id.swarm, &d.recipient)? {
                writes.push(AvailabilityWrite {
                    swarm: r.swarm,
                    member: r.member.clone(),
                    next: Some(r.with_probe(d.delivery_id)),
                    expected: Some(r),
                    deadlines: Vec::new(),
                    audit: Vec::new(),
                    at: self.wall_now(),
                });
            }
        }
        Ok(writes)
    }

    /// The probes that end because `writes` takes their delivery back to `queued` or
    /// to `failed`.
    fn probes_closed_by(
        &self,
        writes: &[TransitionWrite],
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        let mut closed = Vec::new();
        for w in writes.iter().filter(|w| ends_probe(w.next.state)) {
            let d = self.store.delivery(&w.delivery_id)?;
            let d = d.ok_or_else(|| self.missing("delivery"))?;
            let record = self.store.availability(&d.message_id.swarm, &d.recipient)?;
            if let Some(r) = record.filter(|r| r.probe == Some(w.delivery_id)) {
                closed.push(probe_closed(r, self.wall_now()));
            }
        }
        Ok(closed)
    }

    /// [`Self::probes_closed_by`] when all `writes` are of `recipients` in `swarm`: one read for
    /// each recipient instead of two for each change.
    fn probes_closed_for(
        &self,
        swarm: &SwarmId,
        recipients: &BTreeSet<MemberId>,
        writes: &[TransitionWrite],
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        // In the order of the changes, which is the one of the audit.
        let ending: BTreeMap<DeliveryId, usize> = (writes.iter().enumerate())
            .filter(|(_, w)| ends_probe(w.next.state))
            .map(|(at, w)| (w.delivery_id, at))
            .collect();
        let mut closed = BTreeMap::new();
        for member in recipients {
            if let Some(r) = self.store.availability(swarm, member)?
                && let Some(at) = r.probe.and_then(|p| ending.get(&p))
            {
                closed.insert(*at, probe_closed(r, self.wall_now()));
            }
        }
        Ok(closed.into_values().collect())
    }

    /// The probes that end because the sessions of `idle` are idle after their
    /// delivery left `dispatching`, with `writes` applied. Those that
    /// [`Self::probes_closed_by`] ends are left out.
    pub(super) fn probes_closed_by_idle(
        &self,
        idle: &BTreeSet<(SwarmId, MemberId)>,
        writes: &[TransitionWrite],
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        let mut closed = Vec::new();
        for (swarm, member) in idle {
            let r = match self.store.availability(swarm, member) {
                Ok(Some(r)) => r,
                // Damage of one Swarm fails no entry of another.
                Ok(None) | Err(StoreError::Corrupt(_)) => continue,
                Err(e) => return Err(e.into()),
            };
            let Some(probe) = r.probe else {
                continue;
            };
            let open = match writes.iter().find(|w| w.delivery_id == probe) {
                Some(w) => w.next.state == DeliveryState::Dispatching || ends_probe(w.next.state),
                // A retention pass may have removed a delivery handed off long ago.
                None => match self.store.delivery(&probe) {
                    Ok(d) => d.is_some_and(|d| d.status.state == DeliveryState::Dispatching),
                    Err(StoreError::Corrupt(_)) => continue,
                    Err(e) => return Err(e.into()),
                },
            };
            if !open {
                closed.push(probe_closed(r, self.wall_now()));
            }
        }
        Ok(closed)
    }

    /// Commits delivery changes with the availability changes they cause: every
    /// transition outside a lifecycle, switch or inbox write goes through here. (An inbox
    /// only expires `queued` deliveries, and those hold no probe.)
    pub(crate) fn commit_transitions(
        &mut self,
        writes: &[TransitionWrite],
        mut availability: Vec<AvailabilityWrite>,
        operation: Option<OperationRecord>,
    ) -> Result<(), KernelError> {
        availability.extend(self.probes_closed_by(writes)?);
        self.store.apply(writes, &availability, operation)?;
        self.mark_leasable(&availability);
        Ok(())
    }

    /// [`Self::commit_transitions`] when all `writes` are of `recipients` in `swarm`.
    pub(super) fn commit_transitions_of(
        &mut self,
        swarm: &SwarmId,
        recipients: &BTreeSet<MemberId>,
        writes: &[TransitionWrite],
    ) -> Result<(), KernelError> {
        let availability = self.probes_closed_for(swarm, recipients, writes)?;
        self.store.apply(writes, &availability, None)?;
        self.mark_leasable(&availability);
        Ok(())
    }

    /// `delivery.available` for the members that may get a delivery after `writes`
    /// committed and have one waiting (SPEC §14.15). A failed read never turns the
    /// committed change into an error; the tick tries that wake-up again.
    pub(super) fn mark_leasable(&mut self, writes: &[AvailabilityWrite]) {
        let mut of: BTreeMap<SwarmId, BTreeSet<MemberId>> = BTreeMap::new();
        for w in writes {
            of.entry(w.swarm).or_default().insert(w.member.clone());
        }
        for (swarm, members) in of {
            self.wake_waiting(&swarm, members);
        }
    }

    // ------------------------------------------------------------ other causes

    /// The change a new session of `member` with `epoch` causes: `probing`, so a
    /// reset or a rebind never opens the whole queue to a session that may fail too.
    pub(super) fn availability_after_bind(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        epoch: u64,
    ) -> Result<Option<AvailabilityWrite>, KernelError> {
        Ok(self.store.availability(swarm, member)?.map(|r| {
            let next = r.rebound(epoch);
            to_probing(r, next, ProbingCause::NewSession, self.wall_now())
        }))
    }

    /// The end of `member`'s record, if it has one.
    pub(super) fn availability_end(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        cause: AvailableCause,
    ) -> Result<Option<AvailabilityWrite>, KernelError> {
        let record = self.store.availability(swarm, member)?;
        record.map(|r| self.ended(r, cause)).transpose()
    }

    /// [`Self::availability_end`] of each of `members`.
    pub(super) fn availability_ends<'m>(
        &self,
        swarm: &SwarmId,
        members: impl IntoIterator<Item = &'m MemberId>,
        cause: AvailableCause,
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        let records = (members.into_iter())
            .filter_map(|m| self.store.availability(swarm, m).transpose())
            .collect::<Result<_, _>>()?;
        self.all_ended(swarm, records, cause)
    }

    /// The end of every record of `swarm`.
    pub(crate) fn availability_end_all(
        &self,
        swarm: &SwarmId,
        cause: AvailableCause,
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        let records = self.store.availabilities(swarm)?;
        self.all_ended(swarm, records, cause)
    }

    /// Ends the availability records of the members whose current session `driver`
    /// owns (SPEC §15.4 "Availability on attach"); other drivers' members keep theirs.
    pub(super) fn availability_end_owned(
        &self,
        swarm: &SwarmId,
        driver: &DriverId,
        cause: AvailableCause,
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        let mut own = Vec::new();
        for r in self.store.availabilities(swarm)? {
            let owner = self
                .store
                .current_session(swarm, &r.member)?
                .and_then(|s| s.owner.driver());
            if owner.as_ref() == Some(driver) {
                own.push(r);
            }
        }
        self.all_ended(swarm, own, cause)
    }

    // ------------------------------------------------------------ timer

    /// Marks the Swarms with damage that the check of the ledger at its opening found, and
    /// checks what only this crate can. It writes nothing.
    ///
    /// # Errors
    /// A comparison that nothing repeats later could not run.
    pub fn check_ledger(&mut self) -> Result<(), KernelError> {
        self.contain_damage();
        self.check_proposals();
        self.check_messages()?;
        self.check_ext_ledger()
    }

    /// What a kernel does once before it serves its first request, for no caller; a second
    /// call does nothing. It is not part of [`Service::new`], because the offline commands
    /// open the ledger read-only. Damage it meets marks its Swarm.
    ///
    /// A kernel calls it before it announces itself, so that its log names the damage
    /// first; the transport calls it for whoever did not.
    ///
    /// # Errors
    /// A comparison that nothing repeats later could not run. The kernel must not serve:
    /// it would hand out what nobody compared (SPEC §15.11).
    pub fn start(&mut self) -> Result<(), KernelError> {
        Together::new(self).0.start_once()
    }

    fn start_once(&mut self) -> Result<(), KernelError> {
        if self.started {
            return Ok(());
        }
        // First what the check of the ledger found: whatever fails below, no damaged Swarm
        // is served.
        self.check_ledger()?;
        let now = self.now();
        self.settle_left_over(now)?;
        self.correct_waits(now);
        self.started = true;
        Ok(())
    }

    /// Shortens a wait whose end is further away than the wait itself, because the wall
    /// clock went back while the kernel was stopped. Once per start; the timer pass
    /// tries a failed write again. Never a request: this writes for every Swarm (SPEC
    /// §15.11).
    fn correct_waits(&mut self, now: WallMs) {
        if self.waits_checked {
            return;
        }
        match self.clamp_waits(now) {
            Ok(()) => self.waits_checked = true,
            // One line until it succeeds, not one per pass.
            Err(e) if !self.waits_noted => {
                self.waits_noted = true;
                self.notes.push(format!(
                    "the correction of waits after a change of the clock failed ({}); \
                     retried by the timer",
                    e.code().as_str()
                ));
            }
            Err(_) => {}
        }
    }

    /// The waits that are over.
    pub(crate) fn waits_over(&mut self, now: WallMs, by: WallMs) -> Vec<AvailabilityRecord> {
        self.correct_waits(now);
        let due = self.store.waiting(Some(by)).unwrap_or_default();
        self.contain_damage();
        due
    }

    /// Ends the wait `r`, unless something changed it since it was listed. A failed write is
    /// or a failed read is tried again by the next pass; it returns false.
    pub(crate) fn end_wait(&mut self, r: AvailabilityRecord, now: WallMs) -> bool {
        if self.is_damaged(&r.swarm) {
            return true;
        }
        match self.store.availability(&r.swarm, &r.member) {
            Ok(Some(is)) if is == r => {}
            Ok(_) => return true,
            Err(_) => return false,
        }
        let next = r.probing();
        let write = to_probing(r, next, ProbingCause::Time, now);
        match self.store.write_availability(write.clone()) {
            Ok(()) => {
                self.mark_leasable(&[write]);
                true
            }
            Err(e) => {
                self.notes.push(format!(
                    "the end of a wait was not written ({e}); retried by the timer"
                ));
                false
            }
        }
    }

    fn clamp_waits(&mut self, now: WallMs) -> Result<(), KernelError> {
        let waits = self.store.waiting(None)?;
        self.contain_damage();
        let mut all = Ok(());
        for r in waits {
            if self.is_damaged(&r.swarm) {
                continue;
            }
            if let Some(next) = r.clamped(now) {
                let write = AvailabilityWrite {
                    swarm: r.swarm,
                    member: r.member.clone(),
                    expected: Some(r),
                    next: Some(next),
                    deadlines: Vec::new(),
                    audit: Vec::new(),
                    at: now,
                };
                // One that fails stops no other; the next call tries it again.
                if let Err(e) = self.store.write_availability(write) {
                    all = Err(e.into());
                }
            }
        }
        all
    }
}
