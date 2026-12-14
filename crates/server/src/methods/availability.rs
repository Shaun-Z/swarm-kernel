//! Member availability (SPEC §14.15): `driver.availability`, the end of a wait, and
//! the changes other transactions cause (a new session, a termination, a removal, a
//! Driver without the capability, the end of kernel authority).
//!
//! The service decides every change and hands it to the store as a compare-and-set,
//! in the transaction of its cause, so no cause commits without it.

use swarm_kernel_core::availability::{
    AvailabilityRecord, AvailabilityState, AvailabilityWrite, AvailableCause, OutageReport,
    OutageState, ProbingCause, ReportRef,
};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::traits::{AuditEvent, WallMs};
use swarm_kernel_proto::availability::{
    DriverAvailabilityParams, DriverAvailabilityResult, ReportedState,
};
use swarm_kernel_proto::text::{Str, Uint53};

use super::Outcome;
use crate::caller::Caller;
use crate::rate::CheckRate;
use crate::service::{Service, Store, audit, invalid, to_object};

fn result(state: AvailabilityState, duplicate: bool) -> Outcome {
    let result = to_object(&DriverAvailabilityResult {
        state: Str(state),
        duplicate,
    })?;
    Ok((result, Vec::new()))
}

fn probing_event(r: &AvailabilityRecord, cause: ProbingCause) -> AuditEvent {
    audit(
        "member.probing",
        format!("member {} epoch {} cause {cause}", r.member, r.epoch),
    )
}

/// The change of `previous` to `next`, which is `probing` for `cause`.
fn to_probing(
    previous: AvailabilityRecord,
    next: AvailabilityRecord,
    cause: ProbingCause,
) -> AvailabilityWrite {
    AvailabilityWrite {
        swarm: next.swarm,
        member: next.member.clone(),
        audit: vec![probing_event(&next, cause)],
        expected: Some(previous),
        next: Some(next),
    }
}

/// The end of `record`: its member is `available`.
fn ended(record: AvailabilityRecord, cause: AvailableCause) -> AvailabilityWrite {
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
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let record = self.kernel_record(&swarm)?;
        self.check_attached(caller, &record)?;
        if !caller.availability {
            return Err(KernelError::Forbidden);
        }
        let session = self.attested_session(caller, &swarm, &p.session)?;
        let previous = self.store.availability(&swarm, &session.member)?;
        let digest = Self::params_digest(&p)?;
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
                    self.store
                        .write_availability(ended(r, AvailableCause::Turn), now)?;
                    self.committed()?;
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
                            id: p.report_id.0,
                            digest,
                        },
                        reason,
                        retry_after_ms,
                        at: now,
                    },
                );
                let held = self.queued_for(&swarm, &session.member)?;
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
                self.store.write_availability(
                    AvailabilityWrite {
                        swarm,
                        member: session.member,
                        expected: previous,
                        next: Some(next),
                        audit: events,
                    },
                    now,
                )?;
                // Only a stored change costs a call. It does so also when the answer
                // is lost after the commit: the retry is then a repeat.
                let _ = self.report_budget.take(CheckRate::AVAILABILITY, key, mono);
                self.committed()?;
                result(state.into(), false)
            }
        }
    }

    /// The number of `queued` deliveries to `member`.
    fn queued_for(&self, swarm: &SwarmId, member: &MemberId) -> Result<usize, KernelError> {
        let queued = self.store.deliveries_in(swarm, &[DeliveryState::Queued])?;
        Ok(queued.iter().filter(|d| d.recipient == *member).count())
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
            to_probing(r, next, ProbingCause::NewSession)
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
        Ok(record.map(|r| ended(r, cause)))
    }

    /// The end of every record of `swarm`.
    pub(super) fn availability_end_all(
        &self,
        swarm: &SwarmId,
        cause: AvailableCause,
    ) -> Result<Vec<AvailabilityWrite>, KernelError> {
        let records = self.store.availabilities(swarm)?;
        Ok(records.into_iter().map(|r| ended(r, cause)).collect())
    }

    // ------------------------------------------------------------ timer

    /// Once per start, before the first request and the first timer pass: shortens a
    /// wait whose end is further away than the wait itself, because the wall clock went
    /// back while the kernel was stopped. It is not part of [`Service::new`], because
    /// the offline commands open the ledger read-only. A failed write is tried again at
    /// the next request or pass.
    pub(crate) fn correct_waits(&mut self, now: WallMs) {
        if !self.waits_checked {
            self.waits_checked = self.clamp_waits(now).is_ok();
        }
    }

    /// Ends every wait that is over. Everything is re-derived from the store, so a
    /// failed write is tried again.
    pub(crate) fn availability_tick(&mut self, now: WallMs) {
        self.correct_waits(now);
        let Ok(due) = self.store.waiting(Some(now)) else {
            return;
        };
        for r in due {
            let next = r.probing();
            let write = to_probing(r, next, ProbingCause::Time);
            if let Err(e) = self.store.write_availability(write, now) {
                self.notes.push(format!(
                    "the end of a wait was not written ({e}); retried by the timer"
                ));
            }
        }
    }

    fn clamp_waits(&mut self, now: WallMs) -> Result<(), KernelError> {
        for r in self.store.waiting(None)? {
            if let Some(next) = r.clamped(now) {
                let write = AvailabilityWrite {
                    swarm: r.swarm,
                    member: r.member.clone(),
                    expected: Some(r),
                    next: Some(next),
                    audit: Vec::new(),
                };
                self.store.write_availability(write, now)?;
            }
        }
        Ok(())
    }
}
