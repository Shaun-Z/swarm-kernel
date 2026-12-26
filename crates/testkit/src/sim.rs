//! A single delivery driven through the pure core rules: the transition table,
//! the `driver.report` gate and the `delivery.resolve` guards. It is the oracle the
//! state-machine vectors run against before the service layer exists, and the model
//! later service tests compare with.

use swarm_kernel_core::ErrorCode;
use swarm_kernel_core::delivery::{
    DeliveryEvent, DeliveryState, DeliveryStatus, DriverTraits, ReportContext, ReportGate,
    TransitionError, gate_report, lease_open_after, transition,
};

/// A `driver.report` outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportOutcome {
    HandedOff,
    Refused { retryable: bool },
    Uncertain,
}

impl ReportOutcome {
    pub const fn event(self) -> DeliveryEvent {
        match self {
            ReportOutcome::HandedOff => DeliveryEvent::ReportHandedOff,
            ReportOutcome::Refused { retryable } => DeliveryEvent::ReportRefused { retryable },
            ReportOutcome::Uncertain => DeliveryEvent::ReportUncertain,
        }
    }
}

/// Who calls `delivery.resolve`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Operator,
    Driver,
}

/// One step applied to the delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimOp {
    Enqueue,
    Lease,
    /// `by_holder`: the caller is the driver that holds or last held the lease.
    Report {
        lease_epoch: u64,
        outcome: ReportOutcome,
        by_holder: bool,
    },
    /// Reconcile evidence for one delivery; `event` is one of the `Reconcile*` events.
    Reconcile {
        lease_epoch: u64,
        event: DeliveryEvent,
    },
    Resolve {
        caller: Caller,
        event: DeliveryEvent,
    },
    Deadline,
    AuthorizationLost,
    LeaseLapsed,
    /// The kernel starts again and runs its first timer pass: the attachment of every
    /// lease is over (SPEC §14.2).
    Restart,
}

/// Why a step was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimError {
    /// The kernel answers with this error code.
    Code(ErrorCode),
    /// An internal event the state machine does not allow; the kernel never attempts
    /// it (a service bug would be `internal`).
    NotAllowed,
}

#[derive(Clone, Debug)]
pub struct DeliverySim {
    pub status: DeliveryStatus,
    pub lease_epoch: u64,
    pub driver: DriverTraits,
    /// The current lease is open (SPEC §7.1), kept as data as a store would.
    pub lease_open: bool,
    /// Leases up to this epoch were issued to an attachment that is over.
    revoked_to: u64,
    pub history: Vec<DeliveryState>,
    pub audit_events: usize,
}

impl DeliverySim {
    pub fn new(status: DeliveryStatus, lease_epoch: u64, driver: DriverTraits) -> Self {
        Self {
            status,
            lease_epoch,
            driver,
            lease_open: lease_epoch > 0
                && !matches!(
                    status.state,
                    DeliveryState::Admitted | DeliveryState::Queued
                ),
            revoked_to: 0,
            history: vec![status.state],
            audit_events: 0,
        }
    }

    /// Overrides whether the initial lease is open (by default: leased and not queued).
    pub fn with_lease_open(mut self, value: bool) -> Self {
        self.lease_open = value && self.lease_epoch > 0;
        self
    }

    fn apply_event(&mut self, event: DeliveryEvent) -> Result<(), SimError> {
        let t = transition(self.status, event, self.driver).map_err(|e| match e {
            TransitionError::RequiresAcceptDuplicate => SimError::Code(ErrorCode::Conflict),
            TransitionError::NotAllowed { .. } => SimError::NotAllowed,
        })?;
        let before = self.status;
        if t.next != before {
            self.lease_open = lease_open_after(self.lease_open, before.state, t.next.state);
            self.status = t.next;
            if t.next.state != before.state {
                self.history.push(t.next.state);
            }
            self.audit_events = self.audit_events.saturating_add(1);
        }
        Ok(())
    }

    pub fn apply(&mut self, op: SimOp) -> Result<(), SimError> {
        let state = self.status.state;
        match op {
            SimOp::Enqueue => self.apply_event(DeliveryEvent::Enqueue),
            SimOp::Lease => {
                if state != DeliveryState::Queued {
                    return Ok(()); // nothing to lease: an empty result
                }
                let next = self
                    .lease_epoch
                    .checked_add(1)
                    .ok_or(SimError::Code(ErrorCode::Internal))?;
                self.apply_event(DeliveryEvent::Lease)?;
                self.lease_epoch = next;
                Ok(())
            }
            SimOp::Report {
                lease_epoch,
                outcome,
                by_holder,
            } => {
                if !by_holder || self.lease_epoch == 0 {
                    return Err(SimError::Code(ErrorCode::NotFound)); // never leased to the caller
                }
                if lease_epoch != 0 && lease_epoch <= self.revoked_to {
                    return Err(SimError::Code(ErrorCode::Conflict)); // `epoch_advanced`
                }
                let context = ReportContext {
                    status: self.status,
                    lease_epoch: self.lease_epoch,
                    lease_open: self.lease_open,
                };
                match gate_report(context, lease_epoch, outcome.event()) {
                    Ok(ReportGate::Repeat) => Ok(()),
                    Ok(ReportGate::Apply) => self.apply_event(outcome.event()),
                    Err(ErrorCode::Conflict) => {
                        // A contradicting report on a terminal delivery is evidence
                        // worth keeping (SPEC §7.1): audit it, change nothing.
                        self.audit_events = self.audit_events.saturating_add(1);
                        Err(SimError::Code(ErrorCode::Conflict))
                    }
                    Err(code) => Err(SimError::Code(code)),
                }
            }
            SimOp::Reconcile { lease_epoch, event } => {
                // Entries for other epochs or other states are ignored (SPEC §7.1).
                if lease_epoch != self.lease_epoch
                    || !matches!(state, DeliveryState::Dispatching | DeliveryState::Uncertain)
                {
                    return Ok(());
                }
                self.apply_event(event)
            }
            SimOp::Resolve { caller, event } => {
                if caller != Caller::Operator {
                    return Err(SimError::Code(ErrorCode::Forbidden));
                }
                let from = match event {
                    DeliveryEvent::OperatorCancel => DeliveryState::Queued,
                    _ => DeliveryState::Uncertain,
                };
                if state != from {
                    return Err(SimError::Code(ErrorCode::Conflict));
                }
                self.apply_event(event)
            }
            SimOp::Deadline => self.apply_event(DeliveryEvent::Deadline),
            SimOp::AuthorizationLost => self.apply_event(DeliveryEvent::AuthorizationLost),
            SimOp::LeaseLapsed if state != DeliveryState::Dispatching => Ok(()),
            SimOp::LeaseLapsed => self.apply_event(DeliveryEvent::LeaseLapsed),
            SimOp::Restart => {
                self.revoked_to = self.lease_epoch;
                self.apply(SimOp::LeaseLapsed)
            }
        }
    }
}

/// True if some event moves `from` (with the given flag) to a different status whose
/// state is `to`, for either driver kind.
pub fn reachable(from: DeliveryState, outcome_unknown: bool, to: DeliveryState) -> bool {
    let current = DeliveryStatus::new(from, outcome_unknown);
    // A delivery without the stranded mark (SPEC §15.9), as every state-machine
    // vector describes it: the stranded deadline is not an event it can meet. Nor is
    // the recipient's acknowledgement: the vectors describe 0.1, where nothing
    // produces `consumed`. Nor is the cancel of an operator (0.4): what the vectors refuse,
    // the kernel still never does by itself.
    let asked = [DeliveryEvent::Acknowledge, DeliveryEvent::OperatorCancel];
    let mut described = DeliveryEvent::ALL
        .iter()
        .filter(|e| !e.needs_stranded_mark() && !asked.contains(e));
    described.any(|event| {
        [false, true].iter().any(|idem| {
            transition(
                current,
                *event,
                DriverTraits {
                    idempotent_deliver: *idem,
                },
            )
            .is_ok_and(|t| t.next != current && t.next.state == to)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use DeliveryState as S;

    /// The acknowledgement is the one way into `consumed` (SPEC §15.9), from the four
    /// open states, and there is no way out.
    #[test]
    fn only_an_acknowledgement_consumes() {
        for from in S::ALL {
            for unknown in [false, true] {
                assert!(!reachable(from, unknown, S::Consumed), "{from:?}");
                let current = DeliveryStatus::new(from, unknown);
                for event in DeliveryEvent::ALL {
                    let next =
                        transition(current, event, DriverTraits::default()).map(|t| t.next.state);
                    let open = matches!(
                        from,
                        S::Queued | S::Dispatching | S::HandedOff | S::Uncertain
                    );
                    if event == DeliveryEvent::Acknowledge && open {
                        assert_eq!(next, Ok(S::Consumed), "{from:?}");
                    } else if from != S::Consumed {
                        assert_ne!(next, Ok(S::Consumed), "{from:?} {event:?}");
                    }
                }
            }
        }
        for to in S::ALL {
            assert!(!reachable(S::Consumed, false, to), "{to:?}");
        }
    }

    /// The stranded deadline is the one way from `uncertain` to `expired` (SPEC
    /// §15.9), and only a marked delivery meets it.
    #[test]
    fn only_a_stranded_delivery_goes_from_uncertain_to_expired() {
        assert!(!reachable(S::Uncertain, true, S::Expired));
        assert!(!reachable(S::Uncertain, false, S::Expired));
        let marked: Vec<_> = DeliveryEvent::ALL
            .iter()
            .filter(|e| e.needs_stranded_mark())
            .collect();
        assert_eq!(marked, [&DeliveryEvent::StrandedDeadline]);
        let next = transition(
            DeliveryStatus::new(S::Uncertain, true),
            DeliveryEvent::StrandedDeadline,
            DriverTraits::default(),
        )
        .unwrap()
        .next;
        assert_eq!(next, DeliveryStatus::new(S::Expired, true));
    }

    #[test]
    fn late_report_after_lapse_is_accepted_but_not_after_requeue() {
        let mut sim = DeliverySim::new(
            DeliveryStatus::new(S::Dispatching, false),
            1,
            DriverTraits::default(),
        );
        sim.apply(SimOp::LeaseLapsed).unwrap();
        assert_eq!(sim.status, DeliveryStatus::new(S::Uncertain, true));
        sim.apply(SimOp::Report {
            lease_epoch: 1,
            outcome: ReportOutcome::HandedOff,
            by_holder: true,
        })
        .unwrap();
        assert_eq!(sim.status.state, S::HandedOff);
        // Identical repeat returns the state; anything else conflicts.
        sim.apply(SimOp::Report {
            lease_epoch: 1,
            outcome: ReportOutcome::HandedOff,
            by_holder: true,
        })
        .unwrap();
        assert_eq!(
            sim.apply(SimOp::Report {
                lease_epoch: 1,
                outcome: ReportOutcome::Uncertain,
                by_holder: true
            }),
            Err(SimError::Code(ErrorCode::Conflict))
        );

        let idem = DriverTraits {
            idempotent_deliver: true,
        };
        let mut sim = DeliverySim::new(DeliveryStatus::new(S::Dispatching, false), 1, idem);
        sim.apply(SimOp::LeaseLapsed).unwrap();
        assert_eq!(sim.status, DeliveryStatus::new(S::Queued, true));
        assert_eq!(
            sim.apply(SimOp::Report {
                lease_epoch: 1,
                outcome: ReportOutcome::HandedOff,
                by_holder: true
            }),
            Err(SimError::Code(ErrorCode::StaleLease))
        );
    }

    #[test]
    fn reachability_matches_the_table() {
        assert!(reachable(S::Queued, false, S::Expired));
        assert!(!reachable(S::Queued, true, S::Expired));
        assert!(!reachable(S::Uncertain, true, S::Uncertain));
        assert!(!reachable(S::HandedOff, false, S::Queued));
    }
}
