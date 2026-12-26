//! The delivery state machine (ADR 034151 §3, SPEC §7.1 and §8) as one transition
//! function. Every (status, event, driver) combination either has a defined result or
//! is refused; there are no other paths.

use std::fmt;

/// Delivery states. Only a session principal's `message.ack` reaches `consumed` (SPEC
/// §15.9): no driver report, reconcile evidence or operator action does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryState {
    Admitted,
    Queued,
    Dispatching,
    HandedOff,
    Uncertain,
    Failed,
    Expired,
    Consumed,
}

impl DeliveryState {
    pub const ALL: [DeliveryState; 8] = [
        DeliveryState::Admitted,
        DeliveryState::Queued,
        DeliveryState::Dispatching,
        DeliveryState::HandedOff,
        DeliveryState::Uncertain,
        DeliveryState::Failed,
        DeliveryState::Expired,
        DeliveryState::Consumed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            DeliveryState::Admitted => "admitted",
            DeliveryState::Queued => "queued",
            DeliveryState::Dispatching => "dispatching",
            DeliveryState::HandedOff => "handed_off",
            DeliveryState::Uncertain => "uncertain",
            DeliveryState::Failed => "failed",
            DeliveryState::Expired => "expired",
            DeliveryState::Consumed => "consumed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == text)
    }

    /// The state that a ledger row names. None names `admitted`: a delivery is stored as
    /// `queued` in the transaction that admits it. Nothing leases or expires an `admitted`
    /// row, so its message would wait without anyone being told.
    pub fn stored(text: &str) -> Option<Self> {
        Self::parse(text).filter(|state| *state != Self::Admitted)
    }

    /// `failed`, `expired` and `consumed` never change again, and `handed_off` only
    /// becomes `consumed`, which settles nothing that waits for the delivery.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            DeliveryState::HandedOff
                | DeliveryState::Failed
                | DeliveryState::Expired
                | DeliveryState::Consumed
        )
    }
}

impl fmt::Display for DeliveryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The persisted part of a delivery that the state machine reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryStatus {
    pub state: DeliveryState,
    /// Set when the delivery left `dispatching` without `handed_off` and without a
    /// definite refusal (ADR 034151 §3, C10).
    pub outcome_unknown: bool,
}

impl DeliveryStatus {
    pub const ADMITTED: Self = Self {
        state: DeliveryState::Admitted,
        outcome_unknown: false,
    };

    pub const fn new(state: DeliveryState, outcome_unknown: bool) -> Self {
        Self {
            state,
            outcome_unknown,
        }
    }
}

/// What happened to a delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryEvent {
    /// Admission completes: `admitted` → `queued`, in the admit transaction.
    Enqueue,
    /// `driver.lease` hands the delivery to a driver under a new lease epoch.
    Lease,
    /// `driver.report` with `handed_off`.
    ReportHandedOff,
    /// `driver.report` with `refused`.
    ReportRefused { retryable: bool },
    /// `driver.report` with `uncertain`.
    ReportUncertain,
    /// The lease TTL lapsed without a report.
    LeaseLapsed,
    /// The persisted `expires_at` passed.
    Deadline,
    /// The sender lost authorization before dispatch.
    AuthorizationLost,
    /// The kernel settled the delivery by the §8 authorization-loss rule: its sender
    /// or recipient was terminated (SPEC §14.6), the Swarm was downgraded (§12.5) or
    /// a switch abandoned it (§14.9). A `queued` delivery becomes `expired`, or
    /// `uncertain` with an unknown earlier outcome (§8 never allows `queued` →
    /// `failed`); a `dispatching` one becomes `uncertain` whatever the driver. The
    /// reason never changes the transition; it is recorded in audit and counts.
    AuthorizationLoss { reason: LossReason },
    /// `driver.reconcile` evidence `handed_off`.
    ReconcileHandedOff,
    /// `driver.reconcile` evidence `refused` (durable record of a definite,
    /// non-retryable refusal).
    ReconcileRefused,
    /// `driver.reconcile` evidence `not_attempted`.
    ReconcileNotAttempted,
    /// `driver.reconcile` evidence `unknown`.
    ReconcileUnknown,
    /// `delivery.resolve` with `abandon`.
    OperatorAbandon,
    /// `delivery.resolve` with `cancel`: a waiting message ends.
    OperatorCancel,
    /// `delivery.resolve` with `requeue`.
    OperatorRequeue { accept_duplicate: bool },
    /// SPEC §15.9 "Stranded": a bound delivery was found outside its deduplication
    /// domain. `queued` with `outcome_unknown` becomes `uncertain`; an `uncertain` one
    /// keeps its state (the caller records the mark and `owner_changed`).
    Strand,
    /// SPEC §15.9: the deadline of a stranded `uncertain` delivery. It becomes
    /// `expired` with `outcome_unknown` kept, the one exception to §8. The caller
    /// checks that the delivery is stranded.
    StrandedDeadline,
    /// `message.ack` by a session principal of the recipient (SPEC §15.9).
    Acknowledge,
}

/// Why the kernel settled a delivery by the authorization-loss rule (SPEC §8,
/// `settlement_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LossReason {
    MemberTerminated,
    Downgraded,
    SwitchAbandoned,
}

impl LossReason {
    pub const ALL: [LossReason; 3] = [
        LossReason::MemberTerminated,
        LossReason::Downgraded,
        LossReason::SwitchAbandoned,
    ];

    /// The wire `settlement_reason`.
    pub const fn as_str(self) -> &'static str {
        match self {
            LossReason::MemberTerminated => "member_terminated",
            LossReason::Downgraded => "downgraded",
            LossReason::SwitchAbandoned => "switch_abandoned",
        }
    }
}

impl DeliveryEvent {
    /// Whether the event applies only to a delivery with the stranded mark (SPEC
    /// §15.9). The mark is not part of [`DeliveryStatus`]; the caller checks it, and
    /// a model of an unmarked delivery leaves these events out.
    #[must_use]
    pub const fn needs_stranded_mark(self) -> bool {
        matches!(self, DeliveryEvent::StrandedDeadline)
    }

    /// Every event value, for exhaustive tests.
    pub const ALL: [DeliveryEvent; 23] = [
        DeliveryEvent::Enqueue,
        DeliveryEvent::Lease,
        DeliveryEvent::ReportHandedOff,
        DeliveryEvent::ReportRefused { retryable: true },
        DeliveryEvent::ReportRefused { retryable: false },
        DeliveryEvent::ReportUncertain,
        DeliveryEvent::LeaseLapsed,
        DeliveryEvent::Deadline,
        DeliveryEvent::AuthorizationLost,
        DeliveryEvent::AuthorizationLoss {
            reason: LossReason::MemberTerminated,
        },
        DeliveryEvent::AuthorizationLoss {
            reason: LossReason::Downgraded,
        },
        DeliveryEvent::AuthorizationLoss {
            reason: LossReason::SwitchAbandoned,
        },
        DeliveryEvent::ReconcileHandedOff,
        DeliveryEvent::ReconcileRefused,
        DeliveryEvent::ReconcileNotAttempted,
        DeliveryEvent::ReconcileUnknown,
        DeliveryEvent::OperatorAbandon,
        DeliveryEvent::OperatorCancel,
        DeliveryEvent::OperatorRequeue {
            accept_duplicate: true,
        },
        DeliveryEvent::OperatorRequeue {
            accept_duplicate: false,
        },
        DeliveryEvent::Strand,
        DeliveryEvent::StrandedDeadline,
        DeliveryEvent::Acknowledge,
    ];
}

/// What the kernel knows about the driver that holds or last held the lease.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DriverTraits {
    /// The driver declared `idempotent_deliver` (ADR 034152 §1).
    pub idempotent_deliver: bool,
}

/// A refused transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TransitionError {
    #[error("event {event:?} is not allowed in state {state}")]
    NotAllowed {
        state: DeliveryState,
        event: DeliveryEvent,
    },
    #[error("requeue without idempotent_deliver requires accept_duplicate")]
    RequiresAcceptDuplicate,
}

/// The result of an allowed event. `next == current` for the explicit no-op cases
/// (reconcile evidence that changes nothing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub next: DeliveryStatus,
}

impl Transition {
    const fn to(state: DeliveryState, outcome_unknown: bool) -> Self {
        Self {
            next: DeliveryStatus {
                state,
                outcome_unknown,
            },
        }
    }
}

/// Applies `event` to `current`.
pub fn transition(
    current: DeliveryStatus,
    event: DeliveryEvent,
    driver: DriverTraits,
) -> Result<Transition, TransitionError> {
    use DeliveryEvent as E;
    use DeliveryState as S;

    let unknown = current.outcome_unknown;
    // An attempt whose outcome is unknown: re-queue under the same delivery_id only if
    // the driver can deduplicate it; otherwise stop at `uncertain` (ADR 034151 §5).
    let unknown_outcome = if driver.idempotent_deliver {
        Transition::to(S::Queued, true)
    } else {
        Transition::to(S::Uncertain, true)
    };
    let refuse = Err(TransitionError::NotAllowed {
        state: current.state,
        event,
    });

    match (current.state, event) {
        (S::Admitted, E::Enqueue) => Ok(Transition::to(S::Queued, unknown)),

        (S::Queued, E::Lease) => Ok(Transition::to(S::Dispatching, unknown)),
        // `expired` asserts "never handed off"; with an unknown earlier outcome the
        // delivery becomes `uncertain` instead (C10).
        (S::Queued, E::Deadline | E::AuthorizationLost | E::AuthorizationLoss { .. }) => {
            Ok(if unknown {
                Transition::to(S::Uncertain, true)
            } else {
                Transition::to(S::Expired, false)
            })
        }

        // The operator ends the wait whatever came before; the record goes on saying that
        // an earlier attempt may have delivered it (SPEC §7.1).
        (S::Queued, E::OperatorCancel) => Ok(Transition::to(S::Expired, unknown)),

        // The kernel cannot know whether the leased attempt ran (SPEC §14.6, §8).
        (S::Dispatching, E::AuthorizationLoss { .. }) => Ok(Transition::to(S::Uncertain, true)),

        (S::Dispatching, E::ReportHandedOff | E::ReconcileHandedOff) => {
            Ok(Transition::to(S::HandedOff, unknown))
        }
        // A definite retryable refusal clears the flag only from an idempotent_deliver
        // driver: otherwise an earlier lease may already have been handed off (SPEC §8).
        (S::Dispatching, E::ReportRefused { retryable: true }) => Ok(Transition::to(
            S::Queued,
            unknown && !driver.idempotent_deliver,
        )),
        (S::Dispatching, E::ReportRefused { retryable: false } | E::ReconcileRefused) => {
            Ok(Transition::to(S::Failed, unknown))
        }
        (S::Dispatching, E::ReportUncertain | E::LeaseLapsed) => Ok(unknown_outcome),
        // In flight: a deadline never yields `expired` (ADR 034151 §3).
        (S::Dispatching, E::Deadline) => Ok(Transition::to(S::Uncertain, true)),
        // SPEC §7.1: the evidence covers only the current lease, so the flag is kept.
        (S::Dispatching, E::ReconcileNotAttempted) => Ok(Transition::to(S::Queued, unknown)),
        (S::Dispatching, E::ReconcileUnknown) => Ok(Transition { next: current }),

        // Late report for the lapsed lease, and reconcile evidence. The caller checks
        // that `uncertain` came from the lapse of the reporting lease (SPEC §7.1).
        (S::Uncertain, E::ReportHandedOff | E::ReconcileHandedOff) => {
            Ok(Transition::to(S::HandedOff, unknown))
        }
        (S::Uncertain, E::ReportRefused { retryable: false } | E::ReconcileRefused) => {
            Ok(Transition::to(S::Failed, unknown))
        }
        (S::Uncertain, E::ReportRefused { retryable: true } | E::ReportUncertain) => {
            Ok(Transition { next: current })
        }
        (S::Uncertain, E::ReconcileNotAttempted | E::ReconcileUnknown) => {
            Ok(Transition { next: current })
        }
        (S::Uncertain, E::OperatorAbandon) => Ok(Transition::to(S::Failed, unknown)),
        (S::Uncertain, E::OperatorRequeue { accept_duplicate }) => {
            if driver.idempotent_deliver || accept_duplicate {
                Ok(Transition::to(S::Queued, true))
            } else {
                Err(TransitionError::RequiresAcceptDuplicate)
            }
        }

        // SPEC §15.9: only a bound delivery is stranded; an open lease is checked when
        // it ends, so `dispatching` is refused here.
        (S::Queued, E::Strand) if unknown => Ok(Transition::to(S::Uncertain, true)),
        (S::Uncertain, E::Strand) => Ok(Transition { next: current }),
        (S::Uncertain, E::StrandedDeadline) => Ok(Transition::to(S::Expired, unknown)),

        // Like `handed_off`, it says nothing about earlier attempts: the flag is kept.
        (S::Queued | S::Dispatching | S::HandedOff | S::Uncertain, E::Acknowledge) => {
            Ok(Transition::to(S::Consumed, unknown))
        }

        _ => refuse,
    }
}

/// How the kernel treats a `driver.report` before applying it (SPEC §7.1). Ownership
/// (`not_found` for a delivery never leased to the caller) is checked by the caller,
/// before this gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportGate {
    /// Apply the report's event with [`transition`].
    Apply,
    /// The report matches the current terminal state: answer with that state and
    /// change nothing.
    Repeat,
}

/// Facts about a delivery that `driver.report` depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportContext {
    pub status: DeliveryStatus,
    /// The delivery's current `lease_epoch` (0 if never leased).
    pub lease_epoch: u64,
    /// The current lease is open: persisted with the delivery and maintained with
    /// [`lease_open_after`], never inferred from the state.
    pub lease_open: bool,
}

/// Whether the current lease is still open after a status change from `from` to `to`
/// (SPEC §7.1). Issuing a lease (`queued` → `dispatching`, with a new epoch) opens it;
/// entering `queued` or `consumed` closes it. Every other change, including a direct
/// `dispatching` → `uncertain` lapse and a move to another terminal state, leaves it as
/// it was.
#[must_use]
pub const fn lease_open_after(open: bool, from: DeliveryState, to: DeliveryState) -> bool {
    match (from, to) {
        (DeliveryState::Queued, DeliveryState::Dispatching) => true,
        (_, DeliveryState::Queued | DeliveryState::Consumed) => false,
        _ => open,
    }
}

/// True if a report with this event matches terminal `state`: `handed_off` for
/// `handed_off` and `consumed`, `refused` with `retryable: false` for `failed`. Kind and
/// `retryable` are compared; the free-text reason is not part of the event.
#[must_use]
pub const fn report_matches_terminal(state: DeliveryState, report: DeliveryEvent) -> bool {
    matches!(
        (state, report),
        (
            DeliveryState::HandedOff | DeliveryState::Consumed,
            DeliveryEvent::ReportHandedOff
        ) | (
            DeliveryState::Failed,
            DeliveryEvent::ReportRefused { retryable: false }
        )
    )
}

/// Accepts or refuses a report with event `report` for `report_epoch`, in SPEC §7.1
/// order after `not_found`: a different epoch or a closed lease gets `stale_lease`;
/// then a terminal delivery answers a matching report ([`ReportGate::Repeat`]) and
/// refuses any other with `conflict` (the caller writes an audit event for it). The
/// acknowledgement closed the lease of a `consumed` delivery, so only the epoch counts
/// there (SPEC §15.9 "Terminal rule").
pub fn gate_report(
    context: ReportContext,
    report_epoch: u64,
    report: DeliveryEvent,
) -> Result<ReportGate, crate::ErrorCode> {
    use crate::ErrorCode;
    let state = context.status.state;
    let ended = !context.lease_open && state != DeliveryState::Consumed;
    if report_epoch != context.lease_epoch || ended {
        return Err(ErrorCode::StaleLease);
    }
    if state.is_terminal() {
        return if report_matches_terminal(state, report) {
            Ok(ReportGate::Repeat)
        } else {
            Err(ErrorCode::Conflict)
        };
    }
    match state {
        DeliveryState::Dispatching | DeliveryState::Uncertain => Ok(ReportGate::Apply),
        _ => Err(ErrorCode::StaleLease),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DeliveryEvent as E;
    use DeliveryState as S;

    const LOSS: E = E::AuthorizationLoss {
        reason: LossReason::MemberTerminated,
    };

    /// (state, outcome_unknown or any, event, idempotent or any, next status).
    type Row = (S, Option<bool>, E, Option<bool>, (S, bool));

    /// The expected table, written out row by row from ADR 034151 §3 and SPEC §7.1/§8,
    /// independently of `transition`. Key: (state, outcome_unknown, event, idempotent).
    /// Value: the next status, or `None` if refused.
    fn expected(state: S, unknown: bool, event: E, idem: bool) -> Option<(S, bool)> {
        let lapse = if idem {
            (S::Queued, true)
        } else {
            (S::Uncertain, true)
        };
        let rows: &[Row] = &[
            (
                S::Admitted,
                Some(false),
                E::Enqueue,
                None,
                (S::Queued, false),
            ),
            (S::Admitted, Some(true), E::Enqueue, None, (S::Queued, true)),
            (
                S::Queued,
                Some(false),
                E::Lease,
                None,
                (S::Dispatching, false),
            ),
            (
                S::Queued,
                Some(true),
                E::Lease,
                None,
                (S::Dispatching, true),
            ),
            (
                S::Queued,
                Some(false),
                E::Deadline,
                None,
                (S::Expired, false),
            ),
            (
                S::Queued,
                Some(true),
                E::Deadline,
                None,
                (S::Uncertain, true),
            ),
            (
                S::Queued,
                Some(false),
                E::AuthorizationLost,
                None,
                (S::Expired, false),
            ),
            (
                S::Queued,
                Some(true),
                E::AuthorizationLost,
                None,
                (S::Uncertain, true),
            ),
            (S::Queued, Some(false), LOSS, None, (S::Expired, false)),
            (S::Queued, Some(true), LOSS, None, (S::Uncertain, true)),
            (S::Dispatching, None, LOSS, None, (S::Uncertain, true)),
            (
                S::Dispatching,
                Some(false),
                E::ReportHandedOff,
                None,
                (S::HandedOff, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReportHandedOff,
                None,
                (S::HandedOff, true),
            ),
            (
                S::Dispatching,
                Some(false),
                E::ReconcileHandedOff,
                None,
                (S::HandedOff, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReconcileHandedOff,
                None,
                (S::HandedOff, true),
            ),
            (
                S::Dispatching,
                Some(false),
                E::ReportRefused { retryable: true },
                None,
                (S::Queued, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReportRefused { retryable: true },
                Some(true),
                (S::Queued, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReportRefused { retryable: true },
                Some(false),
                (S::Queued, true),
            ),
            (
                S::Dispatching,
                Some(false),
                E::ReportRefused { retryable: false },
                None,
                (S::Failed, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReportRefused { retryable: false },
                None,
                (S::Failed, true),
            ),
            (
                S::Dispatching,
                Some(false),
                E::ReconcileRefused,
                None,
                (S::Failed, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReconcileRefused,
                None,
                (S::Failed, true),
            ),
            (S::Dispatching, None, E::ReportUncertain, None, lapse),
            (S::Dispatching, None, E::LeaseLapsed, None, lapse),
            (
                S::Dispatching,
                None,
                E::Deadline,
                None,
                (S::Uncertain, true),
            ),
            (
                S::Dispatching,
                Some(false),
                E::ReconcileNotAttempted,
                None,
                (S::Queued, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReconcileNotAttempted,
                None,
                (S::Queued, true),
            ),
            (
                S::Dispatching,
                Some(false),
                E::ReconcileUnknown,
                None,
                (S::Dispatching, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::ReconcileUnknown,
                None,
                (S::Dispatching, true),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReportHandedOff,
                None,
                (S::HandedOff, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReportHandedOff,
                None,
                (S::HandedOff, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReconcileHandedOff,
                None,
                (S::HandedOff, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReconcileHandedOff,
                None,
                (S::HandedOff, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReportRefused { retryable: false },
                None,
                (S::Failed, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReportRefused { retryable: false },
                None,
                (S::Failed, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReconcileRefused,
                None,
                (S::Failed, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReconcileRefused,
                None,
                (S::Failed, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReportRefused { retryable: true },
                None,
                (S::Uncertain, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReportRefused { retryable: true },
                None,
                (S::Uncertain, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReportUncertain,
                None,
                (S::Uncertain, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReportUncertain,
                None,
                (S::Uncertain, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReconcileNotAttempted,
                None,
                (S::Uncertain, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReconcileNotAttempted,
                None,
                (S::Uncertain, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::ReconcileUnknown,
                None,
                (S::Uncertain, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::ReconcileUnknown,
                None,
                (S::Uncertain, false),
            ),
            (
                S::Queued,
                Some(true),
                E::OperatorCancel,
                None,
                (S::Expired, true),
            ),
            (
                S::Queued,
                Some(false),
                E::OperatorCancel,
                None,
                (S::Expired, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::OperatorAbandon,
                None,
                (S::Failed, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::OperatorAbandon,
                None,
                (S::Failed, false),
            ),
            (
                S::Uncertain,
                None,
                E::OperatorRequeue {
                    accept_duplicate: true,
                },
                None,
                (S::Queued, true),
            ),
            (
                S::Uncertain,
                None,
                E::OperatorRequeue {
                    accept_duplicate: false,
                },
                Some(true),
                (S::Queued, true),
            ),
            // SPEC §15.9 (R3): stranding and the stranded deadline.
            (S::Queued, Some(true), E::Strand, None, (S::Uncertain, true)),
            (
                S::Uncertain,
                Some(true),
                E::Strand,
                None,
                (S::Uncertain, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::Strand,
                None,
                (S::Uncertain, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::StrandedDeadline,
                None,
                (S::Expired, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::StrandedDeadline,
                None,
                (S::Expired, false),
            ),
            // SPEC §15.9 "Transitions to `consumed`".
            (
                S::Queued,
                Some(false),
                E::Acknowledge,
                None,
                (S::Consumed, false),
            ),
            (
                S::Queued,
                Some(true),
                E::Acknowledge,
                None,
                (S::Consumed, true),
            ),
            (
                S::Dispatching,
                Some(false),
                E::Acknowledge,
                None,
                (S::Consumed, false),
            ),
            (
                S::Dispatching,
                Some(true),
                E::Acknowledge,
                None,
                (S::Consumed, true),
            ),
            (
                S::HandedOff,
                Some(false),
                E::Acknowledge,
                None,
                (S::Consumed, false),
            ),
            (
                S::HandedOff,
                Some(true),
                E::Acknowledge,
                None,
                (S::Consumed, true),
            ),
            (
                S::Uncertain,
                Some(false),
                E::Acknowledge,
                None,
                (S::Consumed, false),
            ),
            (
                S::Uncertain,
                Some(true),
                E::Acknowledge,
                None,
                (S::Consumed, true),
            ),
        ];
        // The reason never changes the transition: every reason uses the rows
        // written for one of them.
        let event = match event {
            E::AuthorizationLoss { .. } => LOSS,
            other => other,
        };
        rows.iter()
            .find(|(s, u, e, i, _)| {
                *s == state
                    && u.is_none_or(|u| u == unknown)
                    && *e == event
                    && i.is_none_or(|i| i == idem)
            })
            .map(|(_, _, _, _, next)| *next)
    }

    #[test]
    fn every_state_event_pair_matches_the_adr_table() {
        let mut allowed = 0;
        let mut refused = 0;
        for state in S::ALL {
            for unknown in [false, true] {
                for event in E::ALL {
                    for idem in [false, true] {
                        let current = DeliveryStatus::new(state, unknown);
                        let got = transition(
                            current,
                            event,
                            DriverTraits {
                                idempotent_deliver: idem,
                            },
                        );
                        match expected(state, unknown, event, idem) {
                            Some((next_state, next_unknown)) => {
                                allowed += 1;
                                assert_eq!(
                                    got,
                                    Ok(Transition {
                                        next: DeliveryStatus::new(next_state, next_unknown)
                                    }),
                                    "{state} unknown={unknown} {event:?} idem={idem}"
                                );
                            }
                            None => {
                                refused += 1;
                                assert!(
                                    got.is_err(),
                                    "{state} unknown={unknown} {event:?} idem={idem} must be refused, got {got:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
        assert!(allowed > 0 && refused > 0);
    }

    #[test]
    fn terminal_states_refuse_everything_but_the_acknowledgement_of_a_handoff() {
        for state in S::ALL.into_iter().filter(|s| s.is_terminal()) {
            for event in E::ALL {
                if (state, event) == (S::HandedOff, E::Acknowledge) {
                    continue;
                }
                assert!(
                    transition(
                        DeliveryStatus::new(state, false),
                        event,
                        DriverTraits::default()
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn dispatching_never_expires_and_expired_means_never_handed_off() {
        for unknown in [false, true] {
            for event in E::ALL {
                for idem in [false, true] {
                    let current = DeliveryStatus::new(S::Dispatching, unknown);
                    if let Ok(t) = transition(
                        current,
                        event,
                        DriverTraits {
                            idempotent_deliver: idem,
                        },
                    ) {
                        assert_ne!(t.next.state, S::Expired, "{event:?}");
                    }
                    let queued = DeliveryStatus::new(S::Queued, true);
                    if let Ok(t) = transition(
                        queued,
                        event,
                        DriverTraits {
                            idempotent_deliver: idem,
                        },
                    ) {
                        // Only an operator ends it so, and the record keeps the doubt.
                        let canceled = DeliveryStatus::new(S::Expired, true);
                        assert_eq!(t.next.state == S::Expired, event == E::OperatorCancel);
                        assert!(event != E::OperatorCancel || t.next == canceled);
                    }
                }
            }
        }
    }

    #[test]
    fn only_an_idempotent_retryable_refusal_clears_outcome_unknown() {
        for state in S::ALL {
            for event in E::ALL {
                for idem in [false, true] {
                    let current = DeliveryStatus::new(state, true);
                    let driver = DriverTraits {
                        idempotent_deliver: idem,
                    };
                    if let Ok(t) = transition(current, event, driver)
                        && !t.next.outcome_unknown
                    {
                        assert_eq!(
                            (state, event, idem),
                            (S::Dispatching, E::ReportRefused { retryable: true }, true)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn report_gate_follows_spec_7_1() {
        use crate::ErrorCode;
        let ctx = |state, epoch, open| ReportContext {
            status: DeliveryStatus::new(state, false),
            lease_epoch: epoch,
            lease_open: open,
        };
        let handed = E::ReportHandedOff;
        let failed = E::ReportRefused { retryable: false };
        let retry = E::ReportRefused { retryable: true };
        assert_eq!(
            gate_report(ctx(S::Dispatching, 2, true), 2, handed),
            Ok(ReportGate::Apply)
        );
        assert_eq!(
            gate_report(ctx(S::Dispatching, 2, true), 1, handed),
            Err(ErrorCode::StaleLease)
        );
        assert_eq!(
            gate_report(ctx(S::Uncertain, 2, true), 2, handed),
            Ok(ReportGate::Apply)
        );
        // Uncertain through queued: the lease closed on the way.
        assert_eq!(
            gate_report(ctx(S::Uncertain, 2, false), 2, handed),
            Err(ErrorCode::StaleLease)
        );
        assert_eq!(
            gate_report(ctx(S::Queued, 2, false), 2, handed),
            Err(ErrorCode::StaleLease)
        );
        // Terminal rule, after stale_lease.
        assert_eq!(
            gate_report(ctx(S::HandedOff, 2, true), 2, handed),
            Ok(ReportGate::Repeat)
        );
        assert_eq!(
            gate_report(ctx(S::Failed, 2, true), 2, failed),
            Ok(ReportGate::Repeat)
        );
        for (terminal, report) in [
            (S::HandedOff, failed),
            (S::HandedOff, retry),
            (S::HandedOff, E::ReportUncertain),
            (S::Failed, handed),
            (S::Failed, retry),
            (S::Expired, handed),
            (S::Expired, failed),
        ] {
            assert_eq!(
                gate_report(ctx(terminal, 2, true), 2, report),
                Err(ErrorCode::Conflict)
            );
        }
        // An acknowledgement closed the lease: only the epoch counts (SPEC §15.9).
        for open in [false, true] {
            let consumed = |epoch, report| gate_report(ctx(S::Consumed, 2, open), epoch, report);
            assert_eq!(consumed(2, handed), Ok(ReportGate::Repeat));
            for report in [failed, retry, E::ReportUncertain] {
                assert_eq!(consumed(2, report), Err(ErrorCode::Conflict));
            }
            for report in [handed, failed, retry, E::ReportUncertain] {
                assert_eq!(consumed(1, report), Err(ErrorCode::StaleLease));
            }
        }
        for terminal in [S::HandedOff, S::Failed, S::Expired] {
            for report in [handed, failed] {
                assert_eq!(
                    gate_report(ctx(terminal, 2, true), 1, report),
                    Err(ErrorCode::StaleLease)
                );
                assert_eq!(
                    gate_report(ctx(terminal, 2, false), 2, report),
                    Err(ErrorCode::StaleLease)
                );
            }
        }
    }

    #[test]
    fn lease_opens_on_issue_and_closes_on_entering_queued_or_consumed() {
        for from in [S::Queued, S::Dispatching, S::HandedOff, S::Uncertain] {
            assert!(!lease_open_after(true, from, S::Consumed));
        }
        assert!(lease_open_after(false, S::Queued, S::Dispatching));
        assert!(!lease_open_after(true, S::Dispatching, S::Queued));
        assert!(!lease_open_after(true, S::Uncertain, S::Queued));
        assert!(lease_open_after(true, S::Dispatching, S::Uncertain));
        assert!(!lease_open_after(false, S::Queued, S::Uncertain));
        assert!(lease_open_after(true, S::Uncertain, S::Failed));
        assert!(lease_open_after(true, S::Dispatching, S::HandedOff));
        assert!(!lease_open_after(false, S::Queued, S::Failed));
    }

    #[test]
    fn requeue_without_idempotence_requires_accept_duplicate() {
        let current = DeliveryStatus::new(S::Uncertain, true);
        assert_eq!(
            transition(
                current,
                E::OperatorRequeue {
                    accept_duplicate: false
                },
                DriverTraits::default()
            ),
            Err(TransitionError::RequiresAcceptDuplicate)
        );
    }

    #[test]
    fn states_round_trip() {
        for state in S::ALL {
            assert_eq!(S::parse(state.as_str()), Some(state));
        }
    }
}
