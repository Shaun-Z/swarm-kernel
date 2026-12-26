//! Member availability (SPEC §14.15): whether a member's turns can work at all.
//!
//! The Driver reports that a member cannot work and the kernel keeps its messages.
//! A member without a record is `available`; a record is `unavailable` or `probing`.
//! Everything here is pure: the service decides the next record and the store writes
//! it as a compare-and-set, in the transaction of the change that caused it.

use std::fmt;

use crate::ids::{DeliveryId, MemberId, ReportId, SwarmId};
use crate::lineage::wire_enum;
use crate::traits::{AuditEvent, StoreError, WallMs};

/// The longest wait a report may ask for: 7 days.
pub const MAX_RETRY_AFTER_MS: u64 = 604_800_000;

wire_enum!(
    /// The state of a member as others see it.
    AvailabilityState {
        Available => "available",
        Unavailable => "unavailable",
        Probing => "probing",
    }
);

wire_enum!(
    /// The state of a stored record: there is none for an `available` member.
    OutageState {
        Unavailable => "unavailable",
        Probing => "probing",
    }
);

impl From<OutageState> for AvailabilityState {
    fn from(s: OutageState) -> Self {
        match s {
            OutageState::Unavailable => AvailabilityState::Unavailable,
            OutageState::Probing => AvailabilityState::Probing,
        }
    }
}

wire_enum!(
    /// Why the turns of a member fail. Recorded and returned; no rule depends on it.
    OutageReason {
        UsageLimit => "usage_limit",
        ContentRefused => "content_refused",
        Overloaded => "overloaded",
        Network => "network",
        SignedOut => "signed_out",
        RuntimeLost => "runtime_lost",
        Unknown => "unknown",
    }
);

wire_enum!(
    /// Why a record moved to `probing` (audit).
    ProbingCause {
        Time => "time",
        Operator => "operator",
        NewSession => "new_session",
    }
);

wire_enum!(
    /// Why a record ended (audit).
    AvailableCause {
        Turn => "turn",
        DriverWithoutAvailability => "driver_without_availability",
        Switched => "switched",
        Downgraded => "downgraded",
        Terminated => "terminated",
        Removed => "removed",
    }
);

/// The last `unavailable` report of a record: its ID and the digest of its params,
/// which tells a repeat from another report under the same ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportRef {
    pub id: ReportId,
    pub digest: [u8; 32],
}

/// The one record of a member that is not `available`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilityRecord {
    pub swarm: SwarmId,
    pub member: MemberId,
    /// The epoch of the member's current session.
    pub epoch: u64,
    pub state: OutageState,
    pub reason: OutageReason,
    /// `None` after the member got a new session: no report names that one yet.
    pub report: Option<ReportRef>,
    /// When the member went out: the first report of this record.
    pub since: WallMs,
    /// When the kernel committed the last report.
    pub reported_at: WallMs,
    /// The wait the last report asked for.
    pub retry_after_ms: Option<u64>,
    /// When the wait is over. Only with `unavailable`, and only when the report gave
    /// a time.
    pub wait_end: Option<WallMs>,
    /// The delivery that is the open probe. Only with `probing`.
    pub probe: Option<DeliveryId>,
}

/// An `unavailable` report as the record keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutageReport {
    pub epoch: u64,
    pub report: ReportRef,
    pub reason: OutageReason,
    pub retry_after_ms: Option<u64>,
    pub at: WallMs,
}

impl AvailabilityRecord {
    /// The record after an `unavailable` report. `previous` keeps its `since`. With
    /// `retry_after_ms: 0` the member is `probing` at once.
    pub fn reported(
        swarm: SwarmId,
        member: MemberId,
        previous: Option<&Self>,
        r: OutageReport,
    ) -> Self {
        let wait = r.retry_after_ms.filter(|ms| *ms > 0);
        Self {
            swarm,
            member,
            epoch: r.epoch,
            state: if r.retry_after_ms == Some(0) {
                OutageState::Probing
            } else {
                OutageState::Unavailable
            },
            reason: r.reason,
            report: Some(r.report),
            since: previous.map_or(r.at, |p| p.since),
            reported_at: r.at,
            retry_after_ms: r.retry_after_ms,
            wait_end: wait.map(|ms| WallMs(r.at.0.saturating_add(ms))),
            probe: None,
        }
    }

    /// The record once the wait ended: `probing`, with no probe open.
    pub fn probing(&self) -> Self {
        Self {
            state: OutageState::Probing,
            wait_end: None,
            probe: None,
            ..self.clone()
        }
    }

    /// The record after the member got the session of `epoch`.
    pub fn rebound(&self, epoch: u64) -> Self {
        Self {
            epoch,
            report: None,
            ..self.probing()
        }
    }

    /// The wait is over: `now` is at or after its end.
    pub fn wait_over(&self, now: WallMs) -> bool {
        self.wait_end.is_some_and(|end| now.0 >= end.0)
    }

    /// The rest of the wait, or `None` when nothing but another event ends it. Never
    /// more than the wait itself, also when a stored end could not be corrected yet.
    pub fn wait_left(&self, now: WallMs) -> Option<u64> {
        let left = self.wait_end?.0.saturating_sub(now.0);
        Some(left.min(self.retry_after_ms?))
    }

    /// For the first pass over an opened ledger: the record with an end no further
    /// away than the wait itself, when the stored end is further away because the wall
    /// clock went back while the kernel was stopped.
    pub fn clamped(&self, now: WallMs) -> Option<Self> {
        let latest = WallMs(now.0.saturating_add(self.retry_after_ms?));
        (self.wait_end?.0 > latest.0).then(|| Self {
            wait_end: Some(latest),
            ..self.clone()
        })
    }

    /// The record with `delivery` as its open probe.
    pub fn with_probe(&self, delivery: DeliveryId) -> Self {
        Self {
            probe: Some(delivery),
            ..self.clone()
        }
    }

    /// Whether the member may get a delivery: only a `probing` one without an open
    /// probe, and then one.
    pub fn may_lease(&self) -> bool {
        self.state == OutageState::Probing && self.probe.is_none()
    }

    /// What the types cannot say. A store refuses a row that breaks it as corrupt.
    pub fn is_consistent(&self) -> bool {
        let ends = self.wait_end.is_some();
        self.epoch > 0
            && match self.state {
                // A wait that was asked for has an end, and no other has one.
                OutageState::Unavailable => {
                    ends == self.retry_after_ms.is_some() && self.probe.is_none()
                }
                OutageState::Probing => !ends,
            }
    }
}

/// How long a held message may wait at least: 24 hours from its admission.
pub const HOLD_MS: u64 = 86_400_000;

/// The longest `expiry_minutes` of a policy: 7 days.
pub const EXPIRY_MAX_MINUTES: u32 = 10_080;

/// No deadline and no hard end is later than this after the admission.
pub const EXPIRY_MAX_MS: u64 = 604_800_000;

/// What holding a message has fixed. A message that was never held has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hold {
    /// The latest end the message may ever get: the later of 24 hours after its
    /// admission and the deadline it got there. Set once.
    pub hard_end: WallMs,
    /// The time it had left when it was held; `None` once it is released.
    pub remaining_ms: Option<u64>,
}

/// The current deadline of a delivery and what is known about its holding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    pub expires_at: WallMs,
    pub hold: Option<Hold>,
}

impl Deadline {
    pub fn is_held(&self) -> bool {
        self.hold.is_some_and(|h| h.remaining_ms.is_some())
    }

    /// The deadline while the recipient cannot work: the clock of the message stops.
    /// `None` when the message is held already or its time is over.
    pub fn held(&self, admitted_at: WallMs, now: WallMs) -> Option<Self> {
        if self.is_held() || now.0 >= self.expires_at.0 {
            return None;
        }
        // Before the first hold `expires_at` is the deadline set at admission.
        let hard_end = self.hold.map_or_else(
            || WallMs(admitted_at.0.saturating_add(HOLD_MS).max(self.expires_at.0)),
            |h| h.hard_end,
        );
        Some(Self {
            expires_at: hard_end,
            hold: Some(Hold {
                hard_end,
                remaining_ms: Some(self.expires_at.0.saturating_sub(now.0)),
            }),
        })
    }

    /// The deadline after the recipient's record ended: the time that was left runs
    /// again, up to the hard end. `None` when the message is not held.
    pub fn released(&self, now: WallMs) -> Option<Self> {
        let hold = self.hold?;
        let remaining = hold.remaining_ms?;
        Some(Self {
            expires_at: WallMs(now.0.saturating_add(remaining).min(hold.hard_end.0)),
            hold: Some(Hold {
                remaining_ms: None,
                ..hold
            }),
        })
    }

    /// A held message ends at its hard end, and no message ends after it.
    pub fn is_consistent(&self) -> bool {
        self.hold.is_none_or(|h| {
            self.expires_at.0 <= h.hard_end.0
                && (h.remaining_ms.is_none() || self.expires_at == h.hard_end)
        })
    }
}

/// A compare-and-set change of one delivery's deadline. Its state does not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadlineWrite {
    pub delivery: DeliveryId,
    pub expected: Deadline,
    pub next: Deadline,
}

/// One compare-and-set change of a member's record, with its audit events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilityWrite {
    pub swarm: SwarmId,
    pub member: MemberId,
    /// The stored record must still equal this.
    pub expected: Option<AvailabilityRecord>,
    /// `None` ends the record: the member is `available`.
    pub next: Option<AvailabilityRecord>,
    /// The deadlines of the member's deliveries that change with the record.
    pub deadlines: Vec<DeadlineWrite>,
    pub audit: Vec<AuditEvent>,
    /// Wall time of the audit events.
    pub at: WallMs,
}

/// The availability records (SPEC §14.15), at most one per member.
pub trait AvailabilityStore {
    fn availability(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<AvailabilityRecord>, StoreError>;
    /// The records of the Swarm, by member.
    fn availabilities(&self, swarm: &SwarmId) -> Result<Vec<AvailabilityRecord>, StoreError>;
    /// The records of every Swarm whose wait has an end, earliest end first. With
    /// `due`, only those that end at or before it.
    fn waiting(&self, due: Option<WallMs>) -> Result<Vec<AvailabilityRecord>, StoreError>;
    /// Applies one change in its own transaction; [`StoreError::Conflict`] when the
    /// record or a deadline changed.
    fn write_availability(&mut self, write: AvailabilityWrite) -> Result<(), StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(retry_after_ms: Option<u64>, at: u64, id: &str) -> OutageReport {
        OutageReport {
            epoch: 3,
            report: ReportRef {
                id: ReportId::parse(id).unwrap(),
                digest: [1; 32],
            },
            reason: OutageReason::UsageLimit,
            retry_after_ms,
            at: WallMs(at),
        }
    }

    fn record(previous: Option<&AvailabilityRecord>, r: OutageReport) -> AvailabilityRecord {
        AvailabilityRecord::reported(
            SwarmId::from_u128(1),
            MemberId::parse("dev").unwrap(),
            previous,
            r,
        )
    }

    #[test]
    fn a_report_waits_probes_at_once_or_waits_without_an_end() {
        let timed = record(None, report(Some(500), 1_000, "a"));
        assert_eq!(timed.state, OutageState::Unavailable);
        assert_eq!(timed.wait_end, Some(WallMs(1_500)));
        assert!(!timed.wait_over(WallMs(1_499)));
        assert!(timed.wait_over(WallMs(1_500)));

        let now = record(None, report(Some(0), 1_000, "a"));
        assert_eq!((now.state, now.wait_end), (OutageState::Probing, None));

        let open = record(None, report(None, 1_000, "a"));
        assert_eq!(
            (open.state, open.wait_end),
            (OutageState::Unavailable, None)
        );
        assert!(!open.wait_over(WallMs(u64::MAX)));
        for r in [&timed, &now, &open] {
            assert!(r.is_consistent(), "{r:?}");
        }
    }

    #[test]
    fn a_wait_without_its_end_and_a_probe_with_one_are_not_consistent() {
        let timed = record(None, report(Some(500), 1_000, "a"));
        let open = record(None, report(None, 1_000, "a"));
        let now = record(None, report(Some(0), 1_000, "a"));
        let probe = Some(DeliveryId::from_u128(9));
        for (r, end, probe) in [
            // Nobody would ever try this member again.
            (&timed, None, None),
            (&open, timed.wait_end, None),
            (&now, timed.wait_end, None),
            (&timed, timed.wait_end, probe),
            (&open, None, probe),
        ] {
            let mut r = r.clone();
            (r.wait_end, r.probe) = (end, probe);
            assert!(!r.is_consistent(), "{r:?}");
        }
    }

    #[test]
    fn a_further_report_keeps_since_and_closes_the_probe() {
        let mut first = record(None, report(Some(0), 1_000, "a"));
        first.probe = Some(DeliveryId::from_u128(9));
        assert!(first.is_consistent());
        let next = record(Some(&first), report(Some(50), 2_000, "b"));
        assert_eq!(next.since, WallMs(1_000));
        assert_eq!(next.reported_at, WallMs(2_000));
        assert_eq!(next.wait_end, Some(WallMs(2_050)));
        assert_eq!(next.probe, None);
    }

    #[test]
    fn a_new_session_probes_without_a_report_id() {
        let r = record(None, report(None, 1_000, "a")).rebound(4);
        assert_eq!((r.state, r.epoch), (OutageState::Probing, 4));
        assert_eq!(r.report, None);
        assert_eq!(r.since, WallMs(1_000));
        assert!(r.is_consistent());
    }

    #[test]
    fn an_end_is_clamped_only_when_it_is_further_away_than_the_wait() {
        let r = record(None, report(Some(500), 10_000, "a"));
        assert_eq!(r.clamped(WallMs(10_000)), None);
        assert_eq!(r.clamped(WallMs(10_400)), None);
        let back = r.clamped(WallMs(9_999)).unwrap();
        assert_eq!(back.wait_end, Some(WallMs(10_499)));
        // A second start at the same time changes nothing more.
        assert_eq!(back.clamped(WallMs(9_999)), None);
        assert_eq!(record(None, report(None, 1, "a")).clamped(WallMs(0)), None);
    }

    const MINUTE: u64 = 60_000;

    fn deadline(minutes: u64) -> Deadline {
        Deadline {
            expires_at: WallMs(minutes.saturating_mul(MINUTE)),
            hold: None,
        }
    }

    /// The example of SPEC §14.15, in minutes since the admission at 10:00.
    #[test]
    fn only_time_in_which_a_message_is_not_held_is_used_up() {
        let at = |minutes: u64| WallMs(minutes * MINUTE);
        let end = |d: &Deadline| d.expires_at.0 / MINUTE;
        let day = 24 * 60;
        let first = deadline(30).held(WallMs(0), at(10)).unwrap();
        assert_eq!(end(&first), day);
        assert_eq!(first.hold.unwrap().remaining_ms, Some(20 * MINUTE));
        assert_eq!(first.held(WallMs(0), at(11)), None, "held once only");
        let back = first.released(at(180)).unwrap();
        assert_eq!(end(&back), 200);
        assert_eq!(back.released(at(181)), None, "released once only");
        let again = back.held(WallMs(0), at(185)).unwrap();
        assert_eq!(again.hold.unwrap().remaining_ms, Some(15 * MINUTE));
        assert_eq!(end(&again), day);
        assert_eq!(end(&again.released(at(300)).unwrap()), 315);
        // Back just before the hard end: the rest is cut off there.
        let late = again.released(at(day - 5)).unwrap();
        assert_eq!(end(&late), day);
        for d in [first, back, again, late] {
            assert!(d.is_consistent(), "{d:?}");
        }
    }

    #[test]
    fn a_longer_policy_deadline_is_the_hard_end_and_never_moves() {
        let two_days = 2 * 24 * 60;
        let held = deadline(two_days).held(WallMs(0), WallMs(MINUTE)).unwrap();
        assert_eq!(held.expires_at, WallMs(two_days * MINUTE));
        let back = held.released(WallMs(2 * MINUTE)).unwrap();
        assert_eq!(back.expires_at, WallMs(two_days * MINUTE));
        let again = back.held(WallMs(0), WallMs(3 * MINUTE)).unwrap();
        assert_eq!(again.hold.unwrap().hard_end, held.hold.unwrap().hard_end);
    }

    #[test]
    fn a_message_whose_time_is_over_is_not_held() {
        assert_eq!(deadline(30).held(WallMs(0), WallMs(30 * MINUTE)), None);
        let last = deadline(30).held(WallMs(0), WallMs(30 * MINUTE - 1));
        assert_eq!(last.unwrap().hold.unwrap().remaining_ms, Some(1));
    }

    #[test]
    fn inconsistent_records_are_detected() {
        let good = record(None, report(Some(500), 1_000, "a"));
        let probing_with_end = AvailabilityRecord {
            state: OutageState::Probing,
            ..good.clone()
        };
        let waiting_with_probe = AvailabilityRecord {
            probe: Some(DeliveryId::from_u128(1)),
            ..good.clone()
        };
        let end_without_wait = AvailabilityRecord {
            retry_after_ms: None,
            ..good.clone()
        };
        for bad in [probing_with_end, waiting_with_probe, end_without_wait] {
            assert!(!bad.is_consistent(), "{bad:?}");
        }
    }
}
