//! The timer pass (SPEC §7.1, §8). It can stop between two of its items and go on later, so that
//! requests need not wait for all of it. A request in between can change what the pass had
//! listed, so each item is read again right before its write.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use swarm_kernel_core::availability::AvailabilityRecord;
use swarm_kernel_core::deadline::passed;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{CredentialId, DeliveryId, IntentId, SwarmId};
use swarm_kernel_core::traits::{MonoMs, WallMs};

use crate::event::Event;
use crate::service::{Service, Store, Together, Wake, audit, holder_traits};

/// How far one call goes.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// A slice ends after this time, or after so many items, whichever comes first: a clock that
    /// stands still or goes back makes it no longer.
    slice_ms: u64,
    slice_items: usize,
    /// So many due deliveries are for one pass, and so many of one Swarm before the next one has
    /// its turn.
    of_swarm: usize,
    of_pass: usize,
}

impl Limits {
    const SLICE: Self = Self {
        slice_ms: 25,
        slice_items: 64,
        of_swarm: 64,
        of_pass: 512,
    };
    const NONE: Self = Self {
        slice_ms: u64::MAX,
        slice_items: usize::MAX,
        of_swarm: usize::MAX,
        of_pass: usize::MAX,
    };
}

/// When the timer wants to go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// After at most one request: the pass has not ended.
    GoOn,
    /// After at most one request: the pass has ended, and there is work for another one.
    Again,
    /// The pass has ended, and the next one begins after the usual interval.
    Later,
}

/// What a pass does, in this order (SPEC §14.15: leases, then deadlines, then waits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Leases,
    Deadlines,
    Waits,
    Credentials,
    Revoked,
    IntentLeases,
    Lifecycle,
    Rest,
}

impl Step {
    fn after(self) -> Option<Self> {
        Some(match self {
            Self::Leases => Self::Deadlines,
            Self::Deadlines => Self::Waits,
            Self::Waits => Self::Credentials,
            Self::Credentials => Self::Revoked,
            Self::Revoked => Self::IntentLeases,
            Self::IntentLeases => Self::Lifecycle,
            Self::Lifecycle => Self::Rest,
            Self::Rest => return None,
        })
    }
}

#[derive(Clone, Debug)]
enum Item {
    Lease(DeliveryId, u64),
    Deadline(DeliveryId),
    Wait(Box<AvailabilityRecord>),
    Credential(CredentialId),
    CredentialPrune,
    Attachments,
    Revoked(SwarmId),
    IntentLease(IntentId, u64),
    Lifecycle(SwarmId),
    LifecyclePrune,
    Retention,
    Extension,
    Wakes(BTreeSet<Wake>),
}

/// A pass that has begun.
#[derive(Clone, Debug)]
pub(crate) struct Pass {
    limits: Limits,
    /// The step whose items are in `items`.
    step: Step,
    items: VecDeque<Item>,
    /// Their lease ended in this pass. Their deadline is for the next one.
    lapsed: BTreeSet<DeliveryId>,
    turn: BTreeSet<SwarmId>,
    failed: BTreeSet<SwarmId>,
    /// Deadlines were left out for a limit, and whether one was settled.
    left: bool,
    settled: bool,
}

impl Pass {
    fn next(&self) -> Next {
        // Without one that was settled, a store that refuses to write would be asked again and
        // again without a pause.
        if self.left && self.settled {
            Next::Again
        } else {
            Next::Later
        }
    }
}

/// The deliveries of `due` that one pass settles: the first ones of each Swarm, the Swarms in turn
/// behind `last`, which becomes the last one whose turn it was. What room is left goes round
/// again. The second value says whether any are left out.
fn share(
    due: &[(SwarmId, DeliveryId)],
    limits: Limits,
    last: &mut Option<SwarmId>,
) -> (BTreeSet<DeliveryId>, bool) {
    if due.len() <= limits.of_pass {
        return (due.iter().map(|(_, id)| *id).collect(), false);
    }
    let mut of: BTreeMap<SwarmId, Vec<DeliveryId>> = BTreeMap::new();
    for (swarm, id) in due {
        of.entry(*swarm).or_default().push(*id);
    }
    let first = last.map_or(0, |l| of.keys().filter(|s| **s <= l).count());
    let mut round: VecDeque<(SwarmId, std::vec::IntoIter<DeliveryId>)> = of
        .into_iter()
        .map(|(s, ids)| (s, ids.into_iter()))
        .collect();
    round.rotate_left(first.min(round.len()));
    let mut out = BTreeSet::new();
    while out.len() < limits.of_pass
        && let Some((swarm, mut ids)) = round.pop_front()
    {
        let room = limits.of_pass.saturating_sub(out.len());
        out.extend(ids.by_ref().take(room.min(limits.of_swarm)));
        *last = Some(swarm);
        if !ids.as_slice().is_empty() {
            round.push_back((swarm, ids));
        }
    }
    (out, true)
}

impl<S: Store> Service<S> {
    /// Runs all due timers: lease lapses, message deadlines, and paced `delivery.available`
    /// events. Call it periodically; it never sleeps. Errors leave the affected delivery for
    /// the next tick.
    pub fn tick(&mut self) -> Result<Vec<Event>, KernelError> {
        // What is due is read again, so nothing of a pass that is under way is lost.
        self.under_way = None;
        Ok(Together::new(self).0.go_on(Limits::NONE).0)
    }

    /// Goes on with the timer pass, or begins one, for a short time. The events are those of
    /// what it did.
    pub fn slice(&mut self) -> (Vec<Event>, Next) {
        Together::new(self).0.go_on(Limits::SLICE)
    }

    fn go_on(&mut self, limits: Limits) -> (Vec<Event>, Next) {
        let now = self.now();
        let began = self.mono();
        let mut events = Vec::new();
        let mut pass = self.under_way.take().unwrap_or_else(|| Pass {
            limits,
            step: Step::Leases,
            items: self.leases_over(began),
            lapsed: BTreeSet::new(),
            turn: BTreeSet::new(),
            failed: BTreeSet::new(),
            left: false,
            settled: false,
        });
        let mut done = 0_usize;
        let next = loop {
            if let Some(item) = pass.items.pop_front() {
                self.work(&mut pass, item, now, &mut events);
                done = done.saturating_add(1);
                let took = self.mono().0.saturating_sub(began.0);
                if done >= limits.slice_items || took >= limits.slice_ms {
                    self.under_way = Some(pass);
                    break Next::GoOn;
                }
            } else if let Some(step) = pass.step.after() {
                self.end_step(&mut pass);
                pass.step = step;
                pass.items = self.list(&mut pass, now);
            } else {
                break pass.next();
            }
        };
        let stranded = std::mem::take(&mut self.stranded);
        events.extend(self.stranded_events(&stranded));
        self.contain_damage();
        events.extend(self.flush_available());
        self.keep_served(&mut events);
        (events, next)
    }

    fn end_step(&mut self, pass: &mut Pass) {
        if pass.step == Step::Lifecycle {
            let failed = std::mem::take(&mut pass.failed);
            self.turns.done(&pass.turn, failed);
        }
    }

    /// Timers stay registered until their change commits, so a failed read or write is retried
    /// on the next tick instead of being lost.
    fn leases_over(&self, mono: MonoMs) -> VecDeque<Item> {
        self.leases
            .iter()
            .filter(|(_, (_, deadline))| mono >= *deadline)
            .map(|(id, (epoch, _))| Item::Lease(*id, *epoch))
            .collect()
    }

    /// The items of `pass.step`.
    fn list(&mut self, pass: &mut Pass, now: WallMs) -> VecDeque<Item> {
        let mono = self.mono();
        match pass.step {
            Step::Leases => self.leases_over(mono),
            Step::Deadlines => self.deadlines_over(pass, now),
            // After the deadlines (SPEC §14.15): at the same instant a deadline wins.
            Step::Waits => (self.waits_over(now).into_iter())
                .map(|r| Item::Wait(Box::new(r)))
                .collect(),
            Step::Credentials => (self.credentials_over(now).into_iter())
                .map(Item::Credential)
                .chain([Item::CredentialPrune])
                .collect(),
            Step::Revoked => {
                pass.turn = self.in_turn(mono);
                [Item::Attachments]
                    .into_iter()
                    .chain(pass.turn.iter().copied().map(Item::Revoked))
                    .collect()
            }
            Step::IntentLeases => (self.intent_leases.iter())
                .filter(|(_, (_, deadline))| mono >= *deadline)
                .map(|(id, (epoch, _))| Item::IntentLease(*id, *epoch))
                .collect(),
            Step::Lifecycle => (pass.turn.iter().copied().map(Item::Lifecycle))
                .chain([Item::LifecyclePrune])
                .collect(),
            Step::Rest => [Item::Retention, Item::Extension]
                .into_iter()
                .chain(self.wakes_missed().into_iter().map(Item::Wakes))
                .collect(),
        }
    }

    fn deadlines_over(&mut self, pass: &mut Pass, now: WallMs) -> VecDeque<Item> {
        let due = match self.store.deliveries_due(now) {
            Ok(due) => due,
            // The rest of the pass does not depend on it.
            Err(e) => {
                self.notes.push(format!(
                    "deadlines not read ({}); retried by the timer",
                    KernelError::from(e).code()
                ));
                Vec::new()
            }
        };
        self.contain_damage();
        let due: Vec<(SwarmId, DeliveryId)> = due
            .iter()
            .filter(|d| {
                !pass.lapsed.contains(&d.delivery_id) && !self.is_damaged(&d.message_id.swarm)
            })
            .map(|d| (d.message_id.swarm, d.delivery_id))
            .collect();
        let (these, left) = share(&due, pass.limits, &mut self.settled_last);
        pass.left = left;
        // In the order of the list, which is the one of the sender (SPEC §7.1).
        due.into_iter()
            .filter(|(_, id)| these.contains(id))
            .map(|(_, id)| Item::Deadline(id))
            .collect()
    }

    fn work(&mut self, pass: &mut Pass, item: Item, now: WallMs, events: &mut Vec<Event>) {
        let mono = self.mono();
        match item {
            Item::Lease(id, epoch) => {
                if let Some(more) = self.lease_over(&id, epoch) {
                    pass.lapsed.insert(id);
                    events.extend(more);
                }
            }
            Item::Deadline(id) => {
                if let Some(more) = self.deadline_over(&id, now) {
                    pass.settled = true;
                    events.extend(more);
                }
            }
            Item::Wait(r) => self.end_wait(*r, now),
            Item::Credential(id) => self.record_expiry(&id, now),
            Item::CredentialPrune => self.credential_prune(now, mono),
            Item::Attachments => {
                self.drop_revoked_attachments();
                self.contain_damage();
            }
            Item::Revoked(s) => events.extend(self.revoked_over(&s)),
            Item::IntentLease(id, epoch) => self.intent_lease_over(&id, epoch, now),
            Item::Lifecycle(s) => match self.lifecycle_over(&s, now) {
                Some(more) => events.extend(more),
                None => {
                    pass.failed.insert(s);
                }
            },
            Item::LifecyclePrune => self.lifecycle_prune(now),
            Item::Retention => {
                self.retention(now, mono);
                // Full capability.check buckets carry no debt (Lead ruling #1709).
                self.check_budget
                    .evict_full(self.config.capability_check, mono);
                self.list_budget
                    .evict_full(self.config.capability_check, mono);
                self.report_budget
                    .evict_full(crate::rate::CheckRate::AVAILABILITY, mono);
            }
            Item::Extension => self.ext_tick(now, mono),
            Item::Wakes(these) => self.retry_wakes(these),
        }
    }

    /// Lapses the lease `epoch` of a delivery. `None` when it did not.
    fn lease_over(&mut self, id: &DeliveryId, epoch: u64) -> Option<Vec<Event>> {
        let (spent, events) = match self.lapse(id, epoch) {
            // The lease already ended another way: the timer is spent.
            Ok(None) => (true, None),
            Ok(Some(w)) => {
                let w = std::slice::from_ref(&w);
                match self.commit_transitions(w, Vec::new(), None) {
                    Ok(()) => (true, Some(self.committed_events(w))),
                    Err(_) => (false, None),
                }
            }
            // Spent as well: nothing settles a delivery of a Swarm that is not
            // served, and once it is served again its lease is revoked.
            Err(KernelError::CorruptStore(_)) => {
                self.contain_damage();
                (true, None)
            }
            Err(_) => (false, None),
        };
        // A request can have given a new lease since this one was listed.
        if spent && self.leases.get(id).is_some_and(|(e, _)| *e == epoch) {
            self.leases.remove(id);
        }
        events
    }

    /// Settles a delivery whose deadline has come. `None` when it did not: deadlines are
    /// re-derived from the store in each pass, so a failed read or write is simply tried again.
    /// It stops no other delivery.
    fn deadline_over(&mut self, id: &DeliveryId, now: WallMs) -> Option<Vec<Event>> {
        let Ok(d) = self.store.delivery(id) else {
            self.contain_damage();
            return None;
        };
        // It is as when it was listed, or somebody was faster.
        let d = d.filter(|d| {
            let state = d.status.state;
            let open = matches!(state, DeliveryState::Queued | DeliveryState::Dispatching)
                || (state == DeliveryState::Uncertain && d.domain.stranded);
            open && passed(now, d.expires_at) && !self.is_damaged(&d.message_id.swarm)
        })?;
        let note = audit("delivery.deadline", d.delivery_id.to_string());
        // A stranded `uncertain` delivery expires with `outcome_unknown` kept
        // (SPEC §15.9); every other one meets the §8 deadline.
        let event = if d.status.state == DeliveryState::Uncertain {
            DeliveryEvent::StrandedDeadline
        } else {
            DeliveryEvent::Deadline
        };
        match self.plan(&d, event, holder_traits(&d), note) {
            Ok(w) => {
                let w = w?;
                let w = std::slice::from_ref(&w);
                self.commit_transitions(w, Vec::new(), None).ok()?;
                Some(self.committed_events(w))
            }
            Err(_) => {
                self.contain_damage();
                None
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        of_swarm: 2,
        of_pass: 6,
        ..Limits::SLICE
    };

    fn swarm(n: u128) -> SwarmId {
        SwarmId::from_u128(n)
    }

    /// The numbers of `of` say how many each Swarm has. The first of a Swarm has the lowest ID.
    fn due(of: &[u128]) -> Vec<(SwarmId, DeliveryId)> {
        let mut all = Vec::new();
        for (s, many) in (1..).zip(of) {
            for n in 0..*many {
                all.push((swarm(s), DeliveryId::from_u128(s * 1_000 + n)));
            }
        }
        all
    }

    fn many(out: &BTreeSet<DeliveryId>, of: &[u128]) -> Vec<usize> {
        let has = |s: u128| {
            let from = DeliveryId::from_u128(s * 1_000);
            out.range(from..DeliveryId::from_u128(s * 1_000 + 999))
                .count()
        };
        (1..).zip(of).map(|(s, _)| has(s)).collect()
    }

    #[test]
    fn what_fits_is_taken_whole() {
        let mut last = None;
        let all = due(&[5, 0, 1]);
        let (out, left) = share(&all, LIMITS, &mut last);
        assert_eq!((out.len(), left, last), (6, false, None));
        assert_eq!(share(&[], LIMITS, &mut last), (BTreeSet::new(), false));
    }

    #[test]
    fn what_a_swarm_does_not_need_goes_round() {
        let of = [1, 9, 2];
        let mut last = None;
        let (out, left) = share(&due(&of), LIMITS, &mut last);
        assert!(left);
        assert_eq!(many(&out, &of), [1, 3, 2]);
        assert!(
            out.contains(&DeliveryId::from_u128(2_002)),
            "the first ones"
        );
        assert_eq!(last, Some(swarm(2)));
    }

    #[test]
    fn the_next_pass_begins_behind_the_last_swarm() {
        let of = [9, 9, 9, 9, 9];
        let mut last = None;
        let mut had = [0; 5];
        for want in [[2, 2, 2, 0, 0], [2, 0, 0, 2, 2], [0, 2, 2, 2, 0]] {
            let (out, _) = share(&due(&of), LIMITS, &mut last);
            assert_eq!(many(&out, &of), want);
            had = std::array::from_fn(|n| had[n] + want[n]);
        }
        assert!(had.iter().all(|n| *n >= 2), "{had:?}");
        // The last one is gone meanwhile, and nobody stands behind it.
        last = Some(swarm(99));
        assert_eq!(
            many(&share(&due(&of), LIMITS, &mut last).0, &of),
            [2, 2, 2, 0, 0]
        );
    }
}
