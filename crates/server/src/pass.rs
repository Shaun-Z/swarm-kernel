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
use crate::settle::RETRY_MS;

/// How far one call goes.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// A slice ends after this time, or after so many items, whichever comes first: a clock that
    /// stands still or goes back makes it no longer.
    slice_ms: u64,
    slice_items: usize,
    /// So many leases that are over are for one pass, as many deadlines, and so on for each kind
    /// that [`Service::shared`] shares out; and so many of one Swarm before the next one has its
    /// turn.
    of_swarm: usize,
    of_pass: usize,
    /// How long a Swarm is left alone whose leases could not lapse (SPEC §14.2).
    retry_ms: u64,
}

impl Limits {
    const SLICE: Self = Self {
        slice_ms: 25,
        slice_items: 64,
        of_swarm: 64,
        of_pass: 256,
        retry_ms: RETRY_MS,
    };
    const NONE: Self = Self {
        slice_ms: u64::MAX,
        slice_items: usize::MAX,
        of_swarm: usize::MAX,
        of_pass: usize::MAX,
        retry_ms: 0,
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

/// A lease that is out: its epoch, when it is over, and the Swarm it is of.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timer {
    pub(crate) epoch: u64,
    pub(crate) ends: MonoMs,
    pub(crate) swarm: SwarmId,
}

/// What a pass does, in this order (SPEC §14.15: leases, then deadlines, then waits).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Step {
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
    Lease(SwarmId, DeliveryId, u64),
    Deadline(SwarmId, DeliveryId),
    Wait(Box<AvailabilityRecord>),
    Credential(SwarmId, CredentialId),
    CredentialPrune,
    Attachments,
    Revoked(SwarmId),
    IntentLease(SwarmId, IntentId, u64),
    Lifecycle(SwarmId),
    LifecyclePrune,
    Retention,
    Extension,
    Wakes(BTreeSet<Wake>),
}

impl Item {
    /// The Swarm that it is of. The others are of no single one, and touch no lease.
    fn swarm(&self) -> Option<SwarmId> {
        match self {
            Self::Lease(s, ..)
            | Self::Deadline(s, _)
            | Self::Credential(s, _)
            | Self::Revoked(s)
            | Self::IntentLease(s, ..)
            | Self::Lifecycle(s) => Some(*s),
            Self::Wait(r) => Some(r.swarm),
            Self::Wakes(these) => these.first().and_then(Wake::of),
            Self::CredentialPrune
            | Self::Attachments
            | Self::LifecyclePrune
            | Self::Retention
            | Self::Extension => None,
        }
    }
}

/// A pass that has begun.
#[derive(Clone, Debug)]
pub(crate) struct Pass {
    limits: Limits,
    /// When it began. A lease, a deadline or a wait that ends later is for the next pass:
    /// otherwise a deadline could be settled before a lease that ends at the same instant, only
    /// because the leases were listed earlier (SPEC §7.1, §14.15).
    began: (WallMs, MonoMs),
    /// The step whose items are in `items`.
    step: Step,
    items: VecDeque<Item>,
    /// Their lease ended in this pass, or it is over and was left out. Their deadline is for a
    /// later one.
    lapsed: BTreeSet<DeliveryId>,
    turn: BTreeSet<SwarmId>,
    /// A closed connection had left leases there that had not lapsed, or the events of that were
    /// not sent, when a slice began. All that is due there is for the next pass, also when they
    /// are settled before this one ends: otherwise a later step could come before an earlier one.
    without: BTreeSet<SwarmId>,
    /// They are for the next pass again.
    failed: BTreeSet<SwarmId>,
    /// Timers were left out for a limit, and whether one that was not is done with.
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

/// Which timers of `due`, by their place there, one pass settles: the oldest ones of each Swarm,
/// the Swarms in turn behind `last`, which becomes the last one whose turn it was. What room is
/// left goes round again.
fn share(due: &[(SwarmId, u64)], limits: Limits, last: &mut Option<SwarmId>) -> BTreeSet<usize> {
    if due.len() <= limits.of_pass {
        return (0..due.len()).collect();
    }
    let mut oldest: Vec<(u64, usize)> = due.iter().map(|(_, end)| *end).zip(0..).collect();
    oldest.sort_unstable();
    let mut of: BTreeMap<SwarmId, Vec<usize>> = BTreeMap::new();
    for (_, n) in oldest {
        if let Some((swarm, _)) = due.get(n) {
            of.entry(*swarm).or_default().push(n);
        }
    }
    let first = last.map_or(0, |l| of.keys().filter(|s| **s <= l).count());
    let mut round: VecDeque<(SwarmId, std::vec::IntoIter<usize>)> = of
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
    out
}

impl<S: Store> Service<S> {
    /// Runs all due timers: lease lapses, message deadlines, and paced `delivery.available`
    /// events. Call it periodically; it never sleeps. Errors leave the affected delivery for
    /// the next tick.
    pub fn tick(&mut self) -> Result<Vec<Event>, KernelError> {
        // What is due is read again, so nothing of a pass that is under way is lost.
        self.under_way = None;
        let mut events = Vec::new();
        while self.is_settling() {
            events.extend(self.settle_some());
        }
        events.extend(Together::new(self).0.go_on(Limits::NONE).0);
        Ok(events)
    }

    /// Goes on with the timer pass, or begins one, for a short time. The events are those of
    /// what it did. It leaves out the Swarms of a closed connection that are not settled.
    pub fn slice(&mut self) -> (Vec<Event>, Next) {
        Together::new(self).0.go_on(Limits::SLICE)
    }

    fn go_on(&mut self, limits: Limits) -> (Vec<Event>, Next) {
        let now = self.now();
        let began = self.mono();
        let mut events = Vec::new();
        let new = self.under_way.is_none();
        let mut pass = self.under_way.take().unwrap_or_else(|| Pass {
            limits,
            began: (now, began),
            step: Step::Leases,
            items: VecDeque::new(),
            lapsed: BTreeSet::new(),
            turn: BTreeSet::new(),
            without: BTreeSet::new(),
            failed: BTreeSet::new(),
            left: false,
            settled: false,
        });
        pass.without.extend(self.unsettled.open());
        if new {
            pass.items = self.list(&mut pass, now);
        }
        let mut done = 0_usize;
        self.in_pass = true;
        let next = loop {
            if let Some(item) = pass.items.pop_front() {
                // It is listed again: nothing was changed.
                if item.swarm().is_some_and(|s| pass.without.contains(&s)) {
                    continue;
                }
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
                self.unsettled.passed(&pass.without);
                break if self.unsettled.owes() {
                    Next::Again
                } else {
                    pass.next()
                };
            }
        };
        self.in_pass = false;
        let stranded = std::mem::take(&mut self.stranded);
        events.extend(self.stranded_events(&stranded));
        self.contain_damage();
        events.extend(self.flush_available());
        self.keep_served(&mut events);
        (events, next)
    }

    fn end_step(&mut self, pass: &mut Pass) {
        if pass.step == Step::Lifecycle {
            let mut failed = std::mem::take(&mut pass.failed);
            failed.extend(pass.turn.intersection(&pass.without));
            self.turns.done(&pass.turn, failed);
        }
    }

    /// What this pass settles of `due`, in the same order, and what it leaves to the next one.
    /// Each timer has its Swarm and the time when it was over.
    fn shared<T>(&mut self, pass: &mut Pass, due: Vec<(SwarmId, u64, T)>) -> (Vec<T>, Vec<T>) {
        let of: Vec<(SwarmId, u64)> = due.iter().map(|(s, end, _)| (*s, *end)).collect();
        let mut last = self.settled_last.get(&pass.step).copied();
        let these = share(&of, pass.limits, &mut last);
        self.settled_last.extend(last.map(|s| (pass.step, s)));
        let (now, later): (Vec<_>, Vec<_>) =
            (due.into_iter().enumerate()).partition(|(n, _)| these.contains(n));
        pass.left |= !later.is_empty();
        let only = |these: Vec<(usize, (SwarmId, u64, T))>| {
            these.into_iter().map(|(_, (_, _, item))| item).collect()
        };
        (only(now), only(later))
    }

    /// Timers stay registered until their change commits, so a failed read or write is retried
    /// on the next tick instead of being lost.
    fn leases_over(&mut self, pass: &mut Pass, mono: MonoMs) -> VecDeque<Item> {
        let due = (self.leases.iter())
            .filter(|(_, t)| mono >= t.ends && !pass.without.contains(&t.swarm))
            .map(|(id, t)| (t.swarm, t.ends.0, (t.swarm, *id, t.epoch)))
            .collect();
        let (these, later) = self.shared(pass, due);
        pass.lapsed.extend(later.into_iter().map(|(_, id, _)| id));
        (these.into_iter())
            .map(|(swarm, id, epoch)| Item::Lease(swarm, id, epoch))
            .collect()
    }

    fn intent_leases_over(&mut self, pass: &mut Pass, mono: MonoMs) -> VecDeque<Item> {
        let due = (self.intent_leases.iter())
            .filter(|(_, t)| mono >= t.ends && !pass.without.contains(&t.swarm))
            .map(|(id, t)| (t.swarm, t.ends.0, (t.swarm, *id, t.epoch)))
            .collect();
        let (these, later) = self.shared(pass, due);
        // The lifecycle of a Swarm comes after its intent leases, so it waits with them.
        pass.failed.extend(later.into_iter().map(|(s, ..)| s));
        (these.into_iter())
            .map(|(swarm, id, epoch)| Item::IntentLease(swarm, id, epoch))
            .collect()
    }

    /// The items of `pass.step`.
    fn list(&mut self, pass: &mut Pass, now: WallMs) -> VecDeque<Item> {
        let mono = self.mono();
        match pass.step {
            Step::Leases => self.leases_over(pass, pass.began.1),
            Step::Deadlines => self.deadlines_over(pass, pass.began.0),
            // After the deadlines (SPEC §14.15): at the same instant a deadline wins.
            Step::Waits => {
                let due = (self.waits_over(now, pass.began.0).into_iter())
                    .filter(|r| !self.is_damaged(&r.swarm) && !pass.without.contains(&r.swarm))
                    .map(|r| (r.swarm, r.wait_end.map_or(0, |end| end.0), r))
                    .collect();
                let (these, _) = self.shared(pass, due);
                (these.into_iter())
                    .map(|r| Item::Wait(Box::new(r)))
                    .collect()
            }
            Step::Credentials => (self.credentials_over(pass.began.0).into_iter())
                .map(|(swarm, id)| Item::Credential(swarm, id))
                .chain([Item::CredentialPrune])
                .collect(),
            Step::Revoked => {
                pass.turn = self.in_turn(mono);
                [Item::Attachments]
                    .into_iter()
                    .chain(pass.turn.iter().copied().map(Item::Revoked))
                    .collect()
            }
            Step::IntentLeases => self.intent_leases_over(pass, pass.began.1),
            Step::Lifecycle => (pass.turn.iter().copied())
                .filter(|s| !pass.failed.contains(s))
                .map(Item::Lifecycle)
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
        let due = due
            .iter()
            .filter(|d| {
                let swarm = &d.message_id.swarm;
                !pass.lapsed.contains(&d.delivery_id)
                    && !pass.without.contains(swarm)
                    && !self.is_damaged(swarm)
            })
            .map(|d| {
                (
                    d.message_id.swarm,
                    d.expires_at.0,
                    (d.message_id.swarm, d.delivery_id),
                )
            })
            .collect();
        // In the order of the list, which is the one of the sender (SPEC §7.1).
        let (these, _) = self.shared(pass, due);
        (these.into_iter())
            .map(|(swarm, id)| Item::Deadline(swarm, id))
            .collect()
    }

    fn work(&mut self, pass: &mut Pass, item: Item, now: WallMs, events: &mut Vec<Event>) {
        let mono = self.mono();
        match item {
            Item::Lease(_, id, epoch) => {
                let (spent, more) = self.lease_over(&id, epoch);
                pass.settled |= spent;
                if let Some(more) = more {
                    pass.lapsed.insert(id);
                    events.extend(more);
                }
            }
            Item::Deadline(_, id) => {
                if let Some(more) = self.deadline_over(&id, now) {
                    pass.settled = true;
                    events.extend(more);
                }
            }
            Item::Wait(r) => pass.settled |= self.end_wait(*r, now),
            Item::Credential(_, id) => self.record_expiry(&id, now),
            Item::CredentialPrune => self.credential_prune(now, mono),
            Item::Attachments => {
                self.drop_revoked_attachments(&pass.without);
                self.contain_damage();
            }
            Item::Revoked(s) => events.extend(self.revoked_over(&s, pass.limits.retry_ms)),
            Item::IntentLease(_, id, epoch) => {
                pass.settled |= self.intent_lease_over(&id, epoch, now);
            }
            Item::Lifecycle(s) => match self.lifecycle_over(&s, now, pass.began.0) {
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

    /// Lapses the lease `epoch` of a delivery. Whether its timer is done with, and the events of
    /// the lapse, if it did.
    fn lease_over(&mut self, id: &DeliveryId, epoch: u64) -> (bool, Option<Vec<Event>>) {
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
        if spent && self.leases.get(id).is_some_and(|t| t.epoch == epoch) {
            self.leases.remove(id);
        }
        (spent, events)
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

    /// The numbers of `of` say how many each Swarm has. The first of a Swarm is the oldest.
    fn due(of: &[u64]) -> Vec<(SwarmId, u64)> {
        (1..)
            .zip(of)
            .flat_map(|(s, many)| (0..*many).map(move |n| (swarm(s), n)))
            .collect()
    }

    fn many(out: &BTreeSet<usize>, of: &[u64]) -> Vec<usize> {
        let due = due(of);
        let has = |s: u128| out.iter().filter(|n| due[**n].0 == swarm(s)).count();
        (1..).zip(of).map(|(s, _)| has(s)).collect()
    }

    #[test]
    fn what_fits_is_taken_whole() {
        let mut last = None;
        let out = share(&due(&[5, 0, 1]), LIMITS, &mut last);
        assert_eq!((out.len(), last), (6, None));
        assert_eq!(share(&[], LIMITS, &mut last), BTreeSet::new());
    }

    #[test]
    fn what_a_swarm_does_not_need_goes_round() {
        let of = [1, 9, 2];
        let mut last = None;
        let out = share(&due(&of), LIMITS, &mut last);
        assert_eq!(many(&out, &of), [1, 3, 2]);
        assert_eq!(last, Some(swarm(2)));
    }

    #[test]
    fn the_oldest_ones_of_a_swarm_come_first() {
        let mut all = due(&[9]);
        all.reverse();
        let out = share(&all, LIMITS, &mut None);
        assert!(out.iter().all(|n| all[*n].1 < 6), "{out:?}");
        assert_eq!(out.len(), 6);
    }

    #[test]
    fn the_next_pass_begins_behind_the_last_swarm() {
        let of = [9, 9, 9, 9, 9];
        let mut last = None;
        let mut had = [0; 5];
        for want in [[2, 2, 2, 0, 0], [2, 0, 0, 2, 2], [0, 2, 2, 2, 0]] {
            let out = share(&due(&of), LIMITS, &mut last);
            assert_eq!(many(&out, &of), want);
            had = std::array::from_fn(|n| had[n] + want[n]);
        }
        assert!(had.iter().all(|n| *n >= 2), "{had:?}");
        // The last one is gone meanwhile, and nobody stands behind it.
        last = Some(swarm(99));
        assert_eq!(
            many(&share(&due(&of), LIMITS, &mut last), &of),
            [2, 2, 2, 0, 0]
        );
    }
}
