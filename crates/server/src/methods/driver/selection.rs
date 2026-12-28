//! Which deliveries a `driver.lease` gives out (SPEC §7.1).
//!
//! One delivery is selected at a time, until `max` or nothing is eligible. A recipient's
//! candidate is its round-robin choice: the eligible FIFO head whose sender was leased to that
//! recipient least recently (never counts as least recent), ties by local admission order. Among
//! all recipients' candidates the earliest in local admission order wins; a recipient blocked by
//! its pool cap is skipped. Everything is as if it were evaluated again after each selection.
//!
//! Nothing that a decision reads changes during the call, except for what the call itself has
//! given out: the views are borrowed and stay as they are. So a delivery is looked at once.
//! - A leased one blocks its pair, and so does one that waits or never fits: nothing of the pair
//!   comes after it.
//! - After one that leaves `queued` without a lease, the next of its pair takes its place.
//! - Pools only fill up. A recipient that finds no slot gets nothing more.

use std::collections::{BTreeMap, BTreeSet, btree_map};

use swarm_kernel_core::binding::may_lease_delivery;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{MemberId, PoolId, SessionId, SwarmId};
use swarm_kernel_core::lineage::Effective;
use swarm_kernel_core::traits::{DeliveryRecord, SessionRecord, TransitionWrite};

use super::super::domain::session_domain;
use super::{Grant, RESPONSE_OVERHEAD, SenderCheck, SwarmView, leased_traits, sender_allowed_by};
use crate::caller::Caller;
use crate::service::{Service, Store, audit};

#[cfg(feature = "test-fixtures")]
mod before;
#[cfg(feature = "test-fixtures")]
pub use before::SelectionTest;

/// A message that a recipient can get next: when its sender was last leased to the recipient,
/// its place in the local admission order, and its index in the view.
type Ready = (u64, u64, usize);

/// The slots of one Swarm's pools, with those that this call takes.
struct Slots<'a> {
    view: &'a SwarmView,
    occupied: BTreeSet<SessionId>,
    used: BTreeMap<PoolId, u32>,
}

impl<'a> Slots<'a> {
    fn new(view: &'a SwarmView) -> Self {
        let mut this = Self {
            view,
            occupied: BTreeSet::new(),
            used: BTreeMap::new(),
        };
        for s in &view.sessions {
            if view.occupied.contains(&s.session_id) {
                this.take(s);
            }
        }
        this
    }

    fn take(&mut self, session: &SessionRecord) {
        if self.occupied.insert(session.session_id)
            && let Some(pool) = self.view.pool_of(session)
        {
            let used = self.used.entry(pool).or_default();
            *used = used.saturating_add(1);
        }
    }

    /// A recipient the driver last reported `running` or `awaiting_permission`
    /// needs no extra slot (the harness queues the delivery into its run). Any other
    /// recipient, including an `initializing` one or one occupied only by a
    /// `dispatching` or `handed_off` hold, needs its pool's occupied count, which
    /// counts itself when occupied, below the cap (SPEC §7.1, f5aedfd, §15.6). A
    /// member without a pool, and a pool absent from the caps, is uncapped.
    fn has(&self, session: &SessionRecord) -> bool {
        if self.view.in_run.contains(&session.session_id) {
            return true;
        }
        let Some(pool) = self.view.pool_of(session) else {
            return true;
        };
        let caps = &self.view.members.policy.concurrency().pools;
        let used = self.used.get(&pool).copied().unwrap_or(0);
        caps.get(&pool).is_none_or(|cap| used < *cap)
    }
}

/// What a member can still get in this call.
struct Recipient<'a> {
    view: usize,
    session: &'a SessionRecord,
    /// The messages of each sender behind the one in `ready`, the next one last.
    behind: BTreeMap<&'a MemberId, Vec<usize>>,
    ready: BTreeSet<Ready>,
}

impl<'a> Recipient<'a> {
    /// The next message of `sender`, if its state lets it go.
    fn advance(&mut self, view: &'a SwarmView, sender: &MemberId) {
        let Some(line) = self.behind.get_mut(sender) else {
            return;
        };
        let Some((i, d)) = line.pop().and_then(|i| Some((i, view.pending.get(i)?))) else {
            return;
        };
        if d.status.state == DeliveryState::Queued && !view.skipped.contains(&i) {
            let last = (view.lanes.get(&d.recipient)).and_then(|l| l.get(sender).copied());
            self.ready.insert((last.unwrap_or(0), d.admission_order, i));
        }
    }
}

/// The recipients that this connection may lease to, in the order in which they are asked.
fn recipients<'a>(caller: &Caller, views: &'a [SwarmView]) -> Vec<Recipient<'a>> {
    let driver = caller.driver_id();
    let mut all = Vec::new();
    for (n, view) in views.iter().enumerate() {
        let mut sessions: BTreeMap<&MemberId, &SessionRecord> = BTreeMap::new();
        for s in &view.sessions {
            if let btree_map::Entry::Vacant(e) = sessions.entry(&s.member)
                && s.in_force()
                && view.members.owns(s)
            {
                e.insert(s);
            }
        }
        let mut lines: BTreeMap<&MemberId, BTreeMap<&MemberId, Vec<usize>>> = BTreeMap::new();
        for (i, d) in view.pending.iter().enumerate() {
            let line = lines.entry(&d.recipient).or_default();
            line.entry(&d.sender).or_default().push(i);
        }
        for (recipient, mut behind) in lines {
            let Some(&session) = sessions.get(recipient) else {
                continue;
            };
            // A member that cannot work, or whose one probe is open, has no eligible
            // delivery (SPEC §14.15).
            let may_work = (view.outages.get(recipient)).is_none_or(|r| r.may_lease());
            if session.owner.driver() != driver || !view.declares(session) || !may_work {
                continue;
            }
            for line in behind.values_mut() {
                line.sort_by_key(|i| {
                    let seq = view.pending.get(*i).map(|d| d.message_id.origin_seq);
                    std::cmp::Reverse((seq, *i))
                });
            }
            let senders: Vec<&MemberId> = behind.keys().copied().collect();
            let mut r = Recipient {
                view: n,
                session,
                behind,
                ready: BTreeSet::new(),
            };
            for sender in senders {
                r.advance(view, sender);
            }
            all.push(r);
        }
    }
    all
}

impl<S: Store> Service<S> {
    /// Selects up to `max` deliveries. Heads whose sender lost authorization are planned to
    /// leave `queued`.
    ///
    /// Returns the Swarm of an item whose records are damaged or missing: the selection
    /// then counts for nothing.
    pub(super) fn select_from(
        &mut self,
        caller: &Caller,
        max: usize,
        views: &[SwarmView],
        grants: &mut Vec<Grant>,
        lost: &mut Vec<TransitionWrite>,
    ) -> Result<Option<SwarmId>, KernelError> {
        #[cfg(feature = "test-fixtures")]
        let expected = self.selected_before(caller, max, views);
        let selected = self.select(caller, max, views, grants, lost);
        #[cfg(feature = "test-fixtures")]
        self.compare_selection(expected, &selected, grants, lost);
        selected
    }

    fn select(
        &mut self,
        caller: &Caller,
        max: usize,
        views: &[SwarmView],
        grants: &mut Vec<Grant>,
        lost: &mut Vec<TransitionWrite>,
    ) -> Result<Option<SwarmId>, KernelError> {
        let effective: Vec<Effective<'_>> = views.iter().map(|v| v.members.effective()).collect();
        let mut slots: Vec<Slots<'_>> = views.iter().map(Slots::new).collect();
        let mut recipients = recipients(caller, views);
        // Whose candidate is not known (any more), and the candidates by admission order.
        let mut open: BTreeSet<usize> = (0..recipients.len()).collect();
        let mut candidates: BTreeSet<(u64, usize, usize)> = BTreeSet::new();
        while grants.len() < max {
            while let Some(n) = open.pop_first() {
                let r = recipients.get_mut(n).ok_or(KernelError::Internal)?;
                let v = views.get(r.view).ok_or(KernelError::Internal)?;
                if !slots.get(r.view).is_some_and(|s| s.has(r.session)) {
                    continue;
                }
                while let Some(&next) = r.ready.first() {
                    let (_, order, i) = next;
                    let d = v.pending.get(i).ok_or(KernelError::Internal)?;
                    let members = effective.get(r.view).ok_or(KernelError::Internal)?;
                    match self.may_still_send(v, members, d) {
                        SenderCheck::Allowed(_) => {
                            candidates.insert((order, n, i));
                            break;
                        }
                        SenderCheck::Waits => {
                            r.ready.remove(&next);
                        }
                        SenderCheck::Lost => {
                            r.ready.remove(&next);
                            let note =
                                audit("delivery.authorization_lost", d.delivery_id.to_string());
                            let event = DeliveryEvent::AuthorizationLost;
                            match self.plan(d, event, leased_traits(d), note) {
                                Ok(Some(w)) => lost.push(w),
                                Ok(None) => return Err(KernelError::Internal),
                                Err(KernelError::CorruptStore(_)) => {
                                    return Ok(Some(d.message_id.swarm));
                                }
                                Err(e) => return Err(e),
                            }
                            r.advance(v, &d.sender);
                        }
                    }
                }
            }
            let Some((_, n, i)) = candidates.pop_first() else {
                break;
            };
            let r = recipients.get_mut(n).ok_or(KernelError::Internal)?;
            let v = views.get(r.view).ok_or(KernelError::Internal)?;
            let d = v.pending.get(i).ok_or(KernelError::Internal)?;
            let slots = slots.get_mut(r.view).ok_or(KernelError::Internal)?;
            // Another lease of this call can have taken the last slot of its pool.
            if !slots.has(r.session) {
                continue;
            }
            // Whatever becomes of it, it is not looked at again.
            r.ready.pop_first();
            open.insert(n);
            // A bound delivery is leased only in its own domain (SPEC §15.9). One the
            // session changes did not strand (a record without a domain, from before
            // store version 14) is stranded here, never leased into a guessed one.
            let swarm = d.message_id.swarm;
            let target = match self.decoded(&swarm, "session", session_domain(r.session)) {
                Ok(target) => target.ok_or(KernelError::Internal)?,
                Err(_) => return Ok(Some(swarm)),
            };
            if !may_lease_delivery(d.status, &d.domain, &target) {
                match self.strand_write(d, self.wall_now(), "lease") {
                    Ok(w) => lost.push(w),
                    Err(KernelError::CorruptStore(_)) => return Ok(Some(swarm)),
                    Err(e) => return Err(e),
                }
                r.advance(v, &d.sender);
                continue;
            }
            // An item that could never fit (max_frame lowered after its admission) is
            // skipped without counting against `max`. It stays queued, so its pair's later
            // messages stay behind it (FIFO, SPEC §7, f416c6e).
            let size = match self.lease_size(caller, d, r.session) {
                Ok(size) => size,
                Err(KernelError::CorruptStore(_)) => return Ok(Some(swarm)),
                Err(e) => return Err(e),
            };
            if size.saturating_add(RESPONSE_OVERHEAD) > self.config.max_frame {
                self.note_oversized(d, size);
                continue;
            }
            let members = effective.get(r.view).ok_or(KernelError::Internal)?;
            let SenderCheck::Allowed(relied) = self.may_still_send(v, members, d) else {
                return Err(KernelError::Internal);
            };
            slots.take(r.session);
            // Its probe is open now, and it gets no second one.
            if v.outages.contains_key(&d.recipient) {
                open.remove(&n);
            }
            grants.push(Grant {
                record: d.clone(),
                session: r.session.clone(),
                relied,
            });
        }
        Ok(None)
    }

    /// Whether the sender of `d` may still write to its recipient.
    fn may_still_send(
        &self,
        view: &SwarmView,
        members: &Effective<'_>,
        d: &DeliveryRecord,
    ) -> SenderCheck {
        #[cfg(feature = "test-fixtures")]
        self.selection_test.asked();
        sender_allowed_by(&view.members, members, &view.live, d)
    }
}
