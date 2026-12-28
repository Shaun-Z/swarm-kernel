//! The selection of `driver.lease` as it was before it looked at each message once (H1-LEASE-COST).
//! It asks every recipient again after every lease, which is simple and slow. Tests run it beside
//! the real one, over the same views.

use std::cell::Cell;
use std::collections::BTreeMap;

use swarm_kernel_core::binding::may_lease_delivery;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState, DeliveryStatus, DriverTraits};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::fifo::{FifoEntry, eligible};
use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::traits::{DeliveryRecord, SessionRecord, TransitionWrite};

use super::super::super::domain::session_domain;
use super::super::{Grant, RESPONSE_OVERHEAD, SenderCheck, SwarmView, sender_allowed};
use crate::caller::Caller;
use crate::service::{Service, Store, audit};

/// What a test asks of the selection and learns about it.
#[derive(Clone, Debug, Default)]
pub struct SelectionTest {
    /// Run the old selection too, and panic when the two differ.
    pub compare: bool,
    /// How often they were compared.
    pub compared: u64,
    /// What the old selection met, and how often: so that a test can say what it covered.
    pub met: BTreeMap<&'static str, u64>,
    asked: Cell<u64>,
}

impl SelectionTest {
    fn meet(&mut self, what: &'static str) {
        let n = self.met.entry(what).or_default();
        *n = n.saturating_add(1);
    }

    pub(super) fn asked(&self) {
        self.asked.set(self.asked.get().saturating_add(1));
    }

    /// Since the last call of this: how often it was asked whether a sender may still write, and
    /// how often this thread copied the members of a Swarm for such a question.
    pub fn take_work(&self) -> (u64, u64) {
        (self.asked.take(), crate::members::CHAINS_READ.take())
    }
}

/// What the old selection gave: its answer, the leases, the lost ones and the log lines.
pub(super) struct Before {
    answer: Result<Option<SwarmId>, KernelError>,
    grants: Vec<Grant>,
    lost: Vec<TransitionWrite>,
    notes: Vec<String>,
    noted: usize,
}

impl SwarmView {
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

impl<S: Store> Service<S> {
    pub(super) fn selected_before(
        &mut self,
        caller: &Caller,
        max: usize,
        views: &[SwarmView],
    ) -> Option<Before> {
        if !self.selection_test.compare {
            return None;
        }
        let noted = self.notes.len();
        let (mut grants, mut lost) = (Vec::new(), Vec::new());
        let answer = self.old_select(caller, max, views.to_vec(), &mut grants, &mut lost);
        Some(Before {
            answer,
            grants,
            lost,
            notes: self.notes.split_off(noted),
            noted,
        })
    }

    #[allow(clippy::panic)]
    pub(super) fn compare_selection(
        &mut self,
        before: Option<Before>,
        answer: &Result<Option<SwarmId>, KernelError>,
        grants: &[Grant],
        lost: &[TransitionWrite],
    ) {
        let Some(before) = before else {
            return;
        };
        let notes = self.notes.get(before.noted..).unwrap_or_default();
        assert_eq!(&before.answer, answer, "another answer");
        assert_eq!(before.grants, grants, "other leases");
        assert_eq!(before.lost, lost, "others are lost");
        assert_eq!(before.notes, notes, "other log lines");
        self.selection_test.compared = self.selection_test.compared.saturating_add(1);
    }

    fn old_select(
        &mut self,
        caller: &Caller,
        max: usize,
        mut views: Vec<SwarmView>,
        grants: &mut Vec<Grant>,
        lost: &mut Vec<TransitionWrite>,
    ) -> Result<Option<SwarmId>, KernelError> {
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
                        self.selection_test.meet("no session");
                        continue;
                    };
                    if session.owner.driver() != driver {
                        self.selection_test.meet("another driver");
                        continue;
                    }
                    if !v.declares(session) {
                        self.selection_test.meet("another kind");
                        continue;
                    }
                    if !v.has_slot(session) {
                        self.selection_test.meet(if grants.is_empty() {
                            "no slot"
                        } else {
                            "no slot after a lease"
                        });
                        continue;
                    }
                    // A member that cannot work, or whose one probe is open, has no
                    // eligible delivery (SPEC §14.15).
                    if v.outages.get(recipient).is_some_and(|r| !r.may_lease()) {
                        let probe = grants.iter().any(|g| g.record.recipient == *recipient);
                        self.selection_test
                            .meet(if probe { "one probe" } else { "cannot work" });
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
                self.selection_test.meet("waits");
                let v = views.get_mut(vi).ok_or(KernelError::Internal)?;
                v.skipped.insert(di);
                continue;
            }
            if let Some((vi, di)) = denied {
                self.selection_test.meet("lost");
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
                self.selection_test.meet("stranded");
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
                self.selection_test.meet("too large");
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
            self.selection_test.meet("leased");
            if grants.iter().any(|g| g.record.recipient == d.recipient) {
                self.selection_test.meet("a second sender's");
            }
            if grants
                .last()
                .is_some_and(|g| g.record.message_id.swarm != swarm)
            {
                self.selection_test.meet("another swarm's");
            }
            grants.push(Grant {
                record: d,
                session,
                relied,
            });
        }
        Ok(None)
    }
}
