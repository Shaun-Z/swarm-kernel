//! SPEC §15.9 "Deduplication domain": every delivery lease records the leasing
//! principal and the recipient session's `(kind, handle)`. A delivery that may have
//! been handed off is bound to that domain; when the recipient's current session
//! leaves it, the delivery is stranded (`uncertain`, `owner_changed`, the permanent
//! mark, `outcome_unknown` kept) and settles only by evidence for its open lease, its
//! deadline or `abandon`. The pure rules are in `swarm_kernel_core::binding`.

use std::collections::BTreeMap;

use swarm_kernel_core::binding::{
    Binding, DedupDomain, DeliveryDomain, DomainCheck, check_domain, stranded_expiry_due,
};
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState, SENDER_ENDED, transition};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{DeliveryId, MemberId};
use swarm_kernel_core::lineage::LifecycleWrite;
use swarm_kernel_core::traits::{
    DeliveryRecord, SessionRecord, StoreError, TransitionWrite, WallMs,
};
use swarm_kernel_proto::wire::DriverBinding;

use crate::damage::{Unreadable, unreadable};
use crate::event::Event;
use crate::service::{Service, Store, audit, holder_traits};

/// The deduplication domain a lease to `session` records: its owner and binding.
/// `None` for a pull-only session, which nothing leases.
pub(crate) fn session_domain(session: &SessionRecord) -> Result<Option<DedupDomain>, Unreadable> {
    let binding: DriverBinding = serde_json::from_slice(&session.binding).map_err(unreadable)?;
    let binding: Binding = binding.to_core();
    Ok(DedupDomain::of_session(&session.owner, &binding))
}

/// A delivery that a committed change stranded or expired first, for its events.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stranded {
    pub delivery: DeliveryId,
    /// Its stored state before the change was `queued`.
    pub was_queued: bool,
}

/// `d` as `write` leaves it.
fn left_by(write: &LifecycleWrite, d: &DeliveryRecord) -> DeliveryRecord {
    let mut left = d.clone();
    let planned = write
        .deliveries
        .iter()
        .find(|w| w.delivery_id == d.delivery_id);
    if let Some(w) = planned {
        left.status = w.next;
        if let Some(domain) = &w.domain {
            left.domain = domain.clone();
        }
    }
    left
}

/// Adds `strand` to `write`, or to what the write already does with the delivery, whose
/// compare-and-set stays. Returns whether it is a change of its own.
fn merged(write: &mut LifecycleWrite, strand: TransitionWrite) -> bool {
    let planned = write
        .deliveries
        .iter_mut()
        .find(|w| w.delivery_id == strand.delivery_id);
    let Some(w) = planned else {
        write.deliveries.push(strand);
        return true;
    };
    w.next = strand.next;
    w.domain = strand.domain;
    if strand.deadline.is_some() {
        w.deadline = strand.deadline;
    }
    // Linked to the delivery, as a strand of its own would be.
    w.also_audit = Some(strand.audit);
    false
}

impl<S: Store> Service<S> {
    /// The domain of `d`'s recipient's current session, `None` without one.
    pub(crate) fn recipient_domain(
        &self,
        d: &DeliveryRecord,
    ) -> Result<Option<DedupDomain>, KernelError> {
        match self
            .store
            .current_session(&d.message_id.swarm, &d.recipient)?
        {
            Some(s) => self.decoded(&d.message_id.swarm, "session", session_domain(&s)),
            None => Ok(None),
        }
    }

    /// The write that strands `d` (SPEC §15.9 "Stranded"): `queued` with
    /// `outcome_unknown` becomes `uncertain`, an `uncertain` one keeps its state, and
    /// both get the permanent mark; the recorded domain stays. `cause` names the
    /// transition that found it outside its domain.
    pub(crate) fn strand_write(
        &self,
        d: &DeliveryRecord,
        at: WallMs,
        cause: &str,
    ) -> Result<TransitionWrite, KernelError> {
        self.strand_as(
            d,
            at,
            format!("member {} after {cause} reason owner_changed", d.recipient),
        )
    }

    /// As [`Self::strand_write`]; `why` is what the audit says after the ID.
    fn strand_as(
        &self,
        d: &DeliveryRecord,
        at: WallMs,
        why: String,
    ) -> Result<TransitionWrite, KernelError> {
        // Only a row that contradicts itself is found outside its domain in a state that
        // cannot be stranded.
        let next = transition(d.status, DeliveryEvent::Strand, holder_traits(d));
        let next = self.decoded(&d.message_id.swarm, "delivery", next)?.next;
        Ok(TransitionWrite {
            close_lease: false,
            also_audit: None,
            delivery_id: d.delivery_id,
            expected: d.status,
            expected_lease: d.lease_epoch,
            next,
            lease: None,
            deadline: self.deadline_after(d, next.state)?,
            domain: Some(DeliveryDomain {
                domain: d.domain.domain.clone(),
                session: d.domain.session,
                stranded: true,
            }),
            audit: audit("delivery.stranded", format!("{} {why}", d.delivery_id)),
            at,
        })
    }

    /// Adds to `write` the strands its session changes cause (SPEC §15.9: "in the
    /// transaction that changes the recipient's current session ... for every bound
    /// delivery of the recipient"). The recipient's session after the write is the
    /// one it binds, or none for a session it ends (termination included), whether or not
    /// the row of that session can be read. The rules
    /// run on each delivery's state as the write leaves it (Lead #224 B2): a delivery
    /// the write already settles, for example a termination's `dispatching` →
    /// `uncertain`, is stranded by merging into that settlement, keeping its
    /// compare-and-set. Returns the deliveries it strands that the write did not
    /// already change, for their `message.state` events after the commit; the
    /// others get theirs from the write that changed them.
    pub(crate) fn strand_for_session_changes(
        &self,
        write: &mut LifecycleWrite,
    ) -> Result<Vec<Stranded>, KernelError> {
        let mut after: BTreeMap<MemberId, Option<DedupDomain>> = BTreeMap::new();
        for e in write
            .ended_sessions
            .iter()
            .filter(|e| e.swarm == write.swarm)
        {
            after.insert(e.member.clone(), None);
        }
        if let Some(s) = write.session.as_ref().filter(|s| s.swarm == write.swarm) {
            after.insert(
                s.member.clone(),
                session_domain(s).map_err(|_| KernelError::Internal)?,
            );
        }
        for member in &write.sessionless {
            after.insert(member.clone(), None);
        }
        // A session that ends although its row cannot be read, unless its member has a newer
        // one that can: then that one stays current.
        for member in write
            .damaged_ends
            .iter()
            .filter_map(|e| e.session.member.as_ref())
        {
            if after.contains_key(member) {
                continue;
            }
            let current = match self.store.current_session(&write.swarm, member) {
                Err(StoreError::Corrupt(_)) => None,
                read => read?,
            };
            let current = current.and_then(|s| session_domain(&s).ok().flatten());
            after.insert(member.clone(), current);
        }
        if after.is_empty() {
            return Ok(Vec::new());
        }
        let open = self.store.deliveries_in(
            &write.swarm,
            &[
                DeliveryState::Queued,
                DeliveryState::Dispatching,
                DeliveryState::Uncertain,
            ],
        )?;
        self.strand_outside(write, &open, "session_change", |d| {
            after.get(&d.recipient).map(Option::as_ref)
        })
    }

    /// Adds to `write` the strands of the deliveries in `open` that are bound outside the
    /// domain which `current` gives them; it gives nothing for one that is left alone.
    /// Returns those that the write did not already change.
    pub(super) fn strand_outside<'a>(
        &self,
        write: &mut LifecycleWrite,
        open: &[DeliveryRecord],
        cause: &str,
        current: impl Fn(&DeliveryRecord) -> Option<Option<&'a DedupDomain>>,
    ) -> Result<Vec<Stranded>, KernelError> {
        let mut stranded = Vec::new();
        for d in open {
            let Some(current) = current(d) else {
                continue;
            };
            let projected = left_by(write, d);
            if check_domain(projected.status, &projected.domain, current) != DomainCheck::Strand {
                continue;
            }
            let strand = self.strand_write(&projected, write.at, cause)?;
            if merged(write, strand) {
                stranded.push(Stranded {
                    delivery: d.delivery_id,
                    was_queued: d.status.state == DeliveryState::Queued,
                });
            }
        }
        Ok(stranded)
    }

    /// Adds to `write` the strands of the deliveries in `open` that `write` leaves `uncertain`
    /// and that a member sent whom `ended` names (SPEC §15.9): its ID can name somebody else
    /// later, who must not be the sender of an old message that an operator queues again.
    pub(super) fn strand_sent_by(
        &self,
        write: &mut LifecycleWrite,
        open: &[DeliveryRecord],
        ended: &dyn Fn(&MemberId) -> bool,
    ) -> Result<(), KernelError> {
        for d in open.iter().filter(|d| ended(&d.sender)) {
            let projected = left_by(write, d);
            if projected.status.state != DeliveryState::Uncertain || projected.domain.stranded {
                continue;
            }
            let why = format!("member {} {SENDER_ENDED}", d.sender);
            let strand = self.strand_as(&projected, write.at, why)?;
            merged(write, strand);
        }
        Ok(())
    }

    /// SPEC §15.9 "Expiry first": a request that finds a stranded `uncertain`
    /// delivery past its deadline first settles it as `expired` (with
    /// `outcome_unknown` kept and the timer's audit event) in its own transaction,
    /// then acts on the stored record, which it returns. The change's
    /// `message.state` goes out with the reply, whatever the request answers.
    pub(crate) fn expire_stranded_first(
        &mut self,
        d: DeliveryRecord,
    ) -> Result<DeliveryRecord, KernelError> {
        if !stranded_expiry_due(d.status, &d.domain, d.expires_at, self.wall_now()) {
            return Ok(d);
        }
        let note = audit("delivery.deadline", d.delivery_id.to_string());
        let Some(w) = self.plan(&d, DeliveryEvent::StrandedDeadline, holder_traits(&d), note)?
        else {
            return Ok(d);
        };
        self.commit_transitions(std::slice::from_ref(&w), Vec::new(), None)?;
        self.committed()?;
        self.stranded.push(Stranded {
            delivery: d.delivery_id,
            was_queued: false,
        });
        self.store
            .delivery(&d.delivery_id)?
            .ok_or_else(|| self.missing("delivery"))
    }

    /// `message.state` events for the deliveries a committed change stranded or
    /// expired first.
    /// A delivery whose event cannot be built costs only its own event
    /// ([`Service::not_sent`]). A delivery that was `queued` is listed again: its
    /// recipient gets the hint.
    pub(crate) fn stranded_events(&mut self, stranded: &[Stranded]) -> Vec<Event> {
        let mut events = Vec::with_capacity(stranded.len());
        for s in stranded {
            let id = &s.delivery;
            let record = self.store.delivery(id).map_err(KernelError::from);
            if s.was_queued
                && let Ok(Some(d)) = &record
            {
                self.hint_inbox(&d.message_id.swarm, &d.recipient);
            }
            let event = record.and_then(|d| d.map(|d| self.state_event(&d)).transpose());
            match event {
                Ok(Some(event)) => events.push(event),
                Ok(None) => {}
                Err(e) => self.not_sent(id, &e),
            }
        }
        events
    }
}
