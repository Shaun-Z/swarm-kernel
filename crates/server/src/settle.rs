//! The leases of a connection that closed (SPEC §14.2 "Revocation"). A driver can hold thousands
//! of them, so the Swarms are settled one by one and requests that have nothing to do with them
//! run in between. A request never sees a Swarm that waits: whoever could touch one waits too,
//! until its leases have lapsed and the events of that are sent.

use std::collections::{BTreeMap, VecDeque};

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::TransitionWrite;
use swarm_kernel_proto::envelope::Params;

use crate::caller::{Caller, ConnectionId};
use crate::event::Event;
use crate::service::{Service, Store, Together};

/// The events of one step: it ends after this time, or after so many, whichever comes first.
const STEP_MS: u64 = 25;
const STEP_EVENTS: usize = 512;

#[derive(Clone, Debug, Default)]
pub(crate) struct Unsettled {
    /// Their leases have not lapsed yet.
    waiting: VecDeque<SwarmId>,
    /// What is committed for `sending` and has no event yet. At most one for each lease that a
    /// Swarm can have, because the next Swarm is settled only after these.
    sending: Option<SwarmId>,
    events: VecDeque<TransitionWrite>,
    /// The last try failed, not for damage. Whoever touches one tries again, and so does the
    /// timer.
    failed: BTreeMap<SwarmId, KernelError>,
}

impl Unsettled {
    fn is_idle(&self) -> bool {
        self.waiting.is_empty() && self.events.is_empty()
    }

    fn holds(&self, swarm: &SwarmId) -> bool {
        self.sending == Some(*swarm) || self.waiting.contains(swarm)
    }

    /// `swarm` has no lease of a closed connection left.
    pub(crate) fn done(&mut self, swarm: &SwarmId) {
        self.failed.remove(swarm);
    }
}

/// Whether the request runs even if the leases of its Swarm could not lapse: it takes power away,
/// and that must not depend on another write.
fn runs_anyway(params: &Params) -> bool {
    crate::damage::only_removes_power(params)
        || matches!(params, Params::MemberTerminate(p) if p.scope.0 == TerminateScope::One)
}

impl<S: Store> Service<S> {
    /// A transport connection closed: its attachments end now. Their leases lapse with
    /// [`Self::settle_some`], Swarm by Swarm.
    pub fn connection_ended(&mut self, connection: ConnectionId) {
        for swarm in self.end_attachments(connection) {
            if !self.is_damaged(&swarm) && !self.unsettled.waiting.contains(&swarm) {
                self.unsettled.waiting.push_back(swarm);
            }
        }
    }

    /// As [`Self::connection_ended`], with everything that follows from it, and all events.
    pub fn connection_closed(&mut self, connection: ConnectionId) -> Vec<Event> {
        self.connection_ended(connection);
        let mut events = Vec::new();
        while self.is_settling() {
            events.extend(self.settle_some());
        }
        events
    }

    /// Whether [`Self::settle_some`] has something to do.
    pub fn is_settling(&self) -> bool {
        !self.unsettled.is_idle()
    }

    /// One step: the leases of one Swarm lapse, in one transaction, or a part of the events of
    /// that is given back.
    pub fn settle_some(&mut self) -> Vec<Event> {
        let service = Together::new(self);
        if service.0.unsettled.events.is_empty()
            && let Some(swarm) = service.0.unsettled.waiting.pop_front()
        {
            service.0.settle(&swarm);
        }
        service.0.send_some()
    }

    /// The leases of `swarm` that belong to no attachment lapse. A failure is kept for whoever
    /// asks next.
    fn settle(&mut self, swarm: &SwarmId) {
        self.unsettled.failed.remove(swarm);
        if self.is_damaged(swarm) {
            return;
        }
        let (writes, failed) = self.lapse_revoked(swarm, &[]);
        self.unsettled.sending = Some(*swarm);
        self.unsettled.events.extend(writes);
        self.contain_damage();
        let Some(e) = failed else {
            return;
        };
        if self.is_damaged(swarm) {
            return;
        }
        if matches!(e, KernelError::CorruptStore(_)) {
            self.not_settled(swarm, &e);
            return;
        }
        self.notes.push(format!(
            "lease revocation for {swarm} failed ({}); retried by the timer",
            e.code()
        ));
        self.unsettled.failed.insert(*swarm, e);
    }

    fn send_some(&mut self) -> Vec<Event> {
        let began = self.mono();
        let mut events = Vec::new();
        for _ in 0..STEP_EVENTS {
            let Some(w) = self.unsettled.events.pop_front() else {
                break;
            };
            events.extend(self.committed_events(std::slice::from_ref(&w)));
            if self.mono().0.saturating_sub(began.0) >= STEP_MS {
                break;
            }
        }
        if self.unsettled.events.is_empty() {
            self.unsettled.sending = None;
        }
        self.contain_damage();
        self.keep_served(&mut events);
        events
    }

    /// The Swarms that a request has to wait for: it runs when [`Self::is_unsettled`] is true for
    /// none of them. `new` when it asks for the first time: then a Swarm that could not be
    /// settled before is tried again.
    pub fn waits_for(&mut self, caller: &Caller, params: &Params, new: bool) -> Vec<SwarmId> {
        if self.unsettled.is_idle() && self.unsettled.failed.is_empty() {
            return Vec::new();
        }
        let mut touched = self.touched(caller, params);
        if new {
            for swarm in &touched {
                if self.unsettled.failed.remove(swarm).is_some() {
                    self.unsettled.waiting.push_back(*swarm);
                }
            }
        }
        touched.retain(|s| self.is_unsettled(s));
        touched
    }

    /// Whether [`Self::settle_some`] is not through with `swarm`.
    pub fn is_unsettled(&self, swarm: &SwarmId) -> bool {
        self.unsettled.holds(swarm)
    }

    /// Before a request runs: every Swarm that it can touch is settled. With `new` nobody has
    /// asked [`Self::waits_for`] for it; otherwise only the failures are left to do here.
    pub(crate) fn settled_for(
        &mut self,
        caller: &Caller,
        params: &Params,
        new: bool,
        events: &mut Vec<Event>,
    ) -> Result<(), KernelError> {
        let mut waits = self.waits_for(caller, params, new);
        while !waits.is_empty() {
            events.extend(self.settle_some());
            waits = self.waits_for(caller, params, false);
        }
        if self.unsettled.failed.is_empty() || runs_anyway(params) {
            return Ok(());
        }
        let touched = self.touched(caller, params);
        match touched.iter().find_map(|s| self.unsettled.failed.get(s)) {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// The unsettled Swarms that `params` can touch: the one that it names, those of the
    /// deliveries that it names, or else all that the caller may see.
    fn touched(&self, caller: &Caller, params: &Params) -> Vec<SwarmId> {
        let open = (self.unsettled.waiting.iter().copied())
            .chain(self.unsettled.sending)
            .chain(self.unsettled.failed.keys().copied());
        // One that cannot be read counts as not named.
        let named = self.swarm_named(Some(caller), params).ok().flatten();
        let these = match (named, params) {
            (Some(s), _) => Some(vec![s]),
            (None, Params::DriverReport(p)) => (self.store.delivery(&p.delivery_id.0).ok())
                .map(|d| d.map(|d| d.message_id.swarm).into_iter().collect()),
            _ => None,
        };
        open.filter(|s| !self.is_damaged(s))
            .filter(|s| match &these {
                Some(these) => these.contains(s),
                // Whoever may see it is asked again when the request runs. Until then nobody has to
                // wait less because that could not be read.
                None => self.is_granted(caller, s).unwrap_or(true),
            })
            .collect()
    }
}
