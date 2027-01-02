//! The leases of a connection that closed (SPEC §14.2 "Revocation"). A driver can hold thousands
//! of them, so the Swarms are settled one by one and requests that have nothing to do with them
//! and slices of the timer pass run in between. A request never sees a Swarm that waits: whoever
//! could touch one waits too, until its leases have lapsed and the events of that are sent. The
//! pass leaves it out.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::{MonoMs, Reader, TransitionWrite};
use swarm_kernel_proto::envelope::{Named, Params};

use crate::caller::{Caller, ConnectionId};
use crate::event::Event;
use crate::service::{Service, Store, Together};

/// The events of one step: it ends after this time, or after so many, whichever comes first.
const STEP_MS: u64 = 25;
const STEP_EVENTS: usize = 512;
/// So many passes in a row may leave out a Swarm in which so many attachments end meanwhile. One
/// connection that closes is no reason to wait, however long it takes to settle.
const MISSED: u32 = 2;
const ENDS: u32 = 3;
/// A try costs as much as the Swarm has leases, so nobody makes the kernel try without a pause.
pub(crate) const RETRY_MS: u64 = 1_000;

#[derive(Clone, Debug, Default)]
pub(crate) struct Unsettled {
    /// Their leases have not lapsed yet.
    waiting: VecDeque<SwarmId>,
    /// What is committed for `sending` and has no event yet. At most one for each lease that a
    /// Swarm can have, because the next Swarm is settled only after these.
    sending: Option<SwarmId>,
    events: VecDeque<TransitionWrite>,
    /// The last try failed, not for damage. Whoever touches one tries again, and so does the
    /// timer, but not before [`RETRY_MS`] have passed. It stands in `waiting` too until then.
    failed: BTreeMap<SwarmId, KernelError>,
    /// When a try failed last, also one of the timer for another reason.
    tried: BTreeMap<SwarmId, MonoMs>,
    /// The Swarms where an attachment ended with its connection since the last pass that reached
    /// them: how many passes have left them out since, and how many attachments ended.
    missed: BTreeMap<SwarmId, (u32, u32)>,
}

impl Unsettled {
    fn is_idle(&self) -> bool {
        self.waiting.is_empty() && self.events.is_empty()
    }

    fn holds(&self, swarm: &SwarmId) -> bool {
        self.sending == Some(*swarm) || self.waiting.contains(swarm)
    }

    fn wait(&mut self, swarm: SwarmId) {
        if !self.waiting.contains(&swarm) {
            self.waiting.push_back(swarm);
        }
    }

    /// Whether the last try is less than `pause` ago and failed.
    pub(crate) fn tried(&self, swarm: &SwarmId, now: MonoMs, pause: u64) -> bool {
        (self.tried.get(swarm)).is_some_and(|at| now.0.saturating_sub(at.0) < pause)
    }

    /// The timer tried, and `failed` says how that ended.
    pub(crate) fn again(&mut self, swarm: &SwarmId, now: MonoMs, failed: Option<KernelError>) {
        let Some(e) = failed else {
            self.done(swarm);
            return;
        };
        self.tried.insert(*swarm, now);
        // Requests only wait for what a closed connection left.
        if let Some(last) = self.failed.get_mut(swarm) {
            *last = e;
        }
    }

    /// A pass has ended and has left out `these`.
    pub(crate) fn passed(&mut self, these: &BTreeSet<SwarmId>) {
        self.missed.retain(|s, (passes, _)| {
            *passes = passes.saturating_add(1);
            these.contains(s)
        });
    }

    /// An attachment to `swarm` ended with its connection.
    fn ended(&mut self, swarm: SwarmId) {
        let (_, ends) = self.missed.entry(swarm).or_default();
        *ends = ends.saturating_add(1);
    }

    fn missed_often(&self, swarm: &SwarmId) -> bool {
        (self.missed.get(swarm)).is_some_and(|(passes, ends)| *passes >= MISSED && *ends >= ENDS)
    }

    /// Whether the next pass must not leave out some Swarm.
    pub(crate) fn owes(&self) -> bool {
        self.missed.keys().any(|s| self.missed_often(s))
    }

    /// `swarm` has no lease of a closed connection left.
    fn done(&mut self, swarm: &SwarmId) {
        self.failed.remove(swarm);
        self.tried.remove(swarm);
    }

    /// The Swarms that a pass leaves out: their leases have not lapsed, or the events of that are
    /// not sent.
    pub(crate) fn open(&self) -> impl Iterator<Item = SwarmId> {
        self.waiting.iter().copied().chain(self.sending)
    }
}

/// Whether the request runs even if the leases of its Swarm could not lapse: it takes power away,
/// and that must not depend on another write. Or it only shows what is stored.
fn runs_anyway(params: &Params) -> bool {
    crate::damage::only_removes_power(params)
        || crate::damage::is_diagnostic(params)
        || matches!(params, Params::MemberTerminate(p) if p.scope.0 == TerminateScope::One)
}

impl<S: Store> Service<S> {
    /// A transport connection closed: its attachments end now. Their leases lapse with
    /// [`Self::settle_some`], Swarm by Swarm.
    pub fn connection_ended(&mut self, connection: ConnectionId) {
        self.end_connection(connection);
    }

    /// [`Self::connection_ended`], with the Swarms to which it was attached.
    pub fn end_connection(&mut self, connection: ConnectionId) -> Vec<SwarmId> {
        let now = self.mono();
        let swarms = self.end_attachments(connection);
        for swarm in swarms.iter().copied() {
            self.unsettled.ended(swarm);
            // One that has just failed keeps its pause, and the next try is for these leases too.
            let kept = self.unsettled.failed.contains_key(&swarm)
                && self.unsettled.tried(&swarm, now, RETRY_MS);
            if !kept && !self.is_damaged(&swarm) {
                self.unsettled.wait(swarm);
            }
        }
        swarms
    }

    /// The Swarm of the next [`Self::settle_some`].
    pub fn settles_next(&self) -> Option<SwarmId> {
        (self.unsettled.sending).or_else(|| self.unsettled.waiting.front().copied())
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
        self.unsettled.done(swarm);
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
        // After the try, however long it took.
        self.unsettled.tried.insert(*swarm, self.mono());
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
    /// settled before is tried again, unless that was just now.
    pub fn waits_for(&mut self, caller: &Caller, params: &Params, new: bool) -> Vec<SwarmId> {
        self.waits_beside(caller, params, new, |_| false)
    }

    /// [`Self::waits_for`] beside requests that wait already. `awaited` says for which Swarms one
    /// of them has waited: such a Swarm is not tried again for a new request, or requests that
    /// keep coming could keep it open for the older one. The timer tries it.
    pub fn waits_beside(
        &mut self,
        caller: &Caller,
        params: &Params,
        new: bool,
        awaited: impl Fn(&SwarmId) -> bool,
    ) -> Vec<SwarmId> {
        // A diagnostic read shows what is stored and causes no write.
        if crate::damage::is_diagnostic(params)
            || self.unsettled.is_idle() && self.unsettled.failed.is_empty()
        {
            return Vec::new();
        }
        let mut touched = self.touched(caller, params);
        if new {
            let now = self.mono();
            for swarm in &touched {
                if self.unsettled.failed.contains_key(swarm)
                    && !self.unsettled.tried(swarm, now, RETRY_MS)
                    && !awaited(swarm)
                {
                    self.unsettled.wait(*swarm);
                }
            }
        }
        touched.retain(|s| self.is_unsettled(s));
        touched
    }

    /// Whether a `driver.attach` to `swarm` has to wait until a pass has reached the Swarm.
    /// Otherwise drivers that attach and close all the time would keep its messages from ever
    /// ending: only the end of an attachment, or a try after a failure, makes a pass leave it out.
    /// It counts for the Swarm, whichever driver and connection it was. While attaches wait, only
    /// the attachments that are there can end, so one of the next passes reaches it.
    pub fn awaits_pass(&self, swarm: &SwarmId) -> bool {
        self.unsettled.missed_often(swarm)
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

    /// The unsettled Swarms that `params` can touch: the one that it names, itself or through a
    /// record, or else all. The caller may see each of them: for one that it may
    /// not see the answer is that of an unknown ID, and so is the time until it comes (SPEC §6).
    ///
    /// It reads as the caller, like the request itself: a damaged record of a Swarm that it may
    /// not see is an unknown one and marks nothing (SPEC §15.11).
    fn touched(&mut self, caller: &Caller, params: &Params) -> Vec<SwarmId> {
        self.store.read_as(Some(Reader {
            principal: caller.principal,
            scopes: caller.scopes.clone(),
        }));
        let touched = self.touched_as_reader(caller, params);
        self.store.read_as(None);
        touched
    }

    fn touched_as_reader(&self, caller: &Caller, params: &Params) -> Vec<SwarmId> {
        let open: BTreeSet<SwarmId> = (self.unsettled.waiting.iter().copied())
            .chain(self.unsettled.sending)
            .chain(self.unsettled.failed.keys().copied())
            .collect();
        // Once for all of them, whatever is named: how long it takes says nothing about a Swarm.
        // The request itself asks again. Until then nobody has to wait less because that could
        // not be read.
        let granted: Option<BTreeSet<SwarmId>> = (self.store.granted_swarms(caller.principal).ok())
            .map(|g| g.into_iter().chain(caller.scopes.iter().copied()).collect());
        // A record that is unknown is of no Swarm, as one of a Swarm that the caller may not see.
        // One that cannot be read counts as not named.
        let these = match params {
            Params::DriverReport(p) => {
                (self.store.delivery(&p.delivery_id.0).ok()).map(|d| d.map(|d| d.message_id.swarm))
            }
            Params::IntentResolve(_) => self.swarm_named(Some(caller), params).ok(),
            _ if params.named() == Named::None => None,
            _ => self.swarm_named(Some(caller), params).ok(),
        };
        (open.into_iter())
            .filter(|s| these.as_ref().is_none_or(|these| *these == Some(*s)))
            .filter(|s| !self.is_damaged(s))
            .filter(|s| granted.as_ref().is_none_or(|granted| granted.contains(s)))
            .collect()
    }
}
