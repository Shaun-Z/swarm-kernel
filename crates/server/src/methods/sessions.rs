//! Ends of sessions and attachments without a new bind (SPEC §15.4): `session.end`,
//! `driver.detach` and the revocation of a driver principal.
//!
//! A session that ends stops being current, and no later session replaces it; the
//! member's next epoch still follows it. In the ending transaction the open intents
//! pinned to it end by the §14.7 revocation rule ("A session ends").

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::binding::{SessionEndReason, SessionOwner};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{DriverId, IntentId, SwarmId};
use swarm_kernel_core::lineage::{DamagedEnd, Intent, IntentKind, LifecycleWrite, SessionEnd};
use swarm_kernel_core::traits::{
    DamagedSession, DeliveryRecord, Lookups, PrincipalRef, Revocation, SessionRecord, SessionsOf,
    StoreError, WallMs,
};
use swarm_kernel_proto::authority::{
    DriverDetachParams, DriverDetachResult, EndedSession, SessionEndParams, SessionEndResult,
};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::Str;

use super::Outcome;
use super::domain::Stranded;
use super::intents::Freed;
use super::lifecycle::{next_seq, session_wire};
use crate::caller::Caller;
use crate::event::Event;
use crate::service::{Service, Store, audit, not_found, to_object};

impl<S: Store> Service<S> {
    // ------------------------------------------------------------ session.end

    /// SPEC §15.4. Order: scope and attachment (the gate), repeat, authority,
    /// ownership, then the end. An operator ends its own pull-only sessions; it has no
    /// attachment. Allowed whatever kinds the attachment declares: it
    /// only removes power.
    pub(crate) fn session_end(&mut self, caller: &Caller, p: SessionEndParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope_to_end(caller, &swarm)?;
        let owner = match (caller.driver_id(), caller.operator_id()) {
            (Some(d), _) => SessionOwner::Driver(d),
            (_, Some(o)) => SessionOwner::Operator(o),
            _ => return Err(KernelError::Forbidden),
        };
        let key = Self::op_key(caller, Method::SessionEnd, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let record = self.kernel_record(&swarm)?;
        let now = self.now();
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        // A session of another Swarm or another owner, or a ref whose epoch does not
        // name it, is not the caller's: `not_found`, alike.
        let (id, epoch) = (p.session.session_id.0, p.session.epoch.get());
        let ends = match self.store.session(&id) {
            Err(StoreError::Corrupt(_)) => {
                self.owns_session(&swarm, &id, Some(epoch), Some(owner))?;
                self.end_damaged(&mut write, SessionsOf::One(&id), p.reason.to_core())?;
                !write.damaged_ends.is_empty()
            }
            session => {
                let session = session?
                    .filter(|s| s.swarm == swarm && s.owner == owner && s.epoch.get() == epoch)
                    .ok_or_else(not_found)?;
                match self.still_current(&session) {
                    // Another session of the member cannot be read, and its row counts as
                    // the latest. This one ends unless it was replaced.
                    Err(KernelError::CorruptStore(_)) => {
                        self.end_damaged(&mut write, SessionsOf::One(&id), p.reason.to_core())?;
                        !write.damaged_ends.is_empty()
                    }
                    current => {
                        let ends = current?;
                        if ends {
                            let mut seq = self.next_free_seq(&write)?;
                            let reason = p.reason.to_core();
                            self.end_session(&mut write, &session, reason, None, &mut seq)?;
                        }
                        ends
                    }
                }
            }
        };
        let result = to_object(&SessionEndResult { ended: ends })?;
        write.operation = Some(self.operation(key, digest, &result)?);
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ driver.detach

    /// SPEC §15.4. Order: scope, repeat (a stored result also after the attachment
    /// ended), authority, attachment, then the end. Allowed whatever kinds the
    /// attachment declares, and while the Swarm is marked as damaged: it only removes
    /// power (SPEC §15.11).
    pub(crate) fn driver_detach(&mut self, caller: &Caller, p: DriverDetachParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope_to_end(caller, &swarm)?;
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::DriverDetach, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let record = self.kernel_record(&swarm)?;
        self.check_attached(caller, &record)?;
        let now = self.now();
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let mut ended = Vec::new();
        if p.end_sessions {
            let mut seq = self.next_free_seq(&write)?;
            for s in self.owned_sessions(&swarm, driver)? {
                self.end_session(&mut write, &s, SessionEndReason::Detached, None, &mut seq)?;
                ended.push(EndedSession {
                    member_id: Str(s.member.clone()),
                    session: session_wire(s.session_id, s.epoch.get())?,
                });
            }
            let owner = SessionOwner::Driver(driver);
            self.end_damaged(
                &mut write,
                SessionsOf::Owner(&owner),
                SessionEndReason::Detached,
            )?;
            for DamagedEnd { session: s, .. } in &write.damaged_ends {
                if let (Some(id), Some(member), Some(epoch)) = (s.session_id, &s.member, s.epoch) {
                    ended.push(EndedSession {
                        member_id: Str(member.clone()),
                        session: session_wire(id, epoch.get())?,
                    });
                }
            }
        }
        write.audit.push(audit(
            "driver.detached",
            format!(
                "driver {driver} ended_sessions {}",
                write
                    .ended_sessions
                    .len()
                    .saturating_add(write.damaged_ends.len())
            ),
        ));
        let result = to_object(&DriverDetachResult {
            ended_sessions: ended,
        })?;
        write.operation = Some(self.operation(key, digest, &result)?);
        self.commit_lifecycle_write(write)?;
        // The attachment ends after the commit, so its leases lapse. Its connection
        // is no longer attached (`not_attached`, not `attachment_revoked`).
        if let Some(by_driver) = self.attachments.by_swarm.get_mut(&swarm) {
            by_driver.remove(&driver);
            if by_driver.is_empty() {
                self.attachments.by_swarm.remove(&swarm);
            }
        }
        // In a damaged Swarm nothing is settled: its leases lapse when it is served again.
        self.contain_damage();
        if self.is_damaged(&swarm) {
            return Ok((result, Vec::new()));
        }
        let events = match self.revoke_leases(&swarm) {
            Ok(events) => events,
            Err(e) => {
                self.notes.push(format!(
                    "lease revocation for {swarm} failed ({}); retried by the timer",
                    e.code()
                ));
                Vec::new()
            }
        };
        Ok((result, events))
    }

    // ------------------------------------------------------------ revocation

    /// Revokes the principal `id` (SPEC §12.2; for an operator, also its drivers and
    /// observers) and, in the same transaction, ends every session a revoked driver
    /// or the revoked operator owns in every Swarm (SPEC §15.4 "Revoking a driver
    /// principal", "Pull-only sessions"): each end
    /// follows "A session ends" (its stale resets end by the §14.7 rule, its member's
    /// bound deliveries strand, §15.9), and the driver's attachment records go
    /// (Lead #154, #160). Its live attachments in this service end after the commit,
    /// which lapses their leases.
    ///
    /// The store's write lock is held from the first read to the commit (Lead #224
    /// B3): the ends are computed from a state no other process can change before
    /// they commit, so a reset, a delivery change or a bind that another process
    /// writes lands either before (and is read) or after (and meets the revoked
    /// principal). Any error rolls everything back.
    ///
    /// Returns the [`Revocation`] and the events of the change. `NotFound` for an
    /// unknown principal.
    pub fn revoke_principal(
        &mut self,
        id: &PrincipalRef,
    ) -> Result<(Revocation, Vec<Event>), KernelError> {
        self.store.hold_writes()?;
        self.store.look_up(Lookups::Tables);
        let held = self.revoke_held(id);
        self.store.look_up(Lookups::Indexed);
        match &held {
            Ok(_) => self.store.release_writes(true)?,
            // The error is the one to report; the rollback only undoes the hold.
            // Its own error is ignored: a failed ROLLBACK leaves nothing committed
            // (no COMMIT is ever issued for this hold), and SQLite rolls back an
            // open transaction when the connection closes. The only caller is
            // `principal revoke`, a process that exits right after.
            Err(_) => {
                let _ = self.store.release_writes(false);
            }
        }
        self.contain_damage();
        let (revocation, drivers, stranded, woken) = held?;
        self.committed()?;
        for (swarm, freed) in woken {
            self.mark_lifecycle_available(swarm, freed);
        }
        let mut swarms = BTreeSet::new();
        for (swarm, by_driver) in &mut self.attachments.by_swarm {
            let before = by_driver.len();
            by_driver.retain(|d, _| !drivers.contains(d));
            if by_driver.len() != before {
                swarms.insert(*swarm);
            }
        }
        self.attachments.by_swarm.retain(|_, m| !m.is_empty());
        let mut events = self.stranded_events(&stranded);
        for swarm in swarms {
            match self.revoke_leases(&swarm) {
                Ok(e) => events.extend(e),
                Err(e) => self.notes.push(format!(
                    "lease revocation for {swarm} failed ({}); retried by the timer",
                    e.code()
                )),
            }
        }
        Ok((revocation, events))
    }

    /// The reads and the write of [`Self::revoke_principal`], run while the store's
    /// writes are held.
    #[allow(clippy::type_complexity)]
    fn revoke_held(
        &mut self,
        id: &PrincipalRef,
    ) -> Result<
        (
            Revocation,
            BTreeSet<DriverId>,
            Vec<Stranded>,
            Vec<(SwarmId, Freed)>,
        ),
        KernelError,
    > {
        // Already revoked drivers are included, so their sessions end too.
        let drivers: BTreeSet<DriverId> =
            self.store.drivers_revoked_with(id)?.into_iter().collect();
        let now = self.now();
        // The revoked drivers' sessions, and an operator's own pull-only ones (Lead #364).
        let mut owners: Vec<SessionOwner> =
            drivers.iter().map(|d| SessionOwner::Driver(*d)).collect();
        if let PrincipalRef::Operator(o) = id {
            owners.push(SessionOwner::Operator(*o));
        }
        let (endings, stranded, woken) = self.revocation_endings(&owners, now)?;
        match self.store.revoke_principal(id, now, &endings)? {
            Some(r) => Ok((r, drivers, stranded, woken)),
            None => Err(KernelError::NotFound),
        }
    }

    /// One lifecycle write per Swarm in which `owners` own open sessions, each
    /// ending them with reason `revoked`, prepared as a commit would prepare it.
    /// Also returns the deliveries they strand and the Swarms whose intents change.
    #[allow(clippy::type_complexity)]
    fn revocation_endings(
        &self,
        owners: &[SessionOwner],
        now: WallMs,
    ) -> Result<(Vec<LifecycleWrite>, Vec<Stranded>, Vec<(SwarmId, Freed)>), KernelError> {
        let mut by_swarm: BTreeMap<SwarmId, Vec<SessionRecord>> = BTreeMap::new();
        for owner in owners {
            for s in self.store.open_sessions_owned_by(owner)? {
                by_swarm.entry(s.swarm).or_default().push(s);
            }
        }
        let mut endings = Vec::with_capacity(by_swarm.len());
        let mut stranded = Vec::new();
        let mut woken = Vec::new();
        for (swarm, sessions) in by_swarm {
            let write = match self.planned_ending(swarm, &sessions, now) {
                Ok((write, s, wake)) => {
                    stranded.extend(s);
                    woken.push((swarm, wake));
                    write
                }
                // Only for damaged records: any other failure ends the revocation.
                Err(KernelError::CorruptStore(_)) => Self::bare_ending(swarm, &sessions, now),
                Err(e) => return Err(e),
            };
            endings.push(write);
        }
        Ok((endings, stranded, woken))
    }

    /// The whole ending of `sessions` in `swarm`: their stale resets, the deliveries
    /// they strand, and for whom an intent became leasable.
    fn planned_ending(
        &self,
        swarm: SwarmId,
        sessions: &[SessionRecord],
        now: WallMs,
    ) -> Result<(LifecycleWrite, Vec<Stranded>, Freed), KernelError> {
        // Only a Swarm with an authority record has sessions (they are bound under
        // kernel authority); a missing one is a damaged ledger.
        let record = self.authority_of(&swarm)?;
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let mut seq = self.next_free_seq(&write)?;
        for s in sessions {
            self.end_session(&mut write, s, SessionEndReason::Revoked, None, &mut seq)?;
        }
        let (stranded, wake) = self.prepare_lifecycle_write(&mut write)?;
        Ok((write, stranded, wake))
    }

    /// The ending of `sessions` when the records of `swarm` are damaged (Lead #380):
    /// the sessions end and nothing else of the Swarm is touched, so its damage does
    /// not keep the principal alive everywhere else.
    fn bare_ending(swarm: SwarmId, sessions: &[SessionRecord], now: WallMs) -> LifecycleWrite {
        let mut write = LifecycleWrite::new(swarm, now, 0);
        for s in sessions {
            Self::mark_ended(&mut write, s, SessionEndReason::Revoked);
        }
        write.sessions_alone()
    }

    // ------------------------------------------------------------ helpers

    /// The `done` of an `archive` intent ends the exact session it names
    /// (`expected_session`, epoch included) while that session is current, in the
    /// transaction that settles the intent (SPEC §15.4 `session.end`, R3 #104 item
    /// 4). When the member has been bound again, or the session has already ended,
    /// it ends nothing.
    pub(crate) fn end_archived(
        &mut self,
        write: &mut LifecycleWrite,
        archive: &Intent,
    ) -> Result<(), KernelError> {
        let Some(pin) = archive
            .expected_session
            .filter(|_| archive.kind == IntentKind::Archive)
        else {
            return Ok(());
        };
        if write
            .ended_sessions
            .iter()
            .any(|e| e.session_id == pin.session_id)
        {
            return Ok(());
        }
        let Some(session) = self
            .store
            .session(&pin.session_id)?
            .filter(|s| s.swarm == archive.swarm && s.epoch.get() == pin.epoch)
        else {
            return Ok(());
        };
        if !self.still_current(&session)? {
            return Ok(());
        }
        let mut seq = self.next_free_seq(write)?;
        self.end_session(
            write,
            &session,
            SessionEndReason::Archived,
            Some(&archive.intent_id),
            &mut seq,
        )
    }

    /// The next intent sequence number free in the store and in `write`.
    pub(crate) fn next_free_seq(&self, write: &LifecycleWrite) -> Result<u64, KernelError> {
        let issued = write.intents.iter().map(|u| u.intent.seq).max();
        next_seq(self.store.intent_max_seq(&write.swarm)?.max(issued))
    }

    /// Whether `session` is its member's latest one and has not ended. It asks neither the
    /// policy nor the lineage whether the member is there: what ends a member ends its
    /// session, so a record that says otherwise is damaged and keeps no session alive.
    fn still_current(&self, session: &SessionRecord) -> Result<bool, KernelError> {
        let current = self
            .store
            .current_session(&session.swarm, &session.member)?;
        Ok(current.is_some_and(|c| c.session_id == session.session_id))
    }

    /// The current sessions `driver` owns in `swarm`, in member order, whatever the policy
    /// and the lineage say of their members ([`Self::still_current`]). Without the ones
    /// whose rows cannot be read.
    fn owned_sessions(
        &self,
        swarm: &SwarmId,
        driver: DriverId,
    ) -> Result<Vec<SessionRecord>, KernelError> {
        let mut owned = self.store.open_sessions_of(&driver)?;
        owned.retain(|s| s.swarm == *swarm);
        owned.sort_by(|a, b| a.member.cmp(&b.member));
        Ok(owned)
    }

    /// The end of `session` and its audit event, without what follows from it.
    fn mark_ended(write: &mut LifecycleWrite, session: &SessionRecord, reason: SessionEndReason) {
        write.ended_sessions.push(SessionEnd {
            session_id: session.session_id,
            swarm: session.swarm,
            member: session.member.clone(),
            epoch: session.epoch,
            reason,
        });
        write.audit.push(audit(
            "session.ended",
            format!(
                "session {} member {} epoch {} driver {} reason {reason}",
                session.session_id,
                session.member,
                session.epoch.get(),
                session.owner
            ),
        ));
    }

    /// Adds what a change of the Swarm's authority to `to` ends (SPEC §14.9): every open session, and
    /// with it the push of every delivery that may have been handed over. `open` holds the
    /// Swarm's open deliveries. No intent is issued: the native sessions are the host's. The
    /// change is refused when a session row cannot be read, so that none stays open unseen.
    pub(crate) fn end_period(
        &mut self,
        write: &mut LifecycleWrite,
        to: Authority,
        open: &[DeliveryRecord],
    ) -> Result<(), KernelError> {
        let swarm = write.swarm;
        if !self
            .store
            .damaged_sessions(&swarm, SessionsOf::All)?
            .is_empty()
        {
            return Err(self.damaged(&swarm, "session"));
        }
        // Nothing says that a row without a Swarm is of this one, so it marks none. Toward
        // `kernel` any open one stops the change, since this is the last write that could end
        // its session. A `policy.commit` on a `native` Swarm, for example, removes a member and
        // leaves its session open, and nothing stored names that member any more. A hand-back
        // stays usable as the way out: what it passes over stops the next switch.
        let stopped = match to {
            Authority::Kernel => self.store.open_session_without_swarm()?,
            Authority::Native => {
                let without_swarm = self.store.sessions_without_swarm()?;
                !without_swarm.is_empty() && {
                    let policy = self.policy(&swarm)?.ok_or_else(|| self.missing("policy"))?;
                    let lineage = self.store.live_lineage(&swarm)?;
                    without_swarm.keys().any(|id| {
                        policy.member(id).is_some() || lineage.iter().any(|m| m.member_id == *id)
                    })
                }
            }
        };
        if stopped {
            return Err(self.damaged_unnamed("session"));
        }
        for s in self.store.open_sessions(&swarm)? {
            Self::mark_ended(write, &s, SessionEndReason::AuthorityChanged);
        }
        // Also what was bound to a session that is over already (Lead #813): the native host
        // may send it again on a way that the harness cannot recognise as a repeat.
        self.strand_outside(write, open, "authority_change", |_| Some(None))?;
        Ok(())
    }

    /// Adds the ends of the sessions `of` the write's Swarm that cannot be read. As after a
    /// revocation (SPEC §15.4 "Damaged records"), the session and its credentials end, and
    /// what rests on it waits for the repair.
    pub(super) fn end_damaged(
        &self,
        write: &mut LifecycleWrite,
        of: SessionsOf<'_>,
        reason: SessionEndReason,
    ) -> Result<(), KernelError> {
        let found = self.store.damaged_sessions(&write.swarm, of)?;
        Self::add_damaged(write, found, reason);
        Ok(())
    }

    /// Adds the ends of `found` ([`Self::end_damaged`]).
    pub(super) fn add_damaged(
        write: &mut LifecycleWrite,
        found: Vec<DamagedSession>,
        reason: SessionEndReason,
    ) {
        if found.is_empty() {
            return;
        }
        write.audit.push(audit(
            "session.lifecycle_unsettled",
            format!("sessions {}", found.len()),
        ));
        let ends = found
            .into_iter()
            .map(|session| DamagedEnd { session, reason });
        write.damaged_ends.extend(ends);
    }

    /// Adds the end of `session` to `write`: the mark, the open intents pinned to it
    /// (§15.4 "A session ends"), and the audit event.
    pub(crate) fn end_session(
        &self,
        write: &mut LifecycleWrite,
        session: &SessionRecord,
        reason: SessionEndReason,
        completing: Option<&IntentId>,
        seq: &mut u64,
    ) -> Result<(), KernelError> {
        Self::mark_ended(write, session, reason);
        let at = write.at;
        self.supersede_pinned(write, session, false, completing, seq, at)?;
        Ok(())
    }
}
