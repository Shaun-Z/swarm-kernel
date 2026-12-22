//! Ends of sessions and attachments without a new bind (SPEC §15.4): `session.end`
//! and `driver.detach`.
//!
//! A session that ends stops being current, and no later session replaces it; the
//! member's next epoch still follows it. In the ending transaction the open intents
//! pinned to it end by the §14.7 revocation rule ("A session ends").

use swarm_kernel_core::binding::SessionEndReason;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{DriverId, IntentId, MemberId, SwarmId};
use swarm_kernel_core::lineage::{Intent, IntentKind, LifecycleWrite, SessionEnd};
use swarm_kernel_core::traits::SessionRecord;
use swarm_kernel_proto::authority::{
    DriverDetachParams, DriverDetachResult, EndedSession, SessionEndParams, SessionEndResult,
};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::Str;

use super::Outcome;
use super::lifecycle::{next_seq, session_wire};
use crate::caller::Caller;
use crate::members::Members;
use crate::service::{Service, Store, audit, not_found, to_object};

impl<S: Store> Service<S> {
    // ------------------------------------------------------------ session.end

    /// SPEC §15.4. Order: scope and attachment (the gate), repeat, authority,
    /// ownership, then the end. Allowed whatever kinds the attachment declares: it
    /// only removes power.
    pub(crate) fn session_end(&mut self, caller: &Caller, p: SessionEndParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::SessionEnd, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(&key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let record = self.kernel_record(&swarm)?;
        // A session of another Swarm or another owner, or a ref whose epoch does not
        // name it, is not the caller's: `not_found`, alike.
        let session = self
            .store
            .session(&p.session.session_id.0)?
            .filter(|s| {
                s.swarm == swarm && s.driver == driver && s.epoch.get() == p.session.epoch.get()
            })
            .ok_or_else(not_found)?;
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let now = self.now();
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let ends = self.still_current(&members, &session)?;
        if ends {
            let mut seq = self.next_free_seq(&write)?;
            self.end_session(&mut write, &session, p.reason.to_core(), None, &mut seq)?;
        }
        let result = to_object(&SessionEndResult { ended: ends })?;
        write.operation = Some(self.operation(key, digest, &result)?);
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ driver.detach

    /// SPEC §15.4. Order: scope, repeat (a stored result also after the attachment
    /// ended), authority, attachment, then the end. Allowed whatever kinds the
    /// attachment declares.
    pub(crate) fn driver_detach(&mut self, caller: &Caller, p: DriverDetachParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::DriverDetach, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(&key, &digest)? {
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
        }
        write.audit.push(audit(
            "driver.detached",
            format!("driver {driver} ended_sessions {}", ended.len()),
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
        let members = self.members(&archive.swarm)?.ok_or_else(not_found)?;
        if !self.still_current(&members, &session)? {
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
    fn next_free_seq(&self, write: &LifecycleWrite) -> Result<u64, KernelError> {
        let issued = write.intents.iter().map(|u| u.intent.seq).max();
        next_seq(self.store.intent_max_seq(&write.swarm)?.max(issued))
    }

    /// Whether `session` is its member's current session: the latest, not ended, and
    /// owned by its member (§14.3: a terminated generation's epochs are revoked).
    fn still_current(
        &self,
        members: &Members,
        session: &SessionRecord,
    ) -> Result<bool, KernelError> {
        let current = self
            .store
            .current_session(&session.swarm, &session.member)?
            .is_some_and(|c| c.session_id == session.session_id);
        Ok(current && members.owns(session))
    }

    /// The current sessions `driver` owns in `swarm`: those of policy members and of
    /// lineage members, in member order.
    fn owned_sessions(
        &mut self,
        swarm: &SwarmId,
        driver: DriverId,
    ) -> Result<Vec<SessionRecord>, KernelError> {
        let members = self.members(swarm)?.ok_or_else(not_found)?;
        let ids = members
            .policy
            .members()
            .map(|m| m.id.clone())
            .chain(members.latest.keys().cloned())
            .collect::<std::collections::BTreeSet<MemberId>>();
        Ok(self
            .current_sessions_of(swarm, &ids)?
            .into_values()
            .filter(|s| s.driver == driver && members.owns(s))
            .collect())
    }

    /// Adds the end of `session` to `write`: the mark, the open intents pinned to it
    /// (§15.4 "A session ends"), and the audit event.
    fn end_session(
        &self,
        write: &mut LifecycleWrite,
        session: &SessionRecord,
        reason: SessionEndReason,
        completing: Option<&IntentId>,
        seq: &mut u64,
    ) -> Result<(), KernelError> {
        write.ended_sessions.push(SessionEnd {
            session_id: session.session_id,
            swarm: session.swarm,
            member: session.member.clone(),
            epoch: session.epoch,
            reason,
        });
        let at = write.at;
        self.supersede_pinned(write, session, false, completing, seq, at)?;
        write.audit.push(audit(
            "session.ended",
            format!(
                "session {} member {} epoch {} driver {} reason {reason}",
                session.session_id,
                session.member,
                session.epoch.get(),
                session.driver
            ),
        ));
        Ok(())
    }
}
