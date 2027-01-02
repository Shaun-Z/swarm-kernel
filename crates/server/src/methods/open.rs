//! `session.open` (SPEC §15.4 "Pull-only sessions"): the operator gives a member a
//! session that no driver owns, and with it, when asked, its first credential.

use swarm_kernel_core::availability::AvailableCause;
use swarm_kernel_core::binding::{SessionOwner, pull_only_binding_bytes};
use swarm_kernel_core::credential::TTL_DEFAULT_MS;
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{Epoch, MemberId, SessionId, SwarmId};
use swarm_kernel_core::lineage::{
    ADMISSION_DEADLINE_MS, IntentKind, IntentOrigin, IntentState, IntentUpsert, LifecycleWrite,
    LineageMember, LineageState, SettlementReason,
};
use swarm_kernel_core::traits::{ReliedSession, SessionRecord, WallMs};
use swarm_kernel_proto::credential::{SessionOpenParams, SessionOpenResult, Withheld};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::Uint53;

use super::Outcome;
use super::credential::Issuing;
use super::intents::{archiving, bump, may_have_run, pin, pin_of, settle, upsert};
use super::lifecycle::{internal, session_wire};
use super::page::{ENVELOPE, encoded_len};
use crate::caller::Caller;
use crate::members::Members;
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

fn refused(reason: Reason) -> KernelError {
    KernelError::Refused(reason)
}

impl<S: Store> Service<S> {
    /// SPEC §15.4. The role, shape and scope checks, the replay of a committed call
    /// for the gate, and the gate ran before.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn session_open(&mut self, caller: &Caller, p: SessionOpenParams) -> Outcome {
        self.once_more(|s| s.open_once(caller, &p))
    }

    fn open_once(&mut self, caller: &Caller, p: &SessionOpenParams) -> Outcome {
        let swarm = p.swarm_id.0;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::SessionOpen, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let record = self.kernel_record(&swarm)?;
        // A new admission (SPEC §14.2). It is checked here and not with the others, because it
        // comes after the replay and the gate (§15.2).
        if record.open_phase().is_some() {
            return Err(refused(Reason::TransitionInProgress));
        }
        let now = self.now();
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let member = p.member_id.0.clone();
        let lineage = openable(&members, &member, now)?;
        // The compare-and-set, absence included. The session of a terminated generation
        // is not the member's (§14.3).
        let previous = self
            .store
            .current_session(&swarm, &member)?
            .filter(|s| members.owns(s));
        if previous.as_ref().map(pin) != p.expected_session.as_ref().map(pin_of) {
            return Err(refused(Reason::RevisionMismatch));
        }
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let mut seq = self.next_free_seq(&write)?;
        let generation = lineage.map(|m| m.generation);
        // Open work that ends in a bind: what may have run is the operator's to settle
        // first; what never ran ends here and needs no `cleanup`.
        let open = self.store.open_intents(&swarm)?;
        for i in open
            .iter()
            .filter(|i| i.member.as_ref() == Some(&member) && i.kind.completes_by_bind())
        {
            if may_have_run(i) {
                return Err(refused(Reason::MemberBusy));
            }
            let superseded = Some(SettlementReason::Superseded);
            write.intents.push(upsert(
                settle(i, IntentState::Cancelled, superseded, now),
                i,
            ));
            write.audit.push(audit(
                "intent.superseded",
                format!(
                    "intent {} kind {} member {member} reason session_open",
                    i.intent_id, i.kind
                ),
            ));
        }
        // The next epoch follows the latest session, also an ended one.
        let epoch = match self.store.latest_session(&swarm, &member)? {
            None => Epoch::FIRST,
            Some(prev) => prev.epoch.next().ok_or(KernelError::Internal)?,
        };
        let session_id = SessionId::generate(self.random.as_ref()).map_err(internal)?;
        let session = SessionRecord {
            session_id,
            swarm,
            member: member.clone(),
            epoch,
            owner: SessionOwner::Operator(operator),
            binding: pull_only_binding_bytes(&session_id),
            ended: None,
            suspended: None,
        };
        let mut relied: Vec<ReliedSession> = previous
            .iter()
            .map(|s| ReliedSession {
                swarm,
                session_id: s.session_id,
                epoch: s.epoch,
            })
            .collect();
        let issued = match &p.credential {
            None => None,
            Some(c) => {
                let ceiling = c.ceiling.as_deref();
                if let Some(entries) = ceiling {
                    // The chain as this write leaves it: the member is live through the
                    // new session, and `active` if it was `admitted`.
                    relied.extend(self.open_ceiling(&members, &swarm, &member, entries)?);
                }
                let ttl = c.ttl_ms.map_or(TTL_DEFAULT_MS, Uint53::get);
                Some(self.new_credential(&Issuing {
                    caller,
                    session: &session,
                    ceiling,
                    ttl,
                    now,
                })?)
            }
        };
        let fresh = SessionOpenResult {
            session: session_wire(session_id, epoch.get())?,
            revoked: previous
                .as_ref()
                .map(|prev| session_wire(prev.session_id, prev.epoch.get()))
                .transpose()?,
            credential_id: issued.as_ref().map(|i| i.id),
            token: issued.as_ref().map(|i| i.token.clone()),
            expires_at_ms: issued.as_ref().map(|i| i.expires_at_ms),
            credential_withheld: None,
        };
        // Before anything commits (SPEC §15.3 check 9).
        if encoded_len(&fresh)?.saturating_add(ENVELOPE) > self.config.max_frame {
            return Err(invalid("the session.open result would exceed max_frame"));
        }
        let stored = to_object(&SessionOpenResult {
            token: None,
            credential_withheld: issued.as_ref().map(|_| Withheld),
            ..fresh.clone()
        })?;
        let live = match lineage {
            Some(m) => Some(m.clone()),
            None => self.adopted(&swarm, &member)?,
        };
        if let Some(mut active) = live.filter(|m| m.state == LineageState::Admitted) {
            active.state = LineageState::Active;
            active.activated_at = Some(now);
            active.activated_epoch = Some(epoch.get());
            write.raise_lineage()?;
            write.lineage.push(active);
        }
        if let Some(prev) = &previous {
            // Nothing native exists behind a pull-only session. The other open intents
            // that name the replaced session, a `reset` or `rebind`, ended above.
            if prev.owner.driver().is_some() && !archiving(&write, &open, pin(prev)) {
                let archive = self.archive_of(
                    prev,
                    generation,
                    IntentOrigin::Superseded,
                    bump(&mut seq)?,
                    now,
                )?;
                write.audit.push(audit(
                    "intent.issued",
                    format!(
                        "intent {} kind {} member {member} session {} owner {} reason owner_changed",
                        archive.intent_id,
                        IntentKind::Archive,
                        prev.session_id,
                        prev.owner
                    ),
                ));
                write.intents.push(IntentUpsert {
                    intent: archive,
                    expected: None,
                });
            }
        }
        // Availability is a driver's report about a native session (§14.15).
        write.availability.extend(self.availability_end(
            &swarm,
            &member,
            AvailableCause::DriverWithoutAvailability,
        )?);
        write.audit.push(audit(
            "session.opened",
            format!(
                "member {member} session {session_id}/{} owner {operator} replaced {} credential {}{}",
                epoch.get(),
                previous
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |s| s.session_id.to_string()),
                fresh
                    .credential_id
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |c| c.0.to_string()),
                self.authorized()
            ),
        ));
        write.session = Some(session);
        write.credential = issued.map(|i| Box::new(i.new));
        write.operation = Some(self.operation(key, digest, &stored)?);
        self.store.rely_on_sessions(relied);
        match self.commit_lifecycle_write(write) {
            // The answer the check would have given (Lead #364): the compare-and-set
            // when the member's session changed meanwhile, else the ceiling's. The
            // members are read again: the session that won may have activated its member.
            Err(e @ (KernelError::Refused(Reason::NotLive) | KernelError::Conflict(_))) => {
                let members = self.members(&swarm)?.ok_or_else(not_found)?;
                let unchanged = self
                    .store
                    .current_session(&swarm, &member)?
                    .filter(|s| members.owns(s))
                    .as_ref()
                    .map(pin)
                    == previous.as_ref().map(pin);
                return Err(match e {
                    _ if !unchanged => refused(Reason::RevisionMismatch),
                    KernelError::Refused(_) => refused(Reason::CeilingExceeds),
                    e => e,
                });
            }
            other => other?,
        }
        Ok((to_object(&fresh)?, Vec::new()))
    }
}

/// Whom [`Service::openable`] finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Openable {
    Configured,
    Generated { parent: MemberId },
}

impl<S: Store> Service<S> {
    /// The member that a `session.open` for `member` would be for now, for `operator
    /// approve`. `None`: the call would be refused.
    pub fn openable(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<Openable>, KernelError> {
        if let Some(policy) = self.committed_policy(swarm)?
            && policy.member(member).is_some()
        {
            return Ok(Some(Openable::Configured));
        }
        let now = self.wall();
        let live = self.latest_lineage(swarm, member)?;
        let live = live.filter(|m| may_have_session(m, now));
        Ok(live.map(|m| Openable::Generated { parent: m.parent }))
    }
}

/// A lineage member that is `active`, or `admitted` before its admission deadline.
fn may_have_session(m: &LineageMember, now: WallMs) -> bool {
    match m.state {
        LineageState::Active => true,
        LineageState::Admitted => now.0 < m.admitted_at.0.saturating_add(ADMISSION_DEADLINE_MS),
        LineageState::Terminated => false,
    }
}

/// SPEC §15.4 "Which members": a policy member (`None`), or a lineage member that is
/// `active`, or `admitted` before its admission deadline.
fn openable<'m>(
    members: &'m Members,
    member: &MemberId,
    now: WallMs,
) -> Result<Option<&'m LineageMember>, KernelError> {
    if members.policy.member(member).is_some() {
        return Ok(None);
    }
    let live = members.latest.get(member);
    let live = live.filter(|m| may_have_session(m, now));
    live.map(Some).ok_or_else(|| refused(Reason::NotLive))
}
