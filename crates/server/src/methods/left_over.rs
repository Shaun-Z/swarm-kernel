//! What an end passed over is settled after the repair, before anything acts on it (SPEC
//! §15.11 "After the repair"). `session.end`, `driver.detach`, `member.terminate` with the
//! scopes `remove` and `stop_all`, and a revocation go on past a row that they cannot read,
//! so once it is repaired it may still name a session or a member that is gone. A marked
//! Swarm is served again only after a restart, so one pass at the start finds them all.
//!
//! The pass asks what the rows say now and no record of what was passed over. In a ledger
//! in which every end settled what it had to, it finds nothing and writes nothing.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::binding::SessionEndReason;
use swarm_kernel_core::credential::Credential;
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{MAX_SAFE_INTEGER, MemberId, ProposalId, SwarmId};
use swarm_kernel_core::lineage::{
    Intent, IntentOrigin, IntentState, LifecycleWrite, LineageState, Proposal, SettlementReason,
    TerminationReason,
};
use swarm_kernel_core::traits::{DeliveryRecord, SessionRecord, WallMs};

use super::intents::{settle, upsert};
use crate::members::Members;
use crate::service::{Service, Store, audit};

/// No credential expires later: every live one.
const EVER: WallMs = WallMs(MAX_SAFE_INTEGER);

/// Whether the policy names `id`, or a generation of it is alive.
fn is_member(members: &Members, id: &MemberId) -> bool {
    members.policy.member(id).is_some() || members.latest.contains_key(id)
}

/// `roots` and every live generated member below one of them, deepest first. One that the
/// policy names is no generated member, and stays with those below it.
pub(super) fn with_everybody_below(
    members: &Members,
    roots: &BTreeMap<MemberId, TerminationReason>,
) -> Vec<(MemberId, TerminationReason)> {
    if roots.is_empty() {
        return Vec::new();
    }
    let effective = members.effective();
    let mut found: BTreeSet<MemberId> = roots.keys().cloned().collect();
    for id in roots.keys() {
        found.extend(effective.descendants(id));
    }
    let mut all = effective.all_lineage_deepest_first();
    all.retain(|id| found.contains(id));
    all.into_iter()
        .map(|id| {
            let below = TerminationReason::AncestorTerminated;
            let reason = roots.get(&id).copied().unwrap_or(below);
            (id, reason)
        })
        .collect()
}

/// The live generated members whose parent is no member any more: an end passes over a child
/// when its row does not say whose it is, and `principal rotate --leaked` leaves those below a
/// member that it ends to the kernel (SPEC §12.2).
pub(super) fn orphans(members: &Members) -> BTreeMap<MemberId, TerminationReason> {
    let live = members.latest.iter();
    live.filter(|(_, m)| !is_member(members, &m.parent))
        .map(|(id, _)| (id.clone(), TerminationReason::AncestorTerminated))
        .collect()
}

impl<S: Store> Service<S> {
    /// Settles in every served `kernel` Swarm what an end passed over. A Swarm in which that
    /// fails is not served, because something would act on the rest.
    ///
    /// # Errors
    /// The Swarms could not be listed.
    pub(super) fn settle_left_over(&mut self, now: WallMs) -> Result<(), KernelError> {
        let swarms = self.store.swarms()?;
        self.contain_damage();
        // Read once: the store lists these for all Swarms.
        let live = self.store.credentials_expiring(EVER, usize::MAX)?;
        let proposals = self.store.proposals_at_start()?;
        // Only the damage of a proposal lets it wait past a Stop All, so mostly nobody asks.
        let since_stop = if proposals.is_empty() {
            BTreeMap::new()
        } else {
            self.store.proposed_since_stop()?
        };
        self.contain_damage();
        for s in swarms {
            let swarm = s.swarm_id;
            if self.is_damaged(&swarm) {
                continue;
            }
            let since = since_stop.get(&swarm);
            let mut settled = self.settle_left_over_in(&swarm, &live, &proposals, since, now);
            self.contain_damage();
            // A read or write that failed once is no reason to leave a Swarm out.
            if !self.is_damaged(&swarm)
                && settled
                    .as_ref()
                    .is_err_and(|e| !matches!(e, KernelError::CorruptStore(_)))
            {
                settled = self.settle_left_over_in(&swarm, &live, &proposals, since, now);
                self.contain_damage();
            }
            if let Err(e) = settled {
                self.not_settled(&swarm, &e);
            }
        }
        // They are for whoever is connected, and nobody is yet.
        self.stranded.clear();
        Ok(())
    }

    fn settle_left_over_in(
        &mut self,
        swarm: &SwarmId,
        live: &[Credential],
        proposals: &[Proposal],
        since_stop: Option<&BTreeSet<ProposalId>>,
        now: WallMs,
    ) -> Result<(), KernelError> {
        let Some(record) = self.store.authority(swarm)?.filter(|r| r.is_kernel()) else {
            return Ok(());
        };
        let Some(members) = self.members(swarm)? else {
            return Ok(());
        };
        self.parents_known(&members)?;
        let mut write = LifecycleWrite::new(*swarm, now, record.lineage_revision);
        // In this order: what follows rests on who is a member, and then on the sessions.
        self.settle_terminations(
            &mut write,
            &members,
            &with_everybody_below(&members, &orphans(&members)),
            IntentOrigin::Terminate,
            "kernel",
            now,
        )?;
        let mut sessions = self.sessions_left_over(swarm, &members)?;
        sessions.retain(|(s, _)| {
            let ended = write.ended_sessions.iter();
            ended.clone().all(|e| e.session_id != s.session_id)
        });
        let open = self.store.open_intents(swarm)?;
        // The end of a session settles what was to replace it.
        let mut replaced = self.replaced_by_nothing(&open)?;
        let mut seq = self.next_free_seq(&write)?;
        for i in &open {
            self.settle_ended_generation(&mut write, i, &mut seq)?;
        }
        for (session, reason) in &sessions {
            self.end_session(&mut write, session, *reason, None, &mut seq)?;
            replaced.retain(|s| s.session_id != session.session_id);
        }
        for session in &replaced {
            self.supersede_pinned(&mut write, session, false, None, &mut seq, now)?;
        }
        self.settle_open_deliveries(&mut write, &members)?;
        for proposal in proposals.iter().filter(|p| p.swarm == *swarm) {
            if write
                .proposals
                .iter()
                .any(|p| p.proposal_id == proposal.proposal_id)
            {
                continue;
            }
            // What was asked for before a Stop All takes no effect after it (SPEC §14.6).
            if since_stop.is_some_and(|ids| !ids.contains(&proposal.proposal_id)) {
                Self::supersede_stopped(&mut write, proposal.clone());
            } else if !is_member(&members, &proposal.parent)
                && let Some(parent) = self.store.latest_lineage(swarm, &proposal.parent)?
                && parent.is_terminated()
            {
                Self::supersede_proposal(&mut write, proposal.clone());
            }
        }
        let credentials = self.credentials_left_over(swarm, live)?;
        if write.is_empty() && credentials == 0 {
            return Ok(());
        }
        let counts = format!(
            "members {} sessions {} deliveries {} intents {} proposals {} credentials \
             {credentials}",
            write.lineage.len(),
            write.ended_sessions.len(),
            write.deliveries.len(),
            write
                .intents
                .iter()
                .filter(|u| u.expected.is_some())
                .count(),
            write.proposals.len(),
        );
        write
            .audit
            .push(audit("swarm.left_over_settled", counts.clone()));
        let native = sessions.iter().filter(|(s, reason)| {
            *reason == SessionEndReason::Terminated && s.owner.driver().is_some()
        });
        let native: Vec<String> = native
            .map(|(s, _)| {
                format!(
                    "swarm {swarm}: the session {} of {} ended after its member; no archive \
                     intent was issued, so its native session may still run",
                    s.session_id, s.member
                )
            })
            .collect();
        // The store ends the credentials with every write of this kind.
        self.commit_intents(write)?;
        self.notes.push(format!(
            "swarm {swarm}: settled what earlier ends had passed over: {counts}"
        ));
        self.notes.extend(native);
        Ok(())
    }

    /// Whoever has a child had a session when it asked for it, or was a generated member. A
    /// parent of whom no row knows is no ended one: its name is damaged, and the child must
    /// not end for that.
    pub(super) fn parents_known(&self, members: &Members) -> Result<(), KernelError> {
        for m in members.latest.values() {
            if !is_member(members, &m.parent)
                && self.store.latest_lineage(&m.swarm, &m.parent)?.is_none()
                && self.store.latest_session(&m.swarm, &m.parent)?.is_none()
            {
                return Err(self.damaged(&m.swarm, "lineage"));
            }
        }
        Ok(())
    }

    /// The open sessions of `swarm` that should have ended, with the reason why. No `archive`
    /// follows: the rows do not say safely that the native session works for nobody else now
    /// (SPEC §14.9), and one without power is the smaller harm. The log names it.
    fn sessions_left_over(
        &self,
        swarm: &SwarmId,
        members: &Members,
    ) -> Result<Vec<(SessionRecord, SessionEndReason)>, KernelError> {
        let mut out = Vec::new();
        for s in self.store.sessions_left_over(swarm)? {
            let reason = if self.store.is_revoked(&s.owner.principal())? {
                SessionEndReason::Revoked
            } else if members.policy.member(&s.member).is_none() {
                SessionEndReason::Terminated
            } else {
                // The policy has taken the name of an ended member over.
                continue;
            };
            out.push((s, reason));
        }
        Ok(out)
    }

    /// Ends `i` when it is to bind a generation that has ended or is not the latest of its
    /// member, as the end of the member would have (SPEC §14.6).
    fn settle_ended_generation(
        &self,
        write: &mut LifecycleWrite,
        i: &Intent,
        seq: &mut u64,
    ) -> Result<(), KernelError> {
        let (true, true, Some(member), Some(generation)) = (
            i.is_open(),
            i.kind.completes_by_bind(),
            &i.member,
            i.generation,
        ) else {
            return Ok(());
        };
        let Some(latest) = self.store.latest_lineage(&write.swarm, member)? else {
            return Ok(());
        };
        if latest.generation == generation && latest.state != LineageState::Terminated {
            return Ok(());
        }
        let origin = match latest.terminated_reason {
            Some(TerminationReason::StopAll) => IntentOrigin::StopAll,
            Some(TerminationReason::Removed | TerminationReason::AncestorTerminated) => {
                IntentOrigin::Remove
            }
            _ => IntentOrigin::Superseded,
        };
        let superseded = SettlementReason::Superseded;
        if self
            .end_with_cleanup(write, i, superseded, origin, seq)?
            .is_none()
        {
            write.intents.push(upsert(
                settle(i, IntentState::Cancelled, Some(superseded), write.at),
                i,
            ));
        }
        write.audit.push(audit(
            "intent.superseded",
            format!(
                "intent {} kind {} member {member} generation {generation}",
                i.intent_id, i.kind
            ),
        ));
        Ok(())
    }

    /// Settles the open deliveries to and from whoever is no member any more (SPEC §14.6).
    /// Strands each `uncertain` one that somebody sent who is no member any more, and each
    /// bound one whose recipient has had no session since the one that it was handed to, or a
    /// later one, ended (SPEC §15.9). Which session ended and why does not matter.
    fn settle_open_deliveries(
        &self,
        write: &mut LifecycleWrite,
        members: &Members,
    ) -> Result<(), KernelError> {
        let open = self.store.deliveries_in(
            &write.swarm,
            &[
                DeliveryState::Queued,
                DeliveryState::Dispatching,
                DeliveryState::Uncertain,
            ],
        )?;
        let nobodys = |d: &DeliveryRecord| {
            let sent = !is_member(members, &d.sender);
            match d.status.state {
                DeliveryState::Uncertain => sent && !d.domain.stranded,
                _ => sent || !is_member(members, &d.recipient),
            }
        };
        if open.iter().any(nobodys) {
            self.settle_ended_deliveries(write, &|m| !is_member(members, m), false)?;
        }
        // The epoch of the latest session of each recipient, if that session has ended.
        let mut over: BTreeMap<&MemberId, Option<u64>> = BTreeMap::new();
        for d in &open {
            if d.domain.session.is_some() && !over.contains_key(&d.recipient) {
                let latest = self.store.latest_session(&write.swarm, &d.recipient)?;
                let epoch = latest.filter(|s| s.ended.is_some()).map(|s| s.epoch.get());
                over.insert(&d.recipient, epoch);
            }
        }
        // A recipient with a session again is left alone: the bind has stranded what is
        // outside its domain, and a sound ledger can hold one that is inside.
        self.strand_outside(write, &open, "left_over", |d| {
            let lease = d.domain.session?;
            let epoch = over.get(&d.recipient).copied().flatten()?;
            (epoch >= lease.epoch).then_some(None)
        })?;
        Ok(())
    }

    /// How many credentials in `live` are over because their session or their issuer is, by
    /// rows that can be read. Without a session row nothing is proven, and the credential is
    /// refused as before (SPEC §15.3). A member ends with its session.
    fn credentials_left_over(
        &self,
        swarm: &SwarmId,
        live: &[Credential],
    ) -> Result<usize, KernelError> {
        let mut over = 0_usize;
        for c in live.iter().filter(|c| c.swarm == *swarm) {
            let latest = self.store.latest_session(swarm, &c.member)?;
            let session = latest.is_some_and(|s| {
                s.epoch > c.epoch || s.session_id == c.session && s.ended.is_some()
            });
            if session || self.store.is_revoked(&c.issued_by)? {
                over = over.saturating_add(1);
            }
        }
        Ok(over)
    }
}
