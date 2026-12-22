//! What a session does with the messages of its member (SPEC §15.9): `message.ack`.

use swarm_kernel_core::binding::stranded_expiry_due;
use swarm_kernel_core::deadline::passed;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::traits::{DeliveryRecord, ReliedSession, TransitionWrite, WallMs};
use swarm_kernel_proto::inbox::{AckResult, Acknowledged, MessageAckParams, MessageAckResult};
use swarm_kernel_proto::wire::MessageIdWire;

use super::Outcome;
use super::credential::OwnCredential;
use super::driver::sender_allowed;
use crate::caller::Caller;
use crate::members::Members;
use crate::service::{Live, Service, Store, audit, holder_traits, not_found, to_object};

/// How often one `message.ack` decides again because the stored state changed between
/// its reads and its transaction. Only another process can change it.
const ACK_ROUNDS: usize = 4;

/// What one ID of a `message.ack` comes to.
struct Decided {
    result: AckResult,
    /// The delivery as it was read, and its change.
    write: Option<(DeliveryRecord, TransitionWrite)>,
    /// The sessions of the sender's ancestors that allow the change.
    relied: Vec<ReliedSession>,
}

impl Decided {
    fn unchanged(result: AckResult) -> Self {
        Self {
            result,
            write: None,
            relied: Vec::new(),
        }
    }
}

impl<S: Store> Service<S> {
    /// `message.ack`: every ID is decided on the state this request reads, and all
    /// changes commit in one transaction, which requires that state again.
    pub(crate) fn message_ack(&mut self, caller: &Caller, p: &MessageAckParams) -> Outcome {
        let own = self.own_credential(caller)?;
        let now = self.now();
        let mut rounds: usize = 0;
        let decided = loop {
            let decided = self.decide_acks(&own, &p.message_ids, now)?;
            let writes: Vec<TransitionWrite> = decided
                .iter()
                .filter_map(|d| d.write.as_ref().map(|(_, w)| w.clone()))
                .collect();
            if writes.is_empty() {
                break decided;
            }
            let relied = decided.iter().flat_map(|d| d.relied.iter().copied());
            self.store.rely_on_sessions(relied.collect());
            match self.commit_transitions(&writes, Vec::new(), None) {
                Ok(()) => break decided,
                Err(KernelError::Conflict(_) | KernelError::Refused(Reason::NotLive)) => {
                    rounds = rounds.saturating_add(1);
                    if rounds >= ACK_ROUNDS {
                        return Err(KernelError::Conflict("the stored state keeps changing"));
                    }
                }
                Err(e) => return Err(e),
            }
        };
        // The changes committed: what follows only reads, and a failed read keeps the
        // reply (EVENTS-AUDIT).
        let mut writes = Vec::with_capacity(decided.len());
        let mut unblocked = false;
        for (d, w) in decided.iter().filter_map(|d| d.write.as_ref()) {
            // The driver has yet to say that the session it delivered to is running.
            if d.status.state == DeliveryState::Dispatching {
                self.hold_leased_session(d);
            }
            unblocked |= matches!(
                d.status.state,
                DeliveryState::Queued | DeliveryState::Dispatching
            );
            writes.push(w.clone());
        }
        self.committed()?;
        // The next message of a pair waited for the one that ended here.
        if unblocked {
            self.wake_if_waiting(&own.swarm, &own.member);
        }
        let events = self.committed_events(&writes);
        let results = p
            .message_ids
            .iter()
            .zip(&decided)
            .map(|(id, d)| Acknowledged {
                message_id: *id,
                result: d.result,
            })
            .collect();
        Ok((to_object(&MessageAckResult { results })?, events))
    }

    fn decide_acks(
        &mut self,
        own: &OwnCredential,
        ids: &[MessageIdWire],
        now: WallMs,
    ) -> Result<Vec<Decided>, KernelError> {
        let members = self.members(&own.swarm)?.ok_or_else(not_found)?;
        let live = self.live(&own.swarm)?;
        ids.iter()
            .map(|id| match self.addressed(own, *id)? {
                Some(d) => self.decide_ack(own, &members, &live, d, now),
                None => Ok(Decided::unchanged(AckResult::NotFound)),
            })
            .collect()
    }

    /// The delivery of message `id`, when it is addressed to the credential's member.
    fn addressed(
        &self,
        own: &OwnCredential,
        id: MessageIdWire,
    ) -> Result<Option<DeliveryRecord>, KernelError> {
        // Nothing is read about another Swarm.
        let Some(id) = id.to_core().filter(|id| id.swarm == own.swarm) else {
            return Ok(None);
        };
        let stored = self.store.message(&id)?;
        Ok(stored
            .map(|m| m.delivery)
            .filter(|d| d.recipient == own.member))
    }

    /// SPEC §15.9 `message.ack` for one delivery to the member: its deadline, then the
    /// sender's authorization, then its state.
    fn decide_ack(
        &self,
        own: &OwnCredential,
        members: &Members,
        live: &Live,
        d: DeliveryRecord,
        now: WallMs,
    ) -> Result<Decided, KernelError> {
        let settle = |event, kind| {
            self.plan(
                &d,
                event,
                holder_traits(&d),
                audit(kind, d.delivery_id.to_string()),
            )
        };
        let closed = |write: Option<TransitionWrite>| Decided {
            write: write.map(|w| (d.clone(), w)),
            ..Decided::unchanged(AckResult::Closed)
        };
        match d.status.state {
            DeliveryState::Consumed => {
                return Ok(Decided::unchanged(AckResult::AlreadyConsumed));
            }
            DeliveryState::Expired | DeliveryState::Failed => {
                return Ok(Decided::unchanged(AckResult::Closed));
            }
            _ => {}
        }
        if stranded_expiry_due(d.status, &d.domain, d.expires_at, now) {
            let w = settle(DeliveryEvent::StrandedDeadline, "delivery.deadline")?;
            return Ok(closed(w));
        }
        let mut deadline_note = None;
        let mut relied = Vec::new();
        if d.status.state == DeliveryState::Queued {
            if passed(now, d.expires_at) {
                let w = settle(DeliveryEvent::Deadline, "delivery.deadline")?
                    .ok_or(KernelError::Internal)?;
                if w.next.state == DeliveryState::Expired {
                    return Ok(closed(Some(w)));
                }
                // It may have been handed off, so the deadline leaves it `uncertain`,
                // and this call settles it. Both are one change of the row.
                deadline_note = Some(w.audit);
            } else if !d.exposed {
                // Nothing the member was shown is taken back by a later revocation.
                match sender_allowed(members, live, &d) {
                    Some(r) => relied = r,
                    None => {
                        let w = settle(
                            DeliveryEvent::AuthorizationLost,
                            "delivery.authorization_lost",
                        )?;
                        return Ok(closed(w));
                    }
                }
            }
        }
        let note = audit(
            "message.consumed",
            format!(
                "{} session {} epoch {}",
                own.credential_id,
                own.session.session_id.0,
                own.session.epoch.get()
            ),
        );
        let mut w = self
            .plan(&d, DeliveryEvent::Acknowledge, holder_traits(&d), note)?
            .ok_or(KernelError::Internal)?;
        if let Some(first) = deadline_note {
            w.also_audit = Some(std::mem::replace(&mut w.audit, first));
        }
        // Nothing waits for the member any more (SPEC §14.15).
        w.deadline = d.deadline().released(now);
        Ok(Decided {
            result: AckResult::Consumed,
            write: Some((d, w)),
            relied,
        })
    }
}
