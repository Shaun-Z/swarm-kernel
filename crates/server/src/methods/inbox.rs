//! What a session does with the messages of its member (SPEC §15.9): `message.inbox`
//! and `message.ack`.

use swarm_kernel_core::binding::stranded_expiry_due;
use swarm_kernel_core::deadline::passed;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::MessageId;
use swarm_kernel_core::traits::{
    AuditEvent, DeliveryRecord, ExposeWrite, ReliedSession, StoredMessage, TransitionWrite, WallMs,
};
use swarm_kernel_proto::inbox::{
    AckResult, Acknowledged, InboxItem, InboxState, MessageAckParams, MessageAckResult,
    MessageInboxParams, MessageInboxResult,
};
use swarm_kernel_proto::wire::MessageIdWire;

use super::Outcome;
use super::credential::OwnCredential;
use super::driver::{SenderCheck, sender_allowed};
use super::page::{ItemsBudget, PageBudget, encoded_len};
use crate::caller::Caller;
use crate::content::record;
use crate::cursor;
use crate::damage::Unreadable;
use crate::members::Members;
use crate::service::{Live, Service, Store, audit, holder_traits, not_found, to_object};

/// How often one call decides again because the stored state changed between its reads
/// and its transaction. Only another process can change it.
const ROUNDS: usize = 4;

/// Messages read at once for a page. One may be as large as a frame.
const CHUNK: usize = 16;

/// One page of `message.inbox`, before its transaction.
struct Page {
    result: MessageInboxResult,
    /// The deliveries it lists for the first time.
    exposed: Vec<ExposeWrite>,
    /// Those whose sender lost the authorization.
    lost: Vec<TransitionWrite>,
    /// The sessions of the senders' ancestors that allow what it lists.
    relied: Vec<ReliedSession>,
}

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

/// Whether a call whose transaction failed with `e` decides again: only when nothing
/// but the stored state changed, and [`ROUNDS`] times at most.
pub(super) fn again(rounds: &mut usize, e: KernelError) -> Result<(), KernelError> {
    match e {
        KernelError::Conflict(_) | KernelError::Refused(Reason::NotLive) => {
            *rounds = rounds.saturating_add(1);
            if *rounds >= ROUNDS {
                return Err(KernelError::Conflict("the stored state keeps changing"));
            }
            Ok(())
        }
        e => Err(e),
    }
}

impl OwnCredential {
    /// The audit event of what the credential did to a delivery.
    pub(super) fn audit(&self, kind: &'static str) -> AuditEvent {
        let session = &self.session;
        let (id, epoch) = (session.session_id.0, session.epoch.get());
        audit(
            kind,
            format!("{} session {id} epoch {epoch}", self.credential_id),
        )
    }
}

/// The stored message as `message.inbox` lists it.
fn inbox_item(m: &StoredMessage) -> Result<InboxItem, Unreadable> {
    let (message, _) = record(m)?;
    let delivery_state = match m.delivery.status.state {
        DeliveryState::Queued => InboxState::Queued,
        DeliveryState::Dispatching => InboxState::Dispatching,
        DeliveryState::HandedOff => InboxState::HandedOff,
        DeliveryState::Uncertain => InboxState::Uncertain,
        _ => return Err(Unreadable),
    };
    Ok(InboxItem {
        expires_at_ms: message.delivery.expires_at_ms,
        message,
        delivery_state,
    })
}

impl<S: Store> Service<S> {
    /// `message.inbox`: the page is made on the state this request reads. The marks and
    /// settlements commit in one transaction, which requires that state again.
    pub(crate) fn message_inbox(&mut self, caller: &Caller, p: &MessageInboxParams) -> Outcome {
        let own = self.own_credential(caller)?;
        let tag = cursor::inbox_tag(&caller.principal, p)?;
        let after = p
            .cursor
            .as_ref()
            .map(|c| cursor::decode(c, own.swarm, tag))
            .transpose()?;
        let now = self.now();
        let mut rounds: usize = 0;
        let noted = self.notes.len();
        let page = loop {
            // Only the round that counts says what it passed over.
            self.notes.truncate(noted);
            let page = self.inbox_page(caller, &own, p, after, tag, now)?;
            if page.exposed.is_empty() && page.lost.is_empty() {
                break page;
            }
            self.store.rely_on_sessions(page.relied.clone());
            match self.store.expose(&page.exposed, &page.lost) {
                Ok(()) => break page,
                Err(e) => again(&mut rounds, e.into())?,
            }
        };
        self.committed()?;
        // No driver waits for what expired here: a lease settles it on its own.
        let events = self.committed_events(&page.lost);
        Ok((to_object(&page.result)?, events))
    }

    fn inbox_page(
        &mut self,
        caller: &Caller,
        own: &OwnCredential,
        p: &MessageInboxParams,
        mut after: Option<MessageId>,
        tag: [u8; 8],
        now: WallMs,
    ) -> Result<Page, KernelError> {
        let members = self.members(&own.swarm)?.ok_or_else(not_found)?;
        let live = self.live(&own.swarm)?;
        let record = self.kernel_record(&own.swarm)?;
        let policy_revision = self.store.policy(&own.swarm)?.map_or(0, |r| r.revision);
        let mut page = Page {
            result: MessageInboxResult {
                items: Vec::new(),
                next_cursor: None,
                as_of: self.as_of(caller, &record, policy_revision, now)?,
            },
            exposed: Vec::new(),
            lost: Vec::new(),
            relied: Vec::new(),
        };
        let limit = usize::from(p.limit.unwrap_or(MessageInboxParams::DEFAULT_LIMIT));
        let mut budget = PageBudget::new(&page.result, self.config.max_frame)?;
        let mut listed = ItemsBudget::new(p.max_bytes.map(u64::from));
        let mut last = None;
        loop {
            let chunk = self
                .store
                .inbox(&own.swarm, &own.member, after.as_ref(), CHUNK)?;
            let Some(end) = chunk.last().map(|m| m.delivery.message_id) else {
                return Ok(page);
            };
            after = Some(end);
            for m in chunk {
                if m.delivery.withdrawn {
                    continue;
                }
                let item = self.decoded(&own.swarm, "message", inbox_item(&m))?;
                let other = p.thread_id.as_ref();
                if other.is_some_and(|t| t.0 != item.message.thread_id.0) {
                    continue;
                }
                let d = m.delivery;
                // The timer settles it (SPEC §15.9). Until then nobody gets it.
                let queued = d.status.state == DeliveryState::Queued;
                if (queued && passed(now, d.expires_at))
                    || stranded_expiry_due(d.status, &d.domain, d.expires_at, now)
                {
                    continue;
                }
                let mut relied = Vec::new();
                if queued {
                    match sender_allowed(&members, &live, &d) {
                        SenderCheck::Allowed(r) => relied = r,
                        SenderCheck::Waits => continue,
                        SenderCheck::Lost => {
                            let note =
                                audit("delivery.authorization_lost", d.delivery_id.to_string());
                            let event = DeliveryEvent::AuthorizationLost;
                            page.lost
                                .extend(self.plan(&d, event, holder_traits(&d), note)?);
                            continue;
                        }
                    }
                }
                let size = encoded_len(&item)?;
                // Only after `max_frame` was lowered: it can never be shown, and it must
                // not keep the ones behind it from the member.
                if !budget.fits_alone(size) {
                    self.note_oversized(&d, size);
                    continue;
                }
                // An item above `max_bytes` ends the page. It is never skipped: the next page
                // starts with it, alone if it has to be.
                if page.result.items.len() == limit || !listed.take(size) || !budget.take(size) {
                    page.result.next_cursor =
                        last.map(|id| cursor::encode(tag, &id)).transpose()?;
                    return Ok(page);
                }
                last = Some(d.message_id);
                page.result.items.push(item);
                page.relied.extend(relied);
                if !d.exposed {
                    page.exposed.push(ExposeWrite {
                        delivery_id: d.delivery_id,
                        expected: d.status,
                        audit: own.audit("message.exposed"),
                        at: now,
                    });
                }
            }
        }
    }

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
                Err(e) => again(&mut rounds, e)?,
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
            _ if d.withdrawn => return Ok(Decided::unchanged(AckResult::Closed)),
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
            } else if !d.in_history {
                // Nothing the member was shown is taken back by a later revocation.
                match sender_allowed(members, live, &d) {
                    SenderCheck::Allowed(r) => relied = r,
                    // The member was never shown it, and does not learn of it now.
                    SenderCheck::Waits => return Ok(Decided::unchanged(AckResult::NotFound)),
                    SenderCheck::Lost => {
                        let w = settle(
                            DeliveryEvent::AuthorizationLost,
                            "delivery.authorization_lost",
                        )?;
                        return Ok(closed(w));
                    }
                }
            }
        }
        let note = own.audit("message.consumed");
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
