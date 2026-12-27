//! `message.send`, `message.get`, `message.list` (SPEC §7.1, ADR 034151 §7).

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use swarm_kernel_core::authz::{Action, Decision, DenyReason, authorize_with_ceiling};
use swarm_kernel_core::availability::Deadline;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::fingerprint::{SendFields, send_fingerprint};
use swarm_kernel_core::ids::{DeliveryId, MemberId, MessageId, SwarmId};
use swarm_kernel_core::policy::Grant;
use swarm_kernel_core::traits::{
    Admission, AdmitOutcome, AdmittedOnce, ExposeWrite, PrincipalRef, StoreError, StoredMessage,
    WallMs, Whose,
};
use swarm_kernel_proto::credential::SessionMessageSendParams;
use swarm_kernel_proto::text::Str;
use swarm_kernel_proto::wire::{
    AdmittedState, MessageGetParams, MessageGetResult, MessageIdWire, MessageListParams,
    MessageListResult, MessageSendParams, MessageSendResult, SessionRef,
};

use super::Outcome;
use super::authority::SESSION_VIEWER;
use super::availability::recipient_availability;
use super::credential::OwnCredential;
use super::inbox::again;

/// The longest text around the message record of the only lease, and of the only item of
/// an inbox (its fields beside the record, the sender's credential and `as_of`).
pub(super) const LEASE_WRAPPER: usize = 2_048;

/// Bytes reserved for `"as_of":{…}` in a `message.list` page: seven uint53
/// fields with their names encode in under 300 bytes.
pub(super) const AS_OF_RESERVE: usize = 320;

/// How many messages `message.list` reads at once at most, when its filters leave out many.
const READ_AT_ONCE: usize = 256;
use crate::caller::Caller;
use crate::content::{SenderAuth, StoredContent, record};
use crate::cursor;
use crate::members::Members;
use crate::service::{Live, Service, Store, invalid, not_found, to_object};

/// Whether an unsettled message says what its fingerprint was made of.
fn as_admitted(a: &AdmittedOnce) -> bool {
    let (Ok(to), Ok(c)) = (
        a.recipient.parse::<MemberId>(),
        StoredContent::decode(&a.content),
    ) else {
        return false;
    };
    let reply_to = c.reply_to.map(MessageIdWire::to_core);
    // A reply that no longer names a message.
    if reply_to == Some(None) {
        return false;
    }
    let now = send_fingerprint(&SendFields {
        to: &to,
        thread_id: &c.thread_id.0,
        thread_title: c.thread_title.as_ref().map(|t| t.as_str()),
        reply_to: reply_to.flatten().as_ref(),
        summary: c.summary.as_str(),
        tag: c.tag.map(|t| t.as_str()),
        body: c.body.as_str(),
    });
    a.same_sender && a.fingerprint == now.0
}

/// Who reads: an operator sees every message of its swarms; a member sees what it
/// sent or received (ADR 034151 §7). A session credential sees what its member sent,
/// and what it received once that is in its history (SPEC §15.9 "History is not
/// pending delivery").
enum Viewer {
    Operator,
    Member(MemberId),
    Session(MemberId),
}

impl Viewer {
    fn sees(&self, m: &StoredMessage) -> bool {
        match self {
            Viewer::Operator => true,
            Viewer::Member(member) => {
                m.delivery.sender == *member || m.delivery.recipient == *member
            }
            Viewer::Session(member) => {
                m.delivery.sender == *member
                    || (m.delivery.recipient == *member && m.delivery.in_history)
            }
        }
    }
}

/// The shape rule of `viewer` per role (SPEC §7.1, §15.3), before any lookup.
fn viewer_shape(caller: &Caller, viewer: Option<&SessionRef>) -> Result<(), KernelError> {
    match (caller.principal, viewer) {
        (PrincipalRef::Driver(_), None) => Err(invalid("drivers must send viewer")),
        (PrincipalRef::Driver(_), Some(_)) | (_, None) => Ok(()),
        (PrincipalRef::Session(_), Some(_)) => Err(invalid(SESSION_VIEWER)),
        (_, Some(_)) => Err(invalid("operators must not send viewer")),
    }
}

const MS_PER_MINUTE: u64 = 60_000;

/// Whether `sender` may message `to` (SPEC §7.1 `message.send` steps 2–3): `to`
/// is a policy member or an `active` lineage member (§14.3), not the sender, and
/// the policy allows the pair, including the rule-4 topology exception. The one
/// code path for `message.send` and `capability.check` `team.message` with a
/// recipient scope (Lead ruling #1720), so a check never disagrees with the send.
/// `ceiling` is a session credential's (SPEC §15.7); a driver's call has none.
pub(crate) fn send_decision(
    members: &Members,
    live: &Live,
    sender: &MemberId,
    to: &MemberId,
    ceiling: Option<&[Grant]>,
) -> Decision {
    if !members.reachable(to) {
        return Decision::Deny(DenyReason::UnknownTarget);
    }
    if to == sender {
        return Decision::Deny(DenyReason::SelfTarget);
    }
    authorize_with_ceiling(
        &members.effective(),
        live,
        sender,
        Action::MessageSend { to },
        ceiling,
    )
}

impl<S: Store> Service<S> {
    /// Marks the Swarms with an unsettled message that is not the one its sender
    /// admitted (SPEC §15.11): its sender, its recipient or its content was changed.
    /// Nothing compares a message again before it is leased or shown, so a check that
    /// fails is an error of the start.
    pub(crate) fn check_messages(&mut self) -> Result<(), KernelError> {
        let mut changed = BTreeSet::new();
        let read = self.store.admissions_at_start(&mut |a| {
            if !as_admitted(&a) {
                changed.insert(a.swarm);
            }
        });
        for swarm in &changed {
            // Recorded here and marked below.
            let _ = self.decoded(swarm, "message, delivery or idempotency", Err::<(), ()>(()));
        }
        self.contain_damage();
        read.map_err(KernelError::from)
    }

    /// Refuses when an unsettled message of `swarm` is not the one its sender admitted, as
    /// [`Self::check_messages`]. What it meets of other Swarms is not this request's to mark.
    pub(crate) fn check_messages_of(&self, swarm: &SwarmId) -> Result<(), KernelError> {
        const KIND: &str = "message, delivery or idempotency";
        let before = self.store.take_damage();
        let mut changed = false;
        let read = self.store.admissions_at_start(&mut |a| {
            changed |= a.swarm == *swarm && !as_admitted(&a);
        });
        let met = self.store.take_damage();
        self.store.put_damage(before);
        read?;
        if changed || met.iter().any(|d| d.whose == Whose::Swarm(*swarm)) {
            return Err(self.damaged(swarm, KIND));
        }
        Ok(())
    }

    pub(crate) fn message_send(&mut self, caller: &Caller, p: MessageSendParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        // 1. The `from` session is current; its member is the sender.
        let sender = self.attested_session(caller, &swarm, &p.from)?.member;
        let viewer = Viewer::Member(sender.clone());
        self.admit_message(
            caller,
            &p,
            sender,
            SenderAuth::Driver(driver),
            None,
            &viewer,
        )
    }

    /// `message.send` from a session principal (SPEC §15.3): the sender and the Swarm
    /// are the credential's, and its ceiling narrows the member's grants.
    pub(crate) fn session_message_send(
        &mut self,
        caller: &Caller,
        p: SessionMessageSendParams,
    ) -> Outcome {
        let own = self.own_credential(caller)?;
        let p = p.into_send(own.swarm, own.session);
        let viewer = Viewer::Session(own.member.clone());
        self.admit_message(
            caller,
            &p,
            own.member,
            SenderAuth::Session(own.credential_id),
            own.ceiling.as_deref(),
            &viewer,
        )
    }

    /// Steps 2–6 of `message.send` for an authenticated `sender`, whoever vouched for
    /// it. `viewer` decides which messages `reply_to` may cite.
    fn admit_message(
        &mut self,
        caller: &Caller,
        p: &MessageSendParams,
        sender: MemberId,
        auth: SenderAuth,
        ceiling: Option<&[Grant]>,
        viewer: &Viewer,
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        // 2. `to` is a member and not the sender.
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let policy = members.policy.clone();
        let to = p.to.0.clone();
        // 2–3. One decision with `capability.check` (Lead ruling #1720): an
        // unreachable recipient is `not_found`, the sender itself
        // `invalid_params`, any other denial `forbidden`.
        let live = self.live(&swarm)?;
        match send_decision(&members, &live, &sender, &to, ceiling) {
            Decision::Allow => {}
            Decision::Deny(DenyReason::UnknownTarget) => return Err(not_found()),
            Decision::Deny(DenyReason::SelfTarget) => {
                return Err(invalid("a member cannot message itself"));
            }
            Decision::Deny(_) => return Err(KernelError::Forbidden),
        }
        self.rely_on(&live, &sender);
        // 4. `reply_to` exists and is visible to the sender; any failure is not_found.
        let reply_to = match p.reply_to {
            None => None,
            Some(wire) => {
                let id = wire.to_core().ok_or_else(not_found)?;
                let cited = self
                    .store
                    .message(&id)?
                    .filter(|m| id.swarm == swarm && viewer.sees(m))
                    .ok_or_else(not_found)?;
                Some(cited.delivery.message_id)
            }
        };
        // 5–6. Idempotency and queue caps are checked by the store in the admission
        // transaction, which also allocates origin_seq.
        let fingerprint = send_fingerprint(&SendFields {
            to: &to,
            thread_id: &p.thread_id.0,
            thread_title: p.thread_title.as_ref().map(|t| t.as_str()),
            reply_to: reply_to.as_ref(),
            summary: p.summary.as_str(),
            tag: p.tag.map(|t| t.as_str()),
            body: p.body.as_str(),
        });
        let now = self.now();
        let expires_at = u64::from(policy.concurrency().expiry_minutes)
            .checked_mul(MS_PER_MINUTE)
            .and_then(|ms| now.0.checked_add(ms))
            .ok_or(KernelError::Internal)?;
        // Every admitted message must fit, as the single item of a `driver.lease`
        // result, in `max_frame` (SPEC §7.1): measure it with the longest values the
        // kernel adds.
        if !self.fits_in_a_lease(p, &to, &sender)? {
            return Err(invalid("the message is too large to be delivered"));
        }
        let content = StoredContent::new(p, auth);
        // A recipient that cannot work: the message waits, and its time stands still
        // (SPEC §14.15).
        let mut deadline = Deadline {
            expires_at: WallMs(expires_at),
            hold: None,
        };
        let outage = self.store.availability(&swarm, &to)?;
        if outage.is_some() {
            deadline = deadline.held(now, now).unwrap_or(deadline);
        }
        // Not part of the stored result: a repeat shows the state of now.
        let recipient_availability = recipient_availability(caller, outage.as_ref(), now)?;
        let delivery_id =
            DeliveryId::generate(self.random.as_ref()).map_err(|_| KernelError::Internal)?;
        let admission = Admission {
            swarm,
            origin_node: self.config.node_id,
            sender,
            sender_session: (
                p.from.session_id.0,
                p.from.epoch().ok_or(KernelError::Internal)?,
            ),
            recipient: to.clone(),
            idempotency_key: p.idempotency_key.0.clone(),
            fingerprint,
            delivery_id,
            admitted_at: now,
            expires_at: deadline.expires_at,
            hold: deadline.hold,
            content: content.encode()?,
            limits: self.config.queue,
            remember_since: WallMs(now.0.saturating_sub(self.config.idempotency_window_ms)),
        };
        let (message_id, delivery_id, duplicate) =
            match self.store.admit(admission).map_err(|e| match e {
                // An ancestor's session ended since the decision above: its answer now.
                StoreError::NotLive => KernelError::Forbidden,
                e => e.into(),
            })? {
                AdmitOutcome::Admitted {
                    message_id,
                    delivery_id,
                } => (message_id, delivery_id, false),
                AdmitOutcome::Duplicate {
                    message_id,
                    delivery_id,
                } => (message_id, delivery_id, true),
                AdmitOutcome::FingerprintConflict => {
                    return Err(KernelError::Conflict(
                        "idempotency_key was used for a different message",
                    ));
                }
                AdmitOutcome::QueueFull => {
                    return Err(KernelError::Busy {
                        retry_after_ms: self.config.busy_retry_after_ms,
                    });
                }
            };
        self.committed()?;
        let mut events = Vec::new();
        if !duplicate {
            // The admission committed: a failed read from here on costs the event or
            // delays the wake-up, never the reply (EVENTS-AUDIT).
            self.became_queued(&swarm, &to);
            let admitted = self
                .store
                .delivery(&delivery_id)
                .map_err(KernelError::from)
                .and_then(|r| r.ok_or_else(|| self.missing("delivery")))
                .and_then(|record| self.state_event(&record));
            match admitted {
                Ok(event) => events.push(event),
                Err(e) => self.not_sent(&delivery_id, &e),
            }
        }
        let result = to_object(&MessageSendResult {
            message_id: MessageIdWire::from_core(message_id).ok_or(KernelError::Internal)?,
            delivery_id: Str(delivery_id),
            state: AdmittedState::Admitted,
            duplicate,
            recipient_availability,
        })?;
        Ok((result, events))
    }

    /// Whether `p`, encoded as the only lease of a `driver.lease` response or the only
    /// item of a `message.inbox` response, stays within `max_frame`. Identifiers have
    /// fixed lengths; numbers take their longest form; the lease wrapper (recipient,
    /// session, a binding of at most 128 bytes escaped six-fold, epoch, TTL) and the
    /// envelope get a fixed allowance.
    fn fits_in_a_lease(
        &self,
        p: &MessageSendParams,
        to: &MemberId,
        sender: &MemberId,
    ) -> Result<bool, KernelError> {
        use swarm_kernel_proto::text::Uint53;
        use swarm_kernel_proto::wire::{DeliveryView, MessageRecord, SenderAuthWire, StateWire};
        const MAX: u64 = 9_007_199_254_740_991;
        let id = MessageIdWire {
            swarm_id: p.swarm_id,
            origin_node: Str(self.config.node_id),
            origin_seq: swarm_kernel_proto::text::Positive::try_from(MAX)
                .map_err(|_| KernelError::Internal)?,
        };
        let longest = Uint53::try_from(MAX).map_err(|_| KernelError::Internal)?;
        let record = MessageRecord {
            message_id: id,
            from_member_id: Str(sender.clone()),
            to_member_id: Str(to.clone()),
            thread_id: p.thread_id.clone(),
            thread_title: p.thread_title.clone(),
            reply_to: p.reply_to.map(|_| id),
            summary: p.summary.clone(),
            tag: p.tag,
            body: p.body.clone(),
            admitted_at_ms: longest,
            delivery: DeliveryView {
                delivery_id: Str(DeliveryId::from_u128(u128::MAX)),
                state: StateWire::Dispatching,
                outcome_unknown: false,
                expires_at_ms: longest,
                stranded: true,
                withdrawn: true,
                // Never together with `withdrawn`, which is longer.
                exposed: false,
            },
            sender_auth: SenderAuthWire::Session,
            credential_id: Some(Str(swarm_kernel_core::ids::CredentialId::from_u128(
                u128::MAX,
            ))),
        };
        let size = serde_json::to_vec(&record)
            .map_err(|_| KernelError::Internal)?
            .len();
        Ok(size
            .saturating_add(LEASE_WRAPPER)
            .saturating_add(super::driver::RESPONSE_OVERHEAD)
            <= self.config.max_frame)
    }

    /// The viewer of a read request (SPEC §7.1 read rules): operators must not send
    /// `viewer`; drivers must, naming a current session they bound in `swarm`; a
    /// session must not: it reads as its credential's member (§15.3), and that credential is
    /// returned too.
    fn viewer(
        &mut self,
        caller: &Caller,
        swarm: &SwarmId,
        viewer: Option<&SessionRef>,
    ) -> Result<(Viewer, Option<OwnCredential>), KernelError> {
        viewer_shape(caller, viewer)?;
        match (caller.principal, viewer) {
            (PrincipalRef::Operator(_), _) => Ok((Viewer::Operator, None)),
            (PrincipalRef::Driver(_), Some(v)) => {
                let member = self.attested_session(caller, swarm, v)?.member;
                Ok((Viewer::Member(member), None))
            }
            (PrincipalRef::Session(_), _) => {
                let own = self.own_credential(caller)?;
                Ok((Viewer::Session(own.member.clone()), Some(own)))
            }
            _ => Err(KernelError::Forbidden),
        }
    }

    /// The mark of a message that its recipient gets for the first time (SPEC §15.9). Only a
    /// session has an `own` credential: what an operator or a driver reads marks nothing.
    fn first_shown(
        own: Option<&OwnCredential>,
        m: &StoredMessage,
        at: WallMs,
    ) -> Option<ExposeWrite> {
        let own = own.filter(|o| m.delivery.recipient == o.member && !m.delivery.exposed)?;
        Some(ExposeWrite {
            delivery_id: m.delivery.delivery_id,
            expected: m.delivery.status,
            audit: own.audit("message.exposed"),
            at,
        })
    }

    /// `message.get`. The mark of a first reading commits before the answer, so a call that
    /// cannot write it gives out nothing.
    pub(crate) fn message_get(&mut self, caller: &Caller, p: MessageGetParams) -> Outcome {
        let id = p.message_id.to_core().ok_or_else(not_found)?;
        // Shape errors first, so they do not depend on what exists.
        viewer_shape(caller, p.viewer.as_ref())?;
        let mut rounds: usize = 0;
        loop {
            let (result, shown) = self.message_read(caller, &id, &p)?;
            let Some(shown) = shown else {
                return Ok((result, Vec::new()));
            };
            match self.store.expose(&[shown], &[]) {
                Ok(()) => {
                    self.committed()?;
                    return Ok((result, Vec::new()));
                }
                Err(e) => again(&mut rounds, e.into())?,
            }
        }
    }

    fn message_read(
        &mut self,
        caller: &Caller,
        id: &MessageId,
        p: &MessageGetParams,
    ) -> Result<(Map<String, Value>, Option<ExposeWrite>), KernelError> {
        self.in_scope(caller, &id.swarm)?;
        let (viewer, own) = self.viewer(caller, &id.swarm, p.viewer.as_ref())?;
        let stored = self
            .store
            .message(id)?
            .filter(|m| viewer.sees(m))
            .ok_or_else(not_found)?;
        let (message, _) = self.decoded(&id.swarm, "message", record(&stored))?;
        let now = self.now();
        let as_of = Some(self.as_of_for(caller, &id.swarm, now)?);
        let result = to_object(&MessageGetResult { message, as_of })?;
        // Only possible after max_frame was lowered by configuration (SPEC §7).
        let size = serde_json::to_vec(&result)
            .map_err(|_| KernelError::Internal)?
            .len();
        if size.saturating_add(super::driver::RESPONSE_OVERHEAD) > self.config.max_frame {
            self.note_oversized(&stored.delivery, size);
            return Err(KernelError::Internal);
        }
        Ok((result, Self::first_shown(own.as_ref(), &stored, now)))
    }

    /// `message.list`. The marks of the messages on the page commit in one transaction before
    /// the answer, as in `message.get`.
    pub(crate) fn message_list(&mut self, caller: &Caller, p: MessageListParams) -> Outcome {
        if !p.limit_valid() {
            return Err(invalid("limit must be 1-200"));
        }
        viewer_shape(caller, p.viewer.as_ref())?;
        let swarm = p.swarm_id.0;
        let tag = cursor::tag(&caller.principal, &p)?;
        let after = p
            .cursor
            .as_ref()
            .map(|c| cursor::decode(c, swarm, tag))
            .transpose()?;
        let mut rounds: usize = 0;
        let noted = self.notes.len();
        loop {
            // Only the round that counts says what it passed over.
            self.notes.truncate(noted);
            let (result, shown) = self.message_page(caller, &p, after, tag)?;
            if shown.is_empty() {
                return Ok((to_object(&result)?, Vec::new()));
            }
            match self.store.expose(&shown, &[]) {
                Ok(()) => {
                    self.committed()?;
                    return Ok((to_object(&result)?, Vec::new()));
                }
                Err(e) => again(&mut rounds, e.into())?,
            }
        }
    }

    fn message_page(
        &mut self,
        caller: &Caller,
        p: &MessageListParams,
        mut after: Option<MessageId>,
        tag: [u8; 8],
    ) -> Result<(MessageListResult, Vec<ExposeWrite>), KernelError> {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let (viewer, own) = self.viewer(caller, &swarm, p.viewer.as_ref())?;
        let limit = usize::from(p.limit.unwrap_or(MessageListParams::DEFAULT_LIMIT));
        // Read before the page, in the same service step (SPEC §14.11).
        let now = self.now();
        let as_of = Some(self.as_of_for(caller, &swarm, now)?);
        let mut page = Vec::new();
        let mut shown = Vec::new();
        let mut more = false;
        let mut used = super::driver::RESPONSE_OVERHEAD.saturating_add(AS_OF_RESERVE);
        // As many as are missing, and one more to see whether there are more. When filters
        // leave most of them out, the next reads are larger.
        let mut read = 0usize;
        'pages: loop {
            let missing = limit.saturating_sub(page.len()).saturating_add(1);
            read = missing.max(usize::min(read.saturating_mul(2), READ_AT_ONCE));
            let found = self.store.messages_after(&swarm, after.as_ref(), read)?;
            let last = found.len() < read;
            after = found.last().map(|m| m.delivery.message_id);
            for m in found {
                if !viewer.sees(&m) {
                    continue;
                }
                let (message, content) = self.decoded(&swarm, "message", record(&m))?;
                if p.thread_id
                    .as_ref()
                    .is_some_and(|t| t.0 != content.thread_id.0)
                {
                    continue;
                }
                // Fewer items than asked when the encoded result would not fit in
                // `max_frame`, but at least one (SPEC §7.1).
                let size = serde_json::to_vec(&message)
                    .map_err(|_| KernelError::Internal)?
                    .len()
                    .saturating_add(1);
                // An item that could never fit (max_frame lowered after its admission)
                // is skipped, not allowed to block the page (SPEC §7, 865d532).
                if size.saturating_add(super::driver::RESPONSE_OVERHEAD) > self.config.max_frame {
                    self.note_oversized(&m.delivery, size);
                    continue;
                }
                let full = !page.is_empty() && used.saturating_add(size) > self.config.max_frame;
                if page.len() == limit || full {
                    more = true;
                    break 'pages;
                }
                used = used.saturating_add(size);
                shown.extend(Self::first_shown(own.as_ref(), &m, now));
                page.push((m.delivery.message_id, message));
            }
            if last {
                break;
            }
        }
        let next_cursor = match (more, page.last()) {
            (true, Some((last, _))) => Some(cursor::encode(tag, last)?),
            _ => None,
        };
        let result = MessageListResult {
            messages: page.into_iter().map(|(_, m)| m).collect(),
            next_cursor,
            as_of,
        };
        Ok((result, shown))
    }
}
