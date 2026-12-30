//! The operator's queue of open decisions, without message or launch content.

use swarm_kernel_core::binding::stranded_expiry_due;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{DeliveryId, IntentId, ProposalId, SwarmId};
use swarm_kernel_core::lineage::{Intent, IntentFilter, IntentState, Proposal};
use swarm_kernel_core::traits::{DeliveryRecord, WallMs};
use swarm_kernel_proto::approval::{
    ApprovalDecision, ApprovalItem, ApprovalListParams, ApprovalListResult,
};
use swarm_kernel_proto::text::{Str, Uint53};

use super::Outcome;
use super::page::{PageBudget, encoded_len};
use crate::approval::{delivery_requeue_requires_duplicate, intent_retry_requires_duplicate};
use crate::caller::Caller;
use crate::cursor;
use crate::members::Members;
use crate::service::{Live, Service, Store, invalid, to_object};

#[derive(Clone, Copy)]
enum Position {
    Proposal(ProposalId),
    Intent(IntentId),
    Delivery(DeliveryId),
}

impl Position {
    fn encode(self) -> [u8; 17] {
        let (kind, id) = match self {
            Self::Proposal(id) => (1, id.as_u128()),
            Self::Intent(id) => (2, id.as_u128()),
            Self::Delivery(id) => (3, id.as_u128()),
        };
        let mut out = [0; 17];
        let [tag, bytes @ ..] = &mut out;
        *tag = kind;
        *bytes = id.to_be_bytes();
        out
    }

    fn decode(position: &[u8]) -> Result<Self, KernelError> {
        let (kind, bytes) = position.split_first().ok_or_else(cursor::invalid)?;
        let bytes = <[u8; 16]>::try_from(bytes).map_err(|_| cursor::invalid())?;
        let id = u128::from_be_bytes(bytes);
        match kind {
            1 => Ok(Self::Proposal(ProposalId::from_u128(id))),
            2 => Ok(Self::Intent(IntentId::from_u128(id))),
            3 => Ok(Self::Delivery(DeliveryId::from_u128(id))),
            _ => Err(cursor::invalid()),
        }
    }
}

enum Candidate {
    Proposal(Box<Proposal>),
    Intent(Box<Intent>),
    Delivery(Box<DeliveryRecord>, WallMs),
}

impl Candidate {
    fn position(&self) -> Position {
        match self {
            Self::Proposal(p) => Position::Proposal(p.proposal_id),
            Self::Intent(i) => Position::Intent(i.intent_id),
            Self::Delivery(d, _) => Position::Delivery(d.delivery_id),
        }
    }
}

impl<S: Store> Service<S> {
    pub(crate) fn approval_list(&mut self, caller: &Caller, mut p: ApprovalListParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        self.kernel_record(&swarm)?;
        let limit = usize::from(p.limit.unwrap_or(ApprovalListParams::DEFAULT_LIMIT));
        if !(1..=usize::from(ApprovalListParams::MAX_LIMIT)).contains(&limit) {
            return Err(invalid("limit must be 1-200"));
        }
        let supplied = p.cursor.take();
        let tag = cursor::params_tag(
            b"swarm-kernel/approval-list-cursor/1",
            &caller.principal,
            &(p, caller.extension),
        )?;
        let previous = supplied
            .as_ref()
            .map(|c| {
                let raw = cursor::decode_position(c, tag)?;
                Position::decode(&raw)
            })
            .transpose()?;
        let now = self.now();
        let rows = self.approval_candidates(caller, swarm, previous, now, limit + 1)?;
        let mut result = ApprovalListResult {
            items: Vec::new(),
            as_of_ms: wire_time(now)?,
            next_cursor: rows
                .first()
                .map(|row| cursor::encode_position(tag, &row.position().encode()))
                .transpose()?,
        };
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        let mut context = None;
        let mut last = None;
        let mut more = false;
        for candidate in rows {
            if result.items.len() == limit {
                more = true;
                break;
            }
            let next = candidate.position();
            let item = self.approval_item(candidate, now, &mut context)?;
            let len = encoded_len(&item)?;
            if !budget.fits_alone(len) {
                return Err(KernelError::Internal);
            }
            if !budget.take(len) {
                more = true;
                break;
            }
            result.items.push(item);
            last = Some(next);
        }
        result.next_cursor = last
            .filter(|_| more)
            .map(|position| cursor::encode_position(tag, &position.encode()))
            .transpose()?;
        Ok((to_object(&result)?, Vec::new()))
    }

    fn approval_candidates(
        &self,
        caller: &Caller,
        swarm: SwarmId,
        previous: Option<Position>,
        now: WallMs,
        limit: usize,
    ) -> Result<Vec<Candidate>, KernelError> {
        let mut rows = Vec::new();
        if !matches!(previous, Some(Position::Intent(_) | Position::Delivery(_))) {
            let after = if let Some(Position::Proposal(id)) = previous {
                let p = self
                    .store
                    .proposal(&id)?
                    .filter(|p| p.swarm == swarm)
                    .ok_or_else(cursor::invalid)?;
                Some((p.created_at, p.proposal_id))
            } else {
                None
            };
            // Pending proposals are capped at 64 by admission and already ordered.
            rows.extend(
                self.store
                    .pending_proposals(&swarm)?
                    .into_iter()
                    .filter(|p| {
                        p.expires_at > now
                            && after.is_none_or(|after| (p.created_at, p.proposal_id) > after)
                    })
                    .take(limit)
                    .map(|p| Candidate::Proposal(Box::new(p))),
            );
        }
        if rows.len() < limit && !matches!(previous, Some(Position::Delivery(_))) {
            let after = if let Some(Position::Intent(id)) = previous {
                self.intent_cursor_sequence(caller, swarm, id)?
            } else {
                0
            };
            let filter = IntentFilter {
                state: Some(IntentState::Uncertain),
                after: Some(after),
                ..super::intents::visible_intents(caller)
            };
            rows.extend(
                self.store
                    .intents_page(&swarm, &filter, limit.saturating_sub(rows.len()))?
                    .into_iter()
                    .map(|intent| Candidate::Intent(Box::new(intent))),
            );
        }
        if rows.len() < limit {
            let after = if let Some(Position::Delivery(id)) = previous {
                self.store
                    .delivery(&id)?
                    .filter(|d| d.message_id.swarm == swarm)
                    .ok_or_else(cursor::invalid)?
                    .admission_order
            } else {
                0
            };
            rows.extend(
                self.store
                    .uncertain_deliveries(&swarm, after, limit.saturating_sub(rows.len()))?
                    .into_iter()
                    .map(|(delivery, admitted)| Candidate::Delivery(Box::new(delivery), admitted)),
            );
        }
        Ok(rows)
    }

    fn approval_item(
        &self,
        candidate: Candidate,
        now: WallMs,
        context: &mut Option<(Members, Live)>,
    ) -> Result<ApprovalItem, KernelError> {
        Ok(match candidate {
            Candidate::Proposal(p) => {
                let p = self.decoded(&p.swarm, "proposal", super::lifecycle::proposal_wire(&p))?;
                ApprovalItem::MemberProposal {
                    proposal_id: p.proposal_id,
                    parent_member_id: p.parent_member_id,
                    member_id: p.member_id,
                    proposal_digest: p.proposal_digest,
                    reasons: p.reasons,
                    created_at_ms: p.created_at_ms,
                    expires_at_ms: p.expires_at_ms,
                    decisions: vec![
                        decision("member.approve", None, true, false),
                        decision("member.reject", None, false, false),
                    ],
                }
            }
            Candidate::Intent(i) => {
                let duplicate = intent_retry_requires_duplicate(&i);
                self.decoded(&i.swarm, "intent", super::lifecycle::intent_wire(&i))?;
                ApprovalItem::Intent {
                    intent_id: Str(i.intent_id),
                    intent_kind: Str(i.kind),
                    member_id: i.member.map(Str),
                    created_at_ms: wire_time(i.issued_at)?,
                    outcome_unknown: i.outcome_unknown,
                    decisions: vec![
                        decision("intent.resolve", Some("abandon"), true, false),
                        decision("intent.resolve", Some("retry"), true, duplicate),
                    ],
                }
            }
            Candidate::Delivery(d, admitted) => {
                let mut decisions = Vec::new();
                if !stranded_expiry_due(d.status, &d.domain, d.expires_at, now) {
                    decisions.push(decision("delivery.resolve", Some("abandon"), true, false));
                    if self.requeue_refusal_with(&d, context)?.is_none() {
                        decisions.push(decision(
                            "delivery.resolve",
                            Some("requeue"),
                            true,
                            delivery_requeue_requires_duplicate(&d),
                        ));
                    }
                }
                ApprovalItem::Delivery {
                    delivery_id: Str(d.delivery_id),
                    sender: Str(d.sender),
                    recipient: Str(d.recipient),
                    admitted_at_ms: wire_time(admitted)?,
                    expires_at_ms: wire_time(d.expires_at)?,
                    outcome_unknown: d.status.outcome_unknown,
                    decisions,
                }
            }
        })
    }
}

fn decision(
    method: &'static str,
    action: Option<&'static str>,
    approval: bool,
    requires_accept_duplicate: bool,
) -> ApprovalDecision {
    ApprovalDecision {
        method,
        action,
        approval,
        requires_accept_duplicate,
    }
}

fn wire_time(at: WallMs) -> Result<Uint53, KernelError> {
    Uint53::try_from(at.0).map_err(|_| KernelError::Internal)
}
