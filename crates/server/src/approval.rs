//! What an operator's approval rests on besides the exact request (SPEC §12.4).
//!
//! `operator approve` shows a human what a request does, and some of that is not in the
//! request but in the ledger: whether a new ID of a policy is a running agent, or what an
//! intent has done so far. The grant keeps a digest of these facts, and the gate computes
//! them again before it consumes the grant. So the approval ends when they change.
//!
//! A fact is bound when it changes what the human agrees to, the request does not already
//! fix it, and it can change without another approval.
//!
//! A request that used a grant compares them once more ([`Service::still_approved`]): each run
//! reads first what its write compares, and the facts after that. So a change before that read
//! is seen here, and one after it makes the write fail.

use std::sync::Arc;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use swarm_kernel_core::authz::{Liveness, effective_grants};
use swarm_kernel_core::binding::may_requeue;
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{MemberId, PoolId, SwarmId};
use swarm_kernel_core::lineage::{Intent, LineageMember, ProposalState};
use swarm_kernel_core::policy::{Grant, Policy};
use swarm_kernel_core::traits::DeliveryRecord;
use swarm_kernel_proto::envelope::{Method, Params};
use swarm_kernel_proto::lifecycle::ResolveAction;

use crate::members::Members;
use crate::methods::lifecycle::{below_removed, refuses_proposals};
use crate::service::Live;
use crate::service::{Service, Store};

/// Changes with every change of what [`Facts::digest`] covers, so that a kernel refuses a
/// grant of an `operator approve` that computes the facts differently.
const FORMAT: u8 = 1;

/// Whether retrying this intent requires explicit acceptance of a possible duplicate.
pub fn intent_retry_requires_duplicate(i: &Intent) -> bool {
    !i.lease.is_some_and(|lease| lease.idempotent)
}

/// Whether requeuing this delivery requires explicit acceptance of a possible duplicate.
pub fn delivery_requeue_requires_duplicate(d: &DeliveryRecord) -> bool {
    !d.lease_holder
        .is_some_and(|holder| holder.idempotent_deliver)
}

/// A live generated member that a new policy takes over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopted {
    pub member: MemberId,
    pub generation: u64,
    pub parent: MemberId,
}

/// What a generated member may do before a new policy takes it over.
#[derive(Clone, Debug)]
pub struct RightsBefore {
    pub pool: Option<PoolId>,
    /// What it and everybody above it hold; `None` stands for the default rules.
    pub grants: Option<Vec<Grant>>,
}

/// A member keeps its rights while it or a member above it has no session.
pub(crate) struct Everybody;

impl Liveness for Everybody {
    fn is_live(&self, _: &MemberId) -> bool {
        true
    }
}

/// The facts that a grant of a request is bound to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Facts {
    /// The request fixes everything that its approval rests on.
    #[default]
    None,
    /// `policy.commit`: the new IDs of the policy that have a past, each list by ID.
    Policy {
        adopted: Vec<Adopted>,
        /// Used IDs without a live generation: the policy brings these members back.
        returning: Vec<MemberId>,
    },
    /// `retry` of an intent and `delivery.resolve`: what happened so far, and in which attempt.
    /// Another approval may start a new one, which can end in the same state.
    Progress {
        state: &'static str,
        outcome_unknown: bool,
        lease_epoch: u64,
    },
}

impl Facts {
    /// Those of an `intent.resolve` of `i`.
    pub(crate) fn of_intent(i: &Intent, action: ResolveAction) -> Self {
        match action {
            // It ends the intent however far that got (SPEC §15.8). A driver that tries again
            // and again changes its progress all the time, and must not keep the operator from
            // ending it.
            ResolveAction::Abandon => Self::None,
            ResolveAction::Retry => Self::Progress {
                state: i.state.as_str(),
                outcome_unknown: i.outcome_unknown,
                lease_epoch: i.lease_epoch,
            },
        }
    }

    /// Those of a `delivery.resolve` of `d`.
    pub(crate) fn of_delivery(d: &DeliveryRecord) -> Self {
        Self::Progress {
            state: d.status.state.as_str(),
            outcome_unknown: d.status.outcome_unknown,
            lease_epoch: d.lease_epoch,
        }
    }

    /// SHA-256 of the canonical JSON (SPEC §12.4 `C`) of the format, the method and the
    /// facts. It is stored with the grant and never sent.
    pub fn digest(&self, method: Method) -> Result<[u8; 32], KernelError> {
        let facts = match self {
            Facts::None => json!({}),
            Facts::Policy { adopted, returning } => {
                let adopted: Vec<Value> = adopted
                    .iter()
                    .map(|a| {
                        json!({"member_id": a.member.as_str(), "generation": a.generation,
                            "parent": a.parent.as_str()})
                    })
                    .collect();
                let returning: Vec<&str> = returning.iter().map(MemberId::as_str).collect();
                json!({"adopted": adopted, "returning": returning})
            }
            Facts::Progress {
                state,
                outcome_unknown,
                lease_epoch,
            } => json!({"state": state, "outcome_unknown": outcome_unknown,
                "lease_epoch": lease_epoch}),
        };
        let all = json!({"format": FORMAT, "method": method.as_str(), "facts": facts});
        let bytes =
            swarm_kernel_proto::canonical::to_vec(&all).map_err(|_| KernelError::Internal)?;
        Ok(Sha256::digest(&bytes).into())
    }
}

impl<S: Store> Service<S> {
    /// The facts that an approval of the request is bound to now, or `None` when the
    /// Swarm, intent or delivery that it is about does not exist.
    pub fn approval_facts(&self, params: &Params) -> Result<Option<Facts>, KernelError> {
        Ok(match params {
            Params::PolicyCommit(p) => {
                let swarm = p.swarm_id.0;
                if self.store.authority(&swarm)?.is_none() {
                    return Ok(None);
                }
                // One that is not valid changes nothing: the call refuses it.
                let Ok(next) = p.policy.to_core() else {
                    return Ok(Some(Facts::None));
                };
                Some(self.members_with_a_past(&swarm, &next)?)
            }
            Params::IntentResolve(p) => {
                let intent = self.store.intent(&p.intent_id.0)?;
                intent.map(|i| Facts::of_intent(&i, p.action))
            }
            Params::DeliveryResolve(p) => self
                .store
                .delivery(&p.delivery_id.0)?
                .filter(|d| d.message_id.swarm == p.swarm_id.0)
                .map(|d| Facts::of_delivery(&d)),
            _ => Some(Facts::None),
        })
    }

    /// Why nobody can queue `d` again, for `operator approve`: `not_found` when its recipient is
    /// gone, otherwise what the sender lacks. A resolve compares it again.
    pub fn requeue_refusal(&self, d: &DeliveryRecord) -> Result<Option<KernelError>, KernelError> {
        self.requeue_refusal_with(d, &mut None)
    }

    /// The list and the approval summary use the same refusal; a page can reuse
    /// its Swarm's membership and liveness across deliveries.
    pub(crate) fn requeue_refusal_with(
        &self,
        d: &DeliveryRecord,
        context: &mut Option<(Members, Live)>,
    ) -> Result<Option<KernelError>, KernelError> {
        if d.domain.stranded && self.store.stranded_with_its_sender(&d.delivery_id)? {
            return Ok(Some(KernelError::Refused(Reason::NotLive)));
        }
        if context.is_none() {
            let swarm = &d.message_id.swarm;
            let policy = self
                .committed_policy(swarm)?
                .ok_or_else(|| self.missing("policy"))?;
            let members = self.members_under(swarm, Arc::new(policy))?;
            let live = self.live_among(swarm, &members)?;
            *context = Some((members, live));
        }
        let (members, live) = context.as_ref().ok_or(KernelError::Internal)?;
        match Self::sender_may_still_with(d, members, live) {
            Ok(()) => {}
            Err(e @ (KernelError::NotFound | KernelError::Refused(_))) => return Ok(Some(e)),
            Err(e) => return Err(e),
        }
        let current = self.recipient_domain(d)?;
        let refused = !may_requeue(&d.domain, current.as_ref());
        Ok(refused.then_some(KernelError::Refused(Reason::OwnerChanged)))
    }

    /// The live generated members that a commit of `next` ends, deepest first, for the summary
    /// of `operator approve`. They are not bound: an agent could keep its removal from being
    /// committed by spawning again and again.
    pub fn ended_by(
        &self,
        swarm: &SwarmId,
        next: &Policy,
    ) -> Result<Vec<LineageMember>, KernelError> {
        let Some(policy) = self.committed_policy(swarm)? else {
            return Ok(Vec::new());
        };
        let members = self.members_under(swarm, Arc::new(policy))?;
        let mut ended = Vec::new();
        for id in below_removed(&members, next) {
            ended.extend(self.adopted(swarm, &id)?);
        }
        Ok(ended)
    }

    /// How many pending proposals a commit of `next` on a `kernel` Swarm closes when it ends
    /// the generated members `ended`: theirs, or all of them when `next` takes no proposals.
    pub fn proposals_closed_by(
        &self,
        swarm: &SwarmId,
        next: &Policy,
        ended: &[LineageMember],
    ) -> Result<usize, KernelError> {
        let all = refuses_proposals(next);
        let closed = self
            .store
            .pending_proposals(swarm)?
            .into_iter()
            .filter(|p| {
                p.state == ProposalState::Pending
                    && (all || ended.iter().any(|m| m.member_id == p.parent))
            });
        Ok(closed.count())
    }

    /// The live generated members that stay below each of `adopted`, by ID, for the summary of
    /// `operator approve`. One that `next` adopts too is not named, nor what is below it: it
    /// has its own entry.
    pub fn staying_below(
        &self,
        swarm: &SwarmId,
        next: &Policy,
        adopted: &[Adopted],
    ) -> Result<Vec<Vec<MemberId>>, KernelError> {
        let policy = match self.committed_policy(swarm)? {
            Some(policy) if !adopted.is_empty() => Arc::new(policy),
            _ => return Ok(vec![Vec::new(); adopted.len()]),
        };
        let members = self.members_under(swarm, policy)?;
        let effective = members.effective();
        let below = |a: &Adopted| {
            let stay = effective.descendants_not_through(&a.member, |id| next.member(id).is_some());
            let mut stay: Vec<MemberId> = stay.into_iter().collect();
            stay.sort();
            stay
        };
        Ok(adopted.iter().map(below).collect())
    }

    /// The rights of each of `adopted` under the committed policy, for the summary of
    /// `operator approve`. A member whose chain is broken holds nothing. They are not bound:
    /// the policy to approve replaces them.
    pub fn rights_before(
        &self,
        swarm: &SwarmId,
        adopted: &[Adopted],
    ) -> Result<Vec<RightsBefore>, KernelError> {
        let policy = match self.committed_policy(swarm)? {
            Some(policy) if !adopted.is_empty() => Arc::new(policy),
            _ => return Ok(Vec::new()),
        };
        let members = self.members_under(swarm, policy)?;
        let effective = members.effective();
        let mut rights = Vec::new();
        for a in adopted {
            let Some(live) = self.adopted(swarm, &a.member)? else {
                return Err(self.missing("lineage member"));
            };
            rights.push(RightsBefore {
                pool: live.pool,
                grants: effective_grants(&effective, &Everybody, &a.member, None)
                    .unwrap_or_else(|_| Some(Vec::new())),
            });
        }
        Ok(rights)
    }

    /// The members of `next` that the committed policy does not have and whose ID was used
    /// before (SPEC §14.3).
    pub(crate) fn members_with_a_past(
        &self,
        swarm: &SwarmId,
        next: &Policy,
    ) -> Result<Facts, KernelError> {
        let committed = self.committed_policy(swarm)?;
        let (mut adopted, mut returning) = (Vec::new(), Vec::new());
        let ids: Vec<&MemberId> = next.members().map(|m| &m.id).collect();
        let used = self.used_among(swarm, &ids)?;
        for (m, used) in next.members().zip(used) {
            if committed
                .as_ref()
                .is_some_and(|c| c.member(&m.id).is_some())
            {
                continue;
            }
            if let Some(live) = self.adopted(swarm, &m.id)? {
                adopted.push(Adopted {
                    member: live.member_id,
                    generation: live.generation,
                    parent: live.parent,
                });
                continue;
            }
            if used {
                returning.push(m.id.clone());
            }
        }
        // The facts of these members may come from a row that contradicts itself. The commit
        // makes the same check, but after the grant is consumed.
        if !(adopted.is_empty() && returning.is_empty()) {
            self.open_rows_are_sound(swarm)?;
        }
        Ok(Facts::Policy { adopted, returning })
    }
}
