//! Open work awaiting an operator decision (`approval.list`).

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ids::{DeliveryId, IntentId, MemberId, ProposalId, SwarmId};
use swarm_kernel_core::lineage::{IntentKind, SpawnReason};

use crate::text::{Cursor, Digest, Str, Uint53, present};
use crate::wire::Limits;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalListParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<Cursor>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<u16>,
}

impl ApprovalListParams {
    pub const DEFAULT_LIMIT: u16 = 50;
    pub const MAX_LIMIT: u16 = 200;
}

impl Limits for ApprovalListParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|n| (1..=Self::MAX_LIMIT).contains(&n))
    }
}

/// The result schema is open to later fields and item kinds. Clients that
/// dispatch on a kind or decision they do not know must not act on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalListResult {
    pub items: Vec<ApprovalItem>,
    pub as_of_ms: Uint53,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Cursor>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalItem {
    MemberProposal {
        proposal_id: Str<ProposalId>,
        parent_member_id: Str<MemberId>,
        member_id: Str<MemberId>,
        proposal_digest: Digest,
        created_at_ms: Uint53,
        expires_at_ms: Uint53,
        reasons: Vec<Str<SpawnReason>>,
        decisions: Vec<ApprovalDecision>,
    },
    Intent {
        intent_id: Str<IntentId>,
        intent_kind: Str<IntentKind>,
        #[serde(skip_serializing_if = "Option::is_none")]
        member_id: Option<Str<MemberId>>,
        created_at_ms: Uint53,
        outcome_unknown: bool,
        decisions: Vec<ApprovalDecision>,
    },
    Delivery {
        delivery_id: Str<DeliveryId>,
        sender: Str<MemberId>,
        recipient: Str<MemberId>,
        admitted_at_ms: Uint53,
        expires_at_ms: Uint53,
        outcome_unknown: bool,
        decisions: Vec<ApprovalDecision>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalDecision {
    pub method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<&'static str>,
    pub approval: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub requires_accept_duplicate: bool,
}
