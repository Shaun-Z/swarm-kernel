//! What the store keeps without knowing its form, read for `principal rotate --leaked`
//! (SPEC §12.2 "A leaked token") as the service itself reads it. What does not read as a
//! whole says nothing.

use std::collections::BTreeSet;

use swarm_kernel_core::ids::{IntentId, MemberId};
use swarm_kernel_core::leaked::{Asked, StoredForms, Vouched};
use swarm_kernel_core::traits::{RandomSource, StoreError, WallMs};
use swarm_kernel_proto::lifecycle::MemberSpawnResult;
use swarm_kernel_proto::wire::PolicyWire;

use crate::content::{SenderAuth, StoredContent};

/// The forms that this service writes.
pub struct Forms<'a>(pub &'a dyn RandomSource);

impl std::fmt::Debug for Forms<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Forms")
    }
}

impl StoredForms for Forms<'_> {
    fn sender(&self, content: &[u8]) -> Option<Vouched> {
        let content = StoredContent::decode(content).ok()?;
        Some(match content.sender_auth().ok()? {
            SenderAuth::Driver(d) => Vouched::Driver(d),
            SenderAuth::Session(c) => Vouched::Credential(c),
        })
    }

    fn asked(&self, result: &[u8]) -> Option<Asked> {
        Some(match serde_json::from_slice(result).ok()? {
            MemberSpawnResult::Admitted {
                member, intent_id, ..
            } => Asked::Member {
                member: member.member_id.0,
                parent: member.parent_member_id.0,
                generation: member.generation.get(),
                admitted_at: WallMs(member.admitted_at_ms.get()),
                intent: intent_id.0,
            },
            MemberSpawnResult::Pending { proposal } => Asked::Proposal {
                id: proposal.proposal_id.0,
                member: proposal.member_id.0,
                parent: proposal.parent_member_id.0,
            },
        })
    }

    fn imported(&self, begin_params: &[u8]) -> Option<BTreeSet<MemberId>> {
        crate::ext_paseo::switch::imported(begin_params)
    }

    fn policy_members(&self, policy: &[u8]) -> Option<BTreeSet<MemberId>> {
        let policy: PolicyWire = serde_json::from_slice(policy).ok()?;
        Some(policy.members.into_iter().map(|m| m.member_id.0).collect())
    }

    fn new_intent_id(&self) -> Result<IntentId, StoreError> {
        IntentId::generate(self.0).map_err(|_| StoreError::Unavailable)
    }
}
