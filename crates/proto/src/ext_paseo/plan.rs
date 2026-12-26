//! The parts of the Apply plan that only the plugin has, and `paseo.placement.change`
//! (SPEC §14.6, `schema/lifecycle.json`).

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ids::{BindingKind, MemberId, OperationId, ReplayKey, SwarmId};

use crate::ext_paseo::switch::PlacementWire;
use crate::lifecycle::{MAX_PLAN_ENTRIES, MemberIntentWire};
use crate::text::OpaqueRef;
use crate::text::{Digest, Str, Uint53};
use crate::wire::{Limits, SessionRef};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationWire {
    pub publication_digest: Digest,
    /// Which attachments may lease the intent (SPEC §15.8), never the pull-only `none`.
    pub binding_kind: Str<BindingKind>,
    pub replay_key: Str<ReplayKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceWire {
    pub project_ref: OpaqueRef,
    /// As in [`PublicationWire`].
    pub binding_kind: Str<BindingKind>,
    pub replay_key: Str<ReplayKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RebindEntryWire {
    pub member_id: Str<MemberId>,
    pub expected_session: SessionRef,
    pub replay_key: Str<ReplayKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementChangeParams {
    pub swarm_id: Str<SwarmId>,
    pub expected_placement_revision: Uint53,
    pub placement: PlacementWire,
    pub rebind: Vec<RebindEntryWire>,
    pub operation_id: Str<OperationId>,
}

impl Limits for PlacementChangeParams {
    fn within_limits(&self) -> bool {
        self.rebind.len() <= MAX_PLAN_ENTRIES
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementChangeResult {
    pub placement_revision: Uint53,
    pub intents: Vec<MemberIntentWire>,
}
