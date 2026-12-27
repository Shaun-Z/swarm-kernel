//! What `swarm-kernel swarm adopt` prints (SPEC §12.6, `schema/authority.json`
//! `adopt_record`). Output only: no request file, no wire method and no stored copy.

use serde::Serialize;
use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::ext_paseo::switch::TransitionPhase;
use swarm_kernel_core::ids::{OperationId, OperatorId, SwarmId, TransitionId};
use swarm_kernel_core::traits::PrincipalRef;

use crate::text::{Str, Uint53};

/// The adoption record. When the operator already had the Swarm, `adopted` is
/// `false`, the state is the current one and the four optional members are absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdoptRecord {
    /// Always 1.
    pub format: u8,
    pub adopted: bool,
    pub swarm_id: Str<SwarmId>,
    pub operator: Str<OperatorId>,
    /// Who got the Swarm last: one that is revoked, or `operator` itself. Absent when nothing
    /// was adopted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_operator: Option<Str<OperatorId>>,
    /// The live drivers and observers under `operator` that got the Swarm too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub granted: Option<Vec<Str<PrincipalRef>>>,
    pub authority: Str<Authority>,
    pub mode_revision: Uint53,
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
    pub placement_revision: Uint53,
    pub driver_epoch: Uint53,
    /// The transition that was open and is now `aborted`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_transition: Option<ClosedTransition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adopted_at_ms: Option<Uint53>,
}

/// A transition the adoption closed, with the phase it was in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClosedTransition {
    pub transition_id: Str<TransitionId>,
    pub to: Str<Authority>,
    pub phase: Str<TransitionPhase>,
    /// The `operation_id` of the `paseo.swarm.mode.begin` that opened it.
    pub operation_id: Str<OperationId>,
}
