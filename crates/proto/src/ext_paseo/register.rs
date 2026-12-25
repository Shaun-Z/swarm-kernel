//! `paseo.swarm.register` (SPEC §14.2, `schema/ext-paseo.json`): a Swarm that another
//! orchestrator owns.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ids::{OperationId, ProjectId, SwarmId, TeamId};

use crate::text::{Locator, Str, present};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmRegisterParams {
    pub locator: Locator,
    pub team_id: Str<TeamId>,
    pub operation_id: Str<OperationId>,
    /// 0.3 only (SPEC §14.2): opaque refs recorded with a newly created Swarm.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub registration: Option<crate::ext_paseo::switch::RegistrationWire>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmRegisterResult {
    pub project_id: Str<ProjectId>,
    pub swarm_id: Str<SwarmId>,
    pub created: bool,
}
