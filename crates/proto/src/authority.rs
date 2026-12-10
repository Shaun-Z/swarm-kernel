//! Wire types of the authority methods of protocol 0.3 (SPEC §14.2,
//! `schema/authority.json`): `swarm.mode.get`, `swarm.list`, `operation.lookup` and
//! `driver.attach`, plus the `registration` refs of `swarm.register`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use swarm_kernel_core::authority::{
    AuthMethod, Authority, AuthorityRecord, NativeMode, Placement, Registration, TransitionPhase,
    TransitionRecord,
};
use swarm_kernel_core::ids::{OperationId, ProjectId, SwarmId, TeamId, TransitionId};

use crate::shadow::OpaqueRef;
use crate::text::{Cursor, Digest, Str, TextError, ThreadTitle, Uint53, present};

/// The stored record does not fit the wire schema: refuse as corrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("stored authority data does not fit the wire schema")]
pub struct StoredMismatch;

fn uint(value: u64) -> Result<Uint53, StoredMismatch> {
    Uint53::try_from(value).map_err(|_| StoredMismatch)
}

fn opaque(text: &str) -> Result<OpaqueRef, StoredMismatch> {
    OpaqueRef::try_from(text.to_owned()).map_err(|_| StoredMismatch)
}

/// `registration` (SPEC §14.2): opaque Project and Workspace references and the team
/// title; recorded and never interpreted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationWire {
    pub project_ref: OpaqueRef,
    pub workspace_ref: OpaqueRef,
    pub team_title: ThreadTitle,
}

impl RegistrationWire {
    pub fn to_core(&self) -> Registration {
        Registration {
            project_ref: self.project_ref.as_str().to_owned(),
            workspace_ref: self.workspace_ref.as_str().to_owned(),
            team_title: self.team_title.as_str().to_owned(),
        }
    }

    pub fn from_core(r: &Registration) -> Result<Self, StoredMismatch> {
        Ok(Self {
            project_ref: opaque(&r.project_ref)?,
            workspace_ref: opaque(&r.workspace_ref)?,
            team_title: ThreadTitle::new(r.team_title.clone()).map_err(|_| StoredMismatch)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementWire {
    pub project_ref: OpaqueRef,
    pub workspace_ref: OpaqueRef,
}

impl PlacementWire {
    pub fn from_core(p: &Placement) -> Result<Self, StoredMismatch> {
        Ok(Self {
            project_ref: opaque(&p.project_ref)?,
            workspace_ref: opaque(&p.workspace_ref)?,
        })
    }
}

/// `transition_view`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionView {
    pub transition_id: Str<TransitionId>,
    pub operation_id: Str<OperationId>,
    pub from: Str<Authority>,
    pub to: Str<Authority>,
    pub phase: Str<TransitionPhase>,
    pub started_at_ms: Uint53,
    pub drain_deadline_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub committed_at_ms: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_method: Option<Str<AuthMethod>>,
}

impl TransitionView {
    pub fn from_core(t: &TransitionRecord) -> Result<Self, StoredMismatch> {
        Ok(Self {
            transition_id: Str(t.transition_id),
            operation_id: Str(t.operation_id.clone()),
            from: Str(t.from),
            to: Str(t.to),
            phase: Str(t.phase),
            started_at_ms: uint(t.started_at.0)?,
            drain_deadline_ms: uint(t.drain_deadline.0)?,
            committed_at_ms: t.committed_at.map(|c| uint(c.0)).transpose()?,
            auth_method: t.auth_method.map(Str),
        })
    }
}

/// `authority_record`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRecordWire {
    pub authority: Str<Authority>,
    pub native_mode: Str<NativeMode>,
    pub mode_revision: Uint53,
    pub driver_epoch: Uint53,
    pub worker_generation: Uint53,
    pub placement_revision: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub placement: Option<PlacementWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub transition: Option<TransitionView>,
}

impl AuthorityRecordWire {
    pub fn from_core(r: &AuthorityRecord) -> Result<Self, StoredMismatch> {
        Ok(Self {
            authority: Str(r.authority),
            native_mode: Str(r.native_mode),
            mode_revision: uint(r.mode_revision)?,
            driver_epoch: uint(r.driver_epoch)?,
            worker_generation: uint(r.worker_generation)?,
            placement_revision: uint(r.placement_revision)?,
            placement: r
                .placement
                .as_ref()
                .map(PlacementWire::from_core)
                .transpose()?,
            transition: r
                .transition
                .as_ref()
                .map(TransitionView::from_core)
                .transpose()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeGetParams {
    pub swarm_id: Str<SwarmId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeGetResult {
    pub record: AuthorityRecordWire,
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_transition: Option<TransitionView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmListParams {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub team_id: Option<Str<TeamId>>,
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
    pub limit: Option<u8>,
}

impl SwarmListParams {
    pub const DEFAULT_LIMIT: u8 = 50;
    pub const MAX_LIMIT: u8 = 200;
}

impl crate::wire::Limits for SwarmListParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|l| (1..=Self::MAX_LIMIT).contains(&l))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmListEntry {
    pub swarm_id: Str<SwarmId>,
    pub project_id: Str<ProjectId>,
    pub team_id: Str<TeamId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub registration: Option<RegistrationWire>,
    pub registration_revision: Uint53,
    pub registered_at_ms: Uint53,
    pub authority: Str<Authority>,
    pub native_mode: Str<NativeMode>,
    pub mode_revision: Uint53,
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmListResult {
    pub swarms: Vec<SwarmListEntry>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
}

/// `^[a-z][a-z0-9_.]{0,63}$`: a method name as `operation.lookup` takes it. Names
/// that are not methods simply have no operations.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MethodName(String);

impl TryFrom<String> for MethodName {
    type Error = TextError;
    fn try_from(text: String) -> Result<Self, TextError> {
        let bytes = text.as_bytes();
        let ok = match bytes.split_first() {
            Some((first, rest)) => {
                first.is_ascii_lowercase()
                    && rest.len() <= 63
                    && rest.iter().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.')
                    })
            }
            None => false,
        };
        if ok {
            Ok(Self(text))
        } else {
            Err(TextError::Control)
        }
    }
}

impl From<MethodName> for String {
    fn from(value: MethodName) -> String {
        value.0
    }
}

impl MethodName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationLookupParams {
    pub method: MethodName,
    pub operation_id: Str<OperationId>,
}

/// `operation.lookup` result: `committed` with the request digest and the stored
/// result, or `absent`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperationLookupResult {
    Committed {
        params_digest: Digest,
        result: Map<String, Value>,
    },
    Absent {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverAttachParams {
    pub swarm_id: Str<SwarmId>,
    pub worker_generation: Uint53,
    pub expected_mode_revision: Uint53,
    pub operation_id: Str<OperationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverAttachResult {
    pub driver_epoch: Uint53,
    pub mode_revision: Uint53,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lookup_result_shapes() {
        let absent = serde_json::to_value(OperationLookupResult::Absent {}).unwrap();
        assert_eq!(absent, json!({"status": "absent"}));
        let digest = Digest::sha256(&[0; 32]);
        let committed = serde_json::to_value(OperationLookupResult::Committed {
            params_digest: digest.clone(),
            result: Map::new(),
        })
        .unwrap();
        assert_eq!(
            committed,
            json!({"status": "committed", "params_digest": digest.as_str(), "result": {}})
        );
        assert!(
            serde_json::from_value::<OperationLookupResult>(json!({"status": "absent", "x": 1}))
                .is_err()
        );
    }

    #[test]
    fn params_validation() {
        assert!(
            serde_json::from_value::<OperationLookupParams>(
                json!({"method": "Driver.attach", "operation_id": "op-1"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<OperationLookupParams>(
                json!({"method": "driver.attach", "operation_id": "op-1"})
            )
            .is_ok()
        );
        assert!(
            serde_json::from_value::<RegistrationWire>(
                json!({"project_ref": "a/b", "workspace_ref": "w", "team_title": "T"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<DriverAttachParams>(json!({
                "swarm_id": "swarm_0123456789ABCDEFGHJKMNPQRS",
                "worker_generation": 9_007_199_254_740_992_u64,
                "expected_mode_revision": 1,
                "operation_id": "op-1"
            }))
            .is_err()
        );
    }
}
