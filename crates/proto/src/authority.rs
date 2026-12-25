//! Wire types of the authority methods of protocol 0.3 (SPEC §14.2,
//! `schema/authority.json`): `paseo.swarm.mode.get`, `swarm.list`, `operation.lookup` and
//! `driver.attach`, plus the `registration` refs of `paseo.swarm.register`.

use crate::ext_paseo::switch::{PlacementWire, RegistrationWire, TransitionView, placement_shown};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use swarm_kernel_core::authority::{Authority, AuthorityRecord};
use swarm_kernel_core::ext_paseo::switch::NativeMode;
use swarm_kernel_core::ids::{BindingKind, MemberId, OperationId, ProjectId, SwarmId, TeamId};

use crate::text::OpaqueRef;
use crate::text::{Cursor, Digest, Str, TextError, Uint53, present};
use crate::wire::SessionRef;

/// The stored record does not fit the wire schema: refuse as corrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("stored authority data does not fit the wire schema")]
pub struct StoredMismatch;

pub(crate) fn uint(value: u64) -> Result<Uint53, StoredMismatch> {
    Uint53::try_from(value).map_err(|_| StoredMismatch)
}

pub(crate) fn opaque(text: &str) -> Result<OpaqueRef, StoredMismatch> {
    OpaqueRef::try_from(text.to_owned()).map_err(|_| StoredMismatch)
}

/// `authority_record`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRecordWire {
    pub authority: Str<Authority>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_mode: Option<Str<NativeMode>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode_revision: Option<Uint53>,
    pub driver_epoch: Uint53,
    pub worker_generation: Uint53,
    pub placement_revision: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub placement: Option<OpaqueRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub paseo_placement: Option<PlacementWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub transition: Option<TransitionView>,
}

impl AuthorityRecordWire {
    pub fn from_core(r: &AuthorityRecord) -> Result<Self, StoredMismatch> {
        let (placement, paseo_placement) = placement_shown(r.placement().as_ref())?;
        Ok(Self {
            authority: Str(r.authority),
            native_mode: Some(Str(r.ext.native_mode)),
            mode_revision: Some(uint(r.ext.mode_revision)?),
            driver_epoch: uint(r.driver_epoch)?,
            worker_generation: uint(r.worker_generation)?,
            placement_revision: uint(r.placement_revision)?,
            placement,
            paseo_placement,
            transition: r
                .ext
                .transition
                .as_ref()
                .map(TransitionView::from_core)
                .transpose()?,
        })
    }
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
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub registration_revision: Option<Uint53>,
    pub registered_at_ms: Uint53,
    pub authority: Str<Authority>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_mode: Option<Str<NativeMode>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode_revision: Option<Uint53>,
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
/// `driver.attach` in both shapes until H1-7 (Lead #119 Q1): 0.3 with
/// `expected_mode_revision`, 0.4 (`driver.attach.params_v0_4`) with `binding_kinds`.
/// One of the two must be present; a 0.3 attach declares kind `paseo` only.
pub struct DriverAttachParams {
    pub swarm_id: Str<SwarmId>,
    pub worker_generation: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_mode_revision: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub binding_kinds: Option<Vec<Str<BindingKind>>>,
    pub operation_id: Str<OperationId>,
}

/// `driver.detach` (SPEC §15.4, `driver.json` `driver.detach.params`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverDetachParams {
    pub swarm_id: Str<SwarmId>,
    pub end_sessions: bool,
    pub operation_id: Str<OperationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndedSession {
    pub member_id: Str<MemberId>,
    pub session: SessionRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverDetachResult {
    pub ended_sessions: Vec<EndedSession>,
}

/// `session.end` (SPEC §15.4, `session.json` `session.end.params`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEndParams {
    pub swarm_id: Str<SwarmId>,
    pub session: SessionRef,
    pub reason: SessionEndReasonWire,
    pub operation_id: Str<OperationId>,
}

/// The reasons a driver may give (`driver.detach` has its own).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEndReasonWire {
    Archived,
    Exited,
    Lost,
}

impl SessionEndReasonWire {
    pub fn to_core(self) -> swarm_kernel_core::binding::SessionEndReason {
        use swarm_kernel_core::binding::SessionEndReason as R;
        match self {
            SessionEndReasonWire::Archived => R::Archived,
            SessionEndReasonWire::Exited => R::Exited,
            SessionEndReasonWire::Lost => R::Lost,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEndResult {
    /// `false` when the session had already ended.
    pub ended: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverAttachResult {
    pub driver_epoch: Uint53,
    /// Only with the `ext.paseo` echo (SPEC §15.12), as every optional field above that a
    /// switch, a registration or a placement gives.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode_revision: Option<Uint53>,
}

// ------------------------------------------------------------ capability.check

/// The capability asked about (`authority.json` `capability.check.params`, SPEC
/// §15.6): a core name, one of format 1's names (`swarm.propose`, `paseo.read`), or
/// an extension name `<ns>:<name>`. Which names a policy accepts is
/// [`CheckedCapability::in_format`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckedCapability {
    FilesRead,
    FilesWrite,
    WebFetch,
    Shell,
    WebSearch,
    SwarmPropose,
    SwarmSpawn,
    SwarmTerminate,
    TeamMessage,
    PaseoRead,
    Extension(swarm_kernel_core::policy::ExtensionCapability),
}

impl CheckedCapability {
    pub fn as_str(&self) -> &str {
        match self {
            CheckedCapability::FilesRead => "files.read",
            CheckedCapability::FilesWrite => "files.write",
            CheckedCapability::WebFetch => "web.fetch",
            CheckedCapability::Shell => "shell",
            CheckedCapability::WebSearch => "web.search",
            CheckedCapability::SwarmPropose => "swarm.propose",
            CheckedCapability::SwarmSpawn => "swarm.spawn",
            CheckedCapability::SwarmTerminate => "swarm.terminate",
            CheckedCapability::TeamMessage => "team.message",
            CheckedCapability::PaseoRead => "paseo.read",
            CheckedCapability::Extension(name) => name.as_str(),
        }
    }

    /// Whether a policy of `format` knows the name: format 1 has no
    /// `swarm.terminate` and no extension names; format 2 has no `swarm.propose` and
    /// no `paseo.read` (they are `paseo:swarm.propose` and `paseo:read` there).
    pub fn in_format(&self, format: swarm_kernel_core::policy::PolicyFormat) -> bool {
        use swarm_kernel_core::policy::PolicyFormat;
        !matches!(
            (self, format),
            (
                CheckedCapability::SwarmTerminate | CheckedCapability::Extension(_),
                PolicyFormat::V1
            ) | (
                CheckedCapability::SwarmPropose | CheckedCapability::PaseoRead,
                PolicyFormat::V2
            )
        )
    }

    /// The capability name core authorization reads (format 1's names in their
    /// extension form).
    pub fn core_kind(&self) -> &str {
        swarm_kernel_core::ext_paseo::format1_capability(self.as_str())
    }
}

impl std::str::FromStr for CheckedCapability {
    type Err = InvalidName;
    fn from_str(text: &str) -> Result<Self, InvalidName> {
        Ok(match text {
            "files.read" => CheckedCapability::FilesRead,
            "files.write" => CheckedCapability::FilesWrite,
            "web.fetch" => CheckedCapability::WebFetch,
            "shell" => CheckedCapability::Shell,
            "web.search" => CheckedCapability::WebSearch,
            "swarm.propose" => CheckedCapability::SwarmPropose,
            "swarm.spawn" => CheckedCapability::SwarmSpawn,
            "swarm.terminate" => CheckedCapability::SwarmTerminate,
            "team.message" => CheckedCapability::TeamMessage,
            "paseo.read" => CheckedCapability::PaseoRead,
            other => CheckedCapability::Extension(
                swarm_kernel_core::policy::ExtensionCapability::parse(other).ok_or(InvalidName)?,
            ),
        })
    }
}

impl std::fmt::Display for CheckedCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `capability.check` name or purpose that does not fit its pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid name")]
pub struct InvalidName;

/// Why the caller asks: an opaque string, recorded only (SPEC §14.11, §15.6):
/// 1–64 bytes of `^[A-Za-z0-9._:/+-]+$` (`common.json` `purpose`). The 0.3 values
/// `model_guide.read`, `model_guide.propose` and `other` are such strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckPurpose(String);

impl CheckPurpose {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for CheckPurpose {
    type Err = InvalidName;
    fn from_str(text: &str) -> Result<Self, InvalidName> {
        let bytes = text.as_bytes();
        let valid = (1..=64).contains(&bytes.len())
            && bytes.iter().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'-')
            });
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidName)
        }
    }
}

impl std::fmt::Display for CheckPurpose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCheckParams {
    pub swarm_id: Str<SwarmId>,
    pub actor: SessionRef,
    pub capability: Str<CheckedCapability>,
    /// 1–1,024 UTF-8 bytes without C0/C1 controls; never logged or audited in clear
    /// (its `Debug` prints only the length).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<crate::text::ScopeEntry>,
    pub purpose: Str<CheckPurpose>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCheckResult {
    pub allowed: bool,
    pub actor_epoch: crate::text::Positive,
    pub as_of: crate::lifecycle::AsOf,
}

// ------------------------------------------------------------ swarm.status

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmStatusParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub member_cursor: Option<Cursor>,
}

impl SwarmStatusParams {
    /// Members per page (`authority.json` `members.maxItems`).
    pub const MEMBERS_PER_PAGE: usize = 512;
    /// Provider rows (`authority.json` `providers.maxItems`).
    pub const MAX_PROVIDERS: usize = 64;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderStatus {
    pub provider: Str<swarm_kernel_core::ids::PoolId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cap: Option<u32>,
    pub occupied: Uint53,
    pub dispatching: Uint53,
    pub queued: Uint53,
    pub uncertain: Uint53,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberOrigin {
    Configured,
    Generated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberStatusState {
    Configured,
    Admitted,
    Active,
    Terminated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberStatus {
    pub member_id: Str<MemberId>,
    pub origin: MemberOrigin,
    pub state: MemberStatusState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub generation: Option<crate::text::Positive>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub session: Option<SessionRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub occupancy: Option<crate::wire::OccupancyState>,
    pub queued_in: Uint53,
    pub queued_out: Uint53,
    /// SPEC §14.15: not for an `available` member, and only with the capability.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub availability: Option<crate::availability::MemberAvailability>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentCounts {
    pub pending: Uint53,
    pub dispatching: Uint53,
    pub uncertain: Uint53,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmStatusResult {
    pub record: AuthorityRecordWire,
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
    pub providers: Vec<ProviderStatus>,
    pub members: Vec<MemberStatus>,
    pub intents: IntentCounts,
    pub attached: bool,
    pub as_of: crate::lifecycle::AsOf,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub members_next_cursor: Option<Cursor>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// SPEC §15.6: `capability.check` names and an opaque `purpose`.
    #[test]
    fn capability_check_names_and_purpose() {
        use swarm_kernel_core::policy::PolicyFormat;
        let name = |s: &str| s.parse::<CheckedCapability>();
        for core in ["files.read", "shell", "swarm.terminate", "team.message"] {
            assert_eq!(name(core).unwrap().as_str(), core);
        }
        let ext = name("acme:read").unwrap();
        assert!(matches!(ext, CheckedCapability::Extension(_)));
        assert!(ext.in_format(PolicyFormat::V2));
        assert!(!ext.in_format(PolicyFormat::V1));
        assert!(!name("swarm.terminate").unwrap().in_format(PolicyFormat::V1));
        assert!(!name("paseo.read").unwrap().in_format(PolicyFormat::V2));
        assert!(!name("swarm.propose").unwrap().in_format(PolicyFormat::V2));
        assert!(name("shell").unwrap().in_format(PolicyFormat::V1));
        assert_eq!(name("paseo.read").unwrap().core_kind(), "paseo:read");
        assert_eq!(
            name("swarm.propose").unwrap().core_kind(),
            "paseo:swarm.propose"
        );
        assert_eq!(name("acme:read").unwrap().core_kind(), "acme:read");
        for bad in ["", "files.delete", "Shell", "acme", "acme:", "a:b:c"] {
            assert!(name(bad).is_err(), "{bad:?}");
        }
        let purpose = |s: &str| s.parse::<CheckPurpose>();
        for good in [
            "model_guide.read",
            "model_guide.propose",
            "other",
            "x",
            "a-b.c_d9",
            "Audit/Run:1",
            "9x",
            "A+b",
        ] {
            assert_eq!(purpose(good).unwrap().as_str(), good);
        }
        let max = "a".repeat(64);
        let long = "a".repeat(65);
        assert!(purpose(&max).is_ok());
        for bad in ["", "a b", "a\tb", "a,b", "é", "a=b", long.as_str()] {
            assert!(purpose(bad).is_err(), "{bad:?}");
        }
        let params: CapabilityCheckParams = serde_json::from_value(json!({
            "swarm_id": "swarm_0123456789ABCDEFGHJKMNPQRS",
            "actor": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
            "capability": "acme:read",
            "purpose": "acme.audit"
        }))
        .unwrap();
        assert_eq!(params.capability.0.as_str(), "acme:read");
        assert_eq!(
            serde_json::to_value(&params).unwrap()["purpose"],
            json!("acme.audit")
        );
    }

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
