//! Wire types of the authority methods (SPEC §14.2,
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
use crate::wire::{marked, unmarked};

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
    pub origin: SwarmOriginWire,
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

/// What an operator reads of a damaged Swarm: its ID, from the operator's own grant, and
/// nothing that is stored for the Swarm (SPEC §15.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DamagedSwarm {
    pub swarm_id: Str<SwarmId>,
    #[serde(deserialize_with = "marked")]
    pub damaged: bool,
}

impl DamagedSwarm {
    pub fn new(swarm: SwarmId) -> Self {
        Self {
            swarm_id: Str(swarm),
            damaged: true,
        }
    }
}

/// An entry of an operator's `swarm.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SwarmListItem {
    Swarm(Box<SwarmListEntry>),
    Damaged(DamagedSwarm),
}

/// What a driver and an observer read (SPEC §14.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmListId {
    pub swarm_id: Str<SwarmId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmListResult<E = SwarmListItem> {
    pub swarms: Vec<E>,
    /// A stored grant of the operator names no readable Swarm, so one is missing here.
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub incomplete: bool,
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
/// `driver.attach` (SPEC §15.4): the kinds are those that the driver can serve.
pub struct DriverAttachParams {
    pub swarm_id: Str<SwarmId>,
    pub worker_generation: Uint53,
    pub binding_kinds: Vec<Str<BindingKind>>,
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
    /// Fences this driver's leases (SPEC §15.4).
    pub attach_epoch: Uint53,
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
/// §15.6): a core name, or an extension name `<ns>:<name>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckedCapability {
    FilesRead,
    FilesWrite,
    WebFetch,
    Shell,
    WebSearch,
    SwarmSpawn,
    SwarmTerminate,
    TeamMessage,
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
            CheckedCapability::SwarmSpawn => "swarm.spawn",
            CheckedCapability::SwarmTerminate => "swarm.terminate",
            CheckedCapability::TeamMessage => "team.message",
            CheckedCapability::Extension(name) => name.as_str(),
        }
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
            "swarm.spawn" => CheckedCapability::SwarmSpawn,
            "swarm.terminate" => CheckedCapability::SwarmTerminate,
            "team.message" => CheckedCapability::TeamMessage,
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
/// 1–64 bytes of `^[A-Za-z0-9._:/+-]+$` (`common.json` `purpose`).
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
    /// Pool rows (`authority.json` `pools.maxItems`).
    pub const MAX_POOLS: usize = 64;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolStatus {
    pub pool: Str<swarm_kernel_core::ids::PoolId>,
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

/// The owner of a session (SPEC §15.4), told apart by the prefix of the ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OwnerWire {
    Driver(Str<swarm_kernel_core::ids::DriverId>),
    Operator(Str<swarm_kernel_core::ids::OperatorId>),
}

/// A driver that has attached to the Swarm (SPEC §15.4), now or before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverRow {
    pub driver_id: Str<swarm_kernel_core::ids::DriverId>,
    pub attached: bool,
    pub attach_epoch: Uint53,
    pub worker_generation: Uint53,
    pub binding_kinds: Vec<Str<swarm_kernel_core::ids::BindingKind>>,
}

/// How a Swarm came to exist (SPEC §15.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmOriginWire {
    Created,
    Registered,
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
    /// The principal of the session: a driver, or the operator of a pull-only session.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner: Option<OwnerWire>,
    /// Whether the owner is attached and declares the kind of the session. Not for a
    /// pull-only session, which has no driver.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_attached: Option<bool>,
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub pull_only: bool,
    /// The rotation of a leaked driver token suspended the session (SPEC §12.2).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub suspended: bool,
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
    pub origin: SwarmOriginWire,
    pub record: AuthorityRecordWire,
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
    pub pools: Vec<PoolStatus>,
    pub members: Vec<MemberStatus>,
    pub intents: IntentCounts,
    pub drivers: Vec<DriverRow>,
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
        let name = |s: &str| s.parse::<CheckedCapability>();
        for core in ["files.read", "shell", "swarm.terminate", "team.message"] {
            assert_eq!(name(core).unwrap().as_str(), core);
        }
        let ext = name("acme:read").unwrap();
        assert!(matches!(ext, CheckedCapability::Extension(_)));
        // The first two are the names that the removed format 1 had for the model guide.
        for bad in [
            "paseo.read",
            "swarm.propose",
            "",
            "files.delete",
            "Shell",
            "acme",
            "acme:",
            "a:b:c",
        ] {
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
                "binding_kinds": ["paseo"],
                "operation_id": "op-1"
            }))
            .is_err()
        );
    }
}
