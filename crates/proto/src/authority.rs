//! Wire types of the authority methods of protocol 0.3 (SPEC §14.2,
//! `schema/authority.json`): `swarm.mode.get`, `swarm.list`, `operation.lookup` and
//! `driver.attach`, plus the `registration` refs of `swarm.register`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use swarm_kernel_core::authority::{
    AuthMethod, Authority, AuthorityRecord, ConfirmedDifference, Disposition, NativeMode,
    Placement, Registration, SettlementKind, TransitionPhase, TransitionRecord,
};
use swarm_kernel_core::ids::{
    BindingKind, DriverId, HandbackId, MemberId, OperationId, ProjectId, SwarmId, TeamId,
    TransitionId,
};

use crate::shadow::OpaqueRef;
use crate::text::{Cursor, Digest, Str, TextError, ThreadTitle, Uint53, present};
use crate::wire::{DriverBinding, SessionRef};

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
    pub fn to_core(&self) -> Placement {
        Placement {
            project_ref: self.project_ref.as_str().to_owned(),
            workspace_ref: self.workspace_ref.as_str().to_owned(),
        }
    }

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
    /// Present exactly on a managed `native` Swarm (P3-20).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_handback: Option<HandbackRefWire>,
}

/// Names the hand-back record that made a Swarm `native` (SPEC §14.2): what
/// `swarm.handback.get` and `swarm.handback.consume` take.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackRefWire {
    pub handback_id: Str<HandbackId>,
    pub handback_digest: Digest,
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
    pub mode_revision: Uint53,
}

// ---------------------------------------------------------------- switch (§14.9)

/// `drain_timeout_ms` range (SPEC §14.9).
pub const DRAIN_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 1_000..=3_600_000;
/// The most old-path items one switch may settle (SPEC §14.9).
pub const MAX_MANIFEST: u64 = 16_384;

/// `manifest_digest` (SPEC §14.9): `"sha256:" + hex(SHA-256(C(list)))`, `list` the
/// `{item_ref, kind}` entries sorted by `item_ref` bytewise, C the §12.4 canonical
/// JSON.
pub fn manifest_digest<'a>(
    entries: impl IntoIterator<Item = (&'a str, SettlementKind)>,
) -> Result<Digest, crate::canonical::CanonicalError> {
    use sha2::{Digest as _, Sha256};
    let mut sorted: Vec<(&str, SettlementKind)> = entries.into_iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let list: Vec<Value> = sorted
        .iter()
        .map(|(item_ref, kind)| serde_json::json!({"item_ref": item_ref, "kind": kind.as_str()}))
        .collect();
    let bytes = crate::canonical::to_vec(&Value::Array(list))?;
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(Digest::sha256(&hash))
}

fn unique<T: Ord>(items: &[T]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    items.iter().all(|i| seen.insert(i))
}

/// `host.barrier`: the plugin's evidence that native admission closed; recorded,
/// never verified (SPEC §14.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BarrierWire {
    pub closed_at_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_admission_ms: Option<Uint53>,
    pub workers_quiesced: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostWire {
    pub control_revision: Uint53,
    pub worker_ref: OpaqueRef,
    pub barrier: BarrierWire,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeBeginParams {
    pub swarm_id: Str<SwarmId>,
    pub operation_id: Str<OperationId>,
    pub to: Str<Authority>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_mode: Option<Str<NativeMode>>,
    pub expected_mode_revision: Uint53,
    pub expected_policy_revision: Uint53,
    pub expected_lineage_revision: Uint53,
    pub expected_placement_revision: Uint53,
    pub expected_driver_epoch: Uint53,
    pub drain_timeout_ms: Uint53,
    pub host: HostWire,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub manifest_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub manifest_count: Option<Uint53>,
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
    pub import: Option<Vec<Str<MemberId>>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub parentless_generated: Option<Vec<Str<MemberId>>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub resulting_policy_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub confirmed_differences: Option<Vec<Str<ConfirmedDifference>>>,
    /// The Drivers (under the beginning operator) that may own the sessions the
    /// commit binds; each commit binding names one of them.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub drivers: Option<Vec<Str<DriverId>>>,
    /// The highest number the host assigned to a message of this Swarm on its native
    /// path, 0 for none (SPEC §14.9 message numbers). Absent in transitions an earlier
    /// kernel began; a commit refuses those.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_native_seq: Option<Uint53>,
}

/// The highest `last_native_seq` a begin may give: far above any real ledger, and low
/// enough that the numbers after it stay exact in JSON.
pub const MAX_LAST_NATIVE_SEQ: u64 = 1 << 40;

/// At most this many Drivers in `swarm.mode.begin` `drivers`.
pub const MAX_BEGIN_DRIVERS: usize = 16;

impl SwarmModeBeginParams {
    /// The `to: kernel` fields, all present (the schema's conditional).
    pub fn kernel_fields(&self) -> Option<KernelBegin<'_>> {
        Some(KernelBegin {
            manifest_digest: self.manifest_digest.as_ref()?,
            manifest_count: self.manifest_count?.get(),
            placement: self.placement.as_ref()?,
            import: self.import.as_deref()?,
            parentless_generated: self.parentless_generated.as_deref()?,
            resulting_policy_digest: self.resulting_policy_digest.as_ref()?,
            confirmed_differences: self.confirmed_differences.as_deref()?,
            drivers: self.drivers.as_deref()?,
            last_native_seq: self.last_native_seq?.get(),
        })
    }

    fn has_kernel_field(&self) -> bool {
        self.manifest_digest.is_some()
            || self.manifest_count.is_some()
            || self.placement.is_some()
            || self.import.is_some()
            || self.parentless_generated.is_some()
            || self.resulting_policy_digest.is_some()
            || self.confirmed_differences.is_some()
            || self.drivers.is_some()
            || self.last_native_seq.is_some()
    }
}

/// The `to: kernel` fields of `swarm.mode.begin`.
#[derive(Clone, Copy, Debug)]
pub struct KernelBegin<'a> {
    pub manifest_digest: &'a Digest,
    pub manifest_count: u64,
    pub placement: &'a PlacementWire,
    pub import: &'a [Str<MemberId>],
    pub parentless_generated: &'a [Str<MemberId>],
    pub resulting_policy_digest: &'a Digest,
    pub confirmed_differences: &'a [Str<ConfirmedDifference>],
    pub drivers: &'a [Str<DriverId>],
    pub last_native_seq: u64,
}

impl crate::wire::Limits for SwarmModeBeginParams {
    /// Ranges, list limits, unique items and the `to` conditional: `kernel` requires
    /// every `to: kernel` field and no `native_mode`; `native` the reverse.
    fn within_limits(&self) -> bool {
        let ranged = DRAIN_TIMEOUT_MS.contains(&self.drain_timeout_ms.get())
            && self.manifest_count.is_none_or(|c| c.get() <= MAX_MANIFEST)
            && self
                .last_native_seq
                .is_none_or(|s| s.get() <= MAX_LAST_NATIVE_SEQ);
        let lists = self.import.as_ref().is_none_or(|l| l.len() <= 256 && unique(l))
            && self
                .parentless_generated
                .as_ref()
                .is_none_or(|l| l.len() <= 256 && unique(l))
            && self
                .confirmed_differences
                .as_ref()
                .is_none_or(|l| l.len() <= 5 && unique(l))
            && self
                .drivers
                .as_ref()
                .is_none_or(|l| l.len() <= MAX_BEGIN_DRIVERS && unique(l))
            // An import needs a Driver to own its sessions.
            && (self.import.as_ref().is_none_or(Vec::is_empty)
                || self.drivers.as_ref().is_some_and(|l| !l.is_empty()));
        let shaped = match self.to.0 {
            Authority::Kernel => self.native_mode.is_none() && self.kernel_fields().is_some(),
            Authority::Native => self.native_mode.is_some() && !self.has_kernel_field(),
        };
        ranged && lists && shaped
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeBeginResult {
    pub transition_id: Str<TransitionId>,
    pub phase: Str<TransitionPhase>,
    pub drain_deadline_ms: Uint53,
    pub manifest_digest: Digest,
    pub manifest_count: Uint53,
    pub driver_epoch: Uint53,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementItemWire {
    pub item_ref: OpaqueRef,
    pub kind: Str<SettlementKind>,
    pub disposition: Str<Disposition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeSettleParams {
    pub transition_id: Str<TransitionId>,
    pub operation_id: Str<OperationId>,
    pub items: Vec<SettlementItemWire>,
}

impl crate::wire::Limits for SwarmModeSettleParams {
    fn within_limits(&self) -> bool {
        (1..=256).contains(&self.items.len())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeSettleResult {
    pub recorded: Uint53,
    pub duplicates: Uint53,
    pub total: Uint53,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitBindingWire {
    pub member_id: Str<MemberId>,
    /// One of the begin's `drivers`: the principal that owns the imported session.
    pub driver_id: Str<DriverId>,
    pub binding: DriverBinding,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeCommitParams {
    pub transition_id: Str<TransitionId>,
    pub operation_id: Str<OperationId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub bindings: Option<Vec<CommitBindingWire>>,
}

impl crate::wire::Limits for SwarmModeCommitParams {
    fn within_limits(&self) -> bool {
        self.bindings.as_ref().is_none_or(|b| b.len() <= 512)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitSessionWire {
    pub member_id: Str<MemberId>,
    pub session: SessionRef,
}

/// One `settled` count (SPEC §14.9 commit result).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettledCount {
    pub kind: SettledKind,
    pub state: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<String>,
    pub count: Uint53,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettledKind {
    Delivery,
    Intent,
    Proposal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeCommitResult {
    pub mode_revision: Uint53,
    pub policy_revision: Uint53,
    pub lineage_revision: Uint53,
    pub driver_epoch: Uint53,
    pub sessions: Vec<CommitSessionWire>,
    pub settled: Vec<SettledCount>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub handback_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub handback_digest: Option<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeAbortParams {
    pub transition_id: Str<TransitionId>,
    pub operation_id: Str<OperationId>,
    pub reason: crate::text::Reason,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeAbortResult {
    pub mode_revision: Uint53,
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

// ------------------------------------------------------------ swarm.mode.manifest

/// `swarm.mode.manifest` (SPEC §14.9, P3-17): one page of an open transition's
/// frozen manifest (`to: native`) or recorded settlements (`to: kernel`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeManifestParams {
    pub swarm_id: Str<SwarmId>,
    pub transition_id: Str<TransitionId>,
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

impl SwarmModeManifestParams {
    pub const DEFAULT_LIMIT: u16 = 256;
    pub const MAX_LIMIT: u16 = 256;

    /// The page size asked for, or `None` when `limit` is outside 1–256.
    pub fn page_size(&self) -> Option<usize> {
        let limit = self.limit.unwrap_or(Self::DEFAULT_LIMIT);
        (1..=Self::MAX_LIMIT)
            .contains(&limit)
            .then_some(usize::from(limit))
    }
}

/// A frozen item's state: a delivery state for `kind: message`, an intent state for
/// `kind: intent` (the strings overlap; `kind` says which).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ItemStateWire {
    Delivery(crate::wire::StateWire),
    Intent(Str<swarm_kernel_core::lineage::IntentState>),
}

/// One item of a `to: native` manifest: its state when the transition began and
/// now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntryWire {
    pub item_ref: OpaqueRef,
    pub kind: Str<SettlementKind>,
    pub state_at_begin: ItemStateWire,
    pub outcome_unknown_at_begin: bool,
    pub state: ItemStateWire,
    pub outcome_unknown: bool,
    /// An intent's settlement reason, when it has one.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<Str<swarm_kernel_core::lineage::SettlementReason>>,
}

/// One settlement a `to: kernel` host recorded with `swarm.mode.settle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSettlementWire {
    pub item_ref: OpaqueRef,
    pub kind: Str<SettlementKind>,
    pub disposition: Str<Disposition>,
    pub recorded_at_ms: Uint53,
}

/// The page's items: manifest entries (`to: native`) or recorded settlements
/// (`to: kernel`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ManifestItemsWire {
    Native(Vec<ManifestEntryWire>),
    Kernel(Vec<RecordedSettlementWire>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmModeManifestResult {
    pub transition_id: Str<TransitionId>,
    pub to: Str<Authority>,
    pub phase: Str<TransitionPhase>,
    /// Begin's values, never recomputed per page.
    pub manifest_digest: Digest,
    pub manifest_count: Uint53,
    /// `to: kernel` only: the settlement rows recorded so far.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recorded: Option<Uint53>,
    pub items: ManifestItemsWire,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
    pub as_of: crate::lifecycle::AsOf,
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
