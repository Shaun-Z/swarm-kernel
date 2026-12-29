//! Wire types of registration, placement and the switch (SPEC §14.2, §14.9,
//! `schema/ext-paseo.json`): `swarm.mode.*`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use swarm_kernel_core::authority::{AuthMethod, Authority, PlacementRecord};
use swarm_kernel_core::ext_paseo::switch::{
    ConfirmedDifference, Disposition, NativeMode, Placement, Registration, SettlementKind,
    TransitionPhase, TransitionRecord,
};
use swarm_kernel_core::ids::{DriverId, HandbackId, MemberId, OperationId, SwarmId, TransitionId};

use crate::authority::{AuthorityRecordWire, DriverRow, StoredMismatch, opaque, uint};
use crate::text::OpaqueRef;
use crate::text::{Cursor, Digest, Str, ThreadTitle, Uint53, present};
use crate::wire::{DriverBinding, SessionRef, marked, unmarked};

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

    /// The core's opaque `placement` for this pair (SPEC §15.12): `sha256:` and the hex
    /// digest of its canonical JSON.
    pub fn digest(&self) -> Result<OpaqueRef, StoredMismatch> {
        use sha2::{Digest as _, Sha256};
        let pair = serde_json::to_value(self).map_err(|_| StoredMismatch)?;
        let bytes = crate::canonical::to_vec(&pair).map_err(|_| StoredMismatch)?;
        opaque(Digest::sha256(&Sha256::digest(&bytes).into()).as_str())
    }
}

/// How a placement is shown: `placement` of the core, and `paseo_placement` with the echo.
pub fn placement_shown(
    p: Option<&PlacementRecord>,
) -> Result<(Option<OpaqueRef>, Option<PlacementWire>), StoredMismatch> {
    Ok(match p {
        None => (None, None),
        Some(PlacementRecord::Opaque(text)) => (Some(opaque(text)?), None),
        Some(PlacementRecord::Paseo(pair, _)) => {
            let pair = PlacementWire::from_core(pair)?;
            (Some(pair.digest()?), Some(pair))
        }
    })
}

/// The phase of a transition that an answer shows. No answer shows an aborted one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseWire {
    FencingIn,
    DrainingOut,
    Committed,
}

impl TryFrom<TransitionPhase> for PhaseWire {
    type Error = StoredMismatch;

    fn try_from(phase: TransitionPhase) -> Result<Self, StoredMismatch> {
        match phase {
            TransitionPhase::FencingIn => Ok(Self::FencingIn),
            TransitionPhase::DrainingOut => Ok(Self::DrainingOut),
            TransitionPhase::Committed => Ok(Self::Committed),
            TransitionPhase::Aborted => Err(StoredMismatch),
        }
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
    pub phase: PhaseWire,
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
            phase: t.phase.try_into()?,
            started_at_ms: uint(t.started_at.0)?,
            drain_deadline_ms: uint(t.drain_deadline.0)?,
            committed_at_ms: t.committed_at.map(|c| uint(c.0)).transpose()?,
            auth_method: t.auth_method.map(Str),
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
    /// Present on a managed `native` Swarm (P3-20), unless `handback_damaged` is.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_handback: Option<HandbackRefWire>,
    /// The record that `last_handback` would name is lost or cannot be read (SPEC §15.11).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub handback_damaged: bool,
    /// Only beside `handback_damaged`: the number that the lost record would give, when the
    /// ledger proves it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_origin_seq: Option<Uint53>,
    /// The number that the next message of the Swarm follows on this kernel's own node, 0 when
    /// none was taken yet. Always there, unless `message_counter_damaged` is.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_counter: Option<Uint53>,
    /// The counter is lost or cannot be read (SPEC §15.11).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub message_counter_damaged: bool,
    /// As in `swarm.status`, which a `native` Swarm does not answer. Always there, unless
    /// `drivers_damaged` is.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub drivers: Option<Vec<DriverRow>>,
    /// A row that `drivers` would have cannot be read (SPEC §15.11).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub drivers_damaged: bool,
}

/// Names the hand-back record that made a Swarm `native` (SPEC §14.2): what
/// `paseo.swarm.handback.get` and `paseo.swarm.handback.consume` take.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandbackRefWire {
    pub handback_id: Str<HandbackId>,
    pub handback_digest: Digest,
}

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
    /// With `to: kernel` only. Members and drivers change it on a `kernel` Swarm, so an
    /// approved switch to `native` that named it would end with the next spawn.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_lineage_revision: Option<Uint53>,
    /// With `to: kernel` only: the driver raises it when it finishes an approved Restore.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_placement_revision: Option<Uint53>,
    /// With `to: kernel` only, for the same reason.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_driver_epoch: Option<Uint53>,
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
    /// path, 0 for none (SPEC §14.9 message numbers).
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

/// At most this many Drivers in `paseo.swarm.mode.begin` `drivers`.
pub const MAX_BEGIN_DRIVERS: usize = 16;

impl SwarmModeBeginParams {
    /// The `to: kernel` fields, all present (the schema's conditional).
    pub fn kernel_fields(&self) -> Option<KernelBegin<'_>> {
        Some(KernelBegin {
            lineage_revision: self.expected_lineage_revision?.get(),
            placement_revision: self.expected_placement_revision?.get(),
            driver_epoch: self.expected_driver_epoch?.get(),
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
        self.expected_lineage_revision.is_some()
            || self.expected_placement_revision.is_some()
            || self.expected_driver_epoch.is_some()
            || self.manifest_digest.is_some()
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

/// The `to: kernel` fields of `paseo.swarm.mode.begin`.
#[derive(Clone, Copy, Debug)]
pub struct KernelBegin<'a> {
    pub lineage_revision: u64,
    pub placement_revision: u64,
    pub driver_epoch: u64,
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
    pub phase: PhaseWire,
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

/// `paseo.swarm.mode.manifest` (SPEC §14.9, P3-17): one page of an open transition's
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

/// One settlement a `to: kernel` host recorded with `paseo.swarm.mode.settle`.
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
    pub phase: PhaseWire,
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
