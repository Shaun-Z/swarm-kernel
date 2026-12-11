//! Wire types of shadow comparison (protocol 0.2, SPEC §13), mirroring
//! `protocol/schema/shadow.json`. The plain structs and enums below the marker were
//! produced from that schema field for field; the observation union, whose data shape
//! depends on (`fact`) or (`operation`, `stage`), is decoded by hand. Every type
//! rejects unknown members, and [`Bounded`] checks the list sizes serde cannot.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{
    IdempotencyKey, MemberId, ObserverId, OperationId, ProviderId, SwarmId, ThreadId, WindowId,
};

use crate::text::{Cursor, Digest, Positive, Reason, Str, TextError, Uint53, present};
use crate::wire::{GrantWire, OccupancyState, PolicyWire};

/// Encoded size limit of one observation (SPEC §13.4).
pub const MAX_OBSERVATION_BYTES: usize = 16 * 1024;
/// Observations per `shadow.submit` (SPEC §13.7).
pub const MAX_SUBMIT: usize = 256;

/// List-size and range rules the schema expresses and serde types cannot.
pub trait Bounded {
    fn within_limits(&self) -> bool;
}

fn unique<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, a)| items.iter().skip(i.saturating_add(1)).all(|b| a != b))
}

macro_rules! pattern_text {
    ($(#[$doc:meta])* $name:ident, $check:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl TryFrom<String> for $name {
            type Error = TextError;
            fn try_from(text: String) -> Result<Self, TextError> {
                let check: fn(&str) -> Result<(), TextError> = $check;
                check(&text).map(|()| Self(text))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl $name {
            pub fn new(text: &str) -> Result<Self, TextError> {
                Self::try_from(text.to_owned())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

fn code_rule(text: &str) -> Result<(), TextError> {
    let bytes = text.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return Err(TextError::Empty);
    };
    if rest.len() > 63 {
        return Err(TextError::TooLong);
    }
    let ok = first.is_ascii_lowercase()
        && rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
    if ok { Ok(()) } else { Err(TextError::Control) }
}

fn opaque_rule(text: &str) -> Result<(), TextError> {
    if text.is_empty() {
        return Err(TextError::Empty);
    }
    if text.len() > 128 {
        return Err(TextError::TooLong);
    }
    let ok = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok { Ok(()) } else { Err(TextError::Control) }
}

/// `maxLength` in JSON Schema counts code points, not bytes.
fn agent_ref_rule(text: &str) -> Result<(), TextError> {
    if text.is_empty() {
        return Err(TextError::Empty);
    }
    if text.chars().count() > 128 {
        return Err(TextError::TooLong);
    }
    let control = text
        .chars()
        .any(|c| matches!(u32::from(c), 0x00..=0x1f | 0x7f..=0x9f));
    if control {
        Err(TextError::Control)
    } else {
        Ok(())
    }
}

fn version_rule(text: &str) -> Result<(), TextError> {
    if text.is_empty() {
        return Err(TextError::Empty);
    }
    if text.len() > 64 {
        return Err(TextError::TooLong);
    }
    let ok = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'-'));
    if ok { Ok(()) } else { Err(TextError::Control) }
}

pattern_text!(
    /// `^[a-z][a-z0-9_]{0,63}$`: causes, comparison codes and missing-input names.
    Code,
    code_rule
);
pattern_text!(
    /// An opaque plugin reference (`delivery_ref`, `proposal_ref`, Project and
    /// Workspace references): 1–128 of `[A-Za-z0-9._:-]`, never a path.
    OpaqueRef,
    opaque_rule
);
pattern_text!(
    /// The plugin's agent reference: 1–128 code points, no C0/C1 controls.
    AgentRef,
    agent_ref_rule
);
pattern_text!(
    /// `comparator_version`: `^[A-Za-z0-9._:/+-]{1,64}$` (SPEC §13.5).
    ComparatorVersion,
    version_rule
);

impl Code {
    /// A code from a literal in kernel code. Literals are checked by tests; an
    /// invalid one becomes `invalid_code` instead of failing at run time.
    pub fn from_static(text: &'static str) -> Self {
        Self::new(text).unwrap_or_else(|_| Self("invalid_code".to_owned()))
    }
}

/// A gap reason in a report (observer `shadow.gap` reasons and kernel-counted
/// reasons are both codes).
pub type ShortReason = Code;

/// `classification` (SPEC §13.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Classification {
    Match,
    ExpectedDifference {
        code: Code,
    },
    Mismatch {
        code: Code,
    },
    Incomplete {
        missing: Vec<Code>,
    },
    /// A stage that only reports a native effect: stored and counted, never paired.
    RecordedOnly,
}

impl Classification {
    pub fn kind(&self) -> ClassificationKind {
        match self {
            Classification::Match => ClassificationKind::Match,
            Classification::ExpectedDifference { .. } => ClassificationKind::ExpectedDifference,
            Classification::Mismatch { .. } => ClassificationKind::Mismatch,
            Classification::Incomplete { .. } => ClassificationKind::Incomplete,
            Classification::RecordedOnly => ClassificationKind::RecordedOnly,
        }
    }

    /// `incomplete` naming `missing` (at most 16, deduplicated, in order).
    pub fn incomplete<I: IntoIterator<Item = Code>>(missing: I) -> Self {
        let mut names: Vec<Code> = Vec::new();
        for m in missing {
            if names.len() < 16 && !names.contains(&m) {
                names.push(m);
            }
        }
        Classification::Incomplete { missing: names }
    }
}

impl Bounded for Classification {
    fn within_limits(&self) -> bool {
        match self {
            Classification::Incomplete { missing } => {
                (1..=16).contains(&missing.len()) && unique(missing)
            }
            _ => true,
        }
    }
}

// ---------------------------------------------------------------- observations

/// The fact kinds (SPEC §13.4, §13.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactKind {
    SessionBound,
    SessionEpoch,
    Turn,
    Archive,
    Occupancy,
    Snapshot,
    DefinitionDrift,
    PlacementRetired,
}

/// A fact's `data`, by kind.
#[derive(Clone, Debug, PartialEq)]
pub enum FactData {
    SessionBound(FactSessionBoundData),
    SessionEpoch(FactSessionEpochData),
    Turn(FactTurnData),
    Archive(FactArchiveData),
    Occupancy(FactOccupancyData),
    Snapshot(FactSnapshotData),
    DefinitionDrift(FactDefinitionDriftData),
    PlacementRetired(FactPlacementRetiredData),
}

/// A stage's `data`, by its (operation, stage) shape (schema/shadow.json).
#[derive(Clone, Debug, PartialEq)]
pub enum StageData {
    SendSubmit(SendSubmit),
    SendEnqueue(SendEnqueue),
    SendHandoff(SendHandoff),
    SendOutcome(SendOutcome),
    Drain(Drain),
    DrainOutcome(DrainOutcome),
    Expiry(Expiry),
    ExpiryOutcome(ExpiryOutcome),
    AgentEvent(AgentEvent),
    Spawn(Spawn),
    SpawnApproval(SpawnApproval),
    Terminate(Terminate),
    ModelGuide(ModelGuide),
    Apply(Box<Apply>),
    PlacementChange(PlacementChange),
    PlacementChanges(PlacementChanges),
    Projection(Projection),
}

impl StageData {
    /// The `unavailable` names the plugin sent.
    pub fn unavailable(&self) -> &[Code] {
        let list = match self {
            StageData::SendSubmit(d) => &d.unavailable,
            StageData::SendEnqueue(d) => &d.unavailable,
            StageData::SendHandoff(d) => &d.unavailable,
            StageData::SendOutcome(d) => &d.unavailable,
            StageData::Drain(d) => &d.unavailable,
            StageData::DrainOutcome(d) => &d.unavailable,
            StageData::Expiry(d) => &d.unavailable,
            StageData::ExpiryOutcome(d) => &d.unavailable,
            StageData::AgentEvent(d) => &d.unavailable,
            StageData::Spawn(d) => &d.unavailable,
            StageData::SpawnApproval(d) => &d.unavailable,
            StageData::Terminate(d) => &d.unavailable,
            StageData::ModelGuide(d) => &d.unavailable,
            StageData::Apply(d) => &d.unavailable,
            StageData::PlacementChange(d) => &d.unavailable,
            StageData::PlacementChanges(d) => &d.unavailable,
            StageData::Projection(d) => &d.unavailable,
        };
        list.as_deref().unwrap_or(&[])
    }
}

/// The members every observation carries.
#[derive(Clone, Debug, PartialEq)]
pub struct ObservationHead {
    pub observation_id: Str<IdempotencyKey>,
    pub observed_at: Uint53,
    pub capture: Capture,
}

/// A decoded observation.
#[derive(Clone, Debug, PartialEq)]
pub enum Observation {
    Fact {
        head: ObservationHead,
        fact: FactKind,
        data: FactData,
    },
    Stage(Box<StageObservation>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct StageObservation {
    pub head: ObservationHead,
    pub attempt_id: Str<IdempotencyKey>,
    pub operation: Operation,
    pub stage: StageName,
    pub policy_revision: Uint53,
    pub native: Native,
    pub data: StageData,
}

impl Observation {
    pub fn head(&self) -> &ObservationHead {
        match self {
            Observation::Fact { head, .. } => head,
            Observation::Stage(s) => &s.head,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObservation {
    observation_id: Str<IdempotencyKey>,
    observed_at: Uint53,
    capture: Capture,
    kind: RawKind,
    #[serde(default, deserialize_with = "present")]
    fact: Option<FactKind>,
    #[serde(default, deserialize_with = "present")]
    attempt_id: Option<Str<IdempotencyKey>>,
    #[serde(default, deserialize_with = "present")]
    operation: Option<Operation>,
    #[serde(default, deserialize_with = "present")]
    stage: Option<StageName>,
    #[serde(default, deserialize_with = "present")]
    policy_revision: Option<Uint53>,
    #[serde(default, deserialize_with = "present")]
    native: Option<Native>,
    data: Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawKind {
    Fact,
    Stage,
}

fn data<T: serde::de::DeserializeOwned + Bounded>(data: Map<String, Value>) -> Option<T> {
    serde_json::from_value::<T>(Value::Object(data))
        .ok()
        .filter(Bounded::within_limits)
}

fn fact_data(kind: FactKind, d: Map<String, Value>) -> Option<FactData> {
    Some(match kind {
        FactKind::SessionBound => FactData::SessionBound(data(d)?),
        FactKind::SessionEpoch => FactData::SessionEpoch(data(d)?),
        FactKind::Turn => FactData::Turn(data(d)?),
        FactKind::Archive => FactData::Archive(data(d)?),
        FactKind::Occupancy => FactData::Occupancy(data(d)?),
        FactKind::Snapshot => FactData::Snapshot(data(d)?),
        FactKind::DefinitionDrift => FactData::DefinitionDrift(data(d)?),
        FactKind::PlacementRetired => FactData::PlacementRetired(data(d)?),
    })
}

/// The data shape of (`operation`, `stage`), as the schema's if/then selects it.
/// Stages outside the §13.8 table still decode with the operation's outcome shape;
/// the kernel refuses them (`stage_not_allowed`) after decoding.
fn stage_data(op: Operation, stage: StageName, d: Map<String, Value>) -> Option<StageData> {
    use Operation as O;
    use StageName as N;
    Some(match (op, stage) {
        (O::DirectSend | O::CappedSend, N::Submit) => StageData::SendSubmit(data(d)?),
        (O::DirectSend | O::CappedSend, N::Enqueue) => StageData::SendEnqueue(data(d)?),
        (O::DirectSend | O::CappedSend | O::Drain, N::Handoff) => StageData::SendHandoff(data(d)?),
        (O::DirectSend | O::CappedSend, _) => StageData::SendOutcome(data(d)?),
        (O::Drain, N::Drain) => StageData::Drain(data(d)?),
        (O::Drain, _) => StageData::DrainOutcome(data(d)?),
        (O::Expiry, N::Expiry) => StageData::Expiry(data(d)?),
        (O::Expiry, _) => StageData::ExpiryOutcome(data(d)?),
        (O::AgentOpen | O::AgentTurn | O::AgentArchive, _) => StageData::AgentEvent(data(d)?),
        (O::Spawn, _) => StageData::Spawn(data(d)?),
        (O::SpawnApproval, _) => StageData::SpawnApproval(data(d)?),
        (O::Terminate, _) => StageData::Terminate(data(d)?),
        (O::ModelGuide, _) => StageData::ModelGuide(data(d)?),
        (O::Apply, _) => StageData::Apply(Box::new(data(d)?)),
        (O::Reset, _) => StageData::PlacementChange(data(d)?),
        (O::Reconnect | O::Restore, _) => StageData::PlacementChanges(data(d)?),
        (O::Feed | O::Status, _) => StageData::Projection(data(d)?),
    })
}

impl Observation {
    /// Decodes one observation; `None` when it does not match the schema.
    pub fn decode(value: Value) -> Option<Self> {
        let raw: RawObservation = serde_json::from_value(value).ok()?;
        let head = ObservationHead {
            observation_id: raw.observation_id,
            observed_at: raw.observed_at,
            capture: raw.capture,
        };
        match raw.kind {
            RawKind::Fact => {
                let stage_fields = raw.attempt_id.is_some()
                    || raw.operation.is_some()
                    || raw.stage.is_some()
                    || raw.policy_revision.is_some()
                    || raw.native.is_some();
                if stage_fields {
                    return None;
                }
                let fact = raw.fact?;
                Some(Observation::Fact {
                    head,
                    fact,
                    data: fact_data(fact, raw.data)?,
                })
            }
            RawKind::Stage => {
                if raw.fact.is_some() {
                    return None;
                }
                let operation = raw.operation?;
                let stage = raw.stage?;
                let native = raw.native?;
                if !native.within_limits() {
                    return None;
                }
                Some(Observation::Stage(Box::new(StageObservation {
                    head,
                    attempt_id: raw.attempt_id?,
                    operation,
                    stage,
                    policy_revision: raw.policy_revision?,
                    native,
                    data: stage_data(operation, stage, raw.data)?,
                })))
            }
        }
    }
}

/// `shadow.submit` params: the observations stay encoded until each item's size is
/// checked (SPEC §13.4: an item over 16 KiB is refused, not the request).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowSubmitParams {
    pub window_id: Str<WindowId>,
    pub observations: Vec<Value>,
}

/// One decoded `shadow.submit` item with its encoded size.
#[derive(Clone, Debug, PartialEq)]
pub struct SubmitItem {
    pub observation: Observation,
    /// Bytes of the item's compact JSON encoding.
    pub encoded_len: usize,
    /// SHA-256 of that encoding: "the same encoded content" (SPEC §13.4).
    pub digest: [u8; 32],
}

impl ShadowSubmitParams {
    /// Decodes every item; `invalid_params` when any does not match the schema or the
    /// count is outside 1–256.
    pub fn decode(self) -> Result<(Str<WindowId>, Vec<SubmitItem>), KernelError> {
        use sha2::Digest as _;
        if !(1..=MAX_SUBMIT).contains(&self.observations.len()) {
            return Err(KernelError::InvalidParams(
                "observations must hold 1 to 256 items".into(),
            ));
        }
        let mut items = Vec::with_capacity(self.observations.len());
        for value in self.observations {
            let encoded = serde_json::to_vec(&value).map_err(|_| KernelError::Internal)?;
            let observation = Observation::decode(value).ok_or_else(|| {
                KernelError::InvalidParams("an observation does not match the schema".into())
            })?;
            items.push(SubmitItem {
                observation,
                encoded_len: encoded.len(),
                digest: sha2::Sha256::digest(&encoded).into(),
            });
        }
        Ok((self.window_id, items))
    }
}

// ---------------------------------------------------------------- generated from schema/shadow.json
/// `Capture` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub run_id: Str<IdempotencyKey>,
    pub ordinal: Uint53,
}

impl Bounded for Capture {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `Trust` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub host: TrustHost,
    pub operator_approved_baseline: bool,
    pub members_sandboxed: bool,
}

impl Bounded for Trust {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `Native` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Native {
    pub outcome: NativeOutcome,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cause: Option<Code>,
}

impl Bounded for Native {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `FactSessionBoundData` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactSessionBoundData {
    pub member_id: Str<MemberId>,
    pub agent_ref: AgentRef,
    pub provider: Str<ProviderId>,
    pub generation: Uint53,
}

impl Bounded for FactSessionBoundData {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `FactSessionEpochData` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactSessionEpochData {
    pub member_id: Str<MemberId>,
    pub agent_ref: AgentRef,
    pub epoch: Positive,
}

impl Bounded for FactSessionEpochData {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `FactTurnData` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactTurnData {
    pub member_id: Str<MemberId>,
    pub agent_ref: AgentRef,
    pub event: FactTurnDataEvent,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub event_id: Option<Str<IdempotencyKey>>,
}

impl Bounded for FactTurnData {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `FactArchiveData` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactArchiveData {
    pub member_id: Str<MemberId>,
    pub agent_ref: AgentRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub event_id: Option<Str<IdempotencyKey>>,
}

impl Bounded for FactArchiveData {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `FactOccupancyData` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactOccupancyData {
    pub member_id: Str<MemberId>,
    pub agent_ref: AgentRef,
    pub state: OccupancyState,
    pub reserved: bool,
}

impl Bounded for FactOccupancyData {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `SnapshotPlacement` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPlacement {
    pub member_id: Str<MemberId>,
    pub agent_ref: AgentRef,
    pub provider: Str<ProviderId>,
    pub live: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub occupancy: Option<OccupancyState>,
}

impl Bounded for SnapshotPlacement {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `FactSnapshotData` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactSnapshotData {
    pub placements: Vec<SnapshotPlacement>,
    /// Why this snapshot was captured; a window restarted after a gap begins from one labelled after_gap.
    pub provenance: SnapshotProvenance,
}

impl Bounded for FactSnapshotData {
    fn within_limits(&self) -> bool {
        self.placements.len() <= 512 && self.placements.iter().all(Bounded::within_limits)
    }
}

/// `SendSubmitReplyTo` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendSubmitReplyTo {
    pub native_alias: Uint53,
    pub visible: Check,
    pub cross_thread: bool,
}

impl Bounded for SendSubmitReplyTo {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `SendSubmit` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendSubmit {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub from_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub to_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_count: Option<SendSubmitTargetCount>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub thread_id: Option<Str<ThreadId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reply_to: Option<SendSubmitReplyTo>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub body_bytes: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub summary_bytes: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub checks: Option<NativeChecks>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub label_routing: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sender_binding: Option<EndpointBinding>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient_binding: Option<EndpointBinding>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient_occupancy: Option<OccupancyState>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient_reserved: Option<bool>,
}

impl Bounded for SendSubmit {
    fn within_limits(&self) -> bool {
        self.reply_to.as_ref().is_none_or(|v| v.within_limits())
            && self.checks.as_ref().is_none_or(|v| v.within_limits())
            && self
                .unavailable
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `SendEnqueue` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendEnqueue {
    pub provider: Str<ProviderId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cap: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub queued_ahead: Option<Uint53>,
    pub deadline_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    pub delivery_ref: OpaqueRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for SendEnqueue {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `SendHandoff` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendHandoff {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub delivery_ref: Option<OpaqueRef>,
    /// Present only when Paseo was called.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub paseo_accepted: Option<bool>,
    /// false when the pending ledger write failed before any Paseo call
    pub paseo_attempted: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for SendHandoff {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `SendOutcome` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendOutcome {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub delivery_ref: Option<OpaqueRef>,
    pub ledger_marker: Persisted,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for SendOutcome {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `NativeChecks` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeChecks {
    pub live_sender: Check,
    pub grants: Check,
    pub ancestry: Check,
    pub project: Check,
    pub workspace: Check,
}

impl Bounded for NativeChecks {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `Drain` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Drain {
    pub delivery_ref: OpaqueRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub from_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub to_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider: Option<Str<ProviderId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub running: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reserved: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cap: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub position: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub claimed: Option<bool>,
    /// The native item's state before this drain (SPEC §13.5, bbfb317).
    pub prior_state: DrainPriorState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub block: Option<DrainBlock>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub checks: Option<NativeChecks>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sender_binding: Option<EndpointBinding>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient_binding: Option<EndpointBinding>,
    /// The native item's expiry; the deadline source for the next stage (§13.8).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub deadline_ms: Option<Uint53>,
}

impl Bounded for Drain {
    fn within_limits(&self) -> bool {
        self.checks.as_ref().is_none_or(|v| v.within_limits())
            && self
                .unavailable
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `Expiry` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expiry {
    pub delivery_ref: OpaqueRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    pub deadline_ms: Uint53,
    pub now_ms: Uint53,
    /// What expired the native item (SPEC §13.5, d05dfa5).
    pub trigger: ExpiryTrigger,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub was_handed_off: Option<Check>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for Expiry {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `AgentEvent` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEvent {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub member_id: Option<Str<MemberId>>,
    pub agent_ref: AgentRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider: Option<Str<ProviderId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub event_id: Option<Str<IdempotencyKey>>,
    pub wake_source: AgentEventWakeSource,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub placement_known: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for AgentEvent {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `Spawn` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spawn {
    pub parent_member_id: Str<MemberId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub live_ancestry: Option<Vec<Str<MemberId>>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub grants_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub grants_count: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub depth: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider: Option<Str<ProviderId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub spawned_in_window: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub proposal_ref: Option<OpaqueRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub new_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
    /// Truncated lists are not sent; name the field in unavailable instead (the comparison is then incomplete).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub requested_grants: Option<Vec<GrantWire>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub delegable_grants: Option<Vec<GrantWire>>,
}

impl Bounded for Spawn {
    fn within_limits(&self) -> bool {
        self.live_ancestry.as_ref().is_none_or(|v| v.len() <= 32)
            && self
                .unavailable
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
            && self.requested_grants.as_ref().is_none_or(|v| v.len() <= 32)
            && self.delegable_grants.as_ref().is_none_or(|v| v.len() <= 32)
    }
}

/// `SpawnApproval` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnApproval {
    pub proposal_ref: OpaqueRef,
    pub proposal_digest: Digest,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub new_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for SpawnApproval {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `TerminateTarget` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateTarget {
    pub member_id: Str<MemberId>,
    pub result: TerminateResult,
}

impl Bounded for TerminateTarget {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `Terminate` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terminate {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub actor_member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_member_id: Option<Str<MemberId>>,
    pub scope: TerminateScope,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cascade: Option<Vec<Str<MemberId>>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub results: Option<Vec<TerminateTarget>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub total: Option<Uint53>,
    /// True when cascade or results were cut at 64; total is the full count.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub truncated: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for Terminate {
    fn within_limits(&self) -> bool {
        self.cascade.as_ref().is_none_or(|v| v.len() <= 64)
            && self
                .results
                .as_ref()
                .is_none_or(|v| v.len() <= 64 && v.iter().all(Bounded::within_limits))
            && self
                .unavailable
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `ModelGuide` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelGuide {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub actor_member_id: Option<Str<MemberId>>,
    pub action: ModelGuideAction,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub proposal_ref: Option<OpaqueRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub baseline_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub count: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for ModelGuide {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `Apply` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Apply {
    pub candidate_digest: Digest,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub committed_revision: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub members: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub placements: Option<Uint53>,
    /// The candidate the plugin validated, when it fits in 16 KiB; otherwise the comparison is incomplete (candidate_missing).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub candidate: Option<PolicyWire>,
    pub validation: Check,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for Apply {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `PlacementChange` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementChange {
    pub member_id: Str<MemberId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub old_agent_ref: Option<AgentRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub new_agent_ref: Option<AgentRef>,
    pub result: PlacementChangeResult,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for PlacementChange {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `Projection` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub rows: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub providers: Option<Uint53>,
    /// Per-provider counts of the native status projection, one entry per provider.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_counts: Option<Vec<ProviderCount>>,
    pub source: ProjectionSource,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
    /// Opaque reference to the requested Project, never a path.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_ref: Option<OpaqueRef>,
    /// Opaque reference to the requested Workspace.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub workspace_ref: Option<OpaqueRef>,
    /// Whether the requested Workspace placement matched the recorded facts.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub placement: Option<EndpointBinding>,
}

impl Bounded for Projection {
    fn within_limits(&self) -> bool {
        // At most one entry per provider (SPEC §13.5; the schema cannot say it).
        let counts_ok = self.provider_counts.as_ref().is_none_or(|v| {
            let providers: Vec<&str> = v.iter().map(|c| c.provider.0.as_str()).collect();
            v.len() <= 32 && unique(&providers)
        });
        counts_ok
            && self
                .unavailable
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// One entry of `Projection.provider_counts` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCount {
    pub provider: Str<ProviderId>,
    pub running: Uint53,
    pub queued: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cap: Option<Uint53>,
}

/// `PlacementChanges` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementChanges {
    pub changes: Vec<PlacementChange>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
    pub scope: PlacementChangesScope,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub total: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub truncated: Option<bool>,
}

impl Bounded for PlacementChanges {
    fn within_limits(&self) -> bool {
        (self.changes.len() <= 64 && self.changes.iter().all(Bounded::within_limits))
            && self
                .unavailable
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// A native definition change outside the instrumented operations. Describes only; never implies a policy commit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactDefinitionDriftData {
    pub source: DriftSource,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub definition_digest: Option<Digest>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub members_added: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub members_removed: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub members_changed: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub policy_revision: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provenance: Option<FactProvenance>,
}

impl Bounded for FactDefinitionDriftData {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// A placement ended outside the instrumented operations. Describes only; never implies an authoritative unbind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactPlacementRetiredData {
    pub member_id: Str<MemberId>,
    pub agent_ref: AgentRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cause: Option<RetiredCause>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub policy_revision: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provenance: Option<FactProvenance>,
}

impl Bounded for FactPlacementRetiredData {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `DrainOutcome` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainOutcome {
    pub delivery_ref: OpaqueRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub outbox_state: Option<OutboxState>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub persisted: Option<Persisted>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for DrainOutcome {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `ExpiryOutcome` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpiryOutcome {
    pub delivery_ref: OpaqueRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub terminal_state: Option<TerminalState>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub persisted: Option<Persisted>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable: Option<Vec<Code>>,
}

impl Bounded for ExpiryOutcome {
    fn within_limits(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_none_or(|v| !v.is_empty() && v.len() <= 32 && unique(v))
    }
}

/// `CaptureSummary` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSummary {
    pub run_id: Str<IdempotencyKey>,
    pub count: Uint53,
    pub min_ordinal: Uint53,
    pub max_ordinal: Uint53,
    pub ordinal_gaps: Uint53,
    pub ordinal_duplicates: Uint53,
}

impl Bounded for CaptureSummary {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `WindowRecord` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowRecord {
    pub window_id: Str<WindowId>,
    pub opened_at: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub closed_at: Option<Uint53>,
    pub policy_revision: Uint53,
    pub control_revision: Uint53,
    pub mode_revision: Uint53,
    pub trust: Trust,
    pub comparator_version: ComparatorVersion,
    pub baseline_trusted: bool,
    pub control_rollback: bool,
    pub observer: Str<ObserverId>,
    pub state: WindowState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub discarded_at: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub observed_from: Option<Uint53>,
    /// The Project and Workspace the window protects, when opened with one.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<WindowScope>,
    pub open_operation_id: Str<IdempotencyKey>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub close_operation_id: Option<Str<IdempotencyKey>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub discard_operation_id: Option<Str<IdempotencyKey>>,
    /// Kernel-computed from recorded rows only (cross-check against observer-declared gaps): per capture run, the observation count, lowest and highest ordinal, and the number of ordinal gaps seen. At most 16 runs, most recent first; captures_truncated when more.
    pub captures: Vec<CaptureSummary>,
    pub captures_truncated: bool,
    /// How the window's opening was authorized (SPEC §12.4, §14.12; Lead ruling
    /// #1647 R4): 0.3 sessions only, and only when the open operation recorded it.
    /// `grant_id` is never on the wire.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_method: Option<Str<swarm_kernel_core::authority::AuthMethod>>,
}

impl Bounded for WindowRecord {
    fn within_limits(&self) -> bool {
        self.captures.len() <= 16 && self.captures.iter().all(Bounded::within_limits)
    }
}

/// `WindowScope` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowScope {
    pub project_ref: OpaqueRef,
    pub workspace_ref: OpaqueRef,
}

/// `ShadowWindowOpenParams` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowOpenParams {
    pub swarm_id: Str<SwarmId>,
    pub observer: Str<ObserverId>,
    pub operation_id: Str<OperationId>,
    pub policy_revision: Uint53,
    pub control_revision: Uint53,
    pub mode_revision: Uint53,
    pub trust: Trust,
    /// The Project and Workspace placement the window protects (operator-supplied).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<WindowScope>,
    /// Optional; at most 600,000 ms before the open (runtime check). Observations captured from this instant are accepted.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub observed_from: Option<Uint53>,
}

impl Bounded for ShadowWindowOpenParams {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowWindowOpenResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowOpenResult {
    pub window_id: Str<WindowId>,
    pub opened_at: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub closed_window_id: Option<Str<WindowId>>,
}

impl Bounded for ShadowWindowOpenResult {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowWindowCloseParams` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowCloseParams {
    pub window_id: Str<WindowId>,
    pub operation_id: Str<OperationId>,
    pub reason: Reason,
}

impl Bounded for ShadowWindowCloseParams {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowWindowCloseResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowCloseResult {
    pub closed_at: Uint53,
}

impl Bounded for ShadowWindowCloseResult {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowWindowDiscardParams` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowDiscardParams {
    pub window_id: Str<WindowId>,
    pub operation_id: Str<OperationId>,
}

impl Bounded for ShadowWindowDiscardParams {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowWindowDiscardResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowDiscardResult {
    pub observations: Uint53,
    pub gaps: Uint53,
}

impl Bounded for ShadowWindowDiscardResult {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowGapParams` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowGapParams {
    pub window_id: Str<WindowId>,
    pub gap_id: Str<IdempotencyKey>,
    pub reason: GapReason,
    pub count: Uint53,
    pub from: Uint53,
    pub to: Uint53,
}

impl Bounded for ShadowGapParams {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowGapResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowGapResult {
    pub status: GapStatus,
}

impl Bounded for ShadowGapResult {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowReportParams` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowReportParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub window_id: Option<Str<WindowId>>,
}

impl Bounded for ShadowReportParams {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ReportCounts` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportCounts {
    #[serde(rename = "match")]
    pub r#match: Uint53,
    pub expected_difference: Uint53,
    pub mismatch: Uint53,
    pub incomplete: Uint53,
    pub recorded_only: Uint53,
    pub missing: Uint53,
    pub late: Uint53,
    pub expired: Uint53,
    pub dropped: Uint53,
    pub by_code: BTreeMap<Code, Uint53>,
    pub no_evidence: bool,
    pub codes_truncated: bool,
}

impl Bounded for ReportCounts {
    fn within_limits(&self) -> bool {
        self.by_code.len() <= 256
    }
}

/// `ReportRow` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRow {
    pub operation: Operation,
    pub stage: StageName,
    pub counts: ReportCounts,
}

impl Bounded for ReportRow {
    fn within_limits(&self) -> bool {
        self.counts.within_limits()
    }
}

/// `ReportGap` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportGap {
    pub source: GapSource,
    pub reason: ShortReason,
    pub count: Uint53,
    pub from: Uint53,
    pub to: Uint53,
}

impl Bounded for ReportGap {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowReportResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowReportResult {
    pub window: WindowRecord,
    pub rows: Vec<ReportRow>,
    pub gaps: Vec<ReportGap>,
    pub gaps_truncated: bool,
}

impl Bounded for ShadowReportResult {
    fn within_limits(&self) -> bool {
        (self.rows.len() <= 102 && self.rows.iter().all(Bounded::within_limits))
            && (self.gaps.len() <= 256 && self.gaps.iter().all(Bounded::within_limits))
    }
}

/// `ShadowStagesParams` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowStagesParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub window_id: Option<Str<WindowId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub operation: Option<Operation>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub stage: Option<StageName>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub classification: Option<ClassificationKind>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub attempt_id: Option<Str<IdempotencyKey>>,
    /// Rows whose classification code, or one of whose missing inputs, equals this.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub code: Option<Code>,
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
    pub limit: Option<u32>,
}

impl Bounded for ShadowStagesParams {
    fn within_limits(&self) -> bool {
        self.limit.as_ref().is_none_or(|v| (1..=200).contains(v))
    }
}

/// `KernelDecision` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelDecision {
    pub outcome: KernelOutcome,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cause: Option<Code>,
}

impl Bounded for KernelDecision {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `StageRecord` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRecord {
    pub window_id: Str<WindowId>,
    pub observation_id: Str<IdempotencyKey>,
    pub attempt_id: Str<IdempotencyKey>,
    pub operation: Operation,
    pub stage: StageName,
    pub observed_at: Uint53,
    pub recorded_at: Uint53,
    pub policy_revision: Uint53,
    pub native: Native,
    pub kernel: KernelDecision,
    pub classification: Classification,
    pub comparator_version: ComparatorVersion,
    pub fact_high_water: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub simulated_seq: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native_alias: Option<Uint53>,
    pub capture: Capture,
    pub observer: Str<ObserverId>,
}

impl Bounded for StageRecord {
    fn within_limits(&self) -> bool {
        self.kernel.within_limits()
    }
}

/// `ShadowStagesResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowStagesResult {
    pub stages: Vec<StageRecord>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
}

impl Bounded for ShadowStagesResult {
    fn within_limits(&self) -> bool {
        self.stages.len() <= 200 && self.stages.iter().all(Bounded::within_limits)
    }
}

/// `ShadowWindowsParams` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowsParams {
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
    pub limit: Option<u32>,
}

impl Bounded for ShadowWindowsParams {
    fn within_limits(&self) -> bool {
        self.limit.as_ref().is_none_or(|v| (1..=200).contains(v))
    }
}

/// `ShadowWindowsResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWindowsResult {
    /// Newest first.
    pub windows: Vec<WindowRecord>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
}

impl Bounded for ShadowWindowsResult {
    fn within_limits(&self) -> bool {
        self.windows.len() <= 200 && self.windows.iter().all(Bounded::within_limits)
    }
}

/// `SubmitItemResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitItemResult {
    pub observation_id: Str<IdempotencyKey>,
    pub status: SubmitStatus,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<ResultReason>,
}

impl Bounded for SubmitItemResult {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `ShadowSubmitResult` (schema/shadow.json).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowSubmitResult {
    pub results: Vec<SubmitItemResult>,
}

impl Bounded for ShadowSubmitResult {
    fn within_limits(&self) -> bool {
        !self.results.is_empty()
            && self.results.len() <= 256
            && self.results.iter().all(Bounded::within_limits)
    }
}

/// `TrustHost` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustHost {
    Isolated,
    Sandboxed,
    Mixed,
    Unknown,
}

/// `FactTurnDataEvent` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactTurnDataEvent {
    Started,
    Finished,
    Failed,
}

/// `SnapshotProvenance` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotProvenance {
    WindowOpen,
    AfterGap,
    CaptureRestart,
}

/// `SendSubmitTargetCount` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendSubmitTargetCount {
    None,
    One,
    Many,
}

/// `Persisted` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Persisted {
    Written,
    Failed,
    NotApplicable,
}

/// `ExpiryTrigger` (schema/shadow.json): an `authorization` expiry is
/// `recorded_only`, paired at its drain stage instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryTrigger {
    Deadline,
    Authorization,
}

/// `DrainPriorState` (schema/shadow.json): `sending` already holds a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainPriorState {
    Queued,
    Sending,
}

/// `DrainBlock` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainBlock {
    None,
    Cap,
    RecipientBusy,
    Fifo,
    Authorization,
    PlacementMissing,
    Unknown,
}

/// `AgentEventWakeSource` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentEventWakeSource {
    Timer,
    Enqueue,
    Read,
    Open,
    Turn,
    Archive,
    None,
}

/// `TerminateScope` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminateScope {
    One,
    Remove,
    StopAll,
}

/// `TerminateResult` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminateResult {
    Archived,
    AlreadyGone,
    Failed,
    Skipped,
}

/// `ModelGuideAction` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelGuideAction {
    Read,
    Propose,
    Review,
    List,
}

/// `PlacementChangeResult` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementChangeResult {
    Changed,
    Unchanged,
    Partial,
    Refused,
}

/// `ProjectionSource` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionSource {
    Available,
    Unavailable,
    Partial,
}

/// `PlacementChangesScope` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementChangesScope {
    Member,
    Workspace,
}

/// `DriftSource` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftSource {
    Load,
    GitImport,
    Promotion,
    Migration,
    Destroy,
    Other,
}

/// `FactProvenance` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactProvenance {
    Observed,
    AfterGap,
    CaptureRestart,
}

/// `RetiredCause` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetiredCause {
    ArchivedNatively,
    Deleted,
    WorkspaceRemoved,
    Destroyed,
    Other,
}

/// `OutboxState` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    Queued,
    Sending,
    Delivered,
    Expired,
    Uncertain,
}

/// `TerminalState` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalState {
    Expired,
    Delivered,
    Failed,
    Uncertain,
}

/// `WindowState` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowState {
    Open,
    Closed,
    Discarded,
}

/// `GapReason` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    QueueOverflow,
    Restart,
    Unreachable,
    MappingMissing,
    BaselineMissing,
    Other,
}

/// `GapStatus` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapStatus {
    Recorded,
    Duplicate,
}

/// `GapSource` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapSource {
    Observer,
    Kernel,
}

/// `ClassificationKind` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationKind {
    Match,
    ExpectedDifference,
    Mismatch,
    Incomplete,
    RecordedOnly,
}

/// `SubmitStatus` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmitStatus {
    Recorded,
    Duplicate,
    Dropped,
    Refused,
}

/// `Check` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Passed,
    Failed,
    Unchecked,
    Unavailable,
    NotApplicable,
}

/// `EndpointBinding` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointBinding {
    Matched,
    Missing,
    Foreign,
    Mismatch,
    Unchecked,
}

/// `NativeOutcome` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeOutcome {
    Allow,
    Deny,
    Queued,
    Expired,
    Uncertain,
    HandedOff,
    Error,
}

/// `KernelOutcome` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelOutcome {
    Allow,
    Deny,
    Queued,
    Expired,
    Uncertain,
    HandedOff,
    Error,
    Unavailable,
}

/// `ResultReason` (schema/shadow.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultReason {
    UnknownRevision,
    AttemptClosed,
    StageNotAllowed,
    ObservationConflict,
    TooLarge,
    WindowClosed,
    ObservedAtOutOfRange,
    RateLimit,
    StoreFull,
    QueueShare,
}

/// `Operation` (SPEC §13.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    DirectSend,
    CappedSend,
    Drain,
    Expiry,
    AgentOpen,
    AgentTurn,
    AgentArchive,
    Spawn,
    SpawnApproval,
    Terminate,
    ModelGuide,
    Apply,
    Reset,
    Reconnect,
    Restore,
    Feed,
    Status,
}

impl Operation {
    pub const ALL: [Operation; 17] = [
        Operation::DirectSend,
        Operation::CappedSend,
        Operation::Drain,
        Operation::Expiry,
        Operation::AgentOpen,
        Operation::AgentTurn,
        Operation::AgentArchive,
        Operation::Spawn,
        Operation::SpawnApproval,
        Operation::Terminate,
        Operation::ModelGuide,
        Operation::Apply,
        Operation::Reset,
        Operation::Reconnect,
        Operation::Restore,
        Operation::Feed,
        Operation::Status,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Operation::DirectSend => "direct_send",
            Operation::CappedSend => "capped_send",
            Operation::Drain => "drain",
            Operation::Expiry => "expiry",
            Operation::AgentOpen => "agent_open",
            Operation::AgentTurn => "agent_turn",
            Operation::AgentArchive => "agent_archive",
            Operation::Spawn => "spawn",
            Operation::SpawnApproval => "spawn_approval",
            Operation::Terminate => "terminate",
            Operation::ModelGuide => "model_guide",
            Operation::Apply => "apply",
            Operation::Reset => "reset",
            Operation::Reconnect => "reconnect",
            Operation::Restore => "restore",
            Operation::Feed => "feed",
            Operation::Status => "status",
        }
    }
}

/// `StageName` (SPEC §13.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageName {
    Submit,
    Enqueue,
    Drain,
    Handoff,
    Expiry,
    Outcome,
}

impl StageName {
    pub const ALL: [StageName; 6] = [
        StageName::Submit,
        StageName::Enqueue,
        StageName::Drain,
        StageName::Handoff,
        StageName::Expiry,
        StageName::Outcome,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            StageName::Submit => "submit",
            StageName::Enqueue => "enqueue",
            StageName::Drain => "drain",
            StageName::Handoff => "handoff",
            StageName::Expiry => "expiry",
            StageName::Outcome => "outcome",
        }
    }
}
