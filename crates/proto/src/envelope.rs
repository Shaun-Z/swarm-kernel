//! The frame payload envelope (SPEC §4, `schema/envelope.json`, `schema/error.json`).
//!
//! Decoding order: the strict pre-pass, then classification by the exact member set,
//! then (by the caller, per method) typed `params` parsing. Envelope violations are
//! `protocol_error`; `params` that do not match the method schema are
//! `invalid_params`.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use swarm_kernel_core::error::{ErrorCode, KernelError, Reason};
use swarm_kernel_core::ids::MAX_SAFE_INTEGER;
use swarm_kernel_core::lineage::SpawnReason;

use crate::authority;
use crate::availability;
use crate::credential;
use crate::handback;
use crate::handshake::{ClientRole, Version};
use crate::inbox;
use crate::lifecycle;
use crate::shadow;
use crate::strict::{self, StrictError};
use crate::text::{ErrorMessage, present};
use crate::wire::{self, Limits};

pub type Object = Map<String, Value>;

/// The 0.1 methods, the 0.2 shadow methods (SPEC §13) and the 0.3 authority
/// methods implemented so far (SPEC §14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    Hello,
    Auth,
    PolicyCommit,
    PolicyGet,
    SwarmRegister,
    SwarmCreate,
    SessionBind,
    MessageSend,
    MessageGet,
    MessageList,
    DriverLease,
    DriverReport,
    DriverReconcile,
    DriverOccupancy,
    DriverAvailability,
    DeliveryResolve,
    ShadowWindowOpen,
    ShadowWindowClose,
    ShadowWindowDiscard,
    ShadowSubmit,
    ShadowGap,
    ShadowReport,
    ShadowWindows,
    ShadowStages,
    SwarmModeGet,
    SwarmList,
    OperationLookup,
    DriverAttach,
    MemberSpawn,
    MemberApprove,
    MemberReject,
    MemberTerminate,
    LineageGet,
    MemberProposals,
    DriverIntents,
    DriverIntentReport,
    IntentResolve,
    IntentList,
    MemberReset,
    MemberRelease,
    PlacementChange,
    SwarmModeBegin,
    SwarmModeSettle,
    SwarmModeCommit,
    SwarmModeAbort,
    SwarmHandbackGet,
    SwarmHandbackConsume,
    CapabilityCheck,
    SwarmStatus,
    SwarmModeManifest,
    DriverDetach,
    SessionEnd,
    SessionOpen,
    SessionCredentialIssue,
    SessionCredentialRevoke,
    SessionInfo,
    MessageAck,
    MessageInbox,
}

impl Method {
    pub const ALL: [Method; 58] = [
        Method::Hello,
        Method::Auth,
        Method::PolicyCommit,
        Method::PolicyGet,
        Method::SwarmRegister,
        Method::SwarmCreate,
        Method::SessionBind,
        Method::MessageSend,
        Method::MessageGet,
        Method::MessageList,
        Method::DriverLease,
        Method::DriverReport,
        Method::DriverReconcile,
        Method::DriverOccupancy,
        Method::DriverAvailability,
        Method::DeliveryResolve,
        Method::ShadowWindowOpen,
        Method::ShadowWindowClose,
        Method::ShadowWindowDiscard,
        Method::ShadowSubmit,
        Method::ShadowGap,
        Method::ShadowReport,
        Method::ShadowWindows,
        Method::ShadowStages,
        Method::SwarmModeGet,
        Method::SwarmList,
        Method::OperationLookup,
        Method::DriverAttach,
        Method::MemberSpawn,
        Method::MemberApprove,
        Method::MemberReject,
        Method::MemberTerminate,
        Method::LineageGet,
        Method::MemberProposals,
        Method::DriverIntents,
        Method::DriverIntentReport,
        Method::IntentResolve,
        Method::IntentList,
        Method::MemberReset,
        Method::MemberRelease,
        Method::PlacementChange,
        Method::SwarmModeBegin,
        Method::SwarmModeSettle,
        Method::SwarmModeCommit,
        Method::SwarmModeAbort,
        Method::SwarmHandbackGet,
        Method::SwarmHandbackConsume,
        Method::CapabilityCheck,
        Method::SwarmStatus,
        Method::SwarmModeManifest,
        Method::DriverDetach,
        Method::SessionEnd,
        Method::SessionOpen,
        Method::SessionCredentialIssue,
        Method::SessionCredentialRevoke,
        Method::SessionInfo,
        Method::MessageAck,
        Method::MessageInbox,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Hello => "hello",
            Method::Auth => "auth",
            Method::PolicyCommit => "policy.commit",
            Method::PolicyGet => "policy.get",
            Method::SwarmRegister => "swarm.register",
            Method::SwarmCreate => "swarm.create",
            Method::SessionBind => "session.bind",
            Method::MessageSend => "message.send",
            Method::MessageGet => "message.get",
            Method::MessageList => "message.list",
            Method::DriverLease => "driver.lease",
            Method::DriverReport => "driver.report",
            Method::DriverReconcile => "driver.reconcile",
            Method::DriverOccupancy => "driver.occupancy",
            Method::DriverAvailability => "driver.availability",
            Method::DeliveryResolve => "delivery.resolve",
            Method::ShadowWindowOpen => "shadow.window.open",
            Method::ShadowWindowClose => "shadow.window.close",
            Method::ShadowWindowDiscard => "shadow.window.discard",
            Method::ShadowSubmit => "shadow.submit",
            Method::ShadowGap => "shadow.gap",
            Method::ShadowReport => "shadow.report",
            Method::ShadowWindows => "shadow.windows",
            Method::ShadowStages => "shadow.stages",
            Method::SwarmModeGet => "swarm.mode.get",
            Method::SwarmList => "swarm.list",
            Method::OperationLookup => "operation.lookup",
            Method::DriverAttach => "driver.attach",
            Method::MemberSpawn => "member.spawn",
            Method::MemberApprove => "member.approve",
            Method::MemberReject => "member.reject",
            Method::MemberTerminate => "member.terminate",
            Method::LineageGet => "lineage.get",
            Method::MemberProposals => "member.proposals",
            Method::DriverIntents => "driver.intents",
            Method::DriverIntentReport => "driver.intent_report",
            Method::IntentResolve => "intent.resolve",
            Method::IntentList => "intent.list",
            Method::MemberReset => "member.reset",
            Method::MemberRelease => "member.release",
            Method::DriverDetach => "driver.detach",
            Method::SessionEnd => "session.end",
            Method::SessionOpen => "session.open",
            Method::SessionCredentialIssue => "session.credential.issue",
            Method::SessionCredentialRevoke => "session.credential.revoke",
            Method::SessionInfo => "session.info",
            Method::MessageAck => "message.ack",
            Method::MessageInbox => "message.inbox",
            Method::PlacementChange => "placement.change",
            Method::SwarmModeBegin => "swarm.mode.begin",
            Method::SwarmModeSettle => "swarm.mode.settle",
            Method::SwarmModeCommit => "swarm.mode.commit",
            Method::SwarmModeAbort => "swarm.mode.abort",
            Method::SwarmHandbackGet => "swarm.handback.get",
            Method::SwarmHandbackConsume => "swarm.handback.consume",
            Method::CapabilityCheck => "capability.check",
            Method::SwarmModeManifest => "swarm.mode.manifest",
            Method::SwarmStatus => "swarm.status",
        }
    }

    /// The first protocol version that defines the method. In a session negotiated
    /// at an earlier version it is an unknown method (SPEC §13.1).
    pub const fn since(self) -> Version {
        match self {
            Method::ShadowWindowOpen
            | Method::ShadowWindowClose
            | Method::ShadowWindowDiscard
            | Method::ShadowSubmit
            | Method::ShadowGap
            | Method::ShadowReport
            | Method::ShadowWindows
            | Method::ShadowStages => Version::V0_2,
            Method::SwarmModeGet
            | Method::SwarmList
            | Method::OperationLookup
            | Method::DriverAttach
            | Method::MemberSpawn
            | Method::MemberApprove
            | Method::MemberReject
            | Method::MemberTerminate
            | Method::LineageGet
            | Method::MemberProposals
            | Method::DriverIntents
            | Method::DriverIntentReport
            | Method::IntentResolve
            | Method::IntentList
            | Method::MemberReset
            | Method::PlacementChange
            | Method::SwarmModeBegin
            | Method::SwarmModeSettle
            | Method::SwarmModeCommit
            | Method::SwarmModeAbort
            | Method::SwarmHandbackGet
            | Method::SwarmHandbackConsume
            | Method::CapabilityCheck
            | Method::SwarmStatus
            | Method::SwarmModeManifest
            | Method::DriverAvailability
            | Method::MemberRelease
            // 0.4 methods (SPEC §15.4), served in 0.3 sessions until H1-7 negotiates
            // 0.4 (Lead #119 Q1).
            | Method::DriverDetach
            | Method::SessionEnd
            | Method::SessionOpen
            | Method::SwarmCreate
            // SPEC §15.3 and §15.9, served in 0.3 sessions until H1-7 (Lead #330 Q1).
            | Method::SessionCredentialIssue
            | Method::SessionCredentialRevoke
            | Method::SessionInfo
            | Method::MessageAck
            | Method::MessageInbox => Version::V0_3,
            _ => Version::V0_1,
        }
    }

    /// Whether the method is answered from the shadow share of the request queue
    /// (SPEC §13.7): the observer methods.
    pub const fn is_shadow_submission(self) -> bool {
        matches!(self, Method::ShadowSubmit | Method::ShadowGap)
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == text)
    }

    /// Principals allowed to call the method after authentication (SPEC §7).
    /// `hello` and `auth` belong to the handshake and are never callable afterwards.
    pub fn allowed(self, role: ClientRole) -> bool {
        match self {
            Method::Hello | Method::Auth => false,
            Method::PolicyCommit
            | Method::PolicyGet
            | Method::SwarmRegister
            | Method::SwarmCreate
            | Method::DeliveryResolve => role == ClientRole::Operator,
            // A session's own calls: `message.json`, `credential.json` `x-methods`
            // (SPEC §15.3). Everything else is `forbidden` for it.
            Method::MessageSend | Method::CapabilityCheck => {
                matches!(role, ClientRole::Driver | ClientRole::Session)
            }
            Method::SessionInfo | Method::MessageAck | Method::MessageInbox => {
                role == ClientRole::Session
            }
            Method::SessionBind
            | Method::DriverLease
            | Method::DriverReport
            | Method::DriverReconcile
            | Method::DriverOccupancy => role == ClientRole::Driver,
            Method::MessageGet | Method::MessageList => {
                matches!(
                    role,
                    ClientRole::Operator | ClientRole::Driver | ClientRole::Session
                )
            }
            Method::ShadowWindowOpen
            | Method::ShadowWindowClose
            | Method::ShadowWindowDiscard
            | Method::ShadowReport
            | Method::ShadowWindows
            | Method::ShadowStages => role == ClientRole::Operator,
            // An observer may call only these (SPEC §13.2).
            Method::ShadowSubmit | Method::ShadowGap => role == ClientRole::Observer,
            // SPEC §14.2, `authority.json` `x-methods`; observers get none (§14.12).
            Method::SwarmModeGet | Method::OperationLookup => {
                matches!(role, ClientRole::Operator | ClientRole::Driver)
            }
            Method::SwarmList => role == ClientRole::Operator,
            Method::DriverAttach => role == ClientRole::Driver,
            // SPEC §14.15, `availability.json` `x-methods`.
            Method::DriverAvailability => role == ClientRole::Driver,
            Method::MemberRelease => role == ClientRole::Operator,
            // SPEC §15.4, `driver.json` and `session.json` `x-methods`.
            Method::DriverDetach => role == ClientRole::Driver,
            Method::SessionEnd => matches!(role, ClientRole::Operator | ClientRole::Driver),
            Method::SessionOpen => role == ClientRole::Operator,
            // SPEC §15.3, `credential.json` `x-methods`.
            Method::SessionCredentialIssue | Method::SessionCredentialRevoke => {
                matches!(role, ClientRole::Operator | ClientRole::Driver)
            }
            // SPEC §14.6–§14.7, `lifecycle.json` `x-methods`.
            Method::MemberSpawn | Method::DriverIntents | Method::DriverIntentReport => {
                role == ClientRole::Driver
            }
            Method::MemberApprove
            | Method::MemberReject
            | Method::IntentResolve
            | Method::MemberReset
            | Method::PlacementChange => role == ClientRole::Operator,
            // SPEC §14.9, `authority.json` `x-methods`.
            Method::SwarmModeBegin
            | Method::SwarmModeSettle
            | Method::SwarmModeCommit
            | Method::SwarmModeAbort
            | Method::SwarmHandbackGet
            | Method::SwarmHandbackConsume
            | Method::SwarmModeManifest => role == ClientRole::Operator,
            // SPEC §14.11, `authority.json` `x-methods`.
            Method::SwarmStatus => matches!(role, ClientRole::Operator | ClientRole::Driver),
            Method::MemberTerminate
            | Method::LineageGet
            | Method::MemberProposals
            | Method::IntentList => matches!(role, ClientRole::Operator | ClientRole::Driver),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventName {
    DeliveryAvailable,
    MessageState,
    /// 0.3: `driver.intents` has work (SPEC §14.7).
    LifecycleAvailable,
    /// 0.4: `message.inbox` may have more (SPEC §15.9).
    InboxAvailable,
}

impl EventName {
    pub const fn as_str(self) -> &'static str {
        match self {
            EventName::DeliveryAvailable => "delivery.available",
            EventName::MessageState => "message.state",
            EventName::LifecycleAvailable => "lifecycle.available",
            EventName::InboxAvailable => "inbox.available",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [
            EventName::DeliveryAvailable,
            EventName::MessageState,
            EventName::LifecycleAvailable,
            EventName::InboxAvailable,
        ]
        .into_iter()
        .find(|e| e.as_str() == text)
    }
}

/// Error code on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeWire(pub ErrorCode);

impl Serialize for CodeWire {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for CodeWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        ErrorCode::parse(&text)
            .map(CodeWire)
            .ok_or_else(|| serde::de::Error::custom("unknown error code"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorWire {
    pub code: CodeWire,
    pub message: ErrorMessage,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub data: Option<Object>,
}

impl ErrorWire {
    /// The wire form of a kernel error in a 0.1/0.2 session. `message` is the error's
    /// `Display`, which never contains secrets or message content.
    pub fn from_error(error: &KernelError) -> Self {
        Self::from_error_at(error, Version::V0_2)
    }

    /// The wire form of a kernel error in a session negotiated at `version`: a 0.3
    /// refusal carries `data: {"reason"}`; lower sessions never receive `data` on
    /// `forbidden`, `conflict` or `invalid_params` (SPEC §14.1).
    pub fn from_error_at(error: &KernelError, version: Version) -> Self {
        let data = match error {
            KernelError::Refused(reason) if version >= Version::V0_3 => {
                let mut data = Object::new();
                data.insert("reason".into(), Value::from(reason.as_str()));
                Some(data)
            }
            KernelError::SpawnRefused {
                reasons,
                next_available_at,
            } if version >= Version::V0_3 => {
                let mut data = Object::new();
                data.insert("reason".into(), Value::from(Reason::SpawnRefused.as_str()));
                data.insert(
                    "reasons".into(),
                    reasons.iter().map(|r| Value::from(r.as_str())).collect(),
                );
                if let Some(at) = next_available_at {
                    data.insert(
                        "next_available_at_ms".into(),
                        Value::from(at.0.min(MAX_SAFE_INTEGER)),
                    );
                }
                Some(data)
            }
            KernelError::SwarmExists { swarm } if version >= Version::V0_3 => {
                let mut data = Object::new();
                data.insert("reason".into(), Value::from(Reason::SwarmExists.as_str()));
                data.insert("swarm_id".into(), Value::from(swarm.to_string()));
                Some(data)
            }
            KernelError::UnsupportedVersion { supported } => {
                let mut data = Object::new();
                data.insert("supported".into(), Value::from(supported.clone()));
                Some(data)
            }
            KernelError::Busy { retry_after_ms } => {
                let mut data = Object::new();
                data.insert(
                    "retry_after_ms".into(),
                    Value::from((*retry_after_ms).min(MAX_SAFE_INTEGER)),
                );
                Some(data)
            }
            _ => None,
        };
        let text: String = error
            .to_string()
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect();
        let message = ErrorMessage::new(text).unwrap_or_else(|_| fallback_message(error.code()));
        Self {
            code: CodeWire(error.code()),
            message,
            data,
        }
    }

    /// `data` is present exactly for `unsupported_version` and `busy`, with their shapes
    /// (the root of `error.json`, sessions below 0.3).
    pub fn data_valid(&self) -> bool {
        self.data_valid_at(Version::V0_2)
    }

    /// [`Self::data_valid`] for a session negotiated at `version`: from 0.3,
    /// `forbidden`, `conflict` and `invalid_params` may also carry `{"reason"}` from
    /// their closed enum, and `spawn_refused` its reasons
    /// (`error.json#/$defs/error_v0_3`).
    pub fn data_valid_at(&self, version: Version) -> bool {
        let data = self.data.as_ref();
        let reasoned = matches!(
            self.code.0,
            ErrorCode::Forbidden | ErrorCode::Conflict | ErrorCode::InvalidParams
        );
        if version >= Version::V0_3 && reasoned {
            return data.is_none_or(|d| {
                d.get("reason")
                    .and_then(Value::as_str)
                    .and_then(Reason::parse)
                    .is_some_and(|r| {
                        r.code() == self.code.0
                            && match r {
                                Reason::SpawnRefused => spawn_refused_valid(d),
                                // SPEC §15.5: the existing Swarm in `data.swarm_id`.
                                Reason::SwarmExists => {
                                    d.len() == 2
                                        && d.get("swarm_id").and_then(Value::as_str).is_some_and(
                                            |id| {
                                                id.parse::<swarm_kernel_core::ids::SwarmId>()
                                                    .is_ok()
                                            },
                                        )
                                }
                                _ => d.len() == 1,
                            }
                    })
            });
        }
        match self.code.0 {
            ErrorCode::UnsupportedVersion => data.is_some_and(|d| {
                d.len() == 1
                    && d.get("supported")
                        .and_then(Value::as_array)
                        .is_some_and(|list| {
                            (1..=16).contains(&list.len())
                                && list.iter().all(|v| {
                                    v.as_str().is_some_and(|s| {
                                        s.parse::<crate::handshake::Version>().is_ok()
                                    })
                                })
                        })
            }),
            ErrorCode::Busy => data.is_some_and(|d| {
                d.len() == 1
                    && (d
                        .get("retry_after_ms")
                        .and_then(Value::as_u64)
                        .is_some_and(|v| v <= MAX_SAFE_INTEGER)
                        // SPEC §15.11: `credential_limit` is the one `busy` with a
                        // reason, and it has no `retry_after_ms`.
                        || (version >= Version::V0_3
                            && d.get("reason").and_then(Value::as_str)
                                == Some(Reason::CredentialLimit.as_str())))
            }),
            _ => data.is_none(),
        }
    }
}

/// `data` of `spawn_refused` (`error.json#/$defs/forbidden_data`): 1 to 5 reasons in
/// the order of [`SpawnReason::ALL`], and `next_available_at_ms` only with `rate`.
fn spawn_refused_valid(data: &Object) -> bool {
    let Some(reasons) = data.get("reasons").and_then(Value::as_array) else {
        return false;
    };
    let parsed: Option<Vec<SpawnReason>> = reasons
        .iter()
        .map(|r| r.as_str().and_then(SpawnReason::parse))
        .collect();
    let Some(parsed) = parsed.filter(|r| !r.is_empty()) else {
        return false;
    };
    let next_valid = match data.get("next_available_at_ms") {
        None => data.len() == 2,
        Some(at) => {
            data.len() == 3
                && parsed.contains(&SpawnReason::Rate)
                && at.as_u64().is_some_and(|at| at <= MAX_SAFE_INTEGER)
        }
    };
    next_valid && parsed.is_sorted_by(|a, b| a < b)
}

fn fallback_message(code: ErrorCode) -> ErrorMessage {
    ErrorMessage::for_code(code)
}

/// A decoded frame payload.
#[derive(Clone, Debug, PartialEq)]
pub enum Envelope {
    Request {
        id: u64,
        method: Method,
        params: Object,
    },
    Response {
        id: u64,
        result: Object,
    },
    Error {
        id: u64,
        error: ErrorWire,
    },
    Event {
        event: EventName,
        params: Object,
    },
}

fn protocol(reason: &'static str) -> KernelError {
    KernelError::Protocol(reason)
}

fn strict_reason(error: StrictError) -> &'static str {
    match error {
        StrictError::Syntax => "invalid JSON or UTF-8",
        StrictError::NotObject => "top level is not an object",
        StrictError::DuplicateKey => "duplicate object key",
        StrictError::TooDeep => "nesting deeper than 32 levels",
        StrictError::IntegerRange => "integer outside the exact range",
    }
}

fn request_id(value: Option<&Value>) -> Result<u64, KernelError> {
    value
        .and_then(Value::as_u64)
        .filter(|id| *id <= MAX_SAFE_INTEGER)
        .ok_or(protocol("id must be an integer in 0..2^53-1"))
}

fn object(value: Option<Value>, what: &'static str) -> Result<Object, KernelError> {
    match value {
        Some(Value::Object(map)) => Ok(map),
        _ => Err(protocol(what)),
    }
}

/// A payload that is not a valid envelope. `id` is the request `id` to answer with
/// `protocol_error` before closing; `None` means close without a response (SPEC §3
/// rule 6): the frame broke the strict JSON rules or carries no valid `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeError {
    pub id: Option<u64>,
    pub error: KernelError,
}

impl DecodeError {
    pub fn code(&self) -> ErrorCode {
        self.error.code()
    }
}

/// Decodes one frame payload into an envelope, with the error rules of 0.1/0.2.
pub fn decode(payload: &[u8]) -> Result<Envelope, DecodeError> {
    decode_at(payload, Version::V0_2)
}

/// Decodes one frame payload of a session negotiated at `version` (error `data`
/// rules differ from 0.3, SPEC §14.1).
pub fn decode_at(payload: &[u8], version: Version) -> Result<Envelope, DecodeError> {
    let no_id = |error| DecodeError { id: None, error };
    strict::check(payload).map_err(|e| no_id(protocol(strict_reason(e))))?;
    let mut map: Object =
        serde_json::from_slice(payload).map_err(|_| no_id(protocol("invalid JSON or UTF-8")))?;
    let id = request_id(map.get("id")).ok();
    classify(&mut map, version).map_err(|error| DecodeError { id, error })
}

fn classify(map: &mut Object, version: Version) -> Result<Envelope, KernelError> {
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    match keys.as_slice() {
        ["id", "method", "params"] => {
            let id = request_id(map.get("id"))?;
            let method = map
                .get("method")
                .and_then(Value::as_str)
                .and_then(Method::parse)
                .ok_or(protocol("unknown method"))?;
            let params = object(map.remove("params"), "params must be an object")?;
            Ok(Envelope::Request { id, method, params })
        }
        ["id", "result"] => {
            let id = request_id(map.get("id"))?;
            let result = object(map.remove("result"), "result must be an object")?;
            Ok(Envelope::Response { id, result })
        }
        ["error", "id"] => {
            let id = request_id(map.get("id"))?;
            let error: ErrorWire = map
                .remove("error")
                .and_then(|v| serde_json::from_value(v).ok())
                .ok_or(protocol("malformed error object"))?;
            if !error.data_valid_at(version) {
                return Err(protocol("malformed error data"));
            }
            Ok(Envelope::Error { id, error })
        }
        ["event", "params"] => {
            let event = map
                .get("event")
                .and_then(Value::as_str)
                .and_then(EventName::parse)
                .ok_or(protocol("unknown event"))?;
            let params = object(map.remove("params"), "params must be an object")?;
            Ok(Envelope::Event { event, params })
        }
        _ => Err(protocol("not a request, response, error or event")),
    }
}

/// Parses `params` (or a `result`) into a typed value. Failures are `invalid_params`
/// with a fixed message, so client content is never echoed back.
pub fn typed<T: DeserializeOwned>(object: Object) -> Result<T, KernelError> {
    serde_json::from_value(Value::Object(object))
        .map_err(|_| KernelError::InvalidParams("params do not match the method schema".into()))
}

/// [`typed`] plus the list-size rules the schema states with min/max/unique items.
pub fn typed_checked<T: DeserializeOwned + Limits>(object: Object) -> Result<T, KernelError> {
    let value: T = typed(object)?;
    if value.within_limits() {
        Ok(value)
    } else {
        Err(KernelError::InvalidParams(
            "params exceed a size or consistency limit".into(),
        ))
    }
}

/// Typed `params` of a post-authentication request. Serializes as the params
/// object itself.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Params {
    SwarmRegister(wire::SwarmRegisterParams),
    SwarmCreate(Box<wire::SwarmCreateParams>),
    PolicyCommit(Box<wire::PolicyCommitParams>),
    PolicyGet(wire::PolicyGetParams),
    SessionBind(wire::SessionBindParams),
    MessageSend(Box<wire::MessageSendParams>),
    MessageGet(wire::MessageGetParams),
    MessageList(wire::MessageListParams),
    DriverLease(wire::DriverLeaseParams),
    DriverReport(wire::DriverReportParams),
    DriverReconcile(wire::DriverReconcileParams),
    DriverOccupancy(wire::DriverOccupancyParams),
    DriverAvailability(availability::DriverAvailabilityParams),
    DeliveryResolve(wire::DeliveryResolveParams),
    ShadowWindowOpen(shadow::ShadowWindowOpenParams),
    ShadowWindowClose(shadow::ShadowWindowCloseParams),
    ShadowWindowDiscard(shadow::ShadowWindowDiscardParams),
    ShadowSubmit(shadow::ShadowSubmitParams),
    ShadowGap(shadow::ShadowGapParams),
    ShadowReport(shadow::ShadowReportParams),
    ShadowWindows(shadow::ShadowWindowsParams),
    ShadowStages(shadow::ShadowStagesParams),
    SwarmModeGet(authority::SwarmModeGetParams),
    SwarmList(authority::SwarmListParams),
    OperationLookup(authority::OperationLookupParams),
    DriverAttach(authority::DriverAttachParams),
    MemberSpawn(Box<lifecycle::MemberSpawnParams>),
    MemberApprove(lifecycle::MemberApproveParams),
    MemberReject(lifecycle::MemberRejectParams),
    MemberTerminate(lifecycle::MemberTerminateParams),
    LineageGet(lifecycle::LineageGetParams),
    MemberProposals(lifecycle::MemberProposalsParams),
    DriverIntents(lifecycle::DriverIntentsParams),
    DriverIntentReport(lifecycle::DriverIntentReportParams),
    IntentResolve(lifecycle::IntentResolveParams),
    IntentList(lifecycle::IntentListParams),
    MemberReset(lifecycle::MemberResetParams),
    MemberRelease(availability::MemberReleaseParams),
    DriverDetach(authority::DriverDetachParams),
    SessionEnd(authority::SessionEndParams),
    SessionOpen(Box<credential::SessionOpenParams>),
    SessionCredentialIssue(Box<credential::SessionCredentialIssueParams>),
    SessionCredentialRevoke(credential::SessionCredentialRevokeParams),
    SessionInfo(wire::Empty),
    MessageAck(inbox::MessageAckParams),
    MessageInbox(inbox::MessageInboxParams),
    /// `message.send` from a session principal (SPEC §15.3).
    SessionMessageSend(Box<credential::SessionMessageSendParams>),
    /// `capability.check` from a session principal (SPEC §15.3).
    SessionCapabilityCheck(credential::SessionCapabilityCheckParams),
    PlacementChange(Box<lifecycle::PlacementChangeParams>),
    SwarmModeBegin(Box<authority::SwarmModeBeginParams>),
    SwarmModeSettle(authority::SwarmModeSettleParams),
    SwarmModeCommit(authority::SwarmModeCommitParams),
    SwarmModeAbort(authority::SwarmModeAbortParams),
    SwarmHandbackGet(handback::SwarmHandbackGetParams),
    SwarmHandbackConsume(handback::SwarmHandbackConsumeParams),
    CapabilityCheck(authority::CapabilityCheckParams),
    SwarmModeManifest(authority::SwarmModeManifestParams),
    SwarmStatus(authority::SwarmStatusParams),
}

/// The Swarm a request names directly, or through the message or window it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named {
    Swarm(swarm_kernel_core::ids::SwarmId),
    Window(swarm_kernel_core::ids::WindowId),
    /// No Swarm, or Swarms only through deliveries and sessions (checked per item).
    None,
}

impl Params {
    /// The Swarm the request names (SPEC §14.1: a lower session gets `forbidden` for
    /// any request naming a `kernel` Swarm).
    pub fn named(&self) -> Named {
        match self {
            Params::PolicyCommit(p) => Named::Swarm(p.swarm_id.0),
            Params::PolicyGet(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionBind(p) => Named::Swarm(p.swarm_id.0),
            Params::MessageSend(p) => Named::Swarm(p.swarm_id.0),
            Params::MessageGet(p) => Named::Swarm(p.message_id.swarm_id.0),
            Params::MessageList(p) => Named::Swarm(p.swarm_id.0),
            Params::DeliveryResolve(p) => Named::Swarm(p.swarm_id.0),
            Params::ShadowWindowOpen(p) => Named::Swarm(p.swarm_id.0),
            Params::ShadowReport(p) => Named::Swarm(p.swarm_id.0),
            Params::ShadowWindows(p) => Named::Swarm(p.swarm_id.0),
            Params::ShadowStages(p) => Named::Swarm(p.swarm_id.0),
            Params::SwarmModeGet(p) => Named::Swarm(p.swarm_id.0),
            Params::DriverAttach(p) => Named::Swarm(p.swarm_id.0),
            Params::DriverAvailability(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberSpawn(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberApprove(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberReject(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberTerminate(p) => Named::Swarm(p.swarm_id.0),
            Params::LineageGet(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberProposals(p) => Named::Swarm(p.swarm_id.0),
            Params::DriverIntents(p) => Named::Swarm(p.swarm_id.0),
            Params::IntentList(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberReset(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberRelease(p) => Named::Swarm(p.swarm_id.0),
            Params::DriverDetach(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionEnd(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionOpen(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionCredentialIssue(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionCredentialRevoke(p) => Named::Swarm(p.swarm_id.0),
            Params::PlacementChange(p) => Named::Swarm(p.swarm_id.0),
            Params::SwarmModeBegin(p) => Named::Swarm(p.swarm_id.0),
            Params::SwarmHandbackGet(p) => Named::Swarm(p.swarm_id.0),
            Params::SwarmHandbackConsume(p) => Named::Swarm(p.swarm_id.0),
            Params::CapabilityCheck(p) => Named::Swarm(p.swarm_id.0),
            Params::SwarmModeManifest(p) => Named::Swarm(p.swarm_id.0),
            Params::SwarmStatus(p) => Named::Swarm(p.swarm_id.0),
            Params::ShadowWindowClose(p) => Named::Window(p.window_id.0),
            Params::ShadowWindowDiscard(p) => Named::Window(p.window_id.0),
            Params::ShadowSubmit(p) => Named::Window(p.window_id.0),
            Params::ShadowGap(p) => Named::Window(p.window_id.0),
            Params::SwarmRegister(_)
            // A pre-creation request: its Swarm does not exist yet (SPEC §15.5).
            | Params::SwarmCreate(_)
            | Params::DriverLease(_)
            | Params::DriverReport(_)
            | Params::DriverReconcile(_)
            | Params::DriverOccupancy(_)
            | Params::SwarmList(_)
            | Params::OperationLookup(_)
            | Params::DriverIntentReport(_)
            | Params::IntentResolve(_)
            // Name no Swarm: it is the credential's (SPEC §15.3).
            | Params::SessionInfo(_)
            | Params::MessageAck(_)
            | Params::MessageInbox(_)
            | Params::SessionMessageSend(_)
            | Params::SessionCapabilityCheck(_)
            // Name their Swarm through the transition.
            | Params::SwarmModeSettle(_)
            | Params::SwarmModeCommit(_)
            | Params::SwarmModeAbort(_) => Named::None,
        }
    }

    /// The lowest protocol version whose schema admits these params: a field added
    /// in a later version is not part of the method's schema in an earlier session
    /// (`invalid_params`).
    pub fn min_version(&self) -> Version {
        match self {
            Params::SwarmRegister(p) if p.registration.is_some() => Version::V0_3,
            Params::SessionBind(p) if p.intent_id.is_some() => Version::V0_3,
            Params::PolicyCommit(p) if p.has_plan_fields() => Version::V0_3,
            Params::DriverReconcile(p) if p.intents.is_some() => Version::V0_3,
            _ => Version::V0_1,
        }
    }
}

/// [`parse_params`] for a caller of `role`: `message.send` and `capability.check` have
/// their own params from a session principal, without `swarm_id`, `from` or `actor`,
/// which all come from the credential (SPEC §15.3).
pub fn parse_params_as(
    role: ClientRole,
    method: Method,
    params: Object,
) -> Result<Params, KernelError> {
    Ok(match (role, method) {
        (ClientRole::Session, Method::MessageSend) => {
            Params::SessionMessageSend(Box::new(typed(params)?))
        }
        (ClientRole::Session, Method::CapabilityCheck) => {
            Params::SessionCapabilityCheck(typed_checked(params)?)
        }
        _ => return parse_params(method, params),
    })
}

/// Parses the `params` of a post-authentication request: `invalid_params` when they
/// do not match the method schema. `hello` and `auth` belong to [`crate::preauth`] and
/// are a protocol error here.
pub fn parse_params(method: Method, params: Object) -> Result<Params, KernelError> {
    Ok(match method {
        Method::Hello | Method::Auth => {
            return Err(protocol("handshake method after authentication"));
        }
        Method::SwarmRegister => Params::SwarmRegister(typed(params)?),
        Method::SwarmCreate => Params::SwarmCreate(Box::new(typed_checked(params)?)),
        Method::PolicyCommit => Params::PolicyCommit(Box::new(typed_checked(params)?)),
        Method::PolicyGet => Params::PolicyGet(typed(params)?),
        Method::SessionBind => Params::SessionBind(typed(params)?),
        Method::MessageSend => Params::MessageSend(Box::new(typed(params)?)),
        Method::MessageGet => Params::MessageGet(typed(params)?),
        Method::MessageList => Params::MessageList(typed_checked(params)?),
        Method::DriverLease => Params::DriverLease(typed_checked(params)?),
        Method::DriverReport => Params::DriverReport(typed(params)?),
        Method::DriverReconcile => Params::DriverReconcile(typed_checked(params)?),
        Method::DriverOccupancy => Params::DriverOccupancy(typed_checked(params)?),
        Method::DriverAvailability => Params::DriverAvailability(typed_checked(params)?),
        Method::DeliveryResolve => Params::DeliveryResolve(typed_checked(params)?),
        Method::ShadowWindowOpen => Params::ShadowWindowOpen(bounded(params)?),
        Method::ShadowWindowClose => Params::ShadowWindowClose(bounded(params)?),
        Method::ShadowWindowDiscard => Params::ShadowWindowDiscard(bounded(params)?),
        Method::ShadowSubmit => Params::ShadowSubmit(typed(params)?),
        Method::ShadowGap => Params::ShadowGap(bounded(params)?),
        Method::ShadowReport => Params::ShadowReport(bounded(params)?),
        Method::ShadowWindows => Params::ShadowWindows(bounded(params)?),
        Method::ShadowStages => Params::ShadowStages(bounded(params)?),
        Method::SwarmModeGet => Params::SwarmModeGet(typed(params)?),
        Method::SwarmList => Params::SwarmList(typed_checked(params)?),
        Method::OperationLookup => Params::OperationLookup(typed(params)?),
        Method::DriverAttach => Params::DriverAttach(typed(params)?),
        Method::MemberSpawn => Params::MemberSpawn(Box::new(typed_checked(params)?)),
        Method::MemberApprove => Params::MemberApprove(typed(params)?),
        Method::MemberReject => Params::MemberReject(typed(params)?),
        Method::MemberTerminate => Params::MemberTerminate(typed_checked(params)?),
        Method::LineageGet => Params::LineageGet(typed(params)?),
        Method::MemberProposals => Params::MemberProposals(typed_checked(params)?),
        Method::DriverIntents => Params::DriverIntents(typed_checked(params)?),
        Method::DriverIntentReport => Params::DriverIntentReport(typed(params)?),
        Method::IntentResolve => Params::IntentResolve(typed(params)?),
        Method::IntentList => Params::IntentList(typed_checked(params)?),
        Method::MemberReset => Params::MemberReset(typed(params)?),
        Method::MemberRelease => Params::MemberRelease(typed(params)?),
        Method::DriverDetach => Params::DriverDetach(typed(params)?),
        Method::SessionEnd => Params::SessionEnd(typed(params)?),
        Method::SessionOpen => Params::SessionOpen(Box::new(typed_checked(params)?)),
        Method::SessionCredentialIssue => {
            Params::SessionCredentialIssue(Box::new(typed_checked(params)?))
        }
        Method::SessionCredentialRevoke => Params::SessionCredentialRevoke(typed_checked(params)?),
        Method::SessionInfo => Params::SessionInfo(typed(params)?),
        Method::MessageAck => Params::MessageAck(typed_checked(params)?),
        Method::MessageInbox => Params::MessageInbox(typed_checked(params)?),
        Method::PlacementChange => Params::PlacementChange(Box::new(typed_checked(params)?)),
        Method::SwarmModeBegin => Params::SwarmModeBegin(Box::new(typed_checked(params)?)),
        Method::SwarmModeSettle => Params::SwarmModeSettle(typed_checked(params)?),
        Method::SwarmModeCommit => Params::SwarmModeCommit(typed_checked(params)?),
        Method::SwarmModeAbort => Params::SwarmModeAbort(typed(params)?),
        Method::SwarmHandbackGet => Params::SwarmHandbackGet(typed(params)?),
        Method::SwarmHandbackConsume => Params::SwarmHandbackConsume(typed(params)?),
        Method::CapabilityCheck => Params::CapabilityCheck(typed(params)?),
        Method::SwarmModeManifest => Params::SwarmModeManifest(typed(params)?),
        Method::SwarmStatus => Params::SwarmStatus(typed(params)?),
    })
}

/// [`typed`] plus the shadow schema's list and range rules.
fn bounded<T: DeserializeOwned + shadow::Bounded>(object: Object) -> Result<T, KernelError> {
    let value: T = typed(object)?;
    if value.within_limits() {
        Ok(value)
    } else {
        Err(KernelError::InvalidParams(
            "params are outside the schema limits".into(),
        ))
    }
}

fn to_object<T: Serialize>(value: &T) -> Result<Object, KernelError> {
    match serde_json::to_value(value) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(KernelError::Internal),
    }
}

fn encode_value(value: &Value) -> Result<Vec<u8>, KernelError> {
    serde_json::to_vec(value).map_err(|_| KernelError::Internal)
}

pub fn encode_request<T: Serialize>(
    id: u64,
    method: Method,
    params: &T,
) -> Result<Vec<u8>, KernelError> {
    let mut map = Object::new();
    map.insert("id".into(), Value::from(id));
    map.insert("method".into(), Value::from(method.as_str()));
    map.insert("params".into(), Value::Object(to_object(params)?));
    encode_value(&Value::Object(map))
}

pub fn encode_response<T: Serialize>(id: u64, result: &T) -> Result<Vec<u8>, KernelError> {
    let mut map = Object::new();
    map.insert("id".into(), Value::from(id));
    map.insert("result".into(), Value::Object(to_object(result)?));
    encode_value(&Value::Object(map))
}

pub fn encode_error(id: u64, error: &KernelError) -> Result<Vec<u8>, KernelError> {
    encode_error_at(id, error, Version::V0_2)
}

/// An error response in a session negotiated at `version` ([`ErrorWire::from_error_at`]).
pub fn encode_error_at(
    id: u64,
    error: &KernelError,
    version: Version,
) -> Result<Vec<u8>, KernelError> {
    let mut map = Object::new();
    map.insert("id".into(), Value::from(id));
    map.insert(
        "error".into(),
        serde_json::to_value(ErrorWire::from_error_at(error, version))
            .map_err(|_| KernelError::Internal)?,
    );
    encode_value(&Value::Object(map))
}

pub fn encode_event<T: Serialize>(event: EventName, params: &T) -> Result<Vec<u8>, KernelError> {
    let mut map = Object::new();
    map.insert("event".into(), Value::from(event.as_str()));
    map.insert("params".into(), Value::Object(to_object(params)?));
    encode_value(&Value::Object(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Empty, MessageSendParams};

    #[test]
    fn classifies_the_four_shapes() {
        assert!(matches!(
            decode(br#"{"id":1,"method":"policy.get","params":{}}"#),
            Ok(Envelope::Request {
                id: 1,
                method: Method::PolicyGet,
                ..
            })
        ));
        assert!(matches!(
            decode(br#"{"result":{},"id":7}"#),
            Ok(Envelope::Response { id: 7, .. })
        ));
        assert!(matches!(
            decode(br#"{"id":2,"error":{"code":"busy","message":"later","data":{"retry_after_ms":5}}}"#),
            Ok(Envelope::Error { id: 2, .. })
        ));
        assert!(matches!(
            decode(br#"{"event":"delivery.available","params":{}}"#),
            Ok(Envelope::Event {
                event: EventName::DeliveryAvailable,
                ..
            })
        ));
    }

    #[test]
    fn envelope_violations_are_protocol_errors() {
        let bad: &[&[u8]] = &[
            br#"{"id":1,"method":"policy.get","params":{},"jsonrpc":"2.0"}"#,
            br#"{"id":1,"method":"nope","params":{}}"#,
            br#"{"id":-1,"method":"policy.get","params":{}}"#,
            br#"{"id":1.5,"method":"policy.get","params":{}}"#,
            br#"{"id":"1","method":"policy.get","params":{}}"#,
            br#"{"id":1,"method":"policy.get","params":[]}"#,
            br#"{"id":1,"method":"policy.get"}"#,
            br#"{"event":"message.state","params":{},"id":1}"#,
            br#"{"id":1,"error":{"code":"nope","message":"m"}}"#,
            br#"{"id":1,"error":{"code":"busy","message":"m"}}"#,
            br#"{"id":1,"error":{"code":"forbidden","message":"m","data":{}}}"#,
            br#"{"id":1,"error":{"code":"forbidden","message":"a\nb"}}"#,
            br#"{"id":1,"method":"policy.get","params":{},"id":1}"#,
            br#"[]"#,
            br#"{"id":9007199254740992,"method":"policy.get","params":{}}"#,
        ];
        for payload in bad {
            let got = decode(payload);
            assert_eq!(
                got.as_ref().err().map(DecodeError::code),
                Some(ErrorCode::ProtocolError),
                "{}",
                String::from_utf8_lossy(payload)
            );
        }
    }

    #[test]
    fn only_a_valid_id_is_answered() {
        let answered: &[(&[u8], u64)] = &[
            (
                br#"{"id":1,"method":"policy.get","params":{},"jsonrpc":"2.0"}"#,
                1,
            ),
            (br#"{"id":4,"method":"nope","params":{}}"#, 4),
            (
                br#"{"id":5,"result":{},"error":{"code":"forbidden","message":"m"}}"#,
                5,
            ),
            (br#"{"id":6}"#, 6),
        ];
        for (payload, id) in answered {
            assert_eq!(decode(payload).unwrap_err().id, Some(*id));
        }
        let silent: &[&[u8]] = &[
            br#"{"id":1,"method":"policy.get","params":{},"id":1}"#,
            br#"{"id":-1,"method":"policy.get","params":{}}"#,
            br#"{"id":"1","method":"policy.get","params":{}}"#,
            br#"{"method":"policy.get","params":{}}"#,
            br#"[]"#,
            b"{\"id\":1,\"x\":\"\xff\"}",
        ];
        for payload in silent {
            assert_eq!(
                decode(payload).unwrap_err().id,
                None,
                "{}",
                String::from_utf8_lossy(payload)
            );
        }
    }

    #[test]
    fn params_errors_are_invalid_params_and_do_not_echo_content() {
        let Ok(Envelope::Request { params, .. }) =
            decode(br#"{"id":1,"method":"message.send","params":{"secret-field":"hunter2"}}"#)
        else {
            panic!("request expected");
        };
        let err = typed::<MessageSendParams>(params).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidParams);
        assert!(!err.to_string().contains("hunter2") && !err.to_string().contains("secret-field"));
        assert!(typed::<Empty>(Object::new()).is_ok());
    }

    #[test]
    fn reason_data_only_in_0_3_sessions() {
        let refused = KernelError::Refused(Reason::NotAttached);
        let low = ErrorWire::from_error_at(&refused, Version::V0_2);
        assert_eq!((low.code.0, low.data.as_ref()), (ErrorCode::Conflict, None));
        let high = ErrorWire::from_error_at(&refused, Version::V0_3);
        assert_eq!(
            high.data.as_ref().and_then(|d| d.get("reason")),
            Some(&Value::from("not_attached"))
        );
        assert!(high.data_valid_at(Version::V0_3) && !high.data_valid_at(Version::V0_2));
        let frame = encode_error_at(4, &refused, Version::V0_3).unwrap();
        assert!(matches!(
            decode_at(&frame, Version::V0_3),
            Ok(Envelope::Error { id: 4, .. })
        ));
        assert_eq!(decode(&frame).unwrap_err().code(), ErrorCode::ProtocolError);
        // A reason of another code, or outside the enum, is malformed even in 0.3.
        for bad in [
            br#"{"id":1,"error":{"code":"forbidden","message":"m","data":{"reason":"not_attached"}}}"#.as_slice(),
            br#"{"id":1,"error":{"code":"conflict","message":"m","data":{"reason":"grant_missing"}}}"#,
            br#"{"id":1,"error":{"code":"conflict","message":"m","data":{"reason":"not_attached","x":1}}}"#,
            br#"{"id":1,"error":{"code":"not_found","message":"m","data":{"reason":"not_attached"}}}"#,
        ] {
            assert_eq!(decode_at(bad, Version::V0_3).unwrap_err().code(), ErrorCode::ProtocolError);
        }
        // 0.3 errors from 0.1/0.2 rules may omit data.
        assert!(
            decode_at(
                br#"{"id":1,"error":{"code":"forbidden","message":"m"}}"#,
                Version::V0_3
            )
            .is_ok()
        );
    }

    #[test]
    fn spawn_refused_carries_every_reason_in_order() {
        use swarm_kernel_core::traits::WallMs;
        let refused = KernelError::SpawnRefused {
            reasons: vec![SpawnReason::Count, SpawnReason::Rate],
            next_available_at: Some(WallMs(7)),
        };
        let wire = ErrorWire::from_error_at(&refused, Version::V0_3);
        assert_eq!(wire.code.0, ErrorCode::Forbidden);
        assert_eq!(
            wire.data.clone().map(Value::Object),
            Some(
                serde_json::json!({"reason": "spawn_refused", "reasons": ["count", "rate"],
                "next_available_at_ms": 7})
            )
        );
        assert!(wire.data_valid_at(Version::V0_3));
        assert!(
            ErrorWire::from_error_at(&refused, Version::V0_2)
                .data
                .is_none()
        );
        let valid = |data: Value| {
            let frame = serde_json::json!({"id": 1, "error": {"code": "forbidden", "message": "m",
                "data": data}});
            decode_at(frame.to_string().as_bytes(), Version::V0_3).is_ok()
        };
        assert!(valid(
            serde_json::json!({"reason": "spawn_refused", "reasons": ["disabled", "count",
                "depth", "provider", "rate"]})
        ));
        for bad in [
            serde_json::json!({"reason": "spawn_refused"}),
            serde_json::json!({"reason": "spawn_refused", "reasons": []}),
            serde_json::json!({"reason": "spawn_refused", "reasons": ["rate", "count"]}),
            serde_json::json!({"reason": "spawn_refused", "reasons": ["count", "count"]}),
            serde_json::json!({"reason": "spawn_refused", "reasons": ["other"]}),
            serde_json::json!({"reason": "spawn_refused", "reasons": ["rate"], "x": 1}),
            serde_json::json!({"reason": "spawn_refused", "reasons": ["count"],
                "next_available_at_ms": 7}),
            serde_json::json!({"reason": "not_granted", "reasons": ["count"]}),
        ] {
            assert!(!valid(bad.clone()), "{bad}");
        }
    }

    #[test]
    fn authority_methods_are_0_3_with_their_roles() {
        for m in [
            Method::SwarmModeGet,
            Method::SwarmList,
            Method::OperationLookup,
            Method::DriverAttach,
        ] {
            assert_eq!(m.since(), Version::V0_3);
            assert_eq!(Method::parse(m.as_str()), Some(m));
            assert!(!m.allowed(ClientRole::Observer));
        }
        assert!(
            Method::SwarmList.allowed(ClientRole::Operator)
                && !Method::SwarmList.allowed(ClientRole::Driver)
        );
        assert!(
            Method::DriverAttach.allowed(ClientRole::Driver)
                && !Method::DriverAttach.allowed(ClientRole::Operator)
        );
        let with_refs = parse_params(
            Method::SwarmRegister,
            serde_json::from_str(r#"{"locator":"l","team_id":"t","operation_id":"o","registration":{"project_ref":"p","workspace_ref":"w","team_title":"T"}}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(with_refs.min_version(), Version::V0_3);
    }

    #[test]
    fn errors_round_trip_with_their_data() {
        for error in [
            KernelError::Busy {
                retry_after_ms: 250,
            },
            KernelError::UnsupportedVersion {
                supported: vec!["0.1".into()],
            },
            KernelError::Forbidden,
            KernelError::NotFound,
        ] {
            let bytes = encode_error(3, &error).unwrap();
            let Ok(Envelope::Error { id: 3, error: wire }) = decode(&bytes) else {
                panic!("error expected")
            };
            assert_eq!(wire.code.0, error.code());
        }
    }

    #[test]
    fn role_permissions_follow_the_spec_table() {
        assert!(Method::PolicyCommit.allowed(ClientRole::Operator));
        assert!(!Method::PolicyCommit.allowed(ClientRole::Driver));
        assert!(Method::MessageSend.allowed(ClientRole::Driver));
        assert!(!Method::MessageSend.allowed(ClientRole::Operator));
        assert!(
            Method::MessageList.allowed(ClientRole::Operator)
                && Method::MessageList.allowed(ClientRole::Driver)
        );
        for m in Method::ALL {
            // Exactly the methods of a session principal served so far (SPEC §15.3).
            assert_eq!(
                m.allowed(ClientRole::Session),
                matches!(
                    m,
                    Method::MessageSend
                        | Method::MessageGet
                        | Method::MessageList
                        | Method::CapabilityCheck
                        | Method::SessionInfo
                        | Method::MessageAck
                        | Method::MessageInbox
                ),
                "{m:?}"
            );
            // An observer may call only the two shadow submissions (SPEC §13.2).
            assert_eq!(
                m.allowed(ClientRole::Observer),
                m.is_shadow_submission(),
                "{m:?}"
            );
            if m.is_shadow_submission() {
                assert!(!m.allowed(ClientRole::Operator) && !m.allowed(ClientRole::Driver));
            }
        }
        for m in [
            Method::ShadowWindowOpen,
            Method::ShadowWindowClose,
            Method::ShadowWindowDiscard,
            Method::ShadowReport,
            Method::ShadowWindows,
            Method::ShadowStages,
        ] {
            assert!(m.allowed(ClientRole::Operator) && !m.allowed(ClientRole::Driver));
            assert_eq!(m.since(), Version::V0_2);
        }
        assert_eq!(Method::PolicyCommit.since(), Version::V0_1);
        assert!(!Method::Hello.allowed(ClientRole::Operator));
    }
}
