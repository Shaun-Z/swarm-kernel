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

use crate::availability;
use crate::credential;
use crate::ext_paseo::{ExtMethod, ExtParams};
use crate::handshake::ClientRole;
use crate::inbox;
use crate::lifecycle;
use crate::strict::{self, StrictError};
use crate::text::{ErrorMessage, present};
use crate::wire::{self, Limits};
use crate::{approval, audit, authority};

pub type Object = Map<String, Value>;

/// Every method of the protocol: those of the kernel, and in one variant those of the
/// migration extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// A method of the migration extension (SPEC §15.12).
    Extension(ExtMethod),
    Hello,
    Auth,
    PolicyCommit,
    PolicyGet,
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
    ApprovalList,
    AuditList,
    CredentialList,
    MemberReset,
    MemberRelease,
    CapabilityCheck,
    SwarmStatus,
    DriverDetach,
    SessionEnd,
    SessionOpen,
    SessionCredentialIssue,
    SessionCredentialRevoke,
    SessionInfo,
    SessionMembers,
    MessageAck,
    MessageInbox,
}

impl Method {
    const CORE: [Method; 44] = [
        Method::Hello,
        Method::Auth,
        Method::PolicyCommit,
        Method::PolicyGet,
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
        Method::ApprovalList,
        Method::AuditList,
        Method::CredentialList,
        Method::MemberReset,
        Method::MemberRelease,
        Method::CapabilityCheck,
        Method::SwarmStatus,
        Method::DriverDetach,
        Method::SessionEnd,
        Method::SessionOpen,
        Method::SessionCredentialIssue,
        Method::SessionCredentialRevoke,
        Method::SessionInfo,
        Method::SessionMembers,
        Method::MessageAck,
        Method::MessageInbox,
    ];

    /// Every method, those of the extension last.
    pub const ALL: [Method; 62] = {
        let mut all = [Method::Hello; 62];
        let (core, mut slots) = all.split_at_mut(Self::CORE.len());
        core.copy_from_slice(&Self::CORE);
        let mut left: &[ExtMethod] = &ExtMethod::ALL;
        while let ([m, more @ ..], [slot, rest @ ..]) = (left, slots) {
            *slot = Method::Extension(*m);
            (left, slots) = (more, rest);
        }
        all
    };

    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Extension(m) => m.as_str(),
            Method::Hello => "hello",
            Method::Auth => "auth",
            Method::PolicyCommit => "policy.commit",
            Method::PolicyGet => "policy.get",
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
            Method::ApprovalList => "approval.list",
            Method::AuditList => "audit.list",
            Method::CredentialList => "credential.list",
            Method::MemberReset => "member.reset",
            Method::MemberRelease => "member.release",
            Method::DriverDetach => "driver.detach",
            Method::SessionEnd => "session.end",
            Method::SessionOpen => "session.open",
            Method::SessionCredentialIssue => "session.credential.issue",
            Method::SessionCredentialRevoke => "session.credential.revoke",
            Method::SessionInfo => "session.info",
            Method::SessionMembers => "session.members",
            Method::MessageAck => "message.ack",
            Method::MessageInbox => "message.inbox",
            Method::CapabilityCheck => "capability.check",
            Method::SwarmStatus => "swarm.status",
        }
    }

    /// Whether the method belongs to the migration extension, which only a connection
    /// that asked for it may use (SPEC §15.12).
    pub const fn is_extension(self) -> bool {
        matches!(self, Method::Extension(_))
    }

    /// Whether the method is answered from the shadow share of the request queue
    /// (SPEC §13.7): the observer methods.
    pub const fn is_submission(self) -> bool {
        matches!(self, Method::Extension(m) if m.is_submission())
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == text)
    }

    /// Principals allowed to call the method after authentication (SPEC §7).
    /// `hello` and `auth` belong to the handshake and are never callable afterwards.
    pub fn allowed(self, role: ClientRole) -> bool {
        match self {
            Method::Hello | Method::Auth => false,
            Method::Extension(m) => m.allowed(role),
            Method::PolicyCommit
            | Method::PolicyGet
            | Method::SwarmCreate
            | Method::DeliveryResolve => role == ClientRole::Operator,
            // A session's own calls: `message.json`, `credential.json` `x-methods`
            // (SPEC §15.3). Everything else is `forbidden` for it.
            Method::MessageSend | Method::CapabilityCheck => {
                matches!(role, ClientRole::Driver | ClientRole::Session)
            }
            Method::SessionInfo
            | Method::SessionMembers
            | Method::MessageAck
            | Method::MessageInbox => role == ClientRole::Session,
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
            // SPEC §14.2, `authority.json` `x-methods`; observers get none (§14.12).
            Method::OperationLookup => {
                matches!(role, ClientRole::Operator | ClientRole::Driver)
            }
            Method::SwarmList => matches!(
                role,
                ClientRole::Operator | ClientRole::Driver | ClientRole::Observer
            ),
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
            | Method::ApprovalList
            | Method::AuditList
            | Method::CredentialList
            | Method::MemberReset => role == ClientRole::Operator,
            // SPEC §14.11, `authority.json` `x-methods`.
            Method::SwarmStatus => matches!(role, ClientRole::Operator | ClientRole::Driver),
            Method::MemberTerminate
            | Method::LineageGet
            | Method::MemberProposals
            | Method::IntentList => matches!(role, ClientRole::Operator | ClientRole::Driver),
        }
    }

    /// Each method is named here, so that a new one is not forgotten. One whose answer or effect
    /// settles what became of earlier requests of the same principal belongs behind them.
    pub const fn runs(self) -> Runs {
        match self {
            // It ends the leases of the attachment before, and an earlier report needs its lease.
            Method::DriverAttach
            // Nothing that it calls `absent` may be carried out afterwards.
            | Method::OperationLookup => Runs::BehindEarlier,
            Method::SessionCredentialRevoke => Runs::AsItsParamsSay,
            Method::Extension(m) => m.runs(),
            Method::Hello
            | Method::Auth
            | Method::PolicyCommit
            | Method::PolicyGet
            | Method::SwarmCreate
            | Method::SessionBind
            | Method::MessageSend
            | Method::MessageGet
            | Method::MessageList
            | Method::DriverLease
            | Method::DriverReport
            | Method::DriverReconcile
            | Method::DriverOccupancy
            | Method::DriverAvailability
            | Method::DeliveryResolve
            | Method::SwarmList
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
            | Method::ApprovalList
            | Method::AuditList
            | Method::CredentialList
            | Method::MemberReset
            | Method::MemberRelease
            | Method::CapabilityCheck
            | Method::SwarmStatus
            | Method::DriverDetach
            | Method::SessionEnd
            | Method::SessionOpen
            | Method::SessionCredentialIssue
            | Method::SessionInfo
            | Method::SessionMembers
            | Method::MessageAck
            | Method::MessageInbox => Runs::InItsTurn,
        }
    }
}

/// When a request runs, among those of the same principal on several connections (SPEC §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runs {
    InItsTurn,
    /// Behind everything of the principal that was read before it: its answer or effect settles
    /// what became of that.
    BehindEarlier,
    /// [`Params::come_behind`] knows.
    AsItsParamsSay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventName {
    DeliveryAvailable,
    MessageState,
    /// `driver.intents` has work (SPEC §14.7).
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

    pub const ALL: [EventName; 4] = [
        EventName::DeliveryAvailable,
        EventName::MessageState,
        EventName::LifecycleAvailable,
        EventName::InboxAvailable,
    ];

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.as_str() == text)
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
    /// The wire form of a kernel error; a refusal carries `data: {"reason"}` (SPEC §14.1).
    /// `message` is the error's `Display`, which never contains secrets or message content.
    pub fn from_error(error: &KernelError) -> Self {
        let data = match error {
            KernelError::Refused(reason) => {
                let mut data = Object::new();
                data.insert("reason".into(), Value::from(reason.as_str()));
                Some(data)
            }
            KernelError::SpawnRefused {
                reasons,
                next_available_at,
            } => {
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
            KernelError::SwarmExists { swarm } => {
                let mut data = Object::new();
                data.insert("reason".into(), Value::from(Reason::SwarmExists.as_str()));
                data.insert("swarm_id".into(), Value::from(swarm.to_string()));
                Some(data)
            }
            KernelError::OpenDeliveries { count, until } => {
                let mut data = Object::new();
                let number = |n: u64| Value::from(n.min(MAX_SAFE_INTEGER));
                data.insert(
                    "reason".into(),
                    Value::from(Reason::OpenDeliveries.as_str()),
                );
                data.insert("count".into(), number(*count));
                data.insert("expires_at_ms".into(), number(until.0));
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

    /// `unsupported_version` and `busy` have `data` with their shapes. `forbidden`,
    /// `conflict` and `invalid_params` may carry `{"reason"}` from their closed enum, and
    /// `spawn_refused` its reasons (`error.json#/$defs/error_v0_3`). `protocol_error` may
    /// carry the one reason `unknown_method`. No other code has any.
    pub fn data_valid(&self) -> bool {
        let data = self.data.as_ref();
        let reasoned = matches!(
            self.code.0,
            ErrorCode::Forbidden
                | ErrorCode::Conflict
                | ErrorCode::InvalidParams
                | ErrorCode::ProtocolError
        );
        if reasoned {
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
                                // SPEC §14.9: how many, and when the last one ends.
                                Reason::OpenDeliveries => {
                                    d.len() == 3
                                        && ["count", "expires_at_ms"].iter().all(|k| {
                                            d.get(*k)
                                                .and_then(Value::as_u64)
                                                .is_some_and(|n| n <= MAX_SAFE_INTEGER)
                                        })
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
                        || (d.get("reason").and_then(Value::as_str)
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

/// Decodes one frame payload.
pub fn decode(payload: &[u8]) -> Result<Envelope, DecodeError> {
    let no_id = |error| DecodeError { id: None, error };
    strict::check(payload).map_err(|e| no_id(protocol(strict_reason(e))))?;
    let mut map: Object =
        serde_json::from_slice(payload).map_err(|_| no_id(protocol("invalid JSON or UTF-8")))?;
    let id = request_id(map.get("id")).ok();
    classify(&mut map).map_err(|error| DecodeError { id, error })
}

fn classify(map: &mut Object) -> Result<Envelope, KernelError> {
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    match keys.as_slice() {
        ["id", "method", "params"] => {
            let id = request_id(map.get("id"))?;
            let name = (map.get("method").and_then(Value::as_str))
                .ok_or(protocol("method must be a string"))?;
            let method = Method::parse(name);
            let params = object(map.remove("params"), "params must be an object")?;
            // Only what is a request otherwise says that its method is unknown.
            let method = method.ok_or(KernelError::Refused(Reason::UnknownMethod))?;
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
            if !error.data_valid() {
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
    typed_or(object, &mut None)
}

/// [`typed`], which leaves in `unknown` the field that the type does not have, when that is
/// why it refuses. The error does not name it: a message on the wire holds nothing of the
/// request.
pub(crate) fn typed_or<T: DeserializeOwned>(
    object: Object,
    unknown: &mut Option<String>,
) -> Result<T, KernelError> {
    let value = Value::Object(object);
    T::deserialize(&value).map_err(|e| {
        *unknown = unknown_field(&value, &e.to_string());
        KernelError::InvalidParams("params do not match the method schema".into())
    })
}

/// The name in serde's message about a field that a type does not have. The name can hold any
/// character, so it is looked for among those of `value`.
fn unknown_field(value: &Value, message: &str) -> Option<String> {
    let rest = message.strip_prefix("unknown field `")?;
    fn longest<'a>(value: &'a Value, rest: &str, found: &mut Option<&'a String>) {
        match value {
            Value::Object(o) => {
                for (k, v) in o {
                    let after = rest.strip_prefix(k.as_str());
                    if after.is_some_and(|r| r.starts_with("`, "))
                        && found.is_none_or(|f| f.len() < k.len())
                    {
                        *found = Some(k);
                    }
                    longest(v, rest, found);
                }
            }
            Value::Array(a) => a.iter().for_each(|v| longest(v, rest, found)),
            _ => {}
        }
    }
    let mut found = None;
    longest(value, rest, &mut found);
    found.cloned()
}

/// [`typed`] plus the list-size rules the schema states with min/max/unique items.
pub fn typed_checked<T: DeserializeOwned + Limits>(object: Object) -> Result<T, KernelError> {
    checked_or(object, &mut None)
}

pub(crate) fn checked_or<T: DeserializeOwned + Limits>(
    object: Object,
    unknown: &mut Option<String>,
) -> Result<T, KernelError> {
    let value: T = typed_or(object, unknown)?;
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
    /// Of a method of the migration extension (SPEC §15.12).
    Extension(ExtParams),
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
    ApprovalList(approval::ApprovalListParams),
    AuditList(audit::AuditListParams),
    CredentialList(credential::CredentialListParams),
    MemberReset(lifecycle::MemberResetParams),
    MemberRelease(availability::MemberReleaseParams),
    DriverDetach(authority::DriverDetachParams),
    SessionEnd(authority::SessionEndParams),
    SessionOpen(Box<credential::SessionOpenParams>),
    SessionCredentialIssue(Box<credential::SessionCredentialIssueParams>),
    SessionCredentialRevoke(credential::SessionCredentialRevokeParams),
    SessionInfo(wire::Empty),
    SessionMembers(credential::SessionMembersParams),
    MessageAck(inbox::MessageAckParams),
    MessageInbox(inbox::MessageInboxParams),
    /// `message.send` from a session principal (SPEC §15.3).
    SessionMessageSend(Box<credential::SessionMessageSendParams>),
    /// `capability.check` from a session principal (SPEC §15.3).
    SessionCapabilityCheck(credential::SessionCapabilityCheckParams),
    CapabilityCheck(authority::CapabilityCheckParams),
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
    /// Whether a request of `method` with these params runs behind everything of the same principal
    /// that was read before it ([`Method::runs`]).
    pub const fn come_behind(&self, method: Method) -> bool {
        match (method.runs(), self) {
            (Runs::InItsTurn, _) => false,
            (Runs::BehindEarlier, _) => true,
            // By session it is the way out after a lost answer, so nothing that was asked for
            // before may come to life later. Whoever names a credential has had the answer.
            (Runs::AsItsParamsSay, Params::SessionCredentialRevoke(p)) => p.session.is_some(),
            (Runs::AsItsParamsSay, _) => true,
        }
    }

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
            Params::ApprovalList(p) => Named::Swarm(p.swarm_id.0),
            Params::AuditList(p) => Named::Swarm(p.swarm_id.0),
            Params::CredentialList(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberReset(p) => Named::Swarm(p.swarm_id.0),
            Params::MemberRelease(p) => Named::Swarm(p.swarm_id.0),
            Params::DriverDetach(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionEnd(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionOpen(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionCredentialIssue(p) => Named::Swarm(p.swarm_id.0),
            Params::SessionCredentialRevoke(p) => Named::Swarm(p.swarm_id.0),
            Params::CapabilityCheck(p) => Named::Swarm(p.swarm_id.0),
            Params::SwarmStatus(p) => Named::Swarm(p.swarm_id.0),
            Params::Extension(p) => p.named(),
            // A pre-creation request: its Swarm does not exist yet (SPEC §15.5).
            Params::SwarmCreate(_)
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
            | Params::SessionMembers(_)
            | Params::MessageAck(_)
            | Params::MessageInbox(_)
            | Params::SessionMessageSend(_)
            | Params::SessionCapabilityCheck(_) => Named::None,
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
    parse_params_or(method, params, &mut None)
}

/// [`parse_params`] for whoever wrote the params: `unknown` gets the name of a field that the
/// method does not have, when that is why they are refused. It is as long as it was written,
/// with every character.
pub fn parse_params_or(
    method: Method,
    params: Object,
    unknown: &mut Option<String>,
) -> Result<Params, KernelError> {
    Ok(match method {
        Method::Hello | Method::Auth => {
            return Err(protocol("handshake method after authentication"));
        }
        Method::Extension(m) => Params::Extension(ExtParams::parse(m, params, unknown)?),
        Method::SwarmCreate => Params::SwarmCreate(Box::new(checked_or(params, unknown)?)),
        Method::PolicyCommit => Params::PolicyCommit(Box::new(checked_or(params, unknown)?)),
        Method::PolicyGet => Params::PolicyGet(typed_or(params, unknown)?),
        Method::SessionBind => Params::SessionBind(typed_or(params, unknown)?),
        Method::MessageSend => Params::MessageSend(Box::new(typed_or(params, unknown)?)),
        Method::MessageGet => Params::MessageGet(typed_or(params, unknown)?),
        Method::MessageList => Params::MessageList(checked_or(params, unknown)?),
        Method::DriverLease => Params::DriverLease(checked_or(params, unknown)?),
        Method::DriverReport => Params::DriverReport(typed_or(params, unknown)?),
        Method::DriverReconcile => Params::DriverReconcile(checked_or(params, unknown)?),
        Method::DriverOccupancy => Params::DriverOccupancy(checked_or(params, unknown)?),
        Method::DriverAvailability => Params::DriverAvailability(checked_or(params, unknown)?),
        Method::DeliveryResolve => Params::DeliveryResolve(checked_or(params, unknown)?),
        Method::SwarmList => Params::SwarmList(checked_or(params, unknown)?),
        Method::OperationLookup => Params::OperationLookup(typed_or(params, unknown)?),
        Method::DriverAttach => Params::DriverAttach(typed_or(params, unknown)?),
        Method::MemberSpawn => Params::MemberSpawn(Box::new(checked_or(params, unknown)?)),
        Method::MemberApprove => Params::MemberApprove(typed_or(params, unknown)?),
        Method::MemberReject => Params::MemberReject(typed_or(params, unknown)?),
        Method::MemberTerminate => Params::MemberTerminate(checked_or(params, unknown)?),
        Method::LineageGet => Params::LineageGet(typed_or(params, unknown)?),
        Method::MemberProposals => Params::MemberProposals(checked_or(params, unknown)?),
        Method::DriverIntents => Params::DriverIntents(checked_or(params, unknown)?),
        Method::DriverIntentReport => Params::DriverIntentReport(typed_or(params, unknown)?),
        Method::IntentResolve => Params::IntentResolve(typed_or(params, unknown)?),
        Method::IntentList => Params::IntentList(checked_or(params, unknown)?),
        Method::ApprovalList => Params::ApprovalList(checked_or(params, unknown)?),
        Method::AuditList => Params::AuditList(checked_or(params, unknown)?),
        Method::CredentialList => Params::CredentialList(checked_or(params, unknown)?),
        Method::MemberReset => Params::MemberReset(typed_or(params, unknown)?),
        Method::MemberRelease => Params::MemberRelease(typed_or(params, unknown)?),
        Method::DriverDetach => Params::DriverDetach(typed_or(params, unknown)?),
        Method::SessionEnd => Params::SessionEnd(typed_or(params, unknown)?),
        Method::SessionOpen => Params::SessionOpen(Box::new(checked_or(params, unknown)?)),
        Method::SessionCredentialIssue => {
            Params::SessionCredentialIssue(Box::new(checked_or(params, unknown)?))
        }
        Method::SessionCredentialRevoke => {
            Params::SessionCredentialRevoke(checked_or(params, unknown)?)
        }
        Method::SessionInfo => Params::SessionInfo(typed_or(params, unknown)?),
        Method::SessionMembers => Params::SessionMembers(checked_or(params, unknown)?),
        Method::MessageAck => Params::MessageAck(checked_or(params, unknown)?),
        Method::MessageInbox => Params::MessageInbox(checked_or(params, unknown)?),
        Method::CapabilityCheck => Params::CapabilityCheck(typed_or(params, unknown)?),
        Method::SwarmStatus => Params::SwarmStatus(typed_or(params, unknown)?),
    })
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
    let mut map = Object::new();
    map.insert("id".into(), Value::from(id));
    map.insert(
        "error".into(),
        serde_json::to_value(ErrorWire::from_error(error)).map_err(|_| KernelError::Internal)?,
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
    fn a_refusal_carries_its_reason() {
        let refused = KernelError::Refused(Reason::NotAttached);
        let wire = ErrorWire::from_error(&refused);
        assert_eq!(
            wire.data.as_ref().and_then(|d| d.get("reason")),
            Some(&Value::from("not_attached"))
        );
        assert!(wire.data_valid());
        let frame = encode_error(4, &refused).unwrap();
        assert!(matches!(decode(&frame), Ok(Envelope::Error { id: 4, .. })));
        // A reason of another code, or outside the enum, is malformed.
        for bad in [
            br#"{"id":1,"error":{"code":"forbidden","message":"m","data":{"reason":"not_attached"}}}"#.as_slice(),
            br#"{"id":1,"error":{"code":"conflict","message":"m","data":{"reason":"grant_missing"}}}"#,
            br#"{"id":1,"error":{"code":"conflict","message":"m","data":{"reason":"not_attached","x":1}}}"#,
            br#"{"id":1,"error":{"code":"not_found","message":"m","data":{"reason":"not_attached"}}}"#,
        ] {
            assert_eq!(decode(bad).unwrap_err().code(), ErrorCode::ProtocolError);
        }
        // Not every refusal has a reason.
        assert!(decode(br#"{"id":1,"error":{"code":"forbidden","message":"m"}}"#).is_ok());
    }

    #[test]
    fn spawn_refused_carries_every_reason_in_order() {
        use swarm_kernel_core::traits::WallMs;
        let refused = KernelError::SpawnRefused {
            reasons: vec![SpawnReason::Count, SpawnReason::Rate],
            next_available_at: Some(WallMs(7)),
        };
        let wire = ErrorWire::from_error(&refused);
        assert_eq!(wire.code.0, ErrorCode::Forbidden);
        assert_eq!(
            wire.data.clone().map(Value::Object),
            Some(
                serde_json::json!({"reason": "spawn_refused", "reasons": ["count", "rate"],
                "next_available_at_ms": 7})
            )
        );
        assert!(wire.data_valid());
        let valid = |data: Value| {
            let frame = serde_json::json!({"id": 1, "error": {"code": "forbidden", "message": "m",
                "data": data}});
            decode(frame.to_string().as_bytes()).is_ok()
        };
        assert!(valid(
            serde_json::json!({"reason": "spawn_refused", "reasons": ["disabled", "count",
                "depth", "pool", "rate"]})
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
    fn authority_methods_have_their_roles() {
        for m in [
            Method::SwarmList,
            Method::OperationLookup,
            Method::DriverAttach,
        ] {
            assert_eq!(Method::parse(m.as_str()), Some(m));
            assert_eq!(m.allowed(ClientRole::Observer), m == Method::SwarmList);
        }
        assert!(
            Method::SwarmList.allowed(ClientRole::Operator)
                && Method::SwarmList.allowed(ClientRole::Driver)
                && !Method::SwarmList.allowed(ClientRole::Session)
        );
        assert!(
            Method::DriverAttach.allowed(ClientRole::Driver)
                && !Method::DriverAttach.allowed(ClientRole::Operator)
        );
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
                        | Method::SessionMembers
                        | Method::MessageAck
                        | Method::MessageInbox
                ),
                "{m:?}"
            );
            // An observer may call only the two submissions (SPEC §13.2) and read the IDs of
            // its Swarms.
            let observer = m.is_submission() || m == Method::SwarmList;
            assert_eq!(m.allowed(ClientRole::Observer), observer, "{m:?}");
            if m.is_submission() {
                assert!(!m.allowed(ClientRole::Operator) && !m.allowed(ClientRole::Driver));
            }
        }
        assert!(!Method::Hello.allowed(ClientRole::Operator));
    }

    /// Exactly three methods run behind the earlier requests of their principal, a revocation
    /// only when it names a session (SPEC §8 "Whose turn it is").
    #[test]
    fn what_runs_behind_earlier_requests_is_a_table() {
        let behind = |m: Method| match m.runs() {
            Runs::InItsTurn => 0,
            Runs::BehindEarlier => 1,
            Runs::AsItsParamsSay => 2,
        };
        for m in Method::ALL {
            let want = match m {
                Method::DriverAttach | Method::OperationLookup => 1,
                Method::SessionCredentialRevoke => 2,
                _ => 0,
            };
            assert_eq!(behind(m), want, "{m:?}");
        }
        let swarm = r#""swarm_id":"swarm_0123456789ABCDEFGHJKMNPQRS""#;
        let (id, revoke) = (
            "0123456789ABCDEFGHJKMNPQRS",
            Method::SessionCredentialRevoke,
        );
        let asks = |rest: String| {
            let raw = format!("{{{swarm},{rest}}}");
            let raw = serde_json::from_str::<Object>(&raw).unwrap();
            parse_params(revoke, raw).unwrap()
        };
        let session = format!(r#""session":{{"session_id":"sess_{id}","epoch":1}}"#);
        assert!(asks(session).come_behind(revoke));
        assert!(!asks(format!(r#""credential_id":"cred_{id}""#)).come_behind(revoke));
    }
}
