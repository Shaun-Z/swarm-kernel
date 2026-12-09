//! The frame payload envelope (SPEC §4, `schema/envelope.json`, `schema/error.json`).
//!
//! Decoding order: the strict pre-pass, then classification by the exact member set,
//! then (by the caller, per method) typed `params` parsing. Envelope violations are
//! `protocol_error`; `params` that do not match the method schema are
//! `invalid_params`.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use swarm_kernel_core::error::{ErrorCode, KernelError};
use swarm_kernel_core::ids::MAX_SAFE_INTEGER;

use crate::handshake::{ClientRole, Version};
use crate::shadow;
use crate::strict::{self, StrictError};
use crate::text::{ErrorMessage, present};
use crate::wire::{self, Limits};

pub type Object = Map<String, Value>;

/// The 0.1 methods and the 0.2 shadow methods (SPEC §13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    Hello,
    Auth,
    PolicyCommit,
    PolicyGet,
    SwarmRegister,
    SessionBind,
    MessageSend,
    MessageGet,
    MessageList,
    DriverLease,
    DriverReport,
    DriverReconcile,
    DriverOccupancy,
    DeliveryResolve,
    ShadowWindowOpen,
    ShadowWindowClose,
    ShadowWindowDiscard,
    ShadowSubmit,
    ShadowGap,
    ShadowReport,
    ShadowWindows,
    ShadowStages,
}

impl Method {
    pub const ALL: [Method; 22] = [
        Method::Hello,
        Method::Auth,
        Method::PolicyCommit,
        Method::PolicyGet,
        Method::SwarmRegister,
        Method::SessionBind,
        Method::MessageSend,
        Method::MessageGet,
        Method::MessageList,
        Method::DriverLease,
        Method::DriverReport,
        Method::DriverReconcile,
        Method::DriverOccupancy,
        Method::DeliveryResolve,
        Method::ShadowWindowOpen,
        Method::ShadowWindowClose,
        Method::ShadowWindowDiscard,
        Method::ShadowSubmit,
        Method::ShadowGap,
        Method::ShadowReport,
        Method::ShadowWindows,
        Method::ShadowStages,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Hello => "hello",
            Method::Auth => "auth",
            Method::PolicyCommit => "policy.commit",
            Method::PolicyGet => "policy.get",
            Method::SwarmRegister => "swarm.register",
            Method::SessionBind => "session.bind",
            Method::MessageSend => "message.send",
            Method::MessageGet => "message.get",
            Method::MessageList => "message.list",
            Method::DriverLease => "driver.lease",
            Method::DriverReport => "driver.report",
            Method::DriverReconcile => "driver.reconcile",
            Method::DriverOccupancy => "driver.occupancy",
            Method::DeliveryResolve => "delivery.resolve",
            Method::ShadowWindowOpen => "shadow.window.open",
            Method::ShadowWindowClose => "shadow.window.close",
            Method::ShadowWindowDiscard => "shadow.window.discard",
            Method::ShadowSubmit => "shadow.submit",
            Method::ShadowGap => "shadow.gap",
            Method::ShadowReport => "shadow.report",
            Method::ShadowWindows => "shadow.windows",
            Method::ShadowStages => "shadow.stages",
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
            | Method::DeliveryResolve => role == ClientRole::Operator,
            Method::SessionBind
            | Method::MessageSend
            | Method::DriverLease
            | Method::DriverReport
            | Method::DriverReconcile
            | Method::DriverOccupancy => role == ClientRole::Driver,
            Method::MessageGet | Method::MessageList => {
                matches!(role, ClientRole::Operator | ClientRole::Driver)
            }
            Method::ShadowWindowOpen
            | Method::ShadowWindowClose
            | Method::ShadowWindowDiscard
            | Method::ShadowReport
            | Method::ShadowWindows
            | Method::ShadowStages => role == ClientRole::Operator,
            // An observer may call only these (SPEC §13.2).
            Method::ShadowSubmit | Method::ShadowGap => role == ClientRole::Observer,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventName {
    DeliveryAvailable,
    MessageState,
}

impl EventName {
    pub const fn as_str(self) -> &'static str {
        match self {
            EventName::DeliveryAvailable => "delivery.available",
            EventName::MessageState => "message.state",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [EventName::DeliveryAvailable, EventName::MessageState]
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
    /// The wire form of a kernel error. `message` is the error's `Display`, which never
    /// contains secrets or message content.
    pub fn from_error(error: &KernelError) -> Self {
        let data = match error {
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

    /// `data` is present exactly for `unsupported_version` and `busy`, with their shapes.
    pub fn data_valid(&self) -> bool {
        let data = self.data.as_ref();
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
                    && d.get("retry_after_ms")
                        .and_then(Value::as_u64)
                        .is_some_and(|v| v <= MAX_SAFE_INTEGER)
            }),
            _ => data.is_none(),
        }
    }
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

/// Decodes one frame payload into an envelope.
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

/// Typed `params` of a post-authentication request.
#[derive(Clone, Debug, PartialEq)]
pub enum Params {
    SwarmRegister(wire::SwarmRegisterParams),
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
    DeliveryResolve(wire::DeliveryResolveParams),
    ShadowWindowOpen(shadow::ShadowWindowOpenParams),
    ShadowWindowClose(shadow::ShadowWindowCloseParams),
    ShadowWindowDiscard(shadow::ShadowWindowDiscardParams),
    ShadowSubmit(shadow::ShadowSubmitParams),
    ShadowGap(shadow::ShadowGapParams),
    ShadowReport(shadow::ShadowReportParams),
    ShadowWindows(shadow::ShadowWindowsParams),
    ShadowStages(shadow::ShadowStagesParams),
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
        Method::PolicyCommit => Params::PolicyCommit(Box::new(typed(params)?)),
        Method::PolicyGet => Params::PolicyGet(typed(params)?),
        Method::SessionBind => Params::SessionBind(typed(params)?),
        Method::MessageSend => Params::MessageSend(Box::new(typed(params)?)),
        Method::MessageGet => Params::MessageGet(typed(params)?),
        Method::MessageList => Params::MessageList(typed_checked(params)?),
        Method::DriverLease => Params::DriverLease(typed_checked(params)?),
        Method::DriverReport => Params::DriverReport(typed(params)?),
        Method::DriverReconcile => Params::DriverReconcile(typed_checked(params)?),
        Method::DriverOccupancy => Params::DriverOccupancy(typed_checked(params)?),
        Method::DeliveryResolve => Params::DeliveryResolve(typed_checked(params)?),
        Method::ShadowWindowOpen => Params::ShadowWindowOpen(bounded(params)?),
        Method::ShadowWindowClose => Params::ShadowWindowClose(bounded(params)?),
        Method::ShadowWindowDiscard => Params::ShadowWindowDiscard(bounded(params)?),
        Method::ShadowSubmit => Params::ShadowSubmit(typed(params)?),
        Method::ShadowGap => Params::ShadowGap(bounded(params)?),
        Method::ShadowReport => Params::ShadowReport(bounded(params)?),
        Method::ShadowWindows => Params::ShadowWindows(bounded(params)?),
        Method::ShadowStages => Params::ShadowStages(bounded(params)?),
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
            assert!(!m.allowed(ClientRole::Session), "{m:?}");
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
