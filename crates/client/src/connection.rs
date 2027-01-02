//! One verified connection to the kernel (SPEC §3 to §5), with a deadline for everything that
//! waits. The caller learns whether a request may have reached the kernel.

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use swarm_kernel_core::ErrorCode;
use swarm_kernel_core::ids::{KernelInstanceId, NodeId, OperatorId};
use swarm_kernel_proto::SUPPORTED_VERSIONS;
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::frame::{FrameDecoder, FrameError, encode_frame};
use swarm_kernel_proto::handshake::{
    AVAILABILITY, CapabilityName, ClientRole, ClientVerifyError, HelloParams, HelloResult,
    PrincipalKind, Version, client_verify,
};
use swarm_kernel_proto::strict;
use swarm_kernel_proto::text::{Bytes32, Str};
use zeroize::Zeroizing;

use crate::discovery::{Discovery, Endpoint};
use crate::token::Token;

pub type Object = Map<String, Value>;

/// A byte stream to the kernel. A read or a write ends after the time that was set last.
pub trait Stream: Read + Write {
    fn set_timeout(&self, limit: Duration) -> io::Result<()>;
}

#[cfg(unix)]
impl Stream for std::os::unix::net::UnixStream {
    fn set_timeout(&self, limit: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(limit))?;
        self.set_write_timeout(Some(limit))
    }
}

/// Connects to the endpoint before `deadline`.
#[cfg(unix)]
fn dial(endpoint: &Endpoint, deadline: Instant) -> io::Result<Box<dyn Stream>> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, sockopt};
    let Endpoint::Unix { path } = endpoint else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    // A kernel that hangs lets its queue fill up, and a connect then waits for a free place.
    sockopt::set_socket_timeout(&socket, sockopt::Timeout::Send, Some(left(deadline)?))?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path.as_str())?)?;
    Ok(Box::new(std::os::unix::net::UnixStream::from(socket)))
}

#[cfg(not(unix))]
fn dial(_: &Endpoint, _: Instant) -> io::Result<Box<dyn Stream>> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The time until `deadline`; an error when there is none.
fn left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    // The smallest limit that a socket takes; zero would mean "for ever".
    Ok(left.max(Duration::from_millis(1)))
}

/// What the kernel answered instead of a result. Its message is not kept: a caller goes by the
/// code (SPEC §15.15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// `None` for a code that this client does not know.
    pub code: Option<ErrorCode>,
    pub reason: Option<String>,
    pub retry_after: Option<Duration>,
}

impl Refusal {
    fn read(error: &Value) -> Self {
        let data = error.get("data");
        let field = |name: &str| data.and_then(|d| d.get(name));
        Self {
            code: error
                .get("code")
                .and_then(Value::as_str)
                .and_then(ErrorCode::parse),
            // One that is no text is there all the same, and not one that this client knows.
            reason: field("reason")
                .filter(|reason| !reason.is_null())
                .map(|reason| reason.as_str().unwrap_or_default().to_owned()),
            retry_after: field("retry_after_ms")
                .and_then(Value::as_u64)
                .map(Duration::from_millis),
        }
    }

    pub fn is(&self, code: ErrorCode) -> bool {
        self.code == Some(code)
    }

    /// The kernel closes the connection after it.
    fn closes(&self) -> bool {
        self.is(ErrorCode::Unauthenticated) || self.is(ErrorCode::ProtocolError)
    }
}

/// Why there is no connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// No kernel answers there, or not the one of the discovery file.
    Unavailable,
    /// The kernel and this client have no protocol version in common.
    NoCommonVersion,
    /// The kernel is there and refuses the token or, with `busy`, one more connection.
    Refused(Refusal),
}

/// Why an operator could not open a connection using a token file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorOpenError {
    /// The file could not provide a private token.
    Credential,
    Connection(OpenError),
}

/// Why a call has no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallError {
    /// No byte of it left this process. The connection is of no more use.
    NotSent,
    /// It may have reached the kernel, and no answer came. The connection is of no more use.
    Lost,
    /// Larger than the kernel takes. Nothing was sent, and the connection is as before.
    TooLarge,
    Refused(Refusal),
}

pub struct Connection {
    instance: KernelInstanceId,
    stream: Box<dyn Stream>,
    decoder: FrameDecoder,
    next: u64,
    /// Nothing more can be sent or read.
    over: bool,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("next", &self.next)
            .field("over", &self.over)
            .finish_non_exhaustive()
    }
}

/// The fields of the answer to `hello` that the proof covers. A later kernel may send more.
#[derive(Deserialize)]
struct Hello {
    version: Str<Version>,
    kernel_instance_id: Str<KernelInstanceId>,
    node_id: Str<NodeId>,
    server_nonce: Bytes32,
    capabilities: Vec<Str<CapabilityName>>,
    max_frame: u32,
    proof: Bytes32,
}

#[derive(Deserialize)]
struct OperatorIdentity {
    kind: PrincipalKind,
    id: Str<OperatorId>,
}

fn call_json(id: u64, method: Method, params: &Value) -> String {
    json!({"id": id, "method": method.as_str(), "params": params}).to_string()
}

impl Connection {
    /// Finds the kernel of this home and authenticates with an operator token read from a
    /// private file. The identity comes from the authenticated reply.
    pub fn open_operator(
        home: &Path,
        token_file: &Path,
        deadline: Instant,
    ) -> Result<(Self, OperatorId), OperatorOpenError> {
        let token = Token::read(token_file).map_err(|_| OperatorOpenError::Credential)?;
        let found = Discovery::read(home)
            .map_err(|_| OperatorOpenError::Connection(OpenError::Unavailable))?;
        let (connection, principal) = Self::open(&found, ClientRole::Operator, &token, deadline)
            .map_err(OperatorOpenError::Connection)?;
        let bad_reply = OperatorOpenError::Connection(OpenError::Unavailable);
        // Future response fields do not affect these two facts. A different role or
        // a malformed ID cannot give the caller an operator identity.
        let who: OperatorIdentity =
            serde_json::from_value(principal).map_err(|_| bad_reply.clone())?;
        if who.kind != PrincipalKind::Operator {
            return Err(bad_reply);
        }
        Ok((connection, who.id.0))
    }

    /// Connects, verifies the kernel and only then shows it the token. Returns the principal
    /// that the token belongs to.
    pub fn open(
        found: &Discovery,
        role: ClientRole,
        token: &Token,
        deadline: Instant,
    ) -> Result<(Self, Value), OpenError> {
        let stream = dial(&found.endpoint, deadline).map_err(|_| OpenError::Unavailable)?;
        Self::over(stream, found, role, token, deadline)
    }

    /// As [`Connection::open`], over a stream that somebody else opened.
    pub fn over(
        stream: Box<dyn Stream>,
        found: &Discovery,
        role: ClientRole,
        token: &Token,
        deadline: Instant,
    ) -> Result<(Self, Value), OpenError> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| OpenError::Unavailable)?;
        let hello = HelloParams {
            versions: SUPPORTED_VERSIONS.map(Str).to_vec(),
            role,
            capabilities: if role == ClientRole::Operator {
                vec![Str(AVAILABILITY
                    .parse()
                    .map_err(|_| OpenError::Unavailable)?)]
            } else {
                Vec::new()
            },
            client_nonce: Bytes32(nonce),
        };
        let mut this = Self {
            instance: found.kernel_instance_id.0,
            stream,
            decoder: FrameDecoder::new(),
            next: 1,
            over: false,
        };
        let params = serde_json::to_value(&hello).map_err(|_| OpenError::Unavailable)?;
        let answer = this.call(Method::Hello, &params, deadline).map_err(|e| {
            let old = matches!(&e, CallError::Refused(r) if r.is(ErrorCode::UnsupportedVersion));
            if old {
                OpenError::NoCommonVersion
            } else {
                OpenError::Unavailable
            }
        })?;
        let read: Hello =
            serde_json::from_value(Value::Object(answer)).map_err(|_| OpenError::Unavailable)?;
        let result = HelloResult {
            version: read.version,
            kernel_instance_id: read.kernel_instance_id,
            node_id: read.node_id,
            server_nonce: read.server_nonce,
            capabilities: read.capabilities,
            max_frame: read.max_frame,
            proof: read.proof,
        };
        client_verify(
            &hello,
            &result,
            found.kernel_instance_id.0,
            &found.discovery_secret.0,
        )
        .map_err(|e| match e {
            ClientVerifyError::Version => OpenError::NoCommonVersion,
            _ => OpenError::Unavailable,
        })?;
        let principal = this.auth(token, deadline).map_err(|e| match e {
            CallError::Refused(r) => OpenError::Refused(r),
            _ => OpenError::Unavailable,
        })?;
        this.decoder
            .set_limit(result.max_frame)
            .map_err(|_| OpenError::Unavailable)?;
        Ok((this, principal))
    }

    /// The token goes into a buffer of its own that is wiped, and into no `Value`.
    fn auth(&mut self, token: &Token, deadline: Instant) -> Result<Value, CallError> {
        let id = self.id();
        let mut request = Zeroizing::new(String::with_capacity(256));
        request.push_str(r#"{"id":"#);
        request.push_str(&id.to_string());
        request.push_str(r#","method":"auth","params":{"token":""#);
        // Base64url only, so nothing in it ends the string.
        request.push_str(token.expose());
        request.push_str(r#""}}"#);
        let frame = encode_frame(request.as_bytes(), self.decoder.limit());
        let frame = Zeroizing::new(frame.map_err(|_| CallError::TooLarge)?);
        let mut answer = self.exchange(id, &frame, deadline)?;
        answer.remove("principal").ok_or(CallError::Lost)
    }

    /// One request and its answer. Events that arrive meanwhile are ignored: each fact in one
    /// can be read (SPEC §15.15).
    pub fn call(
        &mut self,
        method: Method,
        params: &Value,
        deadline: Instant,
    ) -> Result<Object, CallError> {
        let id = self.id();
        let request = call_json(id, method, params);
        let frame = encode_frame(request.as_bytes(), self.decoder.limit())
            .map_err(|_: FrameError| CallError::TooLarge)?;
        self.exchange(id, &frame, deadline)
    }

    /// Payload bytes of the next call and the negotiated maximum, without sending it.
    pub fn call_size(&self, method: Method, params: &Value) -> (usize, u32) {
        (
            call_json(self.next, method, params).len(),
            self.decoder.limit(),
        )
    }

    /// The instance authenticated by the handshake.
    pub fn kernel_instance(&self) -> KernelInstanceId {
        self.instance
    }

    /// Whether another call can be made.
    pub fn is_open(&self) -> bool {
        !self.over
    }

    fn id(&mut self) -> u64 {
        let id = self.next;
        self.next = self.next.saturating_add(1);
        id
    }

    fn exchange(&mut self, id: u64, frame: &[u8], deadline: Instant) -> Result<Object, CallError> {
        if self.over {
            return Err(CallError::NotSent);
        }
        // Until the whole answer is there. What is left of a broken exchange would be taken
        // for the answer to the next one.
        self.over = true;
        let mut rest = frame;
        while !rest.is_empty() {
            let sent = left(deadline)
                .and_then(|limit| self.stream.set_timeout(limit))
                .and_then(|()| self.stream.write(rest));
            match sent {
                Ok(n) if n > 0 => rest = rest.get(n..).unwrap_or_default(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                _ if rest.len() == frame.len() => return Err(CallError::NotSent),
                _ => return Err(CallError::Lost),
            }
        }
        loop {
            let mut answer = self.frame(deadline).ok_or(CallError::Lost)?;
            if answer.len() == 2 && answer.contains_key("event") && answer.contains_key("params") {
                continue;
            }
            if answer.len() != 2 || answer.get("id").and_then(Value::as_u64) != Some(id) {
                return Err(CallError::Lost);
            }
            if let Some(Value::Object(result)) = answer.remove("result") {
                self.over = false;
                return Ok(result);
            }
            let error = answer.get("error").ok_or(CallError::Lost)?;
            let refusal = Refusal::read(error);
            self.over = refusal.closes();
            return Err(CallError::Refused(refusal));
        }
    }

    /// The next frame, if it is an object that arrives in time.
    fn frame(&mut self, deadline: Instant) -> Option<Object> {
        let mut buf = [0; 16_384];
        loop {
            if let Some(payload) = self.decoder.next_frame().ok()? {
                strict::check(&payload).ok()?;
                return serde_json::from_slice(&payload).ok();
            }
            let limit = left(deadline).ok()?;
            self.stream.set_timeout(limit).ok()?;
            match self.stream.read(&mut buf) {
                Ok(0) => return None,
                Ok(n) => self.decoder.push(buf.get(..n)?).ok()?,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SPEC §15.15: a client goes by the code. It knows an older kernel by the reason, and a
    /// kernel without the reason, or with a later one, is refused work all the same.
    #[test]
    fn a_closing_answer_closes_with_and_without_a_reason() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/vectors/errors/unknown-data-ignored.json"
        );
        let vector: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let read = |list: &str| -> Vec<Refusal> {
            let all = vector["input"][list].as_array().unwrap();
            all.iter().map(|r| Refusal::read(&r["error"])).collect()
        };
        let closing = read("closing_responses");
        assert_eq!(vector["expected"]["closing_code"], "protocol_error");
        assert!((closing.iter()).all(|r| r.is(ErrorCode::ProtocolError) && r.closes()));
        let reasons: Vec<Option<&str>> = closing.iter().map(|r| r.reason.as_deref()).collect();
        assert_eq!(
            reasons,
            [Some("unknown_method"), None, Some("a_later_reason")]
        );
        let others = read("responses");
        assert_eq!(others.len(), 3);
        assert!(others.iter().all(|r| r.code.is_some() && !r.closes()));
    }
}
