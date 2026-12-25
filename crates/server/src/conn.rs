//! One connection's protocol state, in front of the service (SPEC §3–§5). Sans-io: the
//! transport feeds frame payloads in and writes what comes out.
//!
//! A request is accepted into the in-flight set ([`Step::Execute`]), executed by the
//! service, and answered with [`Connection::complete`]. Keeping execution outside lets
//! an async transport run several requests while this state machine still enforces
//! unique ids among requests in flight (SPEC §4).

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::traits::RandomSource;
use swarm_kernel_proto::canonical;
use swarm_kernel_proto::envelope::{self, Envelope, Method, Params};
use swarm_kernel_proto::handshake::Version;
use swarm_kernel_proto::preauth::{PreAuth, PreAuthStep, TokenVerifier};

use crate::caller::{Caller, ConnectionId};
use crate::event::Reply;

/// What the transport must do after a payload.
#[derive(Debug, PartialEq)]
pub enum Step {
    /// Write `reply` if present; close the connection afterwards if `close`.
    Respond { reply: Option<Vec<u8>>, close: bool },
    /// Authentication completed: write `reply`, then raise the frame limit.
    Authenticated { reply: Vec<u8>, max_frame: u32 },
    /// Execute the request with the service, then call [`Connection::complete`].
    Execute {
        id: u64,
        method: Method,
        params: Params,
    },
}

#[derive(Debug)]
enum Phase {
    Handshake(PreAuth),
    Ready(Caller),
    Closed,
}

#[derive(Debug)]
pub struct Connection {
    phase: Phase,
    /// The negotiated protocol version; methods defined later are unknown (SPEC §13.1).
    version: Version,
    in_flight: BTreeSet<u64>,
    max_in_flight: usize,
    retry_after_ms: u64,
    /// The transport connection, stamped on the caller (SPEC §14.2 attachment).
    connection: Option<ConnectionId>,
    /// SPEC §12.4 request digests of the requests in flight, over the params as
    /// received (`operation.lookup`).
    digests: BTreeMap<u64, [u8; 32]>,
}

/// SPEC §8 default: requests in flight per connection.
pub const MAX_IN_FLIGHT: usize = 64;
/// `retry_after_ms` for a request refused because too many are in flight.
pub const IN_FLIGHT_RETRY_AFTER_MS: u64 = 1_000;

fn respond(reply: Option<Vec<u8>>, close: bool) -> Step {
    Step::Respond { reply, close }
}

impl Connection {
    pub fn new(handshake: PreAuth) -> Self {
        Self {
            phase: Phase::Handshake(handshake),
            version: Version::V0_1,
            in_flight: BTreeSet::new(),
            max_in_flight: MAX_IN_FLIGHT,
            retry_after_ms: IN_FLIGHT_RETRY_AFTER_MS,
            connection: None,
            digests: BTreeMap::new(),
        }
    }

    /// Identifies this connection to the service (Driver attachment, SPEC §14.2).
    pub fn with_id(mut self, id: ConnectionId) -> Self {
        self.connection = Some(id);
        if let Phase::Ready(caller) = &mut self.phase {
            caller.connection = Some(id);
        }
        self
    }

    /// The request digest of in-flight request `id` (SPEC §12.4).
    pub fn request_digest(&self, id: u64) -> Option<[u8; 32]> {
        self.digests.get(&id).copied()
    }

    /// A connection that is already authenticated as `caller` at the newest version
    /// (tests and in-process use).
    pub fn authenticated(caller: Caller) -> Self {
        Self::authenticated_at(caller, Version::V0_2)
    }

    /// A connection already authenticated as `caller` at `version`.
    pub fn authenticated_at(caller: Caller, version: Version) -> Self {
        let connection = caller.connection;
        Self {
            phase: Phase::Ready(caller.at(version)),
            version,
            in_flight: BTreeSet::new(),
            max_in_flight: MAX_IN_FLIGHT,
            retry_after_ms: IN_FLIGHT_RETRY_AFTER_MS,
            connection,
            digests: BTreeMap::new(),
        }
    }

    /// Overrides the in-flight cap and its `retry_after_ms` (configured per kernel).
    pub fn with_in_flight_limit(mut self, max: usize, retry_after_ms: u64) -> Self {
        self.max_in_flight = max;
        self.retry_after_ms = retry_after_ms;
        self
    }

    /// Records the authenticated principal's credential epoch, so every request is
    /// re-validated against it (SPEC §12.2). It takes an epoch, never `None`: a
    /// connection authenticated by the transport always carries one, so only
    /// in-process callers go without (Lead #292; see `WriteFence::admits`).
    pub fn set_credential_epoch(&mut self, epoch: u64) {
        if let Phase::Ready(caller) = &mut self.phase {
            caller.credential_epoch = Some(epoch);
        }
    }

    /// The negotiated protocol version (0.1 until authenticated).
    pub fn version(&self) -> Version {
        self.version
    }

    pub fn caller(&self) -> Option<&Caller> {
        match &self.phase {
            Phase::Ready(caller) => Some(caller),
            _ => None,
        }
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed)
    }

    /// Ends the connection without a reply: it has no caller any more and answers
    /// nothing (SPEC §12.2, a rotated or revoked principal).
    pub fn end(&mut self) {
        self.phase = Phase::Closed;
    }

    fn close_with(&mut self, id: Option<u64>, error: &KernelError) -> Step {
        self.phase = Phase::Closed;
        let reply = id.and_then(|id| self.encode_error(id, error));
        respond(reply, true)
    }

    fn encode_error(&self, id: u64, error: &KernelError) -> Option<Vec<u8>> {
        envelope::encode_error_at(id, error, self.version).ok()
    }

    /// Handles one frame payload.
    pub fn on_payload(
        &mut self,
        payload: &[u8],
        random: &dyn RandomSource,
        tokens: &dyn TokenVerifier,
    ) -> Step {
        match &mut self.phase {
            Phase::Closed => respond(None, true),
            Phase::Handshake(pre) => match pre.on_payload(payload, random, tokens) {
                PreAuthStep::Continue { reply } => respond(Some(reply), false),
                PreAuthStep::Close { reply } => {
                    self.phase = Phase::Closed;
                    respond(reply, true)
                }
                PreAuthStep::Authenticated { reply, session } => {
                    match Caller::from_authenticated(&session) {
                        Some(mut caller) => {
                            caller.connection = self.connection;
                            self.phase = Phase::Ready(caller);
                            self.version = session.version;
                            Step::Authenticated {
                                reply,
                                max_frame: session.max_frame,
                            }
                        }
                        // Identity is uncertain: refuse by closing.
                        None => self.close_with(None, &KernelError::Unauthenticated),
                    }
                }
            },
            Phase::Ready(caller) => {
                let role = caller.role();
                let extension = caller.extension;
                match envelope::decode(payload) {
                    // No valid id: close without a response (SPEC §3 rule 6).
                    Err(e) => self.close_with(e.id, &e.error),
                    Ok(Envelope::Event { .. }) => {
                        self.close_with(None, &KernelError::Protocol("unexpected event"))
                    }
                    Ok(Envelope::Response { id, .. } | Envelope::Error { id, .. }) => self
                        .close_with(
                            Some(id),
                            &KernelError::Protocol("clients send only requests"),
                        ),
                    Ok(Envelope::Request { id, method, params }) => {
                        if self.in_flight.contains(&id) {
                            return self.close_with(
                                Some(id),
                                &KernelError::Protocol("request id is already in flight"),
                            );
                        }
                        // A method of a later version is unknown here: the same
                        // `protocol_error` and close as an undefined name (SPEC §4, §13.1).
                        if method.since() > self.version {
                            return self
                                .close_with(Some(id), &KernelError::Protocol("unknown method"));
                        }
                        if matches!(method, Method::Hello | Method::Auth) {
                            return self.close_with(
                                Some(id),
                                &KernelError::Protocol("handshake method after authentication"),
                            );
                        }
                        // Too many requests in flight: busy, stay open (SPEC §8).
                        if self.in_flight.len() >= self.max_in_flight {
                            let busy = KernelError::Busy {
                                retry_after_ms: self.retry_after_ms,
                            };
                            return respond(self.encode_error(id, &busy), false);
                        }
                        // A defined method the role may not call: forbidden, stay open.
                        // The same answer without the extension, and before the params are
                        // read, so that they do not change it (SPEC §15.12).
                        if !method.allowed(role) || method.is_extension() && !extension {
                            let reply = self.encode_error(id, &KernelError::Forbidden);
                            return respond(reply, false);
                        }
                        let digest = canonical::request_digest_bytes(method.as_str(), &params);
                        match envelope::parse_params_as(role, method, params) {
                            // A field of a later version is outside this session's
                            // schema for the method.
                            Ok(params) if params.min_version() > self.version => {
                                let error = KernelError::InvalidParams(
                                    "params do not match the method schema".into(),
                                );
                                respond(self.encode_error(id, &error), false)
                            }
                            Ok(params) => {
                                self.in_flight.insert(id);
                                if let Ok(digest) = digest {
                                    self.digests.insert(id, digest);
                                }
                                Step::Execute { id, method, params }
                            }
                            Err(KernelError::Protocol(reason)) => {
                                self.close_with(Some(id), &KernelError::Protocol(reason))
                            }
                            Err(error) => respond(self.encode_error(id, &error), false),
                        }
                    }
                }
            }
        }
    }

    /// Encodes the response to request `id` and removes it from the in-flight set. A
    /// reply that ends the connection ([`Reply::closes`]) moves it to closed: write the
    /// response, then close.
    pub fn complete(&mut self, id: u64, reply: &Reply) -> Result<Vec<u8>, KernelError> {
        self.in_flight.remove(&id);
        self.digests.remove(&id);
        if reply.closes() {
            self.phase = Phase::Closed;
        }
        match &reply.result {
            Ok(result) => envelope::encode_response(id, result),
            Err(error) => envelope::encode_error_at(id, error, self.version),
        }
    }

    /// Request ids currently in flight.
    pub fn in_flight(&self) -> impl Iterator<Item = &u64> {
        self.in_flight.iter()
    }
}
