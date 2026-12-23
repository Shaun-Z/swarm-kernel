//! What the service hands back: a response and the events to route.

use serde_json::{Map, Value};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{DriverId, MemberId, SwarmId};
use swarm_kernel_proto::handshake::Version;
use swarm_kernel_proto::wire::MessageStateParams;

/// An event for connections (SPEC §9). The router decides the connections.
///
/// `min_version` is internal (never on the wire): the lowest negotiated version a
/// connection needs to receive the event. The service sets it when it emits the
/// event, from the authority of the Swarm the event is about: 0.3 for a `kernel`
/// Swarm (SPEC §14.1: lower sessions take no part in kernel-primary Swarms), 0.1
/// otherwise. The router compares it with the connection's negotiated version
/// only, and reads no store (P3-11a, Lead ruling #1647 R2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// To every connection of `driver` negotiated at `min_version` or above:
    /// `driver.lease` has work.
    DeliveryAvailable {
        driver: DriverId,
        min_version: Version,
    },
    /// To one attached Driver connection that declared the `lifecycle` capability:
    /// `driver.intents` has work (SPEC §14.7).
    LifecycleAvailable {
        connection: crate::caller::ConnectionId,
    },
    /// To operator connections scoped to `swarm`, and to `driver`, the driver that
    /// attested the sender, negotiated at `min_version` or above. `None` for a
    /// message sent with a session credential: no driver attested it, and it goes to
    /// operators only, at every later state change too (SPEC §7.1).
    MessageState {
        swarm: SwarmId,
        driver: Option<DriverId>,
        params: MessageStateParams,
        /// The delivery is stranded: on the wire from 0.4 only (SPEC §15.9).
        stranded: bool,
        min_version: Version,
    },
    /// To the live session connections of `member` in `swarm`: `message.inbox` may have
    /// more (SPEC §15.9).
    InboxAvailable { swarm: SwarmId, member: MemberId },
}

/// The outcome of one request: the `result` object or the error, plus events that
/// were committed with it. Events are routed only after the response is written.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    pub result: Result<Map<String, Value>, KernelError>,
    pub events: Vec<Event>,
    /// Diagnostics for the operator's log: identifiers and lengths only.
    pub notes: Vec<String>,
}

impl Reply {
    /// The connection must close after this reply: a protocol violation, or a
    /// credential that is no longer current.
    pub fn closes(&self) -> bool {
        matches!(
            self.result,
            Err(KernelError::Protocol(_) | KernelError::Unauthenticated)
        )
    }

    pub fn error(error: KernelError) -> Self {
        Self {
            result: Err(error),
            events: Vec::new(),
            notes: Vec::new(),
        }
    }
}
