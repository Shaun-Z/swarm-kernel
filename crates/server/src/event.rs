//! What the service hands back: a response and the events to route.

use serde_json::{Map, Value};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{DriverId, MemberId, SwarmId};
use swarm_kernel_proto::envelope::{self, EventName};
use swarm_kernel_proto::inbox::InboxAvailableParams;
use swarm_kernel_proto::text::Str;
use swarm_kernel_proto::wire::{Empty, MessageStateParams};

/// An event for connections (SPEC §9). The router decides the connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// To every connection of `driver`: `driver.lease` has work.
    DeliveryAvailable { driver: DriverId },
    /// To one attached Driver connection that declared the `lifecycle` capability:
    /// `driver.intents` has work (SPEC §14.7).
    LifecycleAvailable {
        connection: crate::caller::ConnectionId,
    },
    /// To operator connections scoped to `swarm`, and to `driver`, the driver that
    /// attested the sender, `None` for a
    /// message sent with a session credential: no driver attested it, and it goes to
    /// operators only, at every later state change too (SPEC §7.1).
    MessageState {
        swarm: SwarmId,
        driver: Option<DriverId>,
        params: MessageStateParams,
    },
    /// To the live session connections of `member` in `swarm`: `message.inbox` may have
    /// more (SPEC §15.9).
    InboxAvailable { swarm: SwarmId, member: MemberId },
}

impl Event {
    pub fn name(&self) -> EventName {
        match self {
            Event::DeliveryAvailable { .. } => EventName::DeliveryAvailable,
            Event::LifecycleAvailable { .. } => EventName::LifecycleAvailable,
            Event::MessageState { .. } => EventName::MessageState,
            Event::InboxAvailable { .. } => EventName::InboxAvailable,
        }
    }

    /// The payload of its frame, the same for every connection that gets it.
    pub fn frame(&self) -> Result<Vec<u8>, KernelError> {
        match self {
            Event::DeliveryAvailable { .. } | Event::LifecycleAvailable { .. } => {
                envelope::encode_event(self.name(), &Empty {})
            }
            Event::MessageState { params, .. } => envelope::encode_event(self.name(), params),
            Event::InboxAvailable { swarm, .. } => envelope::encode_event(
                self.name(),
                &InboxAvailableParams {
                    swarm_id: Str(*swarm),
                },
            ),
        }
    }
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
