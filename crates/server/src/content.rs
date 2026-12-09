//! The content the service stores with each admitted message (opaque to the store),
//! and the wire `MessageRecord` built from it.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{DriverId, ThreadId};
use swarm_kernel_core::traits::StoredMessage;
use swarm_kernel_proto::text::{Body, Str, Summary, ThreadTitle, Uint53};
use swarm_kernel_proto::wire::{
    DeliveryView, MessageIdWire, MessageRecord, MessageStateParams, StateWire, Tag,
};

/// Message fields kept verbatim, plus the driver that attested the sender (it receives
/// `message.state` events, SPEC §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredContent {
    pub thread_id: Str<ThreadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_title: Option<ThreadTitle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<MessageIdWire>,
    pub summary: Summary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<Tag>,
    pub body: Body,
    pub attested_by: Str<DriverId>,
}

impl StoredContent {
    pub fn encode(&self) -> Result<Vec<u8>, KernelError> {
        serde_json::to_vec(self).map_err(|_| KernelError::Internal)
    }

    /// Stored content that does not parse is an integrity failure.
    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        serde_json::from_slice(bytes).map_err(|_| KernelError::CorruptStore)
    }
}

fn id_wire(m: &StoredMessage) -> Result<MessageIdWire, KernelError> {
    MessageIdWire::from_core(m.delivery.message_id).ok_or(KernelError::CorruptStore)
}

fn uint53(value: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(value).map_err(|_| KernelError::CorruptStore)
}

/// The wire record of a stored message, with its delivery as stored.
pub fn record(m: &StoredMessage) -> Result<(MessageRecord, StoredContent), KernelError> {
    let c = StoredContent::decode(&m.content)?;
    let d = &m.delivery;
    let record = MessageRecord {
        message_id: id_wire(m)?,
        from_member_id: Str(d.sender.clone()),
        to_member_id: Str(d.recipient.clone()),
        thread_id: c.thread_id.clone(),
        thread_title: c.thread_title.clone(),
        reply_to: c.reply_to,
        summary: c.summary.clone(),
        tag: c.tag,
        body: c.body.clone(),
        admitted_at_ms: uint53(m.admitted_at.0)?,
        delivery: DeliveryView {
            delivery_id: Str(d.delivery_id),
            state: StateWire::from(d.status.state),
            outcome_unknown: d.status.outcome_unknown,
            expires_at_ms: uint53(d.expires_at.0)?,
        },
    };
    Ok((record, c))
}

/// `message.state` params for a delivery.
pub fn state_params(
    message: swarm_kernel_core::ids::MessageId,
    delivery: &swarm_kernel_core::traits::DeliveryRecord,
) -> Result<MessageStateParams, KernelError> {
    Ok(MessageStateParams {
        message_id: MessageIdWire::from_core(message).ok_or(KernelError::Internal)?,
        delivery_id: Str(delivery.delivery_id),
        state: StateWire::from(delivery.status.state),
        outcome_unknown: delivery.status.outcome_unknown,
    })
}
