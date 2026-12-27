//! What a session does with the messages of its member (SPEC §15.9,
//! `schema/message.json`): `message.inbox` and `message.ack`.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ids::{SwarmId, ThreadId};

use crate::lifecycle::AsOf;
use crate::text::{Cursor, Str, Uint53, present};
use crate::wire::{Limits, MessageIdWire, MessageRecord};

/// `message.inbox.params`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageInboxParams {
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
    pub cursor: Option<Cursor>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<u8>,
    /// The most bytes that the encoded `items` take, unless it is a single item.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_bytes: Option<Uint53>,
}

impl MessageInboxParams {
    pub const DEFAULT_LIMIT: u8 = 50;
    pub const MAX_LIMIT: u8 = 200;
}

impl Limits for MessageInboxParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|l| (1..=Self::MAX_LIMIT).contains(&l))
            && self.max_bytes.is_none_or(|n| u64::from(n) > 0)
    }
}

/// `inbox.available.params`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxAvailableParams {
    pub swarm_id: Str<SwarmId>,
}

/// The delivery states `message.inbox` lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxState {
    Queued,
    Dispatching,
    HandedOff,
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxItem {
    pub message: MessageRecord,
    pub delivery_state: InboxState,
    pub expires_at_ms: Uint53,
}

/// `message.inbox.result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageInboxResult {
    pub items: Vec<InboxItem>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
    pub as_of: AsOf,
}

/// Message IDs of one `message.ack` at most (SPEC §8).
pub const MAX_ACK_IDS: usize = 64;

/// `message.ack.params`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageAckParams {
    pub message_ids: Vec<MessageIdWire>,
}

impl Limits for MessageAckParams {
    /// 1 to 64 IDs, each once.
    fn within_limits(&self) -> bool {
        let ids = &self.message_ids;
        (1..=MAX_ACK_IDS).contains(&ids.len())
            && ids
                .iter()
                .enumerate()
                .all(|(i, id)| !ids.iter().take(i).any(|earlier| earlier == id))
    }
}

/// What `message.ack` did with one ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckResult {
    /// This call moved the delivery to `consumed`.
    Consumed,
    AlreadyConsumed,
    /// The delivery ended another way, before this call or in it.
    Closed,
    /// Unknown, or not addressed to the member: the two cannot be told apart.
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledged {
    pub message_id: MessageIdWire,
    pub result: AckResult,
}

/// `message.ack.result`, in the order of the request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageAckResult {
    pub results: Vec<Acknowledged>,
}
