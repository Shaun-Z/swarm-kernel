//! What a session does with the messages of its member (SPEC §15.9,
//! `schema/message.json`): `message.ack`.

use serde::{Deserialize, Serialize};

use crate::wire::{Limits, MessageIdWire};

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
