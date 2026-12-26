//! What a session does with the messages of its member (SPEC §15.9,
//! `schema/message.json`): `message.inbox` and `message.ack`.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ids::{CredentialId, DeliveryId, MemberId, SwarmId, ThreadId};

use crate::lifecycle::AsOf;
use crate::text::{Body, Cursor, Str, Summary, ThreadTitle, Uint53, present};
use crate::wire::{
    DeliveryView, Limits, MessageIdWire, MessageRecord, MessageStateParams, StateWire, Tag,
};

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
}

impl MessageInboxParams {
    pub const DEFAULT_LIMIT: u8 = 50;
    pub const MAX_LIMIT: u8 = 200;
}

impl Limits for MessageInboxParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|l| (1..=Self::MAX_LIMIT).contains(&l))
    }
}

/// How the sender of a message was established (SPEC §15.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderAuthWire {
    Driver,
    Session,
}

/// `inbox.available.params`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxAvailableParams {
    pub swarm_id: Str<SwarmId>,
}

/// The stranded mark (SPEC §15.9): `true`, or absent.
fn marked<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    if bool::deserialize(d)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom("true, or absent"))
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn unmarked(stranded: &bool) -> bool {
    !stranded
}

/// `message.state.params_v0_4`: [`MessageStateParams`] and the stranded mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageStateParamsV04 {
    pub message_id: MessageIdWire,
    pub delivery_id: Str<DeliveryId>,
    pub state: StateWire,
    pub outcome_unknown: bool,
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub stranded: bool,
}

impl MessageStateParamsV04 {
    pub fn new(p: &MessageStateParams, stranded: bool) -> Self {
        Self {
            message_id: p.message_id,
            delivery_id: p.delivery_id,
            state: p.state,
            outcome_unknown: p.outcome_unknown,
            stranded,
        }
    }
}

/// The `delivery` of [`MessageRecordV04`]: [`DeliveryView`] and the stranded mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryViewV04 {
    pub delivery_id: Str<DeliveryId>,
    pub state: StateWire,
    pub outcome_unknown: bool,
    pub expires_at_ms: Uint53,
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub stranded: bool,
}

impl DeliveryViewV04 {
    pub fn new(d: &DeliveryView, stranded: bool) -> Self {
        Self {
            delivery_id: d.delivery_id,
            state: d.state,
            outcome_unknown: d.outcome_unknown,
            expires_at_ms: d.expires_at_ms,
            stranded,
        }
    }
}

/// `message_record_v0_4`: [`MessageRecord`], who vouched for the sender, and whether
/// the delivery is stranded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageRecordV04 {
    pub message_id: MessageIdWire,
    pub from_member_id: Str<MemberId>,
    pub to_member_id: Str<MemberId>,
    pub thread_id: Str<ThreadId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub thread_title: Option<ThreadTitle>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reply_to: Option<MessageIdWire>,
    pub summary: Summary,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tag: Option<Tag>,
    pub body: Body,
    pub admitted_at_ms: Uint53,
    pub delivery: DeliveryViewV04,
    pub sender_auth: SenderAuthWire,
    /// The sender's credential, for a session.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_id: Option<Str<CredentialId>>,
}

impl MessageRecordV04 {
    /// `credential` is the sender's; without one a driver attested the sender.
    pub fn new(m: MessageRecord, credential: Option<CredentialId>, stranded: bool) -> Self {
        Self {
            message_id: m.message_id,
            from_member_id: m.from_member_id,
            to_member_id: m.to_member_id,
            thread_id: m.thread_id,
            thread_title: m.thread_title,
            reply_to: m.reply_to,
            summary: m.summary,
            tag: m.tag,
            body: m.body,
            admitted_at_ms: m.admitted_at_ms,
            delivery: DeliveryViewV04::new(&m.delivery, stranded),
            sender_auth: if credential.is_some() {
                SenderAuthWire::Session
            } else {
                SenderAuthWire::Driver
            },
            credential_id: credential.map(Str),
        }
    }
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
    pub message: MessageRecordV04,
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
