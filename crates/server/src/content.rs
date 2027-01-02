//! The content the service stores with each admitted message (opaque to the store),
//! and the wire `MessageRecord` built from it.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::delivery::DeliveryStatus;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{CredentialId, DriverId, ThreadId};
use swarm_kernel_core::traits::StoredMessage;
use swarm_kernel_proto::text::{Body, Str, Summary, ThreadTitle, Uint53};
use swarm_kernel_proto::wire::{
    DeliveryView, MessageIdWire, MessageRecord, MessageSendParams, MessageStateParams,
    SenderAuthWire, StateWire, Tag, ToldState,
};

use crate::damage::{Unreadable, unreadable};

/// Who vouched for a message's sender (SPEC §15.3): the driver that attested the
/// `from` session, or the sender's own session credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderAuth {
    Driver(DriverId),
    Session(CredentialId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AuthKind {
    Driver,
    Session,
}

/// Message fields kept verbatim, plus who vouched for the sender. A driver receives
/// the `message.state` events of the senders it attested (SPEC §7.1); a message sent
/// with a session credential has no such driver.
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
    sender_auth: AuthKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attested_by: Option<Str<DriverId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_id: Option<Str<CredentialId>>,
}

impl StoredContent {
    /// The content of `p` as admitted, vouched for by `auth`.
    pub fn new(p: &MessageSendParams, auth: SenderAuth) -> Self {
        let (kind, attested_by, credential_id) = match auth {
            SenderAuth::Driver(d) => (AuthKind::Driver, Some(Str(d)), None),
            SenderAuth::Session(c) => (AuthKind::Session, None, Some(Str(c))),
        };
        Self {
            thread_id: p.thread_id.clone(),
            thread_title: p.thread_title.clone(),
            reply_to: p.reply_to,
            summary: p.summary.clone(),
            tag: p.tag,
            body: p.body.clone(),
            sender_auth: kind,
            attested_by,
            credential_id,
        }
    }

    /// Who vouched for the sender. Content that names both, neither, or the one its
    /// `sender_auth` does not say is an integrity failure.
    pub fn sender_auth(&self) -> Result<SenderAuth, Unreadable> {
        match (self.sender_auth, &self.attested_by, &self.credential_id) {
            (AuthKind::Driver, Some(d), None) => Ok(SenderAuth::Driver(d.0)),
            (AuthKind::Session, None, Some(c)) => Ok(SenderAuth::Session(c.0)),
            _ => Err(Unreadable),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, KernelError> {
        serde_json::to_vec(self).map_err(|_| KernelError::Internal)
    }

    /// Stored content that does not parse is an integrity failure.
    pub fn decode(bytes: &[u8]) -> Result<Self, Unreadable> {
        let content: Self = serde_json::from_slice(bytes).map_err(unreadable)?;
        content.sender_auth()?;
        Ok(content)
    }
}

fn id_wire(m: &StoredMessage) -> Result<MessageIdWire, Unreadable> {
    MessageIdWire::from_core(m.delivery.message_id).ok_or(Unreadable)
}

fn uint53(value: u64) -> Result<Uint53, Unreadable> {
    Uint53::try_from(value).map_err(unreadable)
}

/// The wire record of a stored message, with its delivery as stored.
pub fn record(m: &StoredMessage) -> Result<(MessageRecord, StoredContent), Unreadable> {
    let c = StoredContent::decode(&m.content)?;
    let d = &m.delivery;
    let (sender_auth, credential_id) = match c.sender_auth()? {
        SenderAuth::Driver(_) => (SenderAuthWire::Driver, None),
        SenderAuth::Session(id) => (SenderAuthWire::Session, Some(Str(id))),
    };
    let told = told(d.status, d.exposed);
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
            state: told.state,
            outcome_unknown: told.outcome_unknown,
            expires_at_ms: uint53(d.expires_at.0)?,
            stranded: d.domain.stranded,
            withdrawn: d.withdrawn,
            exposed: told.exposed,
        },
        sender_auth,
        credential_id,
    };
    Ok((record, c))
}

/// What an answer or an event says of a delivery that has this status and the stored mark
/// `exposed`, the same everywhere (SPEC §15.16). `exposed` stands only beside a state that
/// does not say already that the recipient has the message, or may have it (SPEC §15.9).
pub fn told(status: DeliveryStatus, exposed: bool) -> ToldState {
    use swarm_kernel_core::delivery::DeliveryState as S;
    ToldState {
        state: StateWire::from(status.state),
        outcome_unknown: status.outcome_unknown,
        exposed: exposed && matches!(status.state, S::Queued | S::Expired | S::Failed),
    }
}

/// `message.state` params for a delivery.
pub fn state_params(
    message: swarm_kernel_core::ids::MessageId,
    delivery: &swarm_kernel_core::traits::DeliveryRecord,
) -> Result<MessageStateParams, KernelError> {
    let told = told(delivery.status, delivery.exposed);
    Ok(MessageStateParams {
        message_id: MessageIdWire::from_core(message).ok_or(KernelError::Internal)?,
        delivery_id: Str(delivery.delivery_id),
        state: told.state,
        outcome_unknown: told.outcome_unknown,
        stranded: delivery.domain.stranded,
        withdrawn: delivery.withdrawn,
        exposed: told.exposed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRIVER: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const CREDENTIAL: &str = "cred_0123456789ABCDEFGHJKMNPQRS";

    fn decode(extra: serde_json::Value) -> Result<SenderAuth, Unreadable> {
        let mut v = serde_json::json!({"thread_id": "t", "summary": "s", "body": "b"});
        for (k, x) in extra.as_object().unwrap() {
            v.as_object_mut().unwrap().insert(k.clone(), x.clone());
        }
        StoredContent::decode(v.to_string().as_bytes())?.sender_auth()
    }

    /// No state change follows a withdrawal today; whoever adds one has the mark in the event.
    #[test]
    fn an_event_has_the_marks_of_its_delivery() {
        use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
        use swarm_kernel_core::ids::{MessageId, Seq};
        for (stranded, withdrawn) in [(false, false), (true, false), (false, true)] {
            let message = MessageId {
                swarm: "swarm_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
                origin_node: "node_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
                origin_seq: Seq::FIRST,
            };
            let d = swarm_kernel_core::traits::DeliveryRecord {
                delivery_id: "dlv_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
                message_id: message,
                sender: "a".parse().unwrap(),
                recipient: "b".parse().unwrap(),
                status: DeliveryStatus::new(DeliveryState::HandedOff, false),
                in_history: true,
                exposed: true,
                lease_epoch: 1,
                lease_open: false,
                lease_holder: None,
                admission_order: 1,
                expires_at: swarm_kernel_core::traits::WallMs(1),
                hold: None,
                domain: swarm_kernel_core::binding::DeliveryDomain {
                    stranded,
                    ..Default::default()
                },
                withdrawn,
            };
            let p = state_params(message, &d).unwrap();
            assert_eq!((p.stranded, p.withdrawn), (stranded, withdrawn));
        }
    }

    #[test]
    fn stored_content_names_exactly_the_authority_that_vouched() {
        let driver = Ok(SenderAuth::Driver(DRIVER.parse().unwrap()));
        assert_eq!(
            decode(serde_json::json!({"sender_auth": "driver", "attested_by": DRIVER})),
            driver
        );
        assert_eq!(
            decode(serde_json::json!({"sender_auth": "session", "credential_id": CREDENTIAL})),
            Ok(SenderAuth::Session(CREDENTIAL.parse().unwrap()))
        );
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"attested_by": DRIVER}),
            serde_json::json!({"credential_id": CREDENTIAL}),
            serde_json::json!({"attested_by": DRIVER, "credential_id": CREDENTIAL}),
            serde_json::json!({"sender_auth": "driver", "credential_id": CREDENTIAL}),
            serde_json::json!({"sender_auth": "session", "attested_by": DRIVER}),
            serde_json::json!({"sender_auth": "session"}),
            serde_json::json!({"sender_auth": "operator", "attested_by": DRIVER}),
        ] {
            assert_eq!(decode(bad.clone()), Err(Unreadable), "{bad}");
        }
    }
}
