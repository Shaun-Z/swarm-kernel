//! The internal request fingerprint used for idempotency (SPEC §7.1 `message.send`).
//!
//! SHA-256 over a length-prefixed, domain-separated encoding of `to`, `thread_id`,
//! `thread_title`, `reply_to`, `summary`, `tag` and `body`. The sender session and its
//! epoch are deliberately excluded, so a retry after a reset still deduplicates. The
//! fingerprint is never on the wire, so its encoding can change with the store schema.

use sha2::{Digest, Sha256};

use crate::ids::{MemberId, MessageId, ThreadId};

const DOMAIN: &[u8] = b"swarm-kernel/send-fingerprint/1";

/// A SHA-256 request fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fingerprint(")?;
        for byte in self.0.iter().take(6) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

/// The fields of `message.send` that define "the same request".
#[derive(Clone, Copy, Debug)]
pub struct SendFields<'a> {
    pub to: &'a MemberId,
    pub thread_id: &'a ThreadId,
    pub thread_title: Option<&'a str>,
    pub reply_to: Option<&'a MessageId>,
    pub summary: &'a str,
    pub tag: Option<&'a str>,
    pub body: &'a str,
}

struct Encoder(Sha256);

impl Encoder {
    fn bytes(&mut self, value: &[u8]) {
        let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
        self.0.update(len.to_be_bytes());
        self.0.update(value);
    }

    fn optional(&mut self, value: Option<&[u8]>) {
        match value {
            None => self.0.update([0u8]),
            Some(value) => {
                self.0.update([1u8]);
                self.bytes(value);
            }
        }
    }
}

/// Computes the fingerprint of a send request.
pub fn send_fingerprint(fields: &SendFields<'_>) -> Fingerprint {
    let mut enc = Encoder(Sha256::new());
    enc.bytes(DOMAIN);
    enc.bytes(fields.to.as_str().as_bytes());
    enc.bytes(fields.thread_id.as_str().as_bytes());
    enc.optional(fields.thread_title.map(str::as_bytes));
    match fields.reply_to {
        None => enc.0.update([0u8]),
        Some(id) => {
            enc.0.update([1u8]);
            enc.bytes(id.swarm.to_string().as_bytes());
            enc.bytes(id.origin_node.to_string().as_bytes());
            enc.0.update(id.origin_seq.get().to_be_bytes());
        }
    }
    enc.bytes(fields.summary.as_bytes());
    enc.optional(fields.tag.map(str::as_bytes));
    enc.bytes(fields.body.as_bytes());
    let digest: [u8; 32] = enc.0.finalize().into();
    Fingerprint(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{NodeId, Seq, SwarmId};

    fn base<'a>(to: &'a MemberId, thread: &'a ThreadId) -> SendFields<'a> {
        SendFields {
            to,
            thread_id: thread,
            thread_title: None,
            reply_to: None,
            summary: "s",
            tag: None,
            body: "b",
        }
    }

    #[test]
    fn equal_fields_give_equal_fingerprints_and_every_field_matters() {
        let to = MemberId::parse("lead").unwrap();
        let other = MemberId::parse("verifier").unwrap();
        let thread = ThreadId::parse("t1").unwrap();
        let reply = MessageId {
            swarm: SwarmId::from_u128(1),
            origin_node: NodeId::from_u128(2),
            origin_seq: Seq::FIRST,
        };
        let a = send_fingerprint(&base(&to, &thread));
        assert_eq!(a, send_fingerprint(&base(&to, &thread)));
        let variants = [
            SendFields {
                to: &other,
                ..base(&to, &thread)
            },
            SendFields {
                thread_title: Some(""),
                ..base(&to, &thread)
            },
            SendFields {
                reply_to: Some(&reply),
                ..base(&to, &thread)
            },
            SendFields {
                summary: "s2",
                ..base(&to, &thread)
            },
            SendFields {
                tag: Some("task"),
                ..base(&to, &thread)
            },
            SendFields {
                body: "b2",
                ..base(&to, &thread)
            },
        ];
        for v in variants {
            assert_ne!(a, send_fingerprint(&v), "{v:?}");
        }
    }

    #[test]
    fn field_boundaries_cannot_be_shifted() {
        let to = MemberId::parse("a").unwrap();
        let thread = ThreadId::parse("t").unwrap();
        let x = SendFields {
            summary: "ab",
            body: "c",
            ..base(&to, &thread)
        };
        let y = SendFields {
            summary: "a",
            body: "bc",
            ..base(&to, &thread)
        };
        assert_ne!(send_fingerprint(&x), send_fingerprint(&y));
    }
}
