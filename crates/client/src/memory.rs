//! What one process remembers: its last sends (decision D2) and how much of each body it has
//! given out (D4). Both are bounded, and both are lost when the process ends.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest as _, Sha256};

pub(crate) const SENDS: usize = 64;
const SEND_LIFE: Duration = Duration::from_secs(600);
const BODIES: usize = 8_192;

/// Which send this is: recipient, thread, the message it answers, summary and body.
pub(crate) type Content = [u8; 32];

pub(crate) fn content(
    to: &str,
    thread: &str,
    reply_to: &str,
    summary: &str,
    body: &str,
) -> Content {
    let mut hash = Sha256::new();
    for part in [to, thread, reply_to, summary, body] {
        hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().into()
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Fate {
    /// The ID of the message.
    Stored(String),
    /// No answer came. These are the params, with their key.
    Unknown(Value),
}

#[derive(Debug, Default)]
pub(crate) struct Sends(VecDeque<(Instant, Content, Fate)>);

impl Sends {
    /// The ID of this content when it was stored not too long ago.
    pub(crate) fn stored(&self, content: &Content, now: Instant) -> Option<&str> {
        let recent = |at: &Instant| now.saturating_duration_since(*at) < SEND_LIFE;
        self.0.iter().rev().find_map(|(at, c, fate)| match fate {
            Fate::Stored(id) if c == content && recent(at) => Some(id.as_str()),
            _ => None,
        })
    }

    /// The params of the newest send with an unknown end that `is_it` accepts. The first argument
    /// says whether it is not too long ago.
    pub(crate) fn unknown(
        &self,
        now: Instant,
        is_it: impl Fn(bool, &Value) -> bool,
    ) -> Option<&Value> {
        self.0.iter().rev().find_map(|(at, _, fate)| match fate {
            Fate::Unknown(params) => {
                let recent = now.saturating_duration_since(*at) < SEND_LIFE;
                is_it(recent, params).then_some(params)
            }
            Fate::Stored(_) => None,
        })
    }

    /// The kernel has this content under the key. So nothing else is stored under it.
    pub(crate) fn key_is_of(&mut self, key: &str, content: &Content) {
        self.0.retain(|(_, c, fate)| {
            let other = match fate {
                Fate::Unknown(params) => params.get("idempotency_key").and_then(Value::as_str),
                Fate::Stored(_) => None,
            };
            c == content || other != Some(key)
        });
    }

    /// This content is not stored under the key that its send with an unknown end had.
    pub(crate) fn forget_unknown(&mut self, content: &Content) {
        let unknown = |fate: &Fate| matches!(fate, Fate::Unknown(_));
        self.0.retain(|(_, c, fate)| c != content || !unknown(fate));
    }

    /// The end of a send. An unknown one does not take away that the same was stored before.
    pub(crate) fn note(&mut self, content: Content, fate: Fate, now: Instant) {
        self.forget_unknown(&content);
        if matches!(fate, Fate::Stored(_)) {
            self.0.retain(|(_, c, _)| *c != content);
        }
        while self.0.len() >= SENDS {
            self.0.pop_front();
        }
        self.0.push_back((now, content, fate));
    }
}

/// How many bytes of a body went out without a gap from its beginning.
#[derive(Debug, Default)]
pub(crate) struct Bodies {
    seen: HashMap<String, (usize, usize)>,
    order: VecDeque<String>,
}

impl Bodies {
    /// `from..to` of a body with `len` bytes went out.
    pub(crate) fn gave(&mut self, id: &str, from: usize, to: usize, len: usize) {
        if !self.seen.contains_key(id) {
            while self.order.len() >= BODIES {
                if let Some(old) = self.order.pop_front() {
                    self.seen.remove(&old);
                }
            }
            self.order.push_back(id.to_owned());
        }
        let known = self.seen.entry(id.to_owned()).or_insert((0, len));
        if from <= known.0 {
            known.0 = known.0.max(to);
        }
    }

    pub(crate) fn complete(&self, id: &str) -> bool {
        self.seen.get(id).is_some_and(|(to, len)| to >= len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_send_is_the_same_only_with_the_same_five_parts() {
        let base = content("bob", "t", "", "s", "b");
        assert_eq!(base, content("bob", "t", "", "s", "b"));
        for other in [
            content("bo", "bt", "", "s", "b"),
            content("bob", "t", "", "sb", ""),
            content("bob", "u", "", "s", "b"),
            content("bob", "t", "1", "s", "b"),
            content("bob", "t", "", "s", "B"),
        ] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn sends_are_forgotten_by_age_and_number() {
        let start = Instant::now();
        let id = |i: usize| content("bob", "t", "", &i.to_string(), "b");
        let mut sends = Sends::default();
        for i in 0..SENDS {
            sends.note(id(i), Fate::Stored(i.to_string()), start);
        }
        assert!(sends.stored(&id(0), start).is_some());
        sends.note(id(SENDS), Fate::Stored("new".into()), start);
        assert!(sends.stored(&id(0), start).is_none());
        assert!(sends.stored(&id(1), start).is_some());
        let later = |s| start.checked_add(Duration::from_secs(s)).unwrap();
        assert!(sends.stored(&id(1), later(599)).is_some());
        assert!(sends.stored(&id(1), later(600)).is_none());
        // The newer fate takes the place of the older one.
        sends.note(id(1), Fate::Stored("again".into()), later(599));
        assert_eq!(sends.stored(&id(1), later(601)), Some("again"));
        // An unknown end of a repeat does not hide that it is stored.
        sends.note(id(1), Fate::Unknown(Value::Null), later(602));
        assert!(sends.unknown(later(602), |_, _| true).is_some());
        assert_eq!(sends.stored(&id(1), later(602)), Some("again"));
        sends.forget_unknown(&id(1));
        assert!(sends.unknown(later(602), |_, _| true).is_none());
        assert_eq!(sends.stored(&id(1), later(602)), Some("again"));
    }

    #[test]
    fn a_body_is_complete_without_a_gap_only() {
        let mut bodies = Bodies::default();
        bodies.gave("a", 0, 10, 30);
        bodies.gave("a", 20, 30, 30);
        assert!(!bodies.complete("a"));
        bodies.gave("a", 10, 20, 30);
        assert!(!bodies.complete("a"), "20 to 30 came before its beginning");
        bodies.gave("a", 20, 30, 30);
        assert!(bodies.complete("a"));
        assert!(!bodies.complete("b"));
        for i in 0..BODIES {
            bodies.gave(&i.to_string(), 0, 1, 1);
        }
        assert!(!bodies.complete("a"));
        assert!(bodies.complete("0"));
    }
}
