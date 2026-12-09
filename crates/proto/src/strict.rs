//! The strict I-JSON pre-pass (SPEC §3 rule 4, ADR 034150 §4).
//!
//! A single streaming walk over the payload with `serde_json`'s deserializer, building
//! no tree. It stops at the first violation:
//! - invalid JSON, invalid UTF-8 or lone surrogates (rejected by `serde_json` itself);
//! - a top level that is not an object;
//! - duplicate keys in any object;
//! - nesting deeper than [`MAX_DEPTH`];
//! - integers outside ±(2^53 − 1);
//! - trailing data after the value.
//!
//! Typed parsing with `deny_unknown_fields` runs only after this pass succeeds.

use std::cell::Cell;
use std::collections::HashSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use swarm_kernel_core::ids::MAX_SAFE_INTEGER;

/// Maximum container nesting; the top-level object is depth 1.
pub const MAX_DEPTH: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StrictError {
    #[error("payload is not valid JSON or not valid UTF-8")]
    Syntax,
    #[error("top level is not an object")]
    NotObject,
    #[error("duplicate object key")]
    DuplicateKey,
    #[error("nesting deeper than 32 levels")]
    TooDeep,
    #[error("integer outside ±(2^53-1)")]
    IntegerRange,
}

/// Checks a frame payload. `Ok(())` means it may be parsed into typed values.
pub fn check(payload: &[u8]) -> Result<(), StrictError> {
    let reason = Cell::new(None);
    let mut de = serde_json::Deserializer::from_slice(payload);
    let walked = Checker {
        depth: 1,
        reason: &reason,
    }
    .deserialize(&mut de)
    .and_then(|()| de.end());
    match (walked, reason.get()) {
        (Ok(()), _) => Ok(()),
        (Err(_), Some(reason)) => Err(reason),
        (Err(_), None) => Err(StrictError::Syntax),
    }
}

#[derive(Clone, Copy)]
struct Checker<'r> {
    depth: usize,
    reason: &'r Cell<Option<StrictError>>,
}

impl Checker<'_> {
    fn fail<E: de::Error>(&self, reason: StrictError) -> E {
        self.reason.set(Some(reason));
        E::custom(reason)
    }

    fn scalar<E: de::Error>(&self) -> Result<(), E> {
        if self.depth == 1 {
            Err(self.fail(StrictError::NotObject))
        } else {
            Ok(())
        }
    }

    fn child(&self) -> Result<Self, StrictError> {
        let depth = self.depth.checked_add(1).ok_or(StrictError::TooDeep)?;
        Ok(Self {
            depth,
            reason: self.reason,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Checker<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Checker<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an I-JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.scalar()
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<(), E> {
        self.scalar()?;
        if value > MAX_SAFE_INTEGER {
            Err(self.fail(StrictError::IntegerRange))
        } else {
            Ok(())
        }
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<(), E> {
        self.scalar()?;
        if value.unsigned_abs() > MAX_SAFE_INTEGER {
            Err(self.fail(StrictError::IntegerRange))
        } else {
            Ok(())
        }
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.scalar()
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        self.scalar()
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.scalar()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if self.depth == 1 {
            return Err(self.fail(StrictError::NotObject));
        }
        if self.depth > MAX_DEPTH {
            return Err(self.fail(StrictError::TooDeep));
        }
        let child = self.child().map_err(|r| self.fail(r))?;
        while seq.next_element_seed(child)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.depth > MAX_DEPTH {
            return Err(self.fail(StrictError::TooDeep));
        }
        let child = self.child().map_err(|r| self.fail(r))?;
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(self.fail(StrictError::DuplicateKey));
            }
            map.next_value_seed(child)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(depth: usize) -> String {
        // depth 1 is the top-level object; the rest are arrays inside it.
        let inner = depth.saturating_sub(1);
        format!("{{\"a\":{}{}}}", "[".repeat(inner), "]".repeat(inner))
    }

    #[test]
    fn accepts_ordinary_objects() {
        assert_eq!(
            check(
                br#"{"id":1,"method":"hello","params":{"x":[1,2,{"y":null}],"z":-1.5,"t":true}}"#
            ),
            Ok(())
        );
        assert_eq!(check(b" {\"a\":\"\\ud83d\\ude00\"} \n"), Ok(()));
    }

    #[test]
    fn rejects_non_objects() {
        for payload in [&b"[]"[..], b"1", b"\"x\"", b"null", b"true"] {
            assert_eq!(check(payload), Err(StrictError::NotObject), "{payload:?}");
        }
    }

    #[test]
    fn rejects_duplicate_keys_at_any_depth() {
        assert_eq!(check(br#"{"a":1,"a":1}"#), Err(StrictError::DuplicateKey));
        assert_eq!(
            check(br#"{"p":{"x":1,"y":[{"k":1,"k":2}]}}"#),
            Err(StrictError::DuplicateKey)
        );
        // Escapes that decode to the same key are duplicates too.
        assert_eq!(check(br#"{"a":1,"a":2}"#), Err(StrictError::DuplicateKey));
        assert_eq!(
            check(br#"{"a":{"b":1},"b":1}"#),
            Ok(()),
            "same key in different objects"
        );
    }

    #[test]
    fn depth_limit_is_32() {
        assert_eq!(check(nested(32).as_bytes()), Ok(()));
        assert_eq!(check(nested(33).as_bytes()), Err(StrictError::TooDeep));
        assert_eq!(check(nested(200).as_bytes()), Err(StrictError::TooDeep));
    }

    #[test]
    fn integer_range() {
        assert_eq!(check(br#"{"a":9007199254740991}"#), Ok(()));
        assert_eq!(check(br#"{"a":-9007199254740991}"#), Ok(()));
        assert_eq!(
            check(br#"{"a":9007199254740992}"#),
            Err(StrictError::IntegerRange)
        );
        assert_eq!(
            check(br#"{"a":-9007199254740992}"#),
            Err(StrictError::IntegerRange)
        );
        assert_eq!(
            check(br#"{"a":18446744073709551615}"#),
            Err(StrictError::IntegerRange)
        );
    }

    #[test]
    fn rejects_bad_text() {
        assert_eq!(
            check(br#"{"a":"\ud800"}"#),
            Err(StrictError::Syntax),
            "lone high surrogate"
        );
        assert_eq!(
            check(br#"{"a":"\udc00"}"#),
            Err(StrictError::Syntax),
            "lone low surrogate"
        );
        assert_eq!(
            check(br#"{"a":"\udc00\ud800"}"#),
            Err(StrictError::Syntax),
            "reversed pair"
        );
        assert_eq!(
            check(b"{\"a\":\"\xff\"}"),
            Err(StrictError::Syntax),
            "invalid UTF-8"
        );
        assert_eq!(
            check(b"{\"a\":\"\xed\xa0\x80\"}"),
            Err(StrictError::Syntax),
            "raw surrogate bytes"
        );
        assert_eq!(
            check(br#"{"a":1} {}"#),
            Err(StrictError::Syntax),
            "trailing data"
        );
        assert_eq!(check(br#"{"a":1"#), Err(StrictError::Syntax), "truncated");
        assert_eq!(check(b""), Err(StrictError::Syntax));
    }
}
