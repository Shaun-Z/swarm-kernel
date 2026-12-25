//! Validated scalar wire types: bounded text fields (SPEC §3 rule 5), the generic
//! string wrapper for core identifiers, and bounded integers.

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use swarm_kernel_core::ids::MAX_SAFE_INTEGER;

/// Serializes and deserializes a core type through its canonical string form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Str<T>(pub T);

impl<T: fmt::Debug> fmt::Debug for Str<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: fmt::Display> fmt::Display for Str<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: fmt::Display> Serialize for Str<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de, T: FromStr> Deserialize<'de> for Str<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<T: FromStr> Visitor<'_> for V<T> {
            type Value = Str<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a valid identifier string")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Str<T>, E> {
                T::from_str(value)
                    .map(Str)
                    .map_err(|_| E::custom("invalid identifier"))
            }
        }
        deserializer.deserialize_str(V(PhantomData))
    }
}

fn is_c0_or_c1(c: char) -> bool {
    matches!(u32::from(c), 0x00..=0x1f | 0x7f..=0x9f)
}

/// Why a text field was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextError {
    #[error("text is empty")]
    Empty,
    #[error("text exceeds its UTF-8 byte limit")]
    TooLong,
    #[error("text contains a forbidden control character")]
    Control,
}

macro_rules! bounded_text {
    ($(#[$doc:meta])* $name:ident, $max:expr, $no_controls:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Limit in decoded UTF-8 bytes.
            pub const MAX_BYTES: usize = $max;

            pub fn new(text: String) -> Result<Self, TextError> {
                if text.is_empty() {
                    return Err(TextError::Empty);
                }
                if text.len() > Self::MAX_BYTES {
                    return Err(TextError::TooLong);
                }
                // No string field may contain U+0000; some also forbid all C0/C1 controls.
                if text.chars().any(|c| c == '\0' || ($no_controls && is_c0_or_c1(c))) {
                    return Err(TextError::Control);
                }
                Ok(Self(text))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = TextError;
            fn try_from(text: String) -> Result<Self, TextError> {
                Self::new(text)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                // Never print content: bodies and summaries may be sensitive.
                write!(f, "{}({} bytes)", stringify!($name), self.0.len())
            }
        }
    };
}

bounded_text!(
    /// Message body: 1–196,608 bytes (3 × the plugin's 65,536 JS code units), no U+0000.
    Body,
    196_608,
    false
);
bounded_text!(
    /// 1–480 bytes, no C0/C1 controls (so no line breaks).
    Summary,
    480,
    true
);
bounded_text!(ThreadTitle, 240, true);
bounded_text!(Reason, 256, true);
bounded_text!(
    /// Opaque Project locator, interpreted only on its node.
    Locator,
    4096,
    true
);
bounded_text!(ErrorMessage, 1024, true);
bounded_text!(
    /// A harness scope entry (glob or host), carried but not interpreted in 0.1.
    ScopeEntry,
    1024,
    true
);

impl ErrorMessage {
    /// The code name itself: always non-empty, short and control-free.
    pub fn for_code(code: swarm_kernel_core::ErrorCode) -> Self {
        Self(code.as_str().to_owned())
    }
}

/// A text with a rule of its own.
macro_rules! pattern_text {
    ($(#[$doc:meta])* $name:ident, $check:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl TryFrom<String> for $name {
            type Error = TextError;
            fn try_from(text: String) -> Result<Self, TextError> {
                let check: fn(&str) -> Result<(), TextError> = $check;
                check(&text).map(|()| Self(text))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl $name {
            pub fn new(text: &str) -> Result<Self, TextError> {
                Self::try_from(text.to_owned())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}
pub(crate) use pattern_text;

fn opaque_rule(text: &str) -> Result<(), TextError> {
    if text.is_empty() {
        return Err(TextError::Empty);
    }
    if text.len() > 128 {
        return Err(TextError::TooLong);
    }
    let ok = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok { Ok(()) } else { Err(TextError::Control) }
}

pattern_text!(
    /// A reference that the kernel stores and never interprets (`common.json`
    /// `opaque_ref`): 1–128 of `[A-Za-z0-9._:-]`, never a path.
    OpaqueRef,
    opaque_rule
);

/// The native agent ID inside a driver binding: 1–128 visible ASCII characters.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NativeAgentId(String);

impl TryFrom<String> for NativeAgentId {
    type Error = TextError;
    fn try_from(text: String) -> Result<Self, TextError> {
        if text.is_empty() {
            Err(TextError::Empty)
        } else if text.len() > 128 {
            Err(TextError::TooLong)
        } else if !text.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            Err(TextError::Control)
        } else {
            Ok(Self(text))
        }
    }
}

impl From<NativeAgentId> for String {
    fn from(value: NativeAgentId) -> String {
        value.0
    }
}

impl NativeAgentId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for NativeAgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NativeAgentId({:?})", self.0)
    }
}

/// An integer in 0..=2^53−1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Uint53(u64);

/// An integer in 1..=2^53−1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Positive(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("integer out of range")]
pub struct RangeError;

impl TryFrom<u64> for Uint53 {
    type Error = RangeError;
    fn try_from(value: u64) -> Result<Self, RangeError> {
        if value <= MAX_SAFE_INTEGER {
            Ok(Self(value))
        } else {
            Err(RangeError)
        }
    }
}

impl TryFrom<u64> for Positive {
    type Error = RangeError;
    fn try_from(value: u64) -> Result<Self, RangeError> {
        if (1..=MAX_SAFE_INTEGER).contains(&value) {
            Ok(Self(value))
        } else {
            Err(RangeError)
        }
    }
}

impl From<Uint53> for u64 {
    fn from(value: Uint53) -> u64 {
        value.0
    }
}

impl From<Positive> for u64 {
    fn from(value: Positive) -> u64 {
        value.0
    }
}

impl Uint53 {
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl Positive {
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// `sha256:` followed by 64 lowercase hex digits.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl TryFrom<String> for Digest {
    type Error = TextError;
    fn try_from(text: String) -> Result<Self, TextError> {
        let ok = text.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if ok {
            Ok(Self(text))
        } else {
            Err(TextError::Control)
        }
    }
}

impl From<Digest> for String {
    fn from(value: Digest) -> String {
        value.0
    }
}

impl Digest {
    pub fn sha256(bytes: &[u8; 32]) -> Self {
        let mut text = String::with_capacity(71);
        text.push_str("sha256:");
        for byte in bytes {
            text.push_str(&format!("{byte:02x}"));
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 32 digest bytes (the format guarantees 64 lowercase hex digits).
    pub fn to_bytes(&self) -> Option<[u8; 32]> {
        let hex = self.0.strip_prefix("sha256:")?.as_bytes();
        let mut out = [0u8; 32];
        let (pairs, rest) = hex.as_chunks::<2>();
        if pairs.len() != 32 || !rest.is_empty() {
            return None;
        }
        for (byte, pair) in out.iter_mut().zip(pairs) {
            let text = std::str::from_utf8(pair).ok()?;
            *byte = u8::from_str_radix(text, 16).ok()?;
        }
        Some(out)
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque pagination cursor: 1–256 characters of `[A-Za-z0-9_-]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cursor(String);

impl TryFrom<String> for Cursor {
    type Error = TextError;
    fn try_from(text: String) -> Result<Self, TextError> {
        if (1..=256).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            Ok(Self(text))
        } else {
            Err(TextError::Control)
        }
    }
}

impl Cursor {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<Cursor> for String {
    fn from(value: Cursor) -> String {
        value.0
    }
}

/// 32 bytes as canonical base64url (nonces, tokens, proofs).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Bytes32(pub [u8; 32]);

impl TryFrom<String> for Bytes32 {
    type Error = crate::b64::B64Error;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        crate::b64::decode_32(&text).map(Self)
    }
}

impl From<Bytes32> for String {
    fn from(value: Bytes32) -> String {
        crate::b64::encode(&value.0)
    }
}

impl fmt::Debug for Bytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // May be a secret (tokens): never print it.
        f.write_str("Bytes32(..)")
    }
}

/// Deserializes an optional field that, when present, must not be `null`.
pub fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_limits_count_utf8_bytes() {
        assert!(Body::new("a".repeat(196_608)).is_ok());
        assert_eq!(Body::new("a".repeat(196_609)), Err(TextError::TooLong));
        // 65,536 three-byte characters: the plugin's maximum in the worst case.
        assert!(Body::new("\u{4e2d}".repeat(65_536)).is_ok());
        // Four-byte characters count as four bytes.
        assert!(Summary::new("\u{1f600}".repeat(120)).is_ok());
        assert_eq!(
            Summary::new("\u{1f600}".repeat(121)),
            Err(TextError::TooLong)
        );
        assert_eq!(Body::new(String::new()), Err(TextError::Empty));
    }

    #[test]
    fn control_rules() {
        assert!(Body::new("line\nbreak\ttab".into()).is_ok());
        assert_eq!(Body::new("nul\0".into()), Err(TextError::Control));
        for bad in ["a\nb", "a\rb", "a\u{7f}", "a\u{85}", "a\u{9f}", "a\0"] {
            assert_eq!(Summary::new(bad.into()), Err(TextError::Control), "{bad:?}");
        }
        assert!(
            Summary::new("a\u{a0}b".into()).is_ok(),
            "U+00A0 is not a control"
        );
    }

    #[test]
    fn debug_never_prints_content() {
        let body = Body::new("secret".into()).unwrap();
        assert_eq!(format!("{body:?}"), "Body(6 bytes)");
        assert_eq!(format!("{:?}", Bytes32([7; 32])), "Bytes32(..)");
    }

    #[test]
    fn integers_and_digests() {
        assert!(Uint53::try_from(0).is_ok());
        assert!(Positive::try_from(0).is_err());
        assert!(Uint53::try_from(9_007_199_254_740_992).is_err());
        assert!(Digest::try_from(format!("sha256:{}", "a".repeat(64))).is_ok());
        assert!(Digest::try_from(format!("sha256:{}", "A".repeat(64))).is_err());
        assert_eq!(
            Digest::sha256(&[0xab; 32]).as_str(),
            format!("sha256:{}", "ab".repeat(32))
        );
    }
}
