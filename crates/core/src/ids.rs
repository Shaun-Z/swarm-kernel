//! Identifier types and their validation (SPEC §2). Every constructor validates; an
//! invalid value cannot be represented.

use std::fmt;

use crate::base32::{decode_u128, encode_u128};
use crate::traits::{RandomError, RandomSource};

/// The largest integer exact in JSON and JavaScript: 2^53 − 1.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Why an identifier was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error("identifier has the wrong prefix")]
    Prefix,
    #[error("identifier body is not canonical base32")]
    Body,
    #[error("name does not match the identifier pattern")]
    Name,
    #[error("key is not 1-128 printable ASCII characters")]
    Key,
    #[error("integer is outside 1..=2^53-1")]
    Range,
}

macro_rules! random_id {
    ($(#[$doc:meta])* $name:ident, $prefix:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u128);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub const fn from_u128(value: u128) -> Self {
                Self(value)
            }

            pub const fn as_u128(self) -> u128 {
                self.0
            }

            /// Draws 128 random bits.
            pub fn generate(random: &dyn RandomSource) -> Result<Self, RandomError> {
                let mut bytes = [0u8; 16];
                random.fill(&mut bytes)?;
                Ok(Self(u128::from_be_bytes(bytes)))
            }

            pub fn parse(text: &str) -> Result<Self, IdError> {
                let body = text.strip_prefix(Self::PREFIX).ok_or(IdError::Prefix)?;
                decode_u128(body).map(Self).ok_or(IdError::Body)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(Self::PREFIX)?;
                f.write_str(&encode_u128(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl std::str::FromStr for $name {
            type Err = IdError;
            fn from_str(text: &str) -> Result<Self, IdError> {
                Self::parse(text)
            }
        }
    };
}

random_id!(
    /// A kernel node; random, stable across key rotation (ADR 034149 §1).
    NodeId,
    "node_"
);
random_id!(ProjectId, "proj_");
random_id!(SwarmId, "swarm_");
random_id!(SessionId, "sess_");
random_id!(
    /// Stable across lease epochs (ADR 034151 §5).
    DeliveryId,
    "dlv_"
);
random_id!(KernelInstanceId, "inst_");
random_id!(OperatorId, "op_");
random_id!(DriverId, "drv_");
random_id!(
    /// A shadow observer principal (SPEC §13.2), created under an operator.
    ObserverId,
    "obs_"
);
random_id!(
    /// A shadow comparison window (SPEC §13.3).
    WindowId,
    "win_"
);
random_id!(
    /// A switch between authorities (SPEC §14.9).
    TransitionId,
    "trn_"
);
random_id!(
    /// A spawn proposal (SPEC §14.6), kernel-assigned.
    ProposalId,
    "prop_"
);
random_id!(
    /// A lifecycle intent (SPEC §14.7), kernel-assigned.
    IntentId,
    "int_"
);
random_id!(
    /// A downgrade's hand-back record (SPEC §14.10); offline, the receipt ID.
    HandbackId,
    "hbk_"
);

/// `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$` — the plugin's `TEAM_ID_PATTERN` capped at 64.
pub fn is_valid_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    match bytes.split_first() {
        Some((first, rest)) => {
            first.is_ascii_alphanumeric()
                && rest.len() <= 63
                && rest
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        }
        None => false,
    }
}

macro_rules! name_id {
    ($(#[$doc:meta])* $name:ident, $check:path) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn parse(text: &str) -> Result<Self, IdError> {
                if $check(text) { Ok(Self(text.to_owned())) } else { Err(IdError::Name) }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = IdError;
            fn from_str(text: &str) -> Result<Self, IdError> {
                Self::parse(text)
            }
        }
    };
}

name_id!(
    /// A Team definition member ID, unique within a swarm. Case-sensitive.
    MemberId,
    is_valid_name
);
name_id!(RoleId, is_valid_name);
name_id!(TeamId, is_valid_name);
name_id!(ThreadId, is_valid_name);
name_id!(
    /// `^[a-z][a-z0-9_-]{0,63}$`: a concurrency pool (SPEC §15.6). The kernel does not
    /// know whether a pool stands for a harness, an account or a model.
    PoolId,
    is_valid_pool
);
name_id!(
    /// 1–128 printable ASCII characters (0x20–0x7E), scoped to (swarm, sender member).
    IdempotencyKey,
    is_valid_key
);
name_id!(OperationId, is_valid_key);
name_id!(
    /// The stable native-effect key of a lifecycle intent (SPEC §14.7): 1–128
    /// printable ASCII characters.
    ReplayKey,
    is_valid_key
);

name_id!(
    /// A Driver's ID of one availability report (SPEC §14.15): 1–128 printable ASCII
    /// characters, opaque to the kernel.
    ReportId,
    is_valid_key
);

fn is_valid_pool(text: &str) -> bool {
    let bytes = text.as_bytes();
    match bytes.split_first() {
        Some((first, rest)) => {
            first.is_ascii_lowercase()
                && rest.len() <= 63
                && rest.iter().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-'
                })
        }
        None => false,
    }
}

fn is_valid_key(text: &str) -> bool {
    (1..=128).contains(&text.len()) && text.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

macro_rules! positive_int {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u64);

        impl $name {
            pub const FIRST: Self = Self(1);

            pub fn new(value: u64) -> Result<Self, IdError> {
                if (1..=MAX_SAFE_INTEGER).contains(&value) { Ok(Self(value)) } else { Err(IdError::Range) }
            }

            pub const fn get(self) -> u64 {
                self.0
            }

            /// The next value, or `None` when 2^53 − 1 is exhausted (checked arithmetic).
            pub fn next(self) -> Option<Self> {
                self.0.checked_add(1).filter(|v| *v <= MAX_SAFE_INTEGER).map(Self)
            }
        }
    };
}

positive_int!(
    /// `origin_seq`: per (swarm, origin node), allocated only on admission.
    Seq
);
positive_int!(
    /// Session epoch; each bind of a member increments it.
    Epoch
);
positive_int!(
    /// Lease epoch of a delivery; each lease increments it.
    LeaseEpoch
);

/// `(swarm_id, origin_node, origin_seq)` (ADR 034151 §1). Ordered by node, then seq.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId {
    pub swarm: SwarmId,
    pub origin_node: NodeId,
    pub origin_seq: Seq,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ids_round_trip_with_prefix() {
        let id = SwarmId::from_u128(u128::MAX);
        assert_eq!(id.to_string(), "swarm_7ZZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert_eq!(SwarmId::parse(&id.to_string()), Ok(id));
        assert_eq!(
            SwarmId::parse("node_7ZZZZZZZZZZZZZZZZZZZZZZZZZ"),
            Err(IdError::Prefix)
        );
        assert_eq!(
            SwarmId::parse("swarm_8ZZZZZZZZZZZZZZZZZZZZZZZZZ"),
            Err(IdError::Body)
        );
        assert_eq!(
            DeliveryId::parse("dlv_00000000000000000000000001").map(DeliveryId::as_u128),
            Ok(1)
        );
    }

    #[test]
    fn names_follow_the_plugin_pattern_with_a_cap() {
        for good in [
            "a",
            "kernel-dev",
            "kernel_dev",
            "Lead",
            "0",
            &"a".repeat(64),
        ] {
            assert!(MemberId::parse(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "-a",
            "_a",
            "a b",
            " a",
            "a.b",
            "é",
            &"a".repeat(65),
            "a\n",
        ] {
            assert!(MemberId::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn providers_and_keys() {
        assert!(PoolId::parse("claude").is_ok());
        assert!(PoolId::parse("Claude").is_err());
        assert!(PoolId::parse("1x").is_err());
        assert!(IdempotencyKey::parse("a b~").is_ok());
        assert!(IdempotencyKey::parse("").is_err());
        assert!(IdempotencyKey::parse("a\tb").is_err());
        assert!(IdempotencyKey::parse(&"x".repeat(128)).is_ok());
        assert!(IdempotencyKey::parse(&"x".repeat(129)).is_err());
    }

    #[test]
    fn positive_integers_are_bounded_and_checked() {
        assert_eq!(Seq::new(0), Err(IdError::Range));
        assert_eq!(Seq::new(9_007_199_254_740_992), Err(IdError::Range));
        let last = Seq::new(MAX_SAFE_INTEGER).unwrap();
        assert_eq!(last.next(), None);
        assert_eq!(Seq::FIRST.next().map(Seq::get), Some(2));
    }
}
