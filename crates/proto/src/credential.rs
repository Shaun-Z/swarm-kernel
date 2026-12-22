//! Session credentials (SPEC §15.3, `schema/credential.json`).
//!
//! The token appears only in [`SessionCredentialIssueResult::token`] (and in
//! `auth.params`); nothing else here carries a token or its hash.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::credential::{TTL_MAX_MS, TTL_MIN_MS};
use swarm_kernel_core::ids::{CredentialId, OperationId, SwarmId};

use crate::text::{Str, Uint53, present};
use crate::wire::{GrantWire, Limits, SessionRef};

/// At most this many entries in a ceiling (`credential.json` `ceiling.maxItems`).
pub const MAX_CEILING: usize = 32;

/// `session.credential.issue.params`. `operation_id` is required on an operator
/// call and refused on a driver call; the service checks that (SPEC §15.3 check 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCredentialIssueParams {
    pub swarm_id: Str<SwarmId>,
    pub session: SessionRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ceiling: Option<Vec<GrantWire>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl_ms: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub operation_id: Option<Str<OperationId>>,
}

impl Limits for SessionCredentialIssueParams {
    /// `ceiling` at most 32 entries; `ttl_ms` within 60,000–604,800,000.
    fn within_limits(&self) -> bool {
        self.ceiling.as_ref().is_none_or(|c| c.len() <= MAX_CEILING)
            && self
                .ttl_ms
                .is_none_or(|t| (TTL_MIN_MS..=TTL_MAX_MS).contains(&t.get()))
    }
}

/// `session.credential.issue.result`: a fresh call carries `token`; an operator
/// replay carries `credential_withheld: true` instead (SPEC §15.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCredentialIssueResult {
    pub credential_id: Str<CredentialId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub token: Option<String>,
    pub expires_at_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ceiling: Option<Vec<GrantWire>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_withheld: Option<Withheld>,
}

/// The constant `true` of `credential_withheld`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withheld;

impl Serialize for Withheld {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for Withheld {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if bool::deserialize(d)? {
            Ok(Withheld)
        } else {
            Err(serde::de::Error::custom(
                "credential_withheld is always true",
            ))
        }
    }
}

/// `session.credential.revoke.params`: exactly one of `credential_id` and
/// `session`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCredentialRevokeParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_id: Option<Str<CredentialId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub session: Option<SessionRef>,
}

impl Limits for SessionCredentialRevokeParams {
    fn within_limits(&self) -> bool {
        self.credential_id.is_some() != self.session.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCredentialRevokeResult {
    pub revoked: Vec<Str<CredentialId>>,
}
