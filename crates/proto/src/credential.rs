//! Session credentials (SPEC §15.3, `schema/credential.json`).
//!
//! The token appears only in [`SessionCredentialIssueResult::token`] (and in
//! `auth.params`); nothing else here carries a token or its hash.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::credential::{TTL_MAX_MS, TTL_MIN_MS};
use swarm_kernel_core::ids::{
    CredentialId, IdempotencyKey, MemberId, OperationId, SwarmId, ThreadId,
};

use crate::authority::{CheckPurpose, CheckedCapability};
use crate::lifecycle::AsOf;
use crate::text::{Body, ScopeEntry, Str, Summary, ThreadTitle, Uint53, present};
use crate::wire::{GrantWire, Limits, MessageIdWire, MessageSendParams, SessionRef, Tag};

/// At most this many entries in a ceiling (`credential.json` `ceiling.maxItems`).
pub const MAX_CEILING: usize = 32;

/// `session.open.params` (SPEC §15.4 "Pull-only sessions").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionOpenParams {
    pub swarm_id: Str<SwarmId>,
    pub member_id: Str<MemberId>,
    /// Required: `null` says that the member has no current session.
    #[serde(deserialize_with = "Option::deserialize")]
    pub expected_session: Option<SessionRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential: Option<OpenCredential>,
    pub operation_id: Str<OperationId>,
}

/// The first credential of the session a `session.open` makes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenCredential {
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
}

impl Limits for SessionOpenParams {
    fn within_limits(&self) -> bool {
        self.credential
            .as_ref()
            .is_none_or(|c| credential_limits(c.ceiling.as_deref(), c.ttl_ms))
    }
}

/// `session.open.result`: a fresh call that asked for a credential carries the
/// `token`; its replay carries `credential_withheld: true` instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionOpenResult {
    pub session: SessionRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub revoked: Option<SessionRef>,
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
    pub token: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at_ms: Option<Uint53>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_withheld: Option<Withheld>,
}

/// `ceiling` at most 32 entries; `ttl_ms` within 60,000–604,800,000.
fn credential_limits(ceiling: Option<&[GrantWire]>, ttl_ms: Option<Uint53>) -> bool {
    ceiling.is_none_or(|c| c.len() <= MAX_CEILING)
        && ttl_ms.is_none_or(|t| (TTL_MIN_MS..=TTL_MAX_MS).contains(&t.get()))
}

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
    fn within_limits(&self) -> bool {
        credential_limits(self.ceiling.as_deref(), self.ttl_ms)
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

/// `message.send.params_session` (`message.json`): the sender and the Swarm are the
/// credential's, so neither `from` nor `swarm_id` is accepted (SPEC §15.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMessageSendParams {
    pub to: Str<MemberId>,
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
    pub idempotency_key: Str<IdempotencyKey>,
}

impl SessionMessageSendParams {
    /// The same request with the credential's Swarm and session filled in.
    pub fn into_send(self, swarm: SwarmId, from: SessionRef) -> MessageSendParams {
        MessageSendParams {
            swarm_id: Str(swarm),
            from,
            to: self.to,
            thread_id: self.thread_id,
            thread_title: self.thread_title,
            reply_to: self.reply_to,
            summary: self.summary,
            tag: self.tag,
            body: self.body,
            idempotency_key: self.idempotency_key,
        }
    }
}

/// `capability.check.params_session`: the actor and the Swarm are the credential's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCapabilityCheckParams {
    pub capability: Str<CheckedCapability>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<ScopeEntry>,
    pub purpose: Str<CheckPurpose>,
}

impl Limits for SessionCapabilityCheckParams {
    fn within_limits(&self) -> bool {
        true
    }
}

/// `session.members.params`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMembersParams {
    /// The page begins after this name. It need not be one of a member.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<u16>,
}

impl SessionMembersParams {
    pub const DEFAULT_LIMIT: u16 = 512;
    pub const MAX_LIMIT: u16 = 512;
}

impl Limits for SessionMembersParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|l| (1..=Self::MAX_LIMIT).contains(&l))
    }
}

/// Why a session can write to nobody now (SPEC §15.3 `session.members`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoneBecause {
    /// A member above this one has no live session.
    AboveNotLive,
    /// The member, one above it or the ceiling holds no `team.message`.
    NotGranted,
    /// `team.message` is held, and reaches no member of now.
    NoRecipient,
}

/// `session.members.result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMembersResult {
    pub members: Vec<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub none_because: Option<NoneBecause>,
}

/// `session.info.result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfoResult {
    pub swarm_id: Str<SwarmId>,
    pub member_id: Str<MemberId>,
    pub session: SessionRef,
    pub credential_id: Str<CredentialId>,
    pub expires_at_ms: Uint53,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ceiling: Option<Vec<GrantWire>>,
    /// The grants that apply now; absent = the default rules (SPEC §15.7).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub effective: Option<Vec<GrantWire>>,
    pub as_of: AsOf,
}
