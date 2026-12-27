//! Typed `params` and `result` of every 0.1 method and event (SPEC §7, §9;
//! `protocol/schema/*.json`). Every struct denies unknown fields and every
//! optional field rejects `null`, matching the schemas' `additionalProperties: false`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use swarm_kernel_core::binding::Binding;
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ids::{
    BindingKind, CredentialId, DeliveryId, Epoch, Handle, IdempotencyKey, MemberId, MessageId,
    NodeId, OperationId, PoolId, ProjectId, RoleId, Seq, SessionId, SwarmId, TeamId, ThreadId,
};
use swarm_kernel_core::lineage::OutOfPolicy;
use swarm_kernel_core::policy::{
    Concurrency, ExtensionCapability, Grant, Member, MemberOrigin, MessageScope, Policy,
    PolicyError, PolicyParts, Role,
};

use crate::text::{
    Body, Cursor, Digest, Locator, Positive, Reason, Str, Summary, ThreadTitle, Uint53, present,
};

// ---------------------------------------------------------------- shared records

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageIdWire {
    pub swarm_id: Str<SwarmId>,
    pub origin_node: Str<NodeId>,
    pub origin_seq: Positive,
}

impl MessageIdWire {
    pub fn to_core(self) -> Option<MessageId> {
        Some(MessageId {
            swarm: self.swarm_id.0,
            origin_node: self.origin_node.0,
            origin_seq: Seq::new(self.origin_seq.get()).ok()?,
        })
    }

    pub fn from_core(id: MessageId) -> Option<Self> {
        Some(Self {
            swarm_id: Str(id.swarm),
            origin_node: Str(id.origin_node),
            origin_seq: Positive::try_from(id.origin_seq.get()).ok()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRef {
    pub session_id: Str<SessionId>,
    pub epoch: Positive,
}

impl SessionRef {
    pub fn epoch(&self) -> Option<Epoch> {
        Epoch::new(self.epoch.get()).ok()
    }
}

/// A session's driver binding, the only place native IDs may appear (SPEC §2, §15.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverBinding {
    pub kind: Str<BindingKind>,
    pub handle: Str<Handle>,
}

impl DriverBinding {
    pub fn to_core(&self) -> Binding {
        Binding {
            kind: self.kind.0.clone(),
            handle: self.handle.0.clone(),
        }
    }

    pub fn from_core(binding: &Binding) -> Self {
        Self {
            kind: Str(binding.kind.clone()),
            handle: Str(binding.handle.clone()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tag {
    Task,
    Question,
    Update,
    Report,
    Blocker,
    Decision,
}

impl Tag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Tag::Task => "task",
            Tag::Question => "question",
            Tag::Update => "update",
            Tag::Report => "report",
            Tag::Blocker => "blocker",
            Tag::Decision => "decision",
        }
    }
}

/// Delivery states on the wire; see SPEC §8 and §15.9.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateWire {
    Queued,
    Dispatching,
    HandedOff,
    Uncertain,
    Failed,
    Expired,
    Consumed,
}

impl From<DeliveryState> for StateWire {
    fn from(state: DeliveryState) -> Self {
        match state {
            DeliveryState::Queued => StateWire::Queued,
            DeliveryState::Dispatching => StateWire::Dispatching,
            DeliveryState::HandedOff => StateWire::HandedOff,
            DeliveryState::Uncertain => StateWire::Uncertain,
            DeliveryState::Failed => StateWire::Failed,
            DeliveryState::Expired => StateWire::Expired,
            DeliveryState::Consumed => StateWire::Consumed,
        }
    }
}

impl From<StateWire> for DeliveryState {
    fn from(state: StateWire) -> Self {
        match state {
            StateWire::Queued => DeliveryState::Queued,
            StateWire::Dispatching => DeliveryState::Dispatching,
            StateWire::HandedOff => DeliveryState::HandedOff,
            StateWire::Uncertain => DeliveryState::Uncertain,
            StateWire::Failed => DeliveryState::Failed,
            StateWire::Expired => DeliveryState::Expired,
            StateWire::Consumed => DeliveryState::Consumed,
        }
    }
}

/// How the sender of a message was established (SPEC §15.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderAuthWire {
    Driver,
    Session,
}

/// A mark of a delivery: `true`, or absent.
pub(crate) fn marked<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    if bool::deserialize(d)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom("true, or absent"))
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
pub(crate) fn unmarked(mark: &bool) -> bool {
    !mark
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryView {
    pub delivery_id: Str<DeliveryId>,
    pub state: StateWire,
    pub outcome_unknown: bool,
    pub expires_at_ms: Uint53,
    /// It waited or ran under a session that ended (SPEC §15.9).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub stranded: bool,
    /// The rotation of a leaked driver token took it out of the inbox (SPEC §12.2).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub withdrawn: bool,
    /// The recipient may have read it, which the state does not say (SPEC §15.9).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub exposed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageRecord {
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
    pub delivery: DeliveryView,
    pub sender_auth: SenderAuthWire,
    /// The sender's credential, for a session.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_id: Option<Str<CredentialId>>,
}

/// `{}` with no members allowed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

// ---------------------------------------------------------------- policy

/// `"*"` for a `team.message` scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Star {
    #[serde(rename = "*")]
    Star,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MessageScopeWire {
    Star(Star),
    Members(Vec<Str<MemberId>>),
}

/// One core grant; the `capability` member selects the variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "capability", deny_unknown_fields)]
pub enum CoreGrantWire {
    #[serde(rename = "files.read")]
    FilesRead {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        scope: Option<Vec<ScopeText>>,
    },
    #[serde(rename = "files.write")]
    FilesWrite {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        scope: Option<Vec<ScopeText>>,
    },
    #[serde(rename = "web.fetch")]
    WebFetch {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        scope: Option<Vec<ScopeText>>,
    },
    #[serde(rename = "shell")]
    Shell {},
    #[serde(rename = "web.search")]
    WebSearch {},
    #[serde(rename = "swarm.spawn")]
    SwarmSpawn {},
    #[serde(rename = "swarm.terminate")]
    SwarmTerminate {},
    #[serde(rename = "team.message")]
    TeamMessage {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        scope: Option<MessageScopeWire>,
    },
}

/// An extension capability grant `{capability: "<ns>:<name>", scope?}` (SPEC §15.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionGrantWire {
    pub capability: Str<ExtensionCapability>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<Vec<ScopeText>>,
}

/// One grant (`policy.json` `grant`, `grant_v0_4`): a core capability, or an
/// extension capability. A name without `:` that is not a core capability matches
/// neither and is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum GrantWire {
    Core(CoreGrantWire),
    Extension(ExtensionGrantWire),
}

/// The name says which of the two it is, so that the refusal of an entry can say why.
impl<'de> Deserialize<'de> for GrantWire {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let grant = serde_json::Value::deserialize(d)?;
        let name = grant.get("capability").and_then(serde_json::Value::as_str);
        if name.is_some_and(|n| n.contains(':')) {
            serde_json::from_value(grant).map(GrantWire::Extension)
        } else {
            serde_json::from_value(grant).map(GrantWire::Core)
        }
        .map_err(D::Error::custom)
    }
}

/// A harness scope entry (glob or host): 1–1024 bytes, no controls. Carried, not
/// interpreted, in 0.1.
pub type ScopeText = crate::text::ScopeEntry;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleWire {
    pub role_id: Str<RoleId>,
    /// Absent selects the default rules; `[]` grants nothing.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub grants: Option<Vec<GrantWire>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberWire {
    pub member_id: Str<MemberId>,
    pub role_id: Str<RoleId>,
    /// The member's pool; absent is uncapped.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pool: Option<Str<PoolId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_member_id: Option<Str<MemberId>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConcurrencyWire {
    pub pools: BTreeMap<Str<PoolId>, u32>,
    pub expiry_minutes: u32,
}

/// The one policy format of 0.4 (SPEC §15.6).
pub const POLICY_FORMAT: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyWire {
    /// Always [`POLICY_FORMAT`].
    pub format: u8,
    /// Optional and display-only (SPEC §15.6).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub orchestrator_member_id: Option<Str<MemberId>>,
    /// SPEC §15.6: 0–16 distinct configured members.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub contact_members: Option<Vec<Str<MemberId>>>,
    pub roles: Vec<RoleWire>,
    pub members: Vec<MemberWire>,
    pub concurrency: ConcurrencyWire,
    /// SPEC §14.5: optional in every version, enforced only on `kernel` Swarms.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub spawn_policy: Option<SpawnPolicyWire>,
}

/// `spawn_policy.rate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnRateWire {
    pub window_minutes: u32,
    pub max_spawns: u32,
}

/// `spawn_policy` (`policy.json#/$defs/spawn_policy`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnPolicyWire {
    pub auto_approve: bool,
    pub max_generated_members: u32,
    pub max_depth: u32,
    pub allowed_pools: Vec<Str<PoolId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate: Option<SpawnRateWire>,
    /// Absent means `refuse`; kept absent, so stored digests do not change.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub out_of_policy: Option<Str<OutOfPolicy>>,
}

impl SpawnPolicyWire {
    pub fn to_core(&self) -> Result<swarm_kernel_core::lineage::SpawnPolicy, PolicyWireError> {
        if self.max_generated_members > 256 || self.max_depth > 16 {
            return Err(PolicyWireError::Range);
        }
        let pools = &self.allowed_pools;
        if pools.len() > 64 {
            return Err(PolicyWireError::Size);
        }
        if !unique(pools) {
            return Err(PolicyWireError::Duplicates);
        }
        let rate = match &self.rate {
            None => None,
            Some(r) if !(1..=1440).contains(&r.window_minutes) || r.max_spawns > 1000 => {
                return Err(PolicyWireError::Range);
            }
            Some(r) => Some(swarm_kernel_core::lineage::SpawnRate {
                window_minutes: r.window_minutes,
                max_spawns: r.max_spawns,
            }),
        };
        Ok(swarm_kernel_core::lineage::SpawnPolicy {
            auto_approve: self.auto_approve,
            max_generated_members: self.max_generated_members,
            max_depth: self.max_depth,
            allowed_pools: pools.iter().map(|p| p.0.clone()).collect(),
            rate,
            out_of_policy: self
                .out_of_policy
                .map_or(OutOfPolicy::Refuse, |choice| choice.0),
        })
    }
}

/// Why a wire policy could not become a core [`Policy`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyWireError {
    #[error("unsupported policy format")]
    Format,
    #[error("a list exceeds its size limit or is empty")]
    Size,
    #[error("a scope list contains duplicates")]
    Duplicates,
    #[error("a concurrency value is out of range")]
    Range,
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

fn unique<T: Ord>(items: &[T]) -> bool {
    items.iter().collect::<BTreeSet<_>>().len() == items.len()
}

/// The wire form of a core grant, in the 0.4 names (`policy.json` `grant_v0_4`).
/// `None` only for a value no committed policy can hold.
pub fn grant_from_core(grant: &Grant) -> Option<GrantWire> {
    let kind = grant.kind();
    let wire = match grant.scope_values() {
        Some(scope) => serde_json::json!({"capability": kind, "scope": scope}),
        None if kind == "team.message" => serde_json::json!({"capability": kind, "scope": "*"}),
        None => serde_json::json!({"capability": kind}),
    };
    serde_json::from_value(wire).ok()
}

/// The core grant of a wire grant.
pub fn grant_to_core(grant: &GrantWire) -> Result<Grant, PolicyWireError> {
    let strings = |scope: &Option<Vec<ScopeText>>| -> Result<Option<Vec<String>>, PolicyWireError> {
        match scope {
            None => Ok(None),
            Some(list) if list.is_empty() || list.len() > 256 => Err(PolicyWireError::Size),
            Some(list) => Ok(Some(list.iter().map(|s| s.as_str().to_owned()).collect())),
        }
    };
    let core = match grant {
        GrantWire::Extension(e) => {
            return Ok(Grant::Extension {
                capability: e.capability.0.clone(),
                scope: strings(&e.scope)?,
            });
        }
        GrantWire::Core(core) => core,
    };
    Ok(match core {
        CoreGrantWire::FilesRead { scope } => Grant::FilesRead {
            scope: strings(scope)?,
        },
        CoreGrantWire::FilesWrite { scope } => Grant::FilesWrite {
            scope: strings(scope)?,
        },
        CoreGrantWire::WebFetch { scope } => Grant::WebFetch {
            scope: strings(scope)?,
        },
        CoreGrantWire::Shell {} => Grant::Shell,
        CoreGrantWire::WebSearch {} => Grant::WebSearch,
        CoreGrantWire::SwarmSpawn {} => Grant::SwarmSpawn,
        CoreGrantWire::SwarmTerminate {} => Grant::SwarmTerminate,
        CoreGrantWire::TeamMessage {
            scope: None | Some(MessageScopeWire::Star(_)),
        } => Grant::TeamMessage {
            scope: MessageScope::Any,
        },
        CoreGrantWire::TeamMessage {
            scope: Some(MessageScopeWire::Members(members)),
        } => {
            if members.is_empty() || members.len() > 256 {
                return Err(PolicyWireError::Size);
            }
            if !unique(members) {
                return Err(PolicyWireError::Duplicates);
            }
            Grant::TeamMessage {
                scope: MessageScope::Members(members.iter().map(|m| m.0.clone()).collect()),
            }
        }
    })
}

impl PolicyWire {
    /// Validates sizes and structure and builds the core policy (SPEC §7.1,
    /// §15.6).
    pub fn to_core(&self) -> Result<Policy, PolicyWireError> {
        if self.format != POLICY_FORMAT {
            return Err(PolicyWireError::Format);
        }
        if self.roles.is_empty()
            || self.roles.len() > 256
            || self.members.is_empty()
            || self.members.len() > 256
        {
            return Err(PolicyWireError::Size);
        }
        let c = &self.concurrency;
        let caps = &c.pools;
        if !(1..=swarm_kernel_core::availability::EXPIRY_MAX_MINUTES).contains(&c.expiry_minutes)
            || caps.len() > 64
            || caps.values().any(|v| !(1..=1024).contains(v))
        {
            return Err(PolicyWireError::Range);
        }
        if let Some(contacts) = &self.contact_members
            && contacts.len() > swarm_kernel_core::policy::MAX_CONTACT_MEMBERS
        {
            return Err(PolicyWireError::Size);
        }
        let mut roles = Vec::with_capacity(self.roles.len());
        for role in &self.roles {
            let grants = match &role.grants {
                None => None,
                Some(list) if list.len() > 32 => return Err(PolicyWireError::Size),
                Some(list) => Some(
                    list.iter()
                        .map(grant_to_core)
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            };
            roles.push(Role {
                id: role.role_id.0.clone(),
                grants,
            });
        }
        let mut members = Vec::with_capacity(self.members.len());
        for m in &self.members {
            members.push(Member {
                id: m.member_id.0.clone(),
                role: m.role_id.0.clone(),
                pool: m.pool.as_ref().map(|p| p.0.clone()),
                origin: match &m.parent_member_id {
                    Some(parent) => MemberOrigin::Generated {
                        parent: parent.0.clone(),
                    },
                    None => MemberOrigin::Configured,
                },
            });
        }
        let concurrency = Concurrency {
            pools: caps.iter().map(|(k, v)| (k.0.clone(), *v)).collect(),
            expiry_minutes: c.expiry_minutes,
        };
        let spawn_policy = self
            .spawn_policy
            .as_ref()
            .map(SpawnPolicyWire::to_core)
            .transpose()?;
        Ok(Policy::new(PolicyParts {
            orchestrator: self.orchestrator_member_id.as_ref().map(|o| o.0.clone()),
            roles,
            members,
            concurrency,
            spawn_policy,
            contact_members: self
                .contact_members
                .iter()
                .flatten()
                .map(|m| m.0.clone())
                .collect(),
        })?)
    }

    /// `"sha256:" + hex(SHA-256(JCS(policy)))` (SPEC §7.1).
    ///
    /// The policy contains only objects, arrays, strings without control characters,
    /// booleans and integers, and every key is ASCII. For that subset, `serde_json`
    /// output of a `Value` (whose maps are sorted `BTreeMap`s, compact, lowercase
    /// `\u` escapes) is exactly the RFC 8785 canonical form.
    pub fn digest(&self) -> Result<Digest, serde_json::Error> {
        let value = serde_json::to_value(self)?;
        let bytes = serde_json::to_vec(&value)?;
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        Ok(Digest::sha256(&hash))
    }
}

// ---------------------------------------------------------------- methods

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCommitParams {
    pub swarm_id: Str<SwarmId>,
    pub expected_revision: Uint53,
    pub digest: Digest,
    pub policy: PolicyWire,
    pub operation_id: Str<OperationId>,
    /// The Apply plan (required on `kernel` Swarms, refused on `native` ones;
    /// SPEC §14.8).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub plan: Option<Vec<crate::lifecycle::PlanEntryWire>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub publication: Option<crate::ext_paseo::plan::PublicationWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub workspace: Option<crate::ext_paseo::plan::WorkspaceWire>,
}

impl PolicyCommitParams {
    /// Whether the request carries any plan field.
    pub fn has_plan_fields(&self) -> bool {
        self.plan.is_some() || self.publication.is_some() || self.workspace.is_some()
    }
}

impl Limits for PolicyCommitParams {
    /// `plan` at most 512 entries, each following the `plan_entry` `allOf`;
    /// `publication` and `workspace` require `plan` (`dependentRequired`), and no
    /// attachment declares the kind `none`.
    fn within_limits(&self) -> bool {
        let kinds = [
            self.publication.as_ref().map(|p| &p.binding_kind.0),
            self.workspace.as_ref().map(|w| &w.binding_kind.0),
        ];
        if kinds.into_iter().flatten().any(BindingKind::is_none) {
            return false;
        }
        match &self.plan {
            None => self.publication.is_none() && self.workspace.is_none(),
            Some(plan) => {
                plan.len() <= crate::lifecycle::MAX_PLAN_ENTRIES
                    && plan
                        .iter()
                        .all(crate::lifecycle::PlanEntryWire::is_well_formed)
            }
        }
    }
}

/// `registration_v0_4` (SPEC §15.5): the natural key of `paseo.swarm.register`, plus a
/// title and the Project location recorded as opaque data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRegistrationWire {
    pub locator: Locator,
    pub team_id: Str<TeamId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub title: Option<ThreadTitle>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub placement: Option<crate::text::OpaqueRef>,
}

/// `swarm.create.params` (SPEC §15.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmCreateParams {
    pub operation_id: Str<OperationId>,
    pub registration: CreateRegistrationWire,
    pub policy: PolicyWire,
    /// `create` entries only; the action and kind rules are the service's
    /// (`invalid_params` / `plan_invalid`, SPEC §15.5).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub plan: Option<Vec<crate::lifecycle::PlanEntryWire>>,
}

impl Limits for SwarmCreateParams {
    /// `plan` at most 512 entries (`maxItems`).
    fn within_limits(&self) -> bool {
        self.plan
            .as_ref()
            .is_none_or(|p| p.len() <= crate::lifecycle::MAX_PLAN_ENTRIES)
    }
}

/// `swarm.create.result` (SPEC §15.5): `policy_revision` is always 1 and
/// `lineage_revision` always 0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmCreateResult {
    pub project_id: Str<ProjectId>,
    pub swarm_id: Str<SwarmId>,
    pub policy_revision: Positive,
    pub lineage_revision: Uint53,
    pub intents: Vec<crate::lifecycle::MemberIntentWire>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCommitResult {
    pub revision: Positive,
    pub policy_digest: Digest,
    /// `kernel` Swarms: the lineage revision after the commit.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub lineage_revision: Option<Uint53>,
    /// Present when the request carried a plan (SPEC §14.8).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub intents: Option<Vec<crate::lifecycle::MemberIntentWire>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyGetParams {
    pub swarm_id: Str<SwarmId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyGetResult {
    pub revision: Positive,
    pub digest: Digest,
    pub policy_digest: Digest,
    pub policy: PolicyWire,
    pub committed_at_ms: Uint53,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionBindParams {
    pub swarm_id: Str<SwarmId>,
    pub member_id: Str<MemberId>,
    pub binding: DriverBinding,
    pub operation_id: Str<OperationId>,
    /// Required on `kernel` Swarms: the `dispatching` `create`, `reset` or
    /// `rebind` intent this bind completes (SPEC §14.3).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub intent_id: Option<Str<swarm_kernel_core::ids::IntentId>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionBindResult {
    pub session: SessionRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub revoked: Option<SessionRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageSendParams {
    pub swarm_id: Str<SwarmId>,
    pub from: SessionRef,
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

/// Always `"admitted"` on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmittedState {
    Admitted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageSendResult {
    pub message_id: MessageIdWire,
    pub delivery_id: Str<DeliveryId>,
    pub state: AdmittedState,
    pub duplicate: bool,
    /// SPEC §14.15: not for an `available` recipient, and only with the capability.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient_availability: Option<crate::availability::RecipientAvailability>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageGetParams {
    pub message_id: MessageIdWire,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub viewer: Option<SessionRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageGetResult {
    pub message: MessageRecord,
    /// What the answer is based on (SPEC §14.11).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub as_of: Option<crate::lifecycle::AsOf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageListParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub viewer: Option<SessionRef>,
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

impl MessageListParams {
    pub const DEFAULT_LIMIT: u8 = 50;
    pub const MAX_LIMIT: u8 = 200;

    pub fn limit_valid(&self) -> bool {
        self.limit
            .is_none_or(|l| (1..=Self::MAX_LIMIT).contains(&l))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageListResult {
    pub messages: Vec<MessageRecord>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<Cursor>,
    /// What the page is based on (SPEC §14.11).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub as_of: Option<crate::lifecycle::AsOf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverLeaseParams {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max: Option<u8>,
}

impl DriverLeaseParams {
    pub const DEFAULT_MAX: u8 = 16;
    pub const MAX: u8 = 64;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRecipient {
    pub member_id: Str<MemberId>,
    pub session: SessionRef,
    pub binding: DriverBinding,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub delivery_id: Str<DeliveryId>,
    pub lease_epoch: Positive,
    pub lease_ttl_ms: Uint53,
    pub message: MessageRecord,
    pub recipient: LeaseRecipient,
    /// The attachment this lease was given to, which fences it (SPEC §15.4).
    pub attach_epoch: Uint53,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverLeaseResult {
    pub leases: Vec<Lease>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    HandedOff {},
    Refused {
        retryable: bool,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        reason: Option<Reason>,
    },
    Uncertain {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        reason: Option<Reason>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverReportParams {
    pub delivery_id: Str<DeliveryId>,
    pub lease_epoch: Positive,
    pub outcome: Outcome,
}

/// The state of a delivery with both marks, each only when it is there (SPEC §15.16).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToldState {
    pub state: StateWire,
    /// A lease may have delivered it (SPEC §8).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub outcome_unknown: bool,
    /// The recipient may have read it, which the state does not say (SPEC §15.9).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub exposed: bool,
}

pub type DriverReportResult = ToldState;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OccupancyState {
    Running,
    AwaitingPermission,
    Initializing,
    Idle,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionOccupancy {
    pub session: SessionRef,
    pub state: OccupancyState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    HandedOff,
    /// Only with a durable record of a definite, non-retryable refusal (SPEC §7.1).
    Refused,
    /// Only with a durable pre-handoff record showing no harness call (SPEC §7.1).
    NotAttempted,
    Unknown,
}

impl Evidence {
    /// The delivery event this evidence produces (SPEC §7.1 reconcile table).
    pub const fn event(self) -> swarm_kernel_core::delivery::DeliveryEvent {
        use swarm_kernel_core::delivery::DeliveryEvent as E;
        match self {
            Evidence::HandedOff => E::ReconcileHandedOff,
            Evidence::Refused => E::ReconcileRefused,
            Evidence::NotAttempted => E::ReconcileNotAttempted,
            Evidence::Unknown => E::ReconcileUnknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryEvidence {
    pub delivery_id: Str<DeliveryId>,
    pub lease_epoch: Positive,
    pub evidence: Evidence,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverReconcileParams {
    pub sessions: Vec<SessionOccupancy>,
    pub deliveries: Vec<DeliveryEvidence>,
    /// Evidence per open lifecycle-intent lease (SPEC §14.7).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub intents: Option<Vec<crate::lifecycle::IntentEvidenceWire>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedDelivery {
    pub delivery_id: Str<DeliveryId>,
    pub state: StateWire,
    /// As in [`ToldState`].
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub outcome_unknown: bool,
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub exposed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverReconcileResult {
    pub resolved: Vec<ResolvedDelivery>,
    pub stale_sessions: Vec<SessionRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverOccupancyParams {
    pub sessions: Vec<SessionOccupancy>,
}

pub type DriverOccupancyResult = Empty;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveAction {
    Abandon,
    Cancel,
    Requeue,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryResolveParams {
    pub swarm_id: Str<SwarmId>,
    pub delivery_id: Str<DeliveryId>,
    pub action: ResolveAction,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub accept_duplicate: Option<bool>,
    pub operation_id: Str<OperationId>,
}

pub type DeliveryResolveResult = ToldState;

// ---------------------------------------------------------------- events

pub type DeliveryAvailableParams = Empty;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageStateParams {
    pub message_id: MessageIdWire,
    pub delivery_id: Str<DeliveryId>,
    pub state: StateWire,
    pub outcome_unknown: bool,
    /// It waited or ran under a session that ended (SPEC §15.9).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub stranded: bool,
    /// The rotation of a leaked driver token took it out of the inbox (SPEC §12.2).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub withdrawn: bool,
    /// The recipient may have read it, which the state does not say (SPEC §15.9).
    #[serde(default, deserialize_with = "marked", skip_serializing_if = "unmarked")]
    pub exposed: bool,
}

// ---------------------------------------------------------------- list limits

/// Size rules the schemas express with `minItems`/`maxItems`/`uniqueItems` that serde
/// types cannot: checked after typed parsing, failing with `invalid_params`.
pub trait Limits {
    fn within_limits(&self) -> bool;
}

impl Limits for DriverReconcileParams {
    fn within_limits(&self) -> bool {
        self.sessions.len() <= 1024
            && self.deliveries.len() <= 1024
            && self.intents.as_ref().is_none_or(|i| i.len() <= 1024)
    }
}

impl Limits for DriverOccupancyParams {
    fn within_limits(&self) -> bool {
        (1..=1024).contains(&self.sessions.len())
    }
}

impl Limits for DriverLeaseParams {
    fn within_limits(&self) -> bool {
        self.max.is_none_or(|m| (1..=Self::MAX).contains(&m))
    }
}

impl Limits for MessageListParams {
    fn within_limits(&self) -> bool {
        self.limit_valid()
    }
}

impl Limits for DeliveryResolveParams {
    /// `accept_duplicate` means something for `requeue` alone.
    fn within_limits(&self) -> bool {
        self.action == ResolveAction::Requeue || self.accept_duplicate.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The store checks the session owner invariant on these exact bytes, without a
    /// JSON parser (Lead #330 Q4): a pull-only binding is written as
    /// `{"kind":"none","handle":<session_id>}`, and no other binding starts with
    /// `{"kind":"none",`.
    #[test]
    fn a_pull_only_binding_is_written_as_the_store_expects() {
        use swarm_kernel_core::binding::{
            Binding, binding_bytes_pull_only, pull_only_binding_bytes,
        };
        use swarm_kernel_core::ids::SessionId;
        let id = SessionId::from_u128(7);
        let pull = DriverBinding::from_core(&Binding::pull_only(&id).unwrap());
        assert_eq!(
            serde_json::to_vec(&pull).unwrap(),
            pull_only_binding_bytes(&id)
        );
        for b in [
            DriverBinding {
                kind: Str("paseo".parse().unwrap()),
                handle: Str("agent-1".parse().unwrap()),
            },
            serde_json::from_str::<DriverBinding>(r#"{"kind":"com.example.x","handle":"h"}"#)
                .unwrap(),
        ] {
            assert!(!binding_bytes_pull_only(&serde_json::to_vec(&b).unwrap()));
        }
    }

    fn policy_json() -> &'static str {
        r#"{
          "format": 2,
          "orchestrator_member_id": "lead",
          "roles": [
            {"role_id": "lead"},
            {"role_id": "dev", "grants": []},
            {"role_id": "child", "grants": [
              {"capability": "team.message", "scope": ["lead", "future-member"]},
              {"capability": "team.message", "scope": "*"},
              {"capability": "paseo:read", "scope": ["list_models"]},
              {"capability": "files.read", "scope": ["src/**"]},
              {"capability": "shell"}
            ]}
          ],
          "members": [
            {"member_id": "lead", "role_id": "lead", "pool": "claude"},
            {"member_id": "dev", "role_id": "dev", "pool": "codex"},
            {"member_id": "kid", "role_id": "child", "pool": "claude", "parent_member_id": "lead"}
          ],
          "concurrency": {"pools": {"claude": 2}, "expiry_minutes": 30}
        }"#
    }

    #[test]
    fn policy_parses_converts_and_keeps_absent_versus_empty_grants() {
        let wire: PolicyWire = serde_json::from_str(policy_json()).unwrap();
        let policy = wire.to_core().unwrap();
        let lead = MemberId::parse("lead").unwrap();
        let dev = MemberId::parse("dev").unwrap();
        assert_eq!(policy.member_role(&lead).unwrap().grants, None);
        assert_eq!(policy.member_role(&dev).unwrap().grants, Some(vec![]));
        assert!(
            policy
                .member(&MemberId::parse("kid").unwrap())
                .unwrap()
                .is_generated()
        );
    }

    #[test]
    fn policy_rejections() {
        let base: serde_json::Value = serde_json::from_str(policy_json()).unwrap();
        let mutate = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = base.clone();
            f(&mut v);
            serde_json::from_value::<PolicyWire>(v)
                .map_err(|_| ())
                .and_then(|w| w.to_core().map(|_| ()).map_err(|_| ()))
        };
        assert!(mutate(&|_| {}).is_ok());
        assert!(mutate(&|v| v["format"] = 1.into()).is_err());
        assert!(
            mutate(&|v| v["roles"][0]["grants"] = serde_json::Value::Null).is_err(),
            "null is not absent"
        );
        assert!(
            mutate(&|v| v["roles"][0]["extra"] = 1.into()).is_err(),
            "unknown member"
        );
        assert!(
            mutate(
                &|v| v["roles"][1]["grants"] = serde_json::json!([{"capability": "paseo.manage"}])
            )
            .is_err()
        );
        assert!(
            mutate(&|v| v["roles"][1]["grants"] =
                serde_json::json!([{"capability": "shell", "scope": ["x"]}]))
            .is_err()
        );
        assert!(
            mutate(&|v| v["roles"][1]["grants"] =
                serde_json::json!([{"capability": "team.message", "scope": []}]))
            .is_err()
        );
        assert!(
            mutate(&|v| v["roles"][1]["grants"] =
                serde_json::json!([{"capability": "team.message", "scope": ["a", "a"]}]))
            .is_err()
        );
        assert!(mutate(&|v| v["orchestrator_member_id"] = "ghost".into()).is_err());
        assert!(mutate(&|v| v["members"][2]["parent_member_id"] = "ghost".into()).is_err());
        assert!(mutate(&|v| v["members"][1]["role_id"] = "ghost".into()).is_err());
        assert!(mutate(&|v| v["concurrency"]["expiry_minutes"] = 0.into()).is_err());
        assert!(mutate(&|v| v["concurrency"]["pools"]["claude"] = 0.into()).is_err());
        assert!(
            mutate(&|v| v["members"][1]["member_id"] = "lead".into()).is_err(),
            "duplicate member"
        );
    }

    /// A named change to a policy document.
    type Mutation = (&'static str, Box<dyn Fn(&mut serde_json::Value)>);

    fn policy_v2_json() -> serde_json::Value {
        serde_json::json!({
          "format": 2,
          "contact_members": ["desk"],
          "roles": [
            {"role_id": "lead"},
            {"role_id": "desk", "grants": [{"capability": "team.message"}]},
            {"role_id": "boss", "grants": [
              {"capability": "swarm.terminate"},
              {"capability": "swarm.spawn"},
              {"capability": "acme:read", "scope": ["x", "y"]},
              {"capability": "paseo:read"}
            ]}
          ],
          "members": [
            {"member_id": "lead", "role_id": "lead", "pool": "fast"},
            {"member_id": "desk", "role_id": "desk"},
            {"member_id": "boss", "role_id": "boss", "pool": "slow"}
          ],
          "concurrency": {"pools": {"fast": 2}, "expiry_minutes": 30},
          "spawn_policy": {"auto_approve": true, "max_generated_members": 4,
                           "max_depth": 2, "allowed_pools": ["fast"]}
        })
    }

    fn v2(f: &dyn Fn(&mut serde_json::Value)) -> Result<Policy, String> {
        let mut v = policy_v2_json();
        f(&mut v);
        serde_json::from_value::<PolicyWire>(v)
            .map_err(|e| format!("decode: {e}"))
            .and_then(|w| w.to_core().map_err(|e| format!("core: {e}")))
    }

    /// SPEC §15.6: pools, a member without a pool, no
    /// Orchestrator, contact members, `swarm.terminate` and extension grants decode.
    #[test]
    fn everything_optional_decodes() {
        let p = v2(&|_| {}).unwrap();
        assert_eq!(p.orchestrator(), None);
        let id = |s: &str| MemberId::parse(s).unwrap();
        assert!(p.contact_members().contains(&id("desk")));
        assert_eq!(p.member(&id("desk")).unwrap().pool, None);
        assert_eq!(
            p.member(&id("lead")).unwrap().pool,
            Some(PoolId::parse("fast").unwrap())
        );
        assert_eq!(
            p.concurrency().pools.get(&PoolId::parse("fast").unwrap()),
            Some(&2)
        );
        assert!(
            p.spawn_policy()
                .unwrap()
                .allowed_pools
                .contains(&PoolId::parse("fast").unwrap())
        );
        let boss = p.member_role(&id("boss")).unwrap().grants.clone().unwrap();
        let kinds: Vec<&str> = boss.iter().map(Grant::kind).collect();
        assert_eq!(
            kinds,
            ["swarm.terminate", "swarm.spawn", "acme:read", "paseo:read"]
        );
        assert_eq!(boss[2].scope_values(), Some(vec!["x".into(), "y".into()]));
        // The wire round-trips without adding a field.
        let wire: PolicyWire = serde_json::from_value(policy_v2_json()).unwrap();
        assert_eq!(serde_json::to_value(&wire).unwrap(), policy_v2_json());
        assert!(v2(&|v| v["orchestrator_member_id"] = "lead".into()).is_ok());
    }

    /// Nothing of the removed format 1 is read, and nothing outside its rule.
    #[test]
    fn what_a_policy_may_not_say() {
        use serde_json::json;
        let bad: Vec<Mutation> = vec![
            ("format 1", Box::new(|v| v["format"] = 1.into())),
            ("format 3", Box::new(|v| v["format"] = 3.into())),
            (
                "per_provider",
                Box::new(|v| {
                    v["concurrency"]["per_provider"] = json!({"fast": 1});
                }),
            ),
            (
                "no pools",
                Box::new(|v| {
                    v["concurrency"].as_object_mut().unwrap().remove("pools");
                }),
            ),
            (
                "provider",
                Box::new(|v| v["members"][1]["provider"] = "x".into()),
            ),
            (
                "allowed_providers",
                Box::new(|v| {
                    v["spawn_policy"]["allowed_providers"] = json!([]);
                }),
            ),
            (
                "no allowed_pools",
                Box::new(|v| {
                    v["spawn_policy"]
                        .as_object_mut()
                        .unwrap()
                        .remove("allowed_pools");
                }),
            ),
            (
                "paseo.read",
                Box::new(|v| {
                    v["roles"][1]["grants"] = json!([{"capability": "paseo.read"}]);
                }),
            ),
            (
                "swarm.propose",
                Box::new(|v| {
                    v["roles"][1]["grants"] = json!([{"capability": "swarm.propose"}]);
                }),
            ),
            (
                "bad extension name",
                Box::new(|v| {
                    v["roles"][1]["grants"] = json!([{"capability": "Acme:read"}]);
                }),
            ),
            (
                "unknown core name",
                Box::new(|v| {
                    v["roles"][1]["grants"] = json!([{"capability": "files.delete"}]);
                }),
            ),
            (
                "extension empty scope",
                Box::new(|v| {
                    v["roles"][1]["grants"] = json!([{"capability": "acme:read", "scope": []}]);
                }),
            ),
            (
                "extension extra field",
                Box::new(|v| {
                    v["roles"][1]["grants"] = json!([{"capability": "acme:read", "x": 1}]);
                }),
            ),
            (
                "terminate with scope",
                Box::new(|v| {
                    v["roles"][1]["grants"] =
                        json!([{"capability": "swarm.terminate", "scope": ["a"]}]);
                }),
            ),
            (
                "unknown contact",
                Box::new(|v| v["contact_members"] = json!(["ghost"])),
            ),
            (
                "duplicate contact",
                Box::new(|v| v["contact_members"] = json!(["desk", "desk"])),
            ),
            (
                "17 contacts",
                Box::new(|v| {
                    v["contact_members"] = json!(vec!["desk"; 17]);
                }),
            ),
            (
                "null contacts",
                Box::new(|v| v["contact_members"] = serde_json::Value::Null),
            ),
            (
                "zero pool cap",
                Box::new(|v| v["concurrency"]["pools"]["fast"] = 0.into()),
            ),
            (
                "unknown orchestrator",
                Box::new(|v| v["orchestrator_member_id"] = "ghost".into()),
            ),
        ];
        for (name, f) in &bad {
            assert!(v2(f.as_ref()).is_err(), "{name}");
        }
    }

    #[test]
    fn policy_digest_is_canonical() {
        let a: PolicyWire = serde_json::from_str(policy_json()).unwrap();
        // Same content, different key order and whitespace on input.
        let reordered = policy_json().replace(
            "\"format\": 2,\n          \"orchestrator_member_id\": \"lead\",",
            "\"orchestrator_member_id\": \"lead\", \"format\": 2,",
        );
        let b: PolicyWire = serde_json::from_str(&reordered).unwrap();
        assert_eq!(a.digest().unwrap(), b.digest().unwrap());
        let value = serde_json::to_value(&a).unwrap();
        let text = serde_json::to_string(&value).unwrap();
        assert!(
            text.starts_with("{\"concurrency\":{\"expiry_minutes\":30,"),
            "{text}"
        );
        assert!(!text.contains(' '));
    }

    #[test]
    fn send_params_and_null_handling() {
        let good = r#"{"swarm_id":"swarm_00000000000000000000000001","from":{"session_id":"sess_00000000000000000000000001","epoch":1},
            "to":"lead","thread_id":"t1","summary":"s","body":"b","idempotency_key":"k1"}"#;
        assert!(serde_json::from_str::<MessageSendParams>(good).is_ok());
        let with_null = good.replace("\"summary\"", "\"tag\":null,\"summary\"");
        assert!(serde_json::from_str::<MessageSendParams>(&with_null).is_err());
        let newline = good.replace("\"summary\":\"s\"", "\"summary\":\"a\\nb\"");
        assert!(serde_json::from_str::<MessageSendParams>(&newline).is_err());
        let zero_epoch = good.replace("\"epoch\":1", "\"epoch\":0");
        assert!(serde_json::from_str::<MessageSendParams>(&zero_epoch).is_err());
    }

    #[test]
    fn outcomes_and_limits() {
        let o: Outcome = serde_json::from_str(r#"{"kind":"refused","retryable":true}"#).unwrap();
        assert_eq!(
            o,
            Outcome::Refused {
                retryable: true,
                reason: None
            }
        );
        assert!(
            serde_json::from_str::<Outcome>(r#"{"kind":"handed_off","retryable":true}"#).is_err()
        );
        assert!(serde_json::from_str::<Outcome>(r#"{"kind":"consumed"}"#).is_err());
        // A state since 0.4 (SPEC §15.9), and still no outcome.
        assert_eq!(
            serde_json::from_str::<StateWire>(r#""consumed""#).unwrap(),
            StateWire::Consumed
        );
        let resolve: DeliveryResolveParams = serde_json::from_str(
            r#"{"swarm_id":"swarm_00000000000000000000000001","delivery_id":"dlv_00000000000000000000000001","action":"abandon","accept_duplicate":true,"operation_id":"o"}"#,
        )
        .unwrap();
        assert!(!resolve.within_limits());
        assert!(!DriverLeaseParams { max: Some(65) }.within_limits());
        assert!(DriverLeaseParams { max: None }.within_limits());
    }

    /// A binding is `{kind, handle}` (SPEC §15.4). The shape of 0.3 is refused.
    #[test]
    fn a_binding_has_a_kind_and_a_handle() {
        let read = |v: serde_json::Value| serde_json::from_value::<DriverBinding>(v);
        for good in [
            serde_json::json!({"kind": "acme.chat", "handle": "h-1"}),
            serde_json::json!({"kind": "paseo", "handle": "h".repeat(256)}),
        ] {
            let b = read(good.clone()).unwrap();
            assert_eq!(serde_json::to_value(&b).unwrap(), good);
        }
        for bad in [
            serde_json::json!({"kind": "paseo", "agent_id": "a"}),
            serde_json::json!({"kind": "paseo", "agent_id": "a", "handle": "a"}),
            serde_json::json!({"kind": "paseo", "handle": ""}),
            serde_json::json!({"kind": "paseo", "handle": "h".repeat(257)}),
            serde_json::json!({"kind": "paseo", "handle": "with space"}),
            serde_json::json!({"kind": "Bad", "handle": "h"}),
            serde_json::json!({"kind": "paseo"}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }
}
