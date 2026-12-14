//! Typed `params` and `result` of every 0.1 method and event (SPEC §7, §9;
//! `kernel/protocol/schema/*.json`). Every struct denies unknown fields and every
//! optional field rejects `null`, matching the schemas' `additionalProperties: false`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ids::{
    DeliveryId, Epoch, IdempotencyKey, MemberId, MessageId, NodeId, OperationId, ProjectId,
    ProviderId, RoleId, Seq, SessionId, SwarmId, TeamId, ThreadId,
};
use swarm_kernel_core::lineage::OutOfPolicy;
use swarm_kernel_core::policy::{
    Concurrency, Grant, Member, MemberOrigin, MessageScope, PaseoReadTool, Policy, PolicyError,
    PolicyParts, Role,
};

use crate::text::{
    Body, Cursor, Digest, Locator, NativeAgentId, Positive, Reason, Str, Summary, ThreadTitle,
    Uint53, present,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverKind {
    Paseo,
}

/// The only place native IDs may appear (SPEC §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverBinding {
    pub kind: DriverKind,
    pub agent_id: NativeAgentId,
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

/// Delivery states on the wire; `consumed` is not part of 0.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateWire {
    Admitted,
    Queued,
    Dispatching,
    HandedOff,
    Uncertain,
    Failed,
    Expired,
}

impl From<DeliveryState> for StateWire {
    fn from(state: DeliveryState) -> Self {
        match state {
            DeliveryState::Admitted => StateWire::Admitted,
            DeliveryState::Queued => StateWire::Queued,
            DeliveryState::Dispatching => StateWire::Dispatching,
            DeliveryState::HandedOff => StateWire::HandedOff,
            DeliveryState::Uncertain => StateWire::Uncertain,
            DeliveryState::Failed => StateWire::Failed,
            DeliveryState::Expired => StateWire::Expired,
        }
    }
}

impl From<StateWire> for DeliveryState {
    fn from(state: StateWire) -> Self {
        match state {
            StateWire::Admitted => DeliveryState::Admitted,
            StateWire::Queued => DeliveryState::Queued,
            StateWire::Dispatching => DeliveryState::Dispatching,
            StateWire::HandedOff => DeliveryState::HandedOff,
            StateWire::Uncertain => DeliveryState::Uncertain,
            StateWire::Failed => DeliveryState::Failed,
            StateWire::Expired => DeliveryState::Expired,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryView {
    pub delivery_id: Str<DeliveryId>,
    pub state: StateWire,
    pub outcome_unknown: bool,
    pub expires_at_ms: Uint53,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaseoReadToolWire {
    ListProviders,
    ListModels,
    InspectProvider,
}

/// One grant; the `capability` member selects the variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "capability", deny_unknown_fields)]
pub enum GrantWire {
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
    #[serde(rename = "swarm.propose")]
    SwarmPropose {},
    #[serde(rename = "swarm.spawn")]
    SwarmSpawn {},
    #[serde(rename = "team.message")]
    TeamMessage {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        scope: Option<MessageScopeWire>,
    },
    #[serde(rename = "paseo.read")]
    PaseoRead {
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        scope: Option<Vec<PaseoReadToolWire>>,
    },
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
    pub provider: Str<ProviderId>,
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
    pub per_provider: BTreeMap<Str<ProviderId>, u32>,
    pub expiry_minutes: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyWire {
    pub format: u8,
    pub orchestrator_member_id: Str<MemberId>,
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
    pub allowed_providers: Vec<Str<ProviderId>>,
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
        if self.allowed_providers.len() > 64 {
            return Err(PolicyWireError::Size);
        }
        if !unique(&self.allowed_providers) {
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
            allowed_providers: self.allowed_providers.iter().map(|p| p.0.clone()).collect(),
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

pub fn grant_to_core(grant: &GrantWire) -> Result<Grant, PolicyWireError> {
    let strings = |scope: &Option<Vec<ScopeText>>| -> Result<Option<Vec<String>>, PolicyWireError> {
        match scope {
            None => Ok(None),
            Some(list) if list.is_empty() || list.len() > 256 => Err(PolicyWireError::Size),
            Some(list) => Ok(Some(list.iter().map(|s| s.as_str().to_owned()).collect())),
        }
    };
    Ok(match grant {
        GrantWire::FilesRead { scope } => Grant::FilesRead {
            scope: strings(scope)?,
        },
        GrantWire::FilesWrite { scope } => Grant::FilesWrite {
            scope: strings(scope)?,
        },
        GrantWire::WebFetch { scope } => Grant::WebFetch {
            scope: strings(scope)?,
        },
        GrantWire::Shell {} => Grant::Shell,
        GrantWire::WebSearch {} => Grant::WebSearch,
        GrantWire::SwarmPropose {} => Grant::SwarmPropose,
        GrantWire::SwarmSpawn {} => Grant::SwarmSpawn,
        GrantWire::TeamMessage {
            scope: None | Some(MessageScopeWire::Star(_)),
        } => Grant::TeamMessage {
            scope: MessageScope::Any,
        },
        GrantWire::TeamMessage {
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
        GrantWire::PaseoRead { scope: None } => Grant::PaseoRead { scope: None },
        GrantWire::PaseoRead { scope: Some(tools) } => {
            if tools.is_empty() {
                return Err(PolicyWireError::Size);
            }
            if !unique(tools) {
                return Err(PolicyWireError::Duplicates);
            }
            let tools = tools
                .iter()
                .map(|t| match t {
                    PaseoReadToolWire::ListProviders => PaseoReadTool::ListProviders,
                    PaseoReadToolWire::ListModels => PaseoReadTool::ListModels,
                    PaseoReadToolWire::InspectProvider => PaseoReadTool::InspectProvider,
                })
                .collect();
            Grant::PaseoRead { scope: Some(tools) }
        }
    })
}

impl PolicyWire {
    /// Validates sizes and structure and builds the core policy (SPEC §7.1).
    pub fn to_core(&self) -> Result<Policy, PolicyWireError> {
        if self.format != 1 {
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
        if !(1..=10_080).contains(&c.expiry_minutes)
            || c.per_provider.len() > 64
            || c.per_provider.values().any(|v| !(1..=1024).contains(v))
        {
            return Err(PolicyWireError::Range);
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
        let members = self
            .members
            .iter()
            .map(|m| Member {
                id: m.member_id.0.clone(),
                role: m.role_id.0.clone(),
                provider: m.provider.0.clone(),
                origin: match &m.parent_member_id {
                    Some(parent) => MemberOrigin::Generated {
                        parent: Some(parent.0.clone()),
                    },
                    None => MemberOrigin::Configured,
                },
            })
            .collect();
        let concurrency = Concurrency {
            per_provider: c
                .per_provider
                .iter()
                .map(|(k, v)| (k.0.clone(), *v))
                .collect(),
            expiry_minutes: c.expiry_minutes,
        };
        let spawn_policy = self
            .spawn_policy
            .as_ref()
            .map(SpawnPolicyWire::to_core)
            .transpose()?;
        Ok(Policy::new(PolicyParts {
            orchestrator: self.orchestrator_member_id.0.clone(),
            roles,
            members,
            concurrency,
            spawn_policy,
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
pub struct SwarmRegisterParams {
    pub locator: Locator,
    pub team_id: Str<TeamId>,
    pub operation_id: Str<OperationId>,
    /// 0.3 only (SPEC §14.2): opaque refs recorded with a newly created Swarm.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub registration: Option<crate::authority::RegistrationWire>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmRegisterResult {
    pub project_id: Str<ProjectId>,
    pub swarm_id: Str<SwarmId>,
    pub created: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCommitParams {
    pub swarm_id: Str<SwarmId>,
    pub expected_revision: Uint53,
    pub digest: Digest,
    pub policy: PolicyWire,
    pub operation_id: Str<OperationId>,
    /// The Apply plan (0.3; required on `kernel` Swarms, refused on `native` ones;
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
    pub publication: Option<crate::lifecycle::PublicationWire>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub workspace: Option<crate::lifecycle::WorkspaceWire>,
}

impl PolicyCommitParams {
    /// Whether the request carries any 0.3 plan field.
    pub fn has_plan_fields(&self) -> bool {
        self.plan.is_some() || self.publication.is_some() || self.workspace.is_some()
    }
}

impl Limits for PolicyCommitParams {
    /// `plan` at most 512 entries, each following the `plan_entry` `allOf`;
    /// `publication` and `workspace` require `plan` (`dependentRequired`).
    fn within_limits(&self) -> bool {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCommitResult {
    pub revision: Positive,
    pub policy_digest: Digest,
    /// 0.3, `kernel` Swarms: the lineage revision after the commit.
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
    /// 0.3, required on `kernel` Swarms: the `dispatching` `create`, `reset` or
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
    /// 0.3 sessions only (SPEC §14.11); absent, never null, in lower sessions.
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
    /// 0.3 sessions only (SPEC §14.11): one per page.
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateResult {
    pub state: StateWire,
}

pub type DriverReportResult = StateResult;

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
    /// 0.3: evidence per open lifecycle-intent lease (SPEC §14.7).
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

pub type DeliveryResolveResult = StateResult;

// ---------------------------------------------------------------- events

pub type DeliveryAvailableParams = Empty;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageStateParams {
    pub message_id: MessageIdWire,
    pub delivery_id: Str<DeliveryId>,
    pub state: StateWire,
    pub outcome_unknown: bool,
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
    /// `accept_duplicate` is meaningless for `abandon` and must be absent.
    fn within_limits(&self) -> bool {
        !(self.action == ResolveAction::Abandon && self.accept_duplicate.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_json() -> &'static str {
        r#"{
          "format": 1,
          "orchestrator_member_id": "lead",
          "roles": [
            {"role_id": "lead"},
            {"role_id": "dev", "grants": []},
            {"role_id": "child", "grants": [
              {"capability": "team.message", "scope": ["lead", "future-member"]},
              {"capability": "team.message", "scope": "*"},
              {"capability": "paseo.read", "scope": ["list_models"]},
              {"capability": "files.read", "scope": ["src/**"]},
              {"capability": "shell"}
            ]}
          ],
          "members": [
            {"member_id": "lead", "role_id": "lead", "provider": "claude"},
            {"member_id": "dev", "role_id": "dev", "provider": "codex"},
            {"member_id": "kid", "role_id": "child", "provider": "claude", "parent_member_id": "lead"}
          ],
          "concurrency": {"per_provider": {"claude": 2}, "expiry_minutes": 30}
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
        assert!(mutate(&|v| v["format"] = 2.into()).is_err());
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
        assert!(mutate(&|v| v["concurrency"]["per_provider"]["claude"] = 0.into()).is_err());
        assert!(
            mutate(&|v| v["members"][1]["member_id"] = "lead".into()).is_err(),
            "duplicate member"
        );
    }

    #[test]
    fn policy_digest_is_canonical() {
        let a: PolicyWire = serde_json::from_str(policy_json()).unwrap();
        // Same content, different key order and whitespace on input.
        let reordered = policy_json().replace(
            "\"format\": 1,\n          \"orchestrator_member_id\": \"lead\",",
            "\"orchestrator_member_id\": \"lead\", \"format\": 1,",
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
        assert!(serde_json::from_str::<StateWire>(r#""consumed""#).is_err());
        let resolve: DeliveryResolveParams = serde_json::from_str(
            r#"{"swarm_id":"swarm_00000000000000000000000001","delivery_id":"dlv_00000000000000000000000001","action":"abandon","accept_duplicate":true,"operation_id":"o"}"#,
        )
        .unwrap();
        assert!(!resolve.within_limits());
        assert!(!DriverLeaseParams { max: Some(65) }.within_limits());
        assert!(DriverLeaseParams { max: None }.within_limits());
    }
}
