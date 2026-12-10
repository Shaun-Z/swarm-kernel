//! The kernel-held policy snapshot (ADR 034149 §3, SPEC §7.1 `policy.commit`).
//!
//! A [`Policy`] can only be built through [`Policy::new`], which enforces the
//! structural rules, so authorization never sees an inconsistent snapshot.

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::{MemberId, ProviderId, RoleId};

/// Scope of a `team.message` grant. Omitted and `"*"` both mean any member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageScope {
    Any,
    /// May name members that do not exist (yet); such entries match nothing.
    Members(BTreeSet<MemberId>),
}

/// The tools a `paseo.read` scope may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaseoReadTool {
    ListProviders,
    ListModels,
    InspectProvider,
}

/// One grant of the T1 vocabulary (ADR 261203-053435). In 0.1 the kernel enforces the
/// Swarm-owned capabilities; harness capabilities are carried for the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grant {
    TeamMessage {
        scope: MessageScope,
    },
    SwarmSpawn,
    SwarmPropose,
    PaseoRead {
        scope: Option<BTreeSet<PaseoReadTool>>,
    },
    FilesRead {
        scope: Option<Vec<String>>,
    },
    FilesWrite {
        scope: Option<Vec<String>>,
    },
    WebFetch {
        scope: Option<Vec<String>>,
    },
    Shell,
    WebSearch,
}

/// The Swarm-owned capabilities that default rules and authorization reason about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Capability {
    TeamMessage,
    SwarmSpawn,
    SwarmPropose,
    PaseoRead,
}

impl Grant {
    pub fn capability(&self) -> Option<Capability> {
        match self {
            Grant::TeamMessage { .. } => Some(Capability::TeamMessage),
            Grant::SwarmSpawn => Some(Capability::SwarmSpawn),
            Grant::SwarmPropose => Some(Capability::SwarmPropose),
            Grant::PaseoRead { .. } => Some(Capability::PaseoRead),
            _ => None,
        }
    }

    /// Discriminant used to compare capabilities across delegation.
    pub fn kind(&self) -> &'static str {
        match self {
            Grant::TeamMessage { .. } => "team.message",
            Grant::SwarmSpawn => "swarm.spawn",
            Grant::SwarmPropose => "swarm.propose",
            Grant::PaseoRead { .. } => "paseo.read",
            Grant::FilesRead { .. } => "files.read",
            Grant::FilesWrite { .. } => "files.write",
            Grant::WebFetch { .. } => "web.fetch",
            Grant::Shell => "shell",
            Grant::WebSearch => "web.search",
        }
    }
}

/// A Role. `grants: None` (omitted) selects the default rules; `Some(vec![])` grants
/// nothing. The two are never conflated (ADR 034149 §3 rule 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    pub id: RoleId,
    pub grants: Option<Vec<Grant>>,
}

/// Whether a member comes from the Team definition or was generated (spawned).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberOrigin {
    Configured,
    /// `parent: None` is a historical generated member without a recorded parent.
    Generated {
        parent: Option<MemberId>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: MemberId,
    pub role: RoleId,
    pub provider: ProviderId,
    pub origin: MemberOrigin,
}

impl Member {
    pub fn parent(&self) -> Option<&MemberId> {
        match &self.origin {
            MemberOrigin::Generated { parent } => parent.as_ref(),
            MemberOrigin::Configured => None,
        }
    }

    pub fn is_generated(&self) -> bool {
        matches!(self.origin, MemberOrigin::Generated { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Concurrency {
    pub per_provider: BTreeMap<ProviderId, u32>,
    pub expiry_minutes: u32,
}

/// Unvalidated parts, as decoded from the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyParts {
    pub orchestrator: MemberId,
    pub roles: Vec<Role>,
    pub members: Vec<Member>,
    pub concurrency: Concurrency,
    /// `spawn_policy` (SPEC §14.5); enforced only on `kernel`-authority Swarms.
    pub spawn_policy: Option<crate::lineage::SpawnPolicy>,
}

/// Why a policy snapshot was rejected (`invalid_params`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("duplicate role_id {0}")]
    DuplicateRole(RoleId),
    #[error("duplicate member_id {0}")]
    DuplicateMember(MemberId),
    #[error("member {member} references unknown role {role}")]
    UnknownRole { member: MemberId, role: RoleId },
    #[error("orchestrator_member_id {0} is not a member")]
    UnknownOrchestrator(MemberId),
    #[error("member {member} has unknown parent {parent}")]
    UnknownParent { member: MemberId, parent: MemberId },
    #[error("the parent links of member {0} form a cycle")]
    ParentCycle(MemberId),
    #[error("concurrency values must be at least 1")]
    Concurrency,
}

/// A validated policy snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    orchestrator: MemberId,
    roles: BTreeMap<RoleId, Role>,
    members: BTreeMap<MemberId, Member>,
    concurrency: Concurrency,
    spawn_policy: Option<crate::lineage::SpawnPolicy>,
}

impl Policy {
    pub fn new(parts: PolicyParts) -> Result<Self, PolicyError> {
        let mut roles = BTreeMap::new();
        for role in parts.roles {
            if roles.contains_key(&role.id) {
                return Err(PolicyError::DuplicateRole(role.id));
            }
            roles.insert(role.id.clone(), role);
        }
        let mut members = BTreeMap::new();
        for member in parts.members {
            if members.contains_key(&member.id) {
                return Err(PolicyError::DuplicateMember(member.id));
            }
            if !roles.contains_key(&member.role) {
                return Err(PolicyError::UnknownRole {
                    member: member.id,
                    role: member.role,
                });
            }
            members.insert(member.id.clone(), member);
        }
        if !members.contains_key(&parts.orchestrator) {
            return Err(PolicyError::UnknownOrchestrator(parts.orchestrator));
        }
        for member in members.values() {
            if let Some(parent) = member.parent()
                && !members.contains_key(parent)
            {
                return Err(PolicyError::UnknownParent {
                    member: member.id.clone(),
                    parent: parent.clone(),
                });
            }
        }
        for start in members.values() {
            let mut seen = BTreeSet::new();
            let mut current = Some(start);
            while let Some(member) = current {
                if !seen.insert(&member.id) {
                    return Err(PolicyError::ParentCycle(start.id.clone()));
                }
                current = member.parent().and_then(|p| members.get(p));
            }
        }
        if parts.concurrency.expiry_minutes == 0
            || parts.concurrency.per_provider.values().any(|v| *v == 0)
        {
            return Err(PolicyError::Concurrency);
        }
        Ok(Self {
            orchestrator: parts.orchestrator,
            roles,
            members,
            concurrency: parts.concurrency,
            spawn_policy: parts.spawn_policy,
        })
    }

    pub fn orchestrator(&self) -> &MemberId {
        &self.orchestrator
    }

    pub fn member(&self, id: &MemberId) -> Option<&Member> {
        self.members.get(id)
    }

    pub fn members(&self) -> impl Iterator<Item = &Member> {
        self.members.values()
    }

    pub fn role(&self, id: &RoleId) -> Option<&Role> {
        self.roles.get(id)
    }

    /// The Role of a member, if both exist.
    pub fn member_role(&self, id: &MemberId) -> Option<&Role> {
        self.member(id).and_then(|m| self.role(&m.role))
    }

    pub fn concurrency(&self) -> &Concurrency {
        &self.concurrency
    }

    /// The stored `spawn_policy`, if any (absent means the defaults, §14.5).
    pub fn spawn_policy(&self) -> Option<&crate::lineage::SpawnPolicy> {
        self.spawn_policy.as_ref()
    }

    /// Whether any member carries `parent_member_id` (refused on `kernel` Swarms,
    /// §14.5 `generated_member_in_policy`).
    pub fn has_generated_members(&self) -> bool {
        self.members.values().any(Member::is_generated)
    }

    /// The member with its Role's grants, as authorization reads it. A member whose
    /// Role is missing (never after [`Policy::new`]) gets no grants: fail closed.
    pub fn entry(&self, id: &MemberId) -> Option<crate::authz::Entry<'_>> {
        let (id, member) = self.members.get_key_value(id)?;
        let grants = match self.role(&member.role) {
            Some(role) => role.grants.as_deref(),
            None => Some(&[][..]),
        };
        Some(crate::authz::Entry {
            id,
            parent: member.parent(),
            generated: member.is_generated(),
            grants,
        })
    }

    /// The snapshot's parts, roles and members in ID order: the input for a derived
    /// snapshot (the shadow lineage overlay), which [`Policy::new`] validates again.
    pub fn to_parts(&self) -> PolicyParts {
        PolicyParts {
            orchestrator: self.orchestrator.clone(),
            roles: self.roles.values().cloned().collect(),
            members: self.members.values().cloned().collect(),
            concurrency: self.concurrency.clone(),
            spawn_policy: self.spawn_policy.clone(),
        }
    }
}

impl crate::authz::Membership for Policy {
    fn orchestrator(&self) -> &MemberId {
        &self.orchestrator
    }

    fn entry(&self, id: &MemberId) -> Option<crate::authz::Entry<'_>> {
        Policy::entry(self, id)
    }
}
