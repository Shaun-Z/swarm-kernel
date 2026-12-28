//! The kernel-held policy snapshot (ADR 034149 §3, SPEC §7.1 `policy.commit`,
//! SPEC §15.6).
//!
//! A [`Policy`] can only be built through [`Policy::new`], which enforces the
//! structural rules, so authorization never sees an inconsistent snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::ids::{MemberId, PoolId, RoleId};

/// Scope of a `team.message` grant. Omitted and `"*"` both mean any member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageScope {
    Any,
    /// May name members that do not exist (yet); such entries match nothing.
    Members(BTreeSet<MemberId>),
}

/// An extension capability name, `<namespace>:<name>` (SPEC §15.6): `namespace`
/// `^[a-z][a-z0-9-]{0,31}$` and `name` `^[a-z][a-z0-9._-]{0,63}$`. The kernel never
/// interprets it: it checks presence and delegation only.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionCapability(String);

impl ExtensionCapability {
    pub fn parse(text: &str) -> Option<Self> {
        let (namespace, name) = text.split_once(':')?;
        let valid = |part: &str, max: usize, extra: &[u8]| {
            let bytes = part.as_bytes();
            matches!(bytes.first(), Some(b'a'..=b'z'))
                && bytes.len() <= max
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || extra.contains(b))
        };
        (valid(namespace, 32, b"-") && valid(name, 64, b"._-")).then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A string that is not an extension capability name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid extension capability name")]
pub struct InvalidCapabilityName;

impl std::str::FromStr for ExtensionCapability {
    type Err = InvalidCapabilityName;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text).ok_or(InvalidCapabilityName)
    }
}

impl fmt::Display for ExtensionCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One grant. Core capabilities (SPEC §15.6) are variants; every other capability is
/// an [`ExtensionCapability`]. `files.*`, `web.*` and `shell` are harness-enforced:
/// the kernel records them and checks only their presence (§14.11 (b)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grant {
    TeamMessage {
        scope: MessageScope,
    },
    SwarmSpawn,
    /// Terminate generated members along the chain (SPEC §15.6).
    SwarmTerminate,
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
    Extension {
        capability: ExtensionCapability,
        scope: Option<Vec<String>>,
    },
}

/// The core capability names that omitted grants imply (SPEC §15.6):
/// every core capability except `swarm.spawn` and `swarm.terminate`, unscoped, and
/// no extension capability.
pub const IMPLIED_BY_OMITTED: [&str; 6] = [
    "team.message",
    "shell",
    "web.search",
    "web.fetch",
    "files.read",
    "files.write",
];

/// Every core capability name (SPEC §15.6).
pub const CORE_CAPABILITIES: [&str; 8] = [
    "team.message",
    "swarm.spawn",
    "swarm.terminate",
    "shell",
    "web.search",
    "web.fetch",
    "files.read",
    "files.write",
];

impl Grant {
    /// The capability name this grant gives: a core name, or the extension name.
    pub fn kind(&self) -> &str {
        match self {
            Grant::TeamMessage { .. } => "team.message",
            Grant::SwarmSpawn => "swarm.spawn",
            Grant::SwarmTerminate => "swarm.terminate",
            Grant::FilesRead { .. } => "files.read",
            Grant::FilesWrite { .. } => "files.write",
            Grant::WebFetch { .. } => "web.fetch",
            Grant::Shell => "shell",
            Grant::WebSearch => "web.search",
            Grant::Extension { capability, .. } => capability.as_str(),
        }
    }

    /// The grant's scope as strings; `None` = unscoped (omitted or `"*"`).
    pub fn scope_values(&self) -> Option<Vec<String>> {
        match self {
            Grant::TeamMessage {
                scope: MessageScope::Members(m),
            } => Some(m.iter().map(|m| m.as_str().to_owned()).collect()),
            Grant::FilesRead { scope: Some(s) }
            | Grant::FilesWrite { scope: Some(s) }
            | Grant::WebFetch { scope: Some(s) }
            | Grant::Extension { scope: Some(s), .. } => Some(s.clone()),
            _ => None,
        }
    }

    /// Whether the grant holds its capability for `wanted`: it is unscoped, or its scope has
    /// exactly this value. The same answer as [`Self::scope_values`] gives, without a copy of
    /// the scope: a list of members asks this for each of them.
    pub fn covers(&self, wanted: &str) -> bool {
        match self {
            Grant::TeamMessage {
                scope: MessageScope::Members(m),
            } => MemberId::parse(wanted).is_ok_and(|id| m.contains(&id)),
            Grant::FilesRead { scope: Some(s) }
            | Grant::FilesWrite { scope: Some(s) }
            | Grant::WebFetch { scope: Some(s) }
            | Grant::Extension { scope: Some(s), .. } => s.iter().any(|v| v == wanted),
            // Named one by one: a new kind of grant says here what its scope means.
            Grant::TeamMessage {
                scope: MessageScope::Any,
            }
            | Grant::FilesRead { scope: None }
            | Grant::FilesWrite { scope: None }
            | Grant::WebFetch { scope: None }
            | Grant::Extension { scope: None, .. }
            | Grant::SwarmSpawn
            | Grant::SwarmTerminate
            | Grant::Shell
            | Grant::WebSearch => true,
        }
    }

    /// The same capability with `scope` (`None` = unscoped). A capability without
    /// scopes ignores it, and a value that is no member ID is left out of
    /// `team.message`.
    pub fn scoped(&self, scope: Option<Vec<String>>) -> Grant {
        match self {
            Grant::TeamMessage { .. } => Grant::TeamMessage {
                scope: scope.map_or(MessageScope::Any, |s| {
                    MessageScope::Members(
                        s.iter().filter_map(|m| MemberId::parse(m).ok()).collect(),
                    )
                }),
            },
            Grant::FilesRead { .. } => Grant::FilesRead { scope },
            Grant::FilesWrite { .. } => Grant::FilesWrite { scope },
            Grant::WebFetch { .. } => Grant::WebFetch { scope },
            Grant::Extension { capability, .. } => Grant::Extension {
                capability: capability.clone(),
                scope,
            },
            Grant::SwarmSpawn | Grant::SwarmTerminate | Grant::Shell | Grant::WebSearch => {
                self.clone()
            }
        }
    }

    /// An unscoped grant of a core capability name; `None` for any other name.
    pub fn unscoped_core(kind: &str) -> Option<Grant> {
        Some(match kind {
            "team.message" => Grant::TeamMessage {
                scope: MessageScope::Any,
            },
            "swarm.spawn" => Grant::SwarmSpawn,
            "swarm.terminate" => Grant::SwarmTerminate,
            "files.read" => Grant::FilesRead { scope: None },
            "files.write" => Grant::FilesWrite { scope: None },
            "web.fetch" => Grant::WebFetch { scope: None },
            "shell" => Grant::Shell,
            "web.search" => Grant::WebSearch,
            _ => return None,
        })
    }

    /// What omitted grants imply, as an explicit list (SPEC §15.6).
    pub fn implied_by_omitted() -> Vec<Grant> {
        IMPLIED_BY_OMITTED
            .iter()
            .filter_map(|k| Grant::unscoped_core(k))
            .collect()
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
    Generated { parent: MemberId },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: MemberId,
    pub role: RoleId,
    /// The concurrency pool; `None` is uncapped.
    pub pool: Option<PoolId>,
    pub origin: MemberOrigin,
}

impl Member {
    pub fn parent(&self) -> Option<&MemberId> {
        match &self.origin {
            MemberOrigin::Generated { parent } => Some(parent),
            MemberOrigin::Configured => None,
        }
    }

    pub fn is_generated(&self) -> bool {
        matches!(self.origin, MemberOrigin::Generated { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Concurrency {
    /// Caps per pool. A pool absent here is uncapped.
    pub pools: BTreeMap<PoolId, u32>,
    pub expiry_minutes: u32,
}

/// Unvalidated parts, as decoded from the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyParts {
    /// Optional and display-only: no rule reads it.
    pub orchestrator: Option<MemberId>,
    pub roles: Vec<Role>,
    pub members: Vec<Member>,
    pub concurrency: Concurrency,
    /// `spawn_policy` (SPEC §14.5); enforced only on `kernel`-authority Swarms.
    pub spawn_policy: Option<crate::lineage::SpawnPolicy>,
    /// `contact_members` (SPEC §15.6).
    pub contact_members: Vec<MemberId>,
}

/// At most this many `contact_members` (SPEC §15.11).
pub const MAX_CONTACT_MEMBERS: usize = 16;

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
    #[error("contact_members lists {0} twice")]
    DuplicateContact(MemberId),
    #[error("contact_members has more than 16 entries")]
    TooManyContacts,
    #[error("contact_members entry {0} is not a configured member of the policy")]
    UnknownContact(MemberId),
}

/// A validated policy snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    orchestrator: Option<MemberId>,
    roles: BTreeMap<RoleId, Role>,
    members: BTreeMap<MemberId, Member>,
    concurrency: Concurrency,
    spawn_policy: Option<crate::lineage::SpawnPolicy>,
    contact_members: BTreeSet<MemberId>,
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
        if let Some(o) = &parts.orchestrator
            && !members.contains_key(o)
        {
            return Err(PolicyError::UnknownOrchestrator(o.clone()));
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
            || parts.concurrency.pools.values().any(|v| *v == 0)
        {
            return Err(PolicyError::Concurrency);
        }
        let mut contact_members = BTreeSet::new();
        if parts.contact_members.len() > MAX_CONTACT_MEMBERS {
            return Err(PolicyError::TooManyContacts);
        }
        for contact in parts.contact_members {
            if !members.get(&contact).is_some_and(|m| !m.is_generated()) {
                return Err(PolicyError::UnknownContact(contact));
            }
            if !contact_members.insert(contact.clone()) {
                return Err(PolicyError::DuplicateContact(contact));
            }
        }
        Ok(Self {
            orchestrator: parts.orchestrator,
            roles,
            members,
            concurrency: parts.concurrency,
            spawn_policy: parts.spawn_policy,
            contact_members,
        })
    }

    /// The Orchestrator: optional and display-only, no rule reads it (SPEC §15.6).
    pub fn orchestrator(&self) -> Option<&MemberId> {
        self.orchestrator.as_ref()
    }

    /// `contact_members` (SPEC §15.6).
    pub fn contact_members(&self) -> &BTreeSet<MemberId> {
        &self.contact_members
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
            contact_members: self.contact_members.iter().cloned().collect(),
        }
    }
}

impl crate::authz::Membership for Policy {
    fn is_contact(&self, id: &MemberId) -> bool {
        self.contact_members.contains(id)
    }

    fn entry(&self, id: &MemberId) -> Option<crate::authz::Entry<'_>> {
        Policy::entry(self, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_capability_names_follow_the_pattern() {
        for good in [
            "acme:read",
            "paseo:swarm.propose",
            "a:b",
            "a-b9:c.d_e-f",
            "x-:y",
        ] {
            assert_eq!(
                ExtensionCapability::parse(good).map(|c| c.to_string()),
                Some(good.to_owned()),
                "{good}"
            );
        }
        let long_ns = format!("{}:x", "a".repeat(33));
        let long_name = format!("x:{}", "a".repeat(65));
        let max = format!("{}:{}", "a".repeat(32), "b".repeat(64));
        assert!(ExtensionCapability::parse(&max).is_some());
        for bad in [
            "",
            "acme",
            ":read",
            "acme:",
            "Acme:read",
            "acme:Read",
            "aCme:read",
            "acme:reAd",
            "1x:y",
            "x:1y",
            "x:y:z",
            "x.y:z",
            "x_y:z",
            "x:y z",
            "team.message",
            long_ns.as_str(),
            long_name.as_str(),
        ] {
            assert!(ExtensionCapability::parse(bad).is_none(), "{bad:?}");
            assert!(bad.parse::<ExtensionCapability>().is_err());
        }
    }

    #[test]
    fn implied_and_core_lists_agree() {
        for kind in IMPLIED_BY_OMITTED {
            assert!(CORE_CAPABILITIES.contains(&kind));
        }
        assert!(!IMPLIED_BY_OMITTED.contains(&"swarm.spawn"));
        assert!(!IMPLIED_BY_OMITTED.contains(&"swarm.terminate"));
        for kind in CORE_CAPABILITIES {
            let grant = Grant::unscoped_core(kind).unwrap();
            assert_eq!(grant.kind(), kind);
            assert_eq!(grant.scope_values(), None);
        }
        assert!(Grant::unscoped_core("acme:read").is_none());
        assert_eq!(Grant::implied_by_omitted().len(), IMPLIED_BY_OMITTED.len());
    }
    /// The question about one value and the list of the values say the same of every grant.
    #[test]
    fn a_grant_covers_exactly_the_values_of_its_scope() {
        let id = |s: &str| MemberId::parse(s).unwrap();
        let some = |v: &[&str]| Some(v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        let read = ExtensionCapability::parse("acme:read").unwrap();
        let of = |scope: Option<Vec<String>>| {
            [
                Grant::FilesRead {
                    scope: scope.clone(),
                },
                Grant::FilesWrite {
                    scope: scope.clone(),
                },
                Grant::WebFetch {
                    scope: scope.clone(),
                },
                Grant::Extension {
                    capability: read.clone(),
                    scope,
                },
            ]
        };
        let to = |m: &[&str]| Grant::TeamMessage {
            scope: MessageScope::Members(m.iter().copied().map(id).collect()),
        };
        let mut grants = vec![
            Grant::TeamMessage {
                scope: MessageScope::Any,
            },
            to(&[]),
            to(&["bob", "carol"]),
            Grant::SwarmSpawn,
            Grant::SwarmTerminate,
            Grant::Shell,
            Grant::WebSearch,
        ];
        for scope in [None, some(&[]), some(&["bob", "*", "/a b", ""])] {
            grants.extend(of(scope));
        }
        let mut held = 0;
        for g in &grants {
            for wanted in [
                "bob", "bo", "bobb", "BOB", "carol", "*", "/a b", "/a", "", " bob",
            ] {
                let listed = g
                    .scope_values()
                    .is_none_or(|v| v.iter().any(|v| v == wanted));
                assert_eq!(g.covers(wanted), listed, "{g:?} {wanted:?}");
                held += usize::from(g.scope_values().is_some() && listed);
            }
        }
        assert_eq!(held, 2 + 4 * 4);
    }
}
