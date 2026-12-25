//! `authorize()` (ADR 034149 §3, SPEC §15.6, §15.7): default deny.
//!
//! The rules depend on the policy format ([`PolicyFormat`]):
//!
//! - **Format 2** (SPEC §15.6): harness-neutral. Omitted grants imply every core
//!   capability except `swarm.spawn` and `swarm.terminate`, and no extension
//!   capability. `swarm.terminate` along the chain terminates generated members; the
//!   topology exception reaches the direct parent and `contact_members`. The
//!   Orchestrator is display-only and no rule reads it.
//! - **Format 1** (0.3, removed in H1-7): the plugin rules mirrored from
//!   `shared/swarm-grants.ts` and `server/swarm-spawn.ts`. Omitted grants allow
//!   everything but `swarm.spawn` and delegate anything; the Orchestrator terminates
//!   without `swarm.spawn`, is a target of the topology exception, and ends the
//!   chain of a parentless generated member. Its guide rules are in
//!   [`crate::ext_paseo`].
//!
//! The actor chain of a member is the member itself, then each generated parent up to
//! and including the first configured ancestor. Every member reached through parent
//! links must be live (currently bound). In format 1 a generated member without a
//! recorded parent ends its chain with the Orchestrator, which is not checked for
//! liveness, as in the plugin; format 2 refuses such members.
//!
//! A session credential's `ceiling` (SPEC §15.7) counts as one more chain link with
//! explicit grants: [`authorize_with_ceiling`].

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::MemberId;
use crate::policy::{Grant, MessageScope, PolicyFormat};

/// One member as authorization sees it: a committed policy member (its Role's
/// grants) or, on a `kernel` Swarm, a lineage member (its own stored grants, SPEC
/// §14.3).
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    pub id: &'a MemberId,
    /// The generated member's parent (`None` for configured members and for
    /// historical generated members without a recorded parent).
    pub parent: Option<&'a MemberId>,
    pub generated: bool,
    /// `None`: omitted grants (the Role's defaults).
    pub grants: Option<&'a [Grant]>,
}

/// The member set authorization decides over: the committed policy, or the
/// effective membership of a `kernel` Swarm
/// ([`crate::lineage::Effective`]).
pub trait Membership {
    /// The format of the committed policy, which selects the rule set.
    fn format(&self) -> PolicyFormat;
    /// The Orchestrator. Only format 1 rules read it.
    fn orchestrator(&self) -> Option<&MemberId>;
    /// Whether `id` is listed in `contact_members` (format 2).
    fn is_contact(&self, id: &MemberId) -> bool;
    fn entry(&self, id: &MemberId) -> Option<Entry<'_>>;
}

/// Whether a member currently has a bound session at its current epoch.
pub trait Liveness {
    fn is_live(&self, member: &MemberId) -> bool;
}

/// An operation a member session attempts.
#[derive(Clone, Copy, Debug)]
pub enum Action<'a> {
    MessageSend {
        to: &'a MemberId,
    },
    MemberSpawn {
        grants: &'a [Grant],
    },
    MemberTerminate {
        target: &'a MemberId,
    },
    /// `capability.check`'s generic rule (SPEC §14.11, §15.6): every link of the
    /// actor chain holds the capability `kind` (a core name or an extension name)
    /// with `scope`. A request without a scope is allowed by any grant of the kind;
    /// with a scope, by an unscoped grant or one whose scope contains it exactly
    /// (harness globs are not interpreted: fail closed).
    Capability {
        kind: &'a str,
        scope: Option<&'a str>,
    },
}

/// Why an action was denied. Internal: the wire only ever says `forbidden` or
/// `not_found` (SPEC §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenyReason {
    UnknownPrincipal,
    NotLive(MemberId),
    InvalidChain,
    NotGranted,
    SelfTarget,
    UnknownTarget,
    ConfiguredTarget,
    NotAncestor,
    DelegationExceeds,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

fn require(condition: bool, reason: DenyReason) -> Result<(), DenyReason> {
    if condition { Ok(()) } else { Err(reason) }
}

/// Authorizes `principal` (an authenticated member session) to perform `action`.
pub fn authorize(
    policy: &dyn Membership,
    liveness: &dyn Liveness,
    principal: &MemberId,
    action: Action<'_>,
) -> Decision {
    authorize_with_ceiling(policy, liveness, principal, action, None)
}

/// [`authorize`] for a session credential (SPEC §15.7): the action must be allowed
/// both by the member's chain and by `ceiling`, which counts as one more link with
/// explicit grants. `None` (no ceiling) adds no link, so the answer follows the
/// member's grants as they are at each check.
pub fn authorize_with_ceiling(
    policy: &dyn Membership,
    liveness: &dyn Liveness,
    principal: &MemberId,
    action: Action<'_>,
    ceiling: Option<&[Grant]>,
) -> Decision {
    match decide(policy, liveness, principal, action, ceiling) {
        Ok(()) => Decision::Allow,
        Err(reason) => Decision::Deny(reason),
    }
}

/// Whether every entry of `ceiling` is delegable from `member`'s effective grants
/// now, along its chain (SPEC §15.3 check 6, §15.6 delegation): the issue-time check
/// of a credential ceiling. A `team.message` entry may also name recipients that the
/// topology exception lets this member reach now ([`by_topology`]): a ceiling narrows what
/// the member may do, and that is a part of it. `DelegationExceeds` maps to
/// `ceiling_exceeds`.
pub fn ceiling_delegable(
    policy: &dyn Membership,
    liveness: &dyn Liveness,
    member: &MemberId,
    ceiling: &[Grant],
) -> Decision {
    let check = || {
        let format = policy.format();
        let sender = policy.entry(member).ok_or(DenyReason::UnknownPrincipal)?;
        let chain = actor_chain(policy, liveness, member)?;
        let delegable = |entry: &Grant| within_chain(format, &chain, std::slice::from_ref(entry));
        let reached = |to: &MemberId| {
            let alone = Grant::TeamMessage {
                scope: MessageScope::Members(BTreeSet::from([to.clone()])),
            };
            by_topology(policy, &sender, to) == Some(true) || delegable(&alone)
        };
        let fits = |entry: &Grant| match entry {
            Grant::TeamMessage {
                scope: MessageScope::Members(to),
            } => to.iter().all(reached),
            entry => delegable(entry),
        };
        require(ceiling.iter().all(fits), DenyReason::DelegationExceeds)
    };
    match check() {
        Ok(()) => Decision::Allow,
        Err(reason) => Decision::Deny(reason),
    }
}

/// The grants that apply to `member` now under `ceiling` (SPEC §15.7, `session.info`):
/// what every link of its chain and the ceiling hold, one entry per capability. `None`
/// when no link names grants: the default rules. The topology exception of §15.6 is
/// not a grant and is not shown.
pub fn effective_grants(
    policy: &dyn Membership,
    liveness: &dyn Liveness,
    member: &MemberId,
    ceiling: Option<&[Grant]>,
) -> Result<Option<Vec<Grant>>, DenyReason> {
    let format = policy.format();
    let mut chain = actor_chain(policy, liveness, member)?;
    push_ceiling(&mut chain, member, ceiling);
    let mut explicit = chain.iter().filter_map(|l| l.grants);
    let Some(first) = explicit.next() else {
        return Ok(None);
    };
    let mut held = by_capability(first);
    for grants in explicit {
        let link = by_capability(grants);
        held.retain(|kind, (_, scope)| match (link.get(kind), &mut *scope) {
            (None, _) => false,
            (Some((_, None)), _) => true,
            (Some((_, Some(theirs))), None) => {
                *scope = Some(theirs.clone());
                true
            }
            (Some((_, Some(theirs))), Some(ours)) => {
                ours.retain(|v| theirs.contains(v));
                !ours.is_empty()
            }
        });
    }
    if chain.iter().any(|l| l.grants.is_none()) {
        held.retain(|kind, _| holds(None, format, kind, None));
    }
    let mut out = Vec::new();
    for (grant, scope) in held.into_values() {
        match scope {
            None => out.push(grant.scoped(None)),
            // At most 256 values per entry (`policy.json`), as in the source grants.
            Some(values) => {
                let values: Vec<String> = values.into_iter().collect();
                out.extend(values.chunks(256).map(|c| grant.scoped(Some(c.to_vec()))));
            }
        }
    }
    Ok(Some(out))
}

/// The union of `grants` per capability: an entry of it, and the scope values (`None`
/// is unscoped).
fn by_capability(grants: &[Grant]) -> BTreeMap<&str, (&Grant, Option<BTreeSet<String>>)> {
    let mut out: BTreeMap<&str, (&Grant, Option<BTreeSet<String>>)> = BTreeMap::new();
    for g in grants {
        let scope = g.scope_values().map(BTreeSet::from_iter);
        match out.get_mut(g.kind()) {
            None => {
                out.insert(g.kind(), (g, scope));
            }
            Some((_, held)) => match (held.as_mut(), scope) {
                (Some(held), Some(more)) => held.extend(more),
                _ => *held = None,
            },
        }
    }
    out
}

fn decide(
    policy: &dyn Membership,
    liveness: &dyn Liveness,
    principal: &MemberId,
    action: Action<'_>,
    ceiling: Option<&[Grant]>,
) -> Result<(), DenyReason> {
    let format = policy.format();
    let sender = policy
        .entry(principal)
        .ok_or(DenyReason::UnknownPrincipal)?;
    match action {
        Action::MessageSend { to } => {
            require(to != principal, DenyReason::SelfTarget)?;
            require(policy.entry(to).is_some(), DenyReason::UnknownTarget)?;
            let mut chain = actor_chain(policy, liveness, principal)?;
            let ceiling_allows =
                ceiling.is_none_or(|c| holds(Some(c), format, "team.message", Some(to.as_str())));
            if !sender.generated {
                return require(
                    holds(sender.grants, format, "team.message", Some(to.as_str()))
                        && ceiling_allows,
                    DenyReason::NotGranted,
                );
            }
            // It needs a live chain, checked above.
            if let Some(explicit) = by_topology(policy, &sender, to) {
                return require(explicit && ceiling_allows, DenyReason::NotGranted);
            }
            push_ceiling(&mut chain, principal, ceiling);
            require(
                chain
                    .iter()
                    .all(|link| holds(link.grants, format, "team.message", Some(to.as_str()))),
                DenyReason::NotGranted,
            )
        }
        Action::MemberSpawn { grants } => {
            let mut chain = actor_chain(policy, liveness, principal)?;
            push_ceiling(&mut chain, principal, ceiling);
            require(
                chain
                    .iter()
                    .all(|l| holds(l.grants, format, "swarm.spawn", None)),
                DenyReason::NotGranted,
            )?;
            require(
                within_chain(format, &chain, grants),
                DenyReason::DelegationExceeds,
            )
        }
        Action::Capability { kind, scope } => {
            let mut chain = actor_chain(policy, liveness, principal)?;
            push_ceiling(&mut chain, principal, ceiling);
            require(
                chain.iter().all(|l| holds(l.grants, format, kind, scope)),
                DenyReason::NotGranted,
            )
        }
        Action::MemberTerminate { target } => {
            require(target != principal, DenyReason::SelfTarget)?;
            let target_member = policy.entry(target).ok_or(DenyReason::UnknownTarget)?;
            // Configured members are never terminated; they leave only through
            // `policy.commit` (rule 3, SPEC §15.6).
            require(target_member.generated, DenyReason::ConfiguredTarget)?;
            let mut chain = actor_chain(policy, liveness, principal)?;
            // Format 1, rule 3: the Orchestrator needs no swarm.spawn grant. A ceiling
            // is never relaxed by it.
            if format == PolicyFormat::V1
                && ceiling.is_none()
                && policy.orchestrator() == Some(principal)
            {
                return Ok(());
            }
            push_ceiling(&mut chain, principal, ceiling);
            // Format 2: `swarm.terminate` on every link reaches any generated member.
            if format == PolicyFormat::V2
                && chain
                    .iter()
                    .all(|l| holds(l.grants, format, "swarm.terminate", None))
            {
                return Ok(());
            }
            // Otherwise the ancestor rule: every link holds swarm.spawn and the actor
            // is an ancestor of the target.
            require(
                chain
                    .iter()
                    .all(|l| holds(l.grants, format, "swarm.spawn", None)),
                DenyReason::NotGranted,
            )?;
            require(
                descends_from(policy, &target_member, principal),
                DenyReason::NotAncestor,
            )
        }
    }
}

/// The topology exception (rule 4, SPEC §15.6), the one place that knows it: `None` when
/// `to` is not a target of it, else whether `sender` may use it. The targets of a generated
/// member are its direct parent, and in format 2 `contact_members` or in format 1 the
/// Orchestrator. Using it takes a `team.message` grant among the member's own explicit
/// grants, and a live chain, which the caller checks.
fn by_topology(policy: &dyn Membership, sender: &Entry<'_>, to: &MemberId) -> Option<bool> {
    let parent = sender.parent;
    let target = sender.generated
        && to != sender.id
        && policy.entry(to).is_some()
        && (parent == Some(to)
            || match policy.format() {
                PolicyFormat::V2 => policy.is_contact(to),
                PolicyFormat::V1 => parent.is_some() && policy.orchestrator() == Some(to),
            });
    target.then(|| {
        sender
            .grants
            .is_some_and(|grants| grants.iter().any(|g| g.kind() == "team.message"))
    })
}

pub(crate) struct ChainLink<'p> {
    pub(crate) member: &'p MemberId,
    pub(crate) grants: Option<&'p [Grant]>,
}

fn push_ceiling<'p>(
    chain: &mut Vec<ChainLink<'p>>,
    principal: &'p MemberId,
    ceiling: Option<&'p [Grant]>,
) {
    if let Some(grants) = ceiling {
        chain.push(ChainLink {
            member: principal,
            grants: Some(grants),
        });
    }
}

pub(crate) fn actor_chain<'p>(
    policy: &'p dyn Membership,
    liveness: &dyn Liveness,
    principal: &MemberId,
) -> Result<Vec<ChainLink<'p>>, DenyReason> {
    let mut chain = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current = policy
        .entry(principal)
        .ok_or(DenyReason::UnknownPrincipal)?;
    loop {
        require(seen.insert(current.id), DenyReason::InvalidChain)?;
        require(
            liveness.is_live(current.id),
            DenyReason::NotLive(current.id.clone()),
        )?;
        chain.push(ChainLink {
            member: current.id,
            grants: current.grants,
        });
        if !current.generated {
            return Ok(chain);
        }
        match current.parent {
            Some(parent) => {
                current = policy.entry(parent).ok_or(DenyReason::InvalidChain)?;
            }
            // Format 1 only: the Orchestrator ends a parentless chain. Format 2 has
            // no parentless members (SPEC §15.6).
            None if policy.format() == PolicyFormat::V1 => {
                let orchestrator = policy
                    .orchestrator()
                    .and_then(|o| policy.entry(o))
                    .ok_or(DenyReason::InvalidChain)?;
                chain.push(ChainLink {
                    member: orchestrator.id,
                    grants: orchestrator.grants,
                });
                return Ok(chain);
            }
            None => return Err(DenyReason::InvalidChain),
        }
    }
}

/// The presence rule (SPEC §15.6): whether `grants` hold `kind` with `scope`.
/// Omitted grants (`None`) imply every core capability except `swarm.spawn` and
/// `swarm.terminate` in format 2, and everything but `swarm.spawn` in format 1.
pub(crate) fn holds(
    grants: Option<&[Grant]>,
    format: PolicyFormat,
    kind: &str,
    scope: Option<&str>,
) -> bool {
    match grants {
        None => match format {
            PolicyFormat::V2 => crate::policy::IMPLIED_BY_OMITTED.contains(&kind),
            PolicyFormat::V1 => kind != "swarm.spawn",
        },
        Some(grants) => grants.iter().any(|grant| {
            grant.kind() == kind
                && match scope {
                    None => true,
                    Some(wanted) => match grant.scope_values() {
                        None => true,
                        Some(values) => values.iter().any(|v| v == wanted),
                    },
                }
        }),
    }
}

/// Whether every requested grant is delegable through every link (SPEC §15.6
/// "Delegation only narrows"). A link with omitted grants delegates exactly what it
/// implies in format 2; in format 1 it delegates anything (0.3).
fn within_chain(format: PolicyFormat, chain: &[ChainLink<'_>], requested: &[Grant]) -> bool {
    let implied = Grant::implied_by_omitted();
    requested.iter().all(|grant| {
        chain.iter().all(|link| match (link.grants, format) {
            (Some(parent), _) => allows_delegation(grant, parent),
            (None, PolicyFormat::V2) => allows_delegation(grant, &implied),
            (None, PolicyFormat::V1) => true,
        })
    })
}

/// `allowsDelegation`: a delegated grant must fit within a same-kind parent grant
/// (unscoped, or a superset of its scope), or each of its scope values must appear in
/// some same-kind parent grant. Both read the presence rule: what the link holds for
/// the capability, as the union of its grants of that capability.
fn allows_delegation(grant: &Grant, parent: &[Grant]) -> bool {
    let delegated = grant.scope_values();
    let same_kind = || parent.iter().filter(|source| source.kind() == grant.kind());
    let whole = same_kind().any(|source| match source.scope_values() {
        None => true,
        Some(source_scope) => delegated
            .as_ref()
            .is_some_and(|d| d.iter().all(|v| source_scope.contains(v))),
    });
    let piecewise = delegated.as_ref().is_some_and(|d| {
        d.iter()
            .all(|v| same_kind().any(|source| source.scope_values().is_some_and(|s| s.contains(v))))
    });
    whole || piecewise
}

fn descends_from(policy: &dyn Membership, target: &Entry<'_>, ancestor: &MemberId) -> bool {
    let mut seen = BTreeSet::new();
    let mut current = target.parent.cloned();
    while let Some(id) = current {
        if &id == ancestor {
            return true;
        }
        if !seen.insert(id.clone()) {
            return false;
        }
        current = policy.entry(&id).and_then(|e| e.parent.cloned());
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ids::{PoolId, RoleId};
    use crate::policy::{
        Concurrency, ExtensionCapability, Member, MemberOrigin, MessageScope, Policy, PolicyError,
        PolicyFormat, PolicyParts, Role,
    };
    use std::collections::{BTreeMap, BTreeSet};

    pub(crate) fn id(s: &str) -> MemberId {
        MemberId::parse(s).unwrap()
    }

    fn role(name: &str, grants: Option<Vec<Grant>>) -> Role {
        Role {
            id: RoleId::parse(name).unwrap(),
            grants,
        }
    }

    fn member(name: &str, role: &str, origin: MemberOrigin) -> Member {
        Member {
            id: id(name),
            role: RoleId::parse(role).unwrap(),
            pool: Some(PoolId::parse("claude").unwrap()),
            origin,
        }
    }

    fn generated(parent: Option<&str>) -> MemberOrigin {
        MemberOrigin::Generated {
            parent: parent.map(id),
        }
    }

    fn msg(scope: MessageScope) -> Grant {
        Grant::TeamMessage { scope }
    }

    fn only(names: &[&str]) -> MessageScope {
        MessageScope::Members(names.iter().map(|n| id(n)).collect())
    }

    pub(crate) fn ext(name: &str, scope: Option<&[&str]>) -> Grant {
        Grant::Extension {
            capability: ExtensionCapability::parse(name).unwrap(),
            scope: scope.map(|s| s.iter().map(|v| (*v).to_owned()).collect()),
        }
    }

    pub(crate) struct Live(pub(crate) BTreeSet<MemberId>);
    impl Liveness for Live {
        fn is_live(&self, member: &MemberId) -> bool {
            self.0.contains(member)
        }
    }

    pub(crate) fn all_live(policy: &Policy) -> Live {
        Live(policy.members().map(|m| m.id.clone()).collect())
    }

    /// lead (orchestrator, default grants), dev (default), mute (empty grants),
    /// narrow (team.message to lead only), spawner (spawn + message *),
    /// child (generated under spawner, explicit message to verifier),
    /// quiet (generated under spawner, no grants at all),
    /// grandchild (generated under child, message *), orphan (generated, no parent).
    /// The 0.3 sample, in format 1. Its `paseo.read` and `swarm.propose` grants are
    /// the extension capabilities `paseo:read` and `paseo:swarm.propose`, as the wire
    /// decodes them.
    pub(crate) fn sample() -> Policy {
        Policy::new(PolicyParts {
            format: PolicyFormat::V1,
            orchestrator: Some(id("lead")),
            roles: vec![
                role("default", None),
                role("empty", Some(vec![])),
                role("narrow", Some(vec![msg(only(&["lead"]))])),
                role(
                    "spawner",
                    Some(vec![Grant::SwarmSpawn, msg(MessageScope::Any)]),
                ),
                role("child", Some(vec![msg(only(&["verifier"]))])),
                role("open", Some(vec![msg(MessageScope::Any)])),
                role(
                    "reader",
                    Some(vec![ext("paseo:read", Some(&["list_models"]))]),
                ),
                role("proposer", Some(vec![ext("paseo:swarm.propose", None)])),
            ],
            members: vec![
                member("lead", "default", MemberOrigin::Configured),
                member("dev", "default", MemberOrigin::Configured),
                member("verifier", "default", MemberOrigin::Configured),
                member("mute", "empty", MemberOrigin::Configured),
                member("narrow", "narrow", MemberOrigin::Configured),
                member("spawner", "spawner", MemberOrigin::Configured),
                member("child", "child", generated(Some("spawner"))),
                member("quiet", "empty", generated(Some("spawner"))),
                member("grandchild", "open", generated(Some("child"))),
                member("orphan", "open", generated(None)),
                member("reader", "reader", MemberOrigin::Configured),
                member("proposer", "proposer", MemberOrigin::Configured),
            ],
            concurrency: Concurrency {
                pools: BTreeMap::new(),
                expiry_minutes: 30,
            },
            spawn_policy: None,
            contact_members: vec![],
        })
        .unwrap()
    }

    fn send(policy: &Policy, live: &Live, from: &str, to: &str) -> Decision {
        authorize(policy, live, &id(from), Action::MessageSend { to: &id(to) })
    }

    #[test]
    fn rule1_omitted_grants_message_everyone_but_cannot_spawn_and_empty_means_nothing() {
        let p = sample();
        let live = all_live(&p);
        assert!(send(&p, &live, "dev", "verifier").is_allowed());
        assert!(send(&p, &live, "dev", "spawner").is_allowed());
        assert!(
            !authorize(&p, &live, &id("dev"), Action::MemberSpawn { grants: &[] }).is_allowed()
        );
        assert_eq!(
            send(&p, &live, "mute", "lead"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // The guide rules of format 1 are tested in `crate::ext_paseo`.
    }

    #[test]
    fn scoped_message_grants_and_basic_refusals() {
        let p = sample();
        let live = all_live(&p);
        assert!(send(&p, &live, "narrow", "lead").is_allowed());
        assert_eq!(
            send(&p, &live, "narrow", "dev"),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert_eq!(
            send(&p, &live, "dev", "dev"),
            Decision::Deny(DenyReason::SelfTarget)
        );
        assert_eq!(
            send(&p, &live, "dev", "ghost"),
            Decision::Deny(DenyReason::UnknownTarget)
        );
        assert_eq!(
            send(&p, &live, "ghost", "dev"),
            Decision::Deny(DenyReason::UnknownPrincipal)
        );
    }

    /// `capability.check`'s generic rule (SPEC §14.11, P3-11b): omitted grants allow
    /// every kind but `swarm.spawn`; explicit grants need the kind and, with a
    /// scope, an unscoped grant or an exact entry; every chain link must allow.
    #[test]
    fn capability_rule_follows_kinds_scopes_and_the_chain() {
        let p = sample();
        let live = all_live(&p);
        let can = |who: &str, kind: &str, scope: Option<&str>| {
            authorize(&p, &live, &id(who), Action::Capability { kind, scope })
        };
        // Omitted grants: everything but swarm.spawn, any scope.
        assert!(can("dev", "files.read", Some("/repo/a.md")).is_allowed());
        assert!(can("dev", "shell", None).is_allowed());
        assert_eq!(
            can("dev", "swarm.spawn", None),
            Decision::Deny(DenyReason::NotGranted)
        );
        // Empty grants: nothing.
        assert!(!can("mute", "files.read", None).is_allowed());
        // Scoped paseo.read (`paseo:read` in core): wire tool names, exact.
        assert!(can("reader", "paseo:read", None).is_allowed());
        assert!(can("reader", "paseo:read", Some("list_models")).is_allowed());
        assert!(!can("reader", "paseo:read", Some("list_providers")).is_allowed());
        assert!(!can("reader", "paseo:read", Some("ListModels")).is_allowed());
        assert!(!can("reader", "files.read", None).is_allowed());
        // team.message: member scope exact, `*` unscoped.
        assert!(can("narrow", "team.message", Some("lead")).is_allowed());
        assert!(!can("narrow", "team.message", Some("dev")).is_allowed());
        assert!(can("spawner", "team.message", Some("anyone")).is_allowed());
        assert!(can("spawner", "swarm.spawn", None).is_allowed());
        // Narrowing: child (team.message to verifier) under spawner (any): the
        // chain allows only what every link allows.
        assert!(can("child", "team.message", Some("verifier")).is_allowed());
        assert!(!can("child", "team.message", Some("lead")).is_allowed());
        assert!(!can("child", "swarm.spawn", None).is_allowed());
        // A dead link denies.
        let mut dead = all_live(&p);
        dead.0.remove(&id("spawner"));
        assert_eq!(
            authorize(
                &p,
                &dead,
                &id("child"),
                Action::Capability {
                    kind: "team.message",
                    scope: Some("verifier")
                }
            ),
            Decision::Deny(DenyReason::NotLive(id("spawner")))
        );
    }

    #[test]
    fn rule3_terminate() {
        let p = sample();
        let live = all_live(&p);
        let term = |by: &str, target: &str| {
            authorize(
                &p,
                &live,
                &id(by),
                Action::MemberTerminate {
                    target: &id(target),
                },
            )
        };
        // The Orchestrator needs no swarm.spawn.
        assert!(term("lead", "child").is_allowed());
        assert!(term("lead", "orphan").is_allowed());
        // Nobody terminates configured members, not even the Orchestrator.
        assert_eq!(
            term("lead", "dev"),
            Decision::Deny(DenyReason::ConfiguredTarget)
        );
        assert_eq!(
            term("spawner", "dev"),
            Decision::Deny(DenyReason::ConfiguredTarget)
        );
        // An ancestor with swarm.spawn may terminate its descendants only.
        assert!(term("spawner", "child").is_allowed());
        assert!(term("spawner", "grandchild").is_allowed());
        assert_eq!(
            term("spawner", "orphan"),
            Decision::Deny(DenyReason::NotAncestor)
        );
        assert_eq!(term("dev", "child"), Decision::Deny(DenyReason::NotGranted));
        assert_eq!(
            term("spawner", "spawner"),
            Decision::Deny(DenyReason::SelfTarget)
        );
    }

    #[test]
    fn rule4_topology_exception_needs_explicit_grant_and_live_chain() {
        let p = sample();
        let live = all_live(&p);
        // child has an explicit team.message grant (scoped to verifier only), yet may
        // reach its direct parent and the Orchestrator.
        assert!(send(&p, &live, "child", "spawner").is_allowed());
        assert!(send(&p, &live, "child", "lead").is_allowed());
        // Other destinations need every chain link: child's own scope allows verifier,
        // spawner's grant allows any member.
        assert!(send(&p, &live, "child", "verifier").is_allowed());
        assert_eq!(
            send(&p, &live, "child", "dev"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // quiet has no explicit team.message grant: no exception.
        assert_eq!(
            send(&p, &live, "quiet", "spawner"),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert_eq!(
            send(&p, &live, "quiet", "lead"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // grandchild's chain is grandchild -> child -> spawner; child's scope blocks dev.
        assert_eq!(
            send(&p, &live, "grandchild", "dev"),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert!(send(&p, &live, "grandchild", "verifier").is_allowed());
        assert!(send(&p, &live, "grandchild", "child").is_allowed());
    }

    #[test]
    fn revoked_ancestry_voids_the_exception_and_chain_grants() {
        let p = sample();
        let mut live = all_live(&p);
        live.0.remove(&id("spawner"));
        assert_eq!(
            send(&p, &live, "child", "spawner"),
            Decision::Deny(DenyReason::NotLive(id("spawner")))
        );
        assert_eq!(
            send(&p, &live, "child", "lead"),
            Decision::Deny(DenyReason::NotLive(id("spawner")))
        );
        assert_eq!(
            send(&p, &live, "grandchild", "verifier"),
            Decision::Deny(DenyReason::NotLive(id("spawner")))
        );
        // Configured senders are unaffected by someone else's revocation.
        assert!(send(&p, &live, "dev", "lead").is_allowed());
        // A sender that is itself not live is refused.
        let mut live = all_live(&p);
        live.0.remove(&id("dev"));
        assert_eq!(
            send(&p, &live, "dev", "lead"),
            Decision::Deny(DenyReason::NotLive(id("dev")))
        );
    }

    #[test]
    fn parentless_generated_members_use_the_orchestrator_in_their_chain() {
        let p = sample();
        let live = all_live(&p);
        // orphan (message *) + Orchestrator (default rules) both allow.
        assert!(send(&p, &live, "orphan", "dev").is_allowed());
        // The Orchestrator appended to the chain is not liveness-checked (plugin parity).
        let mut live = all_live(&p);
        live.0.remove(&id("lead"));
        assert!(send(&p, &live, "orphan", "dev").is_allowed());
    }

    #[test]
    fn spawn_requires_spawn_along_the_chain_and_delegation_only_narrows() {
        let p = sample();
        let live = all_live(&p);
        let spawn = |by: &str, grants: &[Grant]| {
            authorize(&p, &live, &id(by), Action::MemberSpawn { grants })
        };
        assert!(spawn("spawner", &[msg(only(&["dev"]))]).is_allowed());
        assert!(spawn("spawner", &[msg(MessageScope::Any), Grant::SwarmSpawn]).is_allowed());
        assert_eq!(
            spawn("spawner", &[Grant::Shell]),
            Decision::Deny(DenyReason::DelegationExceeds)
        );
        assert_eq!(spawn("child", &[]), Decision::Deny(DenyReason::NotGranted));
    }

    #[test]
    fn delegation_matches_the_plugin() {
        let parent = [msg(only(&["a", "b"])), msg(only(&["c"]))];
        assert!(allows_delegation(&msg(only(&["a"])), &parent));
        // Piecewise across two parent grants.
        assert!(allows_delegation(&msg(only(&["a", "c"])), &parent));
        assert!(!allows_delegation(&msg(only(&["a", "d"])), &parent));
        // An unscoped child is not within a scoped parent.
        assert!(!allows_delegation(&msg(MessageScope::Any), &parent));
        // An unscoped parent covers everything of its kind.
        assert!(allows_delegation(
            &msg(only(&["z"])),
            &[msg(MessageScope::Any)]
        ));
        assert!(allows_delegation(&Grant::Shell, &[Grant::Shell]));
        assert!(!allows_delegation(&Grant::Shell, &[Grant::WebSearch]));
    }

    /// Ruling #1393 B: a generated member imported by the switch from a Role without
    /// `grants` keeps the default rules as a lineage entry with `grants: None`, so
    /// every authorization answer is the same as under the policy.
    #[test]
    fn imported_default_rules_member_keeps_every_answer() {
        use crate::lineage::{Effective, LineageEntry, LineageState};
        let parts = |with_generated: bool| {
            let mut members = vec![
                member("lead", "default", MemberOrigin::Configured),
                member("dev", "default", MemberOrigin::Configured),
                member("mute", "empty", MemberOrigin::Configured),
            ];
            if with_generated {
                members.push(member("kid", "default", generated(Some("lead"))));
                members.push(member("grandkid", "default", generated(Some("kid"))));
            }
            Policy::new(PolicyParts {
                format: PolicyFormat::V1,
                orchestrator: Some(id("lead")),
                roles: vec![role("default", None), role("empty", Some(vec![]))],
                members,
                concurrency: Concurrency {
                    pools: BTreeMap::new(),
                    expiry_minutes: 30,
                },
                spawn_policy: None,
                contact_members: vec![],
            })
            .unwrap()
        };
        let before = parts(true);
        let after_policy = parts(false);
        let entry = |parent: &str, depth: u32| LineageEntry {
            parent: id(parent),
            grants: None,
            state: LineageState::Active,
            depth,
            generation: 2,
        };
        let after = Effective::new(
            &after_policy,
            [
                (id("kid"), entry("lead", 1)),
                (id("grandkid"), entry("kid", 2)),
            ]
            .into_iter()
            .collect(),
        );
        let live = all_live(&before);
        let names = ["lead", "dev", "mute", "kid", "grandkid"];
        let mut checked = 0;
        for from in names {
            let from = id(from);
            let mut actions = vec![Action::MemberSpawn { grants: &[] }];
            let targets: Vec<MemberId> = names.iter().map(|n| id(n)).collect();
            for to in &targets {
                actions.push(Action::MessageSend { to });
                actions.push(Action::MemberTerminate { target: to });
            }
            for action in actions {
                assert_eq!(
                    authorize(&before, &live, &from, action),
                    authorize(&after, &live, &from, action),
                    "{from} {action:?}"
                );
                checked += 1;
            }
        }
        // 5 actors x (1 spawn + 5 sends + 5 terminations); the guide answers are
        // compared in `crate::ext_paseo`.
        assert_eq!(checked, 55);
        // The default rules really apply: kid messages anyone and proposes nothing.
        assert!(
            authorize(
                &after,
                &live,
                &id("kid"),
                Action::MessageSend { to: &id("dev") }
            )
            .is_allowed()
        );
    }

    // ------------------------------------------------------------ format 2

    fn parts_v2(contacts: &[&str]) -> PolicyParts {
        let mut boss = member("boss", "terminator", MemberOrigin::Configured);
        boss.pool = None;
        PolicyParts {
            format: PolicyFormat::V2,
            orchestrator: Some(id("lead")),
            roles: vec![
                role("default", None),
                role("empty", Some(vec![])),
                role(
                    "spawner",
                    Some(vec![Grant::SwarmSpawn, msg(MessageScope::Any)]),
                ),
                role(
                    "terminator",
                    Some(vec![Grant::SwarmTerminate, msg(MessageScope::Any)]),
                ),
                role("child", Some(vec![msg(only(&["verifier"]))])),
                role("open", Some(vec![msg(MessageScope::Any)])),
                role("reader", Some(vec![ext("acme:read", Some(&["x"]))])),
                role("equivalent", Some(Grant::implied_by_omitted())),
            ],
            members: vec![
                member("lead", "default", MemberOrigin::Configured),
                member("dev", "default", MemberOrigin::Configured),
                member("verifier", "default", MemberOrigin::Configured),
                member("desk", "default", MemberOrigin::Configured),
                member("mute", "empty", MemberOrigin::Configured),
                member("spawner", "spawner", MemberOrigin::Configured),
                boss,
                member("reader", "reader", MemberOrigin::Configured),
                member("equiv", "equivalent", MemberOrigin::Configured),
                member("child", "child", generated(Some("spawner"))),
                member("quiet", "empty", generated(Some("spawner"))),
                member("grandchild", "open", generated(Some("child"))),
                member("tkid", "terminator", generated(Some("spawner"))),
            ],
            concurrency: Concurrency {
                pools: [(PoolId::parse("fast").unwrap(), 2)].into(),
                expiry_minutes: 30,
            },
            spawn_policy: None,
            contact_members: contacts.iter().map(|c| id(c)).collect(),
        }
    }

    /// Format 2: lead is a display-only Orchestrator, desk the one contact member,
    /// boss holds `swarm.terminate` and has no pool, tkid holds it under a spawner
    /// that does not.
    fn sample_v2() -> Policy {
        Policy::new(parts_v2(&["desk"])).unwrap()
    }

    #[test]
    fn v2_omitted_grants_imply_core_capabilities_but_not_spawn_terminate_or_extensions() {
        let p = sample_v2();
        let live = all_live(&p);
        let can = |who: &str, kind: &str, scope: Option<&str>| {
            authorize(&p, &live, &id(who), Action::Capability { kind, scope }).is_allowed()
        };
        for kind in [
            "team.message",
            "shell",
            "web.search",
            "web.fetch",
            "files.read",
            "files.write",
        ] {
            assert!(can("dev", kind, None), "{kind}");
            assert!(can("dev", kind, Some("anything")), "{kind}");
        }
        assert!(!can("dev", "swarm.spawn", None));
        assert!(!can("dev", "swarm.terminate", None));
        assert!(!can("dev", "acme:read", None));
        assert!(!can("dev", "paseo:read", None));
        // Format 1 differs: omitted grants allow every kind but swarm.spawn.
        let v1 = sample();
        let live1 = all_live(&v1);
        let can1 = |kind: &str| {
            authorize(
                &v1,
                &live1,
                &id("dev"),
                Action::Capability { kind, scope: None },
            )
            .is_allowed()
        };
        assert!(can1("paseo:read"));
        assert!(!can1("swarm.spawn"));
        // An explicit list of the implied capabilities answers the same.
        for kind in crate::policy::CORE_CAPABILITIES {
            assert_eq!(can("dev", kind, None), can("equiv", kind, None), "{kind}");
            assert_eq!(
                can("dev", kind, Some("s")),
                can("equiv", kind, Some("s")),
                "{kind}"
            );
        }
        assert_eq!(
            can("dev", "acme:read", None),
            can("equiv", "acme:read", None)
        );
    }

    #[test]
    fn v2_extension_capabilities_need_an_explicit_grant_and_match_scopes_exactly() {
        let p = sample_v2();
        let live = all_live(&p);
        let can = |who: &str, kind: &str, scope: Option<&str>| {
            authorize(&p, &live, &id(who), Action::Capability { kind, scope }).is_allowed()
        };
        assert!(can("reader", "acme:read", None));
        assert!(can("reader", "acme:read", Some("x")));
        assert!(!can("reader", "acme:read", Some("y")));
        assert!(!can("reader", "acme:read", Some("X")));
        assert!(!can("reader", "acme:write", None));
        assert!(!can("reader", "other:read", None));
        // An extension grant gives no core capability.
        assert!(!can("reader", "team.message", Some("dev")));
        assert!(!can("mute", "acme:read", None));
    }

    #[test]
    fn v2_the_orchestrator_has_no_powers() {
        let p = sample_v2();
        let live = all_live(&p);
        let term = |by: &str, target: &str| {
            authorize(
                &p,
                &live,
                &id(by),
                Action::MemberTerminate {
                    target: &id(target),
                },
            )
        };
        // No terminate without swarm.terminate or the ancestor rule.
        assert_eq!(
            term("lead", "child"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // Not a target of the topology exception: child reaches its parent and the
        // contact members only.
        assert_eq!(
            send(&p, &live, "child", "lead"),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert!(send(&p, &live, "child", "spawner").is_allowed());
        assert!(send(&p, &live, "child", "desk").is_allowed());
        // The guide rules do not exist in format 2 (crate::ext_paseo).
        // Without an Orchestrator every answer is the same.
        let mut parts = parts_v2(&["desk"]);
        parts.orchestrator = None;
        let without = Policy::new(parts).unwrap();
        let names = [
            "lead",
            "dev",
            "desk",
            "spawner",
            "boss",
            "child",
            "quiet",
            "grandchild",
            "tkid",
        ];
        for from in names {
            for to in names {
                for action in [
                    Action::MessageSend { to: &id(to) },
                    Action::MemberTerminate { target: &id(to) },
                ] {
                    assert_eq!(
                        authorize(&p, &live, &id(from), action),
                        authorize(&without, &live, &id(from), action),
                        "{from} {action:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn v2_swarm_terminate_reaches_generated_members_only_and_needs_every_link() {
        let p = sample_v2();
        let live = all_live(&p);
        let term = |by: &str, target: &str| {
            authorize(
                &p,
                &live,
                &id(by),
                Action::MemberTerminate {
                    target: &id(target),
                },
            )
        };
        // boss is no ancestor of child or grandchild.
        assert!(term("boss", "child").is_allowed());
        assert!(term("boss", "grandchild").is_allowed());
        assert!(term("boss", "tkid").is_allowed());
        assert_eq!(
            term("boss", "dev"),
            Decision::Deny(DenyReason::ConfiguredTarget)
        );
        assert_eq!(
            term("boss", "spawner"),
            Decision::Deny(DenyReason::ConfiguredTarget)
        );
        assert_eq!(term("boss", "boss"), Decision::Deny(DenyReason::SelfTarget));
        // tkid holds swarm.terminate, its parent spawner does not; tkid holds no
        // swarm.spawn for the ancestor rule either.
        assert_eq!(
            term("tkid", "quiet"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // The 0.3 ancestor rule still applies.
        assert!(term("spawner", "grandchild").is_allowed());
        assert_eq!(term("dev", "child"), Decision::Deny(DenyReason::NotGranted));
        // A dead boss terminates nothing.
        let mut dead = all_live(&p);
        dead.0.remove(&id("boss"));
        assert_eq!(
            authorize(
                &p,
                &dead,
                &id("boss"),
                Action::MemberTerminate {
                    target: &id("child")
                }
            ),
            Decision::Deny(DenyReason::NotLive(id("boss")))
        );
    }

    #[test]
    fn v2_contact_members_exception_needs_an_explicit_grant_and_a_live_chain() {
        let p = sample_v2();
        let live = all_live(&p);
        assert!(send(&p, &live, "child", "desk").is_allowed());
        // quiet has no explicit team.message grant.
        assert_eq!(
            send(&p, &live, "quiet", "desk"),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert_eq!(
            send(&p, &live, "quiet", "spawner"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // grandchild reaches desk through the exception although child's scope
        // (verifier only) would block it on the chain.
        assert!(send(&p, &live, "grandchild", "desk").is_allowed());
        assert_eq!(
            send(&p, &live, "grandchild", "dev"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // Configured members get no exception: mute (empty grants) cannot reach desk.
        assert_eq!(
            send(&p, &live, "mute", "desk"),
            Decision::Deny(DenyReason::NotGranted)
        );
        // A dead ancestor voids the exception.
        let mut dead = all_live(&p);
        dead.0.remove(&id("spawner"));
        assert_eq!(
            send(&p, &dead, "child", "desk"),
            Decision::Deny(DenyReason::NotLive(id("spawner")))
        );
        // Without the contact entry, desk is reached only through the chain.
        let none = Policy::new(parts_v2(&[])).unwrap();
        assert_eq!(
            send(&none, &live, "child", "desk"),
            Decision::Deny(DenyReason::NotGranted)
        );
    }

    #[test]
    fn v2_policy_validation() {
        assert!(Policy::new(parts_v2(&[])).is_ok());
        assert_eq!(
            Policy::new(parts_v2(&["ghost"])).unwrap_err(),
            PolicyError::UnknownContact(id("ghost"))
        );
        assert_eq!(
            Policy::new(parts_v2(&["child"])).unwrap_err(),
            PolicyError::UnknownContact(id("child"))
        );
        assert_eq!(
            Policy::new(parts_v2(&["desk", "desk"])).unwrap_err(),
            PolicyError::DuplicateContact(id("desk"))
        );
        let mut many = parts_v2(&[]);
        for n in 0..17 {
            let name = format!("c{n}");
            many.members
                .push(member(&name, "default", MemberOrigin::Configured));
            many.contact_members.push(id(&name));
        }
        assert_eq!(
            Policy::new(many.clone()).unwrap_err(),
            PolicyError::TooManyContacts
        );
        many.contact_members.pop();
        assert!(Policy::new(many).is_ok());
        // A generated member without a parent.
        let mut orphan = parts_v2(&[]);
        orphan
            .members
            .push(member("orphan", "open", generated(None)));
        assert_eq!(
            Policy::new(orphan).unwrap_err(),
            PolicyError::ParentlessMember(id("orphan"))
        );
        // An absent Orchestrator is fine; an unknown one is not.
        let mut absent = parts_v2(&[]);
        absent.orchestrator = None;
        assert!(Policy::new(absent).is_ok());
        let mut ghost = parts_v2(&[]);
        ghost.orchestrator = Some(id("ghost"));
        assert_eq!(
            Policy::new(ghost).unwrap_err(),
            PolicyError::UnknownOrchestrator(id("ghost"))
        );
        // A zero pool cap.
        let mut zero = parts_v2(&[]);
        zero.concurrency
            .pools
            .insert(PoolId::parse("slow").unwrap(), 0);
        assert_eq!(Policy::new(zero).unwrap_err(), PolicyError::Concurrency);
        // A member without a pool is fine in format 2 and refused in format 1.
        let mut v1 = sample().to_parts();
        v1.members[0].pool = None;
        let first = v1.members[0].id.clone();
        assert_eq!(
            Policy::new(v1).unwrap_err(),
            PolicyError::MissingPool(first)
        );
        let mut v1 = sample().to_parts();
        v1.orchestrator = None;
        assert_eq!(
            Policy::new(v1).unwrap_err(),
            PolicyError::MissingOrchestrator
        );
        let mut v1 = sample().to_parts();
        v1.contact_members = vec![id("dev")];
        assert_eq!(Policy::new(v1).unwrap_err(), PolicyError::ContactInFormat1);
        let p = sample_v2();
        assert_eq!(p.member(&id("boss")).unwrap().pool, None);
        assert_eq!(p.format(), PolicyFormat::V2);
        assert_eq!(Policy::new(p.to_parts()).unwrap(), p);
    }

    #[test]
    fn v2_spawn_needs_spawn_on_every_link_and_delegation_only_narrows() {
        let p = sample_v2();
        let live = all_live(&p);
        let spawn = |by: &str, grants: &[Grant]| {
            authorize(&p, &live, &id(by), Action::MemberSpawn { grants })
        };
        assert!(spawn("spawner", &[msg(only(&["dev"]))]).is_allowed());
        assert!(spawn("spawner", &[Grant::SwarmSpawn]).is_allowed());
        assert_eq!(
            spawn("spawner", &[Grant::SwarmTerminate]),
            Decision::Deny(DenyReason::DelegationExceeds)
        );
        assert_eq!(
            spawn("spawner", &[ext("acme:read", None)]),
            Decision::Deny(DenyReason::DelegationExceeds)
        );
        // Omitted grants never imply swarm.spawn.
        assert_eq!(spawn("dev", &[]), Decision::Deny(DenyReason::NotGranted));
        assert_eq!(spawn("boss", &[]), Decision::Deny(DenyReason::NotGranted));
    }

    #[test]
    fn v2_omitted_links_delegate_exactly_what_they_imply() {
        let p = sample_v2();
        let live = all_live(&p);
        let delegable =
            |who: &str, ceiling: &[Grant]| ceiling_delegable(&p, &live, &id(who), ceiling);
        let candidates = vec![
            msg(MessageScope::Any),
            msg(only(&["verifier"])),
            Grant::Shell,
            Grant::WebSearch,
            Grant::WebFetch { scope: None },
            Grant::FilesRead {
                scope: Some(vec!["/a".into()]),
            },
            Grant::FilesWrite { scope: None },
            Grant::SwarmSpawn,
            Grant::SwarmTerminate,
            ext("acme:read", None),
            ext("paseo:read", None),
        ];
        for grant in &candidates {
            let implied = crate::policy::IMPLIED_BY_OMITTED.contains(&grant.kind());
            let want = if implied {
                Decision::Allow
            } else {
                Decision::Deny(DenyReason::DelegationExceeds)
            };
            assert_eq!(
                delegable("dev", std::slice::from_ref(grant)),
                want,
                "{grant:?}"
            );
            // The explicit equivalent delegates the same.
            assert_eq!(
                delegable("equiv", std::slice::from_ref(grant)),
                want,
                "{grant:?}"
            );
        }
        // Format 1: an omitted link delegated anything (0.3).
        let v1 = sample();
        assert!(
            ceiling_delegable(&v1, &all_live(&v1), &id("dev"), &[Grant::SwarmSpawn]).is_allowed()
        );
        // Through a chain: child (verifier only) under spawner.
        assert!(delegable("child", &[msg(only(&["verifier"]))]).is_allowed());
        assert_eq!(
            delegable("child", &[msg(only(&["dev"]))]),
            Decision::Deny(DenyReason::DelegationExceeds)
        );
        assert!(delegable("mute", &[]).is_allowed());
        assert_eq!(
            delegable("mute", &[Grant::Shell]),
            Decision::Deny(DenyReason::DelegationExceeds)
        );
        let mut dead = all_live(&p);
        dead.0.remove(&id("spawner"));
        assert_eq!(
            ceiling_delegable(&p, &dead, &id("child"), &[]),
            Decision::Deny(DenyReason::NotLive(id("spawner")))
        );
    }

    /// SPEC §15.3 check 8, for every pair of both formats and both states of the chain: a
    /// ceiling may name exactly what is delegable, and beyond that exactly the recipients
    /// that the topology exception lets the member reach. What it names works as long as
    /// nothing changes.
    #[test]
    fn a_ceiling_names_what_is_delegable_or_reached_by_the_topology_exception() {
        let mut beyond = BTreeSet::new();
        for p in [sample(), sample_v2()] {
            let format = p.format();
            let names: Vec<MemberId> = p.members().map(|m| m.id.clone()).collect();
            let mut missing = vec![None];
            missing.extend(names.iter().map(Some));
            for gone in missing {
                let mut live = all_live(&p);
                if let Some(gone) = gone {
                    live.0.remove(gone);
                }
                for from in &names {
                    let chain = actor_chain(&p, &live, from);
                    let allowed = |c: &[Grant]| ceiling_delegable(&p, &live, from, c).is_allowed();
                    let before = |c: &[Grant]| {
                        chain
                            .as_ref()
                            .is_ok_and(|chain| within_chain(format, chain, c))
                    };
                    let sends = |to: &MemberId, ceiling: Option<&[Grant]>| {
                        let send = Action::MessageSend { to };
                        authorize_with_ceiling(&p, &live, from, send, ceiling).is_allowed()
                    };
                    // Never everybody, and nothing but messages.
                    for other in [
                        msg(MessageScope::Any),
                        Grant::Shell,
                        Grant::SwarmSpawn,
                        Grant::SwarmTerminate,
                        ext("acme:read", Some(&["lead"])),
                    ] {
                        let c = [other];
                        assert_eq!(allowed(&c), before(&c), "{format:?} {from} {c:?}");
                    }
                    let mut may = BTreeSet::new();
                    let nobody = id("nobody");
                    for to in names.iter().chain([&nobody]) {
                        let case = format!("{format:?} {from} -> {to}, gone {gone:?}");
                        let c = [msg(MessageScope::Members(BTreeSet::from([to.clone()])))];
                        let entry = p.entry(from).unwrap();
                        // The exception, asked of the send itself: it goes through, and a
                        // chain of links would not have let it.
                        let excepted = sends(to, None) && !before(&c);
                        assert_eq!(allowed(&c), before(&c) || excepted, "{case}");
                        if excepted {
                            assert!(entry.generated, "{case}");
                            assert!(sends(to, Some(&c)), "{case}");
                            beyond.insert(format!("{format:?} {from} {to}"));
                        }
                        if allowed(&c) {
                            may.insert(to.clone());
                        }
                    }
                    // Several at once: each one for itself.
                    if chain.is_ok() {
                        let mut all = may.clone();
                        assert!(allowed(&[msg(MessageScope::Members(all.clone()))]));
                        if let Some(no) = names.iter().find(|n| !may.contains(n)) {
                            all.insert(no.clone());
                            assert!(!allowed(&[msg(MessageScope::Members(all))]));
                        }
                    }
                }
            }
        }
        // The test has seen the exception in both formats.
        for format in ["V1", "V2"] {
            assert!(beyond.iter().any(|b| b.starts_with(format)), "{beyond:?}");
        }
    }

    /// `session.info` shows exactly what the rules decide: for every member, ceiling
    /// and scoped question, the shown grants and the authorization agree.
    #[test]
    fn effective_grants_agree_with_every_scoped_question() {
        let some = |v: &[&str]| Some(v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        let ceilings: Vec<Option<Vec<Grant>>> = vec![
            None,
            Some(vec![]),
            Some(vec![
                msg(MessageScope::Any),
                Grant::Shell,
                Grant::SwarmSpawn,
            ]),
            Some(vec![
                msg(only(&["dev"])),
                msg(only(&["verifier", "lead"])),
                Grant::FilesRead {
                    scope: some(&["a", "b"]),
                },
                Grant::FilesRead {
                    scope: some(&["c"]),
                },
                ext("acme:tool", Some(&["a"])),
            ]),
            Some(vec![
                Grant::FilesRead { scope: None },
                ext("acme:tool", None),
                ext("paseo:read", None),
            ]),
        ];
        let kinds = [
            "team.message",
            "files.read",
            "shell",
            "swarm.spawn",
            "swarm.terminate",
            "acme:tool",
            "paseo:read",
        ];
        let mut shown = 0_usize;
        for p in [sample(), sample_v2()] {
            let live = all_live(&p);
            for m in p.members() {
                for c in &ceilings {
                    let effective = effective_grants(&p, &live, &m.id, c.as_deref());
                    for kind in kinds {
                        for scope in ["a", "b", "c", "dev", "lead", "verifier", "nobody"] {
                            let action = Action::Capability {
                                kind,
                                scope: Some(scope),
                            };
                            let decided =
                                authorize_with_ceiling(&p, &live, &m.id, action, c.as_deref())
                                    .is_allowed();
                            let displayed = effective
                                .as_ref()
                                .is_ok_and(|e| holds(e.as_deref(), p.format(), kind, Some(scope)));
                            assert_eq!(displayed, decided, "{} {kind} {scope} {c:?}", m.id);
                            shown = shown.saturating_add(usize::from(displayed));
                        }
                    }
                }
            }
        }
        assert!(
            shown > 50,
            "the questions must include allowed ones: {shown}"
        );
        // A chain with a link that is not live holds nothing.
        let p = sample();
        assert!(effective_grants(&p, &Live(BTreeSet::new()), &id("child"), None).is_err());
    }

    #[test]
    fn ceiling_counts_as_one_more_explicit_link() {
        let p = sample_v2();
        let live = all_live(&p);
        let with = |who: &str, action: Action<'_>, ceiling: Option<&[Grant]>| {
            authorize_with_ceiling(&p, &live, &id(who), action, ceiling)
        };
        let to_verifier = Action::MessageSend {
            to: &id("verifier"),
        };
        let to_lead = Action::MessageSend { to: &id("lead") };
        // No ceiling: the member's rules.
        assert!(with("dev", to_lead, None).is_allowed());
        // An empty ceiling: no send, no capability.
        assert_eq!(
            with("dev", to_lead, Some(&[])),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert_eq!(
            with(
                "dev",
                Action::Capability {
                    kind: "shell",
                    scope: None
                },
                Some(&[])
            ),
            Decision::Deny(DenyReason::NotGranted)
        );
        // A narrower ceiling.
        let narrow = [msg(only(&["verifier"]))];
        assert!(with("dev", to_verifier, Some(&narrow)).is_allowed());
        assert_eq!(
            with("dev", to_lead, Some(&narrow)),
            Decision::Deny(DenyReason::NotGranted)
        );
        // A ceiling never widens: mute holds nothing.
        assert_eq!(
            with("mute", to_lead, Some(&[msg(MessageScope::Any)])),
            Decision::Deny(DenyReason::NotGranted)
        );
        // The topology exception is capped too.
        let to_parent = Action::MessageSend { to: &id("spawner") };
        assert!(with("child", to_parent, None).is_allowed());
        assert_eq!(
            with("child", to_parent, Some(&[])),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert!(with("child", to_parent, Some(&[msg(only(&["spawner"]))])).is_allowed());
        // Spawn: the ceiling must hold swarm.spawn and bound the delegation.
        let spawn = |grants: &'static [Grant]| Action::MemberSpawn { grants };
        assert_eq!(
            with("spawner", spawn(&[]), Some(&[msg(MessageScope::Any)])),
            Decision::Deny(DenyReason::NotGranted)
        );
        let bounded = [Grant::SwarmSpawn, msg(only(&["dev"]))];
        let kid_dev: &'static [Grant] = Box::leak(Box::new([msg(only(&["dev"]))]));
        let kid_any: &'static [Grant] = Box::leak(Box::new([msg(MessageScope::Any)]));
        assert!(with("spawner", spawn(kid_dev), Some(&bounded)).is_allowed());
        assert_eq!(
            with("spawner", spawn(kid_any), Some(&bounded)),
            Decision::Deny(DenyReason::DelegationExceeds)
        );
        // Terminate: the ceiling must hold the capability the rule uses.
        let term_child = Action::MemberTerminate {
            target: &id("child"),
        };
        assert!(with("boss", term_child, None).is_allowed());
        assert_eq!(
            with("boss", term_child, Some(&[])),
            Decision::Deny(DenyReason::NotGranted)
        );
        assert!(with("boss", term_child, Some(&[Grant::SwarmTerminate])).is_allowed());
        assert!(with("spawner", term_child, Some(&[Grant::SwarmSpawn])).is_allowed());
        // A later narrowing of the member applies at once: the same ceiling under a
        // policy where dev's Role grants nothing.
        let mut parts = parts_v2(&["desk"]);
        for role in &mut parts.roles {
            if role.id.as_str() == "default" {
                role.grants = Some(vec![]);
            }
        }
        let narrowed = Policy::new(parts).unwrap();
        assert_eq!(
            authorize_with_ceiling(
                &narrowed,
                &live,
                &id("dev"),
                to_verifier,
                Some(&[msg(MessageScope::Any)])
            ),
            Decision::Deny(DenyReason::NotGranted)
        );
        // Format 1: a ceiling disables the Orchestrator's terminate shortcut.
        let v1 = sample();
        let live1 = all_live(&v1);
        assert!(authorize(&v1, &live1, &id("lead"), term_child).is_allowed());
        assert_eq!(
            authorize_with_ceiling(&v1, &live1, &id("lead"), term_child, Some(&[])),
            Decision::Deny(DenyReason::NotGranted)
        );
    }
}
