//! `authorize()` (ADR 034149 §3): default deny, with the four preserved plugin rules.
//!
//! Sources mirrored: `shared/swarm-grants.ts` (`allowsSwarmTool`, `canProposeModelGuide`,
//! `canReadModelGuide`), `server/swarm-spawn.ts` (`swarmActor`, `mayMessageSpawnedMember`,
//! `allowsDelegation`, `terminate`) and `server/model-guide.ts` (`guideActor`).
//!
//! The actor chain of a member is the member itself, then each generated parent up to
//! and including the first configured ancestor. A generated member without a recorded
//! parent ends its chain with the Orchestrator. Every member reached through parent
//! links must be live (currently bound); the appended Orchestrator is not checked,
//! as in the plugin.

use std::collections::BTreeSet;

use crate::ids::MemberId;
use crate::policy::{Capability, Grant, MessageScope, PaseoReadTool};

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
    fn orchestrator(&self) -> &MemberId;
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
    GuideRead,
    GuidePropose,
    MemberSpawn {
        grants: &'a [Grant],
    },
    MemberTerminate {
        target: &'a MemberId,
    },
    /// `capability.check`'s generic rule (SPEC §14.11): every link of the actor
    /// chain allows the grant kind (`"files.read"`, …) with `scope`. A request
    /// without a scope is allowed by any grant of the kind; with a scope, by an
    /// unscoped grant or one whose scope contains it exactly (harness globs are not
    /// interpreted: fail closed). Omitted grants allow every kind but `swarm.spawn`.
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
    match decide(policy, liveness, principal, action) {
        Ok(()) => Decision::Allow,
        Err(reason) => Decision::Deny(reason),
    }
}

fn decide(
    policy: &dyn Membership,
    liveness: &dyn Liveness,
    principal: &MemberId,
    action: Action<'_>,
) -> Result<(), DenyReason> {
    let sender = policy
        .entry(principal)
        .ok_or(DenyReason::UnknownPrincipal)?;
    match action {
        Action::MessageSend { to } => {
            require(to != principal, DenyReason::SelfTarget)?;
            require(policy.entry(to).is_some(), DenyReason::UnknownTarget)?;
            let chain = actor_chain(policy, liveness, principal)?;
            if !sender.generated {
                return require(
                    allows_tool(sender.grants, Capability::TeamMessage, Some(to)),
                    DenyReason::NotGranted,
                );
            }
            let parent = sender.parent;
            // Rule 4: the topology exception to the direct parent and the
            // Orchestrator needs a live chain (checked above) and at least one
            // explicit team.message grant of the member's own grants.
            if parent == Some(to) || (parent.is_some() && to == policy.orchestrator()) {
                let explicit = sender.grants.is_some_and(|grants| {
                    grants
                        .iter()
                        .any(|g| g.capability() == Some(Capability::TeamMessage))
                });
                return require(explicit, DenyReason::NotGranted);
            }
            require(
                chain
                    .iter()
                    .all(|link| allows_tool(link.grants, Capability::TeamMessage, Some(to))),
                DenyReason::NotGranted,
            )
        }
        Action::GuideRead => {
            let chain = actor_chain(policy, liveness, principal)?;
            require(
                chain
                    .iter()
                    .all(|l| can_read_guide(l.grants, l.member == policy.orchestrator())),
                DenyReason::NotGranted,
            )
        }
        Action::GuidePropose => {
            let chain = actor_chain(policy, liveness, principal)?;
            require(
                chain
                    .iter()
                    .all(|l| can_propose_guide(l.grants, l.member == policy.orchestrator())),
                DenyReason::NotGranted,
            )
        }
        Action::MemberSpawn { grants } => {
            let chain = actor_chain(policy, liveness, principal)?;
            require(
                chain
                    .iter()
                    .all(|l| allows_tool(l.grants, Capability::SwarmSpawn, None)),
                DenyReason::NotGranted,
            )?;
            let within = grants.iter().all(|grant| {
                chain.iter().all(|l| match l.grants {
                    None => true,
                    Some(parent) => allows_delegation(grant, parent),
                })
            });
            require(within, DenyReason::DelegationExceeds)
        }
        Action::Capability { kind, scope } => {
            let chain = actor_chain(policy, liveness, principal)?;
            require(
                chain.iter().all(|l| allows_kind(l.grants, kind, scope)),
                DenyReason::NotGranted,
            )
        }
        Action::MemberTerminate { target } => {
            require(target != principal, DenyReason::SelfTarget)?;
            let target_member = policy.entry(target).ok_or(DenyReason::UnknownTarget)?;
            // Rule 3: configured members can never be terminated.
            require(target_member.generated, DenyReason::ConfiguredTarget)?;
            let chain = actor_chain(policy, liveness, principal)?;
            // Rule 3: the Orchestrator needs no swarm.spawn grant.
            if principal == policy.orchestrator() {
                return Ok(());
            }
            require(
                chain
                    .iter()
                    .all(|l| allows_tool(l.grants, Capability::SwarmSpawn, None)),
                DenyReason::NotGranted,
            )?;
            require(
                descends_from(policy, &target_member, principal),
                DenyReason::NotAncestor,
            )
        }
    }
}

struct ChainLink<'p> {
    member: &'p MemberId,
    grants: Option<&'p [Grant]>,
}

fn actor_chain<'p>(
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
            None => {
                let orchestrator = policy
                    .entry(policy.orchestrator())
                    .ok_or(DenyReason::InvalidChain)?;
                chain.push(ChainLink {
                    member: orchestrator.id,
                    grants: orchestrator.grants,
                });
                return Ok(chain);
            }
        }
    }
}

/// `allowsSwarmTool`: omitted grants allow everything except `swarm.spawn`.
fn allows_tool(
    grants: Option<&[Grant]>,
    capability: Capability,
    recipient: Option<&MemberId>,
) -> bool {
    match grants {
        None => capability != Capability::SwarmSpawn,
        Some(grants) => grants.iter().any(|grant| {
            grant.capability() == Some(capability)
                && match grant {
                    Grant::TeamMessage {
                        scope: MessageScope::Any,
                    } => true,
                    Grant::TeamMessage {
                        scope: MessageScope::Members(members),
                    } => recipient.is_some_and(|r| members.contains(r)),
                    _ => true,
                }
        }),
    }
}

/// One link of [`Action::Capability`].
fn allows_kind(grants: Option<&[Grant]>, kind: &str, scope: Option<&str>) -> bool {
    match grants {
        None => kind != "swarm.spawn",
        Some(grants) => grants.iter().any(|grant| {
            grant.kind() == kind
                && match scope {
                    None => true,
                    Some(wanted) => match wire_scope_values(grant) {
                        None => true,
                        Some(values) => values.iter().any(|v| v == wanted),
                    },
                }
        }),
    }
}

/// A grant's scope as the wire writes it; `None` = unscoped (omitted or `"*"`).
fn wire_scope_values(grant: &Grant) -> Option<Vec<String>> {
    fn tool(t: &PaseoReadTool) -> &'static str {
        match t {
            PaseoReadTool::ListProviders => "list_providers",
            PaseoReadTool::ListModels => "list_models",
            PaseoReadTool::InspectProvider => "inspect_provider",
        }
    }
    match grant {
        Grant::PaseoRead { scope: Some(tools) } => {
            Some(tools.iter().map(|t| tool(t).to_owned()).collect())
        }
        other => scope_values(other),
    }
}

/// `canProposeModelGuide` (rule 1: the Orchestrator's default includes guide access).
fn can_propose_guide(grants: Option<&[Grant]>, is_orchestrator: bool) -> bool {
    (is_orchestrator || grants.is_some()) && allows_tool(grants, Capability::SwarmPropose, None)
}

/// `canReadModelGuide` (rule 2: `paseo.read` also grants `guide.read`).
fn can_read_guide(grants: Option<&[Grant]>, is_orchestrator: bool) -> bool {
    can_propose_guide(grants, is_orchestrator)
        || ((is_orchestrator || grants.is_some())
            && allows_tool(grants, Capability::PaseoRead, None))
}

/// A grant's scope for delegation: `None` = unscoped (omitted or `"*"`).
fn scope_values(grant: &Grant) -> Option<Vec<String>> {
    fn tool(t: &PaseoReadTool) -> String {
        format!("{t:?}")
    }
    match grant {
        Grant::TeamMessage {
            scope: MessageScope::Members(m),
        } => Some(m.iter().map(|m| m.as_str().to_owned()).collect()),
        Grant::PaseoRead { scope: Some(tools) } => Some(tools.iter().map(tool).collect()),
        Grant::FilesRead { scope: Some(s) }
        | Grant::FilesWrite { scope: Some(s) }
        | Grant::WebFetch { scope: Some(s) } => Some(s.clone()),
        _ => None,
    }
}

/// `allowsDelegation`: a delegated grant must fit within a same-kind parent grant, or
/// each of its scope values must appear in some same-kind parent grant.
fn allows_delegation(grant: &Grant, parent: &[Grant]) -> bool {
    let delegated = scope_values(grant);
    let same_kind = || parent.iter().filter(|source| source.kind() == grant.kind());
    let whole = same_kind().any(|source| match scope_values(source) {
        None => true,
        Some(source_scope) => delegated
            .as_ref()
            .is_some_and(|d| d.iter().all(|v| source_scope.contains(v))),
    });
    let piecewise = delegated.as_ref().is_some_and(|d| {
        d.iter()
            .all(|v| same_kind().any(|source| scope_values(source).is_some_and(|s| s.contains(v))))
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
mod tests {
    use super::*;
    use crate::ids::{ProviderId, RoleId};
    use crate::policy::{Concurrency, Member, MemberOrigin, Policy, PolicyParts, Role};
    use std::collections::{BTreeMap, BTreeSet};

    fn id(s: &str) -> MemberId {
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
            provider: ProviderId::parse("claude").unwrap(),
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

    struct Live(BTreeSet<MemberId>);
    impl Liveness for Live {
        fn is_live(&self, member: &MemberId) -> bool {
            self.0.contains(member)
        }
    }

    fn all_live(policy: &Policy) -> Live {
        Live(policy.members().map(|m| m.id.clone()).collect())
    }

    /// lead (orchestrator, default grants), dev (default), mute (empty grants),
    /// narrow (team.message to lead only), spawner (spawn + message *),
    /// child (generated under spawner, explicit message to verifier),
    /// quiet (generated under spawner, no grants at all),
    /// grandchild (generated under child, message *), orphan (generated, no parent).
    fn sample() -> Policy {
        Policy::new(PolicyParts {
            orchestrator: id("lead"),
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
                    Some(vec![Grant::PaseoRead {
                        scope: Some([PaseoReadTool::ListModels].into()),
                    }]),
                ),
                role("proposer", Some(vec![Grant::SwarmPropose])),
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
                per_provider: BTreeMap::new(),
                expiry_minutes: 30,
            },
            spawn_policy: None,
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
        // Orchestrator default includes guide.read and guide.propose; other default members do not.
        assert!(authorize(&p, &live, &id("lead"), Action::GuideRead).is_allowed());
        assert!(authorize(&p, &live, &id("lead"), Action::GuidePropose).is_allowed());
        assert!(!authorize(&p, &live, &id("dev"), Action::GuideRead).is_allowed());
        assert!(!authorize(&p, &live, &id("dev"), Action::GuidePropose).is_allowed());
        assert!(!authorize(&p, &live, &id("mute"), Action::GuideRead).is_allowed());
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

    #[test]
    fn rule2_paseo_read_grants_guide_read_only() {
        let p = sample();
        let live = all_live(&p);
        assert!(authorize(&p, &live, &id("reader"), Action::GuideRead).is_allowed());
        assert!(!authorize(&p, &live, &id("reader"), Action::GuidePropose).is_allowed());
        assert!(authorize(&p, &live, &id("proposer"), Action::GuideRead).is_allowed());
        assert!(authorize(&p, &live, &id("proposer"), Action::GuidePropose).is_allowed());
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
        // Scoped paseo.read: wire tool names, exact.
        assert!(can("reader", "paseo.read", None).is_allowed());
        assert!(can("reader", "paseo.read", Some("list_models")).is_allowed());
        assert!(!can("reader", "paseo.read", Some("list_providers")).is_allowed());
        assert!(!can("reader", "paseo.read", Some("ListModels")).is_allowed());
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
                orchestrator: id("lead"),
                roles: vec![role("default", None), role("empty", Some(vec![]))],
                members,
                concurrency: Concurrency {
                    per_provider: BTreeMap::new(),
                    expiry_minutes: 30,
                },
                spawn_policy: None,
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
            let mut actions = vec![
                Action::GuideRead,
                Action::GuidePropose,
                Action::MemberSpawn { grants: &[] },
            ];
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
        assert_eq!(checked, 65);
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
}
