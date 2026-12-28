//! Who may message whom: the one decision of `message.send` and of everything that says what it
//! would do.

use std::collections::BTreeSet;

use swarm_kernel_core::authz::{Action, Decision, DenyReason, Liveness, authorize_with_ceiling};
use swarm_kernel_core::ids::MemberId;
use swarm_kernel_core::lineage::Effective;
use swarm_kernel_core::policy::Grant;
use swarm_kernel_proto::credential::NoneBecause;

use crate::members::Members;

/// What decides whether one member may message another (SPEC §7.1 `message.send` steps
/// 2–3). It holds what is the same for every recipient, so that many can be asked about.
pub(crate) struct Sending<'a> {
    effective: Effective<'a>,
    live: &'a dyn Liveness,
    sender: &'a MemberId,
    /// That of a session credential (SPEC §15.7); a driver's call has none.
    ceiling: Option<&'a [Grant]>,
}

impl<'a> Sending<'a> {
    pub(crate) fn new(
        members: &'a Members,
        live: &'a dyn Liveness,
        sender: &'a MemberId,
        ceiling: Option<&'a [Grant]>,
    ) -> Self {
        Self {
            effective: members.effective(),
            live,
            sender,
            ceiling,
        }
    }

    /// Whether the sender may message `to`: it is a policy member or an `active` lineage
    /// member (§14.3), not the sender, and the policy allows the pair, including the rule-4
    /// topology exception. The one code path for `message.send` and `capability.check`
    /// `team.message` with a recipient scope (Lead ruling #1720), so a check never disagrees
    /// with the send.
    pub(crate) fn decide(&self, to: &MemberId) -> Decision {
        if !self.effective.is_reachable(to) {
            return Decision::Deny(DenyReason::UnknownTarget);
        }
        if to == self.sender {
            return Decision::Deny(DenyReason::SelfTarget);
        }
        authorize_with_ceiling(
            &self.effective,
            self.live,
            self.sender,
            Action::MessageSend { to },
            self.ceiling,
        )
    }

    /// Every name that [`Self::decide`] can allow, in their order, and some that it does not.
    pub(crate) fn names(&self) -> BTreeSet<&MemberId> {
        let configured = self.effective.policy().members().map(|m| &m.id);
        let generated = self.effective.lineage_members().map(|(id, _)| id);
        configured.chain(generated).collect()
    }

    /// Why [`Self::decide`] allows nobody, when it does: what the sender lacks for any
    /// recipient, or nothing.
    pub(crate) fn none_because(&self) -> NoneBecause {
        let any = Action::Capability {
            kind: "team.message",
            scope: None,
        };
        match authorize_with_ceiling(&self.effective, self.live, self.sender, any, self.ceiling) {
            Decision::Allow => NoneBecause::NoRecipient,
            Decision::Deny(DenyReason::NotGranted) => NoneBecause::NotGranted,
            // The chain itself: a session above is missing, or the chain is broken.
            Decision::Deny(_) => NoneBecause::AboveNotLive,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use swarm_kernel_core::ids::RoleId;
    use swarm_kernel_core::lineage::{LineageEntry, LineageState};
    use swarm_kernel_core::policy::{
        Concurrency, Member, MemberOrigin, MessageScope, Policy, PolicyParts, Role,
    };

    use super::*;

    /// The decision as it was at `k-lost-race` `f40097e9`, before the member set was kept for
    /// many recipients and before a grant looked a value up in its scope. A copy on purpose: a
    /// change of a rule changes this test too.
    mod before {
        use swarm_kernel_core::authz::{Entry, Membership};
        use swarm_kernel_core::policy::IMPLIED_BY_OMITTED;

        use super::*;

        pub(super) fn send_decision(
            members: &Members,
            live: &dyn Liveness,
            sender: &MemberId,
            to: &MemberId,
            ceiling: Option<&[Grant]>,
        ) -> Decision {
            let reachable = members.policy.member(to).is_some()
                || (members.kernel && members.effective().is_reachable(to));
            if !reachable {
                return Decision::Deny(DenyReason::UnknownTarget);
            }
            if to == sender {
                return Decision::Deny(DenyReason::SelfTarget);
            }
            match decide(&members.effective(), live, sender, to, ceiling) {
                Ok(()) => Decision::Allow,
                Err(reason) => Decision::Deny(reason),
            }
        }

        fn require(condition: bool, reason: DenyReason) -> Result<(), DenyReason> {
            if condition { Ok(()) } else { Err(reason) }
        }

        fn decide(
            policy: &dyn Membership,
            live: &dyn Liveness,
            principal: &MemberId,
            to: &MemberId,
            ceiling: Option<&[Grant]>,
        ) -> Result<(), DenyReason> {
            let sender = policy
                .entry(principal)
                .ok_or(DenyReason::UnknownPrincipal)?;
            require(to != principal, DenyReason::SelfTarget)?;
            require(policy.entry(to).is_some(), DenyReason::UnknownTarget)?;
            let mut chain = actor_chain(policy, live, principal)?;
            if by_topology(policy, &sender, to) {
                chain.clear();
            }
            if let Some(grants) = ceiling {
                chain.push(Some(grants));
            }
            require(
                chain
                    .iter()
                    .all(|link| holds(*link, "team.message", Some(to.as_str()))),
                DenyReason::NotGranted,
            )
        }

        fn by_topology(policy: &dyn Membership, sender: &Entry<'_>, to: &MemberId) -> bool {
            let explicit = |grants: &[Grant]| grants.iter().any(|g| g.kind() == "team.message");
            sender.generated
                && to != sender.id
                && policy.entry(to).is_some()
                && (sender.parent == Some(to) || policy.is_contact(to))
                && sender.grants.is_some_and(explicit)
        }

        fn actor_chain<'p>(
            policy: &'p dyn Membership,
            live: &dyn Liveness,
            principal: &MemberId,
        ) -> Result<Vec<Option<&'p [Grant]>>, DenyReason> {
            let mut chain = Vec::new();
            let mut seen = BTreeSet::new();
            let mut current = policy
                .entry(principal)
                .ok_or(DenyReason::UnknownPrincipal)?;
            loop {
                require(seen.insert(current.id), DenyReason::InvalidChain)?;
                require(
                    live.is_live(current.id),
                    DenyReason::NotLive(current.id.clone()),
                )?;
                chain.push(current.grants);
                if !current.generated {
                    return Ok(chain);
                }
                let parent = current.parent.ok_or(DenyReason::InvalidChain)?;
                current = policy.entry(parent).ok_or(DenyReason::InvalidChain)?;
            }
        }

        fn holds(grants: Option<&[Grant]>, kind: &str, scope: Option<&str>) -> bool {
            match grants {
                None => IMPLIED_BY_OMITTED.contains(&kind),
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
    }

    /// SplitMix64, so that every run makes the same Swarms.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let of = u64::try_from(n).unwrap();
            usize::try_from((z ^ (z >> 31)).checked_rem(of).unwrap()).unwrap()
        }

        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }
    }

    struct Sessions(BTreeSet<MemberId>);

    impl Liveness for Sessions {
        fn is_live(&self, member: &MemberId) -> bool {
            self.0.contains(member)
        }
    }

    const CONFIGURED: usize = 5;
    const GENERATED: usize = 7;
    /// Names from here on are of nobody.
    const EVERYBODY: usize = CONFIGURED + GENERATED;

    fn id(n: usize) -> MemberId {
        MemberId::parse(&format!("m{n}")).unwrap()
    }

    fn grant(rng: &mut Rng) -> Grant {
        let some = |rng: &mut Rng| match rng.below(3) {
            0 => None,
            1 => Some(vec![]),
            _ => Some(vec![format!("m{}", rng.below(EVERYBODY)), "*".to_owned()]),
        };
        match rng.below(10) {
            0 | 1 => Grant::TeamMessage {
                scope: MessageScope::Any,
            },
            2..=5 => {
                let names = rng.below(6);
                Grant::TeamMessage {
                    scope: MessageScope::Members(
                        (0..names).map(|_| id(rng.below(EVERYBODY + 2))).collect(),
                    ),
                }
            }
            // Many names, half of the time also of members.
            6 => {
                let from = if rng.one_in(2) { 3 } else { 100 };
                Grant::TeamMessage {
                    scope: MessageScope::Members((from..).take(256).map(id).collect()),
                }
            }
            7 => Grant::FilesRead { scope: some(rng) },
            8 => Grant::WebFetch { scope: some(rng) },
            _ => Grant::SwarmSpawn,
        }
    }

    /// `None` is the default rules, or no ceiling.
    fn grants(rng: &mut Rng) -> Option<Vec<Grant>> {
        if rng.one_in(3) {
            return None;
        }
        let many = rng.below(4);
        Some((0..many).map(|_| grant(rng)).collect())
    }

    fn role(n: usize) -> RoleId {
        RoleId::parse(&format!("r{n}")).unwrap()
    }

    /// A Swarm with some members, of which some are not there, below a parent that is not, or
    /// below each other.
    fn swarm(rng: &mut Rng) -> Members {
        let mut members: Vec<Member> = (0..CONFIGURED)
            .map(|n| Member {
                id: id(n),
                role: role(rng.below(3)),
                pool: None,
                origin: MemberOrigin::Configured,
            })
            .collect();
        // A policy of the time before lineage names generated members itself.
        if rng.one_in(4) {
            members[CONFIGURED - 1].origin = MemberOrigin::Generated { parent: id(0) };
        }
        let policy = Policy::new(PolicyParts {
            orchestrator: None,
            roles: (0..3)
                .map(|n| Role {
                    id: role(n),
                    grants: grants(rng),
                })
                .collect(),
            members,
            concurrency: Concurrency {
                pools: BTreeMap::new(),
                expiry_minutes: 60,
            },
            spawn_policy: None,
            contact_members: (0..CONFIGURED - 1)
                .filter(|_| rng.one_in(4))
                .map(id)
                .collect(),
        })
        .unwrap();
        let kernel = !rng.one_in(8);
        let mut entries = BTreeMap::new();
        for n in CONFIGURED..EVERYBODY {
            // Without the authority of the kernel no lineage is read.
            if !kernel || rng.one_in(5) {
                continue;
            }
            let parent = if rng.one_in(10) {
                rng.below(EVERYBODY)
            } else {
                rng.below(n)
            };
            let state = match rng.below(10) {
                0 => LineageState::Admitted,
                1 => LineageState::Terminated,
                _ => LineageState::Active,
            };
            let entry = LineageEntry {
                parent: id(parent),
                grants: grants(rng),
                state,
                depth: 1,
                generation: 1,
            };
            entries.insert(id(n), entry);
        }
        Members {
            policy: Arc::new(policy),
            kernel,
            latest: BTreeMap::new(),
            entries,
            retired: BTreeMap::new(),
        }
    }

    /// Kept for many recipients, the decision about each is the one from before, with its reason.
    #[test]
    fn the_decision_about_every_pair_is_the_one_from_before() {
        let mut rng = Rng(261_228);
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for round in 0..1_500 {
            let members = swarm(&mut rng);
            let live = Sessions((0..EVERYBODY).filter(|_| !rng.one_in(8)).map(id).collect());
            let ceiling = grants(&mut rng);
            for sender in (0..=EVERYBODY).map(id) {
                let sending = Sending::new(&members, &live, &sender, ceiling.as_deref());
                for to in (0..=EVERYBODY).map(id) {
                    let now = sending.decide(&to);
                    let old =
                        before::send_decision(&members, &live, &sender, &to, ceiling.as_deref());
                    assert_eq!(now, old, "round {round}: {sender} to {to}");
                    let kind = match now {
                        Decision::Deny(DenyReason::NotLive(_)) => "NotLive".to_owned(),
                        other => format!("{other:?}"),
                    };
                    *seen.entry(kind).or_default() += 1;
                }
            }
        }
        println!("{seen:?}");
        // Each answer has been seen often.
        for kind in [
            "Allow",
            "NotLive",
            "Deny(NotGranted)",
            "Deny(InvalidChain)",
            "Deny(SelfTarget)",
            "Deny(UnknownPrincipal)",
            "Deny(UnknownTarget)",
        ] {
            assert!(
                seen.get(kind).is_some_and(|n| *n > 1_000),
                "{kind}: {seen:?}"
            );
        }
    }
}
