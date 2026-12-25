//! LEAKED-TOKEN-2, the deciding function of `core/src/leaked.rs`, checked without its code: a
//! model that knows the history (who really asked for each member, when an operator started a
//! new agent, who leased each work and who set each place) builds the rows of an honest
//! ledger. The plan must end exactly what is the holder's. Then values that cannot be read
//! and rows that are missing are added: whatever they are, everything of the holder must
//! still end. `verifier_leaked_walk.rs` checks the same with a whole kernel, which writes
//! the rows itself.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use swarm_kernel_core::asked::Used;
    use swarm_kernel_core::authority::{Authority, PlacementOrigin};
    use swarm_kernel_core::binding::SessionOwner;
    use swarm_kernel_core::credential::Leaked;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{
        BindingKind, CredentialId, DeliveryId, DriverId, Epoch, IntentId, MemberId, OperatorId,
        ProposalId, ReplayKey, SessionId, SwarmId,
    };
    use swarm_kernel_core::leaked::{
        Change, CredentialRow, DeliveryRow, Found, IntentRow, LastLease, MemberRow, Placed,
        ProposalRow, SessionRow, StoredForms, Vouched, WorkRow, plan,
    };
    use swarm_kernel_core::lineage::{
        IntentKind, IntentOrigin, IntentState, LineageState, ProposalState,
    };
    use swarm_kernel_core::traits::{PrincipalRef, StoreError, WallMs};

    /// The driver whose token is stolen, and an honest one.
    const A: DriverId = DriverId::from_u128(1);
    const B: DriverId = DriverId::from_u128(2);
    const O: OperatorId = OperatorId::from_u128(3);
    /// A driver that is no longer stored.
    const GONE: DriverId = DriverId::from_u128(8);

    struct Forms(std::cell::Cell<u128>);

    impl StoredForms for Forms {
        fn sender(&self, _: &[u8]) -> Option<Vouched> {
            None
        }
        fn policy_members(&self, _: &[u8]) -> Option<BTreeSet<MemberId>> {
            None
        }
        fn new_intent_id(&self) -> Result<IntentId, StoreError> {
            self.0.set(self.0.get().wrapping_add(1));
            Ok(IntentId::from_u128(self.0.get()))
        }
    }

    /// `n` ledgers; more with `LEDGERS`, which says how many times as many.
    fn seeds(n: u64) -> std::ops::RangeInclusive<u64> {
        let more = std::env::var("LEDGERS").ok().and_then(|v| v.parse().ok());
        1..=n.saturating_mul(more.unwrap_or(1))
    }

    struct Dice(u64);

    impl Dice {
        fn new(seed: u64) -> Self {
            Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
        }

        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 11)
                .expect("64 bits")
                .checked_rem(n)
                .expect("n")
        }

        fn of<T: Clone>(&mut self, all: &[T]) -> T {
            all[self.below(all.len())].clone()
        }

        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Life {
        /// No session yet; its `create` is open.
        Admitted,
        Active,
        Ended,
        /// Retention deleted its row and its `create`.
        Old,
    }

    /// Why an agent is there.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Cause {
        /// The holder, or an agent that is there because of the holder, asked for it.
        Holder,
        /// Everybody who asked is somebody else.
        Others,
        /// Of somebody nobody can say who it is.
        Unknown,
    }

    impl Cause {
        /// The cause of one that has both.
        fn and(self, other: Self) -> Self {
            match (self, other) {
                (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
                (Self::Holder, _) | (_, Self::Holder) => Self::Holder,
                _ => Self::Others,
            }
        }

        fn counts(self) -> bool {
            self != Self::Others
        }
    }

    /// What is true of a member, whatever the ledger still says.
    #[derive(Clone)]
    struct Truth {
        name: MemberId,
        life: Life,
        /// Why the first agent was there.
        first: Cause,
        /// The number of the last message before an operator started a new agent.
        new_agent: Option<u64>,
        /// Who is to be written down for it. `None`: nobody knew.
        list: Option<BTreeSet<DriverId>>,
        generation: Option<u64>,
    }

    impl Truth {
        fn of_policy(name: MemberId, life: Life) -> Self {
            Self {
                name,
                life,
                first: Cause::Others,
                new_agent: None,
                list: Some(BTreeSet::new()),
                generation: None,
            }
        }

        /// Why the agent is there that has the ID now.
        fn cause(&self) -> Cause {
            if self.new_agent.is_some() {
                Cause::Others
            } else {
                self.first
            }
        }

        fn theirs(&self) -> bool {
            self.cause().counts()
        }

        /// What is written for somebody that these ask for below it.
        fn below(&self, by: &[DriverId]) -> Option<BTreeSet<DriverId>> {
            let mut list = match self.new_agent {
                Some(_) => BTreeSet::new(),
                None => self.list.clone()?,
            };
            list.extend(by);
            Some(list)
        }
    }

    fn cause_of(by: &[DriverId]) -> Cause {
        by.iter().fold(Cause::Others, |c, d| {
            c.and(match *d {
                A => Cause::Holder,
                B => Cause::Others,
                _ => Cause::Unknown,
            })
        })
    }

    /// Who asks: one of them, both, or one that is gone.
    fn askers(dice: &mut Dice) -> Vec<DriverId> {
        match dice.below(16) {
            0..=4 => vec![A],
            5 => vec![A, B],
            6 => vec![GONE],
            _ => vec![B],
        }
    }

    #[derive(Default)]
    struct World {
        found: Found<String>,
        /// The rows that are the holder's, by key.
        theirs: BTreeSet<String>,
        /// Who has to remove what the work with this `replay_key` may have left.
        removes: BTreeMap<String, DriverId>,
        /// The Swarms whose placement a human has to check.
        places: BTreeSet<SwarmId>,
        next: u128,
    }

    impl World {
        fn id(&mut self) -> u128 {
            self.next = self.next.wrapping_add(1);
            self.next.wrapping_add(1_000)
        }

        fn mark(&mut self, key: &str, theirs: bool) {
            if theirs {
                self.theirs.insert(key.to_owned());
            }
        }
    }

    fn driver(theirs: bool) -> DriverId {
        if theirs { A } else { B }
    }

    /// One honest ledger. The names of both Swarms are the same when `shared`.
    fn world(dice: &mut Dice) -> World {
        let mut w = World::default();
        w.found.principals = [
            PrincipalRef::Driver(A),
            PrincipalRef::Driver(B),
            PrincipalRef::Operator(O),
        ]
        .into();
        let shared = dice.one_in(3);
        for n in 0..2_u128 {
            let swarm = SwarmId::from_u128(n.wrapping_add(1));
            swarm_in(dice, &mut w, swarm, n, shared);
        }
        w
    }

    fn swarm_in(dice: &mut Dice, w: &mut World, swarm: SwarmId, n: u128, shared: bool) {
        let name = |text: &str, i: usize| {
            let tag = if shared { 9 } else { n };
            MemberId::parse(&format!("{text}{i}-{tag}")).expect("a name")
        };
        let mut who: Vec<Truth> = (0..3)
            .map(|i| Truth::of_policy(name("own", i), Life::Active))
            .collect();
        let mut policy: BTreeSet<MemberId> = who.iter().map(|m| m.name.clone()).collect();
        for i in 0..dice.below(10) {
            // An operator starts a new agent for one that is over, whoever asked for it.
            let over = |m: &Truth| matches!(m.life, Life::Ended | Life::Old);
            let at: Vec<usize> = (0..who.len()).filter(|i| over(&who[*i])).collect();
            if !at.is_empty() && dice.one_in(4) {
                let m = &mut who[dice.of(&at)];
                m.life = Life::Active;
                // The kernel notes that only where somebody was written down.
                if m.list != Some(BTreeSet::new()) {
                    let now = u64::try_from(dice.below(12)).expect("small");
                    m.new_agent = Some(now);
                }
                policy.insert(m.name.clone());
                continue;
            }
            let m = member(dice, w, swarm, name("kid", i), &who);
            // A human may adopt any of them, also one of the holder.
            if dice.one_in(4) {
                policy.insert(m.name.clone());
            }
            who.push(m);
        }
        // The policy had it once.
        who.push(Truth::of_policy(name("was", 0), Life::Old));
        w.found.policies.insert(swarm, policy);
        let authority = if dice.one_in(5) {
            Authority::Native
        } else {
            Authority::Kernel
        };
        w.found.authority.insert(swarm, authority);
        let some = IntentId::from_u128(7);
        let by = dice.of(&[
            Some(PlacementOrigin::Operator),
            Some(PlacementOrigin::Import),
            Some(PlacementOrigin::Driver(A, some)),
            Some(PlacementOrigin::Driver(B, some)),
            None,
        ]);
        w.found.placed.insert(swarm, by);
        if authority == Authority::Kernel
            && matches!(by, None | Some(PlacementOrigin::Driver(A, _)))
        {
            w.places.insert(swarm);
        }
        for m in &who {
            let row = Used {
                asked_by: m.list.clone(),
                restored: m.new_agent,
            };
            w.found.used.insert((swarm, m.name.clone()), row);
        }
        let sessions = sessions(dice, w, swarm, &who);
        messages(dice, w, swarm, &who, &sessions);
        proposals(dice, w, swarm, &who);
        work(dice, w, swarm, &who);
    }

    fn member(
        dice: &mut Dice,
        w: &mut World,
        swarm: SwarmId,
        name: MemberId,
        who: &[Truth],
    ) -> Truth {
        // Only one with a session can have asked.
        let above: Vec<Truth> = who
            .iter()
            .filter(|p| p.life != Life::Admitted)
            .cloned()
            .collect();
        let parent = dice.of(&above);
        // The host of a `native` time brings some, below others.
        let by = if dice.one_in(5) {
            Vec::new()
        } else {
            askers(dice)
        };
        let mut first = parent.cause().and(cause_of(&by));
        let mut list = parent.below(&by);
        // An old ledger does not say who asked.
        if dice.one_in(12) {
            first = Cause::Unknown;
            list = None;
        }
        // Whoever ends takes along all below it.
        let life = if matches!(parent.life, Life::Ended | Life::Old) {
            dice.of(&[Life::Ended, Life::Old])
        } else {
            dice.of(&[Life::Admitted, Life::Active, Life::Ended, Life::Old])
        };
        let generation = 1;
        let theirs = first.counts();
        if life != Life::Old {
            let key = format!("member {swarm} {name}");
            // One with a session stays, for the human to look at.
            w.mark(&key, theirs && life == Life::Admitted);
            w.found.members.push(MemberRow {
                key,
                swarm: Some(swarm),
                member: Some(name.clone()),
                generation: Some(generation),
                parent: Some(parent.name.clone()),
                state: Some(match life {
                    Life::Admitted => LineageState::Admitted,
                    Life::Active => LineageState::Active,
                    Life::Ended | Life::Old => LineageState::Terminated,
                }),
                bound: Some(life != Life::Admitted),
            });
        }
        if life == Life::Admitted {
            let i = Work {
                kind: IntentKind::Create,
                id: IntentId::from_u128(w.id()),
                of: Some((name.clone(), Some(generation))),
                ends: theirs,
            };
            open_work(dice, w, swarm, i, &[]);
        }
        Truth {
            name,
            life,
            first,
            new_agent: None,
            list,
            generation: Some(generation),
        }
    }

    /// Returns each session with its owner.
    fn sessions(
        dice: &mut Dice,
        w: &mut World,
        swarm: SwarmId,
        who: &[Truth],
    ) -> Vec<(SessionId, bool)> {
        let mut out = Vec::new();
        for m in who.iter().filter(|m| m.life == Life::Active) {
            // The operator binds sessions too.
            let owner = dice.of(&[
                SessionOwner::Driver(A),
                SessionOwner::Driver(B),
                SessionOwner::Operator(O),
            ]);
            let own = owner == SessionOwner::Driver(A);
            let id = SessionId::from_u128(w.id());
            let current = !dice.one_in(5);
            let key = format!("session {swarm} {}", m.name);
            w.mark(&key, current && (own || m.theirs()));
            w.found.sessions.push(SessionRow {
                key,
                id: Some(id),
                swarm: Some(swarm),
                member: Some(m.name.clone()),
                epoch: Some(Epoch::FIRST),
                owner: Some(owner),
                current,
            });
            out.push((id, own));
        }
        out
    }

    fn messages(
        dice: &mut Dice,
        w: &mut World,
        swarm: SwarmId,
        who: &[Truth],
        sessions: &[(SessionId, bool)],
    ) {
        for _ in 0..dice.below(8) {
            let from = dice.of(who);
            if from.life == Life::Admitted {
                continue;
            }
            let own = dice.one_in(4);
            let (sender, own) = if sessions.is_empty() || dice.one_in(2) {
                (Vouched::Driver(driver(own)), own)
            } else {
                let (session, of_a) = dice.of(sessions);
                let id = CredentialId::from_u128(w.id());
                let issuer = if own {
                    PrincipalRef::Driver(A)
                } else {
                    dice.of(&[PrincipalRef::Driver(B), PrincipalRef::Operator(O)])
                };
                w.found.credentials.insert(
                    id,
                    CredentialRow {
                        issuer: Some(issuer),
                        session: Some(session),
                    },
                );
                (Vouched::Credential(id), own || of_a)
            };
            let id = DeliveryId::from_u128(w.id());
            let key = format!("message {id} of {} in {swarm}", from.name);
            // The mail of one with a new agent is that of whoever was there when it was sent.
            let order = u64::try_from(dice.below(16)).expect("small");
            let by_new = from.new_agent.is_some_and(|last| order > last);
            w.mark(&key, own || (from.first.counts() && !by_new));
            w.found.deliveries.push(DeliveryRow {
                key,
                id: Some(id),
                swarm: Some(swarm),
                from: Some(from.name.clone()),
                recipient: Some(dice.of(who).name),
                state: Some(dice.of(&[
                    DeliveryState::Admitted,
                    DeliveryState::Queued,
                    DeliveryState::Uncertain,
                    DeliveryState::HandedOff,
                ])),
                outcome_unknown: Some(dice.one_in(3)),
                stranded: Some(false),
                sender: Some(sender),
                admission_order: Some(order),
            });
        }
    }

    fn proposals(dice: &mut Dice, w: &mut World, swarm: SwarmId, who: &[Truth]) {
        let above: Vec<Truth> = who
            .iter()
            .filter(|m| m.life == Life::Active)
            .cloned()
            .collect();
        for i in 0..dice.below(4) {
            let parent = dice.of(&above);
            let id = ProposalId::from_u128(w.id());
            let member = MemberId::parse(&format!("asked{i}-{swarm}").to_lowercase());
            let member = member.unwrap_or_else(|_| {
                MemberId::parse(&format!("asked{i}-{}", swarm.as_u128())).expect("a name")
            });
            // The parent can have got its new agent after it asked.
            let mut asked = parent.clone();
            if dice.one_in(2) {
                asked.new_agent = None;
            }
            let by = askers(dice);
            let key = format!("proposal {id}");
            w.mark(&key, asked.cause().and(cause_of(&by)).counts());
            w.found.proposals.push(ProposalRow {
                key,
                id: Some(id),
                swarm: Some(swarm),
                member: Some(member),
                parent: Some(parent.name),
                state: Some(ProposalState::Pending),
                asked_by: asked.below(&by),
            });
        }
    }

    struct Work {
        kind: IntentKind,
        id: IntentId,
        of: Option<(MemberId, Option<u64>)>,
        /// It ends because of its member.
        ends: bool,
    }

    /// Who leased a work: nobody, one of both once, or somebody more than once.
    fn lease(dice: &mut Dice) -> (u64, LastLease, bool) {
        match dice.below(8) {
            0..=3 => (0, LastLease::None, false),
            4 | 5 => (1, LastLease::By(B), false),
            6 => (1, LastLease::By(A), true),
            _ => (2, LastLease::By(B), true),
        }
    }

    /// Adds open work that waits for `on`, each with whether it is the holder's.
    fn open_work(
        dice: &mut Dice,
        w: &mut World,
        swarm: SwarmId,
        i: Work,
        on: &[(IntentId, bool)],
    ) -> (IntentId, bool) {
        let (lease_epoch, lease, leased) = lease(dice);
        let state = if lease_epoch == 0 {
            IntentState::Pending
        } else {
            dice.of(&[
                IntentState::Pending,
                IntentState::Dispatching,
                IntentState::Uncertain,
            ])
        };
        let binds = matches!(
            i.kind,
            IntentKind::Create | IntentKind::Reset | IntentKind::Rebind
        );
        let some = IntentId::from_u128(7);
        let (placed, there) = match dice.below(7) {
            0 | 1 if binds => (Placed::By(Some(PlacementOrigin::Operator)), false),
            2 if binds => (Placed::By(Some(PlacementOrigin::Import)), false),
            3 if binds => (Placed::By(Some(PlacementOrigin::Driver(B, some))), false),
            4 if binds => (Placed::By(Some(PlacementOrigin::Driver(A, some))), true),
            _ => (Placed::Nowhere, false),
        };
        let waits = on.iter().any(|(_, theirs)| *theirs);
        // An `archive` or `cleanup` removes something; a `workspace` or `publish` of the
        // holder is not taken as done by whoever waits for it.
        let ends = (binds && (leased || there || i.ends)) || waits;
        let key = format!("work {} {} in {swarm}", i.kind, i.id);
        w.mark(&key, ends);
        let replay_key = format!("key-{}", i.id.as_u128());
        // Something may be there when anybody but the holder says that it began, and when
        // the holder had it at all.
        if ends && binds && (leased || state != IntentState::Pending) {
            let who = if let LastLease::By(d) = lease { d } else { A };
            w.removes.insert(replay_key.clone(), who);
        }
        let depends_on: Vec<IntentId> = on.iter().map(|(id, _)| *id).collect();
        w.found.work.insert(
            i.id,
            WorkRow {
                state: Some(state),
                lease_epoch: Some(lease_epoch),
                lease,
                depends_on: Some(depends_on.clone()),
            },
        );
        let (member, generation) = i.of.map_or((None, None), |(m, g)| (Some(m), g));
        w.found.intents.push(IntentRow {
            key,
            id: Some(i.id),
            swarm: Some(swarm),
            kind: Some(i.kind),
            origin: Some(IntentOrigin::Spawn),
            state: Some(state),
            outcome_unknown: Some(state == IntentState::Uncertain),
            lease_epoch: Some(lease_epoch),
            lease,
            pin: None,
            member,
            generation: Some(generation),
            replay_key: ReplayKey::parse(&replay_key).ok(),
            binding_kind: Some(BindingKind::paseo()),
            session: None,
            depends_on: Some(depends_on),
            placed,
        });
        (i.id, ends || leased)
    }

    fn work(dice: &mut Dice, w: &mut World, swarm: SwarmId, who: &[Truth]) {
        let mut all: Vec<(IntentId, bool)> = Vec::new();
        let mut done: BTreeSet<IntentId> = BTreeSet::new();
        for _ in 0..dice.below(12) {
            let id = IntentId::from_u128(w.id());
            let mut on: Vec<(IntentId, bool)> = Vec::new();
            for _ in 0..dice.below(3) {
                if !all.is_empty() {
                    on.push(dice.of(&all));
                }
            }
            // What is done waited only for done work. Only a short row stays of it.
            if dice.one_in(3) && on.iter().all(|(id, _)| done.contains(id)) {
                done.insert(id);
                let (epoch, by, leased) = match lease(dice) {
                    (0, _, _) => (1, LastLease::By(B), false),
                    other => other,
                };
                let waited = on.iter().any(|(_, theirs)| *theirs);
                w.found.work.insert(
                    id,
                    WorkRow {
                        state: Some(IntentState::Done),
                        lease_epoch: Some(epoch),
                        lease: by,
                        depends_on: Some(on.iter().map(|(id, _)| *id).collect()),
                    },
                );
                all.push((id, leased || waited));
                continue;
            }
            let of = dice.of(who);
            let kind = dice.of(&[
                IntentKind::Create,
                IntentKind::Reset,
                IntentKind::Reset,
                IntentKind::Rebind,
                IntentKind::Workspace,
                IntentKind::Publish,
                IntentKind::Archive,
                IntentKind::Cleanup,
            ]);
            let member = Some((of.name.clone(), of.generation));
            let i = match kind {
                // A plan creates members of the policy.
                IntentKind::Create if of.theirs() || of.life != Life::Active => continue,
                IntentKind::Reset | IntentKind::Rebind if of.life != Life::Active => continue,
                IntentKind::Workspace | IntentKind::Publish => Work {
                    kind,
                    id,
                    of: None,
                    ends: false,
                },
                IntentKind::Archive | IntentKind::Cleanup => {
                    on.clear();
                    Work {
                        kind,
                        id,
                        of: member,
                        ends: false,
                    }
                }
                _ => Work {
                    kind,
                    id,
                    of: member,
                    ends: kind != IntentKind::Rebind && of.theirs(),
                },
            };
            all.push(open_work(dice, w, swarm, i, &on));
        }
    }

    /// What the plan does.
    struct Done {
        /// The rows that it ends, with how often it names each.
        rows: BTreeMap<String, usize>,
        /// The `replay_key` of each `cleanup`, and the driver that gets it.
        removes: BTreeMap<String, DriverId>,
        places: BTreeSet<SwarmId>,
    }

    fn ended(found: &Found<String>) -> Done {
        let mut out = Done {
            rows: BTreeMap::new(),
            removes: BTreeMap::new(),
            places: BTreeSet::new(),
        };
        let forms = Forms(std::cell::Cell::new(1 << 100));
        let mut told = Leaked::default();
        let (plan, _) = plan(A, WallMs(1 << 40), found, &forms, &mut told).expect("a plan");
        for step in plan.steps {
            let key = match step.change {
                Change::Suspend(k)
                | Change::EndSession(k)
                | Change::Expire(k, _)
                | Change::Withdraw(k)
                | Change::SettleIntent(k, _, _)
                | Change::Terminate(k, _)
                | Change::Reject(k) => k,
                Change::IssueIntent(i) => {
                    assert_eq!(i.kind, IntentKind::Cleanup);
                    let who = i.pin.expect("a driver").principal;
                    let again = out.removes.insert(i.replay_key.to_string(), who);
                    assert_eq!(again, None, "{} twice", i.replay_key);
                    continue;
                }
                Change::Strand(_) => continue,
            };
            let n = out.rows.entry(key).or_default();
            *n = n.saturating_add(1);
        }
        out.places.extend(told.placements);
        out
    }

    /// Every kind of row has to be there on both sides, or the comparison says nothing.
    #[test]
    fn the_plan_ends_exactly_what_is_the_holders() {
        let mut seen: BTreeMap<(String, bool), usize> = BTreeMap::new();
        for seed in seeds(20_000) {
            let w = world(&mut Dice::new(seed));
            let done = ended(&w.found);
            assert_eq!(done.removes, w.removes, "seed {seed}");
            assert_eq!(done.places, w.places, "seed {seed}");
            let ended = done.rows;
            let once: BTreeSet<String> = ended.keys().cloned().collect();
            let spared: Vec<_> = w.theirs.difference(&once).collect();
            let honest: Vec<_> = once.difference(&w.theirs).collect();
            assert!(
                spared.is_empty() && honest.is_empty(),
                "seed {seed}: spared {spared:?}, ended {honest:?} in {:#?}",
                w.found
            );
            assert!(ended.values().all(|n| *n == 1), "seed {seed}: {ended:?}");
            let f = &w.found;
            let keys = (f.sessions.iter().filter(|s| s.current).map(|r| &r.key))
                .chain(f.deliveries.iter().map(|r| &r.key))
                .chain(f.intents.iter().map(|r| &r.key))
                .chain(f.members.iter().map(|r| &r.key))
                .chain(f.proposals.iter().map(|r| &r.key));
            for key in keys {
                let kind = key.strip_prefix("work ").unwrap_or(key);
                let kind = kind.split(' ').next().unwrap_or_default().to_owned();
                let n = seen.entry((kind, once.contains(key))).or_default();
                *n = n.saturating_add(1);
            }
        }
        for kind in [
            "session", "message", "member", "proposal", "create", "reset", "rebind",
        ] {
            for side in [true, false] {
                let n = seen.get(&(kind.to_owned(), side)).copied().unwrap_or(0);
                assert!(n > 1_000, "{kind} ended {side}: {n} of {seen:?}");
            }
        }
        for kind in ["archive", "cleanup"] {
            assert!(!seen.contains_key(&(kind.to_owned(), true)), "{seen:?}");
        }
    }

    /// Makes one value unreadable or removes one row. Returns what it did, and the keys of
    /// rows that are gone with it.
    fn damage(dice: &mut Dice, f: &mut Found<String>) -> Option<(String, Option<String>)> {
        fn at<T>(dice: &mut Dice, rows: &[T]) -> Option<usize> {
            (!rows.is_empty()).then(|| dice.below(rows.len()))
        }
        fn key<K: Ord + Clone, V>(dice: &mut Dice, map: &BTreeMap<K, V>) -> Option<K> {
            let keys: Vec<K> = map.keys().cloned().collect();
            (!keys.is_empty()).then(|| dice.of(&keys))
        }
        macro_rules! blank {
            ($row:expr, $n:expr, $($field:ident),+) => {{
                let names = [$(stringify!($field)),+];
                let name = names[$n];
                $(if name == stringify!($field) { $row.$field = None; })+
                name
            }};
        }
        let done = match dice.below(18) {
            0..=2 => {
                let i = at(dice, &f.members)?;
                let n = dice.below(6);
                let r = &mut f.members[i];
                let name = blank!(r, n, swarm, member, generation, parent, state, bound);
                (format!("{} without {name}", r.key), None)
            }
            3 | 4 => {
                let i = at(dice, &f.members)?;
                let r = f.members.remove(i);
                (format!("no {}", r.key), Some(r.key))
            }
            5 => {
                let i = at(dice, &f.sessions)?;
                let n = dice.below(5);
                let r = &mut f.sessions[i];
                let name = blank!(r, n, id, swarm, member, epoch, owner);
                (format!("{} without {name}", r.key), None)
            }
            6 => {
                let i = at(dice, &f.deliveries)?;
                let n = dice.below(9);
                let r = &mut f.deliveries[i];
                let name = blank!(
                    r,
                    n,
                    id,
                    swarm,
                    from,
                    recipient,
                    state,
                    outcome_unknown,
                    stranded,
                    sender,
                    admission_order
                );
                (format!("{} without {name}", r.key), None)
            }
            7 | 8 => {
                let i = at(dice, &f.intents)?;
                let n = dice.below(13);
                let r = &mut f.intents[i];
                if let (0, Some(id)) = (n, r.id) {
                    f.work.remove(&id);
                }
                let name = blank!(
                    r,
                    n,
                    id,
                    swarm,
                    kind,
                    origin,
                    state,
                    outcome_unknown,
                    lease_epoch,
                    pin,
                    member,
                    generation,
                    replay_key,
                    binding_kind,
                    depends_on
                );
                (format!("{} without {name}", r.key), None)
            }
            9 => {
                let i = at(dice, &f.intents)?;
                let r = &mut f.intents[i];
                let name = if dice.one_in(2) {
                    r.lease = LastLease::Unreadable;
                    "lease"
                } else {
                    r.placed = Placed::By(None);
                    "placed"
                };
                (format!("{} without {name}", r.key), None)
            }
            10 => {
                let i = at(dice, &f.proposals)?;
                let n = dice.below(6);
                let r = &mut f.proposals[i];
                let name = blank!(r, n, id, swarm, member, parent, state, asked_by);
                (format!("{} without {name}", r.key), None)
            }
            11 | 12 => {
                let id = key(dice, &f.used)?;
                let r = f.used.get_mut(&id)?;
                let name = blank!(r, dice.below(2), asked_by, restored);
                (format!("{id:?} without {name}"), None)
            }
            13 => {
                let id = key(dice, &f.work)?;
                let n = dice.below(4);
                let r = f.work.get_mut(&id)?;
                let name = if n == 3 {
                    r.lease = LastLease::Unreadable;
                    "lease"
                } else {
                    blank!(r, n, state, lease_epoch, depends_on)
                };
                (format!("work {id} without {name}"), None)
            }
            14 => {
                let id = key(dice, &f.credentials)?;
                let n = dice.below(2);
                let r = f.credentials.get_mut(&id)?;
                let name = blank!(r, n, issuer, session);
                (format!("credential {id} without {name}"), None)
            }
            15 => {
                let id = key(dice, &f.policies)?;
                f.policies.remove(&id);
                (format!("no policy of {id}"), None)
            }
            16 => {
                let id = key(dice, &f.used)?;
                f.used.remove(&id);
                // The row is there, and nobody can say whose it is.
                let unread = dice.one_in(2);
                f.used_unreadable |= unread;
                (format!("no used {id:?}, unreadable {unread}"), None)
            }
            _ => match dice.below(2) {
                0 => {
                    let id = key(dice, &f.work)?;
                    f.work.remove(&id);
                    (format!("no work {id}"), None)
                }
                _ => {
                    let id = key(dice, &f.authority)?;
                    f.authority.remove(&id);
                    (format!("no authority of {id}"), None)
                }
            },
        };
        Some(done)
    }

    /// The rows that do not say who they are about.
    fn nameless(f: &Found<String>) -> BTreeSet<String> {
        let no = |swarm: bool, member: bool, key: &String| (!swarm || !member).then(|| key.clone());
        let members = f.members.iter();
        let sessions = f.sessions.iter();
        let mail = f.deliveries.iter();
        let work = f.intents.iter();
        members
            .filter_map(|r| no(r.swarm.is_some(), r.member.is_some(), &r.key))
            .chain(sessions.filter_map(|r| no(r.swarm.is_some(), r.member.is_some(), &r.key)))
            .chain(mail.filter_map(|r| no(r.swarm.is_some(), r.from.is_some(), &r.key)))
            .chain(work.filter_map(|r| no(r.swarm.is_some(), r.member.is_some(), &r.key)))
            .collect()
    }

    /// Every damaged value and every missing row, up to four in one ledger. Nothing of the
    /// holder is spared, with one limit: when a used ID is missing without a trace, a row that
    /// does not say who it is about cannot be about that one for anybody who reads the ledger.
    #[test]
    fn no_damage_spares_anything_of_the_holder() {
        let mut done: usize = 0;
        let mut spared: BTreeMap<String, (usize, String)> = BTreeMap::new();
        for seed in seeds(30_000) {
            let mut dice = Dice::new(seed);
            let mut w = world(&mut dice);
            let mut lost = false;
            for n in 1..=4 {
                let Some((what, gone)) = damage(&mut dice, &mut w.found) else {
                    continue;
                };
                if let Some(gone) = gone {
                    w.theirs.remove(&gone);
                }
                done = done.saturating_add(1);
                let ended = ended(&w.found).rows;
                lost |= what.starts_with("no used") && !w.found.used_unreadable;
                let limit = if lost {
                    nameless(&w.found)
                } else {
                    BTreeSet::new()
                };
                let spares = |k: &&String| !ended.contains_key(*k) && !limit.contains(*k);
                for key in w.theirs.iter().filter(spares) {
                    let kind = key.split(' ').next().unwrap_or_default();
                    let e = spared
                        .entry(format!("{kind} after {n}"))
                        .or_insert_with(|| (0, format!("seed {seed}: {key} after {what}")));
                    e.0 = e.0.saturating_add(1);
                }
            }
        }
        assert!(done > 50_000, "{done}");
        assert!(spared.is_empty(), "{done} damages: {spared:#?}");
    }

    const KID: &str = "kid";

    fn one() -> SwarmId {
        SwarmId::from_u128(1)
    }

    fn name(text: &str) -> MemberId {
        MemberId::parse(text).expect("a name")
    }

    /// Everything that `kid` can have, all of it at driver B or of nobody: a session, messages
    /// with the numbers 10 and 11 and one whose number cannot be read, a `create`, a `reset`
    /// and a `rebind`. `row`: what is stored with its ID.
    fn of_kid(row: Option<Used>) -> Found<String> {
        let mut f: Found<String> = Found {
            principals: [PrincipalRef::Driver(A), PrincipalRef::Driver(B)].into(),
            ..Found::default()
        };
        f.authority.insert(one(), Authority::Kernel);
        f.policies.insert(one(), [name("lead"), name(KID)].into());
        f.used.insert((one(), name("lead")), used(Some(&[]), None));
        if let Some(row) = row {
            f.used.insert((one(), name(KID)), row);
        }
        f.sessions.push(SessionRow {
            key: "session".to_owned(),
            id: Some(SessionId::from_u128(1)),
            swarm: Some(one()),
            member: Some(name(KID)),
            epoch: Some(Epoch::FIRST),
            owner: Some(SessionOwner::Driver(B)),
            current: true,
        });
        for (n, key, order) in [
            (1, "mail 10", Some(10)),
            (2, "mail 11", Some(11)),
            (3, "mail", None),
        ] {
            f.deliveries.push(DeliveryRow {
                key: key.to_owned(),
                id: Some(DeliveryId::from_u128(n)),
                swarm: Some(one()),
                from: Some(name(KID)),
                recipient: Some(name("lead")),
                state: Some(DeliveryState::Queued),
                outcome_unknown: Some(false),
                stranded: Some(false),
                sender: Some(Vouched::Driver(B)),
                admission_order: order,
            });
        }
        for (n, kind) in [
            (1, IntentKind::Create),
            (2, IntentKind::Reset),
            (3, IntentKind::Rebind),
        ] {
            let id = IntentId::from_u128(n);
            f.work.insert(
                id,
                WorkRow {
                    state: Some(IntentState::Pending),
                    lease_epoch: Some(0),
                    lease: LastLease::None,
                    depends_on: Some(Vec::new()),
                },
            );
            f.intents.push(IntentRow {
                key: kind.to_string(),
                id: Some(id),
                swarm: Some(one()),
                kind: Some(kind),
                origin: Some(IntentOrigin::Apply),
                state: Some(IntentState::Pending),
                outcome_unknown: Some(false),
                lease_epoch: Some(0),
                lease: LastLease::None,
                pin: None,
                member: Some(name(KID)),
                generation: Some(None),
                replay_key: ReplayKey::parse(&format!("key-{n}")).ok(),
                binding_kind: Some(BindingKind::paseo()),
                session: None,
                depends_on: Some(Vec::new()),
                placed: Placed::Nowhere,
            });
        }
        f
    }

    fn used(by: Option<&[DriverId]>, restored: Option<u64>) -> Used {
        Used {
            asked_by: by.map(|by| by.iter().copied().collect()),
            restored,
        }
    }

    fn rows(f: &Found<String>) -> BTreeSet<String> {
        ended(f).rows.into_keys().collect()
    }

    fn keys(all: &[&str]) -> BTreeSet<String> {
        all.iter().map(|k| (*k).to_owned()).collect()
    }

    /// Whether an ID with this list counts.
    const LISTS: [(Option<&[DriverId]>, bool); 7] = [
        (Some(&[]), false),
        (Some(&[B]), false),
        (Some(&[A]), true),
        (Some(&[A, B]), true),
        (Some(&[GONE]), true),
        (Some(&[B, GONE]), true),
        (None, true),
    ];

    /// The whole table: each list, with and without a new agent, for all that a member has.
    #[test]
    fn every_list_decides_over_all_that_the_member_has() {
        let all = ["session", "mail 10", "mail 11", "mail", "create", "reset"];
        for (list, counts) in LISTS {
            let without = of_kid(Some(used(list, None)));
            let want = if counts { keys(&all) } else { keys(&[]) };
            assert_eq!(rows(&without), want, "{list:?}");
            // The new agent came after the message 10. One without a number can be older.
            let with = of_kid(Some(used(list, Some(10))));
            let want = if counts {
                keys(&["mail 10", "mail"])
            } else {
                keys(&[])
            };
            assert_eq!(rows(&with), want, "{list:?} with a new agent");
        }
        // An ID without a row, whatever the policy says.
        assert_eq!(rows(&of_kid(None)), keys(&all));
    }

    /// Only the ID decides: no row of the member, of its parent or of the policy does.
    #[test]
    fn neither_the_generation_nor_the_parent_decides() {
        for (list, counts) in LISTS {
            for parent in [None, Some("lead"), Some("nobody")] {
                for (state, bound) in [
                    (Some(LineageState::Admitted), Some(false)),
                    (Some(LineageState::Active), Some(true)),
                    (Some(LineageState::Terminated), Some(true)),
                    (None, Some(true)),
                    (None, None),
                ] {
                    for policy in [true, false] {
                        let mut f = of_kid(Some(used(list, None)));
                        if !policy {
                            f.policies.clear();
                        }
                        f.members.push(MemberRow {
                            key: "generation".to_owned(),
                            swarm: Some(one()),
                            member: Some(name(KID)),
                            generation: Some(1),
                            parent: parent.map(name),
                            state,
                            bound,
                        });
                        let rows = rows(&f);
                        let what = format!("{list:?} {parent:?} {state:?} {bound:?} {policy}");
                        assert_eq!(rows.contains("session"), counts, "{what}");
                        // One that readably started, or is over, is not ended.
                        let idle = state == Some(LineageState::Admitted)
                            || (state.is_none() && bound != Some(true));
                        assert_eq!(rows.contains("generation"), counts && idle, "{what}");
                    }
                }
            }
        }
    }

    /// A pending proposal has a list of its own. A new agent of its parent clears nothing.
    #[test]
    fn a_proposal_is_judged_by_its_own_list() {
        for (list, counts) in LISTS {
            for (parent, new_agent) in [(&[][..], None), (&[A], None), (&[A], Some(10))] {
                for state in [
                    Some(ProposalState::Pending),
                    Some(ProposalState::Approved),
                    None,
                ] {
                    let mut f = of_kid(Some(used(Some(parent), new_agent)));
                    f.proposals.push(ProposalRow {
                        key: "proposal".to_owned(),
                        id: Some(ProposalId::from_u128(1)),
                        swarm: Some(one()),
                        member: Some(name("sub")),
                        parent: Some(name(KID)),
                        state,
                        asked_by: used(list, None).asked_by,
                    });
                    let ends = counts && state != Some(ProposalState::Approved);
                    let is = rows(&f).contains("proposal");
                    assert_eq!(is, ends, "{list:?} {parent:?} {new_agent:?} {state:?}");
                }
            }
        }
    }

    /// A row without a readable name or Swarm stays only when all that it can be about are
    /// spared.
    #[test]
    fn a_row_that_names_nobody_is_judged_by_all_that_can_be_meant() {
        let two = SwarmId::from_u128(2);
        let b = || used(Some(&[B]), None);
        let a = || used(Some(&[A]), None);
        // What is stored with: kid and mid here, kid in the other Swarm.
        for (kid, mid, other, sender, swarm, ends) in [
            (b(), b(), a(), false, true, false),
            (b(), a(), b(), false, true, true),
            // It names kid, so mid here is not meant.
            (b(), a(), b(), true, false, false),
            (b(), b(), a(), true, false, true),
            (b(), b(), b(), false, false, false),
            (b(), b(), a(), false, false, true),
            (b(), a(), b(), false, false, true),
        ] {
            let what = format!("{kid:?} {mid:?} {other:?} {sender} {swarm}");
            let mut f = of_kid(Some(kid));
            f.used.insert((one(), name("mid")), mid);
            f.used.insert((two, name(KID)), other);
            for d in &mut f.deliveries {
                d.from = d.from.take().filter(|_| sender);
                d.swarm = d.swarm.filter(|_| swarm);
            }
            for s in &mut f.sessions {
                s.member = s.member.take().filter(|_| sender);
                s.swarm = s.swarm.filter(|_| swarm);
            }
            for i in &mut f.intents {
                i.member = i.member.take().filter(|_| sender);
                i.swarm = i.swarm.filter(|_| swarm);
            }
            let rows_of = rows(&f);
            for key in ["session", "mail 10", "mail 11", "mail", "create", "reset"] {
                assert_eq!(rows_of.contains(key), ends, "{key}: {what}");
            }
            // Beside a used ID that cannot be read it can be about that one.
            f.used_unreadable = true;
            assert!(rows(&f).contains("mail 10"), "{what}");
        }
        // Nobody is there who can be meant.
        let mut f = of_kid(Some(b()));
        for d in &mut f.deliveries {
            d.swarm = Some(SwarmId::from_u128(7));
            d.from = None;
        }
        assert!(rows(&f).contains("mail 10"));
    }
}
