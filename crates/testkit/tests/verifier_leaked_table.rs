//! LEAKED-TOKEN-2, the table above `struct Clean` in `core/src/leaked.rs`, checked without
//! its code: a model that knows who asked for each member, who leased each work and who set
//! each place builds the rows of an honest ledger. The plan must end exactly what is the
//! holder's. Then values that cannot be read and rows that are missing are added: whatever
//! they are, everything of the holder must still end.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use swarm_kernel_core::authority::{Authority, PlacementOrigin};
    use swarm_kernel_core::binding::SessionOwner;
    use swarm_kernel_core::credential::Leaked;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{
        BindingKind, CredentialId, DeliveryId, DriverId, Epoch, IntentId, MemberId, OperatorId,
        ProposalId, ReplayKey, SessionId, SwarmId,
    };
    use swarm_kernel_core::leaked::{
        Asked, Change, CredentialRow, DeliveryRow, Found, ImportRow, IntentRow, LastLease,
        MemberRow, Placed, ProposalRow, SessionRow, SpawnRow, StoredForms, Vouched, WorkRow, plan,
    };
    use swarm_kernel_core::lineage::{
        IntentKind, IntentOrigin, IntentState, LineageState, ProposalState,
    };
    use swarm_kernel_core::traits::{PrincipalRef, StoreError, WallMs};

    /// The driver whose token is stolen, and an honest one.
    const A: DriverId = DriverId::from_u128(1);
    const B: DriverId = DriverId::from_u128(2);
    const O: OperatorId = OperatorId::from_u128(3);
    const COMMIT: WallMs = WallMs(5_000);

    struct Forms(std::cell::Cell<u128>);

    impl StoredForms for Forms {
        fn sender(&self, _: &[u8]) -> Option<Vouched> {
            None
        }
        fn asked(&self, _: &[u8]) -> Option<Asked> {
            None
        }
        fn imported(&self, _: &[u8]) -> Option<BTreeSet<MemberId>> {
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

    /// What is true of a member, whatever the ledger still says.
    #[derive(Clone)]
    struct Truth {
        name: MemberId,
        life: Life,
        /// It is of the policy, and nobody spawned it.
        policy: bool,
        /// The holder asked for it or for one that it stands under.
        theirs: bool,
        generation: Option<u64>,
        import: bool,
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
        /// The names whose row is gone in one Swarm.
        old: BTreeSet<MemberId>,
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

    /// One honest ledger. The names of both Swarms are the same when `shared`; then at most
    /// one of both rows is gone, because an answer does not say its Swarm.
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
            .map(|i| Truth {
                name: name("own", i),
                life: Life::Active,
                policy: true,
                theirs: false,
                generation: None,
                import: false,
            })
            .collect();
        let mut policy: BTreeSet<MemberId> = who.iter().map(|m| m.name.clone()).collect();
        let mut imports = BTreeSet::new();
        for i in 0..dice.below(8) {
            let m = member(dice, w, swarm, name("kid", i), &who);
            if m.import {
                imports.insert(m.name.clone());
            }
            // A human may adopt any of them, also one of the holder, or name an ended one.
            if dice.one_in(4) {
                policy.insert(m.name.clone());
            }
            who.push(m);
        }
        // The policy had it once.
        who.push(Truth {
            name: name("was", 0),
            life: Life::Old,
            policy: true,
            theirs: false,
            generation: None,
            import: false,
        });
        w.found.imports.insert(
            swarm,
            ImportRow {
                committed_at: COMMIT,
                members: imports,
            },
        );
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
        let sessions = sessions(dice, w, swarm, &who);
        messages(dice, w, swarm, &who, &sessions);
        proposals(dice, w, swarm, &who);
        work(dice, w, swarm, &who);
    }

    fn answer(w: &mut World, theirs: bool, asked: Asked) {
        w.found.spawns.push(SpawnRow {
            by: Some(PrincipalRef::Driver(driver(theirs))),
            answer: Some(asked),
        });
    }

    fn member(
        dice: &mut Dice,
        w: &mut World,
        swarm: SwarmId,
        name: MemberId,
        who: &[Truth],
    ) -> Truth {
        let import = dice.one_in(5);
        // Only one with a session can have asked. A switch brings whole trees.
        let above: Vec<Truth> = who
            .iter()
            .filter(|p| p.life != Life::Admitted && (!import || p.policy || p.import))
            .cloned()
            .collect();
        let parent = dice.of(&above);
        let by_a = !import && dice.one_in(3);
        // Whoever ends takes along all below it.
        let over = matches!(parent.life, Life::Ended | Life::Old);
        let life = if over {
            dice.of(&[Life::Ended, Life::Old])
        } else {
            dice.of(&[Life::Admitted, Life::Active, Life::Ended, Life::Old])
        };
        let life = match (import, life) {
            (true, Life::Admitted) => Life::Active,
            (true, Life::Old) => Life::Ended,
            (_, Life::Old) if !w.old.insert(name.clone()) => Life::Ended,
            _ => life,
        };
        // A switch retired it, or it retired one that an earlier switch had imported, of
        // which nothing is kept. An answer about a member of the same name whose Swarm nobody
        // can say may count for it, so it has a name of its own.
        let own_name = !name.as_str().ends_with("-9");
        let retired = life == Life::Ended && !over && own_name && dice.one_in(3);
        let silent = retired && !parent.theirs && dice.one_in(2);
        let by_a = by_a && !silent;
        let theirs = by_a || parent.theirs;
        let generation = 1;
        let admitted_at = if import {
            COMMIT
        } else {
            WallMs(u64::try_from(w.id()).expect("small"))
        };
        let create = IntentId::from_u128(w.id());
        if !import && !silent {
            let (member, up) = (name.clone(), parent.name.clone());
            if dice.one_in(3) {
                let id = ProposalId::from_u128(w.id());
                if life != Life::Old {
                    w.found.proposals.push(ProposalRow {
                        key: format!("approved {id}"),
                        id: Some(id),
                        swarm: Some(swarm),
                        member: Some(name.clone()),
                        parent: Some(parent.name.clone()),
                        state: Some(ProposalState::Approved),
                        decided_at: Some(admitted_at),
                    });
                }
                let parent = up;
                let asked = Asked::Proposal { id, member, parent };
                // The other one used the operation of the holder too. That spares nobody.
                if by_a && dice.one_in(3) {
                    answer(w, false, asked.clone());
                }
                answer(w, by_a, asked);
            } else {
                let asked = Asked::Member {
                    member,
                    parent: up,
                    generation,
                    admitted_at,
                    intent: create,
                };
                answer(w, by_a, asked);
            }
            // Retention can take the `create` first, but never that of one without a session.
            if life == Life::Admitted || life == Life::Active && dice.one_in(2) {
                let of = (swarm, name.clone(), Some(generation));
                w.found.creates.insert(create, of);
            }
        }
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
                admitted_at: Some(admitted_at),
                bound: Some(life != Life::Admitted),
                retired,
            });
        }
        if life == Life::Admitted {
            let i = Work {
                kind: IntentKind::Create,
                id: create,
                of: Some((name.clone(), Some(generation))),
                ends: theirs,
            };
            open_work(dice, w, swarm, i, &[]);
        }
        Truth {
            name,
            life,
            policy: false,
            theirs,
            generation: Some(generation),
            import,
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
            w.mark(&key, current && (own || m.theirs));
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
            w.mark(&key, own || from.theirs);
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
            // Both, when one used the operation of the other.
            let by = dice.of(&[vec![true], vec![false], vec![false], vec![true, false]]);
            for theirs in &by {
                let asked = Asked::Proposal {
                    id,
                    member: member.clone(),
                    parent: parent.name.clone(),
                };
                answer(w, *theirs, asked);
            }
            let key = format!("proposal {id}");
            w.mark(&key, !by.contains(&false) || parent.theirs);
            w.found.proposals.push(ProposalRow {
                key,
                id: Some(id),
                swarm: Some(swarm),
                member: Some(member),
                parent: Some(parent.name),
                state: Some(ProposalState::Pending),
                decided_at: None,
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
                IntentKind::Create if !of.policy || of.life != Life::Active => continue,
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
                    ends: kind == IntentKind::Reset && of.theirs,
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
        for seed in 1..=20_000 {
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
        let done = match dice.below(17) {
            0..=2 => {
                let i = at(dice, &f.members)?;
                let n = dice.below(7);
                let r = &mut f.members[i];
                let name = blank!(
                    r,
                    n,
                    swarm,
                    member,
                    generation,
                    parent,
                    state,
                    admitted_at,
                    bound
                );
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
                let n = dice.below(8);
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
                    sender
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
                let name = blank!(r, n, id, swarm, member, parent, state, decided_at);
                (format!("{} without {name}", r.key), None)
            }
            11 | 12 => {
                let i = at(dice, &f.spawns)?;
                let n = dice.below(2);
                let r = &mut f.spawns[i];
                let what = format!("{r:?}");
                let name = blank!(r, n, by, answer);
                (format!("{what} without {name}"), None)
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
            _ => match dice.below(4) {
                0 => {
                    let id = key(dice, &f.creates)?;
                    f.creates.remove(&id);
                    (format!("no create {id}"), None)
                }
                1 => {
                    let id = key(dice, &f.imports)?;
                    f.imports.remove(&id);
                    (format!("no import of {id}"), None)
                }
                2 => {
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

    /// Gives each member that the policy adopted its `create` back.
    fn keep_creates(f: &mut Found<String>) {
        for s in &f.spawns {
            let Some(Asked::Member {
                member,
                generation,
                intent,
                admitted_at,
                ..
            }) = &s.answer
            else {
                continue;
            };
            let live = f.members.iter().find(|m| {
                m.member.as_ref() == Some(member)
                    && m.admitted_at == Some(*admitted_at)
                    && m.state != Some(LineageState::Terminated)
            });
            if let Some(swarm) = live.and_then(|m| m.swarm)
                && f.policies.get(&swarm).is_some_and(|p| p.contains(member))
                && !f.creates.contains_key(intent)
            {
                let of = (swarm, member.clone(), Some(*generation));
                f.creates.insert(*intent, of);
            }
        }
    }

    /// Takes each member without a row out of the policy.
    fn forget_names(f: &mut Found<String>) {
        for (swarm, policy) in &mut f.policies {
            policy.retain(|name| {
                name.as_str().starts_with("own")
                    || f.members
                        .iter()
                        .any(|m| m.swarm == Some(*swarm) && m.member.as_ref() == Some(name))
            });
        }
    }

    /// Leaves only the answer to the holder where both got the same approved proposal.
    fn one_answer(f: &mut Found<String>) {
        let proposal = |s: &SpawnRow| match &s.answer {
            Some(Asked::Proposal { id, .. }) => Some(*id),
            _ => None,
        };
        let is_a = |s: &SpawnRow| s.by == Some(PrincipalRef::Driver(A));
        let of_a: BTreeSet<ProposalId> = f
            .spawns
            .iter()
            .filter(|s| is_a(s))
            .filter_map(proposal)
            .collect();
        let open: BTreeSet<ProposalId> = f
            .proposals
            .iter()
            .filter(|p| p.state == Some(ProposalState::Pending))
            .filter_map(|p| p.id)
            .collect();
        f.spawns.retain(|s| {
            is_a(s) || proposal(s).is_none_or(|id| open.contains(&id) || !of_a.contains(&id))
        });
    }

    /// Every damaged value, and one missing row beside them. Four things are left out:
    ///
    /// - the `create` of a generated member stays open when it or the member cannot be read;
    ///   the start closes it before anybody is offered it, see `verifier_leaked_two_damage.rs`;
    /// - a member of the policy without a row, when the answer that calls it spawned cannot be
    ///   read: if that counted, one damaged answer would end the mail of the whole policy;
    /// - a member that both drivers asked for, when the answer to the holder cannot be read:
    ///   for the same reason;
    /// - an adopted member without its row and without its `create`: no answer says then that
    ///   it was spawned in this Swarm. This is the one known limit, so a row is missing only
    ///   beside sound ones, and retention took no `create` of a member that runs here.
    #[test]
    fn no_damage_spares_anything_of_the_holder() {
        let mut done: usize = 0;
        let mut spared: BTreeMap<String, (usize, String)> = BTreeMap::new();
        for seed in 1..=30_000 {
            let mut dice = Dice::new(seed);
            let mut w = world(&mut dice);
            keep_creates(&mut w.found);
            forget_names(&mut w.found);
            one_answer(&mut w.found);
            let of_a_member = |k: &String| {
                k.starts_with("work create")
                    && w.found
                        .intents
                        .iter()
                        .any(|i| i.key == *k && i.generation != Some(None))
            };
            let kept: BTreeSet<String> = w
                .theirs
                .iter()
                .filter(|k| !of_a_member(k))
                .cloned()
                .collect();
            w.theirs = kept;
            for n in 1..=4 {
                let before = w.found.clone();
                let Some((what, gone)) = damage(&mut dice, &mut w.found) else {
                    continue;
                };
                // Without a readable policy more ends, never less.
                let missing = what.starts_with("no ") && !what.starts_with("no policy");
                if missing && n > 1 {
                    w.found = before;
                    continue;
                }
                if let Some(gone) = gone {
                    w.theirs.remove(&gone);
                }
                done = done.saturating_add(1);
                let ended = ended(&w.found).rows;
                for key in w.theirs.iter().filter(|k| !ended.contains_key(*k)) {
                    let kind = key.split(' ').next().unwrap_or_default();
                    let e = spared
                        .entry(format!("{kind} after {n}"))
                        .or_insert_with(|| (0, format!("seed {seed}: {key} after {what}")));
                    e.0 = e.0.saturating_add(1);
                }
                if missing {
                    break;
                }
            }
        }
        assert!(done > 50_000, "{done}");
        assert!(spared.is_empty(), "{done} damages: {spared:#?}");
    }

    /// Two drivers got the same approved proposal. That spares its member only while the
    /// principal of the other answer can be read as somebody else than the holder.
    #[test]
    fn an_answer_to_nobody_can_be_the_holders() {
        let swarm = SwarmId::from_u128(1);
        let name = |text: &str| MemberId::parse(text).expect("a name");
        let (kid, lead) = (name("kid"), name("lead"));
        let id = ProposalId::from_u128(9);
        for (by, ends) in [
            (Some(PrincipalRef::Driver(B)), false),
            (Some(PrincipalRef::Driver(A)), true),
            (Some(PrincipalRef::Driver(DriverId::from_u128(8))), true),
            (None, true),
        ] {
            let mut f: Found<String> = Found {
                principals: [PrincipalRef::Driver(A), PrincipalRef::Driver(B)].into(),
                ..Found::default()
            };
            f.policies.insert(swarm, [lead.clone()].into());
            f.members.push(MemberRow {
                key: "kid".to_owned(),
                swarm: Some(swarm),
                member: Some(kid.clone()),
                generation: Some(1),
                parent: Some(lead.clone()),
                state: Some(LineageState::Admitted),
                admitted_at: Some(WallMs(5)),
                bound: Some(false),
                retired: false,
            });
            f.proposals.push(ProposalRow {
                key: "approved".to_owned(),
                id: Some(id),
                swarm: Some(swarm),
                member: Some(kid.clone()),
                parent: Some(lead.clone()),
                state: Some(ProposalState::Approved),
                decided_at: Some(WallMs(5)),
            });
            for by in [Some(PrincipalRef::Driver(B)), by] {
                let answer = Some(Asked::Proposal {
                    id,
                    member: kid.clone(),
                    parent: lead.clone(),
                });
                f.spawns.push(SpawnRow { by, answer });
            }
            assert_eq!(ended(&f).rows.contains_key("kid"), ends, "{by:?}");
        }
    }

    /// A Swarm with `lead` in its policy, and a session of `kid` and a message from it at
    /// driver B. What `kid` is depends on what each case adds.
    fn of_kid() -> Found<String> {
        let swarm = SwarmId::from_u128(1);
        let name = |text: &str| MemberId::parse(text).expect("a name");
        let mut f: Found<String> = Found {
            principals: [PrincipalRef::Driver(A), PrincipalRef::Driver(B)].into(),
            ..Found::default()
        };
        f.authority.insert(swarm, Authority::Kernel);
        f.policies.insert(swarm, [name("lead")].into());
        f.sessions.push(SessionRow {
            key: "session".to_owned(),
            id: Some(SessionId::from_u128(1)),
            swarm: Some(swarm),
            member: Some(name("kid")),
            epoch: Some(Epoch::FIRST),
            owner: Some(SessionOwner::Driver(B)),
            current: true,
        });
        f.deliveries.push(DeliveryRow {
            key: "message".to_owned(),
            id: Some(DeliveryId::from_u128(1)),
            swarm: Some(swarm),
            from: Some(name("kid")),
            recipient: Some(name("lead")),
            state: Some(DeliveryState::Queued),
            outcome_unknown: Some(false),
            stranded: Some(false),
            sender: Some(Vouched::Driver(B)),
        });
        f
    }

    /// The answer to `by` that `parent` got the member `name`.
    fn told(by: DriverId, name: &str, parent: &str) -> SpawnRow {
        SpawnRow {
            by: Some(PrincipalRef::Driver(by)),
            answer: Some(Asked::Member {
                member: MemberId::parse(name).expect("a name"),
                parent: MemberId::parse(parent).expect("a name"),
                generation: 1,
                admitted_at: WallMs(5),
                intent: IntentId::from_u128(5),
            }),
        }
    }

    fn live(name: &str, parent: &str, started: bool) -> MemberRow<String> {
        MemberRow {
            key: name.to_owned(),
            swarm: Some(SwarmId::from_u128(1)),
            member: MemberId::parse(name).ok(),
            generation: Some(1),
            parent: MemberId::parse(parent).ok(),
            state: Some(if started {
                LineageState::Active
            } else {
                LineageState::Admitted
            }),
            admitted_at: Some(WallMs(5)),
            bound: Some(started),
            retired: false,
        }
    }

    /// Whether the session and the message of `kid` end.
    fn both(f: &Found<String>) -> [bool; 2] {
        let rows = ended(f).rows;
        ["session", "message"].map(|key| rows.contains_key(key))
    }

    #[test]
    fn a_member_without_a_row_is_judged_by_all_answers_and_the_policy() {
        let unread = || SpawnRow {
            by: Some(PrincipalRef::Driver(B)),
            answer: None,
        };
        for (answers, policy, ends) in [
            // Driver B asked for it, below a member of the policy.
            (vec![told(B, "kid", "lead")], true, false),
            (vec![told(A, "kid", "lead")], true, true),
            (
                vec![told(B, "kid", "lead"), told(A, "kid", "lead")],
                true,
                true,
            ),
            // One that cannot be read can name it too.
            (vec![told(B, "kid", "lead"), unread()], true, true),
            (
                vec![told(B, "kid", "mid"), told(B, "mid", "lead")],
                true,
                false,
            ),
            (
                vec![told(B, "kid", "mid"), told(A, "mid", "lead")],
                true,
                true,
            ),
            // Nobody can say whether lead or kid is of the policy.
            (vec![told(B, "kid", "lead")], false, true),
            (vec![], false, true),
        ] {
            let mut f = of_kid();
            f.spawns = answers;
            if !policy {
                f.policies.clear();
            }
            assert_eq!(both(&f), [ends; 2], "{policy} {:?}", f.spawns);
        }
        // The policy had it once: its mail stays. Its session has no reason to be there.
        assert_eq!(both(&of_kid()), [true, true]);
        let mut f = of_kid();
        f.sessions.clear();
        assert_eq!(both(&f), [false, false]);
    }

    #[test]
    fn a_live_member_below_one_without_a_row_counts() {
        for there in [true, false] {
            let mut f = of_kid();
            f.members.push(live("kid", "mid", true));
            if there {
                f.members.push(live("mid", "lead", true));
            }
            f.spawns = vec![told(B, "kid", "mid"), told(B, "mid", "lead")];
            assert_eq!(both(&f)[0], !there);
        }
    }

    /// A session is not that of a generation that readably never started.
    #[test]
    fn a_generation_that_never_started_has_no_session() {
        for (bound, ends) in [(Some(false), false), (None, true), (Some(true), true)] {
            let mut f = of_kid();
            let kid = MemberId::parse("kid").expect("a name");
            let policy = f.policies.values_mut().next().expect("a policy");
            policy.insert(kid);
            let mut row = live("kid", "lead", false);
            row.bound = bound;
            row.state = row.state.filter(|_| bound.is_some());
            f.members.push(row);
            f.spawns = vec![told(A, "kid", "lead")];
            assert_eq!(both(&f), [ends, true], "{bound:?}");
        }
    }

    /// The answer of a member that ended long ago says nothing about a policy member that has
    /// its ID now: the session goes on. The old mail has only the name, and ends.
    #[test]
    fn a_policy_member_with_the_id_of_an_ended_one_keeps_its_session() {
        for (by, mail) in [(A, true), (B, false)] {
            let mut f = of_kid();
            let kid = MemberId::parse("kid").expect("a name");
            let policy = f.policies.values_mut().next().expect("a policy");
            policy.insert(kid);
            f.spawns = vec![told(by, "kid", "lead")];
            assert_eq!(both(&f), [false, mail], "{by:?}");
        }
    }

    /// A message without a readable sender or Swarm stays only when all that can have sent it
    /// are spared.
    #[test]
    fn a_message_without_a_sender_is_judged_by_all_that_can_be_meant() {
        let unread = SpawnRow {
            by: Some(PrincipalRef::Driver(A)),
            answer: None,
        };
        let others = || vec![told(B, "kid", "lead"), told(B, "mid", "lead")];
        let one_is_a = || vec![told(B, "kid", "lead"), told(A, "mid", "lead")];
        for (sender, swarm, answers, ends) in [
            (false, true, others(), false),
            (false, true, one_is_a(), true),
            (false, true, vec![unread], true),
            (true, false, others(), false),
            // It names kid, so mid cannot have sent it.
            (true, false, one_is_a(), false),
            (true, false, vec![told(A, "kid", "lead")], true),
            (false, false, others(), false),
            (false, false, one_is_a(), true),
        ] {
            let mut f = of_kid();
            f.sessions.clear();
            f.spawns = answers;
            let mail = f.deliveries.first_mut().expect("a message");
            mail.from = mail.from.take().filter(|_| sender);
            mail.swarm = mail.swarm.filter(|_| swarm);
            assert_eq!(both(&f)[1], ends, "{sender} {swarm} {:?}", f.spawns);
        }
    }

    /// A generation that a switch retired is spared unless an answer to the holder can name it.
    #[test]
    fn a_retired_generation_is_spared_unless_the_holder_can_have_asked() {
        for (by, ends) in [(A, true), (B, false)] {
            let mut f = of_kid();
            f.sessions.clear();
            let mut row = live("kid", "lead", true);
            row.state = Some(LineageState::Terminated);
            row.retired = true;
            // The answer does not match this row, and does not say its Swarm.
            row.generation = Some(2);
            row.admitted_at = Some(WallMs(9));
            f.members.push(row);
            f.spawns = vec![told(by, "kid", "lead")];
            assert_eq!(both(&f), [false, ends], "{by:?}");
        }
    }
}
