//! SPEC-ONE-TEXT-2 (verifier): the table of §14.7 with all changes of an intent's state. No
//! single function of the kernel decides them, so the test does everything that can happen to
//! an intent, from every state that is not over, and compares what it sees with the table:
//! the same changes, and in the last cell of each row the cause of each.

const SPEC: &str = include_str!("../../../protocol/SPEC.md");

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_core::authority::{Authority, PlacementOrigin};
    use swarm_kernel_core::credential::Leaked;
    use swarm_kernel_core::ids::{DriverId, IntentId, MemberId, SwarmId};
    use swarm_kernel_core::leaked::{
        Change, Found, IntentRow, LastLease, Placed, StoredForms, Vouched, WorkRow, plan,
    };
    use swarm_kernel_core::lineage::{IntentKind, IntentOrigin, IntentState};
    use swarm_kernel_core::operator::gate_kind;
    use swarm_kernel_core::traits::{StoreError, WallMs};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    use super::SPEC;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const IT: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const WAITS: &str = "int_2123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "int_3123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const TEN_MINUTES: u64 = 600_000;
    const A_MONTH: u64 = 31 * 24 * 6 * TEN_MINUTES;

    /// What the intent is that things happen to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Of {
        /// The `create` of the configured member `carol`, who has no session.
        Create,
        /// The `reset` of `alice`.
        Reset,
        /// The `archive` of the native object of `bob`.
        Archive,
        /// The same when `alice` has a session with that object too.
        ArchiveOfShared,
        Cleanup,
    }

    /// Its state when something happens to it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Start {
        Pending,
        /// `pending`, and an earlier lease may have run.
        PendingUnknown,
        Dispatching,
        Uncertain,
    }

    struct World {
        h: Harness<MemoryStore>,
        ops: u32,
        of: Of,
    }

    impl World {
        /// The intent `IT` in its state, `WAITS`, which waits for it, and `OTHER`, which is
        /// leased to bind `erin`. Nothing when an intent of this kind cannot get there.
        fn new(of: Of, start: Start, idempotent: bool) -> Option<Self> {
            let bob = json!({"session_id": BOB, "epoch": 1});
            let alice = json!({"session_id": ALICE, "epoch": 1});
            let mut it = match of {
                Of::Create => json!({"kind": "create", "member_id": "carol", "origin": "apply"}),
                Of::Reset => json!({"kind": "reset", "member_id": "alice", "origin": "apply",
                    "expected_session": alice}),
                Of::Archive | Of::ArchiveOfShared => json!({"kind": "archive",
                    "member_id": "bob", "origin": "apply", "expected_session": bob}),
                Of::Cleanup => json!({"kind": "cleanup", "member_id": "bob",
                    "origin": "superseded", "driver_id": DRV}),
            };
            it["intent_id"] = json!(IT);
            it["replay_key"] = json!("k-1");
            let waits = json!({"intent_id": WAITS, "kind": "create", "member_id": "dave",
                "origin": "apply", "replay_key": "k-2", "depends_on": [IT],
                "expires_at_ms": NOW + 2 * A_MONTH});
            let other = json!({"intent_id": OTHER, "kind": "create", "member_id": "erin",
                "origin": "apply", "replay_key": "k-3"});
            let member = |m| json!({"member_id": m, "role_id": "boss", "pool": "p"});
            let session = |m, s, handle| {
                json!({"session_id": s, "member_id": m, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": handle}})
            };
            let own = if of == Of::ArchiveOfShared {
                "object-bob"
            } else {
                "object-alice"
            };
            let mut can = vec!["ack", "lifecycle"];
            can.extend(idempotent.then_some("idempotent_lifecycle"));
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2,
                    "roles": [{"role_id": "boss"}],
                    "members": [member("alice"), member("bob"), member("carol"), member("dave"),
                        member("erin")],
                    "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}},
                "authority": {SWARM: {"origin": "created", "authority": "kernel",
                    "native_mode": "off"}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": can}},
                "passphrases": ["operator"],
                "sessions": [session("alice", ALICE, own), session("bob", BOB, "object-bob")],
                "intents": [other, it, waits],
            });
            let mut w = Self {
                h: authority_harness::<MemoryStore>(&f).expect("harness"),
                ops: 0,
                of,
            };
            w.attach(1);
            let one = json!({"swarm_id": SWARM, "max": 1});
            w.ask("driver", 1, "driver.intents", one);
            match start {
                Start::Pending => {}
                Start::Dispatching => w.lease(),
                Start::PendingUnknown | Start::Uncertain => {
                    w.lease();
                    w.report(&json!({"kind": "uncertain"}));
                }
            }
            let (state, unknown) = match start {
                Start::Pending => (IntentState::Pending, false),
                Start::PendingUnknown => (IntentState::Pending, true),
                Start::Dispatching => (IntentState::Dispatching, false),
                Start::Uncertain => (IntentState::Uncertain, true),
            };
            (w.states()[IT] == (state, unknown)).then_some(w)
        }

        fn states(&self) -> BTreeMap<String, (IntentState, bool)> {
            let all = self.h.service.store().all_intents(&self.h.swarm);
            let all = all.expect("read").into_iter();
            all.map(|i| (i.intent_id.to_string(), (i.state, i.outcome_unknown)))
                .collect()
        }

        /// The answer does not matter: only what becomes of the intents.
        fn ask(&mut self, who: &str, connection: u64, method: &str, mut p: Value) {
            self.ops = self.ops.saturating_add(1);
            if !matches!(
                method,
                "driver.intents" | "driver.intent_report" | "driver.reconcile"
            ) {
                p["operation_id"] = json!(format!("op-{}", self.ops));
            }
            if who == "operator" && gate_kind(method).is_some() {
                self.h.approve(who, method, &p).expect("approve");
            }
            let c = self.h.caller(who).expect("caller");
            let r = self.h.call(&c.on(ConnectionId(connection)), method, &p);
            assert_ne!(r.code(), Some("invalid_params"), "{method}: {r:?}");
            assert_ne!(r.code(), Some("forbidden"), "{method}: {r:?}");
        }

        fn attach(&mut self, connection: u64) {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"]});
            self.ask("driver", connection, "driver.attach", p);
        }

        fn lease(&mut self) {
            self.ask("driver", 1, "driver.intents", json!({"swarm_id": SWARM}));
        }

        fn report(&mut self, outcome: &Value) {
            let p = json!({"intent_id": IT, "lease_epoch": 1, "outcome": outcome});
            self.ask("driver", 1, "driver.intent_report", p);
        }

        fn after(&mut self, ms: u64) {
            self.h.clock.advance(ms);
            self.h.tick().expect("tick");
        }

        fn does(&mut self, what: What) {
            let sw = SWARM;
            let whose = match self.of {
                Of::Reset => "alice",
                _ => "carol",
            };
            match what {
                What::Lease => self.lease(),
                What::Report(outcome) => {
                    let mut o = json!({"kind": outcome});
                    if outcome == "refused" {
                        o["retryable"] = json!(false);
                        o["reason"] = json!("no");
                    }
                    self.report(&o);
                }
                What::RefuseForNow => {
                    self.report(&json!({"kind": "refused", "retryable": true, "reason": "no"}));
                }
                What::Evidence(evidence) => self.ask(
                    "driver",
                    1,
                    "driver.reconcile",
                    json!({"sessions": [], "deliveries": [], "intents": [
                        {"intent_id": IT, "lease_epoch": 1, "evidence": evidence}]}),
                ),
                What::Bind => self.ask(
                    "driver",
                    1,
                    "session.bind",
                    json!({"swarm_id": sw,
                    "member_id": whose, "intent_id": IT,
                    "binding": {"kind": "paseo", "handle": "object-new"}}),
                ),
                What::Reuse => self.ask(
                    "driver",
                    1,
                    "session.bind",
                    json!({"swarm_id": sw,
                    "member_id": "erin", "intent_id": OTHER,
                    "binding": {"kind": "paseo", "handle": "object-bob"}}),
                ),
                What::Lapse => self.after(TEN_MINUTES),
                What::Supersede => self.attach(2),
                What::Expire => self.after(A_MONTH),
                What::Resolve(action) => {
                    let mut p = json!({"intent_id": IT, "action": action});
                    if action == "retry" {
                        p["accept_duplicate"] = json!(true);
                    }
                    self.ask("operator", 3, "intent.resolve", p);
                }
                What::Open => {
                    let has = json!({"session_id": ALICE, "epoch": 1});
                    let has = if whose == "alice" { has } else { Value::Null };
                    self.ask(
                        "operator",
                        3,
                        "session.open",
                        json!({"swarm_id": sw,
                        "member_id": whose, "expected_session": has}),
                    );
                }
                What::EndSession => self.ask(
                    "driver",
                    1,
                    "session.end",
                    json!({"swarm_id": sw,
                    "session": {"session_id": ALICE, "epoch": 1}, "reason": "lost"}),
                ),
                What::RemoveMember => {
                    let keep = |m| json!({"member_id": m, "role_id": "boss", "pool": "p"});
                    let policy = json!({"format": 2, "roles": [{"role_id": "boss"}],
                        "members": [keep("alice"), keep("bob"), keep("dave"),
                            keep("erin")],
                        "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}});
                    self.ask("operator", 3, "policy.commit", json!({"swarm_id": sw,
                        "expected_revision": 1, "digest": format!("sha256:{}", "dd".repeat(32)), "policy": policy,
                        "plan": []}));
                }
            }
        }
    }

    /// What can happen to an intent.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum What {
        Lease,
        Report(&'static str),
        RefuseForNow,
        Evidence(&'static str),
        Bind,
        /// `erin` gets a session with the native object of `bob`.
        Reuse,
        /// The time of the lease is over.
        Lapse,
        /// The driver attaches on another connection.
        Supersede,
        Expire,
        Resolve(&'static str),
        /// The member gets a pull-only session.
        Open,
        EndSession,
        RemoveMember,
    }

    const ALL: [What; 19] = [
        What::Lease,
        What::Report("done"),
        What::Report("refused"),
        What::Report("uncertain"),
        What::RefuseForNow,
        What::Evidence("done"),
        What::Evidence("refused"),
        What::Evidence("not_attempted"),
        What::Evidence("unknown"),
        What::Bind,
        What::Lapse,
        What::Supersede,
        What::Expire,
        What::Resolve("retry"),
        What::Resolve("abandon"),
        What::Open,
        What::EndSession,
        What::RemoveMember,
        What::Reuse,
    ];

    /// A change of state: from, to.
    type Pair = (&'static str, &'static str);

    /// What the cell of `to` has to say when `what` took the intent `id` there.
    fn cause(id: &str, what: What, from: IntentState, to: IntentState) -> &'static str {
        use IntentState as S;
        if id == WAITS {
            return "what it waited for";
        }
        match (what, from, to) {
            (What::Lease, _, S::Dispatching) => "leases it",
            (What::Lease | What::Reuse, ..) => "in use again",
            (What::Bind, ..) => "the bind that names it",
            (What::Report("refused"), ..) | (What::Evidence("refused"), S::Dispatching, _) => {
                "a final refusal"
            }
            (What::Report("uncertain"), ..) => "a report `uncertain`",
            (What::Report(_), ..) => "a report",
            (What::RefuseForNow, ..) => "a retryable refusal",
            (What::Evidence("done"), ..) => "evidence",
            (What::Evidence("refused"), ..) => "evidence `refused`",
            (What::Evidence("not_attempted"), ..) => "evidence `not_attempted`",
            (What::Evidence(_), ..) => "evidence `unknown`",
            (What::Lapse | What::Supersede, ..) => "a lapse",
            (What::Expire, ..) => "it expires",
            (What::Resolve("retry"), ..) => "an operator retries it",
            (What::Resolve(_), ..) => "an operator abandons it",
            (What::Open, ..) => "`session.open`",
            (What::EndSession | What::RemoveMember, S::Pending, S::Cancelled) => {
                "its member or session is gone"
            }
            (What::EndSession | What::RemoveMember, S::Pending, _) => {
                "an earlier lease may have run"
            }
            (What::EndSession | What::RemoveMember, ..) => "it can no longer be bound",
        }
    }

    /// Everything that happens to an intent, to the one that waits for it and to the one
    /// beside it: the change and what its row has to say of the cause.
    fn seen() -> BTreeSet<(Pair, &'static str)> {
        let mut out = BTreeSet::new();
        let kinds = [
            Of::Create,
            Of::Reset,
            Of::Archive,
            Of::ArchiveOfShared,
            Of::Cleanup,
        ];
        let starts = [
            Start::Pending,
            Start::PendingUnknown,
            Start::Dispatching,
            Start::Uncertain,
        ];
        for of in kinds {
            for start in starts {
                for (idempotent, what) in ALL.iter().flat_map(|w| [(false, *w), (true, *w)]) {
                    let Some(mut w) = World::new(of, start, idempotent) else {
                        continue;
                    };
                    // A lease ends before the intent expires.
                    let first = (what == What::Expire).then_some(What::Lapse);
                    for what in first.into_iter().chain([what]) {
                        let before = w.states();
                        w.does(what);
                        let after = w.states();
                        for (id, (from, _)) in before {
                            let to = after[&id].0;
                            if from != to {
                                let pair = (from.as_str(), to.as_str());
                                out.insert((pair, cause(&id, what, from, to)));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// `--leaked` finds no names and gives a new intent this ID.
    struct NoForms;

    impl StoredForms for NoForms {
        fn sender(&self, _: &[u8]) -> Option<Vouched> {
            None
        }
        fn policy_members(&self, _: &[u8]) -> Option<BTreeSet<MemberId>> {
            None
        }
        fn new_intent_id(&self) -> Result<IntentId, StoreError> {
            Ok(IntentId::from_u128(9))
        }
    }

    /// What `--leaked` for a driver does to a `rebind` that the driver leased, and to one that
    /// nobody leased but that is to run in a place that the driver reported.
    fn leaked() -> BTreeSet<Pair> {
        let thief = DriverId::from_u128(1);
        let swarm: SwarmId = SWARM.parse().expect("an ID");
        let it = IntentId::from_u128(2);
        let mut out = BTreeSet::new();
        for from in IntentState::ALL
            .iter()
            .copied()
            .filter(|s| !s.is_terminal())
        {
            for leases in [0, 1] {
                if leases == 0 && from != IntentState::Pending {
                    continue;
                }
                let lease = match leases {
                    0 => LastLease::None,
                    _ => LastLease::By(thief),
                };
                let work = WorkRow {
                    state: Some(from),
                    lease_epoch: Some(leases),
                    lease,
                    depends_on: Some(Vec::new()),
                };
                let found = Found {
                    authority: [(swarm, Authority::Kernel)].into(),
                    work: [(it, work)].into(),
                    intents: vec![IntentRow {
                        key: (),
                        id: Some(it),
                        swarm: Some(swarm),
                        kind: Some(IntentKind::Rebind),
                        origin: Some(IntentOrigin::Placement),
                        state: Some(from),
                        outcome_unknown: Some(leases == 1),
                        lease_epoch: Some(leases),
                        lease,
                        pin: None,
                        member: Some("alice".parse().expect("a name")),
                        generation: Some(None),
                        replay_key: Some("k".parse().expect("a key")),
                        binding_kind: None,
                        session: None,
                        depends_on: Some(Vec::new()),
                        placed: Placed::By(Some(PlacementOrigin::Driver(thief, it))),
                    }],
                    ..Found::default()
                };
                let mut told = Leaked::default();
                let (plan, _) =
                    plan(thief, WallMs(1), &found, &NoForms, &mut told).expect("a plan");
                let ends = plan.steps.iter().filter_map(|s| match &s.change {
                    Change::SettleIntent((), to, _) => Some((from.as_str(), to.as_str())),
                    _ => None,
                });
                let ends: Vec<Pair> = ends.collect();
                assert_eq!(ends.len(), 1, "{from} {leases}");
                out.extend(ends);
            }
        }
        out
    }

    #[test]
    fn the_table_of_an_intent_is_what_happens_to_one() {
        let (_, part) = SPEC.split_once("| From | To | When |").expect("the table");
        let rows = part.lines().skip(2).take_while(|l| l.starts_with('|'));
        let mut said: BTreeMap<(&str, &str), String> = BTreeMap::new();
        for row in rows {
            let row: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
            let state = |cell: &'static str| cell.trim_matches('`');
            let old = said.insert((state(row[0]), state(row[1])), row[2].to_lowercase());
            assert_eq!(old, None, "two rows: {row:?}");
        }
        let mut seen = seen();
        seen.extend(leaked().into_iter().map(|pair| (pair, "`--leaked`")));
        let changes: BTreeSet<Pair> = seen.iter().map(|(pair, _)| *pair).collect();
        let named: BTreeSet<_> = said.keys().copied().collect();
        assert_eq!(changes, named);
        let missing: Vec<_> = seen
            .iter()
            .filter(|(pair, cause)| !said[pair].contains(cause))
            .collect();
        assert_eq!(missing, Vec::<&(Pair, &str)>::new(), "of {}", seen.len());
    }
}
