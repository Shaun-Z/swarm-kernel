//! SPEC-ONE-TEXT-2 and -3 (verifier): the table of §14.7 with all changes of an intent's state.
//! No single function of the kernel decides them, so the test does everything that can happen
//! to an intent, from every state that is not over, and compares what it sees with the table:
//! the same changes, in the last cell of each row exactly the causes that it has, and each
//! cause under exactly the condition that the cell gives.

const SPEC: &str = include_str!("../../../protocol/SPEC.md");
const EXT: &str = include_str!("../../../protocol/EXT-PASEO.md");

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
    use swarm_kernel_core::lineage::{
        ADMISSION_DEADLINE_MS, IntentKind, IntentOrigin, IntentState, LifecycleStore,
        TerminationReason,
    };
    use swarm_kernel_core::operator::gate_kind;
    use swarm_kernel_core::traits::{PrincipalRef, StoreError, WallMs};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    use super::{EXT, SPEC};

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
                What::EndSession | What::EndOther => {
                    let session = if what == What::EndSession { ALICE } else { BOB };
                    let p = json!({"swarm_id": sw, "session": {"session_id": session, "epoch": 1},
                        "reason": "lost"});
                    self.ask("driver", 1, "session.end", p);
                }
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
        /// `erin` gets a session with the native object that `bob` had.
        Reuse,
        /// The time of the lease is over.
        Lapse,
        /// The driver attaches on another connection.
        Supersede,
        Expire,
        Resolve(&'static str),
        /// The member gets a pull-only session.
        Open,
        /// The driver ends the session of `alice`.
        EndSession,
        /// The driver ends the session of `bob`.
        EndOther,
        RemoveMember,
    }

    const ALL: [What; 20] = [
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
        What::EndOther,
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
            // `erin` binds with an intent of its own.
            (What::Reuse, S::Dispatching, _) => "the bind that names it",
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
            (What::EndSession | What::EndOther | What::RemoveMember, S::Pending, S::Cancelled) => {
                "its member or session is gone"
            }
            (What::EndSession | What::EndOther | What::RemoveMember, S::Pending, _) => {
                "an earlier lease may have run"
            }
            (What::EndSession | What::EndOther | What::RemoveMember, ..) => {
                "it can no longer be bound"
            }
        }
    }

    /// What was so when a change happened: the driver declared `idempotent_lifecycle`, and an
    /// earlier lease may have run.
    type With = (bool, bool);

    /// Each change with its cause, and with what it was seen.
    type Seen = BTreeMap<(Pair, &'static str), BTreeSet<With>>;

    /// Everything that happens to an intent, to the one that waits for it and to the one
    /// beside it: the change and what its row has to say of the cause.
    fn seen() -> Seen {
        let mut out = Seen::new();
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
                    let first = match what {
                        // A lease ends before the intent expires.
                        What::Expire => Some(What::Lapse),
                        // One object has one session.
                        What::Reuse => Some(What::EndOther),
                        _ => None,
                    };
                    for what in first.into_iter().chain([what]) {
                        let before = w.states();
                        w.does(what);
                        let after = w.states();
                        for (id, (from, unknown)) in before {
                            let to = after[&id].0;
                            if from != to {
                                let pair = (from.as_str(), to.as_str());
                                let cause = cause(&id, what, from, to);
                                let with = (idempotent, unknown);
                                out.entry((pair, cause)).or_default().insert(with);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// The `create` of a generated member whose time to bind runs out.
    fn never_bound(out: &mut Seen) {
        for unknown in [false, true] {
            let boss = json!({"role_id": "boss", "grants": [{"capability": "swarm.spawn"}]});
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2, "roles": [boss],
                    "members": [{"member_id": "alice", "role_id": "boss", "pool": "p"}],
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 4,
                        "max_depth": 2, "allowed_pools": ["p"]},
                    "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}},
                "authority": {SWARM: {"origin": "created", "authority": "kernel",
                    "native_mode": "off"}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle", "idempotent_lifecycle"]}},
                "sessions": [{"session_id": ALICE, "member_id": "alice", "driver_id": DRV,
                    "epoch": 1}],
            });
            let mut w = World {
                h: authority_harness::<MemoryStore>(&f).expect("harness"),
                ops: 0,
                of: Of::Create,
            };
            w.attach(1);
            let digest = format!("sha256:{}", "aa".repeat(32));
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": ALICE, "epoch": 1},
                "member_id": "kid", "binding_kind": "paseo", "pool": "p", "grants": [],
                "request_digest": digest, "launch_digest": digest, "prompt_digest": digest,
                "replay_key": "k"});
            w.ask("driver", 1, "member.spawn", p);
            let it = w.states().into_keys().next().expect("its create");
            if unknown {
                w.lease();
                let p = json!({"intent_id": it, "lease_epoch": 1,
                    "outcome": {"kind": "uncertain"}});
                w.ask("driver", 1, "driver.intent_report", p);
            }
            assert_eq!(w.states()[&it], (IntentState::Pending, unknown));
            w.after(ADMISSION_DEADLINE_MS);
            let member =
                w.h.service
                    .store()
                    .latest_lineage(&w.h.swarm, &"kid".parse().unwrap());
            let member = member.expect("read").expect("the member");
            let why = member.terminated_reason;
            assert_eq!(why, Some(TerminationReason::NeverBound));
            let pair = ("pending", w.states()[&it].0.as_str());
            let seen = out.entry((pair, "`never_bound`")).or_default();
            seen.insert((true, unknown));
        }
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

    /// What `--leaked` for a driver does to a `rebind` that is to run in a place that the driver
    /// reported, by who leased it last and what is known of that lease.
    fn leaked(out: &mut Seen) {
        let thief = DriverId::from_u128(1);
        let swarm: SwarmId = SWARM.parse().expect("an ID");
        let it = IntentId::from_u128(2);
        let honest = LastLease::By(DriverId::from_u128(7));
        // How often it was leased, and by whom the last time.
        let leases = [
            (0, LastLease::None),
            (1, LastLease::By(thief)),
            (1, honest),
            // The first one can have been the thief.
            (2, honest),
            (1, LastLease::Unreadable),
        ];
        let open = IntentState::ALL
            .iter()
            .copied()
            .filter(|s| !s.is_terminal());
        let cases = open.flat_map(|from| leases.map(|lease| (from, lease)));
        let cases = cases.flat_map(|(from, lease)| {
            [Some(false), Some(true), None].map(|unknown| (from, lease, unknown))
        });
        for (from, (leases, lease), unknown) in cases {
            let never = leases == 0;
            if never && (from != IntentState::Pending || unknown == Some(true)) {
                continue;
            }
            let lease_epoch = Some(leases);
            let work = WorkRow {
                state: Some(from),
                lease_epoch,
                lease,
                depends_on: Some(Vec::new()),
            };
            let found = Found {
                authority: [(swarm, Authority::Kernel)].into(),
                principals: [PrincipalRef::Driver(DriverId::from_u128(7))].into(),
                work: [(it, work)].into(),
                intents: vec![IntentRow {
                    key: (),
                    id: Some(it),
                    swarm: Some(swarm),
                    kind: Some(IntentKind::Rebind),
                    origin: Some(IntentOrigin::Placement),
                    state: Some(from),
                    outcome_unknown: unknown,
                    lease_epoch,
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
            let (plan, _) = plan(thief, WallMs(1), &found, &NoForms, &mut told).expect("a plan");
            let ends = plan.steps.iter().filter_map(|s| match &s.change {
                Change::SettleIntent((), to, _) => Some((from.as_str(), to.as_str())),
                _ => None,
            });
            let ends: Vec<Pair> = ends.collect();
            assert_eq!(ends.len(), 1, "{from} {leases} {lease:?}");
            // §12.2 (a): the word of the stolen token that nothing ran does not count.
            let readably = never || (leases, lease) == (1, honest);
            let ran = !(readably && unknown == Some(false));
            let cancelled = from == IntentState::Pending && !ran;
            let to = if cancelled { "cancelled" } else { "failed" };
            assert_eq!(ends[0].1, to, "{from} {leases} {lease:?} {unknown:?}");
            let seen = out.entry((ends[0], "`--leaked`")).or_default();
            seen.extend([(false, ran), (true, ran)]);
        }
    }

    /// Under what a cause makes a change.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum If {
        Always,
        NeverRan,
        MayHaveRun,
        Idempotent,
        NotIdempotent,
    }

    /// Every phrase that a cell can have, a longer one before one that it holds: its condition
    /// and the causes that it names.
    const PHRASES: [(&str, If, &[&str]); 21] = [
        (
            "it never ran, and its member or session is gone, `session.open` gave the member a \
             session, what it waited for has ended without `done`, or `--leaked` ends it",
            If::NeverRan,
            &[
                "its member or session is gone",
                "`session.open`",
                "what it waited for",
                "`--leaked`",
            ],
        ),
        (
            "an earlier lease may have run and it can no longer be bound or `--leaked` ends it",
            If::MayHaveRun,
            &["an earlier lease may have run", "`--leaked`"],
        ),
        (
            "a lapse, a report `uncertain` or evidence `unknown`, when the lease declared \
             `idempotent_lifecycle`",
            If::Idempotent,
            &["a lapse", "a report `uncertain`", "evidence `unknown`"],
        ),
        (
            "a lapse, a report `uncertain` or evidence `unknown`, when it did not",
            If::NotIdempotent,
            &["a lapse", "a report `uncertain`", "evidence `unknown`"],
        ),
        (
            "an `archive` whose object is in use again",
            If::Always,
            &["in use again"],
        ),
        (
            "it expires, also when its member ends as `never_bound`",
            If::Always,
            &["it expires", "`never_bound`"],
        ),
        ("it expires", If::Always, &["it expires"]),
        ("`driver.intents` leases it", If::Always, &["leases it"]),
        (
            "the bind that names it",
            If::Always,
            &["the bind that names it"],
        ),
        ("a final refusal", If::Always, &["a final refusal"]),
        ("a retryable refusal", If::Always, &["a retryable refusal"]),
        (
            "it can no longer be bound",
            If::Always,
            &["it can no longer be bound"],
        ),
        ("`--leaked` ends it", If::Always, &["`--leaked`"]),
        (
            "an operator abandons it",
            If::Always,
            &["an operator abandons it"],
        ),
        (
            "an operator retries it",
            If::Always,
            &["an operator retries it"],
        ),
        (
            "evidence `not_attempted`",
            If::Always,
            &["evidence `not_attempted`"],
        ),
        ("evidence `refused`", If::Always, &["evidence `refused`"]),
        ("evidence `unknown`", If::Always, &["evidence `unknown`"]),
        (
            "a report `uncertain`",
            If::Always,
            &["a report `uncertain`"],
        ),
        ("a report", If::Always, &["a report"]),
        ("evidence", If::Always, &["evidence"]),
    ];

    /// The causes of a cell with their conditions. Words that no phrase has are an error: they
    /// could name another cause or another condition.
    fn read(cell: &str) -> BTreeMap<&'static str, If> {
        let mut rest = cell.to_lowercase().replace(" (§12.2)", "");
        let mut out = BTreeMap::new();
        for (phrase, when, causes) in PHRASES {
            assert!(rest.matches(phrase).count() < 2, "twice: {phrase}");
            if rest.contains(phrase) {
                rest = rest.replace(phrase, " ");
                for cause in causes {
                    assert_eq!(out.insert(*cause, when), None, "{cause} twice: {cell}");
                }
            }
        }
        let left = rest.split([' ', ',', '.']);
        let left: Vec<_> = left.filter(|w| !["", "or", "also"].contains(w)).collect();
        assert!(left.is_empty(), "nobody knows {left:?} in: {cell}");
        out
    }

    /// The condition that explains with what a change was seen.
    fn when(from: &str, with: &BTreeSet<With>) -> If {
        let of = |pick: fn(&With) -> bool| {
            let is: BTreeSet<bool> = with.iter().map(pick).collect();
            (is.contains(&false), is.contains(&true))
        };
        match (from, of(|w| w.0), of(|w| w.1)) {
            ("pending", _, (true, false)) => If::NeverRan,
            ("pending", _, (false, true)) => If::MayHaveRun,
            ("dispatching", (false, true), _) => If::Idempotent,
            ("dispatching", (true, false), _) => If::NotIdempotent,
            _ => If::Always,
        }
    }

    #[test]
    fn the_table_of_an_intent_is_what_happens_to_one() {
        let (_, part) = SPEC.split_once("| From | To | When |").expect("the table");
        let rows = part.lines().skip(2).take_while(|l| l.starts_with('|'));
        let mut said: BTreeMap<Pair, BTreeMap<&str, If>> = BTreeMap::new();
        for row in rows {
            let row: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
            let state = |cell: &'static str| cell.trim_matches('`');
            let old = said.insert((state(row[0]), state(row[1])), read(row[2]));
            assert_eq!(old, None, "two rows: {row:?}");
        }
        let mut seen = seen();
        never_bound(&mut seen);
        leaked(&mut seen);
        let mut is: BTreeMap<Pair, BTreeMap<&str, If>> = BTreeMap::new();
        for ((pair, cause), with) in &seen {
            let row = is.entry(*pair).or_default();
            row.insert(cause, when(pair.0, with));
        }
        assert_eq!(said, is, "left the text, right the kernel");
    }

    /// §12.2 (a) says of `pending` work what [`leaked`] finds.
    #[test]
    fn the_text_says_which_work_leaked_cancels() {
        leaked(&mut Seen::new());
        let rule = "Such a `create` or `reset` that is `pending`, that this driver readably \
            never leased, and of which no earlier lease may have run (`outcome_unknown` is not \
            set), is `cancelled`. Any other is `failed`, with a `cleanup`";
        assert_eq!(SPEC.matches(rule).count(), 1);
        assert_eq!(
            SPEC.matches("work that readably nobody has leased").count(),
            0
        );
    }

    /// The extension's §12.2 says the same of its own kinds: a `publish` ends only because of
    /// what it waits for, whoever leased the `publish`, and a `workspace` goes on.
    #[test]
    fn the_text_says_what_leaked_does_to_a_publish_and_a_workspace() {
        let rule = "A `publish` ends only when it waits for work that ends or that the driver \
            ever leased: it is `cancelled` when it is `pending` and no lease may have run \
            (`outcome_unknown` is not set), else `failed`, and there is no `cleanup`. A \
            `workspace` waits for nothing, so it goes on.";
        assert_eq!(EXT.matches(rule).count(), 1);

        let thief = DriverId::from_u128(1);
        let swarm: SwarmId = SWARM.parse().expect("an ID");
        let (it, other) = (IntentId::from_u128(2), IntentId::from_u128(3));
        let honest = LastLease::By(DriverId::from_u128(7));
        let leases = [
            (0, LastLease::None),
            (1, honest),
            (1, LastLease::By(thief)),
            (2, honest),
        ];
        let theirs = Placed::By(Some(PlacementOrigin::Driver(thief, it)));
        // The work that it waits for, and whether that ends it.
        let waits = [
            None,
            Some((IntentState::Pending, leases[0], Placed::Nowhere, false)),
            Some((IntentState::Dispatching, leases[1], Placed::Nowhere, false)),
            Some((IntentState::Done, leases[1], Placed::Nowhere, false)),
            // It ends itself: it is to run where the holder said.
            Some((IntentState::Pending, leases[0], theirs, true)),
            Some((IntentState::Dispatching, leases[2], Placed::Nowhere, true)),
            // Over, and the driver leased it, or can have.
            Some((IntentState::Done, leases[2], Placed::Nowhere, true)),
            Some((IntentState::Done, leases[3], Placed::Nowhere, true)),
        ];
        let row = |id, kind, state, (n, lease): (u64, LastLease), placed, on: Vec<IntentId>| {
            // Also a `publish` has here what a `cleanup` needs, so that one would be seen.
            IntentRow {
                key: id,
                id: Some(id),
                swarm: Some(swarm),
                kind: Some(kind),
                origin: Some(IntentOrigin::Placement),
                state: Some(state),
                outcome_unknown: Some(false),
                lease_epoch: Some(n),
                lease,
                pin: None,
                member: Some("alice".parse().expect("a name")),
                generation: Some(None),
                replay_key: Some("k".parse().expect("a key")),
                binding_kind: Some("paseo".parse().expect("a kind")),
                session: None,
                depends_on: Some(on),
                placed,
            }
        };
        let open = IntentState::ALL.iter().filter(|s| !s.is_terminal());
        let mut met = BTreeMap::new();
        for (&state, lease) in open.flat_map(|s| leases.map(|lease| (s, lease))) {
            for (kind, wait) in waits
                .map(|w| (IntentKind::Publish, w))
                .into_iter()
                .chain([(IntentKind::Workspace, None)])
            {
                for unknown in [false, true] {
                    let never = lease.0 == 0;
                    if never && (state != IntentState::Pending || unknown) {
                        continue;
                    }
                    let on = wait.iter().map(|_| other).collect();
                    let mut mine = row(it, kind, state, lease, theirs, on);
                    mine.outcome_unknown = Some(unknown);
                    let first = wait.map(|(state, lease, placed, _)| {
                        row(other, IntentKind::Rebind, state, lease, placed, Vec::new())
                    });
                    let all: Vec<_> = [Some(mine), first].into_iter().flatten().collect();
                    let work = all.iter().map(|i| {
                        let work = WorkRow {
                            state: i.state,
                            lease_epoch: i.lease_epoch,
                            lease: i.lease,
                            depends_on: i.depends_on.clone(),
                        };
                        (i.key, work)
                    });
                    let found = Found {
                        authority: [(swarm, Authority::Kernel)].into(),
                        principals: [PrincipalRef::Driver(DriverId::from_u128(7))].into(),
                        work: work.collect(),
                        // Only what is not over is in the list of the open work.
                        intents: (all.iter())
                            .filter(|i| i.state.is_some_and(|s| !s.is_terminal()))
                            .cloned()
                            .collect(),
                        ..Found::default()
                    };
                    let mut told = Leaked::default();
                    let (plan, _) =
                        plan(thief, WallMs(1), &found, &NoForms, &mut told).expect("a plan");
                    let what = format!("{kind} {state} {lease:?} {unknown} after {wait:?}");
                    let settled = |id| {
                        plan.steps.iter().find_map(|s| match &s.change {
                            Change::SettleIntent(key, to, _) if *key == id => Some(*to),
                            _ => None,
                        })
                    };
                    let is = settled(it);
                    let ends = wait.is_some_and(|w| w.3);
                    let cancelled = state == IntentState::Pending && !unknown;
                    let said = ends.then_some(if cancelled {
                        IntentState::Cancelled
                    } else {
                        IntentState::Failed
                    });
                    assert_eq!(is, said, "{what}");
                    // A `cleanup` only for the other work, when that ran and ends here.
                    let cleanups = (plan.steps.iter())
                        .filter(|s| matches!(s.change, Change::IssueIntent(_)))
                        .count();
                    let ran = settled(other) == Some(IntentState::Failed);
                    assert_eq!(cleanups, usize::from(ran), "{what}");
                    let n: &mut usize = met
                        .entry((kind.as_str(), is.map(IntentState::as_str)))
                        .or_default();
                    *n = n.saturating_add(1);
                }
            }
        }
        // Each of the four answers of the text was met.
        let met: Vec<_> = met.into_keys().collect();
        let publish = [None, Some("cancelled"), Some("failed")].map(|to| ("publish", to));
        assert_eq!(met, [&publish[..], &[("workspace", None)]].concat());
    }
}
