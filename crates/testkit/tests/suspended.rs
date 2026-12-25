//! What a session may do that `principal rotate --leaked` suspended (SPEC §12.2 "A leaked
//! token"), over every method of the protocol: it neither acts nor receives, and neither
//! does a member below it, but it stays the current session of its member, and the reports of
//! its driver are taken. On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use swarm_kernel_core::ids::{Epoch, SwarmId};
    use swarm_kernel_core::operator::{Acceptance, OperatorStore as _, SeenSession};
    use swarm_kernel_core::traits::{
        ControlStore as _, FaultInjector, InjectedFault, NoFaults, PrincipalRef,
        PrincipalStore as _, StoreError, WallMs,
    };
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::{DirGuard, FixtureStore, temp_store_dir};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    macro_rules! both {
        ($body:ident) => {
            $body::<MemoryStore>();
            $body::<SqliteStore>();
        };
    }

    /// What a method takes a session for (LEAKED-TOKEN-2, section 4 of the design).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Uses {
        /// To act or to receive: a suspended session may not.
        Power,
        /// To name it: a suspended session is the current one of its member.
        Which,
        /// Its driver reports about it, which gives the session nothing.
        Report,
        /// It asks for no session of a member.
        Nothing,
    }

    /// No default arm: a new method does not compile before somebody has decided.
    fn uses(m: Method) -> Uses {
        match m {
            Method::MessageSend
            | Method::MessageGet
            | Method::MessageList
            | Method::DriverLease
            | Method::MemberSpawn
            | Method::MemberApprove
            | Method::CapabilityCheck
            | Method::SessionCredentialIssue
            | Method::SessionInfo
            | Method::MessageAck
            | Method::MessageInbox => Uses::Power,
            // With `scope: one` it is an act of a session, with the others one of an operator.
            Method::MemberTerminate => Uses::Power,
            Method::SessionBind
            | Method::SessionOpen
            | Method::SessionEnd
            | Method::MemberReset
            | Method::PolicyCommit
            | Method::DriverDetach
            | Method::SwarmStatus => Uses::Which,
            Method::DriverReport
            | Method::DriverReconcile
            | Method::DriverOccupancy
            | Method::DriverAvailability => Uses::Report,
            Method::Hello
            | Method::Auth
            | Method::PolicyGet
            | Method::SwarmCreate
            | Method::DeliveryResolve
            | Method::SwarmList
            | Method::OperationLookup
            | Method::DriverAttach
            | Method::MemberReject
            | Method::LineageGet
            | Method::MemberProposals
            | Method::DriverIntents
            | Method::DriverIntentReport
            | Method::IntentResolve
            | Method::IntentList
            | Method::MemberRelease
            | Method::SessionCredentialRevoke
            // A `kernel` Swarm keeps no session over the end of a switch, and a `rebind` keeps
            // the mark, whoever asked for it.
            | Method::Extension(_) => Uses::Nothing,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Stage {
        Before,
        Suspended,
        Accepted,
    }

    fn digest(b: &str) -> String {
        format!("sha256:{}", b.repeat(32))
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
        ops: u64,
        kid: Value,
        /// Below `kid`, waiting for a human.
        proposal: Value,
        /// A lease of driver A for lead.
        lease: Value,
        /// What lead sent.
        sent: Value,
        /// Credentials that worked before the rotation.
        lead: Caller,
        alice: Caller,
    }

    impl<S: FixtureStore> World<S> {
        /// lead and alice are at driver A, bob at B. kid is a generated member below lead
        /// that A asked for and B runs.
        fn new() -> Self {
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]})
            };
            let session = |id: &str, member: &str, driver: &str| json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1});
            let members: Vec<Value> = ["lead", "alice", "bob"]
                .iter()
                .map(|m| json!({"member_id": m, "role_id": "w"}))
                .collect();
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2,
                    "roles": [{"role_id": "w",
                        "grants": [{"capability": "team.message", "scope": "*"},
                            {"capability": "swarm.spawn"}, {"capability": "swarm.terminate"}]}],
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 16,
                        "max_depth": 3, "allowed_pools": ["in"], "out_of_policy": "propose"},
                    "members": members, "concurrency": {"pools": {}, "expiry_minutes": 30}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "a": driver(DRV_A), "b": driver(DRV_B)},
                "sessions": [session(LEAD, "lead", DRV_A), session(ALICE, "alice", DRV_A),
                    session(BOB, "bob", DRV_B)],
                "grants": []
            }))
            .expect("harness");
            let nobody = h.caller("a").expect("caller");
            let mut w = Self {
                h,
                ops: 0,
                kid: Value::Null,
                proposal: Value::Null,
                lease: Value::Null,
                sent: Value::Null,
                lead: nobody.clone(),
                alice: nobody,
            };
            w.attach("a");
            w.attach("b");
            let spawned = w.done("a", "member.spawn", &w.spawn(LEAD, "kid", "in"));
            let work = w.done("b", "driver.intents", &json!({"swarm_id": SWARM}));
            assert_eq!(work["intents"][0]["intent_id"], spawned["intent_id"]);
            let bound = w.done(
                "b",
                "session.bind",
                &json!({"swarm_id": SWARM, "member_id": "kid", "intent_id": spawned["intent_id"],
                    "binding": {"kind": "paseo", "agent_id": "kid"}, "operation_id": "bind-kid"}),
            );
            w.kid = bound["session"].clone();
            let kid = w.kid["session_id"].as_str().expect("id").to_owned();
            let pending = w.done("b", "member.spawn", &w.spawn(&kid, "grandkid", "out"));
            w.proposal = pending["proposal"].clone();
            w.sent =
                w.done("a", "message.send", &w.send(LEAD, "bob", "of lead"))["message_id"].clone();
            // The rotation ends what lead sent, so the work under test is all to it.
            w.done("b", "message.send", &w.send(BOB, "lead", "leased"));
            let leases = w.done("a", "driver.lease", &json!({"max": 1}));
            w.lease = leases["leases"][0].clone();
            assert_eq!(w.lease["message"]["body"], "leased");
            w.done("b", "message.send", &w.send(BOB, "alice", "to alice"));
            w.lead = w.credential(LEAD).expect("issue");
            w.alice = w.credential(ALICE).expect("issue");
            w
        }

        fn at(stage: Stage) -> Self {
            let mut w = Self::new();
            if stage != Stage::Before {
                w.rotate();
            }
            if stage == Stage::Accepted {
                let kid = w.kid["session_id"].as_str().expect("id").to_owned();
                w.accept(&[("lead", LEAD), ("alice", ALICE), ("kid", &kid)]);
                w.lead = w.credential(LEAD).expect("issue");
                w.alice = w.credential(ALICE).expect("issue");
            }
            w
        }

        fn rotate(&mut self) {
            let id = PrincipalRef::Driver(DRV_A.parse().expect("driver"));
            let store = self.h.service.store_mut();
            let forms = swarm_kernel_testkit::fakes::forms();
            let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms);
            done.expect("rotate").expect("stored");
        }

        fn accept(&mut self, sessions: &[(&str, &str)]) {
            let swarm: SwarmId = SWARM.parse().expect("swarm");
            let store = self.h.service.store_mut();
            let mut seen = Vec::new();
            for (member, session) in sessions {
                let row = store.session(&session.parse().expect("id"));
                seen.push(SeenSession {
                    member: member.parse().expect("member"),
                    session: session.parse().expect("id"),
                    epoch: Epoch::new(1).expect("epoch"),
                    suspended: row.expect("read").expect("row").suspended.expect("mark"),
                });
            }
            let op = OP.parse().expect("operator");
            let changed = store.accept_sessions(&op, 1, &swarm, &seen, WallMs(NOW + 2));
            assert!(
                matches!(changed, Ok(Acceptance::Done { .. })),
                "{changed:?}"
            );
        }

        fn caller(&self, who: &str) -> Caller {
            let n = if who == "a" { 1 } else { 2 };
            self.h.caller(who).expect("caller").on(ConnectionId(n))
        }

        fn attach(&mut self, who: &str) {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{who}")});
            self.done(who, "driver.attach", &p);
        }

        /// The result, or the code with the reason.
        fn ask_as(&mut self, c: &Caller, m: &str, p: &Value) -> Result<Map<String, Value>, String> {
            // The transport asks this before every request (SPEC §12.2).
            if !matches!(self.h.service.credential_current(c), Ok(true)) {
                return Err("unauthenticated".to_owned());
            }
            let r = self.h.call_at(c, Version::V0_3, m, p);
            if let Some(ok) = r.ok() {
                return Ok(ok.clone());
            }
            let raw: Value = serde_json::from_slice(&r.raw).expect("answer");
            let e = &raw["error"];
            Err(match e["data"]["reason"].as_str() {
                Some(reason) => format!("{} {reason}", r.code().unwrap_or("none")),
                None => format!("{} {}", r.code().unwrap_or("none"), e["message"]),
            })
        }

        fn ask(&mut self, who: &str, m: &str, p: &Value) -> Result<Map<String, Value>, String> {
            let c = self.caller(who);
            self.ask_as(&c, m, p)
        }

        fn done(&mut self, who: &str, m: &str, p: &Value) -> Map<String, Value> {
            match self.ask(who, m, p) {
                Ok(r) => r,
                Err(e) => panic!("{m}: {e}"),
            }
        }

        fn send(&self, from: &str, to: &str, body: &str) -> Value {
            json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1}, "to": to,
                "thread_id": "t", "summary": "s", "body": body,
                "idempotency_key": format!("{from}{to}{body}")})
        }

        fn spawn(&self, parent: &str, name: &str, pool: &str) -> Value {
            json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
                "member_id": name, "provider": pool,
                "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{name}"),
                "operation_id": format!("spawn-{name}")})
        }

        fn credential(&mut self, session: &str) -> Result<Caller, String> {
            self.ops = self.ops.saturating_add(1);
            let p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
            let issued = self.ask("a", "session.credential.issue", &p)?;
            let id = issued["credential_id"].as_str().expect("id");
            let mut c = Caller::session(id.parse().expect("id"), SWARM.parse().expect("swarm"));
            c.credential_epoch = Some(1);
            Ok(c.on(ConnectionId(self.ops.saturating_add(10))))
        }
    }

    fn short(r: Result<Map<String, Value>, String>) -> String {
        r.map_or_else(|e| e, |_| "ok".to_owned())
    }

    /// One answer for each use of a session in `m`: "ok", or the refusal.
    fn answers<S: FixtureStore>(w: &mut World<S>, m: Method) -> Vec<(&'static str, String)> {
        let at = json!({"session_id": LEAD, "epoch": 1});
        let kid = w.kid.clone();
        let kid_id = kid["session_id"].as_str().expect("id").to_owned();
        let name = m.as_str();
        let (lead, alice) = (w.lead.clone(), w.alice.clone());
        let one = |label, r| vec![(label, short(r))];
        match m {
            Method::MessageSend => {
                let mut content = w.send(LEAD, "bob", "again");
                let own = content.as_object_mut().expect("object");
                own.retain(|k, _| !matches!(k.as_str(), "swarm_id" | "from"));
                vec![
                    ("lead", short(w.ask("a", name, &w.send(LEAD, "bob", "x")))),
                    ("kid", short(w.ask("b", name, &w.send(&kid_id, "bob", "x")))),
                    ("credential", short(w.ask_as(&lead, name, &content))),
                ]
            }
            Method::MessageGet => {
                let p = json!({"message_id": w.sent, "viewer": at});
                one("viewer", w.ask("a", name, &p))
            }
            Method::MessageList => {
                let p = json!({"swarm_id": SWARM, "viewer": at});
                one("viewer", w.ask("a", name, &p))
            }
            Method::DriverLease => {
                let got = w.done("a", name, &json!({"max": 16}));
                let n = got["leases"].as_array().expect("leases").len();
                // The one for alice.
                let r = if n == 1 { "ok" } else { "left out" };
                vec![("recipient", r.to_owned())]
            }
            Method::MemberSpawn => vec![
                ("lead", short(w.ask("a", name, &w.spawn(LEAD, "new", "in")))),
                (
                    "kid",
                    short(w.ask("b", name, &w.spawn(&kid_id, "new2", "in"))),
                ),
            ],
            Method::MemberApprove => {
                let p = json!({"swarm_id": SWARM, "proposal_id": w.proposal["proposal_id"],
                    "proposal_digest": w.proposal["proposal_digest"], "operation_id": "approve"});
                w.h.approve("operator", name, &p).expect("grant");
                one("below", w.ask("operator", name, &p))
            }
            Method::MemberTerminate => {
                let p = json!({"swarm_id": SWARM, "scope": "one", "actor": at,
                    "target_member_id": "kid", "operation_id": "end-kid"});
                one("lead", w.ask("a", name, &p))
            }
            Method::CapabilityCheck => {
                let p = |s: &Value| {
                    json!({"swarm_id": SWARM, "actor": s, "capability": "team.message",
                        "scope": "bob", "purpose": "other"})
                };
                let mut out = Vec::new();
                for (label, who, session) in [("lead", "a", &at), ("kid", "b", &kid)] {
                    let r = w.ask(who, name, &p(session));
                    let answer = match r {
                        Ok(a) if a["allowed"] == true => "ok".to_owned(),
                        Ok(_) => "denied".to_owned(),
                        Err(e) => e,
                    };
                    out.push((label, answer));
                }
                out
            }
            Method::SessionCredentialIssue => {
                let mut p = json!({"swarm_id": SWARM, "session": at});
                let driver = short(w.ask("a", name, &p));
                p["operation_id"] = json!("issue");
                w.h.approve("operator", name, &p).expect("grant");
                vec![
                    ("driver", driver),
                    ("operator", short(w.ask("operator", name, &p))),
                ]
            }
            Method::SessionInfo => one("credential", w.ask_as(&lead, name, &json!({}))),
            Method::MessageInbox => one("credential", w.ask_as(&alice, name, &json!({}))),
            Method::MessageAck => {
                let p = json!({"message_ids": [w.lease["message"]["message_id"]]});
                one("credential", w.ask_as(&lead, name, &p))
            }
            Method::DriverReport => {
                let p = json!({"delivery_id": w.lease["delivery_id"],
                    "lease_epoch": w.lease["lease_epoch"], "outcome": {"kind": "handed_off"}});
                one("lease", w.ask("a", name, &p))
            }
            Method::DriverReconcile => {
                let p = json!({"sessions": [{"session": at, "state": "idle"}],
                    "deliveries": [{"delivery_id": w.lease["delivery_id"],
                        "lease_epoch": w.lease["lease_epoch"], "evidence": "handed_off"}]});
                one("both", w.ask("a", name, &p))
            }
            Method::DriverOccupancy => {
                let p = json!({"sessions": [{"session": at, "state": "running"},
                    {"session": {"session_id": ALICE, "epoch": 1}, "state": "idle"}]});
                one("both", w.ask("a", name, &p))
            }
            Method::DriverAvailability => {
                let p = json!({"swarm_id": SWARM, "session": at, "state": "unavailable",
                    "reason": "usage_limit", "report_id": "r"});
                one("lead", w.ask("a", name, &p))
            }
            Method::SessionEnd => {
                let p = json!({"swarm_id": SWARM, "session": at, "reason": "exited",
                    "operation_id": "end"});
                one("lead", w.ask("a", name, &p))
            }
            Method::MemberReset => {
                let p = json!({"swarm_id": SWARM, "member_id": "alice", "replay_key": "again",
                    "expected_session": {"session_id": ALICE, "epoch": 1},
                    "operation_id": "reset"});
                // The kernel knows no launch of alice, and says so only after the session.
                let r = short(w.ask("operator", name, &p));
                let r = if r.contains("launch_unknown") {
                    "ok"
                } else {
                    &r
                };
                vec![("alice", r.to_owned())]
            }
            Method::DriverDetach => {
                let p = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "d"});
                one("all", w.ask("a", name, &p))
            }
            Method::SwarmStatus => {
                let got = w.done("operator", name, &json!({"swarm_id": SWARM}));
                let members = got["members"].as_array().expect("members");
                let lead = members.iter().find(|m| m["member_id"] == "lead");
                let r = if lead.expect("lead")["session"] == at {
                    "ok"
                } else {
                    "another"
                };
                vec![("lead", r.to_owned())]
            }
            _ => Vec::new(),
        }
    }

    fn every_method<S: FixtureStore>() {
        // Their session is that of a new or of another binding: `verifier_leaked_two.rs`.
        const ELSEWHERE: [Method; 3] = [
            Method::SessionBind,
            Method::SessionOpen,
            Method::PolicyCommit,
        ];
        const CHAIN: &str = "forbidden \"the operation is not permitted\"";
        let mut wrong = Vec::new();
        for m in Method::ALL {
            let group = uses(m);
            for stage in [Stage::Before, Stage::Suspended, Stage::Accepted] {
                if group == Uses::Nothing || ELSEWHERE.contains(&m) {
                    continue;
                }
                let mut w = World::<S>::at(stage);
                let got = answers(&mut w, m);
                assert!(!got.is_empty(), "{}: nothing asked", m.as_str());
                for (label, answer) in got {
                    let refused = group == Uses::Power && stage == Stage::Suspended;
                    // Of a chain that is broken above the member the kernel says no more
                    // than that it does not permit the act.
                    let refusals: &[&str] = if label == "kid" {
                        &["forbidden not_live", CHAIN, "denied"]
                    } else {
                        &["forbidden not_live", "left out", "unauthenticated"]
                    };
                    let right = if label == "below" && stage != Stage::Before {
                        // The rotation rejected it: kid, whose proposal it is, counts as the
                        // driver's.
                        answer == "conflict proposal_closed"
                    } else if refused {
                        refusals.contains(&answer.as_str())
                    } else {
                        answer == "ok"
                    };
                    if !right {
                        wrong.push(format!("{} {label} {stage:?}: {answer}", m.as_str()));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Before the rotation each works, while the session is suspended nothing that acts or
    /// receives does, and after the acceptance all of it works again.
    #[test]
    fn every_method_treats_a_suspended_session_as_its_group_says() {
        both!(every_method);
    }

    /// One suspended session stops the driver for no other: its report about both is taken,
    /// and the accepted one gets its message.
    fn beside<S: FixtureStore>() {
        let mut w = World::<S>::new();
        w.rotate();
        w.accept(&[("alice", ALICE)]);
        w.attach("a");
        let both = json!({"sessions": [
            {"session": {"session_id": LEAD, "epoch": 1}, "state": "idle"},
            {"session": {"session_id": ALICE, "epoch": 1}, "state": "idle"}]});
        w.done("a", "driver.occupancy", &both);
        w.done("b", "message.send", &w.send(BOB, "lead", "waits"));
        let got = w.done("a", "driver.lease", &json!({"max": 16}));
        let got = got["leases"].as_array().expect("leases");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["message"]["body"], "to alice");
        w.accept(&[("lead", LEAD)]);
        let got = w.done("a", "driver.lease", &json!({"max": 16}));
        let got = got["leases"].as_array().expect("leases");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["message"]["body"], "waits");
    }

    #[test]
    fn a_suspended_session_stops_no_other_of_its_driver() {
        both!(beside);
    }

    /// A second `--leaked` suspends again what was accepted, under a new number, so that an
    /// acceptance of the first is refused. A plain rotation touches neither.
    fn again<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let mark = |w: &World<S>| {
            let row = w.h.service.store().session(&LEAD.parse().expect("id"));
            row.expect("read").expect("row").suspended
        };
        w.rotate();
        assert_eq!(mark(&w), Some(1));
        let old = SeenSession {
            member: "lead".parse().expect("member"),
            session: LEAD.parse().expect("id"),
            epoch: Epoch::new(1).expect("epoch"),
            suspended: 1,
        };
        w.accept(&[("lead", LEAD)]);
        assert_eq!(mark(&w), None);
        w.done("a", "message.send", &w.send(LEAD, "bob", "since then"));
        let id = PrincipalRef::Driver(DRV_A.parse().expect("driver"));
        let plain =
            w.h.service
                .store_mut()
                .rotate_principal(&id, [8; 32], WallMs(NOW + 3));
        plain.expect("rotate").expect("stored");
        assert_eq!(mark(&w), None);
        let of = |w: &mut World<S>| {
            let all = w.done("operator", "message.list", &json!({"swarm_id": SWARM}));
            let all = all["messages"].as_array().expect("messages").clone();
            let one = all.iter().find(|m| m["body"] == "since then");
            one.expect("sent")["delivery"]["state"].clone()
        };
        assert_eq!(of(&mut w), "queued");
        w.rotate();
        assert_eq!(mark(&w), Some(2));
        assert_eq!(of(&mut w), "expired");
        let op = OP.parse().expect("operator");
        let swarm = SWARM.parse().expect("swarm");
        let store = w.h.service.store_mut();
        let changed = store.accept_sessions(&op, 1, &swarm, &[old], WallMs(NOW + 4));
        let lead = "lead".parse().expect("member");
        assert_eq!(changed, Ok(Acceptance::Changed(vec![lead])));
        assert_eq!(mark(&w), Some(2));
    }

    #[test]
    fn a_second_rotation_suspends_again_and_a_plain_one_does_not() {
        both!(again);
    }

    /// Each rotation tells of the messages that it took out of an inbox itself.
    fn withdraws_once<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let hand_off = |w: &mut World<S>, body: &str| {
            w.done("a", "message.send", &w.send(LEAD, "alice", body));
            loop {
                let got = w.done("a", "driver.lease", &json!({"max": 1}));
                let lease = &got["leases"][0];
                assert!(lease.is_object(), "{body} was not leased");
                let p = json!({"delivery_id": lease["delivery_id"],
                    "lease_epoch": lease["lease_epoch"], "outcome": {"kind": "handed_off"}});
                w.done("a", "driver.report", &p);
                if lease["message"]["body"] == body {
                    break;
                }
            }
        };
        // What the rotation reports, and what it writes.
        let rotate = |w: &mut World<S>| {
            let withdrawals = |w: &World<S>| {
                let all = w.h.service.store().audit_details();
                all.iter()
                    .filter(|(kind, text)| kind == "delivery.leaked" && text.contains("withdrawn"))
                    .count()
            };
            let before = withdrawals(w);
            let id = PrincipalRef::Driver(DRV_A.parse().expect("driver"));
            let forms = swarm_kernel_testkit::fakes::forms();
            let store = w.h.service.store_mut();
            let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms);
            let done = done.expect("rotate").expect("stored");
            let written = withdrawals(w).checked_sub(before).expect("grows");
            (done.total.messages_withdrawn, written)
        };
        hand_off(&mut w, "first");
        assert_eq!(rotate(&mut w), (1, 1));
        assert_eq!(rotate(&mut w), (0, 0));
        w.accept(&[("lead", LEAD), ("alice", ALICE)]);
        hand_off(&mut w, "second");
        assert_eq!(rotate(&mut w), (1, 1));
    }

    #[test]
    fn a_message_is_withdrawn_once() {
        both!(withdraws_once);
    }

    /// On a `native` Swarm the holder may have replaced the session of another driver's member.
    /// The rotation ends it and names the member, and its own driver binds it again (SPEC
    /// §12.2, step 1).
    fn on_native<S: FixtureStore>() {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack"]})
        };
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "w", "provider": "codex"},
                    {"member_id": "bob", "role_id": "w", "provider": "codex"}],
                "concurrency": {"per_provider": {}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "native", "native_mode": "off",
                "mode_revision": 0}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "a": driver(DRV_A), "b": driver(DRV_B)},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "grants": []
        }))
        .expect("harness");
        let bind = |h: &mut Harness<S>, who: &str, handle: &str| {
            let c = h.caller(who).expect("caller").on(ConnectionId(1));
            let p = json!({"swarm_id": SWARM, "member_id": "bob",
                "binding": {"kind": "paseo", "agent_id": handle}, "operation_id": handle});
            let r = h.call_at(&c, Version::V0_1, "session.bind", &p);
            assert_eq!(
                r.code(),
                None,
                "{handle}: {}",
                String::from_utf8_lossy(&r.raw)
            );
        };
        bind(&mut h, "a", "of-the-holder");
        let id = PrincipalRef::Driver(DRV_A.parse().expect("driver"));
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = h.service.store_mut();
        let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms);
        let done = done.expect("rotate").expect("stored");
        assert_eq!(
            (done.total.sessions_ended, done.total.sessions_suspended),
            (2, 0)
        );
        let mut names: Vec<String> = (done.members_without_session.iter())
            .map(|(_, m)| m.as_ref().expect("name").to_string())
            .collect();
        names.sort();
        assert_eq!(names, ["bob", "lead"]);
        bind(&mut h, "b", "honest");
        let now = h
            .service
            .store()
            .current_session(&h.swarm, &"bob".parse().expect("id"));
        let now = now.expect("read").expect("session");
        assert!(now.in_force());
        assert_eq!(now.owner.to_string(), DRV_B);
    }

    #[test]
    fn a_native_swarm_binds_again_and_each_member_is_named() {
        both!(on_native);
    }

    /// Fails at check number `at` of the write, whatever it stands for.
    struct FailsAt {
        at: usize,
        n: AtomicUsize,
    }

    impl FaultInjector for FailsAt {
        fn check(&self, point: &'static str) -> Result<(), InjectedFault> {
            let n = self.n.fetch_add(1, Ordering::Relaxed);
            if n == self.at {
                return Err(InjectedFault { point });
            }
            Ok(())
        }
    }

    impl World<SqliteStore> {
        fn dir(&self) -> PathBuf {
            self.h.service.store().dir().expect("dir").to_owned()
        }

        /// Work for every rule of the rotation.
        fn full() -> Self {
            let mut w = Self::new();
            w.done("a", "message.send", &w.send(LEAD, "alice", "own"));
            w.done("a", "member.spawn", &w.spawn(LEAD, "soon", "in"));
            w.done("a", "driver.intents", &json!({"swarm_id": SWARM}));
            w.done("a", "member.spawn", &w.spawn(LEAD, "never", "in"));
            w.done("a", "member.spawn", &w.spawn(LEAD, "asked", "out"));
            let report = |lease: &Value| {
                json!({"delivery_id": lease["delivery_id"], "lease_epoch": lease["lease_epoch"],
                    "outcome": {"kind": "handed_off"}})
            };
            w.done("a", "driver.report", &report(&w.lease));
            for _ in 0..2 {
                let got = w.done("a", "driver.lease", &json!({"max": 1}));
                w.done("a", "driver.report", &report(&got["leases"][0]));
                if got["leases"][0]["message"]["body"] == "own" {
                    return w;
                }
            }
            panic!("the message of lead was not leased");
        }
    }

    /// Every value of the ledger in `dir`, by table, but of `without` (table, column).
    fn ledger(dir: &Path, without: &[(&str, &str)]) -> Vec<(String, Vec<String>)> {
        let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
        let texts = |sql: &str| -> Vec<String> {
            let mut q = db.prepare(sql).expect(sql);
            let rows = q.query_map([], |r| r.get(0)).expect(sql);
            rows.map(|r| r.expect(sql)).collect()
        };
        let tables = "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name";
        let rows = |table: String| {
            let columns: Vec<String> =
                texts(&format!("SELECT name FROM pragma_table_info('{table}')"))
                    .into_iter()
                    .filter(|c| !without.contains(&(table.as_str(), c.as_str())))
                    .map(|c| format!("quote({c})"))
                    .collect();
            let row = columns.join(" || ' ' || ");
            let rows = texts(&format!("SELECT {row} FROM {table} ORDER BY 1"));
            (table, rows)
        };
        texts(tables).into_iter().map(rows).collect()
    }

    /// `write` on a copy of the ledger in `from` for every check that it makes: it is done as a whole
    /// or not at all. The number of checks.
    fn at_every_write(
        from: &Path,
        write: impl Fn(&mut SqliteStore) -> Result<(), StoreError>,
    ) -> usize {
        for at in 0..1000 {
            let copy = DirGuard(temp_store_dir().expect("dir"));
            for file in std::fs::read_dir(from).expect("list") {
                let file = file.expect("entry");
                std::fs::copy(file.path(), copy.0.join(file.file_name())).expect("copy");
            }
            drop(SqliteStore::open(&copy.0, Arc::new(NoFaults)).expect("open"));
            let before = ledger(&copy.0, &[]);
            let faults = Arc::new(FailsAt {
                at: usize::MAX,
                n: AtomicUsize::new(0),
            });
            // What the start checks is not of this write.
            drop(SqliteStore::open(&copy.0, faults.clone()).expect("open"));
            let start = faults.n.load(Ordering::Relaxed);
            let faults = Arc::new(FailsAt {
                at: start.saturating_add(at),
                n: AtomicUsize::new(0),
            });
            let mut store = SqliteStore::open(&copy.0, faults).expect("open");
            let done = write(&mut store);
            drop(store);
            let after = ledger(&copy.0, &[]);
            if done.is_ok() {
                assert_ne!(after, before);
                return at;
            }
            assert_eq!(after, before, "check {at}");
        }
        panic!("it never ends");
    }

    /// The token too: the old one works and nothing ended, or the new one works and
    /// everything has.
    #[test]
    fn a_fault_at_any_write_undoes_the_rotation_or_the_acceptance() {
        let mut w = World::<SqliteStore>::full();
        let id = PrincipalRef::Driver(DRV_A.parse().expect("driver"));
        let rotate = |store: &mut SqliteStore| {
            let forms = swarm_kernel_testkit::fakes::forms();
            let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms)?;
            let all = done.expect("stored").total;
            // Every rule had work.
            assert!(all.messages_ended > 0 && all.messages_withdrawn > 0);
            assert!(all.sessions_suspended == 3 && all.work_ended > 0);
            assert!(all.members_terminated > 0 && all.proposals_rejected > 0);
            Ok(())
        };
        let checks = at_every_write(&w.dir(), rotate);
        assert!(checks > 10, "{checks}");

        w.rotate();
        let store = w.h.service.store();
        let kid = w.kid["session_id"].as_str().expect("id");
        let seen: Vec<SeenSession> = [("lead", LEAD), ("alice", ALICE), ("kid", kid)]
            .iter()
            .map(|(member, session)| {
                let session = session.parse().expect("id");
                let row = store.session(&session).expect("read").expect("row");
                SeenSession {
                    member: member.parse().expect("member"),
                    session,
                    epoch: row.epoch,
                    suspended: row.suspended.expect("mark"),
                }
            })
            .collect();
        let op = OP.parse().expect("operator");
        let swarm: SwarmId = SWARM.parse().expect("swarm");
        let accept = |store: &mut SqliteStore| {
            let changed = store.accept_sessions(&op, 1, &swarm, &seen, WallMs(NOW + 2))?;
            assert_eq!(changed, Acceptance::Done { still_suspended: 0 });
            Ok(())
        };
        let checks = at_every_write(&w.dir(), accept);
        // Before, after each of the three rows and at the commit.
        assert!(checks >= 5, "{checks}");
    }

    /// Only a row that readably says that another principal asked, or sent, spares something: a
    /// repair could bring back one of the holder's.
    #[test]
    fn what_cannot_be_read_counts_as_the_drivers() {
        let mut w = World::<SqliteStore>::new();
        for name in ["unrecorded", "unreadable", "sound"] {
            w.done("b", "member.spawn", &w.spawn(BOB, name, "in"));
        }
        // bob sent the one that A leased; "to alice" is sound.
        let report = json!({"delivery_id": w.lease["delivery_id"],
            "lease_epoch": w.lease["lease_epoch"], "outcome": {"kind": "handed_off"}});
        w.done("a", "driver.report", &report);
        let db = rusqlite::Connection::open(w.dir().join("ledger.sqlite3")).expect("open");
        for sql in [
            "DELETE FROM used_members WHERE member_id = 'unrecorded'",
            "UPDATE used_members SET asked_by = '[' WHERE member_id = 'unreadable'",
            "UPDATE messages SET content = x'7b' WHERE (swarm, node, seq) IN
                (SELECT swarm, node, seq FROM deliveries WHERE state = 'handed_off')",
        ] {
            assert_eq!(db.execute(sql, []), Ok(1), "{sql}");
        }
        w.rotate();
        let texts = |sql: &str| -> Vec<String> {
            let mut q = db.prepare(sql).expect(sql);
            let rows = q.query_map([], |r| r.get(0)).expect(sql);
            rows.map(|r| r.expect(sql)).collect()
        };
        let members = "SELECT member_id || ' ' || state FROM lineage ORDER BY 1";
        assert_eq!(
            texts(members),
            [
                "kid active",
                "sound admitted",
                "unreadable terminated",
                "unrecorded terminated"
            ]
        );
        let mail = "SELECT recipient || ' ' || state || ' ' || withdrawn FROM deliveries
            WHERE sender = 'bob' ORDER BY 1";
        assert_eq!(texts(mail), ["alice queued 0", "lead handed_off 1"]);
        // A mark that cannot be read does not say that the message left the inbox.
        let mark = "PRAGMA ignore_check_constraints = 1;
            UPDATE deliveries SET withdrawn = 7 WHERE state = 'handed_off'";
        db.execute_batch(mark).expect("sql");
        w.rotate();
        assert_eq!(texts(mail), ["alice queued 0", "lead handed_off 1"]);
    }

    /// The numbers that the human reads are what changed in the ledger.
    #[test]
    fn every_number_of_the_output_is_what_the_ledger_shows() {
        let mut w = World::<SqliteStore>::full();
        let counts = |w: &World<SqliteStore>| {
            let db = rusqlite::Connection::open(w.dir().join("ledger.sqlite3")).expect("open");
            [
                "deliveries WHERE state = 'expired'",
                "deliveries WHERE state = 'handed_off' AND withdrawn = 1",
                "sessions WHERE suspended IS NOT NULL",
                "sessions WHERE ended_at IS NOT NULL",
                "intents WHERE state IN ('failed', 'cancelled')",
                "lineage WHERE state = 'terminated'",
                "proposals WHERE state = 'rejected'",
                "credentials WHERE state <> 'live'",
            ]
            .map(|of| {
                let sql = format!("SELECT count(*) FROM {of}");
                let n: i64 = db.query_row(&sql, [], |r| r.get(0)).expect(of);
                u64::try_from(n).expect("count")
            })
        };
        let before = counts(&w);
        let id = PrincipalRef::Driver(DRV_A.parse().expect("driver"));
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = w.h.service.store_mut();
        let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms);
        let done = done.expect("rotate").expect("stored");
        let t = &done.total;
        let told = [
            t.messages_ended,
            t.messages_withdrawn,
            t.sessions_suspended,
            t.sessions_ended,
            t.work_ended,
            t.members_terminated,
            t.proposals_rejected,
            done.issued + done.for_sessions + done.unknown_issuer,
        ];
        let after = counts(&w);
        let changed: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        assert_eq!(changed, told);
        // One Swarm, so its entry says the same.
        assert_eq!(done.swarms.len(), 1);
        assert_eq!(&done.swarms[0].also, t);
    }

    /// A ledger of schema 21 keeps every value and marks nothing. The marks and their counter
    /// outlast a restart: no number is given twice.
    #[test]
    fn an_older_ledger_is_upgraded_and_a_restart_keeps_the_marks() {
        const NEW: [(&str, &str); 7] = [
            ("used_members", "asked_by"),
            ("used_members", "restored"),
            ("proposals", "asked_by"),
            ("sessions", "suspended"),
            ("deliveries", "withdrawn"),
            ("swarm_authority", "placed_by"),
            ("intents", "placed_by"),
        ];
        let mut w = World::<SqliteStore>::full();
        let file = w.dir().join("ledger.sqlite3");
        let sql = |sql: &str| {
            let db = rusqlite::Connection::open(&file).expect("open");
            db.execute_batch(sql).expect("sql");
        };
        let mut old = String::from("BEGIN; DROP INDEX deliveries_open;");
        for (table, column) in NEW {
            old.push_str(&format!("ALTER TABLE {table} DROP COLUMN {column};"));
        }
        sql(&format!("{old} PRAGMA user_version = 21; COMMIT"));
        let before = ledger(&w.dir(), &NEW);
        drop(SqliteStore::open(&w.dir(), Arc::new(NoFaults)).expect("upgrade"));
        assert_eq!(ledger(&w.dir(), &NEW), before);
        let marks = |w: &World<SqliteStore>| {
            let store = w.h.service.store();
            [LEAD, ALICE, BOB].map(|s| {
                let row = store.session(&s.parse().expect("id"));
                row.expect("read").expect("row").suspended
            })
        };
        let restart = |mut w: World<SqliteStore>| {
            w.h = w.h.restart().expect("restart");
            assert!(w.h.service.is_served(&w.h.swarm));
            w
        };
        w = restart(w);
        assert_eq!(marks(&w), [None; 3]);
        w.rotate();
        w = restart(w);
        assert_eq!(marks(&w), [Some(1), Some(1), None]);
        let withdrawn = |w: &World<SqliteStore>| {
            let all = ledger(&w.dir(), &[]);
            let (_, rows) = all.into_iter().find(|(t, _)| t == "deliveries").expect("t");
            rows
        };
        let kept = withdrawn(&w);
        w.accept(&[("lead", LEAD), ("alice", ALICE)]);
        w = restart(w);
        assert_eq!(marks(&w), [None; 3]);
        w.rotate();
        w = restart(w);
        assert_eq!(marks(&w), [Some(2), Some(2), None]);
        assert_eq!(withdrawn(&w), kept);
    }

    /// Whose member a member is stands only in the `member.spawn` operation (SPEC §12.2). No
    /// pass of the kernel removes one, and no code does.
    #[test]
    fn no_retention_removes_who_asked_for_a_member() {
        let mut w = World::<SqliteStore>::full();
        let spawns = |w: &World<SqliteStore>| {
            let db = rusqlite::Connection::open(w.dir().join("ledger.sqlite3")).expect("open");
            let sql = "SELECT count(*) FROM operations WHERE method = 'member.spawn'";
            db.query_row(sql, [], |r| r.get::<_, i64>(0))
                .expect("count")
        };
        let before = spawns(&w);
        assert_eq!(before, 5);
        for _ in 0..24 {
            w.h.clock.advance(31 * 86_400_000);
            for _ in 0..4 {
                w.h.tick().expect("tick");
            }
        }
        w.h = w.h.restart().expect("restart");
        w.h.tick().expect("tick");
        assert_eq!(spawns(&w), before);

        let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("../store/src")];
        let mut read = 0;
        while let Some(dir) = dirs.pop() {
            for file in std::fs::read_dir(dir).expect("list") {
                let path = file.expect("entry").path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read");
                let words: Vec<&str> = text.split_whitespace().collect();
                let removes = |w: &[&str]| {
                    let [a, b, table] = w else { return false };
                    let table = table.trim_matches(|c: char| !c.is_alphanumeric());
                    matches!((*a, *b), (a, "FROM") if a.ends_with("DELETE"))
                        && table == "operations"
                };
                assert!(!words.windows(3).any(removes), "{}", path.display());
                read += 1;
            }
        }
        assert!(read > 15, "{read}");
    }
}
