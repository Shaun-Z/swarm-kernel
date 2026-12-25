//! A member ID that a Swarm has used names the same member for good (SPEC §14.3, ADR
//! 261222-212328): no agent gets it again, the operator brings the member back, and what the
//! first time left behind does no harm to whoever works now. Without Paseo, on both stores.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::lineage::{
        IntentState, IntentUpsert, LifecycleWrite, LineageMember, LineageState,
    };
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV2: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const ELSEWHERE: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// Every backend runs `$body`.
    macro_rules! both {
        ($($name:ident),+ $(,)?) => {$(
            #[test]
            fn $name() {
                bodies::$name::<MemoryStore>();
                bodies::$name::<SqliteStore>();
            }
        )+};
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn agent(name: &str) -> Value {
        json!({"kind": "paseo", "agent_id": name})
    }

    fn policy(members: &[&str], providers: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "boss", "provider": "codex"}))
            .collect();
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_providers": providers, "out_of_policy": "propose"}})
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
        n: u8,
    }

    impl<S: FixtureStore> World<S> {
        /// `driver` owns the sessions of the configured `lead` and `alice`; `bob` has none.
        fn new() -> Self {
            Self::with(&json!([]), &json!(["lifecycle"]))
        }

        /// With `more` sessions.
        fn with(more: &Value, capabilities: &Value) -> Self {
            let mut sessions = vec![
                json!({"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1,
                    "binding": agent("agent-lead")}),
                json!({"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1,
                    "binding": agent("agent-alice")}),
            ];
            sessions.extend(more.as_array().unwrap().iter().cloned());
            let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
            let scopes = json!([SWARM, SWARM2]);
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(&["lead", "alice", "bob"], &["codex"]),
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": scopes},
                    "driver": {"kind": "driver", "id": DRV, "scopes": scopes, "operator": OP,
                        "capabilities": capabilities}},
                "passphrases": ["operator"],
                "authority": {SWARM: kernel, SWARM2: kernel},
                "sessions": sessions,
                "grants": []
            }))
            .unwrap();
            let mut w = Self { h, n: 0 };
            w.attach();
            w
        }

        fn op(&mut self) -> String {
            self.n = self.n.checked_add(1).unwrap();
            format!("op-{}", self.n)
        }

        /// The driver attaches; the leases of an earlier attachment lapse.
        fn attach(&mut self) {
            let p = json!({"swarm_id": SWARM, "worker_generation": self.n.saturating_add(1),
                "binding_kinds": ["paseo"], "operation_id": self.op()});
            self.done("driver", "driver.attach", &p);
        }

        /// The answer, or the reason (else the code) of a refusal.
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let c = self.h.caller(who).unwrap().on(ConnectionId(1));
            let r = self.h.call_at(&c, "0.3".parse().unwrap(), method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            let why = e["data"]["reason"].as_str().or(e["code"].as_str());
            Err(why.unwrap().to_owned())
        }

        #[track_caller]
        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            self.call(who, method, p)
                .unwrap_or_else(|e| panic!("{method} {p}: {e}"))
        }

        /// A request of the operator with its approval.
        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, String> {
            self.n = self.n.checked_add(1).unwrap();
            let at = self.h.clock.wall();
            let grant = Grant {
                grant_id: GrantId::from_bytes([self.n; 32]),
                principal: OP.parse().unwrap(),
                node: self.h.node,
                instance: self.h.service.config().kernel_instance.unwrap(),
                kind: GrantKind::Operation,
                method: method.to_owned(),
                swarm: p.get("swarm_id").map(|_| self.h.swarm),
                operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
                request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
                facts_digest: Some(self.h.facts_digest(method, p)),
                issued_at: at,
                expires_at: WallMs(at.0.saturating_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
            self.call("operator", method, p)
        }

        /// The members of the policy from now on, with a plan of (action, member).
        fn commit(
            &mut self,
            members: &[&str],
            providers: &[&str],
            plan: &[(&str, &str)],
        ) -> Result<Value, String> {
            let now = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            let mut entries = Vec::new();
            for (action, member) in plan {
                let mut e = json!({"action": action, "member_id": member,
                    "replay_key": self.op()});
                if *action == "create" {
                    e["launch_digest"] = json!(digest("bb"));
                    e["prompt_digest"] = json!(digest("cc"));
                } else {
                    e["expected_session"] = self.session(member).unwrap();
                }
                entries.push(e);
            }
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy(members, providers), "plan": entries,
                "operation_id": self.op()});
            self.gated("policy.commit", &p)
        }

        fn session(&self, member: &str) -> Option<Value> {
            let s = self
                .h
                .service
                .store()
                .current_session(&self.h.swarm, &member.parse().unwrap());
            let s = s.unwrap()?;
            Some(json!({"session_id": s.session_id.to_string(), "epoch": s.epoch.get()}))
        }

        fn spawn_params(&mut self, name: &str) -> Value {
            let op = self.op();
            json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
                "member_id": name, "provider": "codex",
                "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("ee"),
                "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op})
        }

        fn spawn(&mut self, name: &str) -> Result<Value, String> {
            let p = self.spawn_params(name);
            self.call("driver", "member.spawn", &p)
        }

        fn end(&mut self, name: &str) {
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "scope": "remove",
                "target_member_id": name});
            self.done("operator", "member.terminate", &p);
        }

        /// What the driver may do now, as `kind member`.
        fn lease(&mut self) -> Vec<String> {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            let of = |i: &Value| format!("{} {}", i["kind"], i["member_id"]).replace('"', "");
            r["intents"].as_array().unwrap().iter().map(of).collect()
        }

        /// The state of the last intent of `kind` that names `member`, with the reason.
        fn intent(&mut self, kind: &str, member: &str) -> (String, String, String) {
            let p = json!({"swarm_id": SWARM, "member_id": member});
            let r = self.done("operator", "intent.list", &p);
            let all = r["intents"].as_array().unwrap();
            let i = all.iter().find(|i| i["kind"] == kind).unwrap();
            let text = |f: &str| i[f].as_str().unwrap_or_default().to_owned();
            (text("intent_id"), text("state"), text("reason"))
        }

        /// Completes the leased `create` or `reset` of `name`.
        fn bind(&mut self, kind: &str, name: &str, to: &str) -> Result<Value, String> {
            let (intent, state, _) = self.intent(kind, name);
            assert_eq!(state, "dispatching");
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "member_id": name,
                "intent_id": intent, "binding": agent(to)});
            self.call("driver", "session.bind", &p)
        }

        /// The driver carries out the `archive` of `name`.
        fn archived(&mut self, name: &str) {
            assert_eq!(self.lease(), [format!("archive {name}")]);
            let (id, ..) = self.intent("archive", name);
            let i = self.h.service.store().intent(&id.parse().unwrap());
            let p = json!({"intent_id": id, "lease_epoch": i.unwrap().unwrap().lease_epoch,
                "outcome": {"kind": "done"}});
            self.done("driver", "driver.intent_report", &p);
        }

        /// A generated member with a session on the native object `to`.
        fn worker(&mut self, name: &str, to: &str) {
            self.spawn(name).unwrap();
            self.lease();
            self.bind("create", name, to).unwrap();
        }

        fn lineage(&self, name: &str) -> LineageMember {
            let store = self.h.service.store();
            let m = store.latest_lineage(&self.h.swarm, &name.parse().unwrap());
            m.unwrap().unwrap()
        }

        fn send(&mut self, to: &str, key: &str) -> Value {
            let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
            self.done("driver", "message.send", &p)
        }
    }

    const ALL: [&str; 3] = ["lead", "alice", "bob"];
    const CODEX: &[&str] = &["codex"];

    mod bodies {
        use super::*;

        /// Whoever had the ID, and however it ended: no spawn and no approval gives it again.
        pub fn no_agent_gets_a_used_id<S: FixtureStore>() {
            let mut w = World::<S>::new();
            // A configured member, before and after its removal. `bob` never had a session.
            for name in ["alice", "bob"] {
                assert_eq!(w.spawn(name).unwrap_err(), "member_exists");
            }
            w.commit(&["lead"], CODEX, &[("archive", "alice")]).unwrap();
            // A generated one that ended, and one that never bound.
            let first = w.spawn_params("kid");
            let admitted = w.done("driver", "member.spawn", &first);
            w.lease();
            w.bind("create", "kid", "agent-kid").unwrap();
            w.end("kid");
            w.spawn("unborn").unwrap();
            w.h.clock.advance(16 * 60_000);
            w.h.tick().unwrap();
            assert_eq!(w.lineage("unborn").state, LineageState::Terminated);
            for name in ["alice", "bob", "kid", "unborn"] {
                assert_eq!(w.spawn(name).unwrap_err(), "member_exists", "{name}");
            }
            // The answer of a request that was carried out stays its answer.
            assert_eq!(w.done("driver", "member.spawn", &first), admitted);
            // Nobody else is concerned.
            w.spawn("fresh").unwrap();
        }

        /// Only proposed is not used; an approval refuses an ID that was used meanwhile.
        pub fn a_proposed_id_is_not_used<S: FixtureStore>() {
            let mut w = World::<S>::new();
            w.commit(&ALL, &[], &[]).unwrap();
            let propose = |w: &mut World<S>, name: &str| {
                let r = w.spawn(name).unwrap();
                assert_eq!(r["outcome"], "pending", "{r}");
                let r = &r["proposal"];
                json!({"swarm_id": SWARM, "proposal_id": r["proposal_id"],
                    "proposal_digest": r["proposal_digest"], "operation_id": w.op()})
            };
            let rejected = propose(&mut w, "carl");
            let p = json!({"swarm_id": SWARM, "proposal_id": rejected["proposal_id"],
                "operation_id": w.op()});
            w.done("operator", "member.reject", &p);
            propose(&mut w, "carl");
            let mut late = propose(&mut w, "dan");
            w.commit(&["lead", "alice", "bob", "dan"], &[], &[])
                .unwrap();
            w.commit(&ALL, &[], &[]).unwrap();
            assert_eq!(
                w.gated("member.approve", &late).unwrap_err(),
                "member_exists"
            );
            late["operation_id"] = json!(w.op());
            assert_eq!(
                w.gated("member.approve", &late).unwrap_err(),
                "proposal_closed"
            );
        }

        /// The operator brings a member back: it is the same one, without a session.
        pub fn a_member_comes_back<S: FixtureStore>() {
            let mut w = World::<S>::new();
            w.worker("kid", "agent-kid");
            let sent = w.send("kid", "key");
            w.end("kid");
            w.lease();
            let (archive, ..) = w.intent("archive", "kid");
            let p = json!({"intent_id": archive, "lease_epoch": 1, "outcome": {"kind": "done"}});
            w.done("driver", "driver.intent_report", &p);
            let back = ["lead", "alice", "bob", "kid"];
            w.commit(&back, CODEX, &[("create", "kid")]).unwrap();
            assert_eq!(w.session("kid"), None);
            let again = w.send("kid", "key");
            assert_eq!(again["message_id"], sent["message_id"]);
            assert_eq!(again["duplicate"], true);
            w.lease();
            let r = w.bind("create", "kid", "agent-kid").unwrap();
            assert_eq!(r["session"]["epoch"], 2, "{r}");
        }

        /// The policy adopts a member that has not bound yet: its `create` stays, and the bind
        /// completes the member (N21). `leased` before or after the adoption.
        pub fn an_adopted_member_binds_with_its_create<S: FixtureStore>() {
            for leased in [true, false] {
                let mut w = World::<S>::new();
                w.spawn("kid").unwrap();
                if leased {
                    assert_eq!(w.lease(), ["create kid"]);
                }
                let with = ["lead", "alice", "bob", "kid"];
                w.commit(&with, CODEX, &[]).unwrap();
                if !leased {
                    assert_eq!(w.lease(), ["create kid"]);
                }
                w.bind("create", "kid", "agent-kid").unwrap();
                let m = w.lineage("kid");
                assert_eq!((m.state, m.generation), (LineageState::Active, 1));
                assert_eq!(m.activated_epoch, Some(1));
                reset(&mut w, "ee");
            }
        }

        /// In a ledger of an older kernel a member can have a launch from an earlier time in
        /// the policy besides the one of its generation. The later one counts.
        pub fn the_later_of_two_launches_counts<S: FixtureStore>() {
            let with = ["lead", "alice", "bob", "kid"];
            let mut w = World::<S>::new();
            w.commit(&with, CODEX, &[("create", "kid")]).unwrap();
            w.lease();
            w.bind("create", "kid", "agent-one").unwrap();
            w.commit(&ALL, CODEX, &[("archive", "kid")]).unwrap();
            w.archived("kid");
            // An older kernel admitted a spawn of the name.
            w.spawn("other").unwrap();
            let (id, ..) = w.intent("create", "other");
            let swarm = w.h.swarm;
            let store = w.h.service.store();
            let mut m = w.lineage("other");
            let mut i = store.intent(&id.parse().unwrap()).unwrap().unwrap();
            let record = store.authority(&swarm).unwrap().unwrap();
            m.member_id = "kid".parse().unwrap();
            i.member = Some(m.member_id.clone());
            i.intent_id = "int_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
            i.seq = i.seq.saturating_add(1);
            i.replay_key = "again".parse().unwrap();
            let mut write = LifecycleWrite::new(swarm, w.h.clock.wall(), record.lineage_revision);
            write.raise_lineage().unwrap();
            write.lineage.push(m);
            write.intents.push(IntentUpsert {
                intent: i,
                expected: None,
            });
            w.h.service.store_mut().commit_lifecycle(write).unwrap();
            // The upgrade from the older kernel could not say who asked for it.
            let store = w.h.service.store_mut();
            store
                .forget_askers(&swarm, &"kid".parse().unwrap())
                .unwrap();
            w.commit(&with, CODEX, &[]).unwrap();
            w.lease();
            w.bind("create", "kid", "agent-two").unwrap();
            reset(&mut w, "ee");
            // The operator archives the session and plans another launch.
            w.commit(&with, CODEX, &[("archive", "kid")]).unwrap();
            w.archived("kid");
            w.commit(&with, CODEX, &[("create", "kid")]).unwrap();
            w.lease();
            w.bind("create", "kid", "agent-three").unwrap();
            reset(&mut w, "bb");
        }

        /// `kid` gets a new session with the launch that it was bound with.
        fn reset<S: FixtureStore>(w: &mut World<S>, launch: &str) {
            let p = json!({"swarm_id": SWARM, "member_id": "kid", "replay_key": w.op(),
                "expected_session": w.session("kid"), "operation_id": w.op()});
            let id = w.done("operator", "member.reset", &p)["intent_id"].clone();
            let store = w.h.service.store();
            let i = store.intent(&id.as_str().unwrap().parse().unwrap());
            let used = i.unwrap().unwrap().launch.unwrap().launch;
            let hex: String = used.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, launch.repeat(32));
            assert_eq!(w.lease(), ["reset kid"]);
            w.bind("reset", "kid", "agent-next").unwrap();
        }

        /// The rotation of a stolen token ends a member without a session although the policy
        /// has adopted it, and names it: only a new `create` starts it again (SPEC §12.2).
        pub fn a_leaked_token_ends_an_adopted_member_without_a_session<S: FixtureStore>() {
            let mut w = World::<S>::new();
            w.worker("busy", "agent-busy");
            w.spawn("kid").unwrap();
            let with = ["lead", "alice", "bob", "kid", "busy"];
            w.commit(&with, &["codex"], &[]).unwrap();
            let who = swarm_kernel_core::traits::PrincipalRef::Driver(DRV.parse().unwrap());
            let forms = swarm_kernel_testkit::fakes::forms();
            let at = w.h.clock.wall();
            let store = w.h.service.store_mut();
            let done = store.rotate_leaked(&who, [9; 32], at, &forms);
            let done = done.unwrap().unwrap();
            let kid: swarm_kernel_core::ids::MemberId = "kid".parse().unwrap();
            assert_eq!(done.adopted_ended, [(w.h.swarm, kid)]);
            // The one that runs stays, and a human looks at it.
            let busy = swarm_kernel_core::credential::SpawnedMember {
                swarm: Some(w.h.swarm),
                member: Some("busy".parse().unwrap()),
                state: Some(LineageState::Active),
                adopted: Some(true),
            };
            assert_eq!((done.spawned_count, done.spawned), (1, vec![busy]));
            let ended = w.lineage("kid");
            assert_eq!(ended.state, LineageState::Terminated);
            assert_eq!(
                ended.terminated_reason,
                Some(swarm_kernel_core::lineage::TerminationReason::Removed)
            );
            w.attach();
            // Nobody leased the old `create`, so nothing has to be cleaned up.
            assert_eq!(w.lease(), Vec::<String>::new());
            w.commit(&with, &["codex"], &[("create", "kid")]).unwrap();
            assert_eq!(w.lease(), ["create kid"]);
            w.bind("create", "kid", "agent-new").unwrap();
            let mut h = w.h.restart().unwrap();
            assert!(h.service.is_served(&h.swarm));
            h.tick().unwrap();
        }

        /// `member.reset` uses the last launch, from before or after the adoption, and a
        /// `reset` from before the adoption still binds.
        pub fn an_adopted_member_keeps_its_launch<S: FixtureStore>() {
            let with = ["lead", "alice", "bob", "kid"];
            let mut w = World::<S>::new();
            w.worker("kid", "agent-kid");
            w.commit(&with, CODEX, &[]).unwrap();
            reset(&mut w, "ee");
            // Its `create` expires, and a planned one takes its place.
            let mut w = World::<S>::new();
            w.spawn("kid").unwrap();
            w.commit(&with, CODEX, &[]).unwrap();
            w.h.clock.advance(16 * 60_000);
            w.h.tick().unwrap();
            assert_eq!(w.intent("create", "kid").1, "failed");
            assert_eq!(w.lineage("kid").state, LineageState::Admitted);
            w.commit(&with, CODEX, &[("create", "kid")]).unwrap();
            w.attach();
            w.lease();
            w.bind("create", "kid", "agent-kid").unwrap();
            assert_eq!(w.lineage("kid").state, LineageState::Active);
            reset(&mut w, "bb");
            // Leased before, bound after.
            let mut w = World::<S>::new();
            w.worker("kid", "agent-kid");
            let p = json!({"swarm_id": SWARM, "member_id": "kid", "replay_key": "rk",
                "expected_session": w.session("kid"), "operation_id": "reset"});
            w.done("operator", "member.reset", &p);
            w.lease();
            w.commit(&with, CODEX, &[]).unwrap();
            w.bind("reset", "kid", "agent-next").unwrap();
            reset(&mut w, "ee");
        }

        /// The launch of the last bind counts for as long as the member lives, also when
        /// retention has removed the intents that say which one it was.
        pub fn an_adopted_member_keeps_its_launch_past_retention<S: FixtureStore>() {
            let with = ["lead", "alice", "bob", "kid"];
            for planned in [false, true] {
                let mut w = World::<S>::new();
                w.worker("kid", "agent-kid");
                w.commit(&with, CODEX, &[]).unwrap();
                if planned {
                    w.commit(&with, CODEX, &[("archive", "kid")]).unwrap();
                    w.archived("kid");
                    w.commit(&with, CODEX, &[("create", "kid")]).unwrap();
                    w.lease();
                    w.bind("create", "kid", "agent-two").unwrap();
                }
                for _ in 0..40 {
                    w.h.clock.advance(24 * 60 * 60_000);
                    w.h.tick().unwrap();
                }
                let swarm = w.h.swarm;
                let left = w.h.service.store().all_intents(&swarm).unwrap();
                assert!(
                    left.iter()
                        .all(|i| i.member != Some("kid".parse().unwrap()))
                );
                w.attach();
                reset(&mut w, if planned { "bb" } else { "ee" });
            }
        }

        /// A bind cancels the `archive` of its native object that waits, whichever member it
        /// names. Without the bind, or with another object, the `archive` goes out.
        pub fn a_bind_saves_its_object<S: FixtureStore>() {
            for to in [Some("agent-kid"), Some("agent-new"), None] {
                let mut w = World::<S>::new();
                w.worker("kid", "agent-kid");
                w.spawn("other").unwrap();
                assert_eq!(w.lease(), ["create other"]);
                w.end("kid");
                if let Some(to) = to {
                    w.bind("create", "other", to).unwrap();
                }
                let (_, state, reason) = w.intent("archive", "kid");
                if to == Some("agent-kid") {
                    assert_eq!([&*state, &*reason], ["cancelled", "superseded"]);
                    assert!(w.lease().is_empty());
                } else {
                    assert_eq!(state, "pending");
                    assert_eq!(w.lease(), ["archive kid"], "{to:?}");
                }
            }
        }

        /// The same handle under another Driver is another object.
        pub fn a_bind_leaves_the_object_of_another_driver<S: FixtureStore>() {
            for owner in [DRV2, DRV] {
                let more = json!([{"session_id": ELSEWHERE, "member_id": "bob",
                    "driver_id": owner, "epoch": 1, "binding": agent("agent-bob")}]);
                let mut w = World::<S>::with(&more, &json!(["lifecycle"]));
                w.spawn("other").unwrap();
                w.lease();
                w.commit(&["lead", "alice"], CODEX, &[("archive", "bob")])
                    .unwrap();
                w.bind("create", "other", "agent-bob").unwrap();
                let (_, state, _) = w.intent("archive", "bob");
                let left = if owner == DRV { "cancelled" } else { "pending" };
                assert_eq!(state, left);
            }
        }

        /// One that was leased when the bind came is not leased again: its lease lapses, or
        /// the operator lets it try again.
        pub fn no_archive_is_leased_for_an_object_in_use<S: FixtureStore>() {
            for (to, idempotent) in [
                ("agent-kid", false),
                ("agent-new", false),
                ("agent-kid", true),
                ("agent-new", true),
            ] {
                let mut can = vec!["lifecycle"];
                can.extend(idempotent.then_some("idempotent_lifecycle"));
                let mut w = World::<S>::with(&json!([]), &json!(can));
                w.worker("kid", "agent-kid");
                w.end("kid");
                w.spawn("other").unwrap();
                assert_eq!(w.lease(), ["archive kid", "create other"]);
                w.bind("create", "other", to).unwrap();
                w.attach();
                let (id, state, _) = w.intent("archive", "kid");
                assert_eq!(state, if idempotent { "pending" } else { "uncertain" });
                if !idempotent {
                    let p = json!({"intent_id": id, "action": "retry", "accept_duplicate": true,
                        "operation_id": w.op()});
                    w.gated("intent.resolve", &p).unwrap();
                }
                let leased = w.lease();
                let (_, state, _) = w.intent("archive", "kid");
                if to == "agent-kid" {
                    assert_eq!((leased, &*state), (vec![], "cancelled"));
                } else {
                    assert_eq!(leased, ["archive kid"]);
                }
            }
        }

        /// A native object can be bound in several Swarms (#913). The other Swarm keeps it, and
        /// no bind there changes an intent here.
        pub fn an_object_of_another_swarm_is_in_use<S: FixtureStore>() {
            for there in [Some("agent-alice"), Some("agent-kid"), None] {
                let more: Vec<Value> = there
                    .iter()
                    .map(|to| {
                        json!({"session_id": ELSEWHERE, "member_id": "zoe", "driver_id": DRV,
                            "epoch": 1, "swarm_id": SWARM2, "binding": agent(to)})
                    })
                    .collect();
                let mut w = World::<S>::with(&json!(more), &json!(["lifecycle"]));
                w.commit(&["lead", "bob"], CODEX, &[("archive", "alice")])
                    .unwrap();
                assert_eq!(w.intent("archive", "alice").1, "pending");
                let leased = w.lease();
                if there == Some("agent-alice") {
                    assert_eq!(
                        (leased.len(), &*w.intent("archive", "alice").1),
                        (0, "cancelled")
                    );
                } else {
                    assert_eq!(leased, ["archive alice"]);
                }
            }
        }

        /// The plan archives the session of a member that stays: the session that the `archive`
        /// names is no other user of the object.
        pub fn the_archive_of_the_own_session_goes_out<S: FixtureStore>() {
            let mut w = World::<S>::new();
            w.commit(&ALL, CODEX, &[("archive", "alice")]).unwrap();
            assert!(w.session("alice").is_some());
            assert_eq!(w.lease(), ["archive alice"]);
            let open = w.h.service.store().open_intents(&w.h.swarm).unwrap();
            assert!(open.iter().all(|i| i.state == IntentState::Dispatching));
        }
    }

    both!(
        no_agent_gets_a_used_id,
        a_proposed_id_is_not_used,
        a_member_comes_back,
        an_adopted_member_binds_with_its_create,
        a_leaked_token_ends_an_adopted_member_without_a_session,
        an_adopted_member_keeps_its_launch,
        an_adopted_member_keeps_its_launch_past_retention,
        the_later_of_two_launches_counts,
        a_bind_saves_its_object,
        a_bind_leaves_the_object_of_another_driver,
        no_archive_is_leased_for_an_object_in_use,
        an_object_of_another_swarm_is_in_use,
        the_archive_of_the_own_session_goes_out,
    );
}
