//! What the holder of a stolen driver token set in motion through others (SPEC §12.2 "A
//! leaked token"): its generated members at other drivers, what waits for its work, and
//! what the output tells the human. Driver A's token was stolen, driver B is honest.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Map, Value, json};
    use swarm_kernel_core::asked::AskedBy;
    use swarm_kernel_core::credential::{Leaked, SpawnedMember};
    use swarm_kernel_core::ids::{MemberId, SwarmId};
    use swarm_kernel_core::lineage::LifecycleStore as _;
    use swarm_kernel_core::lineage::{
        IntentKind, IntentState, LifecycleWrite, LineageState, ProposalState,
    };
    use swarm_kernel_core::operator::{Acceptance, SeenSession};
    use swarm_kernel_core::traits::{
        AuthorityStore as _, ControlStore as _, DamageStore as _, NoFaults, PrincipalRef,
        PrincipalStore as _, StoreError, WallMs,
    };
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN: u64 = 60_000;

    macro_rules! both {
        ($($name:ident => $run:ident;)*) => {$(
            mod $name {
                #[test]
                fn sqlite() {
                    super::$run::<super::SqliteStore>();
                }

                #[test]
                fn memory() {
                    super::$run::<super::MemoryStore>();
                }
            }
        )*};
    }

    both! {
        a_member_that_it_asked_for_is_suspended_at_any_driver => suspended;
        no_way_out_frees_the_mail_of_such_a_member => mail;
        what_stands_below_such_a_member_counts_too => below;
        an_old_member_of_another_driver_stays => old;
        work_that_waits_for_its_done_work_ends => waits_for_done;
        the_human_reads_whose_the_placement_is => placement;
        the_open_archives_are_counted => archives;
        a_member_that_lost_its_create_is_named => spawn_again;
        work_that_copied_the_place_of_the_driver_ends => copied;
        mail_of_a_member_without_a_row_goes_by_its_id => pruned;
        a_spawn_and_an_approval_write_who_asked => written;
        a_repeated_request_is_of_both_drivers => repeated;
        a_policy_adds_nobody_and_clears_nothing => committed;
        an_id_that_an_operator_brings_back_is_free_from_then_on => brought_back;
        a_request_of_the_earlier_agent_stays_the_drivers => old_request;
        a_member_that_the_rotation_ended_is_free_after_its_new_create => after_the_advice;
        what_nobody_can_say_of_a_member_nobody_can_say_below_it => unknown;
        whoever_stands_below_a_member_that_the_rotation_ended_ends_too => left_below;
        whoever_gets_its_parent_back_in_time_stays => back_in_time;
        whoever_the_policy_names_stays_with_those_below => adopted_below;
        whoever_the_policy_names_outlives_the_rows_of_its_parent => adopted_without_parent;
        a_parent_that_the_host_names_late_counts => late_parent;
        a_member_that_the_host_moves_keeps_its_drivers_and_gets_more => moved;
        what_a_revoked_driver_set_in_motion_ends_too => after_a_revocation;
        a_rejected_proposal_stays_rejected => rejected;
        only_a_revoked_principal_is_cleaned_up_without_a_token => only_revoked;
        whoever_was_revoked_with_an_operator_is_named => under_an_operator;
        an_acceptance_that_a_second_leak_overtakes_changes_nothing => overtaken;
        a_created_swarm_beside_a_registered_one_goes_by_its_own_lists => created;
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
        ops: u64,
    }

    fn digest(b: &str) -> String {
        format!("sha256:{}", b.repeat(32))
    }

    fn id(v: &Value) -> String {
        v.as_str().expect("text").to_owned()
    }

    impl<S: FixtureStore> World<S> {
        /// lead is at A, bob and carol are at B.
        fn new() -> Self {
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "ext.paseo"]})
            };
            let session = |id: &str, member: &str, driver: &str| {
                json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1,
                    "binding": {"kind": "acme.chat", "handle": format!("h-{member}")}})
            };
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": Self::policy(&[]),
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo"]},
                    "a": driver(DRV_A), "b": driver(DRV_B)},
                "sessions": [session(LEAD, "lead", DRV_A), session(BOB, "bob", DRV_B),
                    session(CAROL, "carol", DRV_B)],
                "grants": []
            }))
            .expect("harness");
            let mut w = Self { h, ops: 0 };
            w.attach("a");
            w.attach("b");
            w
        }

        fn policy(more: &[&str]) -> Value {
            let members: Vec<Value> = ["lead", "bob", "carol", "dave"]
                .iter()
                .chain(more)
                .map(|m| json!({"member_id": m, "role_id": "w", "pool": "codex"}))
                .collect();
            json!({"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"},
                        {"capability": "swarm.spawn"}]}],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 16,
                    "max_depth": 3, "allowed_pools": ["codex"], "out_of_policy": "propose"},
                "members": members,
                "concurrency": {"pools": {"codex": 32}, "expiry_minutes": 30}})
        }

        fn op(&mut self) -> String {
            self.ops = self.ops.saturating_add(1);
            format!("op-{}", self.ops)
        }

        fn caller(&self, who: &str) -> Caller {
            let n = if who == "a" { 1 } else { 2 };
            self.h.caller(who).expect("caller").on(ConnectionId(n))
        }

        fn ask(&mut self, who: &str, m: &str, p: &Value) -> Result<Map<String, Value>, String> {
            let c = self.caller(who);
            let r = self.h.call(&c, m, p);
            r.ok()
                .cloned()
                .ok_or_else(|| String::from_utf8_lossy(&r.raw).into_owned())
        }

        fn done(&mut self, who: &str, m: &str, p: &Value) -> Map<String, Value> {
            match self.ask(who, m, p) {
                Ok(r) => r,
                Err(e) => panic!("{who} {m}: {e}"),
            }
        }

        /// A request that takes the passphrase.
        fn gated(&mut self, m: &str, p: &Value) -> Map<String, Value> {
            self.h.approve("operator", m, p).expect("grant");
            self.done("operator", m, p)
        }

        fn attach(&mut self, who: &str) {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["acme.chat", "paseo"], "operation_id": self.op()});
            self.done(who, "driver.attach", &p);
        }

        fn spawn(&mut self, who: &str, parent: &str, name: &str, with: &str) -> Value {
            self.spawn_at(who, parent, 1, name, with)
        }

        fn spawn_at(
            &mut self,
            who: &str,
            parent: &str,
            epoch: u64,
            name: &str,
            with: &str,
        ) -> Value {
            let operation = self.op();
            let p = Self::asks(parent, epoch, name, with, &operation);
            Value::Object(self.done(who, "member.spawn", &p))
        }

        /// The parameters of a `member.spawn` for `name` below `parent`.
        fn asks(parent: &str, epoch: u64, name: &str, with: &str, operation: &str) -> Value {
            json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": epoch},
                "member_id": name, "binding_kind": "paseo", "pool": with,
                "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{name}"),
                "operation_id": operation})
        }

        /// `asks` spawns `name` below `parent`, and `runs` binds it. The session.
        fn member(&mut self, asks: &str, parent: &str, name: &str, runs: &str) -> String {
            self.spawn(asks, parent, name, "codex");
            self.bind(name, runs)
        }

        /// `runs` binds `name` for its open intent. The session.
        fn bind(&mut self, name: &str, runs: &str) -> String {
            let work = self.work(runs);
            let i = work.iter().find(|i| i["member_id"] == name).expect("work");
            let p = json!({"swarm_id": SWARM, "member_id": name, "intent_id": i["intent_id"],
                "binding": {"kind": "paseo", "handle": format!("h-{name}-{}", self.ops)},
                "operation_id": self.op()});
            id(&self.done(runs, "session.bind", &p)["session"]["session_id"])
        }

        fn work(&mut self, who: &str) -> Vec<Value> {
            let got = self.done(who, "driver.intents", &json!({"swarm_id": SWARM}));
            got["intents"].as_array().expect("intents").clone()
        }

        fn send(&mut self, who: &str, from: &str, to: &str, body: &str) -> String {
            let p = json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1}, "to": to,
                "thread_id": "t", "summary": "s", "body": body, "idempotency_key": self.op()});
            id(&self.done(who, "message.send", &p)["delivery_id"])
        }

        /// The texts that both drivers get now; each one is handed over.
        fn drain(&mut self) -> Vec<String> {
            let mut out = Vec::new();
            for who in ["a", "b", "a", "b"] {
                let got = self.done(who, "driver.lease", &json!({"max": 16}));
                for l in got["leases"].as_array().expect("leases") {
                    out.push(id(&l["message"]["body"]));
                    let p = json!({"delivery_id": l["delivery_id"],
                        "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}});
                    self.done(who, "driver.report", &p);
                }
            }
            out
        }

        fn state(&self, delivery: &str) -> (&'static str, bool) {
            let found = self
                .h
                .service
                .store()
                .delivery(&delivery.parse().expect("id"));
            let d = found.expect("read").expect("row");
            (d.status.state.as_str(), d.withdrawn)
        }

        fn rotate(&mut self) -> Leaked {
            let done = self.rotate_only();
            self.attach("a");
            done
        }

        /// Without the next attach, which a damaged Swarm refuses.
        fn rotate_only(&mut self) -> Leaked {
            let who = self.h.principal_ref("a").expect("principal");
            let forms = swarm_kernel_testkit::fakes::forms();
            let store = self.h.service.store_mut();
            let done = store.rotate_leaked(&who, [9; 32], WallMs(NOW + 1), &forms);
            done.expect("rotate").expect("stored")
        }

        fn revoke(&mut self, who: &PrincipalRef) {
            let done = self.h.service.revoke_principal(who);
            done.expect("revoke");
        }

        /// The second half of `principal revoke --leaked`.
        fn end_leaked(&mut self, who: &PrincipalRef) -> Option<Leaked> {
            let forms = swarm_kernel_testkit::fakes::forms();
            let store = self.h.service.store_mut();
            let done = store.end_leaked(who, WallMs(NOW + 1), &forms);
            done.expect("end")
        }

        fn seen(&self, member: &str) -> Option<SeenSession> {
            let store = self.h.service.store();
            let s = store
                .current_session(&swarm(), &name(member))
                .expect("read")?;
            Some(SeenSession {
                member: name(member),
                session: s.session_id,
                epoch: s.epoch,
                suspended: s.suspended?,
            })
        }

        fn accept(&mut self, member: &str) {
            let seen = [self.seen(member).expect("suspended")];
            let store = self.h.service.store_mut();
            let op = OP.parse().expect("operator");
            let done = swarm_kernel_testkit::harness::accept_sessions(
                store,
                &op,
                1,
                &swarm(),
                &seen,
                WallMs(NOW + 2),
            );
            assert!(matches!(done, Ok(Acceptance::Done { .. })), "{done:?}");
        }

        fn lineage(&self, member: &str) -> LineageState {
            let store = self.h.service.store();
            let row = store.latest_lineage(&swarm(), &name(member)).expect("read");
            row.expect("row").state
        }

        fn intent(&self, id: &str) -> IntentState {
            let found = self.h.service.store().intent(&id.parse().expect("id"));
            found.expect("read").expect("row").state
        }

        /// The drivers that the ID of `member` names, and whether an operator brought it back.
        fn asked(&self, member: &str) -> (Option<Vec<String>>, bool) {
            let store = self.h.service.store();
            let used = store.used_row(&swarm(), &name(member)).expect("read");
            let used = used.expect("row");
            (listed(&used.asked_by), used.restored.is_some())
        }

        /// The drivers that the pending answer `spawned` names now, and its state.
        fn proposal(&self, spawned: &Value) -> (Option<Vec<String>>, &'static str) {
            let of = id(&spawned["proposal"]["proposal_id"]);
            let store = self.h.service.store();
            let p = store.proposal(&of.parse().expect("id")).expect("read");
            let p = p.expect("row");
            (listed(&p.asked_by), p.state.as_str())
        }

        fn approve(&mut self, spawned: &Value) {
            let p = json!({"swarm_id": SWARM, "proposal_id": spawned["proposal"]["proposal_id"],
                "proposal_digest": spawned["proposal"]["proposal_digest"],
                "operation_id": self.op()});
            self.gated("member.approve", &p);
        }

        fn end(&mut self, who: &str, session: &str, epoch: u64) {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": epoch},
                "reason": "lost", "operation_id": self.op()});
            self.done(who, "session.end", &p);
        }

        /// The operator removes `member` and what is below it, and B archives them.
        fn remove(&mut self, member: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": member,
                "operation_id": self.op()});
            self.done("operator", "member.terminate", &p);
            for i in self.work("b") {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "done"}});
                self.done("b", "driver.intent_report", &p);
            }
        }

        /// The plan entry that a member with a session needs when the policy names it no more.
        fn archive(&self, member: &str) -> Value {
            let at = self.now(member);
            json!([{"action": "archive", "member_id": member, "replay_key": format!("old-{member}"),
                "expected_session": {"session_id": at["session_id"], "epoch": at["epoch"]}}])
        }

        fn commit(&mut self, more: &[&str], plan: &Value) {
            self.commit_policy(&Self::policy(more), Some(plan));
        }

        fn commit_policy(&mut self, policy: &Value, plan: Option<&Value>) {
            let now = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            let mut p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy,
                "operation_id": self.op()});
            if let Some(plan) = plan {
                p["plan"] = plan.clone();
            }
            self.gated("policy.commit", &p);
        }

        /// The Swarm goes to the native host and comes back with `up` below lead, `down` below
        /// it and `sub` below that. Only `up` has no session. A asked for `up`, and B for
        /// `sub`. Both count as A's, because `down` stands below `up`. Otherwise an operator had
        /// given `down` a new agent before the host moved it there.
        fn imported(counts: bool) -> Self {
            let mut w = Self::new();
            let up = w.member("a", LEAD, "up", "b");
            if counts {
                let down = w.member("b", &up, "down", "b");
                w.member("b", &down, "sub", "b");
            } else {
                let down = w.member("b", BOB, "down", "b");
                w.commit(&["down"], &json!([]));
                w.end("b", &down, 1);
                w.commit(&["down"], &create("down"));
                let down = w.bind("down", "b");
                w.spawn_at("b", &down, 2, "sub", "codex");
                w.bind("sub", "b");
            }
            w.hand_back();
            w.host_commits(&[
                ("up", Some("lead")),
                ("down", Some("up")),
                ("sub", Some("down")),
            ]);
            w.switch_back(&["down", "sub", "up"], &["down", "sub"]);
            w
        }

        fn hand_back(&mut self) {
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "to": "native",
                "native_mode": "off", "drain_timeout_ms": DRAIN, "host": host()});
            self.switch(p, &json!({}));
        }

        /// The policy of the native host, with these members and their parents.
        fn host_commits(&mut self, more: &[(&str, Option<&str>)]) {
            let mut with = Self::policy(&[]);
            for (name, parent) in more {
                let mut m = json!({"member_id": name, "role_id": "w", "pool": "codex"});
                if let Some(parent) = parent {
                    m["parent_member_id"] = json!(parent);
                }
                with["members"].as_array_mut().expect("members").push(m);
            }
            self.commit_policy(&with, None);
        }

        /// The Swarm comes back with the generated members `import`. B runs `bound` of them.
        fn switch_back(&mut self, import: &[&str], bound: &[&str]) {
            let after: PolicyWire = serde_json::from_value(Self::policy(&[])).expect("policy");
            let none: [(&str, _); 0] = [];
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "to": "kernel",
                "drain_timeout_ms": DRAIN, "host": host(),
                "manifest_digest": manifest_digest(none).expect("digest").as_str(),
                "manifest_count": 0, "import": import,
                "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
                "parentless_generated": [], "confirmed_differences": [],
                "resulting_policy_digest": after.digest().expect("digest").as_str(),
                "drivers": [DRV_A, DRV_B], "last_native_seq": 0});
            let theirs = bound.iter().map(|m| (*m, DRV_B));
            let bindings: Vec<Value> = [("lead", DRV_A), ("bob", DRV_B)]
                .into_iter()
                .chain(theirs)
                .map(|(m, d)| {
                    json!({"member_id": m, "driver_id": d,
                        "binding": {"kind": "paseo", "handle": format!("back-{m}")}})
                })
                .collect();
            self.switch(p, &json!({"bindings": bindings}));
            // The connections are still there, but their attachments ended with the switch.
            assert!(!self.lead_attached());
            for who in ["a", "b"] {
                self.attach(who);
            }
            assert!(self.lead_attached());
        }

        fn lead_attached(&mut self) -> bool {
            let status = self.done("operator", "swarm.status", &json!({"swarm_id": SWARM}));
            let members = status["members"].as_array().expect("members");
            let lead = members.iter().find(|m| m["member_id"] == "lead");
            lead.expect("lead")["owner_attached"] == true
        }

        fn switch(&mut self, mut begin: Value, commit: &Value) {
            let ask = json!({"swarm_id": SWARM});
            let mode = self.done("operator", "paseo.swarm.mode.get", &ask);
            let record = &mode["record"];
            for (name, value) in [
                ("mode_revision", &record["mode_revision"]),
                ("policy_revision", &mode["policy_revision"]),
                ("lineage_revision", &mode["lineage_revision"]),
                ("placement_revision", &record["placement_revision"]),
                ("driver_epoch", &record["driver_epoch"]),
            ] {
                if begin["to"] == "kernel" || matches!(name, "mode_revision" | "policy_revision") {
                    begin[format!("expected_{name}")] = value.clone();
                }
            }
            let begun = self.gated("paseo.swarm.mode.begin", &begin);
            self.h.clock.advance(DRAIN + 1);
            self.h.tick().expect("tick");
            let mut p = commit.clone();
            p["operation_id"] = json!(self.op());
            p["transition_id"] = begun["transition_id"].clone();
            let done = self.done("operator", "paseo.swarm.mode.commit", &p);
            if begin["to"] == "native" {
                let last = self.done("operator", "paseo.swarm.mode.get", &ask);
                let p = json!({"swarm_id": SWARM, "consumer_operation_id": self.op(),
                    "handback_id": last["last_handback"]["handback_id"],
                    "handback_digest": done["handback_digest"]});
                self.done("operator", "paseo.swarm.handback.consume", &p);
            }
        }

        /// The current session of `member`, as a request names it.
        fn now(&self, member: &str) -> Value {
            let store = self.h.service.store();
            let s = store
                .current_session(&swarm(), &name(member))
                .expect("read");
            let s = s.expect("session");
            json!({"session_id": s.session_id.to_string(), "epoch": s.epoch.get()})
        }

        /// Whether `member` can do anything: send, spawn, get mail or a credential.
        fn acts(&mut self, member: &str) -> [bool; 4] {
            let at = self.now(member);
            let send = |from: &Value, to: &str, key: String| {
                json!({"swarm_id": SWARM, "from": from, "to": to, "thread_id": "t",
                    "summary": "s", "body": format!("to {to}"), "idempotency_key": key})
            };
            let p = send(&at, "bob", self.op());
            let sends = self.ask("b", "message.send", &p).is_ok();
            let p = json!({"swarm_id": SWARM, "parent": at, "member_id": format!("n{}", self.ops),
                "binding_kind": "paseo", "pool": "codex", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": self.op(), "operation_id": self.op()});
            let spawns = self.ask("b", "member.spawn", &p).is_ok();
            let bob = self.now("bob");
            let p = send(&bob, member, self.op());
            // It may be no recipient any more.
            let _ = self.ask("b", "message.send", &p);
            let gets = self.drain().contains(&format!("to {member}"));
            let p = json!({"swarm_id": SWARM, "session": at});
            let reads = self.ask("b", "session.credential.issue", &p).is_ok();
            [sends, spawns, gets, reads]
        }

        fn restarted(mut self) -> Self {
            self.h = self.h.restart().expect("restart");
            for who in ["a", "b"] {
                self.attach(who);
            }
            self
        }

        /// The policy with a `workspace` that `create`s of dave wait for.
        fn restore(&mut self) -> (String, String) {
            let ws = "int_7123456789ABCDEFGHJKMNPQRS";
            let create = "int_6123456789ABCDEFGHJKMNPQRS";
            self.h
                .seed_intents(&json!({"intents": [
                    {"intent_id": ws, "kind": "workspace", "origin": "restore",
                     "replay_key": "ws", "project_ref": "project-1", "binding_kind": "paseo"},
                    {"intent_id": create, "kind": "create", "member_id": "dave",
                     "origin": "restore", "replay_key": "rk", "binding_kind": "paseo",
                     "depends_on": [ws], "launch_digest": digest("bb"),
                     "prompt_digest": digest("cc")}]}))
                .expect("seed");
            (ws.to_owned(), create.to_owned())
        }

        /// `who` carries out the `workspace` and says where.
        fn place(&mut self, who: &str, ws: &str) {
            let work = self.work(who);
            let i = work.iter().find(|i| i["intent_id"] == ws).expect("work");
            let p = json!({"intent_id": ws, "lease_epoch": i["lease_epoch"],
                "outcome": {"kind": "done", "placement": {"project_ref": "project-1",
                    "workspace_ref": format!("of-{who}")}}});
            self.done(who, "driver.intent_report", &p);
        }
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "worker-1",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    fn swarm() -> SwarmId {
        SWARM.parse().expect("swarm")
    }

    fn name(member: &str) -> MemberId {
        member.parse().expect("member")
    }

    fn listed(by: &AskedBy) -> Option<Vec<String>> {
        let by = by.as_ref()?;
        Some(by.iter().map(ToString::to_string).collect())
    }

    fn by(drivers: &[&str]) -> Option<Vec<String>> {
        Some(drivers.iter().map(|d| (*d).to_owned()).collect())
    }

    /// An operator starts a new agent for `member`.
    fn create(member: &str) -> Value {
        json!([{"action": "create", "binding_kind": "paseo", "member_id": member, "replay_key": format!("new-{member}"),
            "launch_digest": digest("bb"), "prompt_digest": digest("cc")}])
    }

    fn live(member: &str, adopted: bool) -> SpawnedMember {
        SpawnedMember {
            swarm: Some(swarm()),
            member: Some(name(member)),
            state: Some(LineageState::Active),
            adopted: Some(adopted),
        }
    }

    /// kid runs at B. Its session and credentials are taken like those of the driver itself,
    /// also when the policy has adopted it; nothing of B's own members is.
    fn suspended<S: FixtureStore>() {
        for adopted in [false, true] {
            let mut w = World::<S>::new();
            let kid = w.member("a", LEAD, "kid", "b");
            let own = w.member("b", BOB, "own", "b");
            for session in [&kid, &own] {
                let p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
                w.done("b", "session.credential.issue", &p);
            }
            if adopted {
                w.commit(&["kid"], &json!([]));
            }
            let done = w.rotate();
            assert_eq!(done.spawned, [live("kid", adopted)]);
            assert_eq!(done.spawned_adopted, u64::from(adopted));
            assert_eq!((done.total.sessions_suspended, done.for_sessions), (2, 1));
            assert!(w.seen("kid").is_some() && w.seen("lead").is_some());
            assert!(w.seen("own").is_none() && w.seen("bob").is_none());
            // `swarm.status` says it, and only of these.
            let status = w.done("operator", "swarm.status", &json!({"swarm_id": SWARM}));
            let members = status["members"].as_array().expect("members");
            let suspended = members.iter().filter(|m| m["suspended"] == true);
            let suspended: Vec<_> = suspended.map(|m| m["member_id"].clone()).collect();
            assert_eq!(suspended, ["kid", "lead"]);
            // lead back in force frees nothing of it.
            w.accept("lead");
            let p = |from: &str| {
                json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1},
                    "to": "carol", "thread_id": "t", "summary": "s", "body": "x",
                    "idempotency_key": from})
            };
            assert!(w.ask("b", "message.send", &p(&kid)).is_err());
            assert!(w.ask("b", "message.send", &p(&own)).is_ok());
            // A human who knows it lets it act again.
            w.accept("kid");
            assert!(w.ask("b", "message.send", &p(&kid)).is_ok());
        }
    }

    /// What kid sent is over at the rotation, whatever the human does next.
    fn mail<S: FixtureStore>() {
        for way in ["accept", "reset", "end", "terminate"] {
            let mut w = World::<S>::new();
            let kid = w.member("a", LEAD, "kid", "b");
            let own = w.member("b", BOB, "own", "b");
            let read = w.send("b", &kid, "bob", "read");
            assert_eq!(w.drain(), ["read"]);
            let waiting = w.send("b", &kid, "bob", "waiting");
            w.send("b", &own, "bob", "honest");
            let done = w.rotate();
            assert_eq!(done.total.messages_ended, 1, "{way}");
            assert_eq!(done.total.messages_withdrawn, 1, "{way}");
            let kids = [(Some(swarm()), Some(name("kid")))];
            assert_eq!(
                (done.mail_of.as_slice(), done.mail_of_count),
                (&kids[..], 1)
            );
            assert_eq!(w.state(&waiting), ("expired", false), "{way}");
            assert_eq!(w.state(&read), ("handed_off", true), "{way}");
            w.accept("lead");
            let at = json!({"session_id": kid, "epoch": 1});
            match way {
                "accept" => w.accept("kid"),
                "reset" => {
                    let p = json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": at,
                        "replay_key": "again", "operation_id": "reset"});
                    w.done("operator", "member.reset", &p);
                    let work = w.work("b");
                    let p = json!({"swarm_id": SWARM, "member_id": "kid",
                        "intent_id": work[0]["intent_id"],
                        "binding": {"kind": "paseo", "handle": "new"}, "operation_id": "bind"});
                    w.done("b", "session.bind", &p);
                }
                "end" => {
                    let p = json!({"swarm_id": SWARM, "session": at, "reason": "lost",
                        "operation_id": "end"});
                    w.done("b", "session.end", &p);
                }
                _ => {
                    let p = json!({"swarm_id": SWARM, "scope": "remove",
                        "target_member_id": "kid", "operation_id": "end"});
                    w.done("operator", "member.terminate", &p);
                }
            }
            assert_eq!(w.drain(), ["honest"], "{way}");
            assert_eq!(w.state(&waiting), ("expired", false), "{way}");
        }
    }

    /// `member.spawn` is a driver's method, so the ledger names B for what kid asked for.
    fn below<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        let grandkid = w.member("b", &kid, "grandkid", "b");
        w.spawn("b", &grandkid, "soon", "codex");
        let asked = w.spawn("b", &kid, "asked", "other");
        let own = w.member("b", BOB, "own", "b");
        w.spawn("b", &own, "later", "codex");
        let honest = w.spawn("b", &own, "honest", "other");
        let sent = w.send("b", &grandkid, "bob", "from below");
        let done = w.rotate();
        assert_eq!(done.spawned, [live("grandkid", false), live("kid", false)]);
        assert_eq!(done.total.sessions_suspended, 3);
        assert_eq!(done.total.members_terminated, 1);
        assert_eq!(done.total.proposals_rejected, 1);
        assert!(w.seen("grandkid").is_some() && w.seen("own").is_none());
        assert_eq!(w.lineage("soon"), LineageState::Terminated);
        assert_eq!(w.lineage("later"), LineageState::Admitted);
        assert_eq!(w.state(&sent).0, "expired");
        for (spawned, want) in [(asked, "rejected"), (honest, "pending")] {
            let id = id(&spawned["proposal"]["proposal_id"]);
            let store = w.h.service.store();
            let p = store.proposal(&id.parse().expect("id")).expect("read");
            assert_eq!(p.expect("row").state.as_str(), want);
        }
    }

    /// The command rejects a proposal while a request decides about it, or while another driver
    /// asks for the same. What they write then changes only a proposal that is still pending.
    fn rejected<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let asked = w.spawn("a", LEAD, "asked", "other");
        let id = id(&asked["proposal"]["proposal_id"]).parse().expect("id");
        let revision = |w: &World<S>| {
            let row = w.h.service.store().authority(&swarm()).expect("read");
            row.expect("row").lineage_revision
        };
        let read = |w: &World<S>| {
            let row = w.h.service.store().proposal(&id).expect("read");
            row.expect("row")
        };
        let (before, mut p) = (revision(&w), read(&w));
        assert_eq!(p.state, ProposalState::Pending);
        let done = w.rotate();
        assert_eq!(done.total.proposals_rejected, 1);
        assert_eq!(done.total.members_terminated, 0);
        assert_eq!(revision(&w), before);
        for state in [ProposalState::Approved, ProposalState::Pending] {
            p.state = state;
            let mut late = LifecycleWrite::new(swarm(), WallMs(NOW + 2), revision(&w));
            late.proposals.push(p.clone());
            let store = w.h.service.store_mut();
            assert_eq!(store.commit_lifecycle(late), Err(StoreError::Conflict));
            assert_eq!(read(&w).state, ProposalState::Rejected);
        }
    }

    /// The state of the proposal, whether `asked` is a member, and how many operations are stored.
    fn found(db: &Connection) -> (String, bool, i64) {
        let sql = "SELECT (SELECT state FROM proposals ORDER BY rowid LIMIT 1),
            EXISTS (SELECT 1 FROM lineage WHERE member_id = 'asked'),
            (SELECT count(*) FROM operations)";
        let read = db.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)));
        read.expect("read")
    }

    /// `ok` or the code, and the reason.
    fn said(done: &Result<Map<String, Value>, String>) -> (String, Option<String>) {
        let Err(raw) = done else {
            return ("ok".to_owned(), None);
        };
        let e: Value = serde_json::from_str(raw).expect("JSON");
        let reason = e["error"]["data"]["reason"].as_str().map(str::to_owned);
        (id(&e["error"]["code"]), reason)
    }

    /// Who sends it, the method and its parameters.
    type Request = (&'static str, String, Value);

    /// Driver A asked for `asked` below `lead`, which is at driver B now. The three requests
    /// about it.
    fn asked_for() -> (World<SqliteStore>, Connection, [Request; 3]) {
        let mut w = World::<SqliteStore>::new();
        let asked = w.spawn("a", LEAD, "asked", "other");
        let dir = w.h.service.store().dir().expect("dir");
        let db = Connection::open(dir.join("ledger.sqlite3")).expect("open");
        let sql = "UPDATE sessions SET driver = ?1 WHERE member = 'lead'";
        assert_eq!(db.execute(sql, [DRV_B]).expect("moved"), 1);
        let p = &asked["proposal"];
        let decision = json!({"swarm_id": SWARM, "proposal_id": p["proposal_id"],
            "operation_id": "decision"});
        let mut approval = decision.clone();
        approval["proposal_digest"] = p["proposal_digest"].clone();
        let repeat = World::<SqliteStore>::asks(LEAD, 1, "asked", "other", "repeat");
        let requests = [
            ("operator", "member.approve".to_owned(), approval),
            ("operator", "member.reject".to_owned(), decision),
            ("b", "member.spawn".to_owned(), repeat),
        ];
        (w, db, requests)
    }

    /// The command rejects the proposal between the checks of a request and its write. The caller
    /// gets the answer for the ledger as it is then (SPEC §14.13): a decision comes too late, and
    /// a repeated request makes a proposal of its own.
    #[test]
    fn a_request_that_a_rotation_overtakes_gets_the_answer_after_it() {
        for i in 0..3 {
            let (mut w, db, requests) = asked_for();
            let (who, method, p) = &requests[i];
            if *who == "operator" {
                w.h.approve(who, method, p).expect("grant");
            }
            let dir = w.h.service.store().dir().expect("dir").to_owned();
            let a = w.h.principal_ref("a").expect("principal");
            w.h.faults.hook(points::LIFECYCLE, move || {
                let other = SqliteStore::open_beside_damage(&dir, Arc::new(NoFaults), false);
                let forms = swarm_kernel_testkit::fakes::forms();
                let done = other
                    .expect("open")
                    .rotate_leaked(&a, [9; 32], WallMs(NOW + 1), &forms);
                let done = done.expect("rotate").expect("stored");
                assert_eq!(done.total.proposals_rejected, 1);
            });
            let done = w.ask(who, method, p);
            assert!(!w.h.faults.hooked(), "{method}: the command did not run");
            let (state, member, _) = found(&db);
            assert_eq!((state.as_str(), member), ("rejected", false), "{method}");
            if *who == "operator" {
                let late = ("conflict".to_owned(), Some("proposal_closed".to_owned()));
                assert_eq!(said(&done), late, "{method}");
                continue;
            }
            let fresh = &done.expect("asked again")["proposal"]["proposal_id"];
            assert_ne!(*fresh, requests[0].2["proposal_id"]);
            let row =
                w.h.service
                    .store()
                    .proposal(&id(fresh).parse().expect("id"));
            let row = row.expect("read").expect("row");
            assert_eq!(row.state, ProposalState::Pending);
            assert_eq!(listed(&row.asked_by), Some(vec![DRV_B.to_owned()]));
        }
    }

    /// Something else changes the Swarm once, and the request does what it asks for; twice, and
    /// the caller has to try again. A caller that is out before the second write gets nothing.
    #[test]
    fn a_request_about_a_proposal_runs_twice_at_most() {
        const NEXT: &str = "UPDATE swarm_authority SET lineage_revision = lineage_revision + 1";
        const OUT: &str = "UPDATE principals SET epoch = epoch + 1";
        let states = ["approved", "rejected", "pending"];
        for (i, state) in states.into_iter().enumerate() {
            for (second, answer) in [
                (None, "ok"),
                (Some(NEXT), "busy"),
                (Some(OUT), "unauthenticated"),
            ] {
                let (mut w, db, requests) = asked_for();
                let (who, method, p) = &requests[i];
                if *who == "operator" {
                    w.h.approve(who, method, p).expect("grant");
                }
                let before = found(&db);
                let mut c = w.caller(who);
                let row = w.h.service.store().principal(&c.principal).expect("read");
                c.credential_epoch = Some(row.expect("row").epoch);
                let file =
                    w.h.service
                        .store()
                        .dir()
                        .expect("dir")
                        .join("ledger.sqlite3");
                let faults = w.h.faults.clone();
                w.h.faults.hook(points::LIFECYCLE, move || {
                    let db = Connection::open(file).expect("open");
                    assert_eq!(db.execute(NEXT, []).expect("next"), 1);
                    if let Some(sql) = second {
                        faults.hook(points::LIFECYCLE, move || {
                            assert!(db.execute(sql, []).expect("second") > 0);
                        });
                    }
                });
                let hits = w.h.faults.hits(points::LIFECYCLE);
                let r = w.h.call(&c, method, p);
                assert_eq!(r.code().unwrap_or("ok"), answer, "{method}: {r:?}");
                let runs = w.h.faults.hits(points::LIFECYCLE).saturating_sub(hits);
                assert_eq!(runs, 2, "{method} {answer}");
                let after = found(&db);
                if second.is_some() {
                    assert_eq!(after, before, "{method} {answer}");
                } else {
                    let stored = before.2.saturating_add(1);
                    assert_eq!(after, (state.to_owned(), i == 0, stored), "{method}");
                }
            }
        }
    }

    /// The human approves a commit that adopts a live member of a Swarm which is with the native
    /// host. A leaked token ends that member before the write: the commit would bring it back.
    #[test]
    fn a_rotation_beside_the_commit_of_a_native_swarm_ends_the_approval() {
        for at in [points::GRANT_CONSUME, points::LIFECYCLE] {
            let mut w = World::<SqliteStore>::new();
            w.spawn("a", LEAD, "kid", "codex");
            w.hand_back();
            let get = json!({"swarm_id": SWARM});
            let now = w.done("operator", "policy.get", &get);
            let mut with = World::<SqliteStore>::policy(&[]);
            let kid = json!({"member_id": "kid", "role_id": "w", "pool": "codex",
                "parent_member_id": "lead"});
            with["members"].as_array_mut().expect("members").push(kid);
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": with, "operation_id": w.op()});
            w.h.approve("operator", "policy.commit", &p).expect("grant");
            assert_eq!(w.lineage("kid"), LineageState::Admitted);
            let dir = w.h.service.store().dir().expect("dir").to_owned();
            let a = w.h.principal_ref("a").expect("principal");
            w.h.faults.hook(at, move || {
                let other =
                    SqliteStore::open_beside_damage(&dir, std::sync::Arc::new(NoFaults), false);
                let forms = swarm_kernel_testkit::fakes::forms();
                let done = other
                    .expect("open")
                    .rotate_leaked(&a, [9; 32], WallMs(NOW + 1), &forms);
                let done = done.expect("rotate").expect("stored");
                assert_eq!(done.total.members_terminated, 1);
            });
            let r = w.ask("operator", "policy.commit", &p);
            let refused = r.expect_err("the approval is over");
            assert!(refused.contains("\"approval_required\""), "{at}: {refused}");
            assert!(!w.h.faults.hooked(), "{at}");
            assert_eq!(w.lineage("kid"), LineageState::Terminated, "{at}");
            let after = w.done("operator", "policy.get", &get);
            assert_eq!(after["revision"], now["revision"], "{at}");
        }
    }

    const BELOW: [&str; 2] = ["down", "sub"];

    /// The rotation ends `up`, which has no session, and names `down` and `sub`, also when they
    /// are not the driver's. From then on they do nothing; the next pass of the kernel, or its
    /// next start, ends exactly those that the output named. The Swarm goes on.
    fn left_below<S: FixtureStore>() {
        for (counts, restart) in [(true, false), (true, true), (false, false), (false, true)] {
            let mut w = World::<S>::imported(counts);
            assert_eq!(w.lineage("up"), LineageState::Admitted);
            assert_eq!(
                w.acts("down"),
                [false, false, true, true],
                "up is not active"
            );
            let done = w.rotate();
            assert_eq!(done.ends_with_parent, BELOW.map(|m| (swarm(), name(m))));
            assert_eq!(done.spawned_count, if counts { 2 } else { 0 });
            assert_eq!(w.lineage("up"), LineageState::Terminated);
            for m in BELOW {
                assert!(w.seen(m).is_some(), "{m} is suspended");
                assert_eq!(w.acts(m), [false; 4], "{m}");
                assert_eq!(w.lineage(m), LineageState::Active);
            }
            if restart {
                w = w.restarted();
            } else {
                w.h.tick().expect("tick");
            }
            for m in BELOW {
                assert_eq!(w.lineage(m), LineageState::Terminated, "{m}");
            }
            assert_eq!(w.rotate().ends_with_parent, []);
            // The agents are closed, and the members of others go on.
            let work = w.work("b");
            let closed: Vec<_> = work.iter().filter(|i| i["kind"] == "archive").collect();
            assert_eq!(closed.len(), 2, "{work:?}");
            for _ in 0..40 {
                w.h.clock.advance(86_400_000);
                w.h.tick().expect("tick");
            }
            w = w.restarted();
            assert!(w.acts("bob")[1]);
        }
    }

    /// The rotation runs beside a kernel with many Swarms, in which nothing is under way, or on
    /// its own connection. The next pass of the kernel ends those below, also when it is not the turn of their Swarm.
    #[test]
    fn a_rotation_beside_the_kernel_reaches_below_in_the_next_pass() {
        for (counts, beside) in [(true, true), (false, true), (true, false)] {
            let mut w = World::<SqliteStore>::imported(counts);
            for i in 0..12 {
                let id: SwarmId = format!("swarm_00{i:024}").parse().expect("id");
                let store = w.h.service.store_mut();
                let mut s = store.swarm(&swarm()).expect("read").expect("row");
                let mut r = store.authority(&swarm()).expect("read").expect("row");
                (s.swarm_id, r.swarm) = (id, id);
                s.locator = format!("other-{i}");
                FixtureStore::seed_swarm(store, s).expect("swarm");
                FixtureStore::seed_authority(store, r).expect("authority");
            }
            let dir = w.h.service.store().dir().expect("dir").to_owned();
            let who = w.h.principal_ref("a").expect("principal");
            let mut other = SqliteStore::open(&dir, Arc::new(NoFaults)).expect("open");
            for _ in 0..3 {
                w.h.tick().expect("tick");
            }
            let forms = swarm_kernel_testkit::fakes::forms();
            let store = match beside {
                true => &mut other,
                false => w.h.service.store_mut(),
            };
            let done = store.rotate_leaked(&who, [9; 32], WallMs(NOW + 1), &forms);
            let done = done.expect("rotate").expect("stored");
            assert_eq!(done.ends_with_parent, BELOW.map(|m| (swarm(), name(m))));
            let left = w.h.service.store().swarms_with_work().expect("read");
            assert!(left.is_empty(), "nothing is under way: {left:?}");
            for m in BELOW {
                assert_eq!(w.lineage(m), LineageState::Active, "{m}");
            }
            w.h.tick().expect("tick");
            for m in BELOW {
                assert_eq!(w.lineage(m), LineageState::Terminated, "{m}");
            }
        }
    }

    /// An operator gives `up` a new agent before the kernel ends `down`. `down` stays, waits for
    /// a human, and goes on after the human accepted it.
    fn back_in_time<S: FixtureStore>() {
        for counts in [true, false] {
            let mut w = World::<S>::imported(counts);
            w.rotate();
            w.commit(&["up"], &create("up"));
            w.h.tick().expect("tick");
            w = w.restarted();
            for m in BELOW {
                assert_eq!(w.lineage(m), LineageState::Active);
                assert!(w.seen(m).is_some(), "{m} is suspended");
            }
            w.bind("up", "b");
            assert_eq!(w.acts("down"), [false; 4]);
            w.accept("down");
            assert_eq!(w.acts("down"), [true; 4]);
            w = w.restarted();
            assert_eq!(w.lineage("down"), LineageState::Active);
            assert_eq!(w.acts("down"), [true; 4]);
            assert_eq!(w.rotate().ends_with_parent, []);
        }
    }

    /// The policy has adopted `down`, so it is no generated member, and `sub` stands below a
    /// member of the policy.
    fn adopted_below<S: FixtureStore>() {
        for counts in [true, false] {
            let mut w = World::<S>::imported(counts);
            w.commit(&["down"], &json!([]));
            let done = w.rotate();
            assert_eq!(done.ends_with_parent, []);
            assert_eq!(w.lineage("up"), LineageState::Terminated);
            for m in BELOW {
                assert_eq!(w.seen(m).is_some(), counts, "{m}");
            }
            w.h.tick().expect("tick");
            w = w.restarted();
            for m in BELOW {
                assert_eq!(w.lineage(m), LineageState::Active, "{m}");
            }
        }
    }

    /// The policy names `sub` below kid, and `low` stands below it. Retention has deleted what
    /// was known of kid when kid leaves the policy too. That ends neither of them. They end when
    /// the policy names `sub` no more.
    fn adopted_without_parent<S: FixtureStore>() {
        for restarts in [false, true] {
            let mut w = World::<S>::new();
            let days = |w: &mut World<S>| {
                for _ in 0..2 {
                    w.h.clock.advance(40 * 86_400_000);
                    w.h.tick().expect("tick");
                }
            };
            w.member("a", LEAD, "kid", "b");
            w.member("a", LEAD, "gone", "b");
            w.remove("gone");
            w.remove("kid");
            days(&mut w);
            w.commit(&["kid"], &create("kid"));
            let kid = w.bind("kid", "b");
            let epoch = w.now("kid")["epoch"].as_u64().expect("epoch");
            w.spawn_at("b", &kid, epoch, "sub", "codex");
            let sub = w.bind("sub", "b");
            w.commit(&["kid", "sub"], &json!([]));
            w.spawn("b", &sub, "low", "codex");
            w.bind("low", "b");
            let plan = w.archive("kid");
            w.commit(&["sub"], &plan);
            days(&mut w);
            if restarts {
                w = w.restarted();
            }
            // A commit that gives a used ID again looks at the same rows as a start.
            w.commit(&["sub", "gone"], &create("gone"));
            assert!(w.h.service.is_served(&swarm()), "{restarts}");
            w.commit(&["sub"], &json!([]));
            for m in ["sub", "low"] {
                assert_eq!(w.lineage(m), LineageState::Active, "{m} {restarts}");
            }
            let plan = w.archive("sub");
            w.commit(&[], &plan);
            w.h.tick().expect("tick");
            if restarts {
                w = w.restarted();
            }
            assert!(w.h.service.is_served(&swarm()), "{restarts}");
            for m in ["sub", "low"] {
                assert_eq!(w.lineage(m), LineageState::Terminated, "{m} {restarts}");
            }
        }
    }

    /// The host names `sub` first without its parent, or below another one, and `low` below it.
    fn late_parent<S: FixtureStore>() {
        for first in [&[][..], &[None], &[Some("bob")], &[Some("bob"), None]] {
            let mut w = World::<S>::new();
            w.member("a", LEAD, "kid", "b");
            w.hand_back();
            let kid = ("kid", Some("lead"));
            for parent in first {
                w.host_commits(&[kid, ("sub", *parent), ("low", Some("sub"))]);
                assert_eq!(w.asked("sub"), (by(&[]), false));
            }
            w.host_commits(&[kid, ("sub", Some("kid")), ("low", Some("sub"))]);
            // A later policy takes nothing back.
            w.host_commits(&[kid, ("sub", Some("bob")), ("low", None)]);
            w.host_commits(&[kid, ("sub", Some("kid")), ("low", Some("sub"))]);
            w.switch_back(&["kid", "sub", "low"], &["kid", "sub", "low"]);
            for m in ["kid", "sub", "low"] {
                assert_eq!(w.asked(m), (by(&[DRV_A]), false), "{m}");
            }
            let at = id(&w.now("sub")["session_id"]);
            let mail = w.send("b", &at, "carol", "1");
            let done = w.rotate();
            assert_eq!(done.spawned_count, 3);
            for m in ["kid", "sub", "low"] {
                assert!(w.seen(m).is_some(), "{m} is suspended");
                assert_eq!(w.acts(m), [false; 4], "{m}");
            }
            assert_eq!(w.state(&mail).0, "expired");
            w = w.restarted();
            assert!(w.h.service.is_served(&swarm()));
        }
    }

    /// The host puts `own` and `back` below kid. An operator had given `back` a new agent. `left`
    /// stood below `own` and is in no policy, so its row has a parent with more drivers now.
    fn moved<S: FixtureStore>() {
        let mut w = World::<S>::new();
        w.member("a", LEAD, "kid", "b");
        let own = w.member("b", BOB, "own", "b");
        w.member("b", &own, "left", "b");
        let back = w.member("b", BOB, "back", "b");
        w.commit(&["back"], &json!([]));
        w.end("b", &back, 1);
        w.commit(&["back"], &create("back"));
        w.bind("back", "b");
        w.hand_back();
        let chain = [
            ("kid", Some("lead")),
            ("own", Some("kid")),
            ("back", Some("kid")),
            ("of_back", Some("back")),
        ];
        w.host_commits(&chain);
        let lists = |w: &World<S>| {
            assert_eq!(w.asked("own"), (by(&[DRV_A, DRV_B]), false));
            assert_eq!(w.asked("left"), (by(&[DRV_B]), false));
            assert_eq!(w.asked("back"), (by(&[DRV_A, DRV_B]), true));
            assert_eq!(w.asked("of_back"), (by(&[]), false));
            assert!(w.h.service.is_served(&swarm()));
        };
        lists(&w);
        w.h = w.h.restart().expect("restart");
        lists(&w);
        let names = chain.map(|m| m.0);
        w.switch_back(&names, &names);
        // Its parent has the longer list.
        let own = w.now("own");
        let epoch = own["epoch"].as_u64().expect("epoch");
        w.spawn_at("b", &id(&own["session_id"]), epoch, "later", "codex");
        assert_eq!(w.asked("later"), (by(&[DRV_A, DRV_B]), false));
        w = w.restarted();
        lists(&w);
        w.rotate();
        assert_eq!(
            names.map(|m| w.seen(m).is_some()),
            [true, true, false, false]
        );
        assert!(w.restarted().h.service.is_served(&swarm()));
    }

    /// A asked for kid and `new`, kid for `below`. kid runs at B and has sent, `new` waits for
    /// its first agent, and `open` for a human. B asked for `own`.
    fn busy<S: FixtureStore>() -> (World<S>, [String; 2], [Value; 2]) {
        let mut w = World::<S>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        w.member("b", &kid, "below", "b");
        let own = w.member("b", BOB, "own", "b");
        let mail = [("b", &kid), ("b", &own)].map(|(who, from)| w.send(who, from, "carol", from));
        let open = [&kid, &own].map(|s| w.spawn("b", s, &format!("open{}", w.ops), "other"));
        w.spawn("a", LEAD, "new", "codex");
        (w, mail, open)
    }

    fn driver_a() -> PrincipalRef {
        PrincipalRef::Driver(DRV_A.parse().expect("id"))
    }

    fn after_a_revocation<S: FixtureStore>() {
        let (mut w, mail, open) = busy::<S>();
        w.revoke(&driver_a());
        // A plain revocation leaves all this, and a start changes nothing of it.
        w.h = w.h.restart().expect("restart");
        w.attach("b");
        assert!(w.seen("kid").is_none() && w.seen("below").is_none());
        assert_eq!(w.lineage("new"), LineageState::Admitted);
        assert_eq!(w.state(&mail[0]).0, "queued");
        assert_eq!(w.proposal(&open[0]).1, "pending");
        let done = w.end_leaked(&driver_a()).expect("revoked");
        assert_eq!(done.spawned_count, 2);
        let t = &done.total;
        assert_eq!((t.sessions_suspended, t.members_terminated), (2, 1));
        assert_eq!((t.messages_ended, t.proposals_rejected), (1, 1));
        for m in ["kid", "below"] {
            assert_eq!(w.acts(m), [false; 4], "{m}");
        }
        assert_eq!(w.lineage("new"), LineageState::Terminated);
        assert_eq!(mail.map(|m| w.state(&m).0), ["expired", "handed_off"]);
        assert_eq!(open.map(|o| w.proposal(&o).1), ["rejected", "pending"]);
        assert!(w.seen("own").is_none() && w.seen("bob").is_none());
        // Once more: what was accepted is suspended again, and nothing else is there to end.
        w.accept("kid");
        // Its parent lost its agent with the driver, so it only gets mail for now.
        assert_eq!(w.acts("kid"), [false, false, true, true]);
        let again = w.end_leaked(&driver_a()).expect("revoked");
        assert_eq!(again.total.members_terminated, 0);
        assert!(w.seen("kid").is_some());
        w.h = w.h.restart().expect("restart");
        assert!(w.h.service.is_served(&swarm()));
    }

    /// `session accept` has shown `down`, which a leak of B suspended, and waits for the
    /// passphrase. Meanwhile a leak of A ends `up` above it. (From `verifier-critical`.)
    fn overtaken<S: FixtureStore>() {
        for restart in [false, true] {
            let mut w = World::<S>::imported(true);
            let who = PrincipalRef::Driver(DRV_B.parse().expect("id"));
            let forms = swarm_kernel_testkit::fakes::forms();
            let store = w.h.service.store_mut();
            let done = store.rotate_leaked(&who, [8; 32], WallMs(NOW + 1), &forms);
            assert_eq!(done.expect("rotate").expect("stored").ends_with_parent, []);
            w.attach("b");
            let shown = w.seen("down").expect("suspended");
            w.rotate();
            assert_ne!(
                w.seen("down").expect("suspended").suspended,
                shown.suspended
            );
            let store = w.h.service.store_mut();
            let op = OP.parse().expect("operator");
            let done = swarm_kernel_testkit::harness::accept_sessions(
                store,
                &op,
                1,
                &swarm(),
                &[shown],
                WallMs(NOW + 3),
            );
            assert!(
                matches!(&done, Ok(Acceptance::Changed(m)) if *m == [name("down")]),
                "{done:?}"
            );
            assert_eq!(w.acts("down"), [false; 4]);
            if restart {
                w = w.restarted();
            } else {
                w.h.tick().expect("tick");
            }
            assert_eq!(w.lineage("down"), LineageState::Terminated);
        }
    }

    /// The same names in a created Swarm (format 2, another kind) and in the registered one,
    /// where B asked for kid itself. (From `verifier-critical`.)
    fn created<S: FixtureStore>() {
        let mut w = World::<S>::new();
        w.member("b", BOB, "kid", "b");
        let entry = |m: &str| {
            json!({"action": "create", "member_id": m, "replay_key": format!("c-{m}"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "binding_kind": "acme.chat"})
        };
        let grants = json!([{"capability": "team.message", "scope": "*"},
            {"capability": "swarm.spawn"}]);
        let members =
            ["lead", "bob", "carol"].map(|m| json!({"member_id": m, "role_id": "w", "pool": "p"}));
        let p = json!({"operation_id": "op-create",
            "registration": {"locator": "loc-9", "team_id": "team-9", "title": "T",
                "placement": "proj-9"},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": grants}], "members": members,
                "spawn_policy": {"auto_approve": true, "max_generated_members": 16,
                    "max_depth": 3, "allowed_pools": ["p"], "out_of_policy": "propose"},
                "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}},
            "plan": [entry("lead")]});
        let sw = id(&w.gated("swarm.create", &p)["swarm_id"]);
        let mut work: Vec<Value> = Vec::new();
        let mut bind = |w: &mut World<S>, who: &str, m: &str| {
            let more = w.done(who, "driver.intents", &json!({"swarm_id": sw}));
            work.extend(more["intents"].as_array().expect("intents").clone());
            let i = work.iter().find(|i| i["member_id"] == m).expect("work");
            let agent = format!("cr-{m}");
            // A 0.3 `member.spawn` cannot name another kind.
            let binding = if ["lead", "bob", "carol"].contains(&m) {
                json!({"kind": "acme.chat", "handle": agent})
            } else {
                json!({"kind": "paseo", "handle": agent})
            };
            let p = json!({"swarm_id": sw, "member_id": m, "intent_id": i["intent_id"],
                "binding": binding,
                "operation_id": w.op()});
            id(&w.done(who, "session.bind", &p)["session"]["session_id"])
        };
        let spawn = |w: &mut World<S>, who: &str, parent: &str, m: &str, pool: &str| {
            let p = json!({"swarm_id": sw, "parent": {"session_id": parent, "epoch": 1},
                "member_id": m, "binding_kind": "paseo", "pool": pool, "grants": grants,
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{m}"),
                "operation_id": w.op()});
            Value::Object(w.done(who, "member.spawn", &p))
        };
        for (n, who) in [(1, "a"), (2, "b")] {
            let p = json!({"swarm_id": sw, "worker_generation": n,
                "binding_kinds": ["acme.chat", "paseo"], "operation_id": w.op()});
            w.done(who, "driver.attach", &p);
        }
        bind(&mut w, "a", "lead");
        // B is the one that asks for this work.
        let now = w.done("operator", "policy.get", &json!({"swarm_id": sw}));
        let p = json!({"swarm_id": sw, "expected_revision": now["revision"],
            "digest": digest("dd"), "policy": p["policy"],
            "plan": [entry("bob"), entry("carol")], "operation_id": w.op()});
        w.gated("policy.commit", &p);
        let bob = bind(&mut w, "b", "bob");
        bind(&mut w, "b", "carol");
        let sid: SwarmId = sw.parse().expect("id");
        let store = w.h.service.store();
        let lead = store.current_session(&sid, &name("lead")).expect("read");
        let lead = lead.expect("session").session_id.to_string();
        spawn(&mut w, "a", &lead, "kid", "p");
        let kid = bind(&mut w, "b", "kid");
        spawn(&mut w, "b", &kid, "sub", "p");
        bind(&mut w, "b", "sub");
        spawn(&mut w, "b", &bob, "own", "p");
        bind(&mut w, "b", "own");
        let asked =
            [(&kid, "ask-1"), (&bob, "ask-2")].map(|(s, m)| spawn(&mut w, "b", s, m, "other"));
        let p = json!({"swarm_id": sw, "from": {"session_id": kid, "epoch": 1}, "to": "carol",
            "thread_id": "t", "summary": "s", "body": "x", "idempotency_key": "cm"});
        let mail = id(&w.done("b", "message.send", &p)["delivery_id"]);
        w.rotate_only();
        for (of, m, drivers, suspended) in [
            (sid, "lead", &[][..], true),
            (sid, "bob", &[], false),
            (sid, "carol", &[], false),
            (sid, "kid", &[DRV_A], true),
            (sid, "sub", &[DRV_A, DRV_B], true),
            (sid, "own", &[DRV_B], false),
            (swarm(), "kid", &[DRV_B], false),
            (swarm(), "lead", &[], true),
        ] {
            let store = w.h.service.store();
            let used = store.used_row(&of, &name(m)).expect("read").expect("row");
            assert_eq!(listed(&used.asked_by), by(drivers), "{of} {m}");
            let now = store.current_session(&of, &name(m)).expect("read");
            assert_eq!(
                now.expect("session").suspended.is_some(),
                suspended,
                "{of} {m}"
            );
        }
        assert_eq!(asked.map(|p| w.proposal(&p).1), ["rejected", "pending"]);
        assert_eq!(w.state(&mail).0, "expired");
        w.h = w.h.restart().expect("restart");
        assert!(w.h.service.is_served(&sid) && w.h.service.is_served(&swarm()));
    }

    /// A driver that still works keeps its token, so it is not enough to end the rest.
    fn only_revoked<S: FixtureStore>() {
        let (mut w, mail, _) = busy::<S>();
        let stranger = DRV_A.replace("drv_0", "drv_2");
        let stranger = PrincipalRef::Driver(stranger.parse().expect("id"));
        for who in [driver_a(), stranger] {
            assert_eq!(w.end_leaked(&who), None);
        }
        assert_eq!(w.state(&mail[0]).0, "queued");
        assert!(w.seen("kid").is_none());
    }

    /// The ledger does not keep when a principal was revoked, so all of them are named.
    fn under_an_operator<S: FixtureStore>() {
        let operator = PrincipalRef::Operator(OP.parse().expect("id"));
        let both = [DRV_A, DRV_B].map(|d| PrincipalRef::Driver(d.parse().expect("id")));
        let mut w = World::<S>::new();
        w.revoke(&both[0]);
        w.revoke(&operator);
        for _ in 0..2 {
            let done = w.end_leaked(&operator).expect("revoked");
            let named: Vec<_> = done.not_covered.iter().map(|n| n.principal).collect();
            assert_eq!(named, both.map(Some));
            assert_eq!(done.not_covered_count, 2);
            w.h = w.h.restart().expect("restart");
        }
    }

    /// Every row of the ledger, with the name of its table.
    fn tables(dir: &std::path::Path) -> Vec<String> {
        let db = Connection::open(dir.join("ledger.sqlite3")).expect("open");
        let texts = |sql: &str| -> Vec<String> {
            let mut stmt = db.prepare(sql).expect(sql);
            let rows = stmt.query_map([], |r| r.get(0)).expect(sql);
            rows.collect::<Result<_, _>>().expect(sql)
        };
        let mut out = Vec::new();
        for table in texts("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name") {
            let columns = texts(&format!(
                "SELECT 'quote(\"' || name || '\")' FROM pragma_table_info('{table}')"
            ));
            let columns = columns.join(" || ' ' || ");
            out.extend(texts(&format!(
                "SELECT '{table} ' || {columns} FROM \"{table}\" ORDER BY 1"
            )));
        }
        out
    }

    /// The program can die between the two halves of `principal revoke --leaked`. The next run
    /// revokes nothing again and leaves the ledger that an undisturbed run leaves.
    #[test]
    fn a_clean_up_that_was_interrupted_is_finished_by_the_next_run() {
        let (mut w, ..) = busy::<SqliteStore>();
        w.revoke(&driver_a());
        let dir = w.h.service.store().dir().expect("dir").to_owned();
        let once = tables(&dir);
        // The same ledger, on which nothing comes between the halves.
        let copy = swarm_kernel_testkit::backend::temp_store_dir().expect("dir");
        for file in std::fs::read_dir(&dir).expect("list") {
            let file = file.expect("entry");
            std::fs::copy(file.path(), copy.join(file.file_name())).expect("copy");
        }
        w.h.clock.advance(5);
        w.revoke(&driver_a());
        assert_eq!(tables(&dir), once);
        let left = [&dir, &copy].map(|dir| {
            let mut store = SqliteStore::open(dir, Arc::new(NoFaults)).expect("open");
            let random = swarm_kernel_testkit::fakes::SeededRandom::new(7);
            let forms = swarm_kernel_server::Forms(&random);
            let done = store.end_leaked(&driver_a(), WallMs(NOW + 9), &forms);
            assert_eq!(done.expect("end").expect("revoked").spawned_count, 2);
            tables(dir)
        });
        assert_eq!(left[0], left[1]);
        assert_ne!(left[0], once);
        std::fs::remove_dir_all(copy).expect("remove");
    }

    /// The row of a parent is gone, by damage. An end of whoever is above it would not reach the
    /// child, so no start serves that Swarm, whether or not a session still names the parent.
    /// The repair that SPEC §15.11 names works for a child that a switch brought and for one that
    /// a driver asked for, whose stored answer still names the parent.
    #[test]
    fn a_ledger_that_lost_the_row_of_a_parent_is_repaired_by_hand() {
        for (spawned, session) in [(false, true), (false, false), (true, true), (true, false)] {
            let (up, below): (_, &[&str]) = if spawned {
                ("kid", &["sub"])
            } else {
                ("up", &BELOW)
            };
            let w = if spawned {
                let mut w = World::<SqliteStore>::new();
                let kid = w.member("a", LEAD, "kid", "b");
                w.member("b", &kid, "sub", "b");
                w
            } else {
                World::<SqliteStore>::imported(false)
            };
            let named = |notes: &[String], what: &str| notes.iter().any(|n| n.contains(what));
            let w = if session {
                w
            } else {
                // `up` has ended.
                let table = if spawned { "sessions" } else { "past_sessions" };
                damage(&w, &format!("DELETE FROM {table} WHERE member = '{up}'"), 1);
                let (w, notes) = unserved(w);
                assert!(named(&notes, " session "), "{notes:?}");
                let sql =
                    format!("UPDATE used_members SET last_epoch = 0 WHERE member_id = '{up}'");
                damage(&w, &sql, 1);
                w
            };
            damage(
                &w,
                &format!("DELETE FROM lineage WHERE member_id = '{up}'"),
                if spawned { 1 } else { 2 },
            );
            let (mut w, notes) = unserved(w);
            assert!(named(&notes, " lineage member row is damaged"), "{notes:?}");
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": below[0],
                "operation_id": w.op()});
            w.done("operator", "member.terminate", &p);
            let (w, notes) = unserved(w);
            assert!(named(&notes, " spawn history "), "{notes:?}");
            let sql = format!("DELETE FROM spawn_history WHERE member_id = '{up}'");
            damage(&w, &sql, 1);
            let w = w.restarted();
            assert!(served(&w), "{spawned} {session}");
            for m in below {
                assert_eq!(w.lineage(m), LineageState::Terminated);
            }
        }
    }

    fn served(w: &World<SqliteStore>) -> bool {
        w.h.service.is_served(&swarm())
    }

    /// Starts on what the damage left. The Swarm is not served; returns the notes.
    fn unserved(mut w: World<SqliteStore>) -> (World<SqliteStore>, Vec<String>) {
        w.h = w.h.restart().expect("restart");
        assert!(!served(&w));
        let notes = w.h.service.take_notes();
        (w, notes)
    }

    /// Under a running kernel nothing looks for a lost row. An end of whoever is above the lost
    /// parent passes over the child, and the next timer pass ends it.
    #[test]
    fn a_child_whose_parent_row_is_lost_ends_with_the_next_pass() {
        let mut w = World::<SqliteStore>::imported(true);
        damage(&w, "DELETE FROM lineage WHERE member_id = 'down'", 2);
        w.remove("up");
        assert_ne!(w.lineage("sub"), LineageState::Terminated);
        w.h.tick().expect("tick");
        assert_eq!(w.lineage("sub"), LineageState::Terminated);
    }

    /// A spawn that counts for the rate is written twice. Neither of the two can be lost alone:
    /// the member below that limit would get one more.
    #[test]
    fn a_start_marks_a_swarm_that_lost_a_counted_spawn() {
        let all = "DELETE FROM spawn_history";
        for (sql, rows) in [
            (all, 2),
            ("DELETE FROM spawn_history WHERE member_id = 'kid'", 1),
            ("UPDATE lineage SET counted = 0 WHERE member_id = 'kid'", 1),
        ] {
            let mut w = World::<SqliteStore>::new();
            let kid = w.member("a", LEAD, "kid", "b");
            w.member("b", &kid, "sub", "b");
            w = w.restarted();
            assert!(served(&w));
            damage(&w, sql, rows);
            let (_, notes) = unserved(w);
            assert!(
                notes[0].contains(" spawn history or lineage row is damaged"),
                "{notes:?}"
            );
        }
        // Retention ends both in one step, also when it does not get to all of them at once.
        let mut w = World::<SqliteStore>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        w.member("b", &kid, "sub", "b");
        for left in [1, 0] {
            let store = w.h.service.store_mut();
            let late = WallMs(NOW + 1);
            assert_eq!(store.prune_lifecycle(WallMs(0), late, 1), Ok(1));
            assert_eq!(store.spawns_since(&swarm(), WallMs(0)), Ok(left));
            w = w.restarted();
            assert!(served(&w));
        }
    }

    /// The list of a member that a switch brought has at least the drivers of its parent, as
    /// that of any other. One that lost a driver would hide the member from `--leaked`.
    #[test]
    fn a_start_finds_the_shortened_list_of_an_imported_member() {
        let w = World::<SqliteStore>::imported(true).restarted();
        assert!(served(&w));
        assert_eq!(w.asked("sub"), (by(&[DRV_A, DRV_B]), false));
        let sql =
            format!("UPDATE used_members SET asked_by = '[\"{DRV_B}\"]' WHERE member_id = 'sub'");
        damage(&w, &sql, 1);
        let (_, notes) = unserved(w);
        assert!(
            notes[0].contains(" lineage or used member ID row is damaged"),
            "{notes:?}"
        );
    }

    /// Retention removes the `create` of a member that runs. That alone makes nobody's
    /// member the driver's, and does not hide the driver's own.
    fn old<S: FixtureStore>() {
        let mut w = World::<S>::new();
        w.member("a", LEAD, "kid", "b");
        w.member("b", BOB, "own", "a");
        let store = w.h.service.store_mut();
        let late = WallMs(NOW + 1);
        store.prune_lifecycle(late, late, 100).expect("prune");
        let done = w.rotate();
        assert_eq!(done.spawned, [live("kid", false)]);
        // own runs at A, so its session is suspended all the same.
        assert!(w.seen("own").is_some());
        assert_eq!(done.total.sessions_suspended, 3);
    }

    /// The word of a stolen token does not count, also not `done`.
    fn waits_for_done<S: FixtureStore>() {
        for who in ["a", "b"] {
            let mut w = World::<S>::new();
            let (ws, create) = w.restore();
            w.place(who, &ws);
            let done = w.rotate();
            assert_eq!(w.intent(&ws), IntentState::Done);
            let theirs = who == "a";
            assert_eq!(done.total.work_ended, u64::from(theirs));
            let mut offered = w.work("a");
            offered.retain(|i| i["intent_id"] == create);
            if theirs {
                assert_eq!(w.intent(&create), IntentState::Cancelled);
                assert!(offered.is_empty(), "{offered:?}");
            } else {
                assert_eq!(offered.len(), 1);
            }
        }
        // B had begun the `create` when its lease ended, so it can have left something.
        let mut w = World::<S>::new();
        let (ws, create) = w.restore();
        w.place("a", &ws);
        let work = w.work("b");
        assert_eq!(work[0]["intent_id"], create);
        let p = json!({"intent_id": create, "lease_epoch": work[0]["lease_epoch"],
            "outcome": {"kind": "uncertain"}});
        w.done("b", "driver.intent_report", &p);
        let p = json!({"intent_id": create, "action": "retry", "accept_duplicate": true,
            "operation_id": "retry"});
        w.gated("intent.resolve", &p);
        assert_eq!(w.intent(&create), IntentState::Pending);
        w.rotate();
        assert_eq!(w.intent(&create), IntentState::Failed);
        let open = w.h.service.store().open_intents(&swarm()).expect("read");
        let open: Vec<_> = open.iter().map(|i| (i.kind, &i.replay_key)).collect();
        assert_eq!(open, [(IntentKind::Cleanup, &"rk".parse().expect("key"))]);
        let work = w.work("b");
        assert_eq!((work.len(), &work[0]["kind"]), (1, &json!("cleanup")));
    }

    fn placement<S: FixtureStore>() {
        for (who, changed, named) in [("a", false, true), ("b", false, false), ("a", true, false)] {
            let mut w = World::<S>::new();
            let (ws, _) = w.restore();
            w.place(who, &ws);
            if changed {
                let store = w.h.service.store();
                let now = store.authority(&swarm()).expect("read").expect("row");
                let p = json!({"swarm_id": SWARM,
                    "expected_placement_revision": now.placement_revision,
                    "placement": {"project_ref": "project-1", "workspace_ref": "known"},
                    "rebind": [], "operation_id": "change"});
                w.gated("paseo.placement.change", &p);
            }
            let want = if named { vec![swarm()] } else { Vec::new() };
            assert_eq!(w.rotate().placements, want, "{who} {changed}");
        }
    }

    fn archives<S: FixtureStore>() {
        let mut w = World::<S>::new();
        for (name, asks, parent, runs) in [
            ("one", "a", LEAD, "a"),
            ("two", "b", BOB, "a"),
            ("three", "b", BOB, "b"),
        ] {
            w.member(asks, parent, name, runs);
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": name,
                "operation_id": name});
            w.done("operator", "member.terminate", &p);
        }
        let done = w.rotate();
        assert_eq!(done.open_archives, [(Some(swarm()), 2)]);
        // None of them ended.
        let open = w.h.service.store().open_intents(&swarm()).expect("read");
        assert_eq!(open.len(), 3);
        assert!(open.iter().all(|i| i.kind == IntentKind::Archive));
    }

    fn spawn_again<S: FixtureStore>() {
        for leased in [false, true] {
            let mut w = World::<S>::new();
            w.spawn("b", BOB, "own", "codex");
            if leased {
                assert_eq!(w.work("a").len(), 1);
            }
            let done = w.rotate();
            let want: &[_] = if leased {
                &[(swarm(), name("own"))]
            } else {
                &[]
            };
            assert_eq!(done.spawn_again, want);
            assert_eq!(w.lineage("own"), LineageState::Admitted);
            assert_eq!(done.spawned, []);
        }
    }

    /// The `create` of B's own member waits for nothing. It has the place that was current
    /// when it was issued, so that decides, whoever holds it now.
    fn copied<S: FixtureStore>() {
        for (who, began) in [("a", ""), ("a", "leased"), ("a", "uncertain"), ("b", "")] {
            let mut w = World::<S>::new();
            let (ws, _) = w.restore();
            w.place(who, &ws);
            let own = w.spawn("b", BOB, "own", "codex");
            let create = id(&own["intent_id"]);
            if !began.is_empty() {
                let work = w.work("b");
                let i = work.iter().find(|i| i["intent_id"] == create);
                let epoch = i.expect("work")["lease_epoch"].clone();
                if began == "uncertain" {
                    let p = json!({"intent_id": create, "lease_epoch": epoch,
                        "outcome": {"kind": "uncertain"}});
                    w.done("b", "driver.intent_report", &p);
                }
            }
            let done = w.rotate();
            let want = match (who, began) {
                ("b", _) => IntentState::Pending,
                (_, "") => IntentState::Cancelled,
                _ => IntentState::Failed,
            };
            assert_eq!(w.intent(&create), want, "{who} {began}");
            let lost: &[_] = if who == "a" {
                &[(swarm(), name("own"))]
            } else {
                &[]
            };
            assert_eq!(done.spawn_again, lost, "{who} {began}");
            // B may have started an agent there, and B removes it.
            let work = w.work("b");
            let removes = work
                .iter()
                .filter(|i| i["kind"] == "cleanup" && i["member_id"] == "own")
                .count();
            assert_eq!(removes, usize::from(!began.is_empty()), "{who} {began}");
        }
    }

    /// Retention removes the rows of ended members before the messages. Their IDs still say who
    /// asked.
    fn pruned<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        let below = w.member("b", &kid, "below", "b");
        let own = w.member("b", BOB, "own", "b");
        let last = w.member("b", &own, "last", "b");
        let sent: Vec<String> = [&kid, &below, &own, &last]
            .iter()
            .map(|from| w.send("b", from, "carol", from))
            .collect();
        assert_eq!(w.drain().len(), 4);
        for top in ["kid", "own"] {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": top,
                "operation_id": top});
            w.done("operator", "member.terminate", &p);
        }
        for i in w.work("b") {
            let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                "outcome": {"kind": "done"}});
            w.done("b", "driver.intent_report", &p);
        }
        let store = w.h.service.store_mut();
        let late = WallMs(NOW + 1);
        for _ in 0..2 {
            store.prune_lifecycle(late, late, 100).expect("prune");
        }
        assert!(
            store
                .latest_lineage(&swarm(), &name("below"))
                .expect("read")
                .is_none()
        );
        assert_eq!(w.rotate().total.messages_withdrawn, 2);
        let withdrawn: Vec<bool> = sent.iter().map(|id| w.state(id).1).collect();
        assert_eq!(withdrawn, [true, true, false, false]);
        let list = w.done("operator", "message.list", &json!({"swarm_id": SWARM}));
        let messages = list["messages"].as_array().expect("messages");
        let shown: Vec<bool> = sent
            .iter()
            .map(|id| {
                let m = messages
                    .iter()
                    .find(|m| m["delivery"]["delivery_id"] == **id);
                m.expect("message")["delivery"]["withdrawn"] == true
            })
            .collect();
        assert_eq!(shown, withdrawn);
    }

    /// Each ID gets the driver that asked, and those of its parent; nothing that ends the
    /// member changes that. A proposal has the same list from the start.
    fn written<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        w.member("b", &kid, "below", "b");
        w.member("b", BOB, "own", "b");
        let asked = w.spawn("b", &kid, "asked", "other");
        assert_eq!(w.proposal(&asked), (by(&[DRV_A, DRV_B]), "pending"));
        w.approve(&asked);
        assert_eq!(w.proposal(&asked), (by(&[DRV_A, DRV_B]), "approved"));
        let wants: [(&str, &[&str]); 5] = [
            ("lead", &[]),
            ("kid", &[DRV_A]),
            ("below", &[DRV_A, DRV_B]),
            ("asked", &[DRV_A, DRV_B]),
            ("own", &[DRV_B]),
        ];
        for ended in [false, true] {
            if ended {
                w.remove("kid");
                w.remove("own");
            }
            for (member, want) in wants {
                assert_eq!(w.asked(member), (by(want), false), "{member} {ended}");
            }
        }
    }

    /// bob moves from B to A while its request is open, and A sends the request again. The
    /// proposal ends with the leak of either. The other one asks again, and its member is free
    /// of the leaked one.
    fn repeated<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let first = w.spawn("b", BOB, "asked", "other");
        w.end("b", BOB, 1);
        w.commit(&[], &create("bob"));
        let bob = w.bind("bob", "a");
        let again = w.spawn_at("a", &bob, 2, "asked", "other");
        assert_eq!(
            again["proposal"]["proposal_id"],
            first["proposal"]["proposal_id"]
        );
        assert_eq!(w.proposal(&first), (by(&[DRV_A, DRV_B]), "pending"));
        // bob was never a generated member, so nothing came back.
        assert_eq!(w.asked("bob"), (by(&[]), false));
        assert_eq!(w.rotate().total.proposals_rejected, 1);
        assert_eq!(w.proposal(&first), (by(&[DRV_A, DRV_B]), "rejected"));
        w.end("a", &bob, 2);
        w.commit(&[], &create("bob"));
        let bob = w.bind("bob", "b");
        let second = w.spawn_at("b", &bob, 3, "asked", "other");
        assert_eq!(w.proposal(&second), (by(&[DRV_B]), "pending"));
        w.approve(&second);
        assert_eq!(w.asked("asked"), (by(&[DRV_B]), false));
    }

    /// Only an operator brings the members of a policy. For an ID that was there before that
    /// says nothing about the member that had it.
    fn committed<S: FixtureStore>() {
        let mut w = World::<S>::new();
        w.member("a", LEAD, "kid", "b");
        w.member("a", LEAD, "gone", "b");
        w.commit(&["kid", "eve"], &json!([]));
        assert_eq!(w.asked("eve"), (by(&[]), false));
        assert_eq!(w.asked("kid"), (by(&[DRV_A]), false));
        // Also not after it ended, as long as no new agent is asked for.
        w.remove("gone");
        w.commit(&["kid", "eve", "gone"], &json!([]));
        assert_eq!(w.asked("gone"), (by(&[DRV_A]), false));
        w.commit(&["kid", "eve", "gone"], &create("gone"));
        assert_eq!(w.asked("gone"), (by(&[DRV_A]), true));
    }

    /// The member that has the ID now is the operator's, and so is what it asks for. What the
    /// earlier one sent is not.
    fn brought_back<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        let old = w.send("b", &kid, "bob", "old");
        w.remove("kid");
        w.commit(&["kid"], &create("kid"));
        let kid = w.bind("kid", "b");
        let p = json!({"swarm_id": SWARM, "from": {"session_id": kid, "epoch": 2}, "to": "bob",
            "thread_id": "t", "summary": "s", "body": "new", "idempotency_key": "new"});
        let new = id(&w.done("b", "message.send", &p)["delivery_id"]);
        w.spawn_at("b", &kid, 2, "below", "codex");
        assert_eq!(w.asked("below"), (by(&[DRV_B]), false));
        let done = w.rotate();
        assert_eq!(done.spawned, []);
        assert!(w.seen("kid").is_none());
        assert_eq!(w.lineage("below"), LineageState::Admitted);
        assert_eq!(w.state(&old).0, "expired");
        assert_eq!(w.state(&new).0, "queued");
        // The first return counts: what was sent since then stays when it happens again.
        assert_eq!(w.drain(), ["new"]);
        w.end("b", &kid, 2);
        w.commit(&["kid"], &create("kid"));
        w.rotate();
        assert_eq!(w.state(&new), ("handed_off", false));
    }

    /// The policy has adopted kid, whose agent asked for more before an operator replaced it.
    fn old_request<S: FixtureStore>() {
        for approved in [false, true] {
            let mut w = World::<S>::new();
            let kid = w.member("a", LEAD, "kid", "b");
            w.commit(&["kid"], &json!([]));
            let asked = w.spawn("b", &kid, "sub", "other");
            w.end("b", &kid, 1);
            w.commit(&["kid"], &create("kid"));
            assert_eq!(w.asked("kid"), (by(&[DRV_A]), true));
            let kid = w.bind("kid", "b");
            let own = w.spawn_at("b", &kid, 2, "own", "other");
            if approved {
                w.approve(&asked);
                assert_eq!(w.asked("sub"), (by(&[DRV_A, DRV_B]), false));
            }
            let done = w.rotate();
            let ended = (done.total.proposals_rejected, done.total.members_terminated);
            assert_eq!(ended, if approved { (0, 1) } else { (1, 0) });
            assert_eq!(w.proposal(&own), (by(&[DRV_B]), "pending"));
            assert!(w.seen("kid").is_none());
        }
    }

    /// The human follows the advice: a new `create` for a member of the policy that lost its
    /// own. The next rotation leaves it alone. A `reset` is not enough.
    fn after_the_advice<S: FixtureStore>() {
        let mut w = World::<S>::new();
        w.spawn("a", LEAD, "kid", "codex");
        w.commit(&["kid"], &json!([]));
        let done = w.rotate();
        assert_eq!(done.adopted_ended, [(swarm(), name("kid"))]);
        w.commit(&["kid"], &create("kid"));
        w.bind("kid", "b");
        assert_eq!(w.asked("kid"), (by(&[DRV_A]), true));
        w.rotate();
        assert!(w.seen("kid").is_none());

        let mut w = World::<S>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        w.commit(&["kid"], &json!([]));
        let plan = json!([{"action": "reset", "binding_kind": "paseo", "member_id": "kid", "replay_key": "again",
            "expected_session": {"session_id": kid, "epoch": 1},
            "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
        w.commit(&["kid"], &plan);
        assert_eq!(w.asked("kid"), (by(&[DRV_A]), false));
    }

    /// The list of a member is lost while the kernel runs. The member goes on, and nobody comes
    /// in below it: nobody could say who asked for the new one.
    fn unknown<S: FixtureStore>() {
        for with in ["codex", "other"] {
            let mut w = World::<S>::new();
            w.spawn("b", BOB, "own", "codex");
            let store = w.h.service.store_mut();
            store.forget_askers(&swarm(), &name("own")).expect("forget");
            let own = w.bind("own", "b");
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": own, "epoch": 1},
                "member_id": "below", "binding_kind": "paseo", "pool": with,
                "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": "rk-below",
                "operation_id": w.op()});
            let refused = w.ask("b", "member.spawn", &p).expect_err("refused");
            assert!(refused.contains("corrupt_store"), "{with}: {refused}");
            let store = w.h.service.store();
            assert!(
                store
                    .used_row(&swarm(), &name("below"))
                    .expect("read")
                    .is_none()
            );
            assert!(store.all_proposals(&swarm()).expect("read").is_empty());
            // It counts for every driver, and `lead` is suspended too.
            assert_eq!(w.asked("own"), (None, false));
            assert_eq!(w.rotate_only().total.sessions_suspended, 2);
        }
    }

    /// A list that does not fit its member would spare what the driver asked for.
    #[test]
    fn a_start_marks_a_swarm_whose_lists_do_not_fit() {
        let list = |member: &str, by: &str| {
            format!("UPDATE used_members SET asked_by = {by} WHERE member_id = '{member}'")
        };
        let (a, b) = (format!("'[\"{DRV_A}\"]'"), format!("'[\"{DRV_B}\"]'"));
        for (sql, sound) in [
            (
                "UPDATE used_members SET restored = restored".to_owned(),
                true,
            ),
            (list("own", "''"), false),
            // More than its parent has can be right: A may have asked first.
            (list("own", &format!("'[\"{DRV_A}\",\"{DRV_B}\"]'")), true),
            // Nobody asked for a member that no switch brought.
            (list("own", "'[]'"), false),
            (list("own", "'x'"), false),
            // A second record of one ID cannot be stored. This one may be of any ID.
            (
                format!("INSERT INTO used_members VALUES ('{SWARM}', 'own ', {b}, NULL, 0)"),
                false,
            ),
            // A request that waits.
            (
                format!("UPDATE proposals SET asked_by = {b} WHERE state = 'pending'"),
                false,
            ),
            (
                "UPDATE proposals SET asked_by = '[]' WHERE state = 'pending'".to_owned(),
                false,
            ),
            (
                "UPDATE proposals SET asked_by = 'x' WHERE state = 'pending'".to_owned(),
                false,
            ),
            (
                "UPDATE proposals SET asked_by = '' WHERE state = 'pending'".to_owned(),
                false,
            ),
            // Not those of its parent, or of the proposal.
            (list("below", &b), false),
            (list("asked", &a), false),
            (list("kid", "''"), false),
            (list("kid", &b), true),
            (format!("UPDATE proposals SET asked_by = {a}"), true),
            ("UPDATE proposals SET asked_by = ''".to_owned(), false),
            // Nobody could say who asked, so the start does not record it again.
            (
                "DELETE FROM used_members WHERE member_id = 'own'".to_owned(),
                false,
            ),
        ] {
            let mut w = World::<SqliteStore>::new();
            let kid = w.member("a", LEAD, "kid", "b");
            w.member("b", &kid, "below", "b");
            w.member("b", BOB, "own", "b");
            let asked = w.spawn("b", &kid, "asked", "other");
            w.approve(&asked);
            w.spawn("b", &kid, "open", "other");
            let dir = w.h.service.store().dir().expect("dir").to_owned();
            let db = Connection::open(dir.join("ledger.sqlite3")).expect("open");
            db.execute(&sql, []).expect("sql");
            // The switch that brought the Swarm, which the harness leaves out.
            db.execute_batch(&brought()).expect("switch");
            let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            let store = SqliteStore::open_to_serve(&dir, faults).expect("open");
            let mut marked: Vec<_> = store.take_damage().iter().map(|d| d.kind).collect();
            // That switch says nothing of the policy that it brought.
            marked.retain(|kind| *kind != "transition");
            assert_eq!(marked.is_empty(), sound, "{sql} {marked:?}");
        }
    }

    /// Who set a placement goes with the placement, and a driver only with the work that it
    /// did.
    #[test]
    fn a_start_marks_a_swarm_whose_placement_has_another_origin() {
        let ws = "int_7123456789ABCDEFGHJKMNPQRS";
        let swarms = "paseo_swarms";
        for (table, set, sound) in [
            (swarms, format!("placed_by = '{DRV_B} {ws}'"), true),
            (swarms, format!("placed_by = '{DRV_A} {ws}'"), false),
            (swarms, "placed_by = 'x'".to_owned(), false),
            (swarms, "placed_by = ''".to_owned(), false),
            (
                swarms,
                "placement_project = '', placement_workspace = ''".to_owned(),
                false,
            ),
            (
                "paseo_intents",
                format!("placed_by = '{DRV_A} {ws}'"),
                false,
            ),
            ("paseo_intents", "placed_by = 'x'".to_owned(), false),
        ] {
            let mut w = World::<SqliteStore>::new();
            let (id, _) = w.restore();
            assert_eq!(id, ws);
            w.place("b", ws);
            let rows = if table == "paseo_intents" {
                " WHERE intent_id = (SELECT intent_id FROM intents WHERE member_id = 'dave')"
            } else {
                ""
            };
            damage(&w, &format!("UPDATE {table} SET {set}{rows}"), 1);
            // The switch that brought the Swarm, which the harness leaves out.
            damage(&w, &brought(), 1);
            let dir = w.h.service.store().dir().expect("dir").to_owned();
            let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            let store = SqliteStore::open_to_serve(&dir, faults).expect("open");
            let marked = store.take_damage();
            let kind = if table == swarms {
                "authority"
            } else {
                "intent"
            };
            let found = marked.iter().any(|d| d.kind == kind);
            assert_eq!(found, !sound, "{table} {set} {marked:?}");
        }
    }

    fn brought() -> String {
        format!(
            "INSERT INTO paseo_swarm_transitions (transition_id, swarm_id, operation_id,
                from_authority, to_authority, phase, started_at, drain_deadline,
                committed_at, principal, begin_params, mode_revision, policy_revision,
                lineage_revision, placement_revision, closed_at)
             SELECT 'trn_0123456789ABCDEFGHJKMNPQRS', '{SWARM}', 'o', 'native', 'kernel',
                'committed', 1, 1, 1, 'op_0123456789ABCDEFGHJKMNPQRS', x'7b7d',
                mode_revision - 1, 0, 0, 0, 1 FROM paseo_swarms"
        )
    }

    /// `sql` on the ledger, which changes `rows` rows.
    fn damage(w: &World<SqliteStore>, sql: &str, rows: usize) {
        let dir = w.h.service.store().dir().expect("dir");
        let db = Connection::open(dir.join("ledger.sqlite3")).expect("open");
        db.execute_batch("PRAGMA ignore_check_constraints = 1; PRAGMA foreign_keys = 0")
            .expect("sql");
        assert_eq!(db.execute(sql, []), Ok(rows), "{sql}");
    }

    /// The operator gives a member of the policy a new agent. When nobody can say after which
    /// messages that was, the commit does nothing: with 0, what the member of the leaked
    /// driver sent would count as the operator's.
    #[test]
    fn a_new_agent_is_not_restored_without_the_counter() {
        let lost = "DELETE FROM counters WHERE name = 'admission_order'";
        let below = "UPDATE counters SET value = -1 WHERE name = 'admission_order'";
        for sql in [lost, below] {
            let mut w = World::<SqliteStore>::new();
            w.member("a", LEAD, "kid", "b");
            w.remove("kid");
            let p = json!({"swarm_id": SWARM, "expected_revision":
                    w.done("operator", "policy.get", &json!({"swarm_id": SWARM}))["revision"],
                "digest": digest("dd"), "policy": World::<SqliteStore>::policy(&["kid"]),
                "operation_id": w.op(), "plan": create("kid")});
            w.h.approve("operator", "policy.commit", &p).expect("grant");
            damage(&w, sql, 1);
            let refused = w
                .ask("operator", "policy.commit", &p)
                .expect_err("no counter");
            assert!(refused.contains("corrupt_store"), "{sql}: {refused}");
            assert_eq!(w.asked("kid"), (by(&[DRV_A]), false), "{sql}");
        }
    }

    /// An archive without its session would be no work, and a generated agent without its
    /// launch one that nobody approved. The driver gets neither.
    #[test]
    fn an_intent_without_its_basis_is_given_to_no_driver() {
        for (sql, archive) in [
            (
                "UPDATE intents SET binding = NULL WHERE kind = 'archive'",
                true,
            ),
            (
                "UPDATE intents SET launch_digest = NULL, prompt_digest = NULL
                 WHERE kind = 'create' AND origin = 'spawn' AND state = 'pending'",
                false,
            ),
        ] {
            let mut w = World::<SqliteStore>::new();
            if archive {
                w.member("a", LEAD, "kid", "b");
                let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                    "operation_id": w.op()});
                w.done("operator", "member.terminate", &p);
            } else {
                w.spawn("a", LEAD, "kid", "codex");
            }
            damage(&w, sql, 1);
            let p = json!({"swarm_id": SWARM});
            let refused = w.ask("b", "driver.intents", &p).expect_err("no basis");
            assert!(refused.contains("corrupt_store"), "{sql}: {refused}");
        }
    }

    /// A value that cannot be read spares nothing: a repair could show the holder's member.
    #[test]
    fn a_member_nobody_can_place_counts_as_the_drivers() {
        // The damage, and whether own's session goes on. Its parent, its generation and the
        // answers do not decide it.
        let list =
            |by: &str| format!("UPDATE used_members SET asked_by = {by} WHERE member_id = 'own'");
        for (sql, rows, spared) in [
            (list("'['"), 1, false),
            (list("''"), 1, false),
            (list(&format!("'[\"{DRV_B}\",\"{DRV_A}\"]'")), 1, false),
            // It is not stored.
            (
                list(&format!("'[\"{}\"]'", DRV_B.replace("_1", "_2"))),
                1,
                false,
            ),
            (list("'[]'"), 1, true),
            (
                "DELETE FROM used_members WHERE member_id = 'own'".into(),
                1,
                false,
            ),
            (
                "UPDATE used_members SET swarm_id = 'x' WHERE member_id = 'own'".into(),
                1,
                false,
            ),
            // Nobody can say which ID it was, or whose session it is.
            (
                "UPDATE used_members SET member_id = '' WHERE member_id = 'own'".into(),
                1,
                false,
            ),
            (
                "UPDATE sessions SET member = '' WHERE member = 'own'".into(),
                1,
                false,
            ),
            (
                "UPDATE lineage SET parent_member_id = '' WHERE member_id = 'own'".into(),
                1,
                true,
            ),
            (
                "UPDATE lineage SET parent_member_id = 'kid' WHERE member_id = 'own'".into(),
                1,
                true,
            ),
            (
                "UPDATE lineage SET member_id = '' WHERE member_id = 'kid'".into(),
                1,
                true,
            ),
            (
                "DELETE FROM lineage WHERE member_id = 'own'".into(),
                1,
                true,
            ),
            (
                "DELETE FROM operations WHERE method = 'member.spawn'".into(),
                2,
                true,
            ),
        ] {
            let mut w = World::<SqliteStore>::new();
            w.member("a", LEAD, "kid", "b");
            let own = w.member("b", BOB, "own", "b");
            damage(&w, &sql, rows);
            w.rotate_only();
            let suspended = |session: &str| -> bool {
                let dir = w.h.service.store().dir().expect("dir");
                let db = Connection::open(dir.join("ledger.sqlite3")).expect("open");
                let sql = "SELECT suspended > 0 FROM sessions WHERE session_id = ?1";
                db.query_row(sql, [session], |r| r.get(0)).expect("row")
            };
            assert_eq!(suspended(&own), !spared, "{sql}");
            assert!(!suspended(BOB) && !suspended(CAROL), "{sql}");
        }
    }

    /// The policy has adopted kid, and the row that says that it was spawned names nobody.
    #[test]
    fn an_adopted_member_whose_row_names_nobody_counts() {
        let mut w = World::<SqliteStore>::new();
        let kid = w.member("a", LEAD, "kid", "b");
        w.commit(&["kid"], &json!([]));
        damage(
            &w,
            "UPDATE lineage SET member_id = '' WHERE member_id = 'kid'",
            1,
        );
        assert_eq!(w.rotate_only().total.sessions_suspended, 2);
        let marked = "UPDATE sessions SET suspended = suspended WHERE suspended > 0";
        damage(&w, &format!("{marked} AND session_id = '{kid}'"), 1);
    }

    /// A message of which nobody can say who sent it can be one of kid's. Without any member
    /// that counts it cannot, and the driver that vouched for it decides.
    #[test]
    fn a_message_of_nobody_ends_when_a_member_counts() {
        for counts in [false, true] {
            let mut w = World::<SqliteStore>::new();
            if counts {
                w.member("a", LEAD, "kid", "b");
            }
            w.send("b", BOB, "carol", "x");
            damage(&w, "UPDATE deliveries SET sender = ''", 1);
            assert_eq!(w.rotate_only().total.messages_ended, u64::from(counts));
        }
    }

    /// A message whose state no kernel writes ends as one that cannot be read: it may have
    /// been handed over.
    #[test]
    fn a_message_in_a_state_that_no_kernel_writes_may_have_arrived() {
        for (state, unknown) in [("queued", 0), ("x", 1), ("admitted", 1)] {
            let mut w = World::<SqliteStore>::new();
            w.send("a", LEAD, "carol", "x");
            damage(&w, &format!("UPDATE deliveries SET state = '{state}'"), 1);
            assert_eq!(w.rotate_only().total.messages_ended, 1, "{state}");
            let ended = format!(
                "UPDATE deliveries SET stranded = stranded
                 WHERE state = 'expired' AND outcome_unknown = {unknown}"
            );
            damage(&w, &ended, 1);
        }
    }

    /// Work whose own list or whose work cannot be read, or is gone, waits for nobody known.
    #[test]
    fn work_that_waits_for_the_unknown_ends() {
        for (sql, rows, ends) in [
            (
                "UPDATE intents SET depends_on = 'x' WHERE kind = 'create'",
                1,
                true,
            ),
            ("DELETE FROM intents WHERE kind = 'workspace'", 1, true),
            (
                "UPDATE intents SET lease_driver = 'x' WHERE kind = 'workspace'",
                1,
                true,
            ),
            (
                "UPDATE intents SET lease_epoch = 2 WHERE kind = 'workspace'",
                1,
                true,
            ),
            (
                "UPDATE intents SET lease_epoch = 0, lease_driver = NULL WHERE kind = 'workspace'",
                1,
                true,
            ),
            (
                "UPDATE intents SET reason = 'x' WHERE kind = 'workspace'",
                1,
                false,
            ),
        ] {
            let mut w = World::<SqliteStore>::new();
            let (ws, _) = w.restore();
            w.place("b", &ws);
            damage(&w, sql, rows);
            assert_eq!(w.rotate_only().total.work_ended, u64::from(ends), "{sql}");
        }
    }

    /// Nobody can say whose lead is, so what it and the member below it sent waits. When a
    /// human lets lead act again after a repair, it goes out.
    #[test]
    fn mail_waits_for_a_sender_that_nobody_can_place() {
        let mut w = World::<SqliteStore>::new();
        let own = w.member("b", BOB, "own", "b");
        let first = w.send("b", BOB, "carol", "of bob");
        let second = w.send("b", &own, "carol", "below bob");
        let of = format!("WHERE session_id = '{BOB}'");
        damage(&w, &format!("UPDATE sessions SET driver = 'x' {of}"), 1);
        w.rotate();
        damage(
            &w,
            &format!("UPDATE sessions SET driver = '{DRV_B}' {of}"),
            1,
        );
        assert_eq!(w.drain(), Vec::<String>::new());
        for id in [&first, &second] {
            assert_eq!(w.state(id), ("queued", false));
        }
        w.accept("bob");
        assert_eq!(w.drain(), ["of bob", "below bob"]);
    }
}
