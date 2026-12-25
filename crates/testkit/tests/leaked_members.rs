//! What the holder of a stolen driver token set in motion through others (SPEC §12.2 "A
//! leaked token"): its generated members at other drivers, what waits for its work, and
//! what the output tells the human. Driver A's token was stolen, driver B is honest.

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};
    use swarm_kernel_core::credential::{Leaked, SpawnedMember};
    use swarm_kernel_core::ids::{MemberId, SwarmId};
    use swarm_kernel_core::lineage::{IntentKind, IntentState, LineageState};
    use swarm_kernel_core::operator::{Acceptance, SeenSession};
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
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
        mail_of_a_member_without_a_row_goes_by_the_answers => pruned;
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
                .map(|m| json!({"member_id": m, "role_id": "w", "provider": "codex"}))
                .collect();
            json!({"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"},
                        {"capability": "swarm.spawn"}]}],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 16,
                    "max_depth": 3, "allowed_providers": ["codex"], "out_of_policy": "propose"},
                "members": members,
                "concurrency": {"per_provider": {"codex": 32}, "expiry_minutes": 30}})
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
            let r = self.h.call_at(&c, Version::V0_3, m, p);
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
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
                "member_id": name, "provider": with,
                "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{name}"),
                "operation_id": self.op()});
            Value::Object(self.done(who, "member.spawn", &p))
        }

        /// `asks` spawns `name` below `parent`, and `runs` binds it. The session.
        fn member(&mut self, asks: &str, parent: &str, name: &str, runs: &str) -> String {
            self.spawn(asks, parent, name, "codex");
            let work = self.work(runs);
            let i = work.iter().find(|i| i["member_id"] == name).expect("work");
            let p = json!({"swarm_id": SWARM, "member_id": name, "intent_id": i["intent_id"],
                "binding": {"kind": "paseo", "agent_id": format!("h-{name}")},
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
            let done = store.accept_sessions(&op, 1, &swarm(), &seen, WallMs(NOW + 2));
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

        fn commit(&mut self, more: &[&str], plan: &Value) {
            let now = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": Self::policy(more), "plan": plan,
                "operation_id": self.op()});
            self.gated("policy.commit", &p);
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

    fn swarm() -> SwarmId {
        SWARM.parse().expect("swarm")
    }

    fn name(member: &str) -> MemberId {
        member.parse().expect("member")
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
                        "binding": {"kind": "paseo", "agent_id": "new"}, "operation_id": "bind"});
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

    /// Retention removes the rows of ended members before the messages. The answers still say
    /// who asked, and below whom.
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
    }

    /// An older ledger does not say who set a placement. The upgrade fills in what the last
    /// switch to `kernel` brought, for the work since then too, and nothing else.
    #[test]
    fn an_upgrade_says_who_set_a_placement_only_where_that_is_proven() {
        for (revision, phase, to, proven) in [
            (1, "committed", "kernel", true),
            // Something set another one since.
            (2, "committed", "kernel", false),
            (1, "aborted", "kernel", false),
            (1, "committed", "native", false),
        ] {
            let mut w = World::<SqliteStore>::new();
            let (ws, _) = w.restore();
            w.place("b", &ws);
            for name in ["old", "new", "other"] {
                w.spawn("b", BOB, name, "codex");
            }
            let of = |name: &str| {
                format!("intent_id IN (SELECT intent_id FROM intents WHERE member_id = '{name}')")
            };
            let at = NOW.saturating_sub(5);
            for (sql, rows) in [
                (
                    format!("UPDATE swarm_authority SET placement_revision = {revision}"),
                    1,
                ),
                (
                    format!(
                        "INSERT INTO swarm_transitions (transition_id, swarm_id, operation_id,
                    from_authority, to_authority, phase, started_at, drain_deadline, committed_at,
                    placement_revision) VALUES ('t', '{SWARM}', 'o', 'native', '{to}', '{phase}',
                    1, 1, {at}, 0)"
                    ),
                    1,
                ),
                (
                    format!(
                        "UPDATE intents SET issued_at = {at} - 1 WHERE {}",
                        of("old")
                    ),
                    1,
                ),
                (
                    format!(
                        "UPDATE intents SET placement_workspace = 'x' WHERE {}",
                        of("other")
                    ),
                    1,
                ),
            ] {
                damage(&w, &sql, rows);
            }
            let dir = w.h.service.store().dir().expect("dir").to_owned();
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
            db.execute_batch(
                "ALTER TABLE swarm_authority DROP COLUMN placed_by;
                 ALTER TABLE intents DROP COLUMN placed_by;
                 ALTER TABLE sessions DROP COLUMN suspended;
                 ALTER TABLE deliveries DROP COLUMN withdrawn; PRAGMA user_version = 21",
            )
            .expect("back");
            let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            drop(SqliteStore::open(&dir, faults));
            let got =
                |sql: &str| -> Option<String> { db.query_row(sql, [], |r| r.get(0)).expect("row") };
            let want = proven.then(|| "import".to_owned());
            let case = format!("{revision} {phase} {to}");
            assert_eq!(got("SELECT placed_by FROM swarm_authority"), want, "{case}");
            for (name, want) in [("old", None), ("new", want), ("other", None)] {
                let sql = format!("SELECT placed_by FROM intents WHERE member_id = '{name}'");
                assert_eq!(got(&sql), want, "{case} {name}");
            }
        }
    }

    /// Who set a placement goes with the placement, and a driver only with the work that it
    /// did.
    #[test]
    fn a_start_marks_a_swarm_whose_placement_has_another_origin() {
        let ws = "int_7123456789ABCDEFGHJKMNPQRS";
        for (table, set, sound) in [
            (
                "swarm_authority",
                format!("placed_by = '{DRV_B} {ws}'"),
                true,
            ),
            ("swarm_authority", "placed_by = NULL".to_owned(), true),
            (
                "swarm_authority",
                format!("placed_by = '{DRV_A} {ws}'"),
                false,
            ),
            ("swarm_authority", "placed_by = 'x'".to_owned(), false),
            (
                "swarm_authority",
                "placement_project = NULL, placement_workspace = NULL".to_owned(),
                false,
            ),
            ("intents", format!("placed_by = '{DRV_A} {ws}'"), false),
            ("intents", "placed_by = 'x'".to_owned(), false),
        ] {
            let mut w = World::<SqliteStore>::new();
            let (id, _) = w.restore();
            assert_eq!(id, ws);
            w.place("b", ws);
            let rows = if table == "intents" {
                " WHERE member_id = 'dave'"
            } else {
                ""
            };
            damage(&w, &format!("UPDATE {table} SET {set}{rows}"), 1);
            // The switch that brought the Swarm, which the harness leaves out.
            let brought = format!(
                "INSERT INTO swarm_transitions (transition_id, swarm_id, operation_id,
                    from_authority, to_authority, phase, started_at, drain_deadline,
                    committed_at, mode_revision)
                 SELECT 'trn_0123456789ABCDEFGHJKMNPQRS', '{SWARM}', 'o', 'native', 'kernel',
                    'committed', 1, 1, 1,
                    mode_revision - 1 FROM swarm_authority"
            );
            damage(&w, &brought, 1);
            let dir = w.h.service.store().dir().expect("dir").to_owned();
            let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            let store = SqliteStore::open_to_serve(&dir, faults).expect("open");
            let marked = store.damaged_tables();
            assert_eq!(marked.contains(&table), !sound, "{table} {set} {marked:?}");
        }
    }

    /// `sql` on the ledger, which changes `rows` rows.
    fn damage(w: &World<SqliteStore>, sql: &str, rows: usize) {
        let dir = w.h.service.store().dir().expect("dir");
        let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
        db.execute_batch("PRAGMA ignore_check_constraints = 1; PRAGMA foreign_keys = 0")
            .expect("sql");
        assert_eq!(db.execute(sql, []), Ok(rows), "{sql}");
    }

    /// A value that cannot be read spares nothing: a repair could show the holder's member.
    #[test]
    fn a_member_nobody_can_place_counts_as_the_drivers() {
        // The damage, and which of kid's and own's sessions it leaves alone.
        for (sql, rows, spared) in [
            (
                "UPDATE lineage SET parent_member_id = '' WHERE member_id = 'own'",
                1,
                false,
            ),
            (
                "UPDATE lineage SET parent_member_id = 'gone' WHERE member_id = 'own'",
                1,
                false,
            ),
            // A circle has no root.
            (
                "UPDATE lineage SET parent_member_id = 'own' WHERE member_id = 'own'",
                1,
                false,
            ),
            (
                "DELETE FROM operations WHERE method = 'member.spawn'",
                2,
                false,
            ),
            // Nobody can say which session is that of the nameless one, but bob's is not.
            (
                "UPDATE sessions SET member = '' WHERE member = 'own'",
                1,
                false,
            ),
            // The row of own still says who asked for it.
            (
                "UPDATE lineage SET member_id = '' WHERE member_id = 'kid'",
                1,
                true,
            ),
            (
                "UPDATE lineage SET provider = 'x' WHERE member_id = 'own'",
                1,
                true,
            ),
        ] {
            let mut w = World::<SqliteStore>::new();
            w.member("a", LEAD, "kid", "b");
            let own = w.member("b", BOB, "own", "b");
            damage(&w, sql, rows);
            w.rotate_only();
            let suspended = |session: &str| -> bool {
                let dir = w.h.service.store().dir().expect("dir");
                let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
                let sql = "SELECT suspended IS NOT NULL FROM sessions WHERE session_id = ?1";
                db.query_row(sql, [session], |r| r.get(0)).expect("row")
            };
            assert_eq!(suspended(&own), !spared, "{sql}");
            assert!(!suspended(BOB) && !suspended(CAROL), "{sql}");
        }
    }

    /// The policy has adopted kid, and the row that says that it was spawned names nobody. The
    /// answer to the driver still does.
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
        let marked = "UPDATE sessions SET suspended = suspended WHERE suspended IS NOT NULL";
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
