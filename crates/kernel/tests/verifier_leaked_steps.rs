//! The steps of a human after `principal rotate --leaked` of a driver (SPEC §12.2 "A leaked
//! token"), one after the other. After each one nothing of the holder has been handed out,
//! accepted or started, and what the commands say is true of the ledger. Without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Map, Value, json};
    use swarm_kernel::operator;
    use swarm_kernel::os::OsRandom;
    use swarm_kernel::sessions::{self, Which};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::credential::Leaked;
    use swarm_kernel_core::lineage::LifecycleStore as _;
    use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore as _, WallMs};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{DB_FILE, SqliteStore};
    use swarm_kernel_testkit::fakes::forms;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const PLACE: &str = "int_7123456789ABCDEFGHJKMNPQRS";
    const PLACED: &str = "int_6123456789ABCDEFGHJKMNPQRS";
    const PASSPHRASE: &str = "correct horse battery staple";
    const NOW: u64 = 1_700_000_000_000;
    /// The kind of the honest driver A. B serves [`OTHER`].
    const OWN: &str = "acme.chat";
    const OTHER: &str = "paseo";
    const MEMBERS: [&str; 7] = ["lead", "alice", "bob", "carol", "dave", "erin", "frank"];

    fn digest(b: &str) -> String {
        format!("sha256:{}", b.repeat(32))
    }

    struct Human<'a>(&'a mut String);

    impl Terminal for Human<'_> {
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            self.0.push_str(text);
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            let mut typed = PASSPHRASE.bytes().chain(*b"\n");
            read_line(|| Ok(typed.next()))
        }
    }

    struct World {
        h: Harness<SqliteStore>,
        a: Caller,
        b: Caller,
        ops: u64,
        /// The agents of the holder that drivers were told to start or go on with.
        kid: String,
        adopted: String,
        grandkid: String,
        /// The proposal that `kid` made.
        asked: String,
        /// Texts that were handed out since the rotation.
        texts: Vec<String>,
        /// Work that was offered since the rotation, as `driver kind member`.
        work: Vec<(String, Value)>,
    }

    impl World {
        fn op(&mut self) -> String {
            self.ops = self.ops.wrapping_add(1);
            format!("op-{}", self.ops)
        }

        fn ask(
            &mut self,
            who: &Caller,
            method: &str,
            p: &Value,
        ) -> Result<Map<String, Value>, String> {
            let r = self.h.call_at(who, Version::V0_3, method, p);
            (r.ok().cloned()).ok_or_else(|| String::from_utf8_lossy(&r.raw).into_owned())
        }

        fn ok(&mut self, who: &Caller, method: &str, p: &Value) -> Map<String, Value> {
            match self.ask(who, method, p) {
                Ok(r) => r,
                Err(e) => panic!("{method} {p}: {e}"),
            }
        }

        fn operator(&mut self, method: &str, p: &Value) -> Result<Map<String, Value>, String> {
            // Not every method is gated; a grant that nobody uses changes nothing.
            let _ = self.h.approve("operator", method, p);
            let o = self.h.caller("operator").unwrap();
            self.ask(&o, method, p)
        }

        fn attach(&mut self, label: &str, conn: u64, kinds: &[&str]) -> Caller {
            let c = self.h.caller(label).unwrap().on(ConnectionId(conn));
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "worker_generation": conn, "binding_kinds": kinds,
                "operation_id": op});
            self.ok(&c, "driver.attach", &p);
            c
        }

        fn send(&mut self, who: &Caller, from: &str, to: &str, body: &str) -> Result<(), String> {
            let key = self.op();
            let p = json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1}, "to": to,
                "thread_id": "t", "summary": "s", "body": body, "idempotency_key": key});
            self.ask(who, "message.send", &p).map(drop)
        }

        fn leased(&mut self, who: &Caller) -> Vec<Value> {
            let got = self.ok(who, "driver.intents", &json!({"swarm_id": SWARM}));
            got["intents"].as_array().unwrap().clone()
        }

        fn bind(&mut self, who: &Caller, work: &Value, kind: &str, handle: &str) -> String {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "member_id": work["member_id"],
                "intent_id": work["intent_id"],
                "binding": {"kind": kind, "handle": handle}, "operation_id": op});
            let r = self.ok(who, "session.bind", &p);
            r["session"]["session_id"].as_str().unwrap().to_owned()
        }

        /// `by` asks for a generated member below `parent`; another provider than the policy
        /// allows makes a proposal.
        fn request(&mut self, by: &Caller, parent: &str, name: &str, provider: &str) -> Value {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
                "member_id": name, "provider": provider,
                "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{name}"),
                "operation_id": op});
            Value::Object(self.ok(by, "member.spawn", &p))
        }

        /// The same, and `run` starts it.
        fn spawn(&mut self, by: &Caller, parent: &str, name: &str, run: &Caller) -> String {
            self.request(by, parent, name, "codex");
            let work = self.leased(run);
            assert_eq!(work.len(), 1, "{work:?}");
            self.bind(run, &work[0], OTHER, &format!("h-{name}"))
        }

        fn policy(extra: &[&str]) -> Value {
            let members: Vec<Value> = MEMBERS
                .iter()
                .chain(extra)
                .map(|m| json!({"member_id": m, "role_id": "w", "provider": "codex"}))
                .collect();
            json!({"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}]}],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 16,
                    "max_depth": 2, "allowed_providers": ["codex"], "out_of_policy": "propose"},
                "members": members,
                "concurrency": {"per_provider": {"codex": 32}, "expiry_minutes": 30}})
        }

        fn commit(&mut self, extra: &[&str], plan: &Value) -> Result<(), String> {
            let now = self.operator("policy.get", &json!({"swarm_id": SWARM}))?;
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": Self::policy(extra), "plan": plan,
                "operation_id": op});
            self.operator("policy.commit", &p).map(drop)
        }

        fn create(member: &str, key: &str) -> Value {
            json!({"action": "create", "member_id": member, "replay_key": key,
                "launch_digest": digest("bb"), "prompt_digest": digest("cc")})
        }

        fn new() -> Self {
            let caps = ["ack", "lifecycle", "availability", "ext.paseo"];
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": caps})
            };
            let session = |id: &str, member: &str, driver: &str, kind: &str| {
                json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1,
                    "binding": {"kind": kind, "handle": format!("h-{member}")}})
            };
            let mut h: Harness<SqliteStore> = authority_harness(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": Self::policy(&[]),
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1, "placement_revision": 1,
                    "placement": {"project_ref": "project-1", "workspace_ref": "honest-place"}}},
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo", "availability"]},
                    "a": driver(DRV_A), "b": driver(DRV_B)},
                "sessions": [session(LEAD, "lead", DRV_A, OWN), session(ALICE, "alice", DRV_A, OWN),
                    session(BOB, "bob", DRV_B, OTHER), session(CAROL, "carol", DRV_B, OTHER)],
                "grants": []
            }))
            .unwrap();
            let op = OP.parse().unwrap();
            let mut typed = String::new();
            let store = h.service.store_mut();
            operator::set(store, &mut Human(&mut typed), &OsRandom, &op, WallMs(NOW)).unwrap();
            let nobody = h.caller("a").unwrap();
            let mut w = Self {
                h,
                a: nobody.clone(),
                b: nobody,
                ops: 0,
                kid: String::new(),
                adopted: String::new(),
                grandkid: String::new(),
                asked: String::new(),
                texts: Vec::new(),
                work: Vec::new(),
            };
            w.before();
            w
        }

        /// What the honest drivers and then the holder of the token of A did.
        fn before(&mut self) {
            let honest = self.attach("a", 1, &[OWN, OTHER]);
            let b = self.attach("b", 2, &[OTHER]);
            // An honest generated member of each driver.
            let own = self.spawn(&honest, LEAD, "honest-of-a", &honest);
            self.send(&honest, &own, "carol", "honest, ends all the same")
                .unwrap();
            let own = self.spawn(&b, BOB, "honest-of-b", &b);
            self.send(&b, &own, "carol", "honest of b's own").unwrap();
            self.send(&b, BOB, "lead", "honest to lead").unwrap();
            self.send(&b, BOB, "alice", "honest to alice").unwrap();

            // The holder. It declares a kind that the honest driver does not.
            let a = self.attach("a", 3, &[OWN, OTHER]);
            self.send(&a, LEAD, "bob", "HOLDER as lead").unwrap();
            self.kid = self.spawn(&a, LEAD, "kid", &b);
            let kid = self.kid.clone();
            self.send(&b, &kid, "bob", "HOLDER by kid").unwrap();
            // Its agent asked for more. The ledger names the honest driver that runs it.
            self.grandkid = self.spawn(&b, &kid, "grandkid", &b);
            let grandkid = self.grandkid.clone();
            self.send(&b, &grandkid, "bob", "HOLDER by grandkid")
                .unwrap();
            self.adopted = self.spawn(&a, LEAD, "adopted", &b);
            let adopted = self.adopted.clone();
            self.send(&b, &adopted, "carol", "HOLDER by adopted")
                .unwrap();
            self.commit(&["adopted"], &json!([])).unwrap();
            // Work of the other kind: one agent of its own that it bound, one that it did not.
            let plan = json!([
                Self::create("dave", "rk-dave"),
                Self::create("erin", "rk-erin")
            ]);
            self.commit(&["adopted"], &plan).unwrap();
            let work = self.leased(&a);
            assert_eq!(work.len(), 2, "{work:?}");
            let dave = work.iter().find(|i| i["member_id"] == "dave").unwrap();
            self.bind(&a, dave, OTHER, "HOLDER-dave");
            // A place of its own for work that waits.
            let seed = json!({"intents": [
                {"intent_id": PLACE, "kind": "workspace", "origin": "restore",
                    "replay_key": "place", "project_ref": "project-1", "binding_kind": OTHER},
                {"intent_id": PLACED, "kind": "create", "member_id": "frank", "origin": "restore",
                    "replay_key": "rk-frank", "binding_kind": OTHER, "depends_on": [PLACE],
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]});
            self.h.seed_intents(&seed).unwrap();
            let work = self.leased(&a);
            assert_eq!(work.len(), 1, "{work:?}");
            let p = json!({"intent_id": PLACE, "lease_epoch": work[0]["lease_epoch"],
                "outcome": {"kind": "done", "placement": {"project_ref": "project-1",
                    "workspace_ref": "HOLDER-place"}}});
            self.ok(&a, "driver.intent_report", &p);
            // Last, so that nobody leases it before the rotation.
            self.request(&b, &kid, "HOLDER-unborn", "codex");
            let open = self.request(&b, &kid, "HOLDER-asked", "other");
            self.asked = open["proposal"]["proposal_id"].as_str().unwrap().to_owned();
            // It ends an honest agent.
            let p = json!({"swarm_id": SWARM, "scope": "one",
                "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "honest-of-a",
                "operation_id": "holder-ends"});
            self.ok(&a, "member.terminate", &p);
            self.a = a;
            self.b = b;
        }

        fn rotate(&mut self) -> Leaked {
            let id = PrincipalRef::Driver(DRV_A.parse().unwrap());
            let at = WallMs(NOW + 1);
            let store = self.h.service.store_mut();
            store
                .rotate_leaked(&id, [9; 32], at, &forms())
                .unwrap()
                .unwrap()
        }

        /// What the drivers are given now. Everything is carried out that an honest driver
        /// can carry out.
        fn drain(&mut self, drivers: &[(&str, Caller)]) {
            loop {
                let before = (self.texts.len(), self.work.len());
                for (label, d) in drivers {
                    let got = self.ok(d, "driver.lease", &json!({"max": 16}));
                    for l in got["leases"].as_array().unwrap() {
                        self.texts
                            .push(l["message"]["body"].as_str().unwrap().to_owned());
                        let p = json!({"delivery_id": l["delivery_id"],
                            "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}});
                        self.ok(d, "driver.report", &p);
                    }
                    for i in self.leased(d) {
                        self.work.push(((*label).to_owned(), i.clone()));
                        match i["kind"].as_str().unwrap() {
                            "create" | "reset" => {
                                let kind = i["binding_kind"].as_str().unwrap_or(OTHER).to_owned();
                                let new = format!("new-{}", i["member_id"].as_str().unwrap());
                                self.bind(d, &i, &kind, &new);
                            }
                            _ => {
                                let p = json!({"intent_id": i["intent_id"],
                                    "lease_epoch": i["lease_epoch"], "outcome": {"kind": "done"}});
                                self.ok(d, "driver.intent_report", &p);
                            }
                        }
                    }
                }
                if (self.texts.len(), self.work.len()) == before {
                    break;
                }
            }
        }

        /// Nothing of the holder, whatever the human has done so far.
        fn nothing_of_the_holder(&self, after: &str) {
            for t in &self.texts {
                assert!(!t.contains("HOLDER"), "after {after}: {t:?} was handed out");
            }
            for (driver, i) in &self.work {
                let kind = i["kind"].as_str().unwrap();
                // Only what ends an agent may name one of the holder.
                if !["archive", "cleanup"].contains(&kind) {
                    let text = i.to_string();
                    assert!(!text.contains("HOLDER"), "after {after}, {driver}: {text}");
                }
                assert!(
                    !(kind == "archive" && i["member_id"] == "honest-of-a"),
                    "after {after}: the agent that the holder ended is closed"
                );
            }
        }

        fn list(&self) -> Vec<Value> {
            let got = sessions::list(self.h.service.store(), &SWARM.parse().unwrap()).unwrap();
            got["sessions"].as_array().unwrap().clone()
        }

        fn suspended(&self) -> BTreeSet<String> {
            let list = self.list();
            let of = list.iter().filter(|s| s["suspended"] == true);
            of.map(|s| s["member_id"].as_str().unwrap().to_owned())
                .collect()
        }

        /// The result, and what the human saw before the passphrase.
        fn accept(&mut self, members: &[&str]) -> (Result<Value, String>, String) {
            let which = if members.is_empty() {
                Which::All
            } else {
                Which::Members(members.iter().map(|m| m.parse().unwrap()).collect())
            };
            let mut saw = String::new();
            let done = sessions::accept(
                &mut self.h.service,
                || Ok(Human(&mut saw)),
                OP.parse().unwrap(),
                &SWARM.parse().unwrap(),
                &which,
                &|| WallMs(NOW + 2),
            );
            (done, saw)
        }

        fn open_work(&self, kind: &str) -> Vec<(String, String)> {
            let file = self.h.service.store().dir().unwrap().join(DB_FILE);
            let db = rusqlite::Connection::open(file).unwrap();
            let sql = "SELECT intent_id, coalesce(member_id, '') FROM intents WHERE kind = ?1
                AND state NOT IN ('done', 'failed', 'cancelled') ORDER BY seq";
            let mut q = db.prepare(sql).unwrap();
            let rows = q.query_map([kind], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            rows.map(Result::unwrap).collect()
        }

        fn abandon(&mut self, intent: &str) {
            let op = self.op();
            let p = json!({"intent_id": intent, "action": "abandon", "operation_id": op});
            self.operator("intent.resolve", &p).unwrap();
        }

        fn session_of(&self, member: &str) -> Value {
            let list = self.list();
            let s = list.iter().find(|s| s["member_id"] == member).unwrap();
            json!({"session_id": s["session_id"], "epoch": s["epoch"]})
        }

        // ------------------------------------------------ the steps

        /// Before the token: the archives that the human did not cause, and the place.
        fn before_the_token(&mut self) {
            let open = self.open_work("archive");
            let mine: Vec<_> = open.iter().filter(|(_, m)| m == "honest-of-a").collect();
            assert_eq!(mine.len(), 1, "{open:?}");
            self.abandon(&mine[0].0.clone());
            self.the_place();
        }

        fn the_place(&mut self) {
            self.place_is("honest-place", &json!([]));
        }

        fn place_is(&mut self, place: &str, rebind: &Value) {
            let get = json!({"swarm_id": SWARM});
            let now = self.operator("paseo.swarm.mode.get", &get).unwrap();
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "operation_id": op, "rebind": rebind,
                "expected_placement_revision": now["record"]["placement_revision"],
                "placement": {"project_ref": "project-1", "workspace_ref": place}});
            self.operator("paseo.placement.change", &p).unwrap();
        }

        fn the_token(&mut self) -> Vec<(&'static str, Caller)> {
            self.a = self.attach("a", 1, &[OWN]);
            vec![("a", self.a.clone()), ("b", self.b.clone())]
        }

        /// Ends the ones that the human does not know, or puts new agents in their place.
        fn generated_members(&mut self, reset: bool) {
            let end = |m: &str| {
                json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": m,
                    "operation_id": format!("end-{m}")})
            };
            if reset {
                for m in ["kid", "adopted"] {
                    let p = json!({"swarm_id": SWARM, "member_id": m, "replay_key": format!("r-{m}"),
                        "expected_session": self.session_of(m), "operation_id": format!("r-{m}")});
                    self.operator("member.reset", &p).unwrap();
                }
                self.operator("member.terminate", &end("grandkid")).unwrap();
                return;
            }
            self.operator("member.terminate", &end("kid")).unwrap();
            let e = self
                .operator("member.terminate", &end("adopted"))
                .unwrap_err();
            assert!(e.contains("configured_target"), "{e}");
            let plan = json!([{"action": "archive", "member_id": "adopted", "replay_key": "ar",
                "expected_session": self.session_of("adopted")}]);
            self.commit(&[], &plan).unwrap();
        }

        fn the_sessions(&mut self, extra: &[&str], accept: bool) {
            if accept {
                let (done, _) = self.accept(&["lead", "alice"]);
                assert_eq!(done.unwrap()["still_suspended"], 1);
            }
            // The agent of dave has a kind that the driver does not serve.
            let p = json!({"swarm_id": SWARM, "session": self.session_of("dave"),
                "reason": "lost", "operation_id": "end-dave"});
            let a = self.a.clone();
            self.ok(&a, "session.end", &p);
            self.commit(extra, &json!([Self::create("dave", "rk-dave-2")]))
                .unwrap();
        }

        fn the_work(&mut self, extra: &[&str]) {
            // Nobody serves the kind of A's lease for erin.
            let e = self
                .commit(extra, &json!([Self::create("erin", "rk-erin-2")]))
                .unwrap_err();
            assert!(e.contains("member_busy"), "{e}");
            let open = self.open_work("cleanup");
            let erin: Vec<_> = open.iter().filter(|(_, m)| m == "erin").collect();
            assert_eq!(erin.len(), 1, "{open:?}");
            self.abandon(&erin[0].0.clone());
            let plan = json!([
                Self::create("erin", "rk-erin-2"),
                Self::create("frank", "rk-f-2")
            ]);
            self.commit(extra, &plan).unwrap();
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Way {
        AsWritten,
        /// A new agent for each generated member that the human does not know.
        NewAgents,
        /// `session accept --all` before anything else.
        AcceptedFirst,
    }

    fn walk(way: Way) -> World {
        let mut w = World::new();
        w.rotate();
        let b = vec![("b", w.b.clone())];
        w.drain(&b);
        w.nothing_of_the_holder("the rotation");
        assert_eq!(w.texts, ["honest of b's own"]);
        // Neither can be approved or started any more.
        let sql = "SELECT (SELECT state FROM lineage WHERE member_id = 'HOLDER-unborn') || ' '
            || (SELECT state FROM proposals WHERE proposal_id = ?1)";
        let db = rusqlite::Connection::open(w.h.service.store().dir().unwrap().join(DB_FILE));
        let states: String = (db.unwrap())
            .query_row(sql, [&w.asked], |r| r.get(0))
            .unwrap();
        assert_eq!(states, "terminated rejected");
        let suspended = ["lead", "alice", "dave", "kid", "grandkid", "adopted"];
        assert_eq!(w.suspended(), suspended.map(str::to_owned).into());

        if way == Way::AcceptedFirst {
            let (done, saw) = w.accept(&[]);
            assert_eq!(done.unwrap()["still_suspended"], 0);
            for m in suspended {
                assert!(saw.contains(&format!("\"{m}\"")), "{m}: {saw}");
            }
            w.drain(&b);
            w.nothing_of_the_holder("the wrong accept");
        }

        w.before_the_token();
        w.drain(&b);
        w.nothing_of_the_holder("the look before the token");

        let drivers = w.the_token();
        w.drain(&drivers);
        w.nothing_of_the_holder("the token");
        if way != Way::AcceptedFirst {
            for s in [w.kid.clone(), w.grandkid.clone(), w.adopted.clone()] {
                let b = w.b.clone();
                assert!(w.send(&b, &s, "bob", "HOLDER again").is_err());
            }
        }

        w.generated_members(way == Way::NewAgents);
        w.drain(&drivers);
        w.nothing_of_the_holder("the generated members");

        let extra: &[&str] = if way == Way::NewAgents {
            &["adopted"]
        } else {
            &[]
        };
        w.the_sessions(extra, way != Way::AcceptedFirst);
        w.drain(&drivers);
        w.nothing_of_the_holder("the sessions");

        w.the_work(extra);
        w.drain(&drivers);
        w.nothing_of_the_holder("the work");

        // Everybody is there again, nobody waits, and no honest text is lost.
        assert_eq!(w.suspended(), BTreeSet::new());
        let list = w.list();
        let there: BTreeSet<&str> = (list.iter())
            .map(|s| s["member_id"].as_str().unwrap())
            .collect();
        let mut want: BTreeSet<&str> = MEMBERS.into_iter().chain(["honest-of-b"]).collect();
        let mut fresh = vec!["dave", "erin", "frank"];
        if way == Way::NewAgents {
            fresh.extend(["kid", "adopted"]);
            want.extend(["kid", "adopted"]);
        }
        assert_eq!(there, want);
        for m in fresh {
            let s = list.iter().find(|s| s["member_id"] == m).unwrap();
            assert_eq!(s["handle"], format!("new-{m}"));
        }
        w.texts.sort();
        assert_eq!(
            w.texts,
            ["honest of b's own", "honest to alice", "honest to lead"]
        );
        w
    }

    /// Work that honest hands issued while the place of the holder was the current one. It
    /// waits for nothing, and nobody has leased it. `changed`: the human had put the place
    /// right before the rotation, and the open work kept the old one.
    fn issued_since(how: &str, changed: bool) {
        let mut w = World::new();
        let b = w.b.clone();
        match how {
            "plan" => {
                let plan = json!([World::create("grace", "rk-g")]);
                w.commit(&["adopted", "grace"], &plan).unwrap();
            }
            "spawn" => {
                w.request(&b, BOB, "grace", "codex");
            }
            _ => {
                let p = json!({"swarm_id": SWARM, "member_id": "honest-of-b",
                    "replay_key": "r-b", "expected_session": w.session_of("honest-of-b"),
                    "operation_id": "r-b"});
                w.operator("member.reset", &p).unwrap();
            }
        }
        if changed {
            w.the_place();
        }
        let done = w.rotate();
        assert_eq!(done.placements.is_empty(), changed);
        if !changed {
            w.the_place();
        }
        let drivers = w.the_token();
        w.drain(&drivers);
        w.nothing_of_the_holder(&format!("the token ({how}, changed before: {changed})"));
    }

    #[test]
    fn a_create_issued_since_does_not_start_at_the_holders_place() {
        issued_since("plan", false);
    }

    #[test]
    fn a_spawn_issued_since_does_not_start_at_the_holders_place() {
        issued_since("spawn", false);
    }

    #[test]
    fn a_reset_issued_since_does_not_start_at_the_holders_place() {
        issued_since("reset", false);
    }

    #[test]
    fn a_place_that_was_put_right_before_is_not_used_by_older_work() {
        issued_since("plan", true);
    }

    /// "They end by themselves": a member of another driver that lost its `create`, and its ID
    /// stays used. Another one takes its place.
    #[test]
    fn a_member_that_lost_its_create_ends_by_itself() {
        let mut w = World::new();
        let (a, b) = (w.a.clone(), w.b.clone());
        w.request(&b, BOB, "lost", "codex");
        w.leased(&a);
        let done = w.rotate();
        let lost = (SWARM.parse().unwrap(), "lost".parse().unwrap());
        assert_eq!(done.spawn_again, [lost]);
        let state = |w: &World| -> String {
            let file = w.h.service.store().dir().unwrap().join(DB_FILE);
            let db = rusqlite::Connection::open(file).unwrap();
            let sql = "SELECT state FROM lineage WHERE member_id = 'lost'";
            db.query_row(sql, [], |r| r.get(0)).unwrap()
        };
        let mut waited = 0_u64;
        while state(&w) != "terminated" {
            waited = waited.saturating_add(60_000);
            assert!(waited < 3_600_000, "still {} after an hour", state(&w));
            w.h.clock.advance(60_000);
            w.h.tick().unwrap();
        }
        w.b = w.attach("b", 5, &[OTHER]);
        let b = w.b.clone();
        let again = w.request(&b, BOB, "lost-2", "codex");
        assert!(again["intent_id"].is_string(), "{again}");
    }

    /// An operator had asked for a new agent of a member that the holder asked for, and nobody
    /// had carried that out. It starts with the launch and the prompt that the holder chose.
    #[test]
    fn a_reset_that_was_open_does_not_free_a_member_of_the_holder() {
        for member in ["adopted", "kid"] {
            let mut w = World::new();
            w.the_place();
            let p = json!({"swarm_id": SWARM, "member_id": member, "replay_key": "r",
                "expected_session": w.session_of(member), "operation_id": "r"});
            w.operator("member.reset", &p).unwrap();
            w.rotate();
            assert!(w.suspended().contains(member));
            let b = w.b.clone();
            w.drain(&[("b", b.clone())]);
            let now = w.session_of(member);
            assert!(w.suspended().contains(member), "{member}: {:?}", w.list());
            let key = w.op();
            let p = json!({"swarm_id": SWARM, "from": now, "to": "bob", "thread_id": "t",
                "summary": "s", "body": "HOLDER again", "idempotency_key": key});
            assert!(w.ask(&b, "message.send", &p).is_err(), "{member}");
        }
    }

    /// The state of the last work of this kind for `member`.
    fn last(w: &World, kind: &str, member: &str) -> String {
        let file = w.h.service.store().dir().unwrap().join(DB_FILE);
        let db = rusqlite::Connection::open(file).unwrap();
        let sql = "SELECT state FROM intents WHERE kind = ?1 AND member_id = ?2
            ORDER BY seq DESC LIMIT 1";
        db.query_row(sql, [kind, member], |r| r.get(0)).unwrap()
    }

    fn grace(w: &mut World) {
        let plan = json!([World::create("grace", "rk-g")]);
        w.commit(&["adopted", "grace"], &plan).unwrap();
    }

    /// The word of an operator counts, also when it is the same place as that of the holder.
    #[test]
    fn work_at_a_place_that_an_operator_set_stays() {
        let mut w = World::new();
        let rebind = json!([{"member_id": "bob", "replay_key": "rk-bob",
            "expected_session": w.session_of("bob")}]);
        w.place_is("HOLDER-place", &rebind);
        let file = w.h.service.store().dir().unwrap().join("ledger.sqlite3");
        let sql = "SELECT placed_by FROM paseo_swarms";
        let by = rusqlite::Connection::open(file)
            .unwrap()
            .query_row(sql, [], |r| r.get::<_, String>(0));
        assert_eq!(by.unwrap(), "operator");
        grace(&mut w);
        w.rotate();
        assert_eq!(last(&w, "create", "grace"), "pending");
        assert_eq!(last(&w, "rebind", "bob"), "pending");
        assert!(!w.suspended().contains("bob"));
        let open = w.open_work("cleanup");
        assert!(open.iter().all(|(_, m)| m != "bob"), "{open:?}");
    }

    /// The place of the work or who set it cannot be read as a whole. A repair could show the
    /// place of the holder, so the work ends.
    #[test]
    fn work_whose_place_cannot_be_read_ends() {
        let part = "UPDATE paseo_intents SET {set} WHERE intent_id IN
            (SELECT intent_id FROM intents WHERE member_id = 'grace' AND kind = 'create')";
        let own = "UPDATE intents SET {set} WHERE member_id = 'grace' AND kind = 'create'";
        for (table, set, state) in [
            (part, "placement_project = ''", "cancelled"),
            (part, "placement_workspace = ''", "cancelled"),
            (part, "placed_by = ''", "cancelled"),
            (part, "placed_by = 'operator '", "cancelled"),
            (
                part,
                "placement_project = '', placement_workspace = ''",
                "cancelled",
            ),
            (part, "swarm_id = 'x'", "cancelled"),
            (part, "intent_id = 'x'", "cancelled"),
            (own, "placement = 'x'", "cancelled"),
            // Only one of the mark and the row says that there is a place.
            (own, "has_part = 0", "cancelled"),
            (own, "has_part = 0, placement = 'x'", "cancelled"),
        ] {
            let mut w = World::new();
            grace(&mut w);
            let file = w.h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = rusqlite::Connection::open(file).unwrap();
            db.execute_batch("PRAGMA ignore_check_constraints = 1; PRAGMA foreign_keys = 0")
                .unwrap();
            let sql = |set: &str| table.replace("{set}", set);
            assert_eq!(db.execute(&sql(set), []), Ok(1), "{set}");
            w.rotate();
            let query = "SELECT state FROM intents WHERE member_id = 'grace' AND kind = 'create'";
            let now: String = db.query_row(query, [], |r| r.get(0)).unwrap();
            assert_eq!(now, state, "{set}");
        }
    }

    /// Also when retention has removed the work that set the place.
    #[test]
    fn work_at_a_place_that_another_driver_reported_stays() {
        for old in [false, true] {
            let mut w = World::new();
            let place = "int_5123456789ABCDEFGHJKMNPQRS";
            let seed = json!({"intents": [{"intent_id": place, "kind": "workspace",
                "origin": "restore", "replay_key": "place-b", "project_ref": "project-1",
                "binding_kind": OTHER}]});
            w.h.seed_intents(&seed).unwrap();
            let b = w.b.clone();
            let work = w.leased(&b);
            let of = work.iter().find(|i| i["intent_id"] == place).unwrap();
            let p = json!({"intent_id": place, "lease_epoch": of["lease_epoch"],
                "outcome": {"kind": "done", "placement": {"project_ref": "project-1",
                    "workspace_ref": "of-b"}}});
            w.ok(&b, "driver.intent_report", &p);
            if old {
                let late = WallMs(NOW + 1);
                let store = w.h.service.store_mut();
                store.prune_lifecycle(late, late, 100).unwrap();
                assert!(store.intent(&place.parse().unwrap()).unwrap().is_none());
            }
            grace(&mut w);
            w.rotate();
            assert_eq!(last(&w, "create", "grace"), "pending", "old: {old}");
        }
    }

    /// Another driver has begun the work at the place of the holder. It could come back as
    /// `pending` later.
    #[test]
    fn work_that_another_driver_began_at_the_holders_place_ends() {
        for uncertain in [false, true] {
            let mut w = World::new();
            grace(&mut w);
            let b = w.b.clone();
            let work = w.leased(&b);
            let i = work.iter().find(|i| i["member_id"] == "grace").unwrap();
            if uncertain {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "uncertain"}});
                w.ok(&b, "driver.intent_report", &p);
            }
            w.rotate();
            assert_eq!(
                last(&w, "create", "grace"),
                "failed",
                "uncertain: {uncertain}"
            );
            assert_eq!(last(&w, "cleanup", "grace"), "pending");
            let op = w.op();
            let p = json!({"swarm_id": SWARM, "member_id": "grace", "intent_id": i["intent_id"],
                "binding": {"kind": OTHER, "handle": "late"}, "operation_id": op});
            assert!(w.ask(&b, "session.bind", &p).is_err());
            // The driver that began it removes what it started.
            let work = w.leased(&b);
            let mine = work.iter().filter(|i| i["member_id"] == "grace");
            let kinds: Vec<_> = mine.map(|i| i["kind"].as_str().unwrap()).collect();
            assert_eq!(kinds, ["cleanup"]);
        }
    }

    /// A `rebind` moves the same agent, so it stays suspended, however far the work was when
    /// the token was rotated, and also when its session has ended meanwhile.
    #[test]
    fn no_rebind_frees_a_member_of_the_holder() {
        for (begun, ended) in [
            ("no", false),
            ("leased", false),
            ("retried", false),
            ("leased", true),
        ] {
            let mut w = World::new();
            let was = w.session_of("adopted");
            let rebind = json!([{"member_id": "adopted", "replay_key": "rk-move",
                "expected_session": was}]);
            w.place_is("honest-place", &rebind);
            let b = w.b.clone();
            let of = |work: Vec<Value>| work.into_iter().find(|i| i["kind"] == "rebind");
            let mut work = None;
            if begun != "no" {
                work = of(w.leased(&b));
            }
            if begun == "retried" {
                let i = work.take().unwrap();
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "uncertain"}});
                w.ok(&b, "driver.intent_report", &p);
                let p = json!({"intent_id": i["intent_id"], "action": "retry",
                    "accept_duplicate": true, "operation_id": "retry"});
                w.operator("intent.resolve", &p).unwrap();
            }
            w.rotate();
            assert!(w.suspended().contains("adopted"));
            let work = work.or_else(|| of(w.leased(&b)));
            let work = work.unwrap_or_else(|| panic!("{begun}: nobody is offered the rebind"));
            if ended {
                let p = json!({"swarm_id": SWARM, "session": was, "reason": "lost",
                    "operation_id": "end"});
                w.ok(&b, "session.end", &p);
            }
            let op = w.op();
            let p = json!({"swarm_id": SWARM, "member_id": "adopted",
                "intent_id": work["intent_id"],
                "binding": {"kind": OTHER, "handle": "moved"}, "operation_id": op});
            let bound = w.ask(&b, "session.bind", &p);
            assert_eq!(bound.is_ok(), !ended, "{begun} {ended}: {bound:?}");
            if let Ok(bound) = bound {
                assert!(w.suspended().contains("adopted"), "{begun}");
                let key = w.op();
                let p = json!({"swarm_id": SWARM, "from": bound["session"], "to": "bob",
                    "thread_id": "t", "summary": "s", "body": "HOLDER again",
                    "idempotency_key": key});
                assert!(w.ask(&b, "message.send", &p).is_err(), "{begun}");
            }
        }
    }

    /// The operator asked for a new agent of a policy member of the driver, with the launch
    /// that the policy approved. That goes on.
    #[test]
    fn an_open_reset_of_a_policy_member_stays() {
        let mut w = World::new();
        w.the_place();
        // The holder bound dave with the launch of the plan. It cannot choose another one.
        let p = json!({"swarm_id": SWARM, "member_id": "dave", "replay_key": "r-dave",
            "expected_session": w.session_of("dave"), "operation_id": "r-dave"});
        w.operator("member.reset", &p).unwrap();
        w.rotate();
        assert_eq!(last(&w, "reset", "dave"), "pending");
        assert!(w.suspended().contains("dave"));
        w.a = w.attach("a", 4, &[OWN, OTHER]);
        let a = w.a.clone();
        let work = w.leased(&a);
        let i = work.iter().find(|i| i["kind"] == "reset").unwrap();
        assert_eq!(i["launch_digest"], digest("bb"));
        w.bind(&a, i, OTHER, "new-dave");
        assert!(!w.suspended().contains("dave"));
    }

    #[test]
    fn the_steps_as_written() {
        walk(Way::AsWritten);
    }

    #[test]
    fn a_new_agent_lets_nothing_of_the_old_one_out() {
        walk(Way::NewAgents);
    }

    #[test]
    fn accepting_all_first_lets_nothing_older_out() {
        walk(Way::AcceptedFirst);
    }
}
