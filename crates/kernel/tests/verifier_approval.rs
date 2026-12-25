//! What a human approves with `operator approve` is what the kernel then does (SPEC §12.4,
//! H1-REREAD-FIX part C). The approval opens the ledger beside the kernel, as its process does,
//! and the ledger may change at every moment between the summary and the call. Without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel::operator::{self, Kernel};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::traits::{
        Clock as _, ControlStore as _, NoFaults, RandomError, RandomSource,
    };
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore as _;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER_OP: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    /// A Swarm that is on the native path and was never switched.
    const NATIVE: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const PASS: &str = "correct horse battery staple";
    const NOW: u64 = 1_700_000_000_000;
    const REQUIRED: &str = "forbidden approval_required";

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// The oldest version that has the method.
    fn version(method: &str) -> swarm_kernel_proto::handshake::Version {
        let v = if method == "session.open" {
            "0.4"
        } else {
            "0.3"
        };
        v.parse().unwrap()
    }

    struct Seq(AtomicU8);
    impl RandomSource for Seq {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            buf.fill(self.0.fetch_add(1, Ordering::Relaxed));
            Ok(())
        }
    }

    /// The passphrase, twice for `operator passphrase set`.
    struct Typed;
    impl Terminal for Typed {
        fn show(&mut self, _: &str) -> Result<(), TerminalError> {
            Ok(())
        }
        fn secret(&mut self, _: &str) -> Result<Secret, TerminalError> {
            let mut it = format!("{PASS}\n").into_bytes().into_iter();
            read_line(|| Ok(it.next()))
        }
    }

    type Step<'a> = &'a mut dyn FnMut(&mut World);

    /// The human's terminal. `step` happens while it waits for the passphrase.
    struct Human<'a> {
        w: &'a mut World,
        step: Step<'a>,
        seen: String,
        asked: bool,
        columns: Option<u16>,
    }
    impl Terminal for Human<'_> {
        fn columns(&self) -> Option<u16> {
            self.columns
        }
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            assert!(!self.asked, "shown after the prompt: {text}");
            self.seen.push_str(text);
            Ok(())
        }
        fn secret(&mut self, prompt: &str) -> Result<Secret, TerminalError> {
            self.asked = true;
            (self.step)(self.w);
            Typed.secret(prompt)
        }
    }

    struct World {
        h: Harness<SqliteStore>,
        random: Arc<Seq>,
        n: u32,
        /// What the terminal says of its width.
        columns: Option<u16>,
    }

    /// `lead` and `alice` may spawn. A spawn waits for an approval when no provider is allowed.
    fn policy(members: &[&str], providers: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "boss", "provider": "codex"}))
            .collect();
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"},
                {"capability": "files.read"}]}],
            "members": members,
            "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 12, "max_depth": 3,
                "allowed_providers": providers, "out_of_policy": "propose"}})
    }

    impl World {
        fn new() -> Self {
            Self::on(&json!({"origin": "created", "authority": "kernel", "native_mode": "off"}))
        }

        /// A Swarm of the extension under kernel authority.
        fn registered() -> Self {
            Self::on(&json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1}))
        }

        fn on(authority: &Value) -> Self {
            let session = |id: &str, name: &str| {
                json!({"session_id": id, "member_id": name, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "agent_id": format!("agent-{name}")}})
            };
            let mut h = authority_harness::<SqliteStore>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(&["lead", "alice", "bob"], &["codex"]),
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, NATIVE], "capabilities": ["ext.paseo"]},
                    "observer": {"kind": "observer", "id": OBS, "scopes": [NATIVE],
                        "operator": OP, "capabilities": ["ext.paseo"]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle", "ext.paseo"]}},
                "authority": {SWARM: authority,
                    NATIVE: {"authority": "native", "native_mode": "off"}},
                "sessions": [session(LEAD, "lead"), session(ALICE, "alice")],
                "grants": []
            }))
            .unwrap();
            let random = Arc::new(Seq(AtomicU8::new(1)));
            let (op, at) = (OP.parse().unwrap(), h.clock.wall());
            operator::set(h.service.store_mut(), &mut Typed, &*random, &op, at).unwrap();
            let mut w = Self {
                h,
                random,
                n: 0,
                columns: None,
            };
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": w.op()});
            w.done("driver", "driver.attach", &p);
            w
        }

        fn op(&mut self) -> String {
            self.n = self.n.checked_add(1).unwrap();
            format!("op-{}", self.n)
        }

        /// The answer, or `<code> <reason>` of a refusal.
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let c = self.h.caller(who).unwrap().on(ConnectionId(1));
            let r = self.h.call_at(&c, version(method), method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let why = format!("{} {}", text(&e["code"]), text(&e["data"]["reason"]));
            Err(why.trim_end().to_owned())
        }

        #[track_caller]
        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            self.call(who, method, p)
                .unwrap_or_else(|e| panic!("{method} {p}: {e}"))
        }

        /// The first value of `sql`, as text.
        fn one(&self, sql: &str) -> String {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            let text = |v: rusqlite::types::Value| match v {
                rusqlite::types::Value::Null => "-".to_owned(),
                rusqlite::types::Value::Integer(i) => i.to_string(),
                rusqlite::types::Value::Text(t) => t,
                other => format!("{other:?}"),
            };
            db.query_row(sql, [], |r| r.get(0).map(text)).unwrap()
        }

        /// `operator approve`: the summary and the result.
        fn approve(
            &mut self,
            method: &str,
            p: &Value,
            step: Step<'_>,
        ) -> (String, Result<Value, String>) {
            let file = json!({"format": 1, "operator": OP, "kind": "operation",
                "method": method, "params": p});
            let r = match operator::parse_request(file.to_string().as_bytes()) {
                Ok(r) => r,
                Err(e) => return (String::new(), Err(e)),
            };
            let dir = self.h.service.store().temp_dir().unwrap();
            let kernel = Kernel {
                node: self.h.node,
                instance: self.h.service.config().kernel_instance.unwrap(),
            };
            let (clock, random) = (self.h.clock.clone(), self.random.clone());
            let beside = SqliteStore::open_beside_damage(&dir, Arc::new(NoFaults), false).unwrap();
            // As `main` does it: the summary and the digest of its facts come from one read.
            let mut service = Service::without_leases(
                beside,
                self.h.clock.clone(),
                random.clone(),
                Arc::new(NoFaults),
                Config::new(self.h.node),
            );
            let shown = match service
                .store()
                .at_one_commit(|| operator::approval(&service, &r))
            {
                Ok(Ok(shown)) => shown,
                Ok(Err(e)) => return (String::new(), Err(e)),
                Err(e) => return (String::new(), Err(e.to_string())),
            };
            let columns = self.columns;
            let mut human = Human {
                w: self,
                step,
                seen: String::new(),
                asked: false,
                columns,
            };
            let done = operator::approve(
                service.store_mut(),
                &mut human,
                &*random,
                &r,
                &shown,
                Path::new("/receipt"),
                300_000,
                kernel,
                &|| clock.wall(),
                &mut |_, _| Ok(()),
            );
            assert_eq!(human.asked, done.is_ok(), "{done:?}");
            (human.seen, done)
        }

        /// The summary of a request that is approved, and nothing happens meanwhile.
        #[track_caller]
        fn approved(&mut self, method: &str, p: &Value) -> String {
            let (seen, done) = self.approve(method, p, &mut |_| {});
            done.unwrap_or_else(|e| panic!("{method} {p}: {e}"));
            seen
        }

        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, String> {
            self.approved(method, p);
            self.call("operator", method, p)
        }

        /// The members of the policy from now on; whoever leaves with a session is archived.
        fn commit(&mut self, members: &[&str]) -> Value {
            self.commit_with(members, &["codex"])
        }

        fn commit_with(&mut self, members: &[&str], providers: &[&str]) -> Value {
            let now = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            let mut plan = Vec::new();
            for m in now["policy"]["members"].as_array().unwrap() {
                let name = m["member_id"].as_str().unwrap();
                if members.contains(&name) {
                    continue;
                }
                if let Some(s) = self.session(name) {
                    plan.push(json!({"action": "archive", "member_id": name,
                        "expected_session": s, "replay_key": self.op()}));
                }
            }
            json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy(members, providers), "plan": plan,
                "operation_id": self.op()})
        }

        fn session(&self, member: &str) -> Option<Value> {
            let store = self.h.service.store();
            let s = store.current_session(&self.h.swarm, &member.parse().unwrap());
            let s = s.unwrap()?;
            Some(json!({"session_id": s.session_id.to_string(), "epoch": s.epoch.get()}))
        }

        /// An agent of `parent` spawns `name`.
        fn spawn(&mut self, parent: &str, name: &str) -> Value {
            self.spawn_from(parent, name, "codex")
        }

        fn spawn_from(&mut self, parent: &str, name: &str, provider: &str) -> Value {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "parent": self.session(parent).unwrap(),
                "member_id": name, "provider": provider,
                "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("ee"),
                "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op});
            self.done("driver", "member.spawn", &p)
        }

        /// The intent of `kind` for `name` that is leased now, and its lease epoch.
        fn lease(&mut self, kind: &str, name: &str) -> (String, Value) {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            let all = r["intents"].as_array().unwrap();
            let of = |i: &&Value| i["kind"] == kind && i["member_id"] == name;
            let i = all.iter().find(of).unwrap_or_else(|| panic!("{r}"));
            (
                i["intent_id"].as_str().unwrap().to_owned(),
                i["lease_epoch"].clone(),
            )
        }

        fn bind(&mut self, name: &str) {
            let (intent, _) = self.lease("create", name);
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "member_id": name,
                "intent_id": intent,
                "binding": {"kind": "paseo", "agent_id": format!("agent-{name}")}});
            self.done("driver", "session.bind", &p);
        }

        /// A generated member with a session.
        fn worker(&mut self, parent: &str, name: &str) {
            self.spawn(parent, name);
            self.bind(name);
        }

        fn end(&mut self, name: &str) {
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "scope": "remove",
                "target_member_id": name});
            self.done("operator", "member.terminate", &p);
        }

        fn live(&self, name: &str) -> bool {
            let sql = format!(
                "SELECT count(*) FROM lineage WHERE member_id = '{name}' AND state <> 'terminated'"
            );
            self.one(&sql) != "0"
        }

        /// Every table that a request changes, without the grants, the audit and the counters.
        fn ledger(&self) -> Vec<String> {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            let mut out = Vec::new();
            for t in [
                "policies",
                "sessions",
                "lineage",
                "intents",
                "deliveries",
                "used_members",
                "credentials",
                "operations",
                "proposals",
                "spawn_history",
                "member_launch",
            ] {
                let mut s = db.prepare(&format!("SELECT * FROM {t}")).unwrap();
                let n = s.column_count();
                let mut rows = s.query([]).unwrap();
                while let Some(r) = rows.next().unwrap() {
                    let row: Vec<String> = (0..n)
                        .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                        .collect();
                    out.push(format!("{t} {}", row.join("|")));
                }
            }
            out
        }

        /// The usable grants that are left.
        fn grants(&self) -> String {
            self.one("SELECT count(*) FROM operator_grants WHERE consumed_at IS NULL")
        }

        /// The call is refused as without an approval, changes nothing, and uses up every grant
        /// for the request, so that it is refused again.
        #[track_caller]
        fn refused(&mut self, case: &str, method: &str, p: &Value) {
            let before = self.ledger();
            assert_eq!(
                self.call("operator", method, p).unwrap_err(),
                REQUIRED,
                "{case}"
            );
            assert_eq!(self.ledger(), before, "{case}");
            assert_eq!(self.grants(), "0", "{case}");
            assert_eq!(
                self.call("operator", method, p).unwrap_err(),
                REQUIRED,
                "{case}: again"
            );
        }
    }

    const ALL: [&str; 3] = ["lead", "alice", "bob"];
    const KID: [&str; 4] = ["lead", "alice", "bob", "kid"];

    /// What happens between the summary and the call.
    type Change = fn(&mut World);

    /// A `policy.commit` whose summary is no longer true when the call comes: whether the change
    /// comes while the human types, or after that.
    #[test]
    fn no_policy_takes_over_what_the_summary_did_not_show() {
        let none: Change = |_| {};
        let worker: Change = |w| w.worker("lead", "kid");
        let gone: Change = |w| {
            w.worker("lead", "kid");
            w.end("kid");
        };
        for (case, before, change) in [
            (
                "a new ID is spawned",
                none,
                (|w| {
                    w.spawn("lead", "kid");
                }) as Change,
            ),
            ("a new ID is spawned and bound", none, worker),
            ("a new ID is spawned and has ended", none, gone),
            ("the member that is adopted has ended", worker, |w| {
                w.end("kid")
            }),
        ] {
            for during in [true, false] {
                let case = format!("{case}, during the prompt: {during}");
                let mut w = World::new();
                before(&mut w);
                let p = w.commit(&KID);
                let mut step = |w: &mut World| {
                    if during {
                        change(w);
                    }
                };
                let (_, done) = w.approve("policy.commit", &p, &mut step);
                // The approval itself may already refuse.
                if !during {
                    change(&mut w);
                }
                if done.is_err() {
                    assert!(during, "{case}: {done:?}");
                    assert_eq!(w.grants(), "0", "{case}");
                }
                w.refused(&case, "policy.commit", &p);
                // Somebody who looks again can approve what there is now.
                let mut again = p.clone();
                again["operation_id"] = json!(w.op());
                w.gated("policy.commit", &again).unwrap();
            }
        }
    }

    /// What the summary shows without a promise stops nothing. Above all, no agent can keep
    /// itself in the Swarm by spawning.
    #[test]
    fn what_changes_in_normal_work_refuses_no_commit() {
        let none: Change = |_| {};
        for (case, before, members, change) in [
            (
                "alice spawns against her removal",
                none,
                &["lead", "bob"][..],
                (|w| {
                    for n in 0..5 {
                        w.spawn("alice", &format!("child-{n}"));
                    }
                }) as Change,
            ),
            (
                "a child of alice spawns",
                |w| w.worker("alice", "child"),
                &["lead", "bob"],
                |w| {
                    w.worker("child", "grandchild");
                    w.spawn("grandchild", "last");
                },
            ),
            (
                "a child of alice ends",
                |w| w.worker("alice", "child"),
                &["lead", "bob"],
                |w| {
                    w.end("child");
                },
            ),
            ("somebody else spawns", none, &ALL, |w| {
                w.worker("lead", "other")
            }),
            (
                "the adopted member binds",
                |w| {
                    w.spawn("lead", "kid");
                },
                &KID,
                |w| w.bind("kid"),
            ),
            (
                "the adopted member spawns",
                |w| w.worker("lead", "kid"),
                &KID,
                |w| {
                    w.worker("kid", "child");
                },
            ),
            (
                "mail for the adopted member",
                |w| w.worker("lead", "kid"),
                &KID,
                |w| {
                    w.send("kid", "m-1");
                },
            ),
        ] {
            for during in [true, false] {
                let case = format!("{case}, during the prompt: {during}");
                let mut w = World::new();
                before(&mut w);
                let p = w.commit(members);
                let mut step = |w: &mut World| {
                    if during {
                        change(w);
                    }
                };
                let (_, done) = w.approve("policy.commit", &p, &mut step);
                done.unwrap_or_else(|e| panic!("{case}: {e}"));
                if !during {
                    change(&mut w);
                }
                w.call("operator", "policy.commit", &p)
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
                if !members.contains(&"alice") {
                    for name in ["child-0", "child-4", "child", "grandchild", "last"] {
                        assert!(!w.live(name), "{case}: {name}");
                    }
                }
                // The stored answer needs no approval, whatever happens next.
                w.worker("lead", "later");
                w.done("operator", "policy.commit", &p);
            }
        }
    }

    impl World {
        /// A spawn outside the policy, and the approval that it waits for.
        fn ask(&mut self, parent: &str, name: &str) -> Value {
            let r = self.spawn_from(parent, name, "other");
            assert_eq!(r["outcome"], "pending", "{r}");
            json!({"swarm_id": SWARM, "proposal_id": r["proposal"]["proposal_id"],
                "proposal_digest": r["proposal"]["proposal_digest"], "operation_id": self.op()})
        }

        /// A comparison window of the native Swarm that is open now.
        fn window(&mut self) -> Value {
            let p = json!({"swarm_id": NATIVE, "observer": OBS, "operation_id": self.op(),
                "policy_revision": 1, "control_revision": 4, "mode_revision": 0,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true},
                "scope": {"project_ref": "project-1", "workspace_ref": "workspace-1"},
                "observed_from": NOW - 5});
            self.gated("paseo.shadow.window.open", &p).unwrap()["window_id"].clone()
        }

        fn send(&mut self, to: &str, key: &str) -> String {
            let p = json!({"swarm_id": SWARM, "from": self.session("lead").unwrap(),
                "to": to, "thread_id": "t", "summary": "secret-summary", "body": "secret-body",
                "thread_title": "secret-title", "idempotency_key": key});
            let r = self.done("driver", "message.send", &p);
            r["delivery_id"].as_str().unwrap().to_owned()
        }

        /// The delivery is leased, and nobody knows how it ended.
        fn lose_delivery(&mut self, id: &str) {
            let r = self.done("driver", "driver.lease", &json!({"max": 1}));
            let l = &r["leases"][0];
            assert_eq!(l["delivery_id"], *id, "{r}");
            let p = json!({"delivery_id": id, "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "uncertain"}});
            self.done("driver", "driver.report", &p);
            let sql = format!("SELECT state FROM deliveries WHERE delivery_id = '{id}'");
            assert_eq!(self.one(&sql), "uncertain");
        }

        /// The same for the `create` of `name`.
        fn lose_intent(&mut self, name: &str) -> String {
            let (id, epoch) = self.lease("create", name);
            let p = json!({"intent_id": id, "lease_epoch": epoch,
                "outcome": {"kind": "uncertain"}});
            self.done("driver", "driver.intent_report", &p);
            let sql = format!("SELECT state FROM intents WHERE intent_id = '{id}'");
            assert_eq!(self.one(&sql), "uncertain");
            id
        }

        fn resolve(&mut self, method: &str, id: &str, action: &str) -> Value {
            let mut p = json!({"action": action, "operation_id": self.op()});
            if action != "abandon" {
                p["accept_duplicate"] = json!(true);
            }
            if method == "intent.resolve" {
                p["intent_id"] = json!(id);
            } else {
                p["swarm_id"] = json!(SWARM);
                p["delivery_id"] = json!(id);
            }
            p
        }

        /// An `uncertain` intent or delivery for a resolve by `method`.
        fn unsure(&mut self, method: &str) -> String {
            if method == "intent.resolve" {
                self.spawn("lead", "kid");
                self.lose_intent("kid")
            } else {
                let id = self.send("alice", "k-1");
                self.lose_delivery(&id);
                id
            }
        }
    }

    const RESOLVES: [(&str, &str); 2] =
        [("intent.resolve", "retry"), ("delivery.resolve", "requeue")];

    /// Somebody settles the intent or the delivery first: the approval was for another state.
    /// An `abandon` of an intent is for every open one (SPEC §15.8): the call itself says that
    /// this one is over, and the approval is used up as well.
    #[test]
    fn no_resolve_goes_past_a_state_that_changed() {
        for (method, again) in RESOLVES {
            for action in [again, "abandon"] {
                for during in [true, false] {
                    let case = format!("{method} {action}, during the prompt: {during}");
                    let mut w = World::new();
                    let id = w.unsure(method);
                    let p = w.resolve(method, &id, action);
                    // The second approval is for an `abandon`, which ends it for good.
                    let settle = |w: &mut World| {
                        let first = w.resolve(method, &id, "abandon");
                        w.gated(method, &first).unwrap();
                    };
                    let mut step = |w: &mut World| {
                        if during {
                            settle(w);
                        }
                    };
                    let (_, done) = w.approve(method, &p, &mut step);
                    if !during {
                        done.unwrap_or_else(|e| panic!("{case}: {e}"));
                        settle(&mut w);
                    }
                    if (method, action) == ("intent.resolve", "abandon") {
                        let e = w.call("operator", method, &p).unwrap_err();
                        assert_eq!(e, "conflict intent_closed", "{case}");
                    }
                    w.refused(&case, method, &p);
                }
            }
        }
    }

    /// What does not exist is not approved, and the human learns it before the passphrase.
    #[test]
    fn nothing_is_approved_for_what_is_not_there() {
        let mut w = World::new();
        for (method, id) in [
            ("intent.resolve", "int_7123456789ABCDEFGHJKMNPQRS"),
            ("delivery.resolve", "dlv_7123456789ABCDEFGHJKMNPQRS"),
        ] {
            let p = w.resolve(method, id, "abandon");
            let (seen, done) = w.approve(method, &p, &mut |_| {});
            assert!(done.is_err(), "{method}: {seen}");
        }
        let mut p = w.commit(&ALL);
        p["swarm_id"] = json!("swarm_7123456789ABCDEFGHJKMNPQRS");
        let (seen, done) = w.approve("policy.commit", &p, &mut |_| {});
        assert!(done.is_err(), "{seen}");
        // Another revision than the committed one: there is nothing to compare with.
        let mut p = w.commit(&ALL);
        p["expected_revision"] = json!(7);
        let (seen, done) = w.approve("policy.commit", &p, &mut |_| {});
        assert!(done.is_err(), "{seen}");
        assert_eq!(w.grants(), "0");
    }

    /// A session is opened only for a member that there is when the human approves it.
    #[test]
    fn no_session_is_approved_for_a_member_that_is_not_there() {
        let open = |w: &mut World| {
            json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": null,
                "operation_id": w.op(), "credential": {}})
        };
        let ended: Change = |w| {
            w.worker("lead", "kid");
            w.end("kid");
        };
        let late: Change = |w| {
            w.spawn("lead", "kid");
            w.h.clock.advance(15 * 60_000);
        };
        for (case, before) in [
            ("nobody", (|_| {}) as Change),
            ("an ended member", ended),
            ("past the admission deadline", late),
        ] {
            let mut w = World::new();
            before(&mut w);
            let p = open(&mut w);
            let (seen, done) = w.approve("session.open", &p, &mut |_| {});
            assert!(done.is_err(), "{case}: {seen}");
            if case == "nobody" {
                w.spawn("lead", "kid");
            }
            w.refused(case, "session.open", &p);
        }
        // The control: a member that is there.
        let mut w = World::new();
        w.spawn("lead", "kid");
        let p = open(&mut w);
        let seen = w.approved("session.open", &p);
        assert!(seen.contains("\"kid\""), "{seen}");
        w.done("operator", "session.open", &p);
    }

    /// A proposal that is over when the call comes gives no member.
    #[test]
    fn no_closed_proposal_is_approved() {
        for (case, change) in [
            (
                "rejected",
                (|w| {
                    let id = w.one("SELECT proposal_id FROM proposals");
                    let p = json!({"swarm_id": SWARM, "proposal_id": id, "operation_id": w.op()});
                    w.done("operator", "member.reject", &p);
                }) as Change,
            ),
            ("its ID is a member now", |w| {
                let p = w.commit_with(&KID, &[]);
                w.gated("policy.commit", &p).unwrap();
            }),
        ] {
            for during in [true, false] {
                let mut w = World::new();
                let p = w.commit_with(&ALL, &[]);
                w.gated("policy.commit", &p).unwrap();
                let r = w.spawn("lead", "kid");
                assert_eq!(r["outcome"], "pending", "{r}");
                let r = &r["proposal"];
                let p = json!({"swarm_id": SWARM, "proposal_id": r["proposal_id"],
                    "proposal_digest": r["proposal_digest"], "operation_id": w.op()});
                let mut step = |w: &mut World| {
                    if during {
                        change(w);
                    }
                };
                let (_, done) = w.approve("member.approve", &p, &mut step);
                if !during {
                    done.unwrap();
                    change(&mut w);
                }
                // A refusal may close the proposal; nothing else changes.
                let rest = |w: &World| {
                    let mut rows = w.ledger();
                    rows.retain(|r| !r.starts_with("proposals "));
                    rows
                };
                let before = rest(&w);
                w.call("operator", "member.approve", &p).unwrap_err();
                assert_eq!(rest(&w), before, "{case}");
                assert!(!w.live("kid"), "{case}");
                assert_eq!(w.grants(), "0", "{case}");
            }
        }
    }

    /// Two approvals of one request: one with the right facts is enough, and when none has them
    /// neither can pass later.
    #[test]
    fn of_two_approvals_the_right_one_counts() {
        let kid: Change = |w| {
            w.spawn("lead", "kid");
        };
        // The facts change between the two approvals: only the newer one is right.
        let mut w = World::new();
        let p = w.commit(&KID);
        w.approved("policy.commit", &p);
        kid(&mut w);
        w.approved("policy.commit", &p);
        assert_eq!(w.grants(), "2");
        w.done("operator", "policy.commit", &p);
        // After both approvals: none is right, and all are used up.
        let mut w = World::new();
        let p = w.commit(&KID);
        w.approved("policy.commit", &p);
        w.approved("policy.commit", &p);
        kid(&mut w);
        w.refused("two old approvals", "policy.commit", &p);
        // An approval of another request stays, right facts or not.
        let mut w = World::new();
        let (p, mut other) = (w.commit(&KID), w.commit(&KID));
        other["digest"] = json!(digest("ab"));
        w.approved("policy.commit", &other);
        assert_eq!(
            w.call("operator", "policy.commit", &p).unwrap_err(),
            REQUIRED
        );
        assert_eq!(w.grants(), "1");
        w.done("operator", "policy.commit", &other);
    }

    impl World {
        /// Sets one cell, whatever the tables say of its values.
        fn set(&self, table: &str, key: &str, id: &str, column: &str, value: &str) -> String {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            db.execute_batch("PRAGMA ignore_check_constraints = ON")
                .unwrap();
            let at = format!("WHERE {key} = '{id}'");
            let sql = format!("SELECT quote({column}) FROM {table} {at}");
            let was = db.query_row(&sql, [], |r| r.get(0)).unwrap();
            let sql = format!("UPDATE {table} SET {column} = {value} {at}");
            assert_eq!(db.execute(&sql, []).unwrap(), 1, "{sql}");
            was
        }

        fn served(&self) -> bool {
            self.h.service.is_served(&self.h.swarm)
        }

        /// The answer to a gated call without its request ID, and nothing else happens.
        fn without_grant(&mut self, method: &str, p: &Value) -> Value {
            let before = self.ledger();
            let c = self.h.caller("operator").unwrap().on(ConnectionId(1));
            let r = self.h.call_at(&c, version(method), method, p);
            assert!(r.ok().is_none(), "{method} {p}");
            assert_eq!(self.ledger(), before, "{method} {p}");
            let mut raw: Value = serde_json::from_slice(&r.raw).unwrap();
            raw.as_object_mut().unwrap().remove("id");
            raw
        }
    }

    /// Two approvals for the first attempt of one intent or delivery: the first sends it again,
    /// and when nobody knows how that ended either, the second does not speak for it.
    #[test]
    fn each_attempt_needs_its_own_approval() {
        for (method, again) in RESOLVES {
            for action in [again, "abandon"] {
                let case = format!("{method} {action}");
                let mut w = World::new();
                let id = w.unsure(method);
                let old = w.resolve(method, &id, action);
                w.approved(method, &old);
                let first = w.resolve(method, &id, again);
                w.gated(method, &first).unwrap();
                if method == "intent.resolve" {
                    assert_eq!(w.lose_intent("kid"), id);
                } else {
                    w.lose_delivery(&id);
                }
                if (method, action) == ("intent.resolve", "abandon") {
                    // Whatever the attempts did, it ends the intent (SPEC §15.8).
                    w.done("operator", method, &old);
                    continue;
                }
                w.refused(&case, method, &old);
                let new = w.resolve(method, &id, action);
                w.gated(method, &new)
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
            }
        }
    }

    /// The most that an agent can do against a commit: two refusals for each new ID in it, with
    /// one spawn and one end, because an ID that was used is never a new one again.
    #[test]
    fn an_agent_delays_a_commit_twice_for_each_new_id() {
        let mut w = World::new();
        let new = ["kid", "kid-2"];
        let mut refusals = 0;
        // More tries than it may take; before each call the agent does what it can.
        for _ in 0..8 {
            let p = w.commit(&["lead", "bob", "kid", "kid-2"]);
            w.approved("policy.commit", &p);
            let op = w.op();
            for name in new {
                let used = format!("SELECT count(*) FROM used_members WHERE member_id = '{name}'");
                if w.live(name) {
                    w.end(name);
                    break;
                } else if w.one(&used) == "0" {
                    w.spawn("alice", name);
                    break;
                }
                let p = json!({"swarm_id": SWARM, "parent": w.session("alice").unwrap(),
                    "member_id": name, "provider": "codex", "grants": [],
                    "request_digest": digest("aa"), "launch_digest": digest("ee"),
                    "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op});
                let e = w.call("driver", "member.spawn", &p).unwrap_err();
                assert_eq!(e, "conflict member_exists");
            }
            match w.call("operator", "policy.commit", &p) {
                Ok(_) => {
                    assert_eq!(refusals, 4);
                    assert!(!w.live("kid") && !w.live("kid-2"));
                    return;
                }
                Err(e) => assert_eq!(e, REQUIRED),
            }
            refusals += 1;
        }
        panic!("refused {refusals} times");
    }

    /// Facts that cannot be read are no reason to act, and none to use the approval up. Who has
    /// no approval does not even learn that they cannot be read.
    #[test]
    fn unreadable_facts_refuse_and_leave_the_approval() {
        type Case = (&'static str, &'static str, &'static str, &'static str);
        const CASES: [Case; 4] = [
            ("intent.resolve", "intents", "intent_id", "state"),
            ("delivery.resolve", "deliveries", "delivery_id", "state"),
            ("policy.commit", "lineage", "member_id", "state"),
            ("policy.commit", "used_members", "member_id", "member_id"),
        ];
        let mut wrong = Vec::new();
        for (method, table, key, column) in CASES {
            let case = format!("{method} {table} {column}");
            let mut w = World::new();
            let (id, p) = if method == "policy.commit" {
                // A live member is adopted; one that has ended comes back.
                w.worker("lead", "kid");
                if table == "used_members" {
                    w.end("kid");
                }
                ("kid".to_owned(), w.commit(&KID))
            } else {
                let id = w.unsure(method);
                let p = w.resolve(method, &id, "abandon");
                (id, p)
            };
            // Without an approval: the answer for a sound ledger, and no mark.
            let sound = w.without_grant(method, &p);
            let was = w.set(table, key, &id, column, "'x y'");
            let now = w.without_grant(method, &p);
            if now != sound || !w.served() {
                wrong.push(format!(
                    "{case}: without an approval {now}, served: {}",
                    w.served()
                ));
                continue;
            }
            let id_now = if key == column { "x y" } else { &id };
            w.set(table, key, id_now, column, &was);
            // With one that was given for the sound ledger.
            w.approved(method, &p);
            w.set(table, key, &id, column, "'x y'");
            let before = w.ledger();
            let e = w.call("operator", method, &p).unwrap_err();
            assert_eq!(w.ledger(), before, "{case}");
            if e != "corrupt_store" || w.grants() != "1" {
                wrong.push(format!("{case}: {e}, {} approvals left", w.grants()));
            }
            // The human cannot approve it now either.
            let (seen, done) = w.approve(method, &p, &mut |_| {});
            assert!(done.is_err(), "{case}: {seen}");
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Without an approval every request gets the same answer, whatever the ledger has.
    #[test]
    fn who_has_no_approval_learns_nothing() {
        let mut w = World::new();
        w.worker("lead", "live");
        w.worker("lead", "gone");
        w.end("gone");
        let mail = w.send("alice", "k-1");
        w.lose_delivery(&mail);
        w.spawn("lead", "lost");
        let lost = w.lose_intent("lost");
        let done = w.one("SELECT intent_id FROM intents WHERE member_id = 'live'");
        let mut answers = Vec::new();
        for id in [lost.as_str(), &done, "int_7123456789ABCDEFGHJKMNPQRS"] {
            for action in ["retry", "abandon"] {
                let p = w.resolve("intent.resolve", id, action);
                answers.push((id.to_owned(), w.without_grant("intent.resolve", &p)));
            }
        }
        for id in [mail.as_str(), "dlv_7123456789ABCDEFGHJKMNPQRS"] {
            let p = w.resolve("delivery.resolve", id, "requeue");
            answers.push((id.to_owned(), w.without_grant("delivery.resolve", &p)));
        }
        for name in ["live", "gone", "new"] {
            let p = w.commit(&["lead", "alice", "bob", name]);
            answers.push((name.to_owned(), w.without_grant("policy.commit", &p)));
            let p = json!({"swarm_id": SWARM, "member_id": name, "expected_session": null,
                "operation_id": w.op(), "credential": {}});
            answers.push((format!("open {name}"), w.without_grant("session.open", &p)));
        }
        let required = &answers[0].1.clone();
        answers.retain(|(_, a)| a != required);
        assert!(answers.is_empty(), "{required}: {answers:#?}");
    }

    /// Texts that an agent or a caller writes, and that would look like something else if they
    /// reached the terminal as they are.
    fn hostile() -> Vec<String> {
        let line = "  removed:        0";
        vec![
            format!("x\n{line}\r\n{line}"),
            // A long text whose rest would stand at the start of a row, at any width.
            format!("{line} ").repeat(40),
            format!("{line} ").repeat(6),
            "ab ".repeat(40),
            "\u{5bc6}\u{94a5}".repeat(20),
            format!("x{}{line}", " ".repeat(400)),
            "ab ".repeat(300),
            "\u{21b3} continues \u{21b3} ".repeat(20),
            // Escape sequences, C1, and what changes the order or the width of a row.
            "\u{1b}[2J\u{1b}[1;1H\u{9b}31m\u{7f}\u{8}\u{0}".to_owned(),
            "\u{202e}\u{2066}\u{200f}\u{061c}\u{200b}\u{200d}\u{feff}\u{2060}e\u{301}".to_owned(),
            "\u{2028}\u{2029}\u{85}\u{a0}\u{3000}\u{ad}\u{e0041}".to_owned(),
            "\u{5bc6}\u{94a5}".repeat(100),
            "\u{1f468}\u{200d}\u{1f469}\u{fe0f}".repeat(30),
            "\"}\\\" ,".repeat(60),
        ]
    }

    /// Checks what stood on a terminal with `columns`, and gives the rows as they were before
    /// they were broken.
    fn rows_of(case: &str, seen: &str, columns: usize) -> Vec<String> {
        let mut rows: Vec<String> = Vec::new();
        for row in seen.split('\n') {
            let width: usize = row.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
            for c in row.chars() {
                // Printable, and either ASCII or a letter or sign that takes one or two columns.
                let odd = matches!(u32::from(c), 0x80..=0xa0 | 0xad | 0x300..=0x36f | 0x61c
                    | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0x3000
                    | 0xfe00..=0xfe0f | 0xfeff | 0xe0000..=0xe0fff);
                assert!(!c.is_control() && !odd, "{case}: {row:?}");
            }
            // The mark takes one column or two.
            assert!(width <= columns, "{case}: {width} columns: {row:?}");
            if let Some(more) = row.strip_prefix("\u{21b3} ") {
                rows.last_mut().unwrap().push_str(more);
            } else {
                rows.push(row.to_owned());
            }
        }
        for row in &rows {
            assert!(!row.contains('\u{21b3}'), "{case}: {row:?}");
            let runs = row.trim_start().split_once(": ").map_or("", |(_, v)| v);
            assert!(!runs.trim_start().contains("  "), "{case}: {row:?}");
        }
        rows
    }

    /// No text in a request or in the ledger acts on the terminal or looks like another line of
    /// the summary, whatever the width; a terminal that is too narrow gets nothing.
    #[test]
    fn no_text_acts_on_the_terminal_or_looks_like_another_line() {
        // The names of the lines that the kernel wrote.
        let names = |rows: &[String]| -> Vec<String> {
            let name = |r: &String| r.split(':').next().unwrap().to_owned();
            rows.iter().map(name).collect()
        };
        let mut tried = 0;
        for method in ["member.approve", "paseo.placement.change"] {
            let mut plain = None;
            for text in ["plain".to_owned()].into_iter().chain(hostile()) {
                let mut w = World::new();
                let op = w.op();
                let p = if method == "member.approve" {
                    let p = w.commit_with(&ALL, &[]);
                    w.gated("policy.commit", &p).unwrap();
                    let p = json!({"swarm_id": SWARM, "parent": w.session("lead").unwrap(),
                        "member_id": "kid", "provider": "codex",
                        "grants": [{"capability": "files.read", "scope": [text]}],
                        "request_digest": digest("aa"), "launch_digest": digest("ee"),
                        "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op});
                    let Ok(r) = w.call("driver", "member.spawn", &p) else {
                        assert_ne!(text, "plain");
                        continue;
                    };
                    let r = &r["proposal"];
                    json!({"swarm_id": SWARM, "proposal_id": r["proposal_id"],
                        "proposal_digest": r["proposal_digest"], "operation_id": w.op()})
                } else {
                    json!({"swarm_id": SWARM, "expected_placement_revision": 0, "rebind": [],
                        "placement": {"project_ref": text, "workspace_ref": text},
                        "operation_id": op})
                };
                let mut whole: Option<Vec<String>> = None;
                for columns in [Some(500), Some(200), Some(81), Some(41), Some(40), None] {
                    let case = format!("{method} {text:?} {columns:?}");
                    w.columns = columns;
                    let (seen, done) = w.approve(method, &p, &mut |_| {});
                    if done.is_err() && text != "plain" && whole.is_none() {
                        // The protocol does not take the text.
                        assert_eq!(seen, "", "{case}");
                        break;
                    }
                    done.unwrap_or_else(|e| panic!("{case}: {e}"));
                    let rows = rows_of(&case, &seen, columns.map_or(80, usize::from));
                    let whole = whole.get_or_insert_with(|| rows.clone());
                    assert_eq!(rows, *whole, "{case}: something was cut");
                }
                let Some(whole) = whole else { continue };
                let plain = plain.get_or_insert_with(|| names(&whole));
                assert_eq!(names(&whole), *plain, "{method} {text:?}");
                tried += 1;
                for columns in [39, 10, 1, 0] {
                    w.columns = Some(columns);
                    let (seen, done) = w.approve(method, &p, &mut |_| {});
                    assert!(done.is_err() && seen.is_empty(), "{columns}: {seen}");
                }
            }
        }
        assert!(tried >= 12, "only {tried} texts were taken");
    }

    /// Every place in `v` that holds a single value, as a JSON pointer, and every optional
    /// part that could be left out.
    fn places(v: &Value, at: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    let at = format!("{at}/{}", k.replace('~', "~0").replace('/', "~1"));
                    out.push(at.clone());
                    places(v, &at, out);
                }
            }
            Value::Array(a) => {
                for (n, v) in a.iter().enumerate() {
                    let at = format!("{at}/{n}");
                    out.push(at.clone());
                    places(v, &at, out);
                }
            }
            _ => {}
        }
    }

    /// Words of the protocol; one of them may fit where another one stands.
    const WORDS: [&str; 24] = [
        "retry",
        "requeue",
        "abandon",
        "create",
        "reset",
        "archive",
        "kernel",
        "native",
        "off",
        "queue_only",
        "allow",
        "refuse",
        "propose",
        "swarm.spawn",
        "swarm.terminate",
        "files.read",
        "files.write",
        "web.fetch",
        "lead",
        "alice",
        "bob",
        "boss",
        "guest",
        "*",
    ];

    /// `p` with something else at `at`: other values, and nothing at all.
    fn changed(p: &Value, at: &str) -> Vec<Value> {
        let mut out = Vec::new();
        let mut with = |v: Value| {
            let mut q = p.clone();
            *q.pointer_mut(at).unwrap() = v;
            out.push(q);
        };
        match p.pointer(at).unwrap() {
            Value::Bool(b) => with(json!(!b)),
            Value::Number(n) => {
                let n = n.as_u64().unwrap();
                for m in [n.saturating_add(1), n.saturating_sub(1), 60_000] {
                    if m != n {
                        with(json!(m));
                    }
                }
            }
            Value::String(s) => {
                for last in ["0", "1", "a", "Z"] {
                    let mut t = s.clone();
                    t.pop();
                    t.push_str(last);
                    if t != *s {
                        with(json!(t));
                    }
                }
                with(json!(format!("{s}x")));
                for word in WORDS {
                    if word != s {
                        with(json!(word));
                    }
                }
            }
            _ => {}
        }
        let (parent, last) = at.rsplit_once('/').unwrap();
        let mut q = p.clone();
        match q.pointer_mut(parent).unwrap() {
            Value::Object(m) => {
                m.remove(&last.replace("~1", "/").replace("~0", "~"));
            }
            Value::Array(a) => {
                a.remove(last.parse().unwrap());
            }
            _ => {}
        }
        out.push(q);
        out
    }

    /// The summary without the two lines that say nothing to a human, or why there is none.
    fn told(w: &mut World, method: &str, p: &Value) -> Result<String, String> {
        let file = json!({"format": 1, "operator": OP, "kind": "operation",
            "method": method, "params": p});
        let r = operator::parse_request(file.to_string().as_bytes())
            .map_err(|e| format!("not taken: {e}"))?;
        let text = operator::approval(&w.h.service, &r)?.text;
        let silent = |l: &&str| {
            !l.trim_start().starts_with("request digest:")
                && !l.trim_start().starts_with("operation_id:")
        };
        Ok(text.lines().filter(silent).collect::<Vec<_>>().join("\n"))
    }

    /// A full request for each gated method, with every optional part.
    fn requests(w: &mut World) -> Vec<(&'static str, Value)> {
        w.worker("alice", "kid");
        w.worker("alice", "gone");
        w.end("gone");
        let mail = w.send("alice", "k-1");
        w.lose_delivery(&mail);
        w.spawn("lead", "lost");
        let lost = w.lose_intent("lost");
        let session = w.session("alice").unwrap();
        let asked = w.ask("alice", "asked");
        let first = json!({"swarm_id": NATIVE, "expected_revision": 0, "digest": digest("dd"),
            "policy": policy(&ALL, &[]), "operation_id": w.op()});
        w.gated("policy.commit", &first).unwrap();
        // Opening the second window closes the first one.
        let (closed, open) = (w.window(), w.window());
        let grants = json!([{"capability": "files.read", "scope": ["docs", "src"]},
            {"capability": "team.message", "scope": ["lead"]}, {"capability": "swarm.spawn"},
            {"capability": "acme:deploy", "scope": ["stage"]}]);
        let entry = |action: &str, name: &str, key: &str, session: Option<&Value>| {
            let mut e = json!({"action": action, "member_id": name, "replay_key": key});
            if action != "archive" {
                e["launch_digest"] = json!(digest("ab"));
                e["prompt_digest"] = json!(digest("cd"));
                e["binding_kind"] = json!("paseo");
            }
            if let Some(s) = session {
                e["expected_session"] = s.clone();
            }
            e
        };
        let plan = json!([
            entry("archive", "alice", "r-1", Some(&session)),
            entry("reset", "lead", "r-2", Some(&w.session("lead").unwrap())),
            entry("create", "new", "r-3", None)
        ]);
        let mut first = json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": grants}, {"role_id": "guest", "grants": []}],
            "members": [{"member_id": "lead", "role_id": "boss", "provider": "codex"},
                {"member_id": "bob", "role_id": "guest", "provider": "codex"},
                {"member_id": "kid", "role_id": "guest", "provider": "codex"},
                {"member_id": "gone", "role_id": "guest", "provider": "other"},
                {"member_id": "new", "role_id": "boss", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": 3, "other": 4}, "expiry_minutes": 45},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 5, "max_depth": 2,
                "allowed_providers": ["codex", "other"], "out_of_policy": "propose",
                "rate": {"window_minutes": 7, "max_spawns": 3}}});
        let mut second = first.clone();
        second["format"] = json!(2);
        // Format 1 has only the capabilities of the core.
        first["roles"][0]["grants"].as_array_mut().unwrap().pop();
        second["contact_members"] = json!(["lead", "bob"]);
        for m in second["members"].as_array_mut().unwrap() {
            let pool = m.as_object_mut().unwrap().remove("provider").unwrap();
            m["pool"] = pool;
        }
        for (part, old, new) in [
            ("concurrency", "per_provider", "pools"),
            ("spawn_policy", "allowed_providers", "allowed_pools"),
        ] {
            let v = second[part].as_object_mut().unwrap().remove(old).unwrap();
            second[part][new] = v;
        }
        let commit = |policy: &Value| {
            json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                "policy": policy, "plan": plan, "operation_id": "o-1",
                "publication": {"publication_digest": digest("ef"), "binding_kind": "paseo", "replay_key": "r-4"},
                "workspace": {"project_ref": "project-2", "binding_kind": "paseo", "replay_key": "r-5"}})
        };
        let refs = json!({"project_ref": "project-1", "workspace_ref": "workspace-1"});
        vec![
            ("member.approve", asked),
            (
                "paseo.shadow.window.open",
                json!({"swarm_id": NATIVE, "observer": OBS, "operation_id": "o-1",
                "policy_revision": 1, "control_revision": 4, "mode_revision": 0,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true},
                "scope": refs, "observed_from": NOW - 5}),
            ),
            (
                "paseo.shadow.window.close",
                json!({"window_id": open, "operation_id": "o-1", "reason": "enough seen"}),
            ),
            (
                "paseo.shadow.window.discard",
                json!({"window_id": closed, "operation_id": "o-1"}),
            ),
            (
                "paseo.swarm.mode.begin",
                json!({"swarm_id": NATIVE, "operation_id": "o-1", "to": "kernel",
                "expected_mode_revision": 0, "expected_policy_revision": 1,
                "expected_lineage_revision": 0, "expected_placement_revision": 0,
                "expected_driver_epoch": 0, "drain_timeout_ms": 5_000,
                "host": {"control_revision": 1, "worker_ref": "worker-1", "barrier": {
                    "closed_at_ms": 5, "last_admission_ms": 4, "workers_quiesced": true}},
                "manifest_digest": digest("21"), "manifest_count": 2, "placement": refs,
                "import": ["bob", "lead"], "parentless_generated": ["bob"],
                "resulting_policy_digest": digest("22"), "confirmed_differences": [],
                "drivers": [DRV], "last_native_seq": 3}),
            ),
            ("policy.commit", commit(&first)),
            ("policy.commit", commit(&second)),
            (
                "swarm.create",
                json!({"operation_id": "o-1", "policy": second,
                "registration": {"locator": "/work/place", "team_id": "team-1", "title": "A title",
                    "placement": "place-1"},
                "plan": [entry("create", "new", "r-3", None), entry("create", "bob", "r-6", None)]}),
            ),
            (
                "paseo.swarm.register",
                json!({"locator": "/work/place", "team_id": "team-1",
                "operation_id": "o-1", "registration": {"project_ref": "project-1",
                    "workspace_ref": "workspace-1", "team_title": "A title"}}),
            ),
            (
                "paseo.placement.change",
                json!({"swarm_id": SWARM, "expected_placement_revision": 0,
                "placement": refs, "operation_id": "o-1",
                "rebind": [{"member_id": "alice", "expected_session": session,
                    "replay_key": "r-1"}]}),
            ),
            (
                "session.open",
                json!({"swarm_id": SWARM, "member_id": "kid", "operation_id": "o-1",
                "expected_session": w.session("kid").unwrap(),
                "credential": {"ceiling": grants, "ttl_ms": 90_000}}),
            ),
            (
                "session.credential.issue",
                json!({"swarm_id": SWARM, "operation_id": "o-1",
                "session": session, "ceiling": grants, "ttl_ms": 90_000}),
            ),
            (
                "intent.resolve",
                json!({"intent_id": lost, "action": "retry",
                "accept_duplicate": true, "operation_id": "o-1"}),
            ),
            (
                "delivery.resolve",
                json!({"swarm_id": SWARM, "delivery_id": mail,
                "action": "requeue", "accept_duplicate": true, "operation_id": "o-1"}),
            ),
        ]
    }

    /// Each field of a gated request is seen: with another value the summary is another one, or
    /// there is none. What cannot be changed so that the protocol still takes it is named.
    #[test]
    fn no_field_of_a_request_is_left_out_of_its_summary() {
        let mut w = World::new();
        let mut hidden = Vec::new();
        let mut stuck = Vec::new();
        let requests = requests(&mut w);
        for (method, p) in &requests {
            let shown = match told(&mut w, method, p) {
                Ok(shown) => shown,
                Err(e) => {
                    hidden.push(format!("{method}: no summary at all: {e}"));
                    continue;
                }
            };
            let mut all = Vec::new();
            places(p, "", &mut all);
            // Of these it says itself that it does not show the entries (H1-6), and how many.
            if *method == "paseo.swarm.mode.begin" {
                let mut lists = BTreeMap::from([("confirmed_differences", 0)]);
                lists.extend([("import", 2), ("parentless_generated", 1), ("drivers", 1)]);
                for (list, n) in lists {
                    let entries = p[list].as_array().unwrap().len();
                    assert_eq!(entries, n);
                    let says = match n {
                        0 => "empty".to_owned(),
                        n => format!("NOT SHOWN ({n} entries)"),
                    };
                    let line = shown.lines().find(|l| l.contains(&format!("{list}:")));
                    assert!(line.is_some_and(|l| l.contains(&says)), "{list}: {shown}");
                    // An entry may only be exchanged unseen, not added or left out.
                    let mut q = p.clone();
                    q[list] = json!([]);
                    assert!(n == 0 || told(&mut w, method, &q).ok().as_ref() != Some(&shown));
                    all.retain(|at| !at.starts_with(&format!("/{list}/")));
                }
            } else {
                assert!(!shown.contains("NOT SHOWN"), "{shown}");
            }
            assert!(!shown.contains("bytes of JSON"), "{shown}");
            for at in all {
                if at == "/operation_id" {
                    continue;
                }
                let mut taken = 0;
                for q in changed(p, &at) {
                    match told(&mut w, method, &q) {
                        Err(e) if e.starts_with("not taken") => {}
                        Err(_) => taken += 1,
                        Ok(text) => {
                            taken += 1;
                            if text == shown {
                                let v = q.pointer(&at).map_or("nothing".into(), Value::to_string);
                                hidden.push(format!("{method} {at}: {v}"));
                            }
                        }
                    }
                }
                // A required part is seen in the values in it.
                let part = p
                    .pointer(&at)
                    .is_some_and(|v| v.is_object() || v.is_array());
                if taken == 0 && !part {
                    stuck.push(format!("{method} {at}"));
                }
            }
        }
        assert!(hidden.is_empty(), "{hidden:#?}");
        // These need a second change beside the first, so they are changed here by hand.
        type Both = fn(&mut Value);
        let archive: Both = |p| {
            let session = p.pointer("/plan/0/expected_session").cloned();
            for n in 1..p["plan"].as_array().unwrap().len() {
                let e = p["plan"][n].as_object_mut().unwrap();
                for k in ["launch_digest", "prompt_digest", "binding_kind"] {
                    e.remove(k);
                }
                e.insert("action".into(), json!("archive"));
                e.insert("expected_session".into(), session.clone().unwrap());
            }
        };
        let rename: Both = |p| {
            let text = p.to_string().replace("\"boss\"", "\"head\"");
            *p = serde_json::from_str(&text.replace("\"bob\"", "\"rob\"")).unwrap();
        };
        let abandon: Both = |p| {
            p["action"] = json!("abandon");
            p.as_object_mut().unwrap().remove("accept_duplicate");
        };
        let create: Both = |p| {
            for e in p["plan"].as_array_mut().unwrap() {
                e["action"] = json!("create");
                e["launch_digest"] = json!(digest("ab"));
                e["prompt_digest"] = json!(digest("cd"));
                e.as_object_mut().unwrap().remove("expected_session");
            }
        };
        for (method, both, places) in [
            (
                "policy.commit",
                archive,
                &["/plan/1/action", "/plan/2/action"][..],
            ),
            ("policy.commit", create, &["/plan/0/action"]),
            (
                "swarm.create",
                rename,
                &["/policy/members/1/member_id", "/policy/roles/0/role_id"],
            ),
            ("delivery.resolve", abandon, &["/action"]),
        ] {
            for (_, p) in requests.iter().filter(|(m, _)| *m == method) {
                let mut q = p.clone();
                both(&mut q);
                let (was, now) = (told(&mut w, method, p), told(&mut w, method, &q));
                assert!(was.is_ok() && now != was, "{method} {places:?}: {now:?}");
                assert!(
                    !now.as_ref().is_err_and(|e| e.starts_with("not taken")),
                    "{now:?}"
                );
            }
            stuck.retain(|s| !places.iter().any(|at| *s == format!("{method} {at}")));
        }
        // A Swarm is made with `create` entries and a policy of format 2 only, and the other
        // names in it are changed like the ones above.
        let rest = [
            "/plan/0/action",
            "/plan/1/action",
            "/policy/format",
            "/policy/members/0/member_id",
            "/policy/roles/1/role_id",
        ];
        stuck.retain(|s| !rest.iter().any(|at| *s == format!("swarm.create {at}")));
        // The other direction has other fields, and the other host is a word of its own.
        let back: Both = |p| {
            let q = p.as_object_mut().unwrap();
            for k in [
                "manifest_digest",
                "manifest_count",
                "placement",
                "import",
                "drivers",
                "parentless_generated",
                "resulting_policy_digest",
                "confirmed_differences",
                "last_native_seq",
            ] {
                q.remove(k);
            }
            q.insert("to".into(), json!("native"));
            q.insert("native_mode".into(), json!("off"));
        };
        let host: Both = |p| p["trust"]["host"] = json!("isolated");
        for (method, both, at) in [
            ("paseo.swarm.mode.begin", back, "/to"),
            ("paseo.shadow.window.open", host, "/trust/host"),
        ] {
            let p = &requests.iter().find(|(m, _)| *m == method).unwrap().1;
            let mut q = p.clone();
            both(&mut q);
            let (was, now) = (told(&mut w, method, p), told(&mut w, method, &q));
            assert!(
                was.is_ok() && now.is_ok() && now != was,
                "{method}: {now:?}"
            );
            stuck.retain(|s| *s != format!("{method} {at}"));
        }
        assert!(stuck.is_empty(), "{stuck:#?}");
    }

    /// The parts of a commit's summary: the names in each list, and the number in its heading.
    struct Parts {
        lists: BTreeMap<String, BTreeSet<String>>,
        numbers: BTreeMap<String, usize>,
        /// The last line before the prompt.
        last: String,
    }

    fn parts(seen: &str) -> Parts {
        // Rows that go on with a line belong to it.
        let seen = seen.replace("\n\u{21b3} ", "");
        let mut out = Parts {
            lists: BTreeMap::new(),
            numbers: BTreeMap::new(),
            last: seen
                .lines()
                .rfind(|l| !l.is_empty())
                .unwrap_or_default()
                .to_owned(),
        };
        let mut list = String::new();
        for l in seen.lines() {
            if let Some(entry) = l.strip_prefix("    \"") {
                let name = entry.split('"').next().unwrap().to_owned();
                out.lists.entry(list.clone()).or_default().insert(name);
            } else if let Some(heading) = l.strip_prefix("  ").filter(|h| !h.starts_with(' ')) {
                let (label, value) = heading.split_once(':').unwrap_or((heading, ""));
                list = label.to_owned();
                let first = value.split_whitespace().next().unwrap_or_default();
                if let Ok(n) = first.parse() {
                    out.numbers.insert(list.clone(), n);
                }
            }
        }
        out
    }

    /// The policy in the other format, with the same content.
    fn second_format(p: &Value) -> Value {
        let mut p = p.clone();
        p["format"] = json!(2);
        for m in p["members"].as_array_mut().unwrap() {
            let pool = m.as_object_mut().unwrap().remove("provider").unwrap();
            m["pool"] = pool;
        }
        for (part, old, new) in [
            ("concurrency", "per_provider", "pools"),
            ("spawn_policy", "allowed_providers", "allowed_pools"),
        ] {
            if let Some(part) = p.get_mut(part).and_then(Value::as_object_mut) {
                let v = part.remove(old).unwrap();
                part.insert(new.into(), v);
            }
        }
        p
    }

    impl World {
        fn names(&self, sql: &str) -> BTreeSet<String> {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            let mut s = db.prepare(sql).unwrap();
            let rows = s.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// The generated members that are not over.
        fn generated(&self) -> BTreeSet<String> {
            self.names("SELECT member_id FROM lineage WHERE state <> 'terminated'")
        }

        fn pending(&self) -> usize {
            let sql = "SELECT count(*) FROM proposals WHERE state = 'pending'";
            self.one(sql).parse().unwrap()
        }
    }

    /// `alice` and `lead` have generated members below them, `old` had a name, and one member of
    /// each waits for an approval.
    fn family() -> World {
        let mut w = World::new();
        w.worker("alice", "kid");
        w.worker("kid", "grandkid");
        w.spawn("alice", "waits");
        w.worker("lead", "other");
        w.worker("lead", "old");
        w.end("old");
        w
    }

    const CASES: [&[&str]; 8] = [
        &["lead", "alice", "bob"],
        &["lead", "bob"],
        &["lead", "bob", "kid"],
        &["lead", "bob", "kid", "grandkid"],
        &["lead", "bob", "grandkid", "old", "new"],
        &["lead", "alice", "waits", "old", "new"],
        &["alice", "other", "new", "newer"],
        &["alice", "1ead", "Alice", "b0b"],
    ];

    /// What a commit does to the members is what its summary said, and the counts right above
    /// the prompt are those of the lists.
    #[test]
    fn a_commit_does_what_its_summary_says() {
        for members in CASES {
            for format in [1, 2] {
                let case = format!("{members:?} format {format}");
                let mut w = family();
                let mut p = w.commit(members);
                p["policy"]["orchestrator_member_id"] = json!(members[0]);
                if format == 2 {
                    p["policy"] = second_format(&p["policy"]);
                }
                let before = w.generated();
                let used = w.names("SELECT member_id FROM used_members");
                let old: BTreeSet<String> = ALL.map(str::to_owned).into();
                let new: BTreeSet<String> = members.iter().map(|m| (*m).to_owned()).collect();
                let seen = w.approved("policy.commit", &p);
                w.done("operator", "policy.commit", &p);
                let after = w.generated();
                let told = parts(&seen);
                let list = |l: &str| told.lists.get(l).cloned().unwrap_or_default();

                let removed: BTreeSet<_> = old.difference(&new).cloned().collect();
                let adopted: BTreeSet<_> = new.intersection(&before).cloned().collect();
                let came = |used_too: bool| -> BTreeSet<_> {
                    let fresh = new.iter().filter(|m| !old.contains(*m));
                    let fresh = fresh.filter(|m| !adopted.contains(*m));
                    fresh
                        .filter(|m| used.contains(*m) == used_too)
                        .cloned()
                        .collect()
                };
                let mut counts = Vec::new();
                for (label, want) in [
                    ("removed", removed),
                    ("coming back", came(true)),
                    ("adopted", adopted.clone()),
                    ("added", came(false)),
                    ("changed", BTreeSet::new()),
                ] {
                    assert_eq!(list(label), want, "{case}: {label}: {seen}");
                    assert_eq!(told.numbers[label], want.len(), "{case}: {label}: {seen}");
                    counts.push(format!("{label} {}", want.len()));
                }
                let plan = p["plan"].as_array().unwrap().len();
                counts.push(format!("plan entries {plan}"));
                for c in counts {
                    let all: Vec<&str> = told
                        .last
                        .split_once(':')
                        .unwrap()
                        .1
                        .split(',')
                        .map(str::trim)
                        .collect();
                    assert!(all.contains(&c.as_str()), "{case}: {c}: {}", told.last);
                }

                // Nothing happened in between, so exactly those end who were named and counted.
                let ended: BTreeSet<_> = before
                    .iter()
                    .filter(|m| !after.contains(*m) && !adopted.contains(*m))
                    .cloned()
                    .collect();
                let named =
                    list("ended with them, and everything below them when the change is made");
                assert_eq!(named, ended, "{case}: {seen}");
                let count = format!(" ended with them now {},", ended.len());
                assert!(told.last.contains(&count), "{case}: {}", told.last);
                // Who is adopted goes on.
                for m in &adopted {
                    assert!(w.session(m).is_some() || m == "waits", "{case}: {m}");
                }
            }
        }
    }

    /// The summary says how many proposals the commit closes, for whatever reason it does.
    #[test]
    fn a_commit_closes_as_many_proposals_as_it_says() {
        let mut wrong = Vec::new();
        for (case, members) in [
            ("nobody leaves", &ALL[..]),
            ("alice leaves", &["lead", "bob"]),
        ] {
            for rule in ["propose", "refuse", "absent"] {
                let mut w = World::new();
                w.worker("alice", "kid");
                w.ask("kid", "asked-1");
                w.ask("alice", "asked-2");
                w.ask("lead", "asked-3");
                let mut p = w.commit(members);
                if rule == "absent" {
                    p["policy"].as_object_mut().unwrap().remove("spawn_policy");
                } else {
                    p["policy"]["spawn_policy"]["out_of_policy"] = json!(rule);
                }
                let seen = w.approved("policy.commit", &p);
                let before = w.pending();
                w.done("operator", "policy.commit", &p);
                let closed = before - w.pending();
                let says = parts(&seen).numbers.get("closes").copied().unwrap_or(0);
                if says != closed {
                    wrong.push(format!("{case}, {rule}: says {says}, closes {closed}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Each member whose rights change is shown with what they were and what they become,
    /// wherever the change was made, on either path and in either format.
    #[test]
    fn a_change_of_rights_is_shown_at_every_member() {
        // A native Swarm takes only the old format.
        for (swarm, formats) in [(SWARM, &[1, 2][..]), (NATIVE, &[1])] {
            for format in formats {
                let case = format!("{swarm} format {format}");
                let mut w = World::new();
                let mut p = w.commit(&ALL);
                p["swarm_id"] = json!(swarm);
                p["policy"]["roles"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"role_id": "guest", "grants": [{"capability": "web.fetch"}]}));
                if swarm == NATIVE {
                    p["expected_revision"] = json!(0);
                    p.as_object_mut().unwrap().remove("plan");
                }
                w.gated("policy.commit", &p).unwrap();
                // The Role of all three loses one right, and bob moves to the other Role.
                let revision = p["expected_revision"].as_u64().unwrap() + 1;
                p["expected_revision"] = json!(revision);
                p["operation_id"] = json!(w.op());
                let boss = &mut p["policy"]["roles"][0]["grants"];
                boss.as_array_mut().unwrap().pop();
                p["policy"]["members"][2]["role_id"] = json!("guest");
                if *format == 2 {
                    p["policy"] = second_format(&p["policy"]);
                }
                w.columns = Some(500);
                let seen = w.approved("policy.commit", &p);
                let told = parts(&seen);
                let all: BTreeSet<String> = ALL.map(str::to_owned).into();
                assert_eq!(told.lists["changed"], all, "{case}: {seen}");
                for name in ALL {
                    let from = seen.find(&format!("\n    \"{name}\"\n")).unwrap();
                    let entry: Vec<&str> = seen[from..]
                        .lines()
                        .skip(2)
                        .take_while(|l| l.starts_with("      "))
                        .collect();
                    let of = |label: &str| {
                        let l = entry.iter().find(|l| l.trim_start().starts_with(label));
                        *l.unwrap_or_else(|| panic!("{case}: {name}: {label}: {seen}"))
                    };
                    let (was, now) = (of("grants before"), of("grants after"));
                    assert!(was.contains("swarm.spawn") && was.contains("files.read"));
                    assert!(!now.contains("files.read"), "{case}: {now}");
                    assert_eq!(now.contains("web.fetch"), name == "bob", "{case}: {now}");
                    assert_eq!(now.contains("swarm.spawn"), name != "bob", "{case}: {now}");
                    let role = entry.iter().any(|l| l.contains("\"boss\" -> \"guest\""));
                    assert_eq!(role, name == "bob", "{case}: {seen}");
                }
                w.done("operator", "policy.commit", &p);
            }
        }
    }

    impl World {
        /// How the grants were used up, in order.
        fn outcomes(&self) -> Vec<String> {
            let audit = self.h.service.store().audit_details().unwrap();
            let used = audit
                .iter()
                .filter(|(kind, _)| kind == "operator.grant.consumed");
            used.map(|(_, text)| text.rsplit(' ').next().unwrap().to_owned())
                .collect()
        }

        /// A kernel that was started again on the same ledger.
        fn restarted(self) -> Self {
            Self {
                h: self.h.restart().unwrap(),
                ..self
            }
        }
    }

    /// An approval whose digest is missing, malformed, or of something else approves nothing.
    /// It does not outlive the kernel that it was given to either.
    #[test]
    fn an_approval_with_another_digest_approves_nothing() {
        let zero = "00".repeat(31);
        let mut wrong = Vec::new();
        for value in [
            "NULL".to_owned(),
            "x''".to_owned(),
            "x'00'".to_owned(),
            format!("x'{zero}'"),
            format!("x'{zero}00'"),
            format!("x'{zero}0000'"),
            // The right one with another first or last byte, and a longer one.
            "CAST(x'fe' || substr(facts_digest, 2) AS BLOB)".to_owned(),
            "CAST(substr(facts_digest, 1, 31) || x'fe' AS BLOB)".to_owned(),
            "CAST(facts_digest || x'00' AS BLOB)".to_owned(),
        ] {
            let mut w = World::new();
            let p = w.commit(&KID);
            w.approved("policy.commit", &p);
            w.set(
                "operator_grants",
                "principal_id",
                OP,
                "facts_digest",
                &value,
            );
            let before = w.ledger();
            w.call("operator", "policy.commit", &p).unwrap_err();
            w.call("operator", "policy.commit", &p).unwrap_err();
            assert_eq!(w.ledger(), before, "{value}");
            // The next start deletes it, and what it said is no damage of the Swarm any more.
            let mut w = w.restarted();
            assert_eq!(
                w.one("SELECT count(*) FROM operator_grants"),
                "0",
                "{value}"
            );
            if !w.served() {
                wrong.push(value);
                continue;
            }
            w.refused(&value, "policy.commit", &p);
            w.gated("policy.commit", &p)
                .unwrap_or_else(|e| panic!("{value}: {e}"));
        }
        assert!(wrong.is_empty(), "not served after the start: {wrong:#?}");
        // The digest of another method, whose facts are none as well.
        let mut w = World::new();
        w.spawn("lead", "kid");
        let open = json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": null,
            "operation_id": w.op(), "credential": {}});
        w.approved("session.open", &open);
        let of = w.h.facts_digest(
            "paseo.swarm.register",
            &json!({"locator": "l", "team_id": "t", "operation_id": "o"}),
        );
        let of = of.map(|b| format!("{b:02x}")).concat();
        w.set(
            "operator_grants",
            "principal_id",
            OP,
            "facts_digest",
            &format!("x'{of}'"),
        );
        w.refused("of another method", "session.open", &open);
    }

    /// What is not usable does not count: it helps nobody, and stands in nobody's way.
    #[test]
    fn an_approval_that_is_over_or_of_somebody_else_does_not_count() {
        type Spoil = fn(&mut World);
        for (case, spoil) in [
            ("expired", (|w| w.h.clock.advance(300_001)) as Spoil),
            ("of another operator", |w| {
                let other = format!("'{OTHER_OP}'");
                w.set(
                    "operator_grants",
                    "principal_id",
                    OP,
                    "principal_id",
                    &other,
                );
            }),
        ] {
            let mut w = World::new();
            let p = w.commit(&KID);
            w.approved("policy.commit", &p);
            spoil(&mut w);
            let before = w.ledger();
            assert_eq!(
                w.call("operator", "policy.commit", &p).unwrap_err(),
                REQUIRED,
                "{case}"
            );
            assert_eq!(w.ledger(), before, "{case}");
            assert!(w.outcomes().is_empty(), "{case}");
            w.gated("policy.commit", &p)
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(w.outcomes(), ["consumed"], "{case}");
        }
    }

    /// The audit tells an approval that was used from one that the ledger had left behind, and
    /// an answer that is given again uses none.
    #[test]
    fn the_audit_says_how_an_approval_ended() {
        let mut w = World::new();
        let p = w.commit(&KID);
        w.approved("policy.commit", &p);
        w.approved("policy.commit", &p);
        w.spawn("lead", "kid");
        w.refused("kid came first", "policy.commit", &p);
        assert_eq!(w.outcomes(), ["facts_changed", "facts_changed"]);
        w.approved("policy.commit", &p);
        w.approved("policy.commit", &p);
        let first = w.done("operator", "policy.commit", &p);
        // The facts are others now, and the second approval is still there.
        assert_eq!(w.done("operator", "policy.commit", &p), first);
        assert_eq!(w.outcomes(), ["facts_changed", "facts_changed", "consumed"]);
        assert_eq!(w.grants(), "1");
        // Another request with the ID of this operation is not this operation.
        let mut other = p.clone();
        other["digest"] = json!(digest("ab"));
        w.call("operator", "policy.commit", &other).unwrap_err();
        assert_eq!(w.grants(), "1");
    }

    /// What an adopted member could do until now is what it had from its parents at the end,
    /// not what it was once given.
    #[test]
    fn an_adopted_member_is_shown_with_what_it_can_do_now() {
        for lost in [false, true] {
            let mut w = World::new();
            w.columns = Some(500);
            w.worker("alice", "kid");
            w.worker("kid", "grandkid");
            if lost {
                // The Role of alice may no longer spawn, so nobody below may either.
                let mut p = w.commit(&ALL);
                let boss = &mut p["policy"]["roles"][0]["grants"];
                boss.as_array_mut().unwrap().remove(0);
                w.gated("policy.commit", &p).unwrap();
            }
            let p = w.commit(&["lead", "alice", "bob", "grandkid"]);
            let seen = w.approved("policy.commit", &p);
            let of = |label: &str| {
                let l = seen.lines().find(|l| l.contains(label));
                l.unwrap_or_else(|| panic!("{label}: {seen}")).to_owned()
            };
            let (now, next) = (of("until now:"), of("    \"grandkid\""));
            assert!(now.contains("pool \"codex\""), "{seen}");
            assert!(now.contains("\"team.message\""), "{seen}");
            assert_eq!(now.contains("swarm.spawn"), !lost, "{seen}");
            // `files.read` comes with the Role, and nobody had given it before.
            assert!(!now.contains("files.read"), "{seen}");
            assert!(next.contains("files.read") && next.contains("swarm.spawn"));
        }
    }

    /// A member that comes back is announced with as many messages as it then finds.
    #[test]
    fn a_member_that_comes_back_finds_the_mail_that_was_announced() {
        let mut w = World::new();
        w.worker("lead", "kid");
        for n in 0..3 {
            w.send("kid", &format!("m-{n}"));
        }
        // One of them reaches it, and what became of another is not known.
        let r = w.done("driver", "driver.lease", &json!({"max": 2}));
        for (l, kind) in r["leases"]
            .as_array()
            .unwrap()
            .iter()
            .zip(["handed_off", "uncertain"])
        {
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": kind}});
            w.done("driver", "driver.report", &p);
        }
        w.end("kid");
        let p = w.commit(&KID);
        let seen = w.approved("policy.commit", &p);
        let open = "SELECT count(*) FROM deliveries WHERE recipient = 'kid'
            AND state IN ('queued', 'dispatching', 'handed_off', 'uncertain')";
        let open = w.one(open);
        assert_ne!(open, "0");
        assert!(seen.contains(&format!("open mail: {open}\n")), "{seen}");
    }

    /// The human sees all that an agent asked for, and the request itself holds none of it.
    #[test]
    fn a_proposal_is_shown_as_the_agent_wrote_it() {
        let mut w = World::new();
        w.columns = Some(500);
        let p = json!({"swarm_id": SWARM, "parent": w.session("alice").unwrap(),
            "member_id": "asked", "provider": "elsewhere",
            "grants": [{"capability": "files.read", "scope": ["src/one", "src/two"]},
                {"capability": "team.message", "scope": ["bob"]}],
            "request_digest": digest("a1"), "launch_digest": digest("a2"),
            "prompt_digest": digest("a3"), "replay_key": "key-1", "operation_id": w.op()});
        let r = w.done("driver", "member.spawn", &p);
        let p = json!({"swarm_id": SWARM, "proposal_id": r["proposal"]["proposal_id"],
            "proposal_digest": r["proposal"]["proposal_digest"], "operation_id": w.op()});
        let seen = w.approved("member.approve", &p);
        for part in [
            "\"asked\" generated by \"alice\" at depth 1",
            "\"elsewhere\"",
            "\"files.read\" scope [\"src/one\",\"src/two\"]",
            "\"team.message\" scope [\"bob\"]",
            &digest("a1"),
            &digest("a2"),
            &digest("a3"),
            "\"key-1\"",
            r["proposal"]["proposal_id"].as_str().unwrap(),
            r["proposal"]["proposal_digest"].as_str().unwrap(),
        ] {
            assert!(seen.contains(part), "{part}: {seen}");
        }
        for reason in r["proposal"]["reasons"].as_array().unwrap() {
            assert!(seen.contains(reason.as_str().unwrap()), "{reason}: {seen}");
        }
    }

    /// Nothing is cut from the summary of a very large commit, and what takes something away
    /// or gives more comes before the long list of new members.
    #[test]
    fn a_very_large_commit_is_shown_in_full() {
        let mut w = World::new();
        w.worker("lead", "kid");
        let names: Vec<String> = (0..250).map(|n| format!("member-{n}")).collect();
        let mut members = vec!["lead", "bob", "kid"];
        members.extend(names.iter().map(String::as_str));
        let p = w.commit(&members);
        let seen = w.approved("policy.commit", &p);
        let told = parts(&seen);
        assert_eq!(told.lists["added"], names.into_iter().collect());
        assert_eq!(told.numbers["added"], 250);
        let at = |l: &str| seen.find(&format!("\n  {l}:")).unwrap();
        for first in ["removed", "changed", "coming back", "adopted"] {
            assert!(at(first) < at("added"), "{first}");
        }
        w.done("operator", "policy.commit", &p);
    }

    // Second check of APPROVAL-SUMMARY (verifier-critical).

    impl World {
        /// A driver whose harness is not there takes the intent and gives it back, as the
        /// Paseo driver does every 1 to 30 s.
        fn give_back(&mut self, id: &str) {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            let all = r["intents"].as_array().unwrap();
            let i = all.iter().find(|i| i["intent_id"] == id);
            let i = i.unwrap_or_else(|| panic!("{r}"));
            let p = json!({"intent_id": id, "lease_epoch": i["lease_epoch"],
                "outcome": {"kind": "refused", "retryable": true, "reason": "down"}});
            self.done("driver", "driver.intent_report", &p);
        }

        fn intent_of(&self, kind: &str) -> String {
            self.one(&format!(
                "SELECT intent_id FROM intents WHERE kind = '{kind}'"
            ))
        }

        fn create_of(&mut self, name: &str) -> Value {
            json!({"action": "create", "member_id": name, "replay_key": self.op(),
                "launch_digest": digest("11"), "prompt_digest": digest("22"),
                "binding_kind": "paseo"})
        }
    }

    /// V1: SPEC §15.8, `abandon` takes every open intent. A driver that only does its work
    /// must not end each approval of it.
    #[test]
    fn vc_no_driver_keeps_an_intent_from_being_abandoned() {
        for kind in ["create", "archive"] {
            let mut w = World::new();
            if kind == "create" {
                w.spawn("alice", "kid");
            } else {
                let p = w.commit(&["lead", "bob"]);
                w.gated("policy.commit", &p).unwrap();
            }
            let id = w.intent_of(kind);
            let mut refused = 0;
            for _ in 0..10 {
                let p = json!({"intent_id": id, "action": "abandon", "operation_id": w.op()});
                w.approved("intent.resolve", &p);
                w.give_back(&id);
                match w.call("operator", "intent.resolve", &p) {
                    Ok(_) => break,
                    Err(e) => assert_eq!(e, REQUIRED),
                }
                refused += 1;
            }
            assert_eq!(refused, 0, "{kind}: approvals that ended without an effect");
        }
    }

    /// V2: the human saw a member without a session. It has one when the call comes, and the
    /// plan starts a second agent for it.
    #[test]
    fn vc_no_plan_starts_a_second_agent_for_an_adopted_member() {
        for bound_before in [true, false] {
            let mut w = World::new();
            w.spawn("alice", "kid");
            if bound_before {
                w.bind("kid");
            }
            let mut p = w.commit(&KID);
            p["plan"] = json!([w.create_of("kid")]);
            let (_, done) = w.approve("policy.commit", &p, &mut |_| {});
            if !bound_before {
                w.bind("kid");
            }
            let r = done.and_then(|_| w.call("operator", "policy.commit", &p));
            let leased = w.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            assert_eq!(leased["intents"], json!([]), "{bound_before}: {r:?}");
        }
    }

    /// V3: what else the call ends is in the summary.
    #[test]
    fn vc_the_summary_names_the_work_that_ends_with_it() {
        let mut w = World::registered();
        let mut p = w.commit(&["lead", "alice", "bob", "carol"]);
        p["plan"] = json!([w.create_of("bob"), w.create_of("carol")]);
        p["publication"] = json!({"publication_digest": digest("cc"), "binding_kind": "paseo", "replay_key": "rk-p"});
        w.gated("policy.commit", &p).unwrap();
        let id = w.intent_of("publish");
        let p = json!({"intent_id": id, "action": "abandon", "operation_id": w.op()});
        let publish = w.gated_text("intent.resolve", &p);
        let ended = "SELECT count(*) FROM intents WHERE reason = 'dependency_failed'";
        assert_eq!(w.one(ended), "2");

        let mut w = World::new();
        w.spawn("alice", "kid");
        let p = json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": null,
            "operation_id": w.op()});
        let open = w.gated_text("session.open", &p);
        let ended = "SELECT state FROM intents WHERE member_id = 'kid' AND kind = 'create'";
        assert_eq!(w.one(ended), "cancelled");
        assert!(
            publish.contains("bob") || publish.contains("2 "),
            "{publish}"
        );
        assert!(open.contains("create"), "{open}");
    }

    impl World {
        fn gated_text(&mut self, method: &str, p: &Value) -> String {
            let seen = self.approved(method, p);
            self.done("operator", method, p);
            seen
        }
    }

    /// V4: on a `native` Swarm a removal ends no session, so an agent that still runs has the
    /// rights of its Role again with the commit that brings it back.
    #[test]
    fn vc_a_member_that_comes_back_with_a_session_is_shown_with_it() {
        let session = |id: &str, name: &str| {
            json!({"session_id": id, "member_id": name, "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "paseo", "agent_id": format!("agent-{name}")}})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(&ALL, &["codex"]),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "native", "native_mode": "off",
                "mode_revision": 2}},
            "sessions": [session(LEAD, "lead"), session(ALICE, "alice")], "grants": []
        }))
        .unwrap();
        let random = Arc::new(Seq(AtomicU8::new(1)));
        let (op, at) = (OP.parse().unwrap(), h.clock.wall());
        operator::set(h.service.store_mut(), &mut Typed, &*random, &op, at).unwrap();
        let mut w = World {
            h,
            random,
            n: 0,
            columns: None,
        };
        let mut seen = String::new();
        for members in [&["lead", "bob"][..], &ALL] {
            let mut p = w.commit(members);
            p.as_object_mut().unwrap().remove("plan");
            seen = w.gated_text("policy.commit", &p);
        }
        assert!(w.session("alice").is_some());
        assert!(seen.contains("coming back:    1"), "{seen}");
        assert!(seen.contains(ALICE), "{seen}");
    }

    /// Passes: the use of an approval and the effect never come apart in the wrong direction.
    #[test]
    fn vc_a_failed_write_never_leaves_effect_and_approval() {
        for (table, left) in [("policies", "0"), ("operator_grants", "1")] {
            let mut w = World::new();
            let p = w.commit(&["lead", "alice", "bob", "carol"]);
            w.approved("policy.commit", &p);
            let before = w.ledger();
            let dir = w.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            db.execute_batch(&format!(
                "CREATE TRIGGER t BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT, 'x'); END"
            ))
            .unwrap();
            w.call("operator", "policy.commit", &p).unwrap_err();
            assert_eq!((w.ledger(), w.grants().as_str()), (before, left), "{table}");
            db.execute_batch("DROP TRIGGER t").unwrap();
            assert_eq!(w.call("operator", "policy.commit", &p).is_ok(), left == "1");
        }
    }

    /// W1: a `cleanup` is there because a driver may have left something. Its pin says where,
    /// also before anybody has leased it (SPEC §15.8).
    #[test]
    fn vc_an_abandoned_cleanup_is_shown_with_its_domain() {
        let mut w = World::new();
        w.spawn("alice", "kid");
        w.lease("create", "kid");
        w.end("kid");
        let p = json!({"intent_id": w.intent_of("cleanup"), "action": "abandon",
            "operation_id": w.op()});
        let seen = w.approved("intent.resolve", &p);
        assert!(!seen.contains("no driver has acted on it"), "{seen}");
        assert!(seen.contains(DRV), "{seen}");
    }

    // ------------------------------------- the ordinary work of drivers and agents (#1013)

    impl World {
        /// What a driver and the agents do all the time, once. No operator does any of it.
        fn ordinary_work(&mut self) {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            for i in r["intents"].as_array().unwrap() {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "refused", "retryable": true, "reason": "down"}});
                self.done("driver", "driver.intent_report", &p);
            }
            let key = self.op();
            self.send("bob", &key);
            let r = self.done("driver", "driver.lease", &json!({"max": 8}));
            for l in r["leases"].as_array().unwrap() {
                let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                    "outcome": {"kind": "failed", "retryable": true, "reason": "down"}});
                let _ = self.call("driver", "driver.report", &p);
            }
            let name = format!("temp-{}", self.op());
            self.worker("lead", &name);
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "scope": "self",
                "session": self.session("lead").unwrap(), "target_member_id": name});
            let _ = self.call("driver", "member.terminate", &p);
            let name = format!("asked-{}", self.op());
            self.ask("lead", &name);
        }
    }

    /// Nothing that a driver or an agent does all the time ends an approval, or makes the
    /// approved call fail after it is used up. Each call here is one that works.
    #[test]
    fn ordinary_work_ends_no_approval() {
        type Request = fn(&mut World) -> (&'static str, Value);
        fn of(w: &mut World, method: &str) -> (&'static str, Value) {
            let mut all = requests(w).into_iter();
            all.find(|(m, _)| *m == method).unwrap()
        }
        let cases: [(&str, Request); 14] = [
            ("placement", |w| {
                *w = World::on(&json!({"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}));
                let alice = w.session("alice").unwrap();
                let refs = json!({"project_ref": "p", "workspace_ref": "w"});
                (
                    "paseo.placement.change",
                    json!({"swarm_id": SWARM, "expected_placement_revision": 0,
                        "placement": refs, "operation_id": "o-1",
                        "rebind": [{"member_id": "alice", "expected_session": alice,
                            "replay_key": "r-1"}]}),
                )
            }),
            ("credential", |w| {
                let p = json!({"swarm_id": SWARM, "member_id": "bob", "expected_session": null,
                    "operation_id": "o-0"});
                w.gated("session.open", &p).unwrap();
                (
                    "session.credential.issue",
                    json!({"swarm_id": SWARM, "operation_id": "o-1",
                        "session": w.session("bob").unwrap()}),
                )
            }),
            ("member.approve", |w| of(w, "member.approve")),
            ("window.open", |w| of(w, "paseo.shadow.window.open")),
            ("window.close", |w| of(w, "paseo.shadow.window.close")),
            ("window.discard", |w| of(w, "paseo.shadow.window.discard")),
            ("create", |w| of(w, "swarm.create")),
            ("register", |w| of(w, "paseo.swarm.register")),
            ("retry", |w| of(w, "intent.resolve")),
            ("delivery", |w| of(w, "delivery.resolve")),
            ("adopt and remove", |w| {
                w.worker("alice", "kid");
                ("policy.commit", w.commit(&["lead", "bob", "kid"]))
            }),
            ("plan", |w| {
                let mut p = w.commit(&["lead", "alice", "bob", "carol"]);
                let entry = |action: &str, name: &str, session: Option<Value>| {
                    let mut e = json!({"action": action, "member_id": name,
                        "replay_key": format!("rk-{name}"), "launch_digest": digest("11"),
                        "prompt_digest": digest("22"), "binding_kind": "paseo"});
                    if let Some(s) = session {
                        e["expected_session"] = s;
                    }
                    e
                };
                let alice = w.session("alice");
                p["plan"] = json!([
                    entry("reset", "alice", alice),
                    entry("create", "carol", None)
                ]);
                ("policy.commit", p)
            }),
            ("open", |_| {
                (
                    "session.open",
                    json!({"swarm_id": SWARM, "member_id": "bob",
                    "expected_session": null, "operation_id": "o-1"}),
                )
            }),
            ("abandon", |w| {
                w.spawn("alice", "kid");
                let id = w.one("SELECT intent_id FROM intents WHERE kind = 'create'");
                (
                    "intent.resolve",
                    json!({"intent_id": id, "action": "abandon",
                    "operation_id": "o-1"}),
                )
            }),
        ];
        let wrong: Vec<String> = std::thread::scope(|s| {
            let runs: Vec<_> = cases
                .chunks(2)
                .map(|some| {
                    s.spawn(move || {
                        let mut wrong = Vec::new();
                        for (name, request) in some {
                            let mut w = World::new();
                            let (method, p) = request(&mut w);
                            w.approved(method, &p);
                            for _ in 0..3 {
                                w.ordinary_work();
                            }
                            if let Err(e) = w.call("operator", method, &p) {
                                wrong.push(format!("{name}: {e}"));
                            }
                        }
                        wrong
                    })
                })
                .collect();
            runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
        });
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The one known exception (SPEC §12.4, Lead #1017): the switch to `native` names the
    /// lineage revision and the driver epoch, so one spawn or one attach ends its approval.
    /// H1-6 decides whether that stays; a change there has to change this test.
    #[test]
    fn a_spawn_or_an_attach_ends_the_approval_of_the_switch_to_native() {
        type Work = fn(&mut World);
        let cases: [(&str, Work, Result<(), &str>); 5] = [
            ("nothing", |_| {}, Ok(())),
            ("mail", |w| drop(w.send("alice", "k-1")), Ok(())),
            (
                "lease",
                |w| drop(w.done("driver", "driver.lease", &json!({"max": 1}))),
                Ok(()),
            ),
            (
                "spawn",
                |w| drop(w.spawn("lead", "temp")),
                Err("conflict revision_mismatch"),
            ),
            (
                "attach",
                |w| {
                    let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                        "binding_kinds": ["paseo"], "operation_id": w.op()});
                    w.done("driver", "driver.attach", &p);
                },
                Err("conflict revision_mismatch"),
            ),
        ];
        for (name, work, want) in cases {
            let mut w = World::on(&json!({"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}));
            let now = w.done(
                "operator",
                "paseo.swarm.mode.get",
                &json!({"swarm_id": SWARM}),
            );
            let p = json!({"swarm_id": SWARM, "operation_id": "o-1", "to": "native",
                "native_mode": "off", "drain_timeout_ms": 60_000,
                "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "expected_lineage_revision": now["lineage_revision"],
                "expected_placement_revision": now["record"]["placement_revision"],
                "expected_driver_epoch": now["record"]["driver_epoch"],
                "host": {"control_revision": 1, "worker_ref": "worker-1",
                    "barrier": {"closed_at_ms": 5, "workers_quiesced": true}}});
            w.approved("paseo.swarm.mode.begin", &p);
            work(&mut w);
            let got = w.call("operator", "paseo.swarm.mode.begin", &p).map(drop);
            assert_eq!(got, want.map_err(str::to_owned), "{name}");
            assert_eq!(w.grants(), "0", "{name}");
        }
    }

    // ------------------------------------------- V1 to V5 of the second check, the other cases

    /// How far a driver has got with an intent.
    const PROGRESS: [&str; 5] = ["new", "given back", "leased", "lost", "tried again"];

    impl World {
        /// Brings an open intent there, as a driver and an operator do it.
        fn progress(&mut self, id: &str, how: &str) {
            if how == "new" {
                return;
            }
            if how == "given back" {
                return self.give_back(id);
            }
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            let all = r["intents"].as_array().unwrap();
            let i = all.iter().find(|i| i["intent_id"] == id).unwrap();
            if how == "leased" {
                return;
            }
            let p = json!({"intent_id": id, "lease_epoch": i["lease_epoch"],
                "outcome": {"kind": "uncertain"}});
            self.done("driver", "driver.intent_report", &p);
            if how == "tried again" {
                let p = json!({"intent_id": id, "action": "retry", "accept_duplicate": true,
                    "operation_id": self.op()});
                self.gated("intent.resolve", &p).unwrap();
            }
        }

        fn intents(&self, wanted: &str) -> Vec<String> {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            let sql = format!("SELECT intent_id FROM intents WHERE {wanted} ORDER BY seq");
            let mut s = db.prepare(&sql).unwrap();
            let rows = s.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }
    }

    /// A Swarm with an open intent of each kind that waits for no other one: its `kind`.
    fn open_intent(kind: &str) -> (World, String) {
        // Only a registered Swarm can have a `publish` (SPEC §15.12).
        let mut w = match kind {
            "publish" => World::registered(),
            _ => World::new(),
        };
        let mut p = match kind {
            "create" => {
                w.spawn("alice", "kid");
                Value::Null
            }
            "archive" => w.commit(&["lead", "bob"]),
            _ => {
                let mut p = w.commit(&["lead", "alice", "bob", "carol"]);
                let mut reset = w.create_of("alice");
                reset["action"] = json!("reset");
                reset["expected_session"] = w.session("alice").unwrap();
                p["plan"] = json!([reset, w.create_of("carol")]);
                p
            }
        };
        if kind == "publish" {
            p["publication"] = json!({"publication_digest": digest("cc"), "binding_kind": "paseo", "replay_key": "rk-p"});
        }
        if !p.is_null() {
            w.gated("policy.commit", &p).unwrap();
        }
        let id = w.intent_of(kind);
        (w, id)
    }

    /// V1: an `abandon` works from every open state into every open state, and ends exactly the
    /// intents that its summary named.
    #[test]
    fn an_abandon_works_however_far_the_intent_got() {
        std::thread::scope(|s| {
            for kind in ["create", "archive", "reset", "publish"] {
                s.spawn(move || {
                    for before in PROGRESS {
                        for after in PROGRESS {
                            let case = format!("{kind}: {before}, then {after}");
                            let (mut w, id) = open_intent(kind);
                            w.progress(&id, before);
                            // Nobody leases an intent that is leased or uncertain.
                            let busy = before == "leased" || before == "lost";
                            if !busy || after == "new" {
                                abandons(&mut w, &id, after, &case);
                            }
                        }
                    }
                });
            }
        });
    }

    fn abandons(w: &mut World, id: &str, after: &str, case: &str) {
        let p = json!({"intent_id": id, "action": "abandon", "operation_id": w.op()});
        let seen = w.approved("intent.resolve", &p);
        w.progress(id, after);
        let open = "state NOT IN ('done', 'failed', 'cancelled')";
        let before = w.intents(open);
        w.done("operator", "intent.resolve", &p);
        let left = w.intents(open);
        let ended = before.iter().filter(|i| !left.contains(i)).count();
        let named = parts(&seen);
        // The intent itself is one of them.
        assert_eq!(
            named.numbers["ends with it"].checked_add(1),
            Some(ended),
            "{case}: {seen}"
        );
        assert_eq!(
            w.intents(&format!("intent_id = '{id}' AND state = 'failed'")),
            [id],
            "{case}"
        );
        assert!(seen.contains("still finish it"), "{case}: {seen}");
        assert_eq!(w.grants(), "0", "{case}");
    }

    /// V1: an intent that a driver completed meanwhile is over. The approval ends as well.
    #[test]
    fn an_abandon_that_comes_too_late_says_so() {
        let (mut w, id) = open_intent("create");
        let p = json!({"intent_id": id, "action": "abandon", "operation_id": w.op()});
        w.approved("intent.resolve", &p);
        w.bind("kid");
        let before = w.ledger();
        for want in ["conflict intent_closed", REQUIRED] {
            assert_eq!(w.call("operator", "intent.resolve", &p).unwrap_err(), want);
            assert_eq!(w.ledger(), before);
        }
        assert_eq!(w.grants(), "0");
        // Without an approval nobody learns that it is over.
        let p = json!({"intent_id": id, "action": "abandon", "operation_id": w.op()});
        assert_eq!(
            w.call("operator", "intent.resolve", &p).unwrap_err(),
            REQUIRED
        );
    }

    /// V2: no plan starts a second agent, for whatever reason the member has a session. The
    /// refused commit changes nothing.
    #[test]
    fn no_plan_starts_an_agent_for_a_member_with_a_session() {
        for (case, name, driver) in [
            ("configured", "alice", true),
            ("adopted", "kid", true),
            ("adopted, pull-only", "kid", false),
            ("configured, pull-only", "bob", false),
        ] {
            let mut w = World::new();
            if name == "kid" {
                w.spawn("alice", "kid");
            }
            if driver && name == "kid" {
                w.bind("kid");
            }
            if !driver {
                let p = json!({"swarm_id": SWARM, "member_id": name, "expected_session": null,
                    "operation_id": w.op()});
                w.gated("session.open", &p).unwrap();
            }
            let mut p = w.commit(&["lead", "alice", "bob", name]);
            if name != "kid" {
                p = w.commit(&ALL);
            }
            p["plan"] = json!([w.create_of(name)]);
            let session = w.session(name).unwrap();
            w.approved("policy.commit", &p);
            let before = w.ledger();
            let got = w.call("operator", "policy.commit", &p).unwrap_err();
            assert_eq!(got, "invalid_params plan_invalid", "{case}");
            assert_eq!(w.ledger(), before, "{case}");
            assert_eq!(w.session(name), Some(session), "{case}");
            assert_eq!(w.grants(), "0", "{case}");
            // Without that entry the same commit works.
            let mut p = w.commit(&["lead", "alice", "bob", name]);
            if name != "kid" {
                p = w.commit(&ALL);
            }
            w.gated("policy.commit", &p).unwrap();
        }
    }

    /// V3: what `session.open` does with the open work of the member is what its summary said.
    #[test]
    fn an_open_does_with_the_work_of_the_member_what_it_said() {
        for kind in ["create", "reset"] {
            for how in PROGRESS {
                let case = format!("{kind} {how}");
                let (mut w, id) = open_intent(kind);
                w.progress(&id, how);
                let name = if kind == "create" { "kid" } else { "alice" };
                let p = json!({"swarm_id": SWARM, "member_id": name, "operation_id": w.op(),
                    "expected_session": w.session(name)});
                let seen = w.approved("session.open", &p);
                let work: Vec<&str> = seen.lines().filter(|l| l.contains("open work")).collect();
                let row = seen.replace("\n\u{21b3} ", "");
                assert_eq!(work.len(), 1, "{case}: {seen}");
                assert!(row.contains(&id), "{case}: {seen}");
                let got = w.call("operator", "session.open", &p).map(drop);
                let cancelled = format!("intent_id = '{id}' AND state = 'cancelled'");
                if row.contains("the call is refused until it is settled") {
                    assert_eq!(got.unwrap_err(), "conflict member_busy", "{case}");
                    assert!(w.intents(&cancelled).is_empty(), "{case}");
                } else {
                    assert!(
                        row.contains("it ends without being carried out"),
                        "{case}: {seen}"
                    );
                    got.unwrap_or_else(|e| panic!("{case}: {e}"));
                    assert_eq!(w.intents(&cancelled), [id], "{case}");
                }
            }
        }
        // No open work, no word of it.
        let mut w = World::new();
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": w.op(),
            "expected_session": null});
        assert!(!w.approved("session.open", &p).contains("open work"));
    }

    /// V3: who stays below an adopted member, by the lineage after the commit. A member that the
    /// same commit adopts has its own entry, and so has what is below that one.
    #[test]
    fn who_stays_below_an_adopted_member_is_named() {
        for (members, want) in [
            (
                &["lead", "alice", "bob", "kid"][..],
                &[("kid", &["grandkid", "third"][..])][..],
            ),
            (
                &["lead", "alice", "bob", "grandkid"],
                &[("grandkid", &["third"])],
            ),
            (
                &["lead", "alice", "bob", "kid", "grandkid"],
                &[("kid", &[]), ("grandkid", &["third"])],
            ),
            (&["lead", "bob", "kid"], &[("kid", &["grandkid", "third"])]),
            (&["lead", "alice", "bob", "third"], &[("third", &[])]),
            (&["lead", "alice", "bob", "waits"], &[("waits", &[])]),
        ] {
            let mut w = World::new();
            for (parent, name) in [("lead", "kid"), ("kid", "grandkid"), ("grandkid", "third")] {
                w.worker(parent, name);
            }
            w.worker("grandkid", "gone");
            w.end("gone");
            w.spawn("lead", "waits");
            let p = w.commit(members);
            let seen = w.gated_text("policy.commit", &p).replace("\n\u{21b3} ", "");
            for (name, below) in want {
                let entry = seen.split_once(&format!("    \"{name}\"")).unwrap().1;
                let entry = entry.split("\n    \"").next().unwrap();
                let line = entry.lines().find(|l| l.contains("stay below it"));
                let listed: Vec<&str> = line
                    .iter()
                    .flat_map(|l| l.rsplit(": ").next().unwrap().split(", "))
                    .map(|n| n.trim_matches('"'))
                    .collect();
                assert_eq!(listed, *below, "{members:?}: {seen}");
                for b in *below {
                    assert!(w.live(b), "{members:?} {b}");
                }
            }
        }
    }

    /// V5: reading takes nothing from the approval, and it ends its time after the passphrase.
    #[test]
    fn the_time_to_read_is_not_taken_from_an_approval() {
        for (read, wait, works) in [
            (0, 299_999, true),
            (0, 300_000, false),
            (3_600_000, 0, true),
            (3_600_000, 299_999, true),
            (3_600_000, 300_000, false),
        ] {
            let mut w = World::new();
            let p = w.commit(&["lead", "alice", "bob", "carol"]);
            let (_, done) = w.approve("policy.commit", &p, &mut |w| w.h.clock.advance(read));
            let until = done.unwrap()["expires_at_ms"].as_u64().unwrap();
            let now = w.h.clock.wall().0;
            assert_eq!(until.checked_sub(now), Some(300_000), "{read}");
            w.h.clock.advance(wait);
            let got = w.call("operator", "policy.commit", &p).map(drop);
            let want = if works {
                Ok(())
            } else {
                Err(REQUIRED.to_owned())
            };
            assert_eq!(got, want, "{read} {wait}");
        }
    }

    // ------------------------------------------------------------ PLAN-ROWS (Lead #1111)

    /// L5: mail that the summary counted ends meanwhile, and records past their time are
    /// tidied up. Neither is what the human approved.
    #[test]
    fn mail_and_records_that_end_meanwhile_end_no_approval() {
        const DAY: u64 = 86_400_000;
        for (case, wait) in [("mail", 29 * 60_000), ("records", 28 * DAY - 60_000)] {
            for during in [true, false] {
                let mut w = World::new();
                w.worker("lead", "kid");
                for n in 0..3 {
                    w.send("kid", &format!("m-{n}"));
                }
                let r = w.done("driver", "driver.lease", &json!({"max": 2}));
                let l = &r["leases"][0];
                let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                    "outcome": {"kind": "uncertain"}});
                w.done("driver", "driver.report", &p);
                w.end("kid");
                // The pass before takes the spawn history away, on which the record waits.
                w.h.clock.advance(wait - 60_000);
                w.h.tick().unwrap();
                w.h.clock.advance(if case == "mail" {
                    60_000
                } else {
                    2 * DAY + 60_000
                });
                let rows = |w: &World| {
                    let n = |t: &str| w.one(&format!("SELECT count(*) FROM {t}"));
                    format!(
                        "{} lineage {} deliveries {} sessions {} used {}",
                        w.one("SELECT coalesce(group_concat(state), '-') FROM deliveries"),
                        n("lineage"),
                        n("deliveries"),
                        n("sessions"),
                        n("used_members")
                    )
                };
                let before = rows(&w);
                let p = w.commit(&KID);
                let pass = |w: &mut World| {
                    w.h.clock.advance(120_000);
                    w.h.tick().unwrap();
                };
                let (seen, done) = w.approve("policy.commit", &p, &mut |w| {
                    if during {
                        pass(w)
                    }
                });
                done.unwrap_or_else(|e| panic!("{e} {seen}"));
                assert!(seen.contains("coming back:    1"), "{seen}");
                if !during {
                    pass(&mut w);
                }
                let after = rows(&w);
                assert_ne!(before, after, "{case}");
                assert_eq!(
                    w.one("SELECT count(*) FROM lineage") == "0",
                    case == "records"
                );
                w.done("operator", "policy.commit", &p);
            }
        }
    }

    /// L14: the proposal's own time ends between the approval and the call.
    #[test]
    fn a_proposal_that_expires_gives_no_member() {
        for during in [true, false] {
            for tick in [true, false] {
                let mut w = World::new();
                let p = w.commit_with(&ALL, &[]);
                w.gated("policy.commit", &p).unwrap();
                let p = w.ask("lead", "kid");
                w.h.clock.advance(86_400_000 - 100_000);
                let pass = |w: &mut World| {
                    w.h.clock.advance(100_000);
                    if tick {
                        w.h.tick().unwrap();
                    }
                };
                let (_, done) = w.approve("member.approve", &p, &mut |w| {
                    if during {
                        pass(w)
                    }
                });
                done.unwrap();
                if !during {
                    pass(&mut w);
                }
                let e = w.call("operator", "member.approve", &p).unwrap_err();
                assert!(e.contains("proposal_closed"), "{during} {tick}: {e}");
                assert!(!w.live("kid"));
                w.call("operator", "member.approve", &p).unwrap_err();
                assert_eq!(w.grants(), "0");
            }
        }
        // The control: a moment earlier it works.
        let mut w = World::new();
        let p = w.commit_with(&ALL, &[]);
        w.gated("policy.commit", &p).unwrap();
        let p = w.ask("lead", "kid");
        w.h.clock.advance(86_400_000 - 100_000);
        w.approved("member.approve", &p);
        w.h.clock.advance(99_999);
        w.done("operator", "member.approve", &p);
        assert!(w.live("kid"));
    }

    /// F4: a field that the method does not know, at every level.
    #[test]
    fn a_field_that_nobody_knows_is_not_approved() {
        let mut w = World::new();
        let requests = requests(&mut w);
        let mut n = 0;
        let mut wrong = Vec::new();
        for (method, p) in &requests {
            let mut all = vec![String::new()];
            places(p, "", &mut all);
            for at in all {
                let mut q = p.clone();
                let Some(o) = q.pointer_mut(&at).unwrap().as_object_mut() else {
                    continue;
                };
                // Names of members, Roles' maps and the like are data, not fields.
                if at.ends_with("/per_provider") || at.ends_with("/pools") {
                    continue;
                }
                o.insert("zz_unknown".to_owned(), json!("shell"));
                n += 1;
                match w.approve(method, &q, &mut |_| {}) {
                    (seen, Err(_)) if seen.is_empty() => {}
                    (seen, r) => wrong.push(format!(
                        "{method} {at}: {r:?} {}",
                        seen.contains("zz_unknown")
                    )),
                }
            }
        }
        assert!(n > 40 && wrong.is_empty(), "{n} {wrong:#?}");
    }

    /// P4: grants that were left out before and are written out now, and the other way round.
    #[test]
    fn grants_left_out_and_written_out_are_told_apart() {
        let core = json!([{"capability": "team.message", "scope": "*"}]);
        for format in [1, 2] {
            for back in [false, true] {
                let mut w = World::new();
                let mut p = w.commit(&ALL);
                let mut q = p.clone();
                p["policy"]["roles"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("grants");
                q["policy"]["roles"][0]["grants"] = core.clone();
                if format == 2 {
                    p["policy"] = second_format(&p["policy"]);
                    q["policy"] = second_format(&q["policy"]);
                }
                if back {
                    std::mem::swap(&mut p, &mut q);
                }
                w.gated("policy.commit", &p).unwrap();
                q["expected_revision"] = json!(p["expected_revision"].as_u64().unwrap() + 1);
                q["operation_id"] = json!(w.op());
                w.columns = Some(500);
                let seen = w.approved("policy.commit", &q);
                assert!(seen.contains("default rules"), "{format} {back}: {seen}");
                assert!(
                    !parts(&seen)
                        .lists
                        .get("changed")
                        .cloned()
                        .unwrap_or_default()
                        .is_empty()
                );
                w.done("operator", "policy.commit", &q);
            }
        }
    }
}
