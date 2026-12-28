//! What an approval rests on in the ledger (SPEC §12.4): a request is approved only for
//! what the ledger has, and the approval ends when that changes. Without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use swarm_kernel::operator;
    use swarm_kernel_core::lineage::{ADMISSION_DEADLINE_MS, LifecycleStore as _};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{
        Clock as _, ControlStore as _, NoFaults, PrincipalRef, PrincipalStore as _, WallMs,
    };
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";

    struct World {
        h: Harness<SqliteStore>,
        n: u8,
    }

    impl World {
        /// A driver owns the session of the configured `lead`, which may spawn.
        fn new() -> Self {
            Self::with(json!({}))
        }

        /// As [`Self::new`], with more of a fixture.
        fn with(more: Value) -> Self {
            let mut fixture = json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": policy(&["lead", "bob"]),
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["lifecycle"]}},
                "passphrases": ["operator"],
                "authority": {SWARM: {"origin": "created", "authority": "kernel",
                    "native_mode": "off"}},
                "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV,
                    "epoch": 1, "binding": {"kind": "acme.chat", "handle": "lead"}}],
            });
            for (k, v) in more.as_object().unwrap() {
                fixture[k] = v.clone();
            }
            let mut w = Self {
                h: authority_harness(&fixture).unwrap(),
                n: 0,
            };
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["acme.chat"], "operation_id": w.op()});
            w.call("driver", "driver.attach", &p).unwrap();
            w
        }

        fn op(&mut self) -> String {
            self.n = self.n.checked_add(1).unwrap();
            format!("op-{}", self.n)
        }

        /// The answer, or the reason (else the code) of a refusal.
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let c = self.h.caller(who).unwrap().on(ConnectionId(1));
            let r = self.h.call(&c, method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            let why = e["data"]["reason"].as_str().or(e["code"].as_str());
            Err(why.unwrap().to_owned())
        }

        /// The driver starts again and takes the kind that a spawn of 0.3 is for as well.
        fn takes_spawned(&mut self) {
            let p = json!({"swarm_id": SWARM, "worker_generation": 2,
                "binding_kinds": ["acme.chat", "paseo"], "operation_id": self.op()});
            self.call("driver", "driver.attach", &p).unwrap();
        }

        fn spawn(&mut self, name: &str) -> Result<Value, String> {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
                "member_id": name, "binding_kind": "paseo", "pool": "codex", "grants": [],
                "request_digest": digest("aa"), "launch_digest": digest("ee"),
                "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op});
            self.call("driver", "member.spawn", &p)
        }

        /// The approval of the operator: shown first, then stored.
        fn approve(&mut self, method: &str, p: &Value) -> Result<String, String> {
            let file = json!({"format": 1, "operator": OP, "kind": "operation",
                "method": method, "params": p});
            let request = operator::parse_request(file.to_string().as_bytes()).unwrap();
            let approval = operator::approval(&self.h.service, &request)?;
            assert_eq!(approval.facts_digest, Some(self.h.facts_digest(method, p)));
            self.grant(method, p, approval.facts_digest.unwrap());
            Ok(approval.text)
        }

        /// Stores a grant for the request that is bound to `facts`.
        fn grant(&mut self, method: &str, p: &Value, facts: [u8; 32]) {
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
                facts_digest: Some(facts),
                issued_at: at,
                expires_at: WallMs(at.0.saturating_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
        }

        /// How often a grant was used up with this outcome.
        fn used_up(&self, outcome: &str) -> usize {
            let end = format!("outcome {outcome}");
            let audit = self.h.service.store().audit_details().unwrap();
            let events = audit
                .iter()
                .filter(|(kind, text)| kind == "operator.grant.consumed" && text.ends_with(&end));
            events.count()
        }

        fn open_grants(&self) -> usize {
            let all = self.h.service.store().all_grants().unwrap();
            all.iter().filter(|g| g.consumed_at.is_none()).count()
        }

        /// The driver takes `id` and reports `outcome`, or is still at it.
        fn work_on(&mut self, id: &str, outcome: Option<&Value>) {
            let leased = self
                .call("driver", "driver.intents", &json!({"swarm_id": SWARM}))
                .unwrap();
            let all = leased["intents"].as_array().unwrap();
            let i = all.iter().find(|i| i["intent_id"] == id);
            let i = i.unwrap_or_else(|| panic!("{leased}"));
            if let Some(outcome) = outcome {
                let p = json!({"intent_id": id, "lease_epoch": i["lease_epoch"],
                    "outcome": outcome});
                self.call("driver", "driver.intent_report", &p).unwrap();
            }
        }

        fn end(&mut self, name: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": name,
                "operation_id": self.op()});
            self.call("operator", "member.terminate", &p).unwrap();
        }

        /// A `policy.commit` that makes `members` the members.
        fn commit(&mut self, members: &[&str], plan: Value) -> Value {
            json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                "policy": policy(members), "operation_id": self.op(), "plan": plan})
        }

        fn sql(&self, sql: &str) {
            let file = self.h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = rusqlite::Connection::open(file).unwrap();
            db.execute_batch("PRAGMA ignore_check_constraints = ON")
                .unwrap();
            assert_eq!(db.execute(sql, []).unwrap(), 1, "{sql}");
        }

        fn has_session(&self, member: &str) -> bool {
            let store = self.h.service.store();
            let s = store.current_session(&self.h.swarm, &member.parse().unwrap());
            s.unwrap().is_some()
        }
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy(members: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": if *m == "lead" {"lead"} else {"r"}}))
            .collect();
        json!({"format": 2, "roles": [{"role_id": "r", "grants": []},
                {"role_id": "lead", "grants": [{"capability": "swarm.spawn"}]}],
            "members": members, "concurrency": {"pools": {}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_pools": ["codex"], "out_of_policy": "propose"}})
    }

    /// The human approves a session for a member. An ID that names nobody yet could name
    /// somebody else by the time of the call: the next agent that a member spawns.
    #[test]
    fn no_session_is_approved_for_an_id_that_names_no_member() {
        let mut w = World::new();
        let p = json!({"swarm_id": SWARM, "operation_id": "o-1", "member_id": "kid",
            "expected_session": null, "credential": {}});
        let approved = w.approve("session.open", &p);
        w.spawn("kid").unwrap();
        let opened = w.call("operator", "session.open", &p);
        assert!(approved.is_err(), "{approved:?}\n{opened:?}");
        assert_eq!(opened, Err("approval_required".to_owned()));
        assert!(!w.has_session("kid"));
        // Once the member is there, the same request is approved and names it.
        w.approve("session.open", &p).unwrap();
        w.call("operator", "session.open", &p).unwrap();
        assert!(w.has_session("kid"));
    }

    /// A new session takes the place of the `create` that waits for a driver: the human is told.
    #[test]
    fn a_new_session_is_shown_with_the_create_that_it_ends() {
        let mut w = World::new();
        w.spawn("kid").unwrap();
        let create = open_intent_of(&w, "create");
        let p = json!({"swarm_id": SWARM, "operation_id": "o-1", "member_id": "kid",
            "expected_session": null});
        let shown = w.approve("session.open", &p).unwrap();
        let line = format!(
            "  open work:      create {create}, now pending, attempt 0; it ends without being \
             carried out, unless a driver takes it first: then the call is refused\n"
        );
        assert!(shown.contains(&line), "{shown}");
        w.call("operator", "session.open", &p).unwrap();
        let open = w.h.service.store().open_intents(&w.h.swarm).unwrap();
        assert!(open.is_empty(), "{open:?}");
    }

    const REFUSED: Result<Value, &str> = Err("approval_required");

    fn refused(r: Result<Value, String>) {
        assert_eq!(
            r.as_ref().map_err(String::as_str),
            REFUSED.as_ref().map_err(|e| *e)
        );
    }

    /// The human was told that `kid` is new. When an agent has spawned it by then, or it has
    /// even ended again, the commit does not take over or bring back what nobody saw.
    #[test]
    fn a_new_id_that_gets_a_past_ends_the_approval() {
        for ended in [false, true] {
            let mut w = World::new();
            let p = w.commit(&["lead", "bob", "kid"], json!([]));
            let shown = w.approve("policy.commit", &p).unwrap();
            assert!(shown.contains("added:          1\n    \"kid\""), "{shown}");
            w.spawn("kid").unwrap();
            if ended {
                w.end("kid");
            }
            refused(w.call("operator", "policy.commit", &p));
            assert_eq!((w.used_up("facts_changed"), w.open_grants()), (1, 0));
            // The approval is gone, whatever happens afterwards.
            refused(w.call("operator", "policy.commit", &p));
            let shown = w.approve("policy.commit", &p).unwrap();
            let now = if ended { "coming back" } else { "adopted" };
            assert!(
                shown.contains(&format!("{:<18}1\n    \"kid\"", format!("  {now}:"))),
                "{shown}"
            );
            assert!(shown.contains("added:          0\n"), "{shown}");
            w.call("operator", "policy.commit", &p).unwrap();
        }
    }

    /// An approved adoption is for this member under this parent, and only while it lives.
    #[test]
    fn an_adopted_member_that_ends_is_not_brought_back() {
        let mut w = World::new();
        w.spawn("kid").unwrap();
        let p = w.commit(&["lead", "bob", "kid"], json!([]));
        w.approve("policy.commit", &p).unwrap();
        w.end("kid");
        refused(w.call("operator", "policy.commit", &p));
        assert_eq!(w.used_up("facts_changed"), 1);
    }

    /// The approval is for a live member, and `principal rotate --leaked` ends it in another
    /// process: after the gate compared the facts, or after the request decided and before it
    /// writes. Each run compares them again.
    #[test]
    fn a_rotation_beside_the_commit_ends_the_approval() {
        for at in [points::GRANT_CONSUME, points::LIFECYCLE] {
            let mut w = World::new();
            w.spawn("kid").unwrap();
            let p = w.commit(&["lead", "bob", "kid"], json!([]));
            let shown = w.approve("policy.commit", &p).unwrap();
            assert!(shown.contains("adopted:        1\n"), "{shown}");
            let dir = w.h.service.store().dir().unwrap().to_owned();
            let now = WallMs(w.h.clock.wall().0 + 1);
            w.h.faults.hook(at, move || {
                let faults = Arc::new(NoFaults);
                let mut other = SqliteStore::open_beside_damage(&dir, faults, false).unwrap();
                let who = PrincipalRef::Driver(DRV.parse().unwrap());
                let forms = swarm_kernel_testkit::fakes::forms();
                let done = other.rotate_leaked(&who, [9; 32], now, &forms);
                assert_eq!(done.unwrap().unwrap().total.members_terminated, 1);
            });
            refused(w.call("operator", "policy.commit", &p));
            assert!(!w.h.faults.hooked(), "{at}: the command did not run");
            let used = (w.used_up("consumed"), w.used_up("facts_changed"));
            assert_eq!(used, (1, 1), "{at}");
            assert_eq!(w.open_grants(), 0, "{at}");
            let store = w.h.service.store();
            assert_eq!(store.policy(&w.h.swarm).unwrap().unwrap().revision, 1);
            let kid = store.latest_lineage(&w.h.swarm, &"kid".parse().unwrap());
            assert!(kid.unwrap().unwrap().is_terminated(), "{at}");
            // The same request goes on once a human has seen what it does now.
            let shown = w.approve("policy.commit", &p).unwrap();
            assert!(shown.contains("coming back:    1\n"), "{shown}");
            w.call("operator", "policy.commit", &p).unwrap();
        }
    }

    /// The same for a retry and a requeue, whose approval is for the attempt that was shown.
    #[test]
    fn another_attempt_beside_a_resolve_ends_the_approval() {
        let requeue = json!({"swarm_id": SWARM, "delivery_id": DELIVERY, "action": "requeue",
            "accept_duplicate": true, "operation_id": "again"});
        let retry = json!({"intent_id": INTENT, "action": "retry", "accept_duplicate": true,
            "operation_id": "again"});
        let of_message = ("delivery.resolve", &requeue, "deliveries");
        let of_intent = ("intent.resolve", &retry, "intents");
        for (at, (method, p, table)) in [
            (points::GRANT_CONSUME, of_message),
            (points::APPLY, of_message),
            (points::GRANT_CONSUME, of_intent),
            (points::LIFECYCLE, of_intent),
        ] {
            let mut w = match table {
                "intents" => uncertain_create(),
                _ => uncertain_message(),
            };
            w.approve(method, p).unwrap();
            let file = w.h.service.store().dir().unwrap().join("ledger.sqlite3");
            w.h.faults.hook(at, move || {
                let db = rusqlite::Connection::open(file).unwrap();
                let next = format!("UPDATE {table} SET lease_epoch = lease_epoch + 1");
                assert_eq!(db.execute(&next, []).unwrap(), 1);
            });
            refused(w.call("operator", method, p));
            assert!(!w.h.faults.hooked(), "{method} {at}");
            let used = (w.used_up("consumed"), w.used_up("facts_changed"));
            assert_eq!(used, (1, 1), "{method} {at}");
            let state = format!("SELECT state FROM {table}");
            let file = w.h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = rusqlite::Connection::open(file).unwrap();
            let state: String = db.query_row(&state, [], |r| r.get(0)).unwrap();
            assert_eq!(state, "uncertain", "{method} {at}");
        }
    }

    /// No agent can keep its removal from being committed: what it spawns meanwhile ends too.
    #[test]
    fn a_spawn_below_a_removed_member_does_not_end_the_approval() {
        let mut w = World::new();
        w.spawn("one").unwrap();
        let archive = json!([{"action": "archive", "member_id": "lead",
            "expected_session": {"session_id": LEAD, "epoch": 1}, "replay_key": "rk-1"}]);
        let p = w.commit(&["bob"], archive);
        let shown = w.approve("policy.commit", &p).unwrap();
        assert!(
            shown.contains("\n    \"one\" generated by \"lead\"\n"),
            "{shown}"
        );
        w.spawn("two").unwrap();
        w.call("operator", "policy.commit", &p).unwrap();
        assert_eq!(w.used_up("facts_changed"), 0);
        for name in ["one", "two"] {
            let p = w.commit(&["bob"], json!([]));
            let gone = w.h.service.ended_by(&w.h.swarm, &next(&p)).unwrap();
            assert!(gone.is_empty(), "{name} is still there: {gone:?}");
        }
    }

    fn next(p: &Value) -> swarm_kernel_core::policy::Policy {
        let wire: swarm_kernel_proto::wire::PolicyWire =
            serde_json::from_value(p["policy"].clone()).unwrap();
        wire.to_core().unwrap()
    }

    /// An unrelated spawn changes nothing that was approved.
    #[test]
    fn another_spawn_does_not_end_the_approval() {
        let mut w = World::new();
        let p = w.commit(&["lead", "bob", "carol"], json!([]));
        w.approve("policy.commit", &p).unwrap();
        w.spawn("kid").unwrap();
        w.call("operator", "policy.commit", &p).unwrap();
    }

    #[test]
    fn the_grant_with_the_right_facts_is_used_and_old_ones_go_together() {
        for right in [false, true] {
            let mut w = World::new();
            let p = w.commit(&["lead", "bob", "kid"], json!([]));
            w.approve("policy.commit", &p).unwrap();
            w.approve("policy.commit", &p).unwrap();
            w.spawn("kid").unwrap();
            if right {
                w.approve("policy.commit", &p).unwrap();
                w.call("operator", "policy.commit", &p).unwrap();
                assert_eq!((w.used_up("consumed"), w.used_up("facts_changed")), (1, 0));
                assert_eq!(w.open_grants(), 2);
            } else {
                refused(w.call("operator", "policy.commit", &p));
                assert_eq!((w.used_up("consumed"), w.used_up("facts_changed")), (0, 2));
            }
        }
    }

    /// A grant of another kernel version, or one that somebody changed.
    #[test]
    fn a_foreign_digest_is_refused() {
        let mut w = World::new();
        let p = w.commit(&["lead", "bob", "carol"], json!([]));
        let of_another_method = w.h.facts_digest(
            "paseo.swarm.register",
            &json!({"locator": "l",
            "team_id": "t", "operation_id": "o"}),
        );
        for facts in [[0; 32], of_another_method] {
            w.grant("policy.commit", &p, facts);
            refused(w.call("operator", "policy.commit", &p));
        }
        assert_eq!((w.used_up("facts_changed"), w.open_grants()), (2, 0));
    }

    /// Facts that cannot be read are no changed facts: the damage is answered as everywhere,
    /// and the approval is not used up. Without a grant nothing is read and nothing told.
    #[test]
    fn unreadable_facts_leave_the_grant() {
        let mut w = World::new();
        w.spawn("kid").unwrap();
        w.end("kid");
        let p = w.commit(&["lead", "bob", "kid"], json!([]));
        w.sql("UPDATE used_members SET member_id = 'no name' WHERE member_id = 'kid'");
        w.sql("UPDATE spawn_history SET member_id = 'x' WHERE member_id = 'kid'");
        refused(w.call("operator", "policy.commit", &p));
        w.grant("policy.commit", &p, [1; 32]);
        let r = w.call("operator", "policy.commit", &p);
        assert_eq!(r, Err("corrupt_store".to_owned()));
        assert_eq!((w.used_up("facts_changed"), w.open_grants()), (0, 1));
    }

    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";

    fn uncertain_create() -> World {
        World::with(json!({"intents": [{"intent_id": INTENT, "kind": "create",
            "member_id": "bob", "origin": "apply", "replay_key": "rk-bob",
            "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
            "binding_kind": "acme.chat", "state": "uncertain", "outcome_unknown": true,
            "lease_epoch": 1, "lease": {"driver_id": DRV, "driver_epoch": 1,
                "attach_epoch": 1}}]}))
    }

    /// Two approvals of a retry are for one attempt. The first starts another one, and when
    /// that ends in the same state the second does not count for it.
    #[test]
    fn an_approved_retry_is_for_the_attempt_that_was_shown() {
        let mut w = uncertain_create();
        let retry = |op: &str| {
            json!({"intent_id": INTENT, "action": "retry",
            "accept_duplicate": true, "operation_id": op})
        };
        let (first, second) = (retry("r-1"), retry("r-2"));
        let shown = w.approve("intent.resolve", &first).unwrap();
        assert!(
            shown.contains("uncertain, attempt 1, its outcome is not known"),
            "{shown}"
        );
        w.approve("intent.resolve", &second).unwrap();
        w.call("operator", "intent.resolve", &first).unwrap();
        let leased = w
            .call("driver", "driver.intents", &json!({"swarm_id": SWARM}))
            .unwrap();
        let epoch = &leased["intents"][0]["lease_epoch"];
        assert_eq!(epoch, 2, "{leased}");
        let report = json!({"intent_id": INTENT, "lease_epoch": epoch,
            "outcome": {"kind": "uncertain"}});
        w.call("driver", "driver.intent_report", &report).unwrap();
        refused(w.call("operator", "intent.resolve", &second));
        let shown = w.approve("intent.resolve", &second).unwrap();
        assert!(shown.contains("uncertain, attempt 2"), "{shown}");
        w.call("operator", "intent.resolve", &second).unwrap();
    }

    /// SPEC §15.8: `abandon` takes every open intent. A driver that does its work between the
    /// approval and the call, whatever comes of it, does not end the approval.
    fn abandoned_however_far(kind: &str) {
        for (outcome, may_have_run) in [
            (
                Some(json!({"kind": "refused", "retryable": true, "reason": "down"})),
                false,
            ),
            (None, true),
            (Some(json!({"kind": "uncertain"})), true),
        ] {
            let mut w = World::new();
            let id = open_intent(&mut w, kind);
            let p = json!({"intent_id": id, "action": "abandon", "operation_id": "a"});
            let shown = w.approve("intent.resolve", &p).unwrap();
            assert!(shown.contains("pending, attempt 0\n"), "{shown}");
            assert!(
                shown.contains("none, nothing is left of an attempt"),
                "{shown}"
            );
            assert!(shown.contains("however far it got by then"), "{shown}");
            w.work_on(&id, outcome.as_ref());
            // Who reads it only now sees where the work may have left something.
            let later = json!({"intent_id": id, "action": "abandon", "operation_id": "b"});
            let shown = w.approve("intent.resolve", &later).unwrap();
            let there = format!("effect domain:  {DRV} kind \"acme.chat\"\n");
            assert_eq!(shown.contains(&there), may_have_run, "{shown}");
            let done = w.call("operator", "intent.resolve", &p).unwrap();
            assert_eq!(done["state"], "failed", "{outcome:?}");
            assert_eq!(w.used_up("facts_changed"), 0);
        }
    }

    /// An intent of `kind` that no driver has leased yet.
    fn open_intent(w: &mut World, kind: &str) -> String {
        let plan = json!([{"action": "create", "member_id": "bob", "replay_key": "rk-1",
            "launch_digest": digest("11"), "prompt_digest": digest("22"),
            "binding_kind": "acme.chat"}]);
        let p = w.commit(&["lead", "bob"], plan);
        w.approve("policy.commit", &p).unwrap();
        w.call("operator", "policy.commit", &p).unwrap();
        if kind == "archive" {
            let create = open_intent_of(w, "create");
            w.work_on(&create, None);
            let p = json!({"swarm_id": SWARM, "member_id": "bob", "intent_id": create,
                "binding": {"kind": "acme.chat", "handle": "bob"}, "operation_id": w.op()});
            let bound = w.call("driver", "session.bind", &p).unwrap();
            let plan = json!([{"action": "archive", "member_id": "bob", "replay_key": "rk-2",
                "expected_session": bound["session"]}]);
            let mut p = w.commit(&["lead"], plan);
            p["expected_revision"] = json!(2);
            w.approve("policy.commit", &p).unwrap();
            w.call("operator", "policy.commit", &p).unwrap();
        }
        open_intent_of(w, kind)
    }

    /// A `cleanup` is there because a driver may have left something: the text names where from the
    /// start (SPEC §15.8), and what stays when nobody carries it out.
    #[test]
    fn an_abandoned_cleanup_is_shown_with_its_domain() {
        let mut w = World::new();
        w.takes_spawned();
        w.spawn("kid").unwrap();
        let create = open_intent_of(&w, "create");
        w.work_on(&create, None);
        w.end("kid");
        let p = json!({"intent_id": open_intent_of(&w, "cleanup"), "action": "abandon",
            "operation_id": w.op()});
        let shown = w.approve("intent.resolve", &p).unwrap();
        assert!(shown.contains("pending, attempt 0\n"), "{shown}");
        assert!(
            shown.contains(&format!("effect domain:  {DRV} kind ")),
            "{shown}"
        );
        assert!(shown.contains("what it was to clean up stays"), "{shown}");
        assert!(!shown.contains("without a session"), "{shown}");
    }

    /// What becomes of a generated member whose `create` is abandoned is in the text, and it is
    /// what happens (SPEC §14.4). A configured member has no deadline.
    #[test]
    fn a_member_whose_create_is_abandoned_ends_at_its_deadline() {
        let words = "ends at its admission deadline";
        let mut w = World::new();
        w.spawn("kid").unwrap();
        let p = json!({"intent_id": open_intent_of(&w, "create"), "action": "abandon",
            "operation_id": w.op()});
        let shown = w.approve("intent.resolve", &p).unwrap();
        assert!(shown.contains(words), "{shown}");
        w.call("operator", "intent.resolve", &p).unwrap();
        for (ms, live) in [(ADMISSION_DEADLINE_MS - 1, 1), (1, 0)] {
            w.h.clock.advance(ms);
            w.h.service.tick().unwrap();
            let members = w.h.service.store().live_lineage(&w.h.swarm).unwrap();
            assert_eq!(members.len(), live, "{ms}");
        }

        let mut w = World::new();
        let id = open_intent(&mut w, "create");
        let p = json!({"intent_id": id, "action": "abandon", "operation_id": w.op()});
        let shown = w.approve("intent.resolve", &p).unwrap();
        assert!(!shown.contains(words), "{shown}");
    }

    /// The other call beside the online switch that a driver can take the approval from
    /// (SPEC §12.4), and the way out.
    #[test]
    fn a_driver_that_takes_the_create_ends_the_approval_of_a_new_session() {
        let mut w = World::new();
        w.takes_spawned();
        w.spawn("kid").unwrap();
        let create = open_intent_of(&w, "create");
        let p = json!({"swarm_id": SWARM, "operation_id": w.op(), "member_id": "kid",
            "expected_session": null});
        w.approve("session.open", &p).unwrap();
        w.work_on(&create, None);
        let busy = w.call("operator", "session.open", &p).unwrap_err();
        assert!(format!("{busy:?}").contains("member_busy"), "{busy:?}");
        refused(w.call("operator", "session.open", &p));

        let abandon = json!({"intent_id": create, "action": "abandon", "operation_id": w.op()});
        w.approve("intent.resolve", &abandon).unwrap();
        w.call("operator", "intent.resolve", &abandon).unwrap();
        w.approve("session.open", &p).unwrap();
        w.call("operator", "session.open", &p).unwrap();
        assert!(w.has_session("kid"));
    }

    fn open_intent_of(w: &World, kind: &str) -> String {
        let open = w.h.service.store().open_intents(&w.h.swarm).unwrap();
        let i = open.iter().find(|i| i.kind.as_str() == kind);
        i.unwrap().intent_id.to_string()
    }

    #[test]
    fn a_driver_at_work_does_not_keep_a_create_from_being_abandoned() {
        abandoned_however_far("create");
    }

    #[test]
    fn a_driver_at_work_does_not_keep_an_archive_from_being_abandoned() {
        abandoned_however_far("archive");
    }

    /// An intent that is over by the time of the call is not failed after the fact: the call
    /// says so, and the approval is used up.
    #[test]
    fn an_intent_that_ended_meanwhile_is_not_abandoned() {
        let mut w = World::new();
        let id = open_intent(&mut w, "archive");
        let p = json!({"intent_id": id, "action": "abandon", "operation_id": "a"});
        w.approve("intent.resolve", &p).unwrap();
        w.work_on(&id, Some(&json!({"kind": "done"})));
        let told = w.call("operator", "intent.resolve", &p);
        assert_eq!(told, Err("intent_closed".to_owned()));
        // Two for the commits that made the intent.
        assert_eq!((w.used_up("consumed"), w.open_grants()), (3, 0));
        let e = w.approve("intent.resolve", &p).unwrap_err();
        assert!(e.contains("the intent is over: done"), "{e}");
    }

    /// The commit that adopts a member does not also stop or replace its agent. The next one
    /// does (SPEC §14.8).
    #[test]
    fn an_adoption_neither_resets_nor_archives() {
        const KID: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
        let session = |id: &str, member: &str| {
            json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "acme.chat", "handle": member}})
        };
        for action in ["reset", "archive"] {
            let mut w = World::with(json!({
                "sessions": [session(LEAD, "lead"), session(KID, "kid")],
                "lineage": [{"member_id": "kid", "parent_member_id": "lead", "generation": 1,
                    "state": "active", "depth": 1, "pool": "codex", "grants": [],
                    "activated_epoch": 1}]}));
            let mut entry = json!({"action": action, "member_id": "kid", "replay_key": "rk",
                "expected_session": {"session_id": KID, "epoch": 1}});
            if action == "reset" {
                entry["launch_digest"] = json!(digest("11"));
                entry["prompt_digest"] = json!(digest("22"));
                entry["binding_kind"] = json!("paseo");
            }
            let members = ["lead", "bob", "kid"];
            for (n, plan, want) in [
                (1, json!([entry]), Some("plan_invalid")),
                (1, json!([]), None),
                (2, json!([entry]), None),
            ] {
                let mut p = w.commit(&members, plan);
                p["expected_revision"] = json!(n);
                w.approve("policy.commit", &p).unwrap();
                let told = w.call("operator", "policy.commit", &p).err();
                assert_eq!(told.as_deref(), want, "{action} {n}");
            }
        }
    }

    /// A member that the policy adopts may be running, or start before the call. Its plan
    /// cannot start a second agent for it (SPEC §14.8).
    #[test]
    fn no_plan_creates_a_session_for_an_adopted_member_that_has_one() {
        for before in [true, false] {
            let mut w = World::new();
            w.spawn("kid").unwrap();
            let open = json!({"swarm_id": SWARM, "operation_id": "s", "member_id": "kid",
                "expected_session": null});
            if before {
                w.approve("session.open", &open).unwrap();
                w.call("operator", "session.open", &open).unwrap();
            }
            let create = json!([{"action": "create", "member_id": "kid", "replay_key": "rk",
                "launch_digest": digest("11"), "prompt_digest": digest("22"),
                "binding_kind": "acme.chat"}]);
            let p = w.commit(&["lead", "bob", "kid"], create);
            w.approve("policy.commit", &p).unwrap();
            if !before {
                w.approve("session.open", &open).unwrap();
                w.call("operator", "session.open", &open).unwrap();
            }
            let told = w.call("operator", "policy.commit", &p);
            assert_eq!(told, Err("plan_invalid".to_owned()), "{before}");
        }
    }

    const DELIVERY: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";

    /// Everybody may write to everybody.
    fn may_write(members: &[&str]) -> Value {
        let mut p = policy(members);
        p["roles"][0]["grants"] = json!([{"capability": "team.message", "scope": "*"}]);
        p["roles"][1]["grants"] = json!([{"capability": "swarm.spawn"},
            {"capability": "team.message", "scope": "*"}]);
        p
    }

    /// A message to `lead` whose first hand-off may have happened.
    fn uncertain_message() -> World {
        uncertain_between("bob", "lead", &[(LEAD, "lead")])
    }

    /// The same between these two, with these sessions.
    fn uncertain_between(from: &str, to: &str, sessions: &[(&str, &str)]) -> World {
        const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
        const NOW: u64 = 1_700_000_000_000;
        let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
        let session = |(id, member): &(&str, &str)| {
            json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "acme.chat", "handle": member}})
        };
        World::with(json!({
            "sessions": sessions.iter().map(session).collect::<Vec<_>>(),
            "policy": may_write(&["lead", "bob"]),
            "messages": [{"message_id": id, "thread_id": "t", "summary": "s", "body": "b",
                "from_member_id": from, "to_member_id": to, "admitted_at_utc_ms": NOW}],
            "deliveries": [{"delivery_id": DELIVERY, "message_id": id, "state": "uncertain",
                "outcome_unknown": true, "lease_epoch": 1, "driver_epoch": 1,
                "lease_holder": "driver", "expires_at_utc_ms": NOW + 1_800_000}]}))
    }

    /// The same for a message: the approval of one more try is for the try that was shown.
    #[test]
    fn an_approved_requeue_is_for_the_attempt_that_was_shown() {
        let mut w = uncertain_message();
        let requeue = |op: &str| {
            json!({"swarm_id": SWARM, "delivery_id": DELIVERY, "action": "requeue",
                "accept_duplicate": true, "operation_id": op})
        };
        let (first, second) = (requeue("r-1"), requeue("r-2"));
        for p in [&first, &second] {
            let shown = w.approve("delivery.resolve", p).unwrap();
            assert!(shown.contains("attempt 1"), "{shown}");
        }
        w.call("operator", "delivery.resolve", &first).unwrap();
        let leased = w.call("driver", "driver.lease", &json!({})).unwrap();
        let epoch = &leased["leases"][0]["lease_epoch"];
        assert_eq!(epoch, 2, "{leased}");
        let report = json!({"delivery_id": DELIVERY, "lease_epoch": epoch,
            "outcome": {"kind": "uncertain"}});
        w.call("driver", "driver.report", &report).unwrap();
        refused(w.call("operator", "delivery.resolve", &second));
        let shown = w.approve("delivery.resolve", &second).unwrap();
        assert!(shown.contains("attempt 2"), "{shown}");
        w.call("operator", "delivery.resolve", &second).unwrap();
    }

    /// SPEC §8: the next lease would settle the message again, so nobody is asked to approve it.
    #[test]
    fn a_requeue_that_no_lease_would_deliver_is_not_shown() {
        let resolve = |action: &str| {
            let mut p = json!({"swarm_id": SWARM, "delivery_id": DELIVERY, "action": action,
                "operation_id": action});
            if action == "requeue" {
                p["accept_duplicate"] = json!(true);
            }
            p
        };
        let (without_bob, mut without_right) = (policy(&["lead"]), policy(&["lead", "bob"]));
        without_right["roles"][0]["grants"] = json!([]);
        for (next, why) in [
            (
                without_bob,
                "its sender \"bob\" was removed after it sent it",
            ),
            (
                without_right,
                "its sender \"bob\" may no longer write to \"lead\"",
            ),
        ] {
            let mut w = uncertain_message();
            assert!(w.approve("delivery.resolve", &resolve("requeue")).is_ok());
            let mut p = w.commit(&["lead"], json!([]));
            p["policy"] = next;
            w.approve("policy.commit", &p).unwrap();
            w.call("operator", "policy.commit", &p).unwrap();
            let told = w.approve("delivery.resolve", &resolve("requeue"));
            let told = told.unwrap_err();
            assert!(told.contains(why), "{told}");
            assert!(told.contains("abandon"), "{told}");
            assert!(w.approve("delivery.resolve", &resolve("abandon")).is_ok());
        }
    }

    /// The human reads the reason that is true, also where another one would be true as well, and
    /// a message that can go out again is shown.
    #[test]
    fn a_requeue_is_refused_for_the_real_reason() {
        fn commits(w: &mut World, revision: u32, members: &[&str], plan: &Value) {
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": may_write(members), "operation_id": w.op(),
                "plan": plan});
            w.approve("policy.commit", &p).unwrap();
            w.call("operator", "policy.commit", &p).unwrap();
        }
        fn removed(w: &mut World) {
            let archive = json!([{"action": "archive", "member_id": "bob", "replay_key": "k",
                "expected_session": {"session_id": BOB, "epoch": 1}}]);
            commits(w, 1, &["lead"], &archive);
        }
        fn back_again(w: &mut World) {
            removed(w);
            commits(w, 2, &["lead", "bob"], &json!([]));
        }
        fn another_session(w: &mut World) {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": LEAD, "epoch": 1},
                "reason": "exited", "operation_id": w.op()});
            w.call("driver", "session.end", &p).unwrap();
        }
        fn suspended(w: &mut World) {
            w.sql("UPDATE sessions SET suspended = 1 WHERE member = 'bob'");
        }
        let p = json!({"swarm_id": SWARM, "delivery_id": DELIVERY, "action": "requeue",
            "accept_duplicate": true, "operation_id": "again"});
        type Change = fn(&mut World);
        for (from, to, change, why) in [
            (
                "bob",
                "lead",
                back_again as Change,
                Some("its sender \"bob\" was removed after it sent it"),
            ),
            (
                "lead",
                "bob",
                removed,
                Some("its recipient \"bob\" is no member any more"),
            ),
            (
                "bob",
                "lead",
                another_session,
                Some("\"lead\" has not had the session that it was handed to"),
            ),
            ("bob", "lead", suspended, None),
        ] {
            let mut w = uncertain_between(from, to, &[(LEAD, "lead"), (BOB, "bob")]);
            change(&mut w);
            match (w.approve("delivery.resolve", &p), why) {
                (Ok(shown), None) => assert!(shown.contains("requeue"), "{shown}"),
                (Err(told), Some(why)) => assert!(told.contains(why), "{told}"),
                (got, _) => panic!("{why:?}: {got:?}"),
            }
        }
    }

    /// Every fact of SPEC §12.4 is in the digest, and so is the method. No request can change
    /// the parent or the generation of a used ID, so only this test shows that they are bound.
    #[test]
    fn every_fact_changes_the_digest() {
        use swarm_kernel_proto::envelope::Method;
        use swarm_kernel_server::approval::{Adopted, Facts};
        let policy = |member: &str, generation, parent: &str, returning: &[&str]| Facts::Policy {
            adopted: vec![Adopted {
                member: member.parse().unwrap(),
                generation,
                parent: parent.parse().unwrap(),
            }],
            returning: returning.iter().map(|m| m.parse().unwrap()).collect(),
        };
        let progress = |state, outcome_unknown, lease_epoch| Facts::Progress {
            state,
            outcome_unknown,
            lease_epoch,
        };
        let all = [
            Facts::None,
            Facts::Policy {
                adopted: Vec::new(),
                returning: Vec::new(),
            },
            policy("kid", 1, "lead", &[]),
            policy("kid", 2, "lead", &[]),
            policy("kid", 1, "bob", &[]),
            policy("cat", 1, "lead", &[]),
            policy("kid", 1, "lead", &["old"]),
            policy("kid", 1, "lead", &["cat"]),
            progress("uncertain", true, 1),
            progress("uncertain", true, 2),
            progress("uncertain", false, 1),
            progress("pending", true, 1),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for method in [Method::PolicyCommit, Method::IntentResolve] {
            for facts in &all {
                assert!(seen.insert(facts.digest(method).unwrap()), "{facts:?}");
            }
        }
    }

    /// What is not there any more has changed: the approval ends and the answer is the one of
    /// every other changed fact.
    #[test]
    fn what_is_gone_has_changed() {
        let mut w = World::new();
        for (method, p) in [
            (
                "intent.resolve",
                json!({"intent_id": INTENT, "action": "abandon", "operation_id": "i"}),
            ),
            (
                "delivery.resolve",
                json!({"swarm_id": SWARM, "delivery_id": DELIVERY, "action": "abandon",
                    "operation_id": "d"}),
            ),
        ] {
            w.grant(method, &p, [1; 32]);
            refused(w.call("operator", method, &p));
        }
        assert_eq!((w.used_up("facts_changed"), w.open_grants()), (2, 0));
    }

    /// A record that contradicts itself is not taken for one with the approved facts, although
    /// all of these are still in it (Lead #985).
    #[test]
    fn a_contradictory_record_has_no_facts() {
        let mut w = uncertain_create();
        let p = json!({"intent_id": INTENT, "action": "abandon", "operation_id": "o"});
        w.approve("intent.resolve", &p).unwrap();
        w.sql("UPDATE intents SET settled_at = 1");
        let told = w.call("operator", "intent.resolve", &p);
        assert_eq!(told, Err("corrupt_store".to_owned()));
        assert_eq!(w.open_grants(), 1);

        let mut w = uncertain_message();
        let p = json!({"swarm_id": SWARM, "delivery_id": DELIVERY, "action": "abandon",
            "operation_id": "o"});
        w.approve("delivery.resolve", &p).unwrap();
        w.sql("UPDATE deliveries SET terminal_at = 1");
        let told = w.call("operator", "delivery.resolve", &p);
        assert_eq!(told, Err("corrupt_store".to_owned()));
        assert_eq!(w.open_grants(), 1);

        let mut w = World::new();
        w.spawn("kid").unwrap();
        let p = w.commit(&["lead", "bob", "kid"], json!([]));
        w.approve("policy.commit", &p).unwrap();
        w.sql("UPDATE lineage SET terminated_at = 1");
        let told = w.call("operator", "policy.commit", &p);
        assert_eq!(told, Err("corrupt_store".to_owned()));
        assert_eq!(w.open_grants(), 1);
    }

    /// What the human reads and what the approval is bound to are one read: a kernel that
    /// writes in between changes neither.
    #[test]
    fn a_write_during_the_summary_is_not_seen() {
        let w = World::new();
        let store = w.h.service.store();
        let revision = || store.policy(&w.h.swarm).unwrap().unwrap().revision;
        let (before, after) = store
            .at_one_commit(|| {
                let before = revision();
                w.sql("UPDATE policies SET revision = 7");
                (before, revision())
            })
            .unwrap();
        assert_eq!((before, after, revision()), (1, 1, 7));
    }

    #[test]
    fn what_does_not_exist_is_named_before_the_passphrase() {
        let mut w = World::new();
        let other = "swarm_7123456789ABCDEFGHJKMNPQRS";
        let mut commit = w.commit(&["lead"], json!([]));
        commit["swarm_id"] = json!(other);
        for (method, p, what) in [
            (
                "intent.resolve",
                json!({"intent_id": INTENT, "action": "abandon",
                "operation_id": "o"}),
                "an intent that",
            ),
            (
                "delivery.resolve",
                json!({"swarm_id": SWARM, "operation_id": "o",
                "delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS", "action": "abandon"}),
                "a delivery that",
            ),
            ("policy.commit", commit, "a Swarm that"),
        ] {
            let e = w.approve(method, &p).unwrap_err();
            assert!(e.contains(what) && e.contains("does not have"), "{e}");
        }
    }
}
