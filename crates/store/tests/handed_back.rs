//! HANDED-BACK-SESSIONS step 1 (Lead #759): what a session from before a hand-back can
//! still cause after the Swarm is back under the kernel. Every ledger here is sound: the
//! kernel itself spawned, bound, handed back and switched. SQLite only, without Paseo.
//!
//! A test says what should happen. Those that fail show what happens today.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::authority::SettlementKind;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::authority::manifest_digest;
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::OfflineRequest;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn agent(name: &str) -> Value {
        json!({"kind": "paseo", "agent_id": name})
    }

    /// The error code and reason of a refused request.
    type Refused = (String, String);

    struct World {
        h: Harness<SqliteStore>,
        n: u32,
    }

    /// How the Swarm goes to the native host.
    #[derive(Clone, Copy, Debug)]
    enum Back {
        Online,
        Offline,
    }
    const BACK: [Back; 2] = [Back::Online, Back::Offline];

    impl World {
        /// The configured `lead` (it may spawn) and `bob`, both bound by driver A, and the
        /// spawned `x`, bound by A to `agent-x`. One message for `x` and one for `bob` may
        /// have been handed over.
        fn new() -> Self {
            let registered = json!({"authority": "kernel", "native_mode": "off",
                "mode_revision": 1});
            Self::with(&registered)
        }

        /// Never switched. The sessions are as `session.bind` of a 0.2 client leaves them.
        fn native() -> Self {
            Self::with(&json!({"authority": "native", "native_mode": "off",
                "mode_revision": 0}))
        }

        fn with(authority: &Value) -> Self {
            let member = |m: &str, r: &str| json!({"member_id": m, "role_id": r, "provider": "p"});
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["lifecycle"]})
            };
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 1, "orchestrator_member_id": "lead",
                    "roles": [
                        {"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                            {"capability": "team.message", "scope": "*"}]},
                        {"role_id": "worker",
                            "grants": [{"capability": "team.message", "scope": "*"}]}],
                    "members": [member("lead", "boss"), member("bob", "worker")],
                    "concurrency": {"per_provider": {"p": 9}, "expiry_minutes": 30},
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 9,
                        "max_depth": 2, "allowed_providers": ["p"]}},
                "authority": {SWARM: authority},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "a": driver(A), "b": driver(B)},
                "passphrases": ["operator"],
                "sessions": [
                    {"session_id": LEAD, "member_id": "lead", "driver_id": A, "epoch": 1,
                        "binding": agent("agent-lead")},
                    {"session_id": BOB, "member_id": "bob", "driver_id": A, "epoch": 1,
                        "binding": agent("agent-bob")}]});
            let h = authority_harness::<SqliteStore>(&f).unwrap();
            let mut w = Self { h, n: 0 };
            if authority["authority"] == "native" {
                return w;
            }
            w.attach("a");
            w.spawn("a", "x");
            w.bind("a", "x", "agent-x").unwrap();
            for to in ["x", "bob"] {
                w.send("a", "lead", to).unwrap();
            }
            assert_eq!(w.lease("a").len(), 2);
            w
        }

        fn db(&self) -> Connection {
            let file = self.h.service.store().dir().unwrap().join("ledger.sqlite3");
            Connection::open(file).unwrap()
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = self.db();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, Refused> {
            let on = ConnectionId(match who {
                "a" => 1,
                "b" => 2,
                _ => 3,
            });
            let c = self.h.caller(who).unwrap().on(on);
            let v: Version = "0.4".parse().unwrap();
            let r = self.h.call_at(&c, v, method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            Err((
                e["code"].as_str().unwrap_or_default().to_owned(),
                e["data"]["reason"].as_str().unwrap_or_default().to_owned(),
            ))
        }

        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            let r = self.call(who, method, p);
            r.unwrap_or_else(|e| panic!("{method} {p}: {e:?}"))
        }

        /// A request of the operator with its approval.
        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, Refused> {
            self.n = self.n.saturating_add(1);
            let mut id = [7; 32];
            id[..4].copy_from_slice(&self.n.to_be_bytes());
            let at = self.h.clock.wall();
            let grant = Grant {
                grant_id: GrantId::from_bytes(id),
                principal: OP.parse().unwrap(),
                node: self.h.node,
                instance: self.h.service.config().kernel_instance.unwrap(),
                kind: GrantKind::Operation,
                method: method.to_owned(),
                swarm: Some(SWARM.parse().unwrap()),
                operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
                request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
                issued_at: at,
                expires_at: WallMs(at.0.saturating_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
            self.call("operator", method, p)
        }

        fn op(&mut self) -> String {
            self.n = self.n.saturating_add(1);
            format!("op-{}", self.n)
        }

        fn attach(&mut self, who: &str) {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": self.op()});
            self.done(who, "driver.attach", &p);
        }

        /// The latest session of `member`, over or not.
        fn latest(&self, member: &str) -> Value {
            let sql = "SELECT session_id, epoch FROM sessions WHERE member = ?1
                       ORDER BY epoch DESC LIMIT 1";
            let read = |r: &rusqlite::Row<'_>| {
                Ok(json!({"session_id": r.get::<_, String>(0)?, "epoch": r.get::<_, i64>(1)?}))
            };
            self.db().query_row(sql, [member], read).unwrap()
        }

        /// Whether the session is recorded as ended.
        fn ended(&self, session: &Value) -> bool {
            let sql = "SELECT ended_at IS NOT NULL FROM sessions WHERE session_id = ?1";
            let id = session["session_id"].as_str().unwrap();
            self.db().query_row(sql, [id], |r| r.get(0)).unwrap()
        }

        fn spawn(&mut self, who: &str, name: &str) {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "operation_id": op, "parent": self.latest("lead"),
                "member_id": name, "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": op, "provider": "p"});
            assert_eq!(self.done(who, "member.spawn", &p)["outcome"], "admitted");
        }

        fn intents(&mut self, who: &str) -> Vec<Value> {
            let r = self.done(who, "driver.intents", &json!({"swarm_id": SWARM}));
            r["intents"].as_array().unwrap().clone()
        }

        /// Completes the open `create` or `reset` of `name` with a session of `agent`.
        fn bind(&mut self, who: &str, name: &str, to: &str) -> Result<Value, Refused> {
            let all = self.intents(who);
            let of = |i: &&Value| {
                i["member_id"] == name && (i["kind"] == "create" || i["kind"] == "reset")
            };
            let intent = all.iter().find(of).unwrap_or_else(|| panic!("{all:?}"));
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "member_id": name,
                "intent_id": intent["intent_id"], "binding": agent(to)});
            self.call(who, "session.bind", &p)
        }

        fn send(&mut self, who: &str, from: &str, to: &str) -> Result<Value, Refused> {
            let p = json!({"swarm_id": SWARM, "from": self.latest(from), "to": to,
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": self.op()});
            self.call(who, "message.send", &p)
        }

        /// Every message that `who` can lease now: its recipient and session.
        fn lease(&mut self, who: &str) -> Vec<Value> {
            let r = self.done(who, "driver.lease", &json!({"max": 8}));
            r["leases"].as_array().unwrap().clone()
        }

        fn hand_back(&mut self, how: Back) {
            let to = json!({"to": "native", "native_mode": "off", "drain_timeout_ms": 60_000,
                "host": host()});
            match how {
                Back::Online => {
                    let p = self.switch_params(&to);
                    let t = self.gated("swarm.mode.begin", &p).unwrap();
                    self.h.clock.advance(60_000);
                    let p = json!({"operation_id": self.op(),
                        "transition_id": t["transition_id"]});
                    self.done("operator", "swarm.mode.commit", &p);
                }
                Back::Offline => {
                    let mut p = self.switch_params(&json!({"native_mode": "off"}));
                    p.as_object_mut().unwrap().remove("to");
                    let request = OfflineRequest {
                        operator: OP.parse().unwrap(),
                        params: serde_json::from_value(p).unwrap(),
                        request_digest: [1; 32],
                    };
                    self.h.service.offline_downgrade(&request, 1).unwrap();
                }
            }
        }

        fn switch_params(&mut self, more: &Value) -> Value {
            let now = self.done("operator", "swarm.mode.get", &json!({"swarm_id": SWARM}));
            let mut p = json!({"swarm_id": SWARM, "operation_id": self.op(),
                "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "expected_lineage_revision": now["lineage_revision"],
                "expected_placement_revision": now["record"]["placement_revision"],
                "expected_driver_epoch": now["record"]["driver_epoch"]});
            let more = more.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            p
        }

        fn policy(&mut self) -> (Value, Value) {
            let r = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            (r["policy"].clone(), r["revision"].clone())
        }

        /// The policy with `add` and without `out`; on a `kernel` Swarm with `plan`.
        fn commit(
            &mut self,
            add: &[Value],
            out: &str,
            plan: Option<Value>,
        ) -> Result<Value, Refused> {
            let (mut policy, revision) = self.policy();
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| m["member_id"] != out);
            members.extend(add.iter().cloned());
            let mut p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": self.op()});
            if let Some(plan) = plan {
                p["plan"] = plan;
            }
            self.gated("policy.commit", &p)
        }

        /// The switch back to the kernel. `bindings` are (member, driver, agent).
        fn take_over(
            &mut self,
            import: &[&str],
            bindings: &[(&str, &str, &str)],
        ) -> Result<Value, Refused> {
            let (mut policy, _) = self.policy();
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| !import.iter().any(|i| m["member_id"] == *i));
            let resulting: PolicyWire = serde_json::from_value(policy).unwrap();
            let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
            let to = json!({"to": "kernel", "manifest_digest": none.as_str(),
                "manifest_count": 0, "import": import, "parentless_generated": [],
                "placement": {"project_ref": "p", "workspace_ref": "w"},
                "resulting_policy_digest": resulting.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [A, B], "last_native_seq": 0,
                "drain_timeout_ms": 60_000, "host": host()});
            let p = self.switch_params(&to);
            let t = self.gated("swarm.mode.begin", &p).unwrap();
            let bindings: Vec<Value> = bindings
                .iter()
                .map(|(m, d, a)| json!({"member_id": m, "driver_id": d, "binding": agent(a)}))
                .collect();
            let p = json!({"operation_id": self.op(), "transition_id": t["transition_id"],
                "bindings": bindings});
            let r = self.call("operator", "swarm.mode.commit", &p)?;
            for who in ["a", "b"] {
                self.attach(who);
            }
            Ok(r)
        }

        /// The `archive` intents ever issued, as `member session state`.
        fn archives(&self) -> Vec<String> {
            self.rows(
                "SELECT member_id || ' ' || quote(expected_session) || ' ' || state
                 FROM intents WHERE kind = 'archive'",
            )
        }

        /// The delivery that the first period left `uncertain` for `to`.
        fn uncertain(&self, to: &str) -> (String, String) {
            let sql = "SELECT delivery_id, state || CASE stranded WHEN 0 THEN '' ELSE
                       ' stranded' END FROM deliveries WHERE recipient = ?1
                       ORDER BY admission_order LIMIT 1";
            let read = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?));
            self.db().query_row(sql, [to], read).unwrap()
        }

        /// `session.open` is refused on every registered Swarm until the `ext.paseo` echo
        /// exists (H1-6), and a created Swarm is never handed back, so today it cannot meet
        /// such a session. To see what comes with the echo: a created Swarm with the rows
        /// that a hand-back and a switch back leave, the open session of an earlier `x` and
        /// of `bob`, and a new `x` that was spawned.
        fn open_world() -> Self {
            let mut w = Self::with(&json!({"origin": "created", "authority": "kernel",
                "native_mode": "off"}));
            let old = w.latest("x");
            let p = json!({"swarm_id": SWARM, "operation_id": "end", "scope": "remove",
                "target_member_id": "x"});
            w.done("operator", "member.terminate", &p);
            let db = w.db();
            db.execute("DELETE FROM intents WHERE kind = 'archive'", [])
                .unwrap();
            let sql = "UPDATE sessions SET ended_at = NULL, end_reason = NULL
                       WHERE session_id = ?1";
            let id = old["session_id"].as_str().unwrap();
            assert_eq!(db.execute(sql, [id]).unwrap(), 1);
            w.spawn("a", "x");
            w
        }

        fn open(&mut self, member: &str, expected: &Value) -> Result<Value, Refused> {
            let p = json!({"swarm_id": SWARM, "member_id": member,
                "expected_session": expected, "operation_id": self.op()});
            self.gated("session.open", &p)
        }

        fn requeue(&mut self, delivery: &str) -> Result<Value, Refused> {
            let p = json!({"swarm_id": SWARM, "delivery_id": delivery, "action": "requeue",
                "accept_duplicate": true, "operation_id": self.op()});
            self.gated("delivery.resolve", &p)
        }

        fn plan(&mut self, action: &str, member: &str, session: Option<&Value>) -> Value {
            let mut e = json!({"action": action, "member_id": member, "replay_key": self.op()});
            if action != "archive" {
                e["launch_digest"] = json!(digest("bb"));
                e["prompt_digest"] = json!(digest("cc"));
            }
            if let Some(s) = session {
                e["expected_session"] = s.clone();
            }
            json!([e])
        }
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "w",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    fn refused(code: &str, reason: &str) -> Refused {
        (code.to_owned(), reason.to_owned())
    }

    const LEAD_BACK: (&str, &str, &str) = ("lead", A, "agent-lead");

    fn generated_x() -> Value {
        json!({"member_id": "x", "role_id": "worker", "provider": "p", "parent_member_id": "lead"})
    }

    /// `x` of the kernel period is over. Its agent now works for the configured `y`, and a
    /// new `x` was spawned.
    fn later_x(how: Back) -> (World, Value) {
        let mut w = World::new();
        let old = w.latest("x");
        w.hand_back(how);
        let y = json!({"member_id": "y", "role_id": "worker", "provider": "p"});
        w.commit(&[y], "", None).unwrap();
        w.take_over(&[], &[LEAD_BACK, ("y", A, "agent-x")]).unwrap();
        w.spawn("a", "x");
        (w, old)
    }

    /// The configured `bob` got no binding at the switch back.
    fn unbound_bob(how: Back) -> (World, Value) {
        let mut w = World::new();
        let old = w.latest("bob");
        w.hand_back(how);
        w.take_over(&[], &[LEAD_BACK]).unwrap();
        (w, old)
    }

    // -------------------------------------------------------- 1. a later holder binds

    #[test]
    fn bind_of_a_later_generated_holder_archives_nothing() {
        for how in BACK {
            let (mut w, old) = later_x(how);
            w.bind("b", "x", "agent-new").unwrap();
            assert_eq!(w.archives(), Vec::<String>::new(), "{how:?} {old}");
        }
    }

    /// What the archive of the test above costs: its driver is told to end the agent that
    /// works for `y`.
    #[test]
    fn no_driver_is_told_to_end_the_agent_of_another_member() {
        for how in BACK {
            let (mut w, _) = later_x(how);
            w.bind("b", "x", "agent-new").unwrap();
            let told: Vec<Value> = w
                .intents("a")
                .into_iter()
                .filter(|i| i["kind"] == "archive")
                .collect();
            assert!(told.is_empty(), "{how:?}: {told:?}");
        }
    }

    #[test]
    fn bind_of_a_later_generated_holder_revokes_nothing() {
        for driver in ["a", "b"] {
            let (mut w, old) = later_x(Back::Online);
            let r = w.bind(driver, "x", "agent-new").unwrap();
            assert_eq!(r.get("revoked"), None, "{driver}: the old one is {old}");
        }
    }

    #[test]
    fn bind_of_an_imported_unbound_member_archives_nothing() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            w.commit(&[generated_x()], "", None).unwrap();
            w.take_over(&["x"], &[LEAD_BACK]).unwrap();
            // An imported member waits for its session; a later spawn gives it one.
            let p = json!({"swarm_id": SWARM, "operation_id": "end", "scope": "remove",
                "target_member_id": "x"});
            w.done("operator", "member.terminate", &p);
            w.spawn("a", "x");
            w.bind("b", "x", "agent-new").unwrap();
            assert_eq!(w.archives(), Vec::<String>::new(), "{how:?}");
        }
    }

    #[test]
    fn open_of_a_later_generated_holder_leaves_the_old_session() {
        let mut w = World::open_world();
        let r = w.open("x", &Value::Null).unwrap();
        assert_eq!(r.get("revoked"), None);
        assert_eq!(w.archives(), Vec::<String>::new());
    }

    // ------------------------------------------- 2. a configured member without a binding

    #[test]
    fn an_unbound_configured_member_cannot_send() {
        for how in BACK {
            let (mut w, _) = unbound_bob(how);
            let r = w.send("a", "bob", "lead");
            assert!(r.is_err(), "{how:?}: {r:?}");
        }
    }

    #[test]
    fn an_unbound_configured_member_gets_no_message_pushed() {
        for how in BACK {
            let (mut w, old) = unbound_bob(how);
            w.send("a", "lead", "bob").unwrap();
            let leases = w.lease("a");
            assert!(leases.is_empty(), "{how:?}: to {old}: {leases:?}");
        }
    }

    #[test]
    fn no_new_credential_for_a_session_that_was_handed_back() {
        for how in BACK {
            let (mut w, old) = unbound_bob(how);
            let p = json!({"swarm_id": SWARM, "session": old});
            let r = w
                .call("a", "session.credential.issue", &p)
                .map(|_| "issued");
            assert_eq!(r.err().map(|e| e.0), Some("conflict".to_owned()), "{how:?}");
        }
    }

    #[test]
    fn a_credential_from_before_does_not_come_back() {
        for how in BACK {
            let mut w = World::new();
            let p = json!({"swarm_id": SWARM, "session": w.latest("bob")});
            w.done("a", "session.credential.issue", &p);
            w.hand_back(how);
            w.take_over(&[], &[LEAD_BACK]).unwrap();
            let live = w.rows("SELECT state FROM credentials");
            assert_eq!(live, ["revoked"], "{how:?}");
        }
    }

    /// The operator can give the member a fresh session.
    #[test]
    fn create_for_an_unbound_configured_member_is_accepted() {
        for how in BACK {
            let (mut w, _) = unbound_bob(how);
            let plan = w.plan("create", "bob", None);
            let r = w.commit(&[], "", Some(plan));
            assert!(r.is_ok(), "{how:?}: {r:?}");
        }
    }

    #[test]
    fn remove_of_an_unbound_configured_member_needs_no_archive() {
        for how in BACK {
            let (mut w, _) = unbound_bob(how);
            let r = w.commit(&[], "bob", Some(json!([])));
            assert!(r.is_ok(), "{how:?}: {r:?}");
        }
    }

    #[test]
    fn remove_of_an_unbound_configured_member_archives_nothing() {
        for how in BACK {
            let (mut w, old) = unbound_bob(how);
            let plan = w.plan("archive", "bob", Some(&old));
            let r = w.commit(&[], "bob", Some(plan));
            let told = w.archives();
            assert!(told.is_empty(), "{how:?}: {r:?} {told:?}");
        }
    }

    #[test]
    fn no_reset_of_a_session_that_was_handed_back() {
        for how in BACK {
            let (mut w, old) = unbound_bob(how);
            let plan = w.plan("reset", "bob", Some(&old));
            let r = w.commit(&[], "", Some(plan));
            assert_eq!(
                r.err(),
                Some(refused("invalid_params", "plan_invalid")),
                "{how:?}"
            );
        }
    }

    /// The bind that follows such a reset. Another driver can only complete one that names
    /// a kind of its own.
    #[test]
    fn bind_after_that_reset_archives_nothing() {
        for how in BACK {
            let (mut w, old) = unbound_bob(how);
            let p = json!({"swarm_id": SWARM, "worker_generation": 2,
                "binding_kinds": ["paseo", "acme.chat"], "operation_id": "kinds"});
            w.done("b", "driver.attach", &p);
            let mut plan = w.plan("reset", "bob", Some(&old));
            plan[0]["binding_kind"] = json!("acme.chat");
            if w.commit(&[], "", Some(plan)).is_err() {
                continue;
            }
            let reset = w.intents("b").remove(0);
            let p = json!({"swarm_id": SWARM, "operation_id": "bind", "member_id": "bob",
                "intent_id": reset["intent_id"],
                "binding": {"kind": "acme.chat", "handle": "h"}});
            w.done("b", "session.bind", &p);
            assert_eq!(w.archives(), Vec::<String>::new(), "{how:?}");
        }
    }

    /// The old session of a configured parent counts as the live one of its chain.
    #[test]
    fn an_unbound_configured_member_cannot_spawn() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            w.take_over(&[], &[]).unwrap();
            let p = json!({"swarm_id": SWARM, "operation_id": "sp", "parent": w.latest("lead"),
                "member_id": "z", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "sp", "provider": "p"});
            let r = w.call("a", "member.spawn", &p);
            assert!(r.is_err(), "{how:?}: {r:?}");
        }
    }

    /// The new Workspace takes no session along that the kernel does not have.
    #[test]
    fn no_rebind_of_a_session_that_was_handed_back() {
        for how in BACK {
            let (mut w, old) = unbound_bob(how);
            let now = w.done("operator", "swarm.mode.get", &json!({"swarm_id": SWARM}));
            let p = json!({"swarm_id": SWARM, "operation_id": "place",
                "expected_placement_revision": now["record"]["placement_revision"],
                "placement": {"project_ref": "p", "workspace_ref": "w2"},
                "rebind": [{"member_id": "bob", "replay_key": "rb", "expected_session": old}]});
            let r = w.gated("placement.change", &p);
            assert!(r.is_err(), "{how:?}: {r:?}");
        }
    }

    #[test]
    fn open_for_an_unbound_configured_member_archives_nothing() {
        let mut w = World::open_world();
        let old = w.latest("bob");
        let absent = w.open("bob", &Value::Null);
        if absent.is_err() {
            w.open("bob", &old).unwrap();
        }
        let told = w.archives();
        assert!(told.is_empty(), "{absent:?}, then {told:?}");
    }

    /// Its driver may still say that it is over. Nobody is told to do anything.
    #[test]
    fn end_and_detach_only_record_the_end() {
        for how in BACK {
            for method in ["session.end", "driver.detach"] {
                for bob in [true, false] {
                    let (mut w, old) = if bob { unbound_bob(how) } else { later_x(how) };
                    let mut p = json!({"swarm_id": SWARM, "operation_id": "end"});
                    if method == "session.end" {
                        p["session"] = old.clone();
                        p["reason"] = json!("lost");
                    } else {
                        p["end_sessions"] = json!(true);
                    }
                    let before = w.rows("SELECT intent_id || state FROM intents ORDER BY 1");
                    let r = w.done("a", method, &p);
                    println!("{how:?} {method} bob {bob}: {r} ended {}", w.ended(&old));
                    let after = w.rows("SELECT intent_id || state FROM intents ORDER BY 1");
                    assert_eq!(before, after, "{how:?} {method} bob {bob}");
                }
            }
        }
    }

    // --------------------------------------------------------------- 3. uncertain work

    /// `x` comes back as an imported member with a binding.
    fn imported_x(how: Back, driver: &str, to: &str) -> World {
        let mut w = World::new();
        w.hand_back(how);
        w.commit(&[generated_x()], "", None).unwrap();
        w.take_over(&["x"], &[LEAD_BACK, ("x", driver, to)])
            .unwrap();
        w
    }

    /// The same member with the same native session: the harness knows the delivery.
    #[test]
    fn requeue_to_the_same_session_of_an_imported_member() {
        for how in BACK {
            let mut w = imported_x(how, A, "agent-x");
            let (id, state) = w.uncertain("x");
            let r = w.requeue(&id);
            let leases = w.lease("a").len();
            println!("{how:?}: {state}, requeue {r:?}, leases {leases}");
            assert!(r.is_ok(), "{how:?}: {r:?}");
        }
    }

    /// SPEC §15.9: the change of the recipient's session strands in its transaction.
    #[test]
    fn a_binding_at_the_switch_strands_what_was_bound_to_another_session() {
        for how in BACK {
            for (driver, to) in [(A, "agent-2"), (B, "agent-x")] {
                let mut w = imported_x(how, driver, to);
                let (id, state) = w.uncertain("x");
                let r = w.requeue(&id);
                assert_eq!(r.err(), Some(refused("conflict", "owner_changed")));
                assert_eq!(state, "uncertain stranded", "{how:?} {driver} {to}");
            }
        }
    }

    /// The configured `bob` returns with another session, and later gets the old one again.
    #[test]
    fn no_requeue_after_the_member_left_the_session_and_came_back() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            w.take_over(&[], &[LEAD_BACK, ("bob", A, "agent-2")])
                .unwrap();
            let (id, _) = w.uncertain("bob");
            assert_eq!(
                w.requeue(&id).err(),
                Some(refused("conflict", "owner_changed"))
            );
            let now = w.latest("bob");
            let plan = w.plan("reset", "bob", Some(&now));
            w.commit(&[], "", Some(plan)).unwrap();
            w.bind("a", "bob", "agent-bob").unwrap();
            let (_, state) = w.uncertain("bob");
            let r = w.requeue(&id);
            let leases = w.lease("a").len();
            assert_eq!(
                r.err(),
                Some(refused("conflict", "owner_changed")),
                "{how:?}: {state}, then {leases} lease(s)"
            );
        }
    }

    /// Another member of the same name with the same native session. The message was for the
    /// earlier one.
    #[test]
    fn a_later_holder_of_the_name_gets_no_message_of_the_earlier_one() {
        for how in BACK {
            for to in ["agent-x", "agent-2"] {
                let mut w = World::new();
                w.hand_back(how);
                w.take_over(&[], &[LEAD_BACK]).unwrap();
                w.spawn("a", "x");
                let before = w.uncertain("x").1;
                w.bind("a", "x", to).unwrap();
                let (id, state) = w.uncertain("x");
                let r = w.requeue(&id);
                let leases = w.lease("a").len();
                assert_eq!(
                    r.err(),
                    Some(refused("conflict", "owner_changed")),
                    "{how:?} {to}: {before}, {state}, then {leases} lease(s)"
                );
            }
        }
    }

    /// The unbound configured `bob`: his old session still counts as his current one.
    #[test]
    fn no_requeue_to_a_session_that_was_handed_back() {
        for how in BACK {
            let (mut w, _) = unbound_bob(how);
            let (id, state) = w.uncertain("bob");
            let r = w.requeue(&id);
            let leases = w.lease("a").len();
            assert_eq!(
                r.err(),
                Some(refused("conflict", "owner_changed")),
                "{how:?}: {state}, then {leases} lease(s)"
            );
        }
    }

    /// `delivery.resolve` works on the native Swarm too (SPEC §14.2). What it puts back into
    /// the queue there is not pushed after the return.
    #[test]
    fn no_requeue_while_the_swarm_is_native() {
        for how in BACK {
            for name in ["bob", "x"] {
                let mut w = World::new();
                w.hand_back(how);
                let (id, _) = w.uncertain(name);
                let r = w.requeue(&id);
                w.commit(&[generated_x()], "", None).unwrap();
                let back = [LEAD_BACK, ("bob", A, "agent-bob"), ("x", A, "agent-x")];
                w.take_over(&["x"], &back).unwrap();
                let state = w.uncertain(name).1;
                let pushed = w.lease("a").iter().any(|l| l["delivery_id"] == json!(id));
                assert!(
                    r.is_err(),
                    "{how:?} {name}: {r:?}, {state}, pushed {pushed}"
                );
            }
        }
    }

    /// Late evidence for the lease of the first period, from its driver.
    #[test]
    fn late_evidence_after_the_return() {
        for how in BACK {
            for evidence in ["handed_off", "not_attempted", "unknown"] {
                for world in ["bob", "x imported", "x later"] {
                    let (mut w, name) = match world {
                        "bob" => (unbound_bob(how).0, "bob"),
                        "x imported" => (imported_x(how, A, "agent-x"), "x"),
                        _ => (later_x(how).0, "x"),
                    };
                    if world == "x later" {
                        w.bind("a", "x", "agent-new").unwrap();
                    }
                    let (id, before) = w.uncertain(name);
                    let p = json!({"sessions": [], "deliveries": [{"delivery_id": id,
                        "lease_epoch": 1, "evidence": evidence}]});
                    let r = w.call("a", "driver.reconcile", &p);
                    let (_, after) = w.uncertain(name);
                    let leased = w.lease("a").iter().any(|l| l["delivery_id"] == json!(id));
                    println!(
                        "{how:?} {world} {evidence}: {before} -> {after}, leased {leased} {r:?}"
                    );
                }
            }
        }
    }

    // ------------------------------------------------------ 4. the switch back itself

    /// The native host gave the agent of a member that gets no binding to another member.
    #[test]
    fn the_agent_of_an_unbound_member_can_be_bound_to_another() {
        for how in BACK {
            for (import, agent) in [(false, "agent-bob"), (true, "agent-x")] {
                let mut w = World::new();
                w.hand_back(how);
                let y = json!({"member_id": "y", "role_id": "worker", "provider": "p"});
                let mut add = vec![y];
                if import {
                    add.push(generated_x());
                }
                w.commit(&add, "", None).unwrap();
                let import: &[&str] = if import { &["x"] } else { &[] };
                let r = w.take_over(import, &[LEAD_BACK, ("y", A, agent)]);
                assert!(r.is_ok(), "{how:?} {agent}: {r:?}");
            }
        }
    }

    /// The same later, for a member that gets a session by an intent.
    #[test]
    fn the_agent_of_an_unbound_member_can_be_bound_later() {
        for how in BACK {
            let (mut w, _) = unbound_bob(how);
            w.spawn("a", "z");
            let r = w.bind("a", "z", "agent-bob");
            assert!(r.is_ok(), "{how:?}: {r:?}");
        }
    }

    /// The first switch of a Swarm that was never under the kernel. `bob` was bound by a 0.2
    /// client before, and the host names no live session for him.
    #[test]
    fn a_first_switch_leaves_no_session_that_it_did_not_bind() {
        let mut w = World::native();
        w.take_over(&[], &[LEAD_BACK]).unwrap();
        let r = w.send("a", "bob", "lead");
        assert!(r.is_err(), "{r:?}");
    }

    /// While the Swarm is `native`, nothing of the kernel period can act.
    #[test]
    fn on_the_native_swarm_the_old_sessions_are_dead() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            for (what, r) in [
                ("send", w.send("a", "bob", "lead")),
                ("issue", {
                    let s = w.latest("bob");
                    let p = json!({"swarm_id": SWARM, "session": s});
                    w.call("a", "session.credential.issue", &p)
                }),
                ("end", {
                    let s = w.latest("bob");
                    let p = json!({"swarm_id": SWARM, "session": s, "reason": "lost",
                            "operation_id": "e"});
                    w.call("a", "session.end", &p)
                }),
            ] {
                let e = Some(refused("conflict", "not_kernel_primary"));
                assert_eq!(r.err(), e, "{how:?} {what}");
            }
            assert!(w.lease("a").is_empty());
        }
    }
}
