//! DAMAGE-CONTAIN-4A: a start compares the rows with the log. In each case the sound kernel
//! ends something, and then one table is put back as it was before. SQLite only, no Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use swarm_kernel_core::credential::CredentialStore as _;
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind, OperatorStore as _, Secret};
    use swarm_kernel_core::traits::{
        AuditEvent, Clock as _, DamageStore as _, FaultInjector, InjectedFault, NoFaults,
        PrincipalRef, PrincipalStore as _, WallMs,
    };
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{self, Harness, SWARM};
    use swarm_kernel_testkit::session_rows::{self, EVERY_SESSION};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    /// The session of `lead` after a switch, with the agent that it has.
    const LEAD_BACK: (&str, &str, &str) = ("lead", A, "agent-lead");
    const NOW: u64 = 1_700_000_000_000;

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn agent(name: &str) -> Value {
        json!({"kind": "paseo", "handle": name})
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "w",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    /// The error code and reason of a refused request.
    type Refused = (String, String);

    struct World {
        h: Harness<SqliteStore>,
        n: u32,
    }

    /// A copy of the ledger, to take older rows from.
    struct Before(PathBuf);

    impl Drop for Before {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).ok();
        }
    }

    impl World {
        fn new() -> Self {
            Self::with(&json!({"origin": "created", "authority": "kernel", "native_mode": "off"}))
        }

        /// A registered Swarm that the kernel took over.
        fn taken_over() -> Self {
            let mut w = Self::with(&json!({"authority": "native", "native_mode": "off",
                "mode_revision": 0}));
            w.take_over(&[], &[LEAD_BACK]).unwrap();
            w
        }

        fn take_over(
            &mut self,
            import: &[&str],
            bindings: &[(&str, &str, &str)],
        ) -> Result<Value, Refused> {
            let p = self.before_take_over(import, bindings);
            let r = self.call("operator", "paseo.swarm.mode.commit", &p)?;
            for who in ["a", "b"] {
                self.attach(who);
            }
            Ok(r)
        }

        fn before_take_over(&mut self, import: &[&str], bindings: &[(&str, &str, &str)]) -> Value {
            let p = self.take_over_request(import);
            let t = self.call("operator", "paseo.swarm.mode.begin", &p).unwrap();
            let bindings: Vec<Value> = bindings
                .iter()
                .map(|(m, d, a)| json!({"member_id": m, "driver_id": d, "binding": agent(a)}))
                .collect();
            json!({"operation_id": self.op(), "transition_id": t["transition_id"],
                "bindings": bindings})
        }

        fn kept(&self) -> Before {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let to = std::env::temp_dir().join(format!("older-{}-{n}.db", std::process::id()));
            std::fs::remove_file(&to).ok();
            let sql = "VACUUM INTO ?1";
            self.db().execute(sql, [to.to_str().unwrap()]).unwrap();
            Before(to)
        }

        /// `table` has the rows of `before` again, and nothing else changes.
        fn put_back(&self, before: &Before, table: &str) {
            let db = self.db();
            db.pragma_update(None, "foreign_keys", false).unwrap();
            db.execute("ATTACH ?1 AS old", [before.0.to_str().unwrap()])
                .unwrap();
            let sql = format!(
                "DELETE FROM main.{table}; INSERT INTO main.{table} SELECT * FROM old.{table}"
            );
            db.execute_batch(&sql).unwrap();
        }

        /// What a start says of the ledger: the kinds it marks, and its lines.
        fn start(&self) -> (Vec<&'static str>, Vec<String>) {
            let dir = self.h.service.store().dir().unwrap();
            let mut s = SqliteStore::open_to_serve(dir, Arc::new(NoFaults)).unwrap();
            let kinds = s.take_damage().iter().map(|d| d.kind).collect();
            (kinds, s.take_start_notes())
        }

        fn served(&self) -> bool {
            self.h.service.is_served(&SWARM.parse().unwrap())
        }

        fn end(&mut self, session: &Value) -> Result<Value, Refused> {
            let p = json!({"swarm_id": SWARM, "session": session, "reason": "exited",
                "operation_id": self.op()});
            self.call("a", "session.end", &p)
        }

        fn propose(&mut self) -> Value {
            let (mut policy, revision) = self.policy();
            policy["spawn_policy"]["auto_approve"] = json!(false);
            policy["spawn_policy"]["out_of_policy"] = json!("propose");
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": self.op(), "plan": []});
            self.gated("policy.commit", &p).unwrap();
            let p = self.ask("z");
            let r = self.done("a", "member.spawn", &p);
            json!({"swarm_id": SWARM, "proposal_id": r["proposal"]["proposal_id"],
                "proposal_digest": r["proposal"]["proposal_digest"], "operation_id": self.op()})
        }

        fn reject(&mut self, p: &Value) {
            let mut p = p.clone();
            p.as_object_mut().unwrap().remove("proposal_digest");
            self.done("operator", "member.reject", &p);
        }

        fn begin_hand_back(&mut self) -> Value {
            let p = self.switch_params(&json!({"to": "native", "native_mode": "off",
                "drain_timeout_ms": 60_000, "host": host()}));
            self.gated("paseo.swarm.mode.begin", &p).unwrap()["transition_id"].clone()
        }

        fn hand_back(&mut self) -> Value {
            let t = self.begin_hand_back();
            self.h.clock.advance(60_000);
            let p = json!({"operation_id": self.op(), "transition_id": t});
            self.done("operator", "paseo.swarm.mode.commit", &p)
        }

        fn token_of(&self, id: &str) -> [u8; 32] {
            let sql = "SELECT token_hash FROM principals WHERE principal_id = ?1";
            let hash: Vec<u8> = self.db().query_row(sql, [id], |r| r.get(0)).unwrap();
            hash.try_into().unwrap()
        }

        fn rotate(&mut self, id: &str, token: u8) {
            let who: PrincipalRef = who(id);
            let store = self.h.service.store_mut();
            store
                .rotate_principal(&who, [token; 32], WallMs(NOW + 1))
                .unwrap()
                .unwrap();
        }

        /// The Swarm with its two sessions, before anybody did anything.
        fn empty(authority: &Value) -> Self {
            let member = |m: &str, r: &str| json!({"member_id": m, "role_id": r, "pool": "p"});
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["lifecycle"]})
            };
            let mut f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2, "orchestrator_member_id": "lead",
                    "roles": [
                        {"role_id": "orchestrator", "grants": [{"capability": "swarm.spawn"},
                            {"capability": "swarm.terminate"},
                            {"capability": "team.message", "scope": "*"}]},
                        {"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                            {"capability": "team.message", "scope": "*"}]},
                        {"role_id": "worker",
                            "grants": [{"capability": "team.message", "scope": "*"}]}],
                    "members": [member("lead", "orchestrator"), member("bob", "worker")],
                    "concurrency": {"pools": {"p": 9}, "expiry_minutes": 30},
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 9,
                        "max_depth": 2, "allowed_pools": ["p"]}},
                "authority": {SWARM: authority},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                    "a": driver(A), "b": driver(B)},
                "passphrases": ["operator"],
                "sessions": [
                    {"session_id": LEAD, "member_id": "lead", "driver_id": A, "epoch": 1,
                        "binding": agent("agent-lead")},
                    {"session_id": BOB, "member_id": "bob", "driver_id": A, "epoch": 1,
                        "binding": agent("agent-bob")}]});
            // No kernel makes a session in a Swarm that was never switched.
            if *authority
                == json!({"authority": "native", "native_mode": "off", "mode_revision": 0})
            {
                f["sessions"] = json!([]);
            }
            let h = authority_harness::<SqliteStore>(&f).unwrap();
            Self { h, n: 0 }
        }

        fn with(authority: &Value) -> Self {
            let mut w = Self::empty(authority);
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
            let mut c = self.h.caller(who).unwrap().on(on);
            // The newest token of a driver, also after a rotation.
            if let (true, PrincipalRef::Driver(id)) = (c.credential_epoch.is_some(), &c.principal) {
                let sql = "SELECT epoch FROM principals WHERE principal_id = ?1";
                let epoch = self
                    .db()
                    .query_row(sql, [id.to_string()], |r| r.get::<_, u32>(0));
                c.credential_epoch = Some(epoch.unwrap().into());
            }
            let r = self.h.call(&c, method, p);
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
        fn approve(&mut self, method: &str, p: &Value) {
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
                facts_digest: Some(self.h.facts_digest(method, p)),
                issued_at: at,
                expires_at: WallMs(at.0.saturating_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
        }

        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, Refused> {
            self.approve(method, p);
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
            let sql = format!(
                "SELECT session_id, epoch FROM {EVERY_SESSION} WHERE member = ?1
                 ORDER BY epoch DESC LIMIT 1"
            );
            let read = |r: &rusqlite::Row<'_>| {
                Ok(json!({"session_id": r.get::<_, String>(0)?, "epoch": r.get::<_, i64>(1)?}))
            };
            self.db().query_row(&sql, [member], read).unwrap()
        }

        fn spawn(&mut self, who: &str, name: &str) {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "operation_id": op, "parent": self.latest("lead"),
                "member_id": name, "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": op, "binding_kind": "paseo", "pool": "p"});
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

        fn restarted(self) -> Self {
            let h = self.h.restart().unwrap();
            Self { h, ..self }
        }

        fn switch_params(&mut self, more: &Value) -> Value {
            let now = self.done(
                "operator",
                "paseo.swarm.mode.get",
                &json!({"swarm_id": SWARM}),
            );
            let mut p = json!({"swarm_id": SWARM, "operation_id": self.op(),
                "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "expected_lineage_revision": now["lineage_revision"],
                "expected_placement_revision": now["record"]["placement_revision"],
                "expected_driver_epoch": now["record"]["driver_epoch"]});
            let more = more.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            if p["to"] == "native" {
                // Members and drivers change both, so the request does not name them.
                let fields = p.as_object_mut().unwrap();
                fields.remove("expected_lineage_revision");
                fields.remove("expected_placement_revision");
                fields.remove("expected_driver_epoch");
            }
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

        /// The approved request that begins the switch to the kernel.
        fn take_over_request(&mut self, import: &[&str]) -> Value {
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
            self.approve("paseo.swarm.mode.begin", &p);
            p
        }

        /// What `lead` asks for `name`.
        fn ask(&mut self, name: &str) -> Value {
            let op = self.op();
            json!({"swarm_id": SWARM, "operation_id": op, "parent": self.latest("lead"),
                "member_id": name, "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"), "replay_key": op,
                "binding_kind": "paseo", "pool": "p"})
        }

        fn remove(&mut self, name: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": name,
                "operation_id": self.op()});
            self.done("operator", "member.terminate", &p);
        }

        fn plan(&mut self, action: &str, member: &str, session: Option<&Value>) -> Value {
            let mut e = json!({"action": action, "member_id": member, "replay_key": self.op()});
            if action != "archive" {
                e["launch_digest"] = json!(digest("bb"));
                e["prompt_digest"] = json!(digest("cc"));
                e["binding_kind"] = json!("paseo");
            }
            if let Some(s) = session {
                e["expected_session"] = s.clone();
            }
            json!([e])
        }
    }

    fn who(id: &str) -> PrincipalRef {
        match id.starts_with("op_") {
            true => PrincipalRef::Operator(id.parse().unwrap()),
            false => PrincipalRef::Driver(id.parse().unwrap()),
        }
    }

    /// `change` ends something. Then a start says nothing. With the older `table` it marks the
    /// Swarm for `kind`, and one line names the event.
    fn marks(
        table: &str,
        kind: &str,
        event: &str,
        before: impl FnOnce(&mut World) -> Value,
        change: impl FnOnce(&mut World, &Value),
    ) -> World {
        marks_in(World::new(), (table, kind, event), before, change)
    }

    fn marks_in(
        mut w: World,
        (table, kind, event): (&str, &str, &str),
        before: impl FnOnce(&mut World) -> Value,
        change: impl FnOnce(&mut World, &Value),
    ) -> World {
        let case = format!("{table} {event}");
        let with = before(&mut w);
        let old = w.kept();
        change(&mut w, &with);
        assert_eq!(w.start(), (vec![], vec![]), "{case}: sound");
        w.put_back(&old, table);
        let (kinds, notes) = w.start();
        assert!(kinds.contains(&kind), "{case}: {kinds:?}");
        let line = |n: &&String| {
            n.starts_with(&format!("swarm {SWARM}: the stored {kind} ")) && n.contains(event)
        };
        assert!(notes.iter().any(|n| line(&n)), "{case}: {notes:#?}");
        let w = w.restarted();
        assert!(!w.served(), "{case}");
        w
    }

    // ------------------------------------------------------------- the Swarm is marked

    #[test]
    fn an_older_attachment() {
        let first = |w: &mut World| json!(w.attach("a"));
        marks("grants", "grant", "driver.attached", first, |w, _| {
            w.attach("a");
        });
    }

    #[test]
    fn an_older_policy() {
        let nothing = |_: &mut World| json!(null);
        marks("policies", "policy", "policy.committed", nothing, |w, _| {
            let carol = json!({"member_id": "carol", "role_id": "worker", "pool": "p"});
            w.commit(&[carol], "", Some(json!([]))).unwrap();
        });
    }

    /// A command says the same lines, and marks nothing: a refusal would name a row that the
    /// command never met.
    #[test]
    fn a_command_beside_an_older_row() {
        let mut w = World::new();
        let old = w.kept();
        let carol = json!({"member_id": "carol", "role_id": "worker", "pool": "p"});
        w.commit(&[carol], "", Some(json!([]))).unwrap();
        w.put_back(&old, "policies");
        let (kinds, notes) = w.start();
        assert!(kinds.contains(&"policy") && !notes.is_empty(), "{kinds:?}");
        let dir = w.h.service.store().dir().unwrap();
        for open in [SqliteStore::open, SqliteStore::open_read_only] {
            let mut s = open(dir, Arc::new(NoFaults)).unwrap();
            assert_eq!(s.take_start_notes(), notes);
            assert!(s.take_damage().is_empty());
        }
    }

    /// The policy of another copy of the ledger, with the same revision.
    #[test]
    fn another_policy_of_the_same_revision() {
        let mut policies = Vec::new();
        for name in ["carol", "dave"] {
            let mut w = World::new();
            let member = json!({"member_id": name, "role_id": "worker", "pool": "p"});
            w.commit(&[member], "", Some(json!([]))).unwrap();
            policies.push((w.kept(), w));
        }
        let (_, w) = &policies[0];
        assert_eq!(w.start(), (vec![], vec![]));
        w.put_back(&policies[1].0, "policies");
        let (kinds, notes) = w.start();
        assert!(kinds.contains(&"policy"), "{kinds:?}");
        assert!(
            notes.iter().any(|n| n.contains("(policy.committed)")),
            "{notes:?}"
        );
    }

    #[test]
    fn an_older_session() {
        let bob = |w: &mut World| w.latest("bob");
        let mut w = marks("sessions", "session", "session.ended", bob, |w, s| {
            w.end(s).unwrap();
        });
        // The written way out: it ends again beside the mark.
        let s = json!({"session_id": BOB, "epoch": 1});
        w.end(&s).unwrap();
        let sql = "DELETE FROM past_sessions WHERE member = 'bob' AND rowid NOT IN
            (SELECT max(rowid) FROM past_sessions WHERE member = 'bob')";
        assert_eq!(w.db().execute(sql, []).unwrap(), 1);
        assert_eq!(w.start(), (vec![], vec![]));
    }

    #[test]
    fn a_session_from_before_the_next_one() {
        let nothing = |_: &mut World| json!(null);
        marks("sessions", "session", "session.bound", nothing, |w, _| {
            let s = w.latest("bob");
            let plan = w.plan("reset", "bob", Some(&s));
            w.commit(&[], "", Some(plan)).unwrap();
            w.bind("a", "bob", "agent-bob-2").unwrap();
        });
    }

    /// As earlier kernels of 0.4 wrote the event. It says as much, and is no damage.
    #[test]
    fn an_event_of_an_earlier_kernel() {
        let mut w = World::new();
        let old = w.kept();
        let s = w.latest("bob");
        let plan = w.plan("reset", "bob", Some(&s));
        w.commit(&[], "", Some(plan)).unwrap();
        w.bind("a", "bob", "agent-bob-2").unwrap();
        let sql = "UPDATE audit SET detail = 'bob epoch 2'
            WHERE kind = 'session.bound' AND detail LIKE '% member bob epoch 2 %'";
        in_log(&w, sql);
        let sql = "SELECT count(*) FROM audit WHERE detail = 'bob epoch 2'";
        let changed: i64 = w.db().query_row(sql, [], |r| r.get(0)).unwrap();
        assert_eq!(changed, 1);
        assert_eq!(w.start(), (vec![], vec![]));
        w.put_back(&old, "sessions");
        let (kinds, notes) = w.start();
        assert!(kinds.contains(&"session"), "{kinds:?}");
        let said = notes.iter().any(|n| n.contains("(session.bound)"));
        assert!(said, "{notes:?}");
    }

    #[test]
    fn a_session_from_before_its_suspension() {
        let nothing = |_: &mut World| json!(null);
        marks(
            "sessions",
            "session",
            "session.suspended",
            nothing,
            |w, _| {
                let forms = swarm_kernel_testkit::fakes::forms();
                let store = w.h.service.store_mut();
                store
                    .rotate_leaked(&who(A), [9; 32], WallMs(NOW + 1), &forms)
                    .unwrap()
                    .unwrap();
            },
        );
    }

    #[test]
    fn an_older_generated_member() {
        let nothing = |_: &mut World| json!(null);
        let mut w = marks(
            "lineage",
            "lineage member",
            "member.terminated",
            nothing,
            |w, _| w.remove("x"),
        );
        w.remove("x");
        assert_eq!(w.start(), (vec![], vec![]));
    }

    /// The name of a member can be the name of a key in the events about it.
    #[test]
    fn a_member_with_the_name_of_a_key() {
        for name in ["generation", "epoch", "member", "session", "outcome"] {
            let named = |w: &mut World| {
                w.spawn("a", name);
                json!(null)
            };
            marks("sessions", "session", "session.ended", named, |w, _| {
                w.bind("a", name, "agent-y").unwrap();
                w.end(&w.latest(name)).unwrap();
                w.end(&w.latest("bob")).unwrap();
            });
            let event = "member.terminated";
            marks("lineage", "lineage member", event, named, |w, _| {
                w.remove(name);
            });
        }
    }

    #[test]
    fn an_older_delivery() {
        fn queued(w: &mut World) -> Value {
            w.send("a", "bob", "lead").unwrap()["delivery_id"].clone()
        }
        fn leased(w: &mut World) -> Value {
            queued(w);
            w.lease("a").pop().unwrap()
        }
        fn report(w: &mut World, d: &Value, outcome: &Value) {
            let p = json!({"delivery_id": d["delivery_id"], "lease_epoch": d["lease_epoch"],
                "outcome": outcome});
            w.done("a", "driver.report", &p);
        }
        let mark = |event, before: fn(&mut World) -> Value, change: fn(&mut World, &Value)| {
            marks("deliveries", "delivery", event, before, change);
        };
        mark("delivery.resolved", queued, |w, d| {
            let p = json!({"swarm_id": SWARM, "delivery_id": d, "action": "cancel",
                "operation_id": w.op()});
            w.gated("delivery.resolve", &p).unwrap();
        });
        mark("delivery.leased", queued, |w, _| {
            assert_eq!(w.lease("a").len(), 1);
        });
        mark("driver.report", leased, |w, d| {
            report(w, d, &json!({"kind": "handed_off"}));
        });
        // It waits again, so nothing but its last lease contradicts the one from before.
        mark("driver.report", leased, |w, d| {
            report(
                w,
                d,
                &json!({"kind": "refused", "retryable": true, "reason": "busy"}),
            );
        });
        mark("delivery.deadline", queued, |w, _| {
            w.h.clock.advance(3 * 60 * 60_000);
            w.h.tick().unwrap();
        });
    }

    #[test]
    fn an_older_intent() {
        fn waiting(w: &mut World) -> Value {
            w.spawn("a", "y");
            json!(null)
        }
        marks("intents", "intent", "intent.leased", waiting, |w, _| {
            w.done("a", "driver.intents", &json!({"swarm_id": SWARM}));
        });
        marks("intents", "intent", "intent.done", waiting, |w, _| {
            w.bind("a", "y", "agent-y").unwrap();
        });
        // The end of the member writes no event for its intent. The start settles the older one,
        // so nobody can lease it.
        let mut w = World::new();
        waiting(&mut w);
        let old = w.kept();
        w.remove("y");
        w.put_back(&old, "intents");
        assert_eq!(w.start(), (vec![], vec![]));
        let w = w.restarted();
        assert!(w.served());
        let state = "SELECT state || ' ' || reason FROM intents WHERE member_id = 'y'";
        assert_eq!(w.rows(state), ["cancelled superseded"]);
    }

    #[test]
    fn an_older_proposal() {
        let wanted = |w: &mut World| w.propose();
        marks("proposals", "proposal", "member.reject", wanted, |w, p| {
            w.reject(p);
        });
        marks("proposals", "proposal", "member.approve", wanted, |w, p| {
            w.gated("member.approve", p).unwrap();
        });
        marks(
            "proposals",
            "proposal",
            "member.proposal_expired",
            wanted,
            |w, _| {
                w.h.clock.advance(31 * 24 * 60 * 60_000);
                w.h.tick().unwrap();
            },
        );
    }

    /// Another host has the Swarm since the hand-back, and nothing but the log says so: by the
    /// number, or by the authority at the same number.
    #[test]
    fn an_older_authority() {
        let numbered = ["swarm_authority", "paseo_swarms"];
        for (tables, revision) in [(&numbered[..], 1), (&numbered[..1], 2)] {
            let mut w = World::taken_over();
            let old = w.kept();
            w.hand_back();
            for table in [
                tables,
                &[
                    "paseo_swarm_transitions",
                    "paseo_switch_manifest",
                    "paseo_switch_settlements",
                    "paseo_handbacks",
                    "paseo_handback_items",
                    "paseo_handed_back",
                ],
            ]
            .concat()
            {
                w.put_back(&old, table);
            }
            let line = format!(
                "swarm {SWARM}: the stored authority with mode_revision {revision} is older"
            );
            let (kinds, notes) = w.start();
            assert!(kinds.contains(&"authority"), "{kinds:?}");
            assert!(notes.iter().any(|n| n.starts_with(&line)), "{notes:?}");
            assert!(!w.restarted().served());
        }
    }

    /// Lead #2388: a command says it, and only when the row of the switch is lost.
    #[test]
    fn an_authority_without_its_switch() {
        let w = World::taken_over();
        let said = |w: &World| {
            let dir = w.h.service.store().dir().unwrap();
            let mut s = SqliteStore::open_read_only(dir, Arc::new(NoFaults)).unwrap();
            s.take_start_notes()
        };
        assert_eq!(said(&w), [""; 0]);
        w.db()
            .execute("DELETE FROM paseo_swarm_transitions", [])
            .unwrap();
        let line = format!("swarm {SWARM}: no stored switch explains the authority");
        assert!(said(&w).iter().any(|n| n.starts_with(&line)));
    }

    #[test]
    fn an_older_switch() {
        let begun = |w: &mut World| w.begin_hand_back();
        marks_in(
            World::taken_over(),
            ("paseo_swarm_transitions", "transition", "swarm.mode.abort"),
            begun,
            |w, t| {
                let p = json!({"operation_id": w.op(), "transition_id": t, "reason": "no"});
                w.done("operator", "paseo.swarm.mode.abort", &p);
            },
        );
    }

    /// The Swarm is native again, and its record is shown to nobody.
    #[test]
    fn an_older_hand_back() {
        let mut w = World::taken_over();
        let r = w.hand_back();
        let id = &r["handback_id"];
        let old = w.kept();
        let consume = |w: &mut World, by: &str| {
            let p = json!({"swarm_id": SWARM, "handback_id": id,
                "handback_digest": r["handback_digest"], "consumer_operation_id": by});
            w.call("operator", "paseo.swarm.handback.consume", &p)
        };
        consume(&mut w, "c").unwrap();
        assert_eq!(w.start(), (vec![], vec![]));
        w.put_back(&old, "paseo_handbacks");
        let (kinds, notes) = w.start();
        assert_eq!((kinds, notes.len()), (vec!["handback"], 1), "{notes:?}");
        let line = format!(
            "swarm {SWARM}: the stored handback {} is older",
            id.as_str().unwrap()
        );
        assert!(notes[0].starts_with(&line), "{notes:?}");
        let mut w = w.restarted();
        assert!(w.served());
        for by in ["c", "another"] {
            assert_eq!(consume(&mut w, by).unwrap_err().0, "corrupt_store");
        }
        let get = json!({"swarm_id": SWARM, "handback_id": id, "part": "header"});
        let got = w.call("operator", "paseo.swarm.handback.get", &get);
        assert_eq!(got.unwrap_err().0, "corrupt_store");
        // The way out: the values of the event by hand.
        let sql = "UPDATE paseo_handbacks SET state = 'consumed',
            consumer_operation_id = 'c', consumer = (SELECT actor FROM audit WHERE kind = 'swarm.handback.consumed'),
            consumed_at = (SELECT at FROM audit WHERE kind = 'swarm.handback.consumed')";
        assert_eq!(w.db().execute(sql, []).unwrap(), 1);
        assert_eq!(w.start(), (vec![], vec![]));
        let mut w = w.restarted();
        consume(&mut w, "c").unwrap();
        assert_eq!(
            consume(&mut w, "another").unwrap_err().1,
            "already_consumed"
        );
    }

    // -------------------------------------------- one login, credential or passphrase

    /// The Swarm goes on, and what is older gives nothing until its row is written again.
    fn only(w: World, line: &str) -> World {
        let (kinds, notes) = w.start();
        assert_eq!((kinds.len(), notes.len()), (0, 1), "{kinds:?} {notes:?}");
        assert!(notes[0].starts_with(line), "{notes:?}");
        let w = w.restarted();
        assert!(w.served());
        w
    }

    #[test]
    fn an_older_token() {
        for times in [1, 3] {
            let mut w = World::new();
            let old = w.kept();
            let token = w.token_of(B);
            for n in 0..times {
                w.rotate(B, 20 + n);
            }
            assert_eq!(w.start(), (vec![], vec![]));
            w.put_back(&old, "principals");
            let mut w = only(w, &format!("the stored principal {B} is older"));
            let store = w.h.service.store();
            assert!(store.principal_by_token(&token).is_err());
            assert!(store.principal_by_token(&w.token_of(A)).unwrap().is_some());
            // The written way out, in the same kernel and at the next start.
            w.rotate(B, 40);
            let store = w.h.service.store();
            let epoch = store.live_principal(&who(B)).unwrap().unwrap().epoch;
            assert_eq!(epoch, u64::from(times) + 2);
            assert!(store.principal_by_token(&[40; 32]).unwrap().is_some());
            assert_eq!(w.start(), (vec![], vec![]), "{times}");
        }
    }

    /// The rotations are counted before the write lock is taken, and one can come in between.
    #[test]
    fn a_rotation_beside_the_way_out_of_an_older_token() {
        /// Before the first write of a principal, another process rotates B, and then its row
        /// is older again.
        struct Beside(PathBuf, AtomicBool);
        impl FaultInjector for Beside {
            fn check(&self, point: &'static str) -> Result<(), InjectedFault> {
                if point == points::PRINCIPAL && !self.1.swap(true, Ordering::SeqCst) {
                    let mut other = SqliteStore::open(&self.0, Arc::new(NoFaults)).unwrap();
                    let new = other.rotate_principal(&who(B), [30; 32], WallMs(NOW + 1));
                    assert_eq!(new, Ok(Some(2)));
                    let db = Connection::open(self.0.join("ledger.sqlite3")).unwrap();
                    let sql = format!("UPDATE principals SET epoch = 1 WHERE principal_id = '{B}'");
                    assert_eq!(db.execute(&sql, []).unwrap(), 1);
                }
                Ok(())
            }
        }
        let w = World::new();
        let dir = w.h.service.store().dir().unwrap().to_owned();
        let beside = Arc::new(Beside(dir.clone(), AtomicBool::new(false)));
        let mut store = SqliteStore::open(&dir, beside.clone()).unwrap();
        let new = store.rotate_principal(&who(B), [31; 32], WallMs(NOW + 2));
        assert!(beside.1.load(Ordering::SeqCst));
        assert_eq!(new, Ok(Some(3)));
        assert_eq!(w.start(), (vec![], vec![]));
    }

    #[test]
    fn a_principal_from_before_its_revocation() {
        for grants in [false, true] {
            let mut w = World::new();
            let old = w.kept();
            let token = w.token_of(B);
            w.h.service.revoke_principal(&who(B)).unwrap();
            assert_eq!(w.start(), (vec![], vec![]));
            w.put_back(&old, "principals");
            let mut w = if grants {
                w.put_back(&old, "grants");
                assert_eq!(w.start().0, ["grant"]);
                let w = w.restarted();
                assert!(!w.served());
                w
            } else {
                only(w, &format!("the stored principal {B} is older"))
            };
            assert!(w.h.service.store().principal_by_token(&token).is_err());
            w.h.service.revoke_principal(&who(B)).unwrap();
            assert_eq!(w.start(), (vec![], vec![]), "{grants}");
        }
    }

    #[test]
    fn an_older_credential() {
        let mut w = World::new();
        let p = json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1},
            "operation_id": w.op()});
        w.gated("session.credential.issue", &p).unwrap();
        let old = w.kept();
        let sql = "SELECT token_hash FROM credentials";
        let token: Vec<u8> = w.db().query_row(sql, [], |r| r.get(0)).unwrap();
        let token: [u8; 32] = token.try_into().unwrap();
        assert!(
            (w.h.service.store().credential_by_token(&token))
                .unwrap()
                .is_some()
        );
        let sql = "SELECT credential_id FROM credentials";
        let credential = w.rows(sql).remove(0);
        let revoke = |w: &mut World| {
            let p = json!({"swarm_id": SWARM, "credential_id": credential});
            w.done("a", "session.credential.revoke", &p);
        };
        revoke(&mut w);
        assert_eq!(w.start(), (vec![], vec![]));
        w.put_back(&old, "credentials");
        let mut w = only(w, "the stored credential ");
        assert!(w.h.service.store().credential_by_token(&token).is_err());
        revoke(&mut w);
        assert_eq!(w.start(), (vec![], vec![]));
    }

    #[test]
    fn an_older_passphrase() {
        let op = OP.parse().unwrap();
        let sound = |w: &mut World| {
            // The passphrase of the fixture has no event.
            w.rotate(OP, 50);
            let store = w.h.service.store_mut();
            harness::approval(store, &op);
            let record = store.passphrase(&op).unwrap().unwrap();
            w.rotate(OP, 51);
            let store = w.h.service.store_mut();
            let epoch = store.live_principal(&who(OP)).unwrap().unwrap().epoch;
            let audit = AuditEvent {
                kind: "operator.passphrase.set",
                detail: format!("principal_id {OP} recovery_code_rotated true"),
            };
            let mut record = record;
            record.set_at = WallMs(NOW + 5);
            record.changed_at = record.set_at;
            store.set_passphrase(record, epoch, audit).unwrap();
        };
        // From before a change.
        let mut w = World::new();
        sound(&mut w);
        let old = w.kept();
        let store = w.h.service.store_mut();
        let epoch = store.live_principal(&who(OP)).unwrap().unwrap().epoch;
        let by = harness::approval(store, &op);
        let audit = AuditEvent {
            kind: "operator.passphrase.changed",
            detail: format!("principal_id {OP} recovery_code_rotated false"),
        };
        store
            .replace_passphrase("new".into(), None, epoch, by, audit, WallMs(NOW + 6))
            .unwrap();
        assert_eq!(w.start(), (vec![], vec![]));
        w.put_back(&old, "operator_passphrase");
        let mut w = only(w, &format!("the stored passphrase of {OP} is older"));
        assert!(w.h.service.store().passphrase(&op).is_err());
        // No command asks for it, and none compares what was typed.
        assert!(w.h.service.store().attempts(&op).is_err());
        for secret in [Secret::Passphrase, Secret::Recovery] {
            let store = w.h.service.store_mut();
            let booked = store.book_attempt(&op, secret, "test", &|| WallMs(NOW + 7));
            assert!(booked.is_err(), "{booked:?}");
        }
        w.rotate(OP, 52);
        assert!(w.h.service.store().passphrase(&op).unwrap().is_none());
        assert_eq!(w.start(), (vec![], vec![]));
        // From before a rotation, which deleted it: the new epoch of the operator is sound.
        let mut w = World::new();
        sound(&mut w);
        assert_eq!(w.start(), (vec![], vec![]));
        let old = w.kept();
        w.rotate(OP, 53);
        assert_eq!(w.start(), (vec![], vec![]));
        w.put_back(&old, "operator_passphrase");
        let sql = format!("UPDATE principals SET has_passphrase = 1 WHERE principal_id = '{OP}'");
        assert_eq!(w.db().execute(&sql, []).unwrap(), 1);
        let w = only(w, &format!("the stored passphrase of {OP} is older"));
        assert!(w.h.service.store().passphrase(&op).is_err());
    }

    // --------------------------------------------------------------- the log itself

    /// SQL past the triggers that keep the log.
    fn in_log(w: &World, sql: &str) {
        let sql = session_rows::in_log(&format!("{sql};"));
        w.db().execute_batch(&sql).unwrap();
    }

    #[test]
    fn a_damaged_event_gets_a_line_and_marks_nothing() {
        for (change, line) in [
            ("kind = 'session.endet'", "cannot be read"),
            ("detail = 'session'", "cannot be read"),
            ("swarm = 'x'", "cannot be read"),
        ] {
            let mut w = World::new();
            let s = w.latest("bob");
            w.end(&s).unwrap();
            in_log(
                &w,
                &format!("UPDATE audit SET {change} WHERE kind = 'session.ended'"),
            );
            let (kinds, notes) = w.start();
            assert!(kinds.is_empty(), "{change}: {kinds:?}");
            assert_eq!(notes.len(), 1, "{change}: {notes:?}");
            assert!(notes[0].contains(line), "{change}: {notes:?}");
        }
    }

    /// The same for the events of an open delivery, which are looked up one by one.
    #[test]
    fn a_damaged_event_of_a_delivery_gets_a_line() {
        let w = World::new();
        in_log(
            &w,
            "UPDATE audit SET detail = 'epoch' WHERE id =
                 (SELECT min(id) FROM audit WHERE kind = 'delivery.leased')",
        );
        let (kinds, notes) = w.start();
        assert!(kinds.is_empty(), "{kinds:?}");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("cannot be read"), "{notes:?}");
    }

    /// Each kind that ends an open row counts, whoever wrote it and for whatever reason.
    #[test]
    fn every_end_counts() {
        let mut w = World::new();
        w.spawn("a", "y");
        w.propose();
        let p = json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1},
            "operation_id": w.op()});
        w.gated("session.credential.issue", &p).unwrap();
        assert_eq!(w.start(), (vec![], vec![]));
        let one = |sql: &str| w.rows(sql).remove(0);
        let intent = one("SELECT intent_id FROM intents WHERE state = 'pending'");
        let proposal = one("SELECT proposal_id FROM proposals");
        let credential = one("SELECT credential_id FROM credentials");
        let session = one("SELECT session_id FROM sessions WHERE member = 'bob'");
        let mut cases = Vec::new();
        for end in [
            "abandoned",
            "dependency_failed",
            "done",
            "expired",
            "superseded",
        ] {
            let detail = format!("intent {intent} kind create");
            cases.push((format!("intent.{end}"), detail, "intent"));
        }
        let refused = |r: &str| format!("intent {intent} kind create retryable {r} epoch 1");
        cases.push(("intent.refused".into(), refused("false"), "intent"));
        cases.push(("intent.refused".into(), refused("true"), ""));
        for end in ["proposal_expired", "proposal_superseded", "reject"] {
            let detail = format!("proposal {proposal}");
            cases.push((format!("member.{end}"), detail, "proposal"));
        }
        for end in ["revoked", "expired"] {
            let detail = format!("credential {credential}");
            cases.push((format!("credential.{end}"), detail, "line"));
        }
        let suspended = format!("session {session} member bob");
        cases.push(("session.suspended".into(), suspended.clone(), "session"));
        cases.push(("session.accepted".into(), suspended, ""));
        let opened = |epoch: u32| format!("session {session}/{epoch} member bob");
        cases.push(("session.opened".into(), opened(1), ""));
        cases.push(("session.opened".into(), opened(2), "session"));
        for (kind, detail, found) in cases {
            let sql = format!(
                "INSERT INTO audit (at, actor, swarm, kind, detail) VALUES ({NOW}, 'kernel', '{SWARM}', '{kind}', '{detail}')"
            );
            in_log(&w, &sql);
            let (kinds, notes) = w.start();
            match found {
                "" => assert_eq!((kinds.len(), notes.len()), (0, 0), "{kind}: {notes:?}"),
                "line" => assert_eq!((kinds.len(), notes.len()), (0, 1), "{kind}: {notes:?}"),
                found => assert_eq!((kinds, notes.len()), (vec![found], 1), "{kind}: {notes:?}"),
            }
            in_log(
                &w,
                "DELETE FROM audit WHERE id = (SELECT max(id) FROM audit)",
            );
            let last = "UPDATE sqlite_sequence SET seq = seq - 1 WHERE name = 'audit'";
            w.db().execute(last, []).unwrap();
        }
    }

    #[test]
    fn a_gap_in_the_log_gets_a_line() {
        for which in ["min(id)", "min(id) + 1", "max(id)"] {
            let w = World::new();
            let id = w.rows(&format!("SELECT ({which}) || '' FROM audit"));
            in_log(
                &w,
                &format!("DELETE FROM audit WHERE id = (SELECT {which} FROM audit)"),
            );
            let (kinds, notes) = w.start();
            assert!(kinds.is_empty(), "{which}: {kinds:?}");
            let line = format!("the log lacks 1 events, the first is audit {}", id[0]);
            assert!(
                notes.iter().any(|n| n.starts_with(&line)),
                "{which}: {notes:?}"
            );
        }
    }

    // ------------------------------------------------------------ rows that are lost

    #[test]
    fn a_lost_answer_is_not_absent() {
        let mut w = World::new();
        let p = w.propose();
        w.reject(&p);
        let ask = |w: &mut World, id: &Value| {
            let p = json!({"method": "member.reject", "operation_id": id});
            w.call("operator", "operation.lookup", &p)
        };
        let id = &p["operation_id"];
        assert_eq!(ask(&mut w, id).unwrap()["status"], "committed");
        assert_eq!(ask(&mut w, &json!("never")).unwrap()["status"], "absent");
        let sql = "DELETE FROM operations WHERE method = 'member.reject'";
        assert_eq!(w.db().execute(sql, []).unwrap(), 1);
        let (kinds, notes) = w.start();
        assert!(kinds.is_empty(), "{kinds:?}");
        assert!(notes[0].starts_with(OP), "{notes:?}");
        let mut w = w.restarted();
        assert!(w.served());
        for id in [id, &json!("never")] {
            assert_eq!(ask(&mut w, id).unwrap_err().0, "corrupt_store");
        }
    }

    #[test]
    fn a_lost_principal_gets_a_line() {
        for (sql, what) in [
            ("SELECT 1", "a grant"),
            ("DELETE FROM grants", "a session"),
            ("DELETE FROM grants; DELETE FROM sessions", ""),
        ] {
            let w = World::new();
            let db = w.db();
            db.pragma_update(None, "foreign_keys", false).unwrap();
            db.execute_batch(sql).unwrap();
            let lost = format!("DELETE FROM principals WHERE principal_id = '{A}'");
            assert_eq!(db.execute(&lost, []).unwrap(), 1);
            let line = format!("{A} has no record, but {what} names it");
            let (_, notes) = w.start();
            let named = notes.contains(&line);
            assert_eq!(named, !what.is_empty(), "{sql}: {notes:?}");
        }
        // The drivers name their operator.
        let w = World::new();
        let db = w.db();
        db.pragma_update(None, "foreign_keys", false).unwrap();
        let sql = format!("DELETE FROM principals WHERE principal_id = '{OP}'");
        assert_eq!(db.execute(&sql, []).unwrap(), 1);
        let sql = format!("DELETE FROM grants WHERE principal = '{OP}'");
        db.execute(&sql, []).unwrap();
        let line = format!("{OP} has no record, but another principal names it");
        let notes = w.start().1;
        assert!(notes.contains(&line), "{notes:?}");
    }

    #[test]
    fn a_lost_policy_gets_a_line() {
        let mut w = World::new();
        w.commit(&[], "", Some(json!([]))).unwrap();
        assert_eq!(w.db().execute("DELETE FROM policies", []).unwrap(), 1);
        let line = format!("swarm {SWARM}: it has no stored policy, but audit ");
        let notes = w.start().1;
        assert!(notes.iter().any(|n| n.starts_with(&line)), "{notes:?}");
    }

    #[test]
    fn a_message_without_its_delivery_gets_a_line() {
        for (table, row, other) in [
            ("messages", "delivery", "message"),
            ("deliveries", "message", "delivery"),
        ] {
            let mut w = World::new();
            let ids: Vec<Value> = (0..2)
                .map(|_| w.send("a", "bob", "lead").unwrap()["delivery_id"].clone())
                .collect();
            assert_eq!(w.start(), (vec![], vec![]));
            let id = ids[1].as_str().unwrap();
            let sql = format!("DELETE FROM {table} WHERE delivery_id = '{id}'");
            let db = w.db();
            db.pragma_update(None, "foreign_keys", false).unwrap();
            assert_eq!(db.execute(&sql, []).unwrap(), 1);
            let line = format!("deliveries with a {row} and no {other}: 1, the first is {id}");
            let notes = w.start().1;
            assert!(notes.contains(&line), "{table}: {notes:?}");
        }
    }

    /// Nobody asked for the rejections of a leaked token, so none has an answer.
    #[test]
    fn a_rejection_by_the_kernel_needs_no_answer() {
        let mut w = World::new();
        w.propose();
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = w.h.service.store_mut();
        store
            .rotate_leaked(&who(A), [9; 32], WallMs(NOW + 1), &forms)
            .unwrap()
            .unwrap();
        let rejected = "SELECT kind FROM audit WHERE kind = 'member.reject'";
        assert_eq!(w.rows(rejected).len(), 1);
        assert_eq!(w.start(), (vec![], vec![]));
    }

    /// What an event took away and a later one gave back.
    #[test]
    fn what_goes_on_after_a_stop_gets_no_line() {
        let mut w = World::new();
        w.send("a", "bob", "lead").unwrap();
        let d = w.lease("a").pop().unwrap();
        let p = json!({"delivery_id": d["delivery_id"], "lease_epoch": d["lease_epoch"],
            "outcome": {"kind": "uncertain", "reason": "lost"}});
        w.done("a", "driver.report", &p);
        assert_eq!(w.start(), (vec![], vec![]));
        let p = json!({"swarm_id": SWARM, "delivery_id": d["delivery_id"], "action": "requeue",
            "accept_duplicate": true, "operation_id": w.op()});
        w.gated("delivery.resolve", &p).unwrap();
        assert_eq!(w.start(), (vec![], vec![]));
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = w.h.service.store_mut();
        store
            .rotate_leaked(&who(A), [9; 32], WallMs(NOW + 1), &forms)
            .unwrap()
            .unwrap();
        assert_eq!(w.start(), (vec![], vec![]));
        let sql = "SELECT suspended || '' FROM sessions WHERE member = 'bob'";
        let suspended = w.rows(sql).remove(0);
        let op = OP.parse().unwrap();
        let swarm = SWARM.parse().unwrap();
        let store = w.h.service.store_mut();
        let epoch = store.live_principal(&who(OP)).unwrap().unwrap().epoch;
        let seen = [swarm_kernel_core::operator::SeenSession {
            member: "bob".parse().unwrap(),
            session: BOB.parse().unwrap(),
            epoch: swarm_kernel_core::ids::Epoch::new(1).unwrap(),
            suspended: suspended.parse().unwrap(),
        }];
        harness::accept_sessions(store, &op, epoch, &swarm, &seen, WallMs(NOW + 2)).unwrap();
        let sql = "SELECT member FROM sessions WHERE suspended = 0";
        assert_eq!(w.rows(sql), ["bob"]);
        assert_eq!(w.start(), (vec![], vec![]));
    }

    /// What §15.11 lets a human write, and what goes on from there, contradicts no event.
    #[test]
    fn a_sound_ledger_gets_no_line() {
        let w = World::new();
        w.db()
            .execute(
                "UPDATE grants SET attach_epoch = 0, worker_generation = 0, kinds = ''",
                [],
            )
            .unwrap();
        assert_eq!(w.start(), (vec![], vec![]));
        let mut w = w.restarted();
        w.attach("a");
        w.remove("x");
        assert_eq!(w.start(), (vec![], vec![]));
        // Retention removed a member that never had a session, and then the record of its used ID
        // was lost: the member comes again as generation 1.
        let mut w = World::new();
        w.spawn("a", "y");
        w.remove("y");
        for _ in 0..3 {
            w.h.clock.advance(31 * 24 * 60 * 60_000);
            w.h.tick().unwrap();
        }
        let sql = "DELETE FROM used_members WHERE member_id = 'y'";
        assert_eq!(w.db().execute(sql, []).unwrap(), 1);
        let mut w = w.restarted();
        w.attach("a");
        w.spawn("a", "y");
        let y = "SELECT generation || state FROM lineage WHERE member_id = 'y'";
        assert_eq!(w.rows(y), ["1admitted"]);
        assert_eq!(w.start(), (vec![], vec![]));
        // The host brings a generated member back after retention deleted its row, and the
        // generations count from 1 again.
        let mut w = World::taken_over();
        w.spawn("a", "y");
        w.bind("a", "y", "agent-y").unwrap();
        w.remove("y");
        for _ in 0..3 {
            w.h.clock.advance(31 * 24 * 60 * 60_000);
            w.h.tick().unwrap();
        }
        let y = "SELECT generation || state FROM lineage WHERE member_id = 'y'";
        assert!(w.rows(y).is_empty());
        w.hand_back();
        assert_eq!(w.start(), (vec![], vec![]));
        let generated = json!({"member_id": "y", "role_id": "worker", "pool": "p",
            "parent_member_id": "lead"});
        w.commit(&[generated], "", None).unwrap();
        w.take_over(&["y"], &[LEAD_BACK]).unwrap();
        assert_eq!(w.rows(y), ["1admitted"]);
        assert_eq!(w.start(), (vec![], vec![]));
    }
}
