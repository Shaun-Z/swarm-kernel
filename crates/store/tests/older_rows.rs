//! DAMAGE-CONTAIN-4A: a start compares the rows with the log. In each case the sound kernel
//! ends something, and then one table is put back as it was before. SQLite only, no Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use swarm_kernel_core::credential::CredentialStore as _;
    use swarm_kernel_core::error::KernelError;
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind, OperatorStore as _, Secret};
    use swarm_kernel_core::traits::{
        AuditEvent, Clock as _, DamageStore as _, FaultInjector, InjectedFault, NoFaults,
        PrincipalRef, PrincipalStore as _, WallMs,
    };
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::OfflineRequest;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{self, Harness, SWARM};
    use swarm_kernel_testkit::known_ends;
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
            Self::of(&Self::fixture(authority))
        }

        fn of(f: &Value) -> Self {
            let h = authority_harness::<SqliteStore>(f).unwrap();
            Self { h, n: 0 }
        }

        fn fixture(authority: &Value) -> Value {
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
            f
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
            let mut c = self.h.caller(who).unwrap().on(on).with_extension(true);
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
        // Its row says that it is live, and both lists say that no login works with it.
        let op = w.h.caller("operator").unwrap();
        let r =
            w.h.call(&op, "credential.list", &json!({"swarm_id": SWARM}));
        let list = r.ok().unwrap_or_else(|| panic!("{r:?}"))["credentials"].clone();
        assert_eq!(list[0]["credential_id"], credential.as_str());
        assert_eq!(list[0]["state"], "live");
        assert_eq!(list[0]["usable"], false);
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

    // ------------------------------------------------- every way in which a row ends

    /// One way in which a row ends (`swarm_kernel_testkit::known_ends`).
    struct Way {
        table: &'static str,
        /// What an older copy of the table does not fit without.
        with: &'static [&'static str],
        event: &'static str,
        world: fn() -> World,
        before: fn(&mut World) -> Value,
        change: fn(&mut World, &Value),
    }

    impl Way {
        const fn of(
            table: &'static str,
            event: &'static str,
            before: fn(&mut World) -> Value,
            change: fn(&mut World, &Value),
        ) -> Self {
            let (with, world): (&[&str], fn() -> World) = (&[], World::new);
            Self {
                table,
                with,
                event,
                world,
                before,
                change,
            }
        }

        const fn in_a(self, world: fn() -> World) -> Self {
            Self { world, ..self }
        }

        const fn with(self, with: &'static [&'static str]) -> Self {
            Self { with, ..self }
        }
    }

    fn nothing(_: &mut World) -> Value {
        json!(null)
    }

    /// A message from `bob` to `lead` that waits.
    fn queued(w: &mut World) -> Value {
        w.send("a", "bob", "lead").unwrap()["delivery_id"].clone()
    }

    fn for_bob(w: &mut World) -> Value {
        w.send("a", "lead", "bob").unwrap()
    }

    fn leased(w: &mut World) -> Value {
        queued(w);
        w.lease("a").pop().unwrap()
    }

    fn uncertain(w: &mut World) -> Value {
        let d = leased(w);
        report(w, &d, &json!({"kind": "uncertain", "reason": "lost"}));
        d
    }

    fn report(w: &mut World, d: &Value, outcome: &Value) {
        let p = json!({"delivery_id": d["delivery_id"], "lease_epoch": d["lease_epoch"],
            "outcome": outcome});
        w.done("a", "driver.report", &p);
    }

    /// It may have been handed over, and its recipient has no session any more.
    fn stranded(w: &mut World) -> Value {
        // The leases of the others lapse first.
        w.h.clock.advance(10 * 60_000);
        w.h.tick().unwrap();
        let d = uncertain(w);
        w.end(&w.latest("lead")).unwrap();
        d
    }

    /// It waits again, and may have been handed over before.
    fn again(w: &mut World) -> Value {
        let d = uncertain(w);
        let p = json!({"swarm_id": SWARM, "delivery_id": d["delivery_id"], "action": "requeue",
            "accept_duplicate": true, "operation_id": w.op()});
        w.gated("delivery.resolve", &p).unwrap();
        d
    }

    fn handed_off(w: &mut World, d: &Value) {
        report(w, d, &json!({"kind": "handed_off"}));
    }

    /// What the driver knows of `d`, or of the `intent`.
    fn reconcile(w: &mut World, deliveries: &Value, intents: &Value) -> Value {
        let known = |all: &Value, id: &str| -> Vec<Value> {
            (all.as_array().unwrap().iter())
                .map(|x| {
                    let is = x["evidence"].as_str().unwrap();
                    json!({id: x[id], "lease_epoch": x["lease_epoch"], "evidence": is})
                })
                .collect()
        };
        let p = json!({"sessions": [], "deliveries": known(deliveries, "delivery_id"),
            "intents": known(intents, "intent_id")});
        w.done("a", "driver.reconcile", &p)
    }

    fn known(x: &Value, evidence: &str) -> Value {
        let mut x = x.clone();
        x["evidence"] = json!(evidence);
        json!([x])
    }

    fn a_long_time(w: &mut World, _: &Value) {
        w.h.clock.advance(31 * 24 * 60 * 60_000);
        w.h.tick().unwrap();
    }

    fn a_few_hours(w: &mut World, _: &Value) {
        w.h.clock.advance(3 * 60 * 60_000);
        w.h.tick().unwrap();
    }

    fn admitted(w: &mut World) -> Value {
        w.spawn("a", "y");
        json!(null)
    }

    /// The open intent that ends the native agent of `x`, leased.
    fn archive(w: &mut World) -> Value {
        w.remove("x");
        let all = w.intents("a");
        let of = |i: &&Value| i["kind"] == "archive";
        (all.iter().find(of).unwrap_or_else(|| panic!("{all:?}"))).clone()
    }

    fn told(w: &mut World, i: &Value, outcome: &Value) {
        let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
            "outcome": outcome});
        w.done("a", "driver.intent_report", &p);
    }

    fn abandon(w: &mut World, intent: &Value) {
        let p = json!({"intent_id": intent, "action": "abandon", "operation_id": w.op()});
        w.h.approve("operator", "intent.resolve", &p).unwrap();
        w.done("operator", "intent.resolve", &p);
    }

    /// `bob` gets another session.
    fn reset(w: &mut World) -> Value {
        let s = w.latest("bob");
        let plan = w.plan("reset", "bob", Some(&s));
        w.commit(&[], "", Some(plan)).unwrap()
    }

    /// A workspace, and a publication that waits for it.
    fn planned(w: &mut World) -> Value {
        let (policy, revision) = w.policy();
        let p = json!({"swarm_id": SWARM, "expected_revision": revision, "digest": digest("dd"),
            "policy": policy, "operation_id": w.op(), "plan": [],
            "workspace": {"binding_kind": "paseo", "project_ref": "q", "replay_key": "rk-x"},
            "publication": {"binding_kind": "paseo", "publication_digest": digest("ee"),
                "replay_key": "rk-y"}});
        w.gated("policy.commit", &p).unwrap();
        json!(w.rows("SELECT intent_id FROM intents WHERE kind = 'workspace'")[0])
    }

    fn with_policy(w: &mut World, change: impl FnOnce(&mut Value)) {
        let (mut policy, revision) = w.policy();
        change(&mut policy);
        let p = json!({"swarm_id": SWARM, "expected_revision": revision, "digest": digest("dd"),
            "policy": policy, "operation_id": w.op(), "plan": []});
        w.gated("policy.commit", &p).unwrap();
    }

    /// A credential for the session of `bob`.
    fn issued(w: &mut World) -> Value {
        let p = json!({"swarm_id": SWARM, "session": w.latest("bob")});
        w.done("a", "session.credential.issue", &p)
    }

    fn leaks(w: &mut World, _: &Value) {
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = w.h.service.store_mut();
        let new = store.rotate_leaked(&who(A), [9; 32], WallMs(NOW + 1), &forms);
        new.unwrap().unwrap();
    }

    fn downgrade(w: &mut World, _: &Value) {
        offline(w).unwrap();
    }

    fn offline(w: &mut World) -> Result<(), KernelError> {
        let (_, policy) = w.policy();
        let p = json!({"swarm_id": SWARM});
        let now = w.done("operator", "paseo.swarm.mode.get", &p);
        let params = json!({"swarm_id": SWARM, "operation_id": w.op(), "native_mode": "off",
            "expected_mode_revision": now["record"]["mode_revision"],
            "expected_policy_revision": policy,
            "expected_lineage_revision": now["lineage_revision"],
            "expected_placement_revision": now["record"]["placement_revision"],
            "expected_driver_epoch": now["record"]["driver_epoch"]});
        let request = OfflineRequest {
            operator: OP.parse().unwrap(),
            params: serde_json::from_value(params).unwrap(),
            request_digest: [1; 32],
        };
        let store = w.h.service.store();
        let epoch = store.live_principal(&who(OP)).unwrap().unwrap().epoch;
        harness::offline_downgrade(&mut w.h.service, &request, epoch).map(|_| ())
    }

    /// The operator has a passphrase that an event names.
    fn passphrase(w: &mut World) -> Value {
        passphrase_at(w, NOW + 5);
        json!(null)
    }

    fn passphrase_at(w: &mut World, at: u64) {
        let op = OP.parse().unwrap();
        // The passphrase of the fixture has no event.
        w.rotate(OP, 50);
        let store = w.h.service.store_mut();
        harness::approval(store, &op);
        let mut record = store.passphrase(&op).unwrap().unwrap();
        w.rotate(OP, 51);
        let store = w.h.service.store_mut();
        let epoch = store.live_principal(&who(OP)).unwrap().unwrap().epoch;
        let audit = AuditEvent {
            kind: "operator.passphrase.set",
            detail: format!("principal_id {OP} recovery_code_rotated true"),
        };
        record.set_at = WallMs(at);
        record.changed_at = record.set_at;
        store.set_passphrase(record, epoch, audit).unwrap();
    }

    fn change_passphrase(w: &mut World, _: &Value) {
        replace_passphrase(w, "operator.passphrase.changed", None);
    }

    fn replace_passphrase(w: &mut World, kind: &'static str, code: Option<&str>) {
        let op = OP.parse().unwrap();
        let store = w.h.service.store_mut();
        let epoch = store.live_principal(&who(OP)).unwrap().unwrap().epoch;
        let by = harness::approval(store, &op);
        let audit = AuditEvent {
            kind,
            detail: format!("principal_id {OP} recovery_code_rotated {}", code.is_some()),
        };
        let at = WallMs(NOW + 6);
        (store.replace_passphrase("new".into(), code.map(Into::into), epoch, by, audit, at))
            .unwrap();
    }

    fn hands_back(w: &mut World, _: &Value) {
        w.hand_back();
    }

    fn native() -> World {
        World::with(&json!({"authority": "native", "native_mode": "off", "mode_revision": 0}))
    }

    /// With `y`, whom a switch to the kernel retires.
    fn before_a_switch() -> World {
        let mut w = World::taken_over();
        w.spawn("a", "y");
        w.hand_back();
        w
    }

    const SWITCHED: &[&str] = &[
        "swarm_authority",
        "paseo_swarm_transitions",
        "paseo_switch_manifest",
        "paseo_switch_settlements",
        "paseo_handbacks",
        "paseo_handback_items",
        "paseo_handed_back",
    ];

    #[rustfmt::skip]
    fn ways() -> Vec<Way> {
        let of = Way::of;
        vec![
            of("credentials", "credential.expired", issued, a_long_time),
            of("credentials", "credential.revoked", issued, |w, c| {
                let p = json!({"swarm_id": SWARM, "credential_id": c["credential_id"]});
                w.done("a", "session.credential.revoke", &p);
            }),
            of("credentials", "credential.revoked", issued, leaks),
            of("deliveries", "delivery.authorization_lost", queued, |w, _| {
                with_policy(w, |p| p["roles"][2]["grants"] = json!([]));
                assert_eq!(w.lease("a").len(), 0);
            }),
            of("deliveries", "delivery.deadline", queued, a_few_hours),
            of("deliveries", "delivery.downgraded", for_bob, downgrade).in_a(World::taken_over),
            of("deliveries", "delivery.lapsed", leased, |w, _| {
                w.h.clock.advance(10 * 60_000);
                w.h.tick().unwrap();
            }),
            of("deliveries", "delivery.leaked", queued, leaks),
            of("deliveries", "delivery.leased", queued, |w, _| {
                assert_eq!(w.lease("a").len(), 1);
            }),
            of("deliveries", "delivery.member_terminated", |w| w.send("a", "bob", "x").unwrap(),
                |w, _| w.remove("x")),
            of("deliveries", "delivery.resolved", queued, |w, d| {
                let p = json!({"swarm_id": SWARM, "delivery_id": d, "action": "cancel",
                    "operation_id": w.op()});
                w.gated("delivery.resolve", &p).unwrap();
            }),
            of("deliveries", "delivery.stranded", again, |w, _| {
                w.end(&w.latest("lead")).unwrap();
            }),
            // It stays `uncertain`, so only the mark is lost.
            of("deliveries", "delivery.stranded", uncertain, |w, _| {
                w.end(&w.latest("lead")).unwrap();
            }),
            of("deliveries", "delivery.switch_abandoned", for_bob, hands_back)
                .in_a(World::taken_over),
            of("deliveries", "driver.reconcile", leased, |w, d| {
                reconcile(w, &known(d, "handed_off"), &json!([]));
            }),
            of("deliveries", "driver.reconcile", leased, |w, d| {
                reconcile(w, &known(d, "refused"), &json!([]));
            }),
            of("deliveries", "driver.reconcile", uncertain, |w, d| {
                reconcile(w, &known(d, "handed_off"), &json!([]));
            }),
            of("deliveries", "driver.report", leased, handed_off),
            of("deliveries", "driver.report", uncertain, handed_off),
            of("deliveries", "driver.report", leased, |w, d| {
                report(w, d, &json!({"kind": "uncertain", "reason": "lost"}));
            }),
            of("deliveries", "message.consumed", |w| {
                let c = issued(w);
                let m = w.send("a", "lead", "bob").unwrap();
                json!([c["credential_id"], m["message_id"]])
            }, |w, with| {
                let mut bob = Caller::session(
                    with[0].as_str().unwrap().parse().unwrap(),
                    SWARM.parse().unwrap(),
                )
                .on(ConnectionId(9));
                bob.credential_epoch = Some(1);
                let r = w.h.call(&bob, "message.ack", &json!({"message_ids": [with[1]]}));
                assert_eq!(r.ok().unwrap()["results"][0]["result"], "consumed");
            }),
            of("grants", "driver.attached", nothing, |w, _| w.attach("a")),
            of("intents", "intent.abandoned", |w| archive(w)["intent_id"].clone(), abandon),
            of("intents", "intent.dependency_failed", planned, abandon)
                .in_a(World::taken_over),
            of("intents", "intent.done", admitted, |w, _| {
                w.bind("a", "y", "agent-y").unwrap();
            }),
            of("intents", "intent.expired", reset, a_long_time),
            of("intents", "intent.leased", admitted, |w, _| {
                w.intents("a");
            }),
            of("intents", "intent.reconcile", archive, |w, i| {
                reconcile(w, &json!([]), &known(i, "done"));
            }),
            of("intents", "intent.refused", archive, |w, i| {
                told(w, i, &json!({"kind": "refused", "retryable": false, "reason": "no"}));
            }),
            of("intents", "intent.superseded", admitted, hands_back).in_a(World::taken_over),
            of("intents", "intent.superseded", admitted, downgrade).in_a(World::taken_over),
            // It may have been carried out, so only the switch back ends it.
            of("intents", "intent.superseded", |w| {
                admitted(w);
                w.intents("a");
                w.hand_back()
            }, |w, _| {
                w.take_over(&[], &[LEAD_BACK]).unwrap();
            }).in_a(World::taken_over),
            of("lineage", "member.terminated", nothing, |w, _| w.remove("x")),
            of("lineage", "member.terminated", nothing, |w, _| {
                w.take_over(&[], &[LEAD_BACK]).unwrap();
            }).in_a(before_a_switch),
            of("operator_passphrase", "operator.passphrase.changed", passphrase,
                change_passphrase),
            of("operator_passphrase", "operator.passphrase.recovered", passphrase, |w, _| {
                replace_passphrase(w, "operator.passphrase.recovered", Some("code"));
            }),
            of("operator_passphrase", "principal.revoked", passphrase, |w, _| {
                w.h.service.revoke_principal(&who(OP)).unwrap();
            }),
            of("operator_passphrase", "operator.passphrase.set", passphrase, |w, _| {
                passphrase_at(w, NOW + 9);
            }),
            of("operator_passphrase", "principal.rotated", passphrase, |w, _| w.rotate(OP, 53)),
            of("paseo_handbacks", "swarm.handback.consumed", World::hand_back, |w, r| {
                let p = json!({"swarm_id": SWARM, "handback_id": r["handback_id"],
                    "handback_digest": r["handback_digest"], "consumer_operation_id": "c"});
                w.done("operator", "paseo.swarm.handback.consume", &p);
            }).in_a(World::taken_over),
            of("paseo_swarm_transitions", "swarm.mode.abort", World::begin_hand_back, |w, t| {
                let p = json!({"operation_id": w.op(), "transition_id": t, "reason": "no"});
                w.done("operator", "paseo.swarm.mode.abort", &p);
            }).in_a(World::taken_over),
            of("paseo_swarm_transitions", "swarm.mode.commit",
                |w| w.before_take_over(&[], &[LEAD_BACK]),
                |w, p| {
                    w.done("operator", "paseo.swarm.mode.commit", p);
                }).in_a(native),
            of("paseo_swarms", "swarm.mode.commit", nothing, hands_back)
                .in_a(World::taken_over).with(SWITCHED),
            of("policies", "policy.committed", nothing, |w, _| with_policy(w, |_| {})),
            of("principals", "principal.revoked", nothing, |w, _| {
                w.h.service.revoke_principal(&who(B)).unwrap();
            }),
            of("principals", "principal.rotated", nothing, |w, _| w.rotate(B, 20)),
            of("proposals", "member.approve", World::propose, |w, p| {
                w.gated("member.approve", p).unwrap();
            }),
            of("proposals", "member.proposal_expired", World::propose, a_long_time),
            of("proposals", "member.proposal_superseded", World::propose, |w, _| {
                with_policy(w, |p| p["spawn_policy"]["out_of_policy"] = json!("refuse"));
            }),
            of("proposals", "member.reject", World::propose, World::reject),
            of("sessions", "session.bound", nothing, |w, _| {
                reset(w);
                w.bind("a", "bob", "agent-bob-2").unwrap();
            }),
            of("sessions", "session.ended", nothing, |w, _| {
                w.end(&w.latest("bob")).unwrap();
            }),
            of("sessions", "session.opened", nothing, |w, _| {
                let p = json!({"swarm_id": SWARM, "member_id": "bob",
                    "expected_session": w.latest("bob"), "operation_id": w.op()});
                w.gated("session.open", &p).unwrap();
            }),
            of("sessions", "session.suspended", nothing, leaks),
        ]
    }

    /// The driver may have carried this intent out, so the end of the kernel's authority leaves
    /// it open. No event says that it ended, and the next start marks nothing.
    #[test]
    fn a_leased_intent_that_the_end_of_the_authority_leaves_open_gets_no_line() {
        for end in [downgrade as fn(&mut World, &Value), hands_back] {
            let mut w = World::taken_over();
            w.spawn("a", "y");
            assert_eq!(w.intents("a").len(), 1);
            end(&mut w, &json!(null));
            assert_eq!(w.rows("SELECT state FROM intents"), ["uncertain"]);
            let ended = "SELECT detail FROM audit WHERE kind = 'intent.superseded'";
            assert_eq!(w.rows(ended), [""; 0]);
            assert_eq!(w.start(), (vec![], vec![]));
        }
    }

    /// The row from before, and what the log says of it.
    #[test]
    fn a_start_knows_each_row_that_ended() {
        let mut wrong = Vec::new();
        for (n, way) in ways().iter().enumerate() {
            let case = format!("{n} {} {}", way.table, way.event);
            let mut w = (way.world)();
            let with = (way.before)(&mut w);
            let old = w.kept();
            let giving = w.h.service.store().giving().unwrap();
            (way.change)(&mut w, &with);
            let ends = w.h.service.store().ends_since(giving);
            let named = ends.named.contains(&(way.table, way.event.to_owned()));
            let sound = w.start() == (vec![], vec![]);
            for table in [&[way.table], way.with].concat() {
                w.put_back(&old, table);
            }
            let (kinds, notes) = w.start();
            let event = format!("({})", way.event);
            if !named || !sound || !notes.iter().any(|n| n.contains(&event)) {
                wrong.push(format!(
                    "{case}: sound {sound} {ends:?} {kinds:?} {notes:?}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        let gone: BTreeSet<_> = ways().iter().map(|w| (w.table, w.event)).collect();
        assert_eq!(gone, known_ends::NAMED.iter().copied().collect());
    }

    /// Nothing names the end of these rows. The start or the next pass of the timer ends the
    /// older one again, or it waits for an operator.
    #[test]
    fn a_row_without_an_event_gives_nothing_back() {
        type Change = fn(&mut World, &Value);
        /// What becomes of the older row after the start and a pass of the timer.
        type Then = &'static str;
        type Before = fn(&mut World) -> Value;
        type Quiet = (
            &'static str,
            &'static str,
            &'static str,
            Before,
            Change,
            Then,
        );
        let ways: [Quiet; 2] = [
            (
                "intents",
                "",
                "member.terminated",
                admitted,
                |w, _| w.remove("y"),
                "cancelled",
            ),
            (
                "deliveries",
                "uncertain",
                "delivery.deadline",
                stranded,
                a_few_hours,
                "expired",
            ),
        ];
        for (table, from, beside, before, change, then) in ways {
            let case = format!("{table} {beside}");
            let mut w = World::new();
            let with = before(&mut w);
            let old = w.kept();
            let giving = w.h.service.store().giving().unwrap();
            change(&mut w, &with);
            let ends = w.h.service.store().ends_since(giving);
            let of = |s: &swarm_kernel_store::Silent| {
                s.table == table && s.from == from && s.events.contains(beside)
            };
            assert!(ends.silent.iter().any(of), "{case}: {ends:?}");
            w.put_back(&old, table);
            assert_eq!(w.start(), (vec![], vec![]), "{case}");
            let mut w = w.restarted();
            assert!(w.served(), "{case}");
            w.attach("a");
            w.h.tick().unwrap();
            assert_eq!(w.lease("a"), [Value::Null; 0], "{case}");
            let sql = match with["delivery_id"].as_str() {
                Some(id) => format!("SELECT state FROM deliveries WHERE delivery_id = '{id}'"),
                None => "SELECT state FROM intents WHERE member_id = 'y'".to_owned(),
            };
            assert_eq!(w.rows(&sql), [then], "{case}");
            assert!(w.intents("a").iter().all(|i| i["member_id"] != "y"));
        }
        let gone = ways.map(|(table, from, beside, ..)| (table, from, beside));
        let listed: Vec<_> = (known_ends::QUIET.iter())
            .map(|q| (q.table, q.from, q.beside))
            .collect();
        assert_eq!(gone[..], listed);
    }

    /// The start gives an older leased intent back to a driver that may carry it out twice. So
    /// an agent would start, or end, although the intent was over (Lead #2444).
    #[test]
    fn an_ended_intent_is_not_carried_out_again() {
        let created = json!({"origin": "created", "authority": "kernel", "native_mode": "off"});
        let of = |w: &mut World, member: &str, kind: &str| {
            let all = w.intents("a");
            let of = |i: &&Value| i["kind"] == kind && i["member_id"] == member;
            (all.iter().find(of).unwrap_or_else(|| panic!("{all:?}"))).clone()
        };
        for (member, kind, says) in [
            ("y", "create", "refused"),
            ("bob", "reset", "refused"),
            ("x", "archive", "refused"),
            ("x", "archive", "done"),
        ] {
            for ended in [false, true] {
                let mut f = World::fixture(&created);
                f["principals"]["a"]["capabilities"] = json!(["lifecycle", "idempotent_lifecycle"]);
                let mut w = World::of(&f);
                w.attach("a");
                w.spawn("a", "x");
                w.bind("a", "x", "agent-x").unwrap();
                match kind {
                    "create" => drop(admitted(&mut w)),
                    "reset" => drop(reset(&mut w)),
                    _ => w.remove("x"),
                }
                let i = of(&mut w, member, kind);
                let old = w.kept();
                if ended {
                    reconcile(&mut w, &json!([]), &known(&i, says));
                }
                w.put_back(&old, "intents");
                let (kinds, notes) = w.start();
                let mut w = w.restarted();
                let case = format!("{member} {kind} {says} {ended}: {kinds:?} {notes:?}");
                assert_eq!(kinds.contains(&"intent"), ended, "{case}");
                assert_eq!(w.served(), !ended, "{case}");
                let p = json!({"swarm_id": SWARM, "worker_generation": 2,
                    "binding_kinds": ["paseo"], "operation_id": w.op()});
                let again = w.call("a", "driver.attach", &p).is_ok()
                    && (w.intents("a").iter()).any(|j| j["intent_id"] == i["intent_id"]);
                // Without the end it is leased again, so the case is about the real danger.
                assert_eq!(again, !ended, "{case}");
            }
        }
    }

    /// The comparison takes a `driver.reconcile` or an `intent.reconcile` for an end, so there
    /// is one only if the row changed: whatever the driver says, of whatever row.
    #[test]
    fn a_reconcile_that_changes_nothing_writes_nothing() {
        let evidence = ["handed_off", "refused", "not_attempted", "unknown", "done"];
        let mut seen = BTreeSet::new();
        let mut changes = |w: &mut World, x: &Value, first: &str, then: &str| {
            let delivery = x.get("delivery_id").is_some();
            let (table, id) = if delivery {
                ("deliveries", &x["delivery_id"])
            } else {
                ("intents", &x["intent_id"])
            };
            let key = id.as_str().unwrap();
            let named = &table[..table.len() - 1].replace("deliverie", "delivery");
            let row =
                format!("SELECT state || lease_epoch FROM {table} WHERE {named}_id = '{key}'");
            for says in [first, then] {
                let (before, mark) = (w.rows(&row), w.h.service.store().audit_mark().unwrap());
                if delivery {
                    reconcile(w, &known(x, says), &json!([]));
                } else {
                    reconcile(w, &json!([]), &known(x, says));
                }
                let written = w.h.service.store().audit_after(mark).unwrap();
                let changed = before != w.rows(&row);
                let case = format!("{table} {} {says}: {written:?}", before[0]);
                let of = |(kind, _, _): &&(String, String, String)| kind.ends_with(".reconcile");
                assert_eq!(
                    written.iter().filter(of).count(),
                    usize::from(changed),
                    "{case}"
                );
                seen.insert((table, changed));
                // An intent or a delivery that goes on is not older than its log.
                assert_eq!(w.start(), (vec![], vec![]), "{case}");
            }
        };
        for first in evidence {
            for then in evidence {
                if ![first, then].contains(&"done") {
                    for before in [leased, uncertain] {
                        let mut w = World::new();
                        let d = before(&mut w);
                        changes(&mut w, &d, first, then);
                    }
                }
                if ![first, then].contains(&"handed_off") {
                    let mut w = World::new();
                    let i = archive(&mut w);
                    changes(&mut w, &i, first, then);
                }
            }
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    /// Numbers that look random and are the same in every run.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            // SplitMix64.
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            usize::try_from((z ^ (z >> 31)) >> 33)
                .unwrap()
                .checked_rem(sides)
                .unwrap()
        }
    }

    /// A Swarm that goes between its host and the kernel, for as long as somebody likes.
    struct Walk {
        w: World,
        dice: Dice,
        open: Option<(Value, bool)>,
        /// The deliveries that the driver has, or had.
        leases: Vec<Value>,
        talks: bool,
    }

    impl Walk {
        const NAMES: [&str; 3] = ["y", "generation", "z"];

        fn in_policy(&mut self, name: &str) -> bool {
            let (policy, _) = self.w.policy();
            let members = policy["members"].as_array().unwrap();
            members.iter().any(|m| m["member_id"] == name)
        }

        fn one_of(&mut self, all: &[Value]) -> Option<Value> {
            (!all.is_empty()).then(|| all[self.dice.roll(all.len())].clone())
        }

        /// The members with a session, and that session.
        fn sessions(&self) -> Vec<Value> {
            let db = self.w.db();
            let sql = "SELECT member, session_id, epoch FROM sessions";
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| {
                Ok(json!({"member": r.get::<_, String>(0)?, "session":
                    {"session_id": r.get::<_, String>(1)?, "epoch": r.get::<_, i64>(2)?}}))
            });
            rows.unwrap().map(Result::unwrap).collect()
        }

        /// One thing that happens to a message or to who sends and gets it.
        fn talk(&mut self) -> Option<&'static str> {
            // The messages go on when the kernel has the Swarm again.
            if self.w.rows("SELECT authority FROM swarm_authority") == ["native"] {
                let name = Self::NAMES[self.dice.roll(3)];
                let what = [6, 8, 6, 8, 6, 8, 10, 11][self.dice.roll(8)];
                return self.ask(name, what);
            }
            let sessions = self.sessions();
            // Nobody talks alone.
            let what = match self.dice.roll(24) {
                n if sessions.len() < 2 => [20, 21, 22][n % 3],
                n => n,
            };
            match what {
                0..=4 => {
                    let from = self.one_of(&sessions)?;
                    let to = self.one_of(&sessions)?;
                    let p = json!({"swarm_id": SWARM, "from": from["session"], "to": to["member"],
                        "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": self.w.op()});
                    self.w.call("a", "message.send", &p).ok().map(|_| "send")
                }
                5..=7 => {
                    let r = self.w.call("a", "driver.lease", &json!({"max": 2})).ok()?;
                    let new = r["leases"].as_array()?.clone();
                    let some = !new.is_empty();
                    self.leases.extend(new);
                    // The oldest are over, and the kernel would only refuse them.
                    let over = self.leases.len().saturating_sub(6);
                    self.leases.drain(..over);
                    some.then_some("lease")
                }
                8..=12 => {
                    // The newest is the one that the driver still has.
                    let d = self.leases.last()?.clone();
                    let (outcome, says) = match self.dice.roll(4) {
                        0 => (json!({"kind": "handed_off"}), "report handed_off"),
                        1 => (
                            json!({"kind": "refused", "retryable": true}),
                            "report retryable",
                        ),
                        2 => (
                            json!({"kind": "refused", "retryable": false}),
                            "report refused",
                        ),
                        _ => (
                            json!({"kind": "uncertain", "reason": "lost"}),
                            "report uncertain",
                        ),
                    };
                    let p = json!({"delivery_id": d["delivery_id"],
                        "lease_epoch": d["lease_epoch"], "outcome": outcome});
                    self.leases.rotate_right(1);
                    self.w.call("a", "driver.report", &p).ok().map(|_| says)
                }
                13..=15 => {
                    let d = self.one_of(&self.leases.clone())?;
                    let (evidence, says) = match self.dice.roll(4) {
                        0 => ("handed_off", "reconcile handed_off"),
                        1 => ("refused", "reconcile refused"),
                        2 => ("not_attempted", "reconcile not_attempted"),
                        _ => ("unknown", "reconcile unknown"),
                    };
                    let p = json!({"sessions": [], "intents": [], "deliveries": [
                        {"delivery_id": d["delivery_id"], "lease_epoch": d["lease_epoch"],
                            "evidence": evidence}]});
                    let r = self.w.call("a", "driver.reconcile", &p);
                    r.ok().map(|_| says)
                }
                16..=18 => {
                    let sql = "SELECT delivery_id FROM deliveries
                        WHERE state IN ('queued', 'uncertain') ORDER BY state DESC, delivery_id";
                    let ids: Vec<Value> = self.w.rows(sql).into_iter().map(Value::from).collect();
                    let id = self.one_of(&ids)?;
                    let (action, says) = match self.dice.roll(6) {
                        0 => ("cancel", "cancel"),
                        1 => ("abandon", "abandon"),
                        _ => ("requeue", "requeue"),
                    };
                    let mut p = json!({"swarm_id": SWARM, "delivery_id": id, "action": action,
                        "operation_id": self.w.op()});
                    if action == "requeue" {
                        p["accept_duplicate"] = json!(true);
                    }
                    self.w.gated("delivery.resolve", &p).ok().map(|_| says)
                }
                19 => {
                    let s = self.one_of(&sessions)?;
                    if s["member"] != "lead" && s["member"] != "bob" {
                        let p = json!({"swarm_id": SWARM, "scope": "remove",
                            "target_member_id": s["member"], "operation_id": self.w.op()});
                        self.w.call("operator", "member.terminate", &p).ok()?;
                        return Some("a generated member ends");
                    }
                    let r = self.w.end(&s["session"]);
                    r.ok().map(|_| "a session ends")
                }
                20 => {
                    let of = |m: &str| sessions.iter().find(|s| s["member"] == m);
                    let some = ["lead", "bob"][self.dice.roll(2)];
                    let member = ["lead", "bob"].into_iter().find(|m| of(m).is_none());
                    let member = member.unwrap_or(some);
                    let s = of(member);
                    let action = if s.is_some() { "reset" } else { "create" };
                    let plan = self.w.plan(action, member, s.map(|s| &s["session"]));
                    self.w.commit(&[], "", Some(plan)).ok()?;
                    Some(action)
                }
                21 | 22 => {
                    let p = json!({"swarm_id": SWARM});
                    let all = self.w.call("a", "driver.intents", &p).ok()?;
                    let binds = |i: &&Value| i["kind"] == "create" || i["kind"] == "reset";
                    let all = all["intents"].as_array()?.clone();
                    let i = all.iter().find(binds)?;
                    let p = json!({"swarm_id": SWARM, "operation_id": self.w.op(),
                        "member_id": i["member_id"], "intent_id": i["intent_id"],
                        "binding": agent(&self.w.op())});
                    self.w.call("a", "session.bind", &p).ok().map(|_| "bind")
                }
                _ => {
                    let (ms, says) = match self.dice.roll(3) {
                        0 => (3 * 60 * 60_000, "a few hours"),
                        _ => (10 * 60_000, "ten minutes"),
                    };
                    self.w.h.clock.advance(ms);
                    self.w.h.tick().unwrap();
                    Some(says)
                }
            }
        }

        /// One thing that somebody asks for. The kernel may refuse it.
        fn step(&mut self) -> Option<&'static str> {
            let name = Self::NAMES[self.dice.roll(3)];
            let what = self.dice.roll(14);
            self.ask(name, what)
        }

        fn ask(&mut self, name: &str, what: usize) -> Option<&'static str> {
            let w = &mut self.w;
            let native = w.rows("SELECT authority FROM swarm_authority") == ["native"];
            match what {
                0 | 1 => {
                    let mut p = w.ask(name);
                    p["grants"] = json!([{"capability": "team.message", "scope": "*"}]);
                    w.call("a", "member.spawn", &p).ok().map(|_| "spawn")
                }
                2 | 3 => {
                    let p = json!({"swarm_id": SWARM});
                    let all = w.call("a", "driver.intents", &p).ok()?;
                    let all = all["intents"].as_array()?.clone();
                    let i = all.iter().find(|i| i["kind"] == "create")?;
                    let op = w.op();
                    let p = json!({"swarm_id": SWARM, "operation_id": op,
                        "member_id": i["member_id"], "intent_id": i["intent_id"],
                        "binding": agent(&op)});
                    w.call("a", "session.bind", &p).ok().map(|_| "bind")
                }
                4 => {
                    let p = json!({"swarm_id": SWARM, "scope": "remove",
                        "target_member_id": name, "operation_id": w.op()});
                    w.call("operator", "member.terminate", &p).ok()?;
                    Some("terminate")
                }
                5 => {
                    a_long_time(w, &Value::Null);
                    Some("retention")
                }
                6 | 7 if native => {
                    let import: &[&str] = if self.in_policy(name) { &[name] } else { &[] };
                    let w = &mut self.w;
                    let p = w.take_over_request(import);
                    let t = w.call("operator", "paseo.swarm.mode.begin", &p).ok()?;
                    self.open = Some((t["transition_id"].clone(), true));
                    Some("begin to kernel")
                }
                6 => {
                    let p = w.switch_params(&json!({"to": "native", "native_mode": "off",
                        "drain_timeout_ms": 60_000, "host": host()}));
                    let t = w.gated("paseo.swarm.mode.begin", &p).ok()?;
                    self.open = Some((t["transition_id"].clone(), false));
                    Some("begin to native")
                }
                7 => offline(w).ok().map(|()| match self.open.take() {
                    Some(_) => "offline, with a switch under way",
                    None => "offline",
                }),
                8 | 9 => {
                    let (t, to_kernel) = self.open.take()?;
                    let mut p = json!({"operation_id": w.op(), "transition_id": t});
                    if to_kernel {
                        let mut bind = |m: &str| {
                            json!({"member_id": m, "driver_id": A,
                            "binding": agent(&w.op())})
                        };
                        p["bindings"] = json!([bind("lead")]);
                        if self.talks {
                            p["bindings"] = json!([bind("lead"), bind("bob")]);
                        }
                    } else {
                        w.h.clock.advance(60_000);
                    }
                    let mark = w.h.service.store().audit_mark().unwrap();
                    let r = w.call("operator", "paseo.swarm.mode.commit", &p);
                    r.unwrap_or_else(|e| panic!("{p}: {e:?}"));
                    if !to_kernel {
                        return Some("to native");
                    }
                    w.attach("a");
                    // Another member had the number before, and retention removed it.
                    let sql = "SELECT i.detail FROM audit AS i WHERE i.kind = 'member.imported'
                        AND i.id > ?1 AND EXISTS (SELECT 1 FROM audit AS t
                            WHERE t.kind = 'member.terminated' AND t.id < i.id
                            AND substr(t.detail, 1, instr(t.detail, ' reason'))
                                = substr(i.detail, 1, instr(i.detail, ' by')))";
                    let again = w.rows(&sql.replace("?1", &mark.to_string()));
                    let imported = w.rows("SELECT member_id FROM lineage WHERE state = 'admitted'");
                    Some(match (imported.is_empty(), again.is_empty()) {
                        (true, _) => "to kernel",
                        (_, true) => "to kernel, with an import",
                        _ => "to kernel, with a number that came again",
                    })
                }
                10 => {
                    let (t, to_kernel) = self.open.take()?;
                    let p = json!({"operation_id": w.op(), "transition_id": t, "reason": "no"});
                    w.call("operator", "paseo.swarm.mode.abort", &p).ok()?;
                    Some(if to_kernel {
                        "abort to kernel"
                    } else {
                        "abort to native"
                    })
                }
                11 | 12 => {
                    let there = self.in_policy(name);
                    let w = &mut self.w;
                    let mut member = json!({"member_id": name, "role_id": "worker", "pool": "p"});
                    if native {
                        member["parent_member_id"] = json!("lead");
                    }
                    let plan = (!native).then(|| json!([]));
                    if there {
                        w.commit(&[], name, plan).ok()?;
                        return Some(if native {
                            "ended while native"
                        } else {
                            "left the policy"
                        });
                    }
                    let sql = format!(
                        "SELECT member_id FROM lineage WHERE member_id = '{name}'
                         AND state <> 'terminated'"
                    );
                    let generated = !w.rows(&sql).is_empty();
                    w.commit(&[member], "", plan).ok()?;
                    Some(match (native, generated) {
                        (true, _) => "added while native",
                        (_, true) => "adopted",
                        _ => "configured",
                    })
                }
                _ => None,
            }
        }
    }

    /// The dangerous side of the comparison is a sound ledger: a wrong mark stops a Swarm
    /// (Lead #2446). Whatever the history, no start says a word. Of `sides` steps one is about
    /// the Swarm and the others are about messages.
    fn walks(seeds: std::ops::Range<u64>, sides: usize, all: &[&str]) {
        let mut done: BTreeMap<&str, u32> = BTreeMap::new();
        for seed in seeds {
            let talks = sides > 1;
            let mut walk = Walk {
                talks,
                w: World::taken_over(),
                dice: Dice(seed),
                open: None,
                leases: Vec::new(),
            };
            let mut steps = Vec::new();
            for n in 0..if talks { 200 } else { 150 } {
                let step = if n % 12 == 11 {
                    walk.w = walk.w.restarted();
                    let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                        "binding_kinds": ["paseo"], "operation_id": walk.w.op()});
                    walk.w.call("a", "driver.attach", &p).ok();
                    Some("restart")
                } else if talks && walk.dice.roll(sides) > 0 {
                    walk.talk()
                } else {
                    walk.step()
                };
                let Some(step) = step else {
                    continue;
                };
                steps.push(step);
                assert_eq!(walk.w.start(), (vec![], vec![]), "{seed}: {steps:?}");
                let n = done.entry(step).or_default();
                *n = n.saturating_add(1);
            }
        }
        let few: Vec<_> = all.iter().filter(|s| !done.contains_key(*s)).collect();
        assert!(few.is_empty(), "{few:?} did not happen: {done:#?}");
    }

    const SWITCHES: &[&str] = &[
        "spawn",
        "bind",
        "terminate",
        "retention",
        "begin to kernel",
        "begin to native",
        "offline",
        "offline, with a switch under way",
        "to native",
        "to kernel",
        "to kernel, with an import",
        "to kernel, with a number that came again",
        "abort to kernel",
        "abort to native",
        "ended while native",
        "added while native",
        "adopted",
        "configured",
        "left the policy",
        "restart",
    ];

    const MESSAGES: &[&str] = &[
        "send",
        "lease",
        "report handed_off",
        "report retryable",
        "report refused",
        "report uncertain",
        "reconcile handed_off",
        "reconcile refused",
        "reconcile not_attempted",
        "reconcile unknown",
        "cancel",
        "abandon",
        "requeue",
        "a session ends",
        "create",
        "reset",
        "bind",
        "a few hours",
        "ten minutes",
        "a generated member ends",
        "to native",
        "offline",
        "restart",
    ];

    #[test]
    fn a_sound_history_gets_no_line_1() {
        walks(0..10, 1, SWITCHES);
    }

    #[test]
    fn a_sound_history_gets_no_line_2() {
        walks(10..20, 1, SWITCHES);
    }

    #[test]
    fn a_sound_history_gets_no_line_3() {
        walks(20..30, 1, SWITCHES);
    }

    #[test]
    fn a_sound_history_with_messages_gets_no_line_1() {
        walks(0..10, 7, MESSAGES);
    }

    #[test]
    fn a_sound_history_with_messages_gets_no_line_2() {
        walks(10..20, 7, MESSAGES);
    }

    #[test]
    fn a_sound_history_with_messages_gets_no_line_3() {
        walks(20..30, 7, MESSAGES);
    }

    /// A row that ends beside the call, with no event of its own, stops the harness, so nobody
    /// can add such a way without an entry in the list.
    #[test]
    #[should_panic(expected = "message.send ends rows in a new way")]
    fn an_end_that_nothing_names_stops_the_harness() {
        let mut w = World::new();
        let id = queued(&mut w);
        let sql = format!(
            "CREATE TRIGGER beside AFTER INSERT ON messages BEGIN
                UPDATE deliveries SET state = 'failed' WHERE delivery_id = {id}; END"
        );
        w.db().execute_batch(&sql.replace('"', "'")).unwrap();
        w.send("a", "lead", "bob").ok();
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
