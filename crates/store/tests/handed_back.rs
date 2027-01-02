//! HANDED-BACK-SESSIONS (Lead #759, #763, #843): a session belongs to one period of
//! authority of its Swarm. After a hand-back or a switch, nothing of the earlier period can
//! act, except what the change itself binds. The ledgers of parts 1 to 4 are sound: the
//! kernel itself spawned, bound, handed back and switched. SQLite only, without Paseo.

#[cfg(test)]
mod index_loss;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::lineage::LifecycleStore as _;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, PrincipalRef, PrincipalStore as _, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::event::Event;
    use swarm_kernel_server::{OfflineRequest, Service};
    use swarm_kernel_store::{OpenError, SqliteStore, points};
    use swarm_kernel_testkit::fakes::{Failpoints, SeededRandom};
    use swarm_kernel_testkit::harness::{self, Harness, SWARM};
    use swarm_kernel_testkit::session_rows::{
        COUNT_EPOCHS, EVERY_SESSION, ended, never_stranded, old_page, reopened, replaced,
    };
    use swarm_kernel_testkit::vectors::authority_harness;

    use super::index_loss::lose;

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
        json!({"kind": "paseo", "handle": name})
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

    /// The three writes that change the authority of a Swarm.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Change {
        Online,
        Offline,
        Kernel,
    }
    const CHANGES: [Change; 3] = [Change::Online, Change::Offline, Change::Kernel];

    impl From<Back> for Change {
        fn from(how: Back) -> Self {
            match how {
                Back::Online => Self::Online,
                Back::Offline => Self::Offline,
            }
        }
    }

    impl World {
        /// The configured `lead` (it may spawn) and `bob`, both bound by driver A, and the
        /// spawned `x`, bound by A to `agent-x`. One message for `x` and one for `bob` may
        /// have been handed over.
        fn new() -> Self {
            let registered = json!({"authority": "kernel", "native_mode": "off",
                "mode_revision": 1});
            Self::with(&registered)
        }

        /// Handed back. `lead` and `bob` still have the sessions whose rows the hand-back could
        /// not read, and somebody repaired them since.
        fn native() -> Self {
            let mut w = Self::empty(&json!({"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}));
            w.hand_back(Back::Online);
            w.as_an_older_kernel_left_it();
            w
        }

        /// Never switched.
        fn never() -> Self {
            Self::with(&json!({"authority": "native", "native_mode": "off",
                "mode_revision": 0}))
        }

        /// [`Self::native`] with two messages that the hand-back passed over too: one for
        /// `bob` that its driver `a` has leased, and one for `lead` that nobody has.
        fn native_with_messages() -> Self {
            let mut w = Self::native();
            let host = w.h.to_kernel().unwrap();
            w.attach("a");
            w.send("a", "lead", "bob").unwrap();
            assert_eq!(w.lease("a").len(), 1);
            w.send("a", "bob", "lead").unwrap();
            w.h.to_host(host).unwrap();
            // Only a start takes a repaired row up.
            let World { h, n } = w;
            World {
                h: h.restart().unwrap(),
                n,
            }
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

        /// For damage that no kernel writes.
        fn loose(&self) -> Connection {
            let db = self.db();
            db.execute_batch("PRAGMA ignore_check_constraints = ON")
                .unwrap();
            db
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = self.db();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// Changes sessions with SQL of the testkit: how many current ones there are more, or
        /// less, afterwards.
        fn change(&self, sql: &str, more: i64) {
            let count = |db: &Connection| -> i64 {
                let sql = "SELECT count(*) FROM sessions";
                db.query_row(sql, [], |r| r.get(0)).unwrap()
            };
            let db = self.db();
            let before = count(&db);
            db.execute_batch(sql).unwrap();
            assert_eq!(count(&db).wrapping_sub(before), more, "{sql}");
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

        /// Whether the session is recorded as ended.
        fn ended(&self, session: &Value) -> bool {
            let sql =
                format!("SELECT ended_at IS NOT NULL FROM {EVERY_SESSION} WHERE session_id = ?1");
            let id = session["session_id"].as_str().unwrap();
            self.db().query_row(&sql, [id], |r| r.get(0)).unwrap()
        }

        fn spawn(&mut self, who: &str, name: &str) {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "operation_id": op, "parent": self.latest("lead"),
                "member_id": name, "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": op, "binding_kind": "paseo", "pool": "p"});
            assert_eq!(self.done(who, "member.spawn", &p)["outcome"], "admitted");
        }

        /// The operator brings `name` back with a policy: the same member (SPEC §14.3), as a
        /// configured one without a session, and a `create` for one.
        fn bring_back(&mut self, name: &str) {
            let m = json!({"member_id": name, "role_id": "worker", "pool": "p"});
            let plan = self.plan("create", name, None);
            self.commit(&[m], "", Some(plan)).unwrap();
        }

        /// A kernel before schema 19 gave the name of a member that had ended to a new one.
        fn spawn_as_an_older_kernel(&mut self, name: &str) {
            const OF_A_GENERATION: [&str; 3] = ["lineage", "intents", "member_launch"];
            let last =
                format!("SELECT max(generation) || '' FROM lineage WHERE member_id = '{name}'");
            let next = self.rows(&last)[0].parse::<u64>().unwrap().wrapping_add(1);
            // This kernel gives a name to nobody else while any row says who had it. So the
            // rows of the first holder have another name for the time of the spawn.
            let rename = |from: &str, to: &str| {
                let tables = OF_A_GENERATION.map(|t| (t, "member_id")).into_iter();
                let sessions = ["sessions", "past_sessions"].map(|t| (t, "member"));
                let sql = tables.chain(sessions).map(|(t, column)| {
                    format!("UPDATE {t} SET {column} = '{to}' WHERE {column} = '{from}';")
                });
                sql.collect::<String>()
            };
            let away = rename(name, "first-holder");
            let lost = format!("{away} DELETE FROM used_members WHERE member_id = '{name}'");
            self.db().execute_batch(&lost).unwrap();
            self.spawn("a", name);
            let later = OF_A_GENERATION
                .map(|t| format!("UPDATE {t} SET generation = {next} WHERE member_id = '{name}';"));
            let back = rename("first-holder", name);
            // As the upgrade of such a ledger leaves it.
            let all = format!("{} {back} {COUNT_EPOCHS}", later.concat());
            self.db().execute_batch(&all).unwrap();
            let again = format!("SELECT member_id FROM used_members WHERE member_id = '{name}'");
            assert_eq!(self.rows(&again), [name]);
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

        fn hand_back(&mut self, how: Back) {
            let p = self.before_hand_back(how);
            self.finish(how.into(), &p).unwrap();
        }

        /// Everything up to the write that hands the Swarm back: the parameters of that one.
        fn before_hand_back(&mut self, how: Back) -> Value {
            let to = json!({"to": "native", "native_mode": "off", "drain_timeout_ms": 60_000,
                "host": host()});
            match how {
                Back::Online => {
                    let p = self.switch_params(&to);
                    let t = self.gated("paseo.swarm.mode.begin", &p).unwrap();
                    self.h.clock.advance(60_000);
                    json!({"operation_id": self.op(), "transition_id": t["transition_id"]})
                }
                Back::Offline => {
                    let mut p = self.switch_params(&json!({"native_mode": "off"}));
                    p.as_object_mut().unwrap().remove("to");
                    p
                }
            }
        }

        /// The write that changes the authority, with its answer. The offline command is
        /// another process: it knows of no damage that the kernel met.
        fn finish(&mut self, change: Change, p: &Value) -> Result<String, String> {
            if change != Change::Offline {
                let r = self.call("operator", "paseo.swarm.mode.commit", p);
                return r.map(|r| r.to_string()).map_err(|(code, _)| code);
            }
            let faults = Arc::new(Failpoints::new());
            let dir = self.h.service.store().dir().unwrap();
            // As the command answers: it opens no ledger with a broken rule (SPEC §12.5).
            let store = SqliteStore::open(dir, faults.clone()).map_err(|e| {
                assert_eq!(e, OpenError::Corrupt);
                "corrupt_store".to_owned()
            })?;
            self.n = self.n.saturating_add(1);
            let random = Arc::new(SeededRandom::new(u64::from(self.n)));
            let config = *self.h.service.config();
            let mut off =
                Service::new(store, self.h.clock.clone(), random, faults, config).unwrap();
            let request = OfflineRequest {
                operator: OP.parse().unwrap(),
                params: serde_json::from_value(p.clone()).unwrap(),
                request_digest: [1; 32],
            };
            swarm_kernel_testkit::harness::offline_downgrade(&mut off, &request, 1)
                .map(|r| serde_json::to_string(&r).unwrap())
                .map_err(|e| e.code().to_string())
        }

        /// A Swarm that waits for the write of `change` with its sessions open. Before the
        /// commit toward `kernel` it is the ledger of an older kernel, which ended none.
        fn before(change: Change) -> (Self, Value) {
            let mut w = Self::new();
            let p = match change {
                Change::Online => w.before_hand_back(Back::Online),
                Change::Offline => w.before_hand_back(Back::Offline),
                Change::Kernel => {
                    w.hand_back(Back::Online);
                    w.as_an_older_kernel_left_it();
                    w.before_take_over(&[], &[LEAD_BACK])
                }
            };
            (w, p)
        }

        /// An older kernel ended no session. A later one of the same member replaced it.
        fn as_an_older_kernel_left_it(&self) {
            let sql = format!(
                "UPDATE past_sessions AS s SET replaced_at = ended_at, ended_at = NULL,
                     end_reason = NULL
                 WHERE end_reason = 'authority_changed'
                     AND EXISTS (SELECT 1 FROM {EVERY_SESSION} AS t WHERE t.swarm_id = s.swarm_id
                         AND t.member = s.member AND t.epoch = s.epoch + 1);
                 {} {}",
                reopened("end_reason = 'authority_changed'"),
                never_stranded("true")
            );
            self.db().execute_batch(&sql).unwrap();
        }

        fn sessions(&self) -> Vec<String> {
            self.rows(&format!(
                "SELECT member || epoch || ' ' || coalesce(ended_at, 'open') || ' '
                     || coalesce(end_reason, '-') FROM {EVERY_SESSION} ORDER BY 1"
            ))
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

        /// The switch back to the kernel. `bindings` are (member, driver, agent).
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
        /// that a hand-back and a switch back leave: `bob` has no session any more. The one
        /// of an earlier `x` is open, as a kernel before HANDED-BACK-SESSIONS left it, and a
        /// new `x` was spawned.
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
            let id = old["session_id"].as_str().unwrap();
            w.change(&reopened(&format!("session_id = '{id}'")), 1);
            w.change(&ended("member = 'bob'", 1, "authority_changed"), -1);
            w.spawn_as_an_older_kernel("x");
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
                e["binding_kind"] = json!("paseo");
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
        json!({"member_id": "x", "role_id": "worker", "pool": "p", "parent_member_id": "lead"})
    }

    /// `x` of the kernel period is over. Its agent now works for the configured `y`, and the
    /// operator brought `x` back.
    fn later_x(how: Back) -> (World, Value) {
        let (mut w, old) = without_x(how);
        w.bring_back("x");
        (w, old)
    }

    fn without_x(how: Back) -> (World, Value) {
        let mut w = World::new();
        let old = w.latest("x");
        w.hand_back(how);
        let y = json!({"member_id": "y", "role_id": "worker", "pool": "p"});
        w.commit(&[y], "", None).unwrap();
        w.take_over(&[], &[LEAD_BACK, ("y", A, "agent-x")]).unwrap();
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
    fn bind_of_a_member_that_came_back_archives_nothing() {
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
    fn bind_of_a_member_that_came_back_revokes_nothing() {
        for driver in ["a", "b"] {
            let (mut w, old) = later_x(Back::Online);
            let r = w.bind(driver, "x", "agent-new").unwrap();
            assert_eq!(r.get("revoked"), None, "{driver}: the old one is {old}");
        }
    }

    /// The same on a ledger that an older kernel left, where the session of the earlier `x`
    /// is still open and a second `x` was spawned. The bind itself asks whose it is.
    #[test]
    fn bind_beside_the_open_session_of_an_earlier_holder_takes_it_for_none() {
        for driver in ["a", "b"] {
            let (mut w, old) = without_x(Back::Online);
            w.spawn_as_an_older_kernel("x");
            w.as_an_older_kernel_left_it();
            let open = "SELECT member || epoch FROM sessions ORDER BY 1";
            assert_eq!(
                w.rows(open),
                ["bob1", "lead2", "x1", "y1"],
                "{driver}: {old}"
            );
            let r = w.bind(driver, "x", "agent-new").unwrap();
            assert_eq!(r.get("revoked"), None, "{driver}: {old}");
            assert_eq!(w.archives(), Vec::<String>::new(), "{driver}");
            assert_eq!(w.rows(open), ["bob1", "lead2", "x2", "y1"], "{driver}");
        }
    }

    #[test]
    fn bind_of_an_imported_unbound_member_archives_nothing() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            w.commit(&[generated_x()], "", None).unwrap();
            w.take_over(&["x"], &[LEAD_BACK]).unwrap();
            // An imported member waits for its session; the policy that adopts it gives it one.
            w.bring_back("x");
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
                "replay_key": "sp", "binding_kind": "paseo", "pool": "p"});
            let r = w.call("a", "member.spawn", &p);
            assert!(r.is_err(), "{how:?}: {r:?}");
        }
    }

    /// The new Workspace takes no session along that the kernel does not have.
    #[test]
    fn no_rebind_of_a_session_that_was_handed_back() {
        for how in BACK {
            let (mut w, old) = unbound_bob(how);
            let now = w.done(
                "operator",
                "paseo.swarm.mode.get",
                &json!({"swarm_id": SWARM}),
            );
            let p = json!({"swarm_id": SWARM, "operation_id": "place",
                "expected_placement_revision": now["record"]["placement_revision"],
                "placement": {"project_ref": "p", "workspace_ref": "w2"},
                "rebind": [{"member_id": "bob", "replay_key": "rb", "expected_session": old}]});
            let r = w.gated("paseo.placement.change", &p);
            assert!(r.is_err(), "{how:?}: {r:?}");
        }
    }

    #[test]
    fn open_for_an_unbound_configured_member_archives_nothing() {
        let mut w = World::open_world();
        let opened = w.open("bob", &Value::Null).unwrap();
        assert!(opened.get("revoked").is_none(), "{opened}");
        assert_eq!(w.archives(), Vec::<String>::new());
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

    /// The same member with the same native session. The native host was given the message and
    /// may have sent it on a way that the harness cannot recognise as a repeat (R2, #763).
    #[test]
    fn no_requeue_to_the_same_session_of_an_imported_member() {
        for how in BACK {
            let mut w = imported_x(how, A, "agent-x");
            let (id, state) = w.uncertain("x");
            let r = w.requeue(&id);
            let leases = w.lease("a").len();
            assert_eq!(state, "uncertain stranded", "{how:?}");
            assert_eq!(r.err(), Some(refused("conflict", "owner_changed")));
            assert_eq!(leases, 0, "{how:?}");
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

    /// The member came back, also with the same native session. The message was handed over in
    /// the earlier period, and nobody knows whether it arrived.
    #[test]
    fn no_requeue_to_a_member_that_came_back() {
        for how in BACK {
            for to in ["agent-x", "agent-2"] {
                let mut w = World::new();
                w.hand_back(how);
                w.take_over(&[], &[LEAD_BACK]).unwrap();
                w.bring_back("x");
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
                let y = json!({"member_id": "y", "role_id": "worker", "pool": "p"});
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

    /// A switch after a hand-back that passed over `bob`'s session (SPEC §14.9 "Damage"). The
    /// host names no live session for him.
    #[test]
    fn a_switch_leaves_no_session_that_it_did_not_bind() {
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
                let e = Some(refused("conflict", "not_kernel_authority"));
                assert_eq!(r.err(), e, "{how:?} {what}");
            }
            assert!(w.lease("a").is_empty());
        }
    }
    // ------------------------------------------------- 5. the three changes themselves

    /// Each ends every open session that it does not bind, with the credentials, and no
    /// intent follows. What was over keeps its end. Nothing ends before the write itself, and
    /// the same request again changes nothing. No new word is in the answer or the record.
    #[test]
    fn a_change_of_authority_ends_every_session_it_does_not_bind() {
        for change in CHANGES {
            let mut w = World::new();
            let old = w.latest("bob");
            let p = json!({"swarm_id": SWARM, "session": old, "reason": "lost",
                "operation_id": "lost"});
            w.done("a", "session.end", &p);
            let lost = w.sessions().remove(0);
            assert!(lost.starts_with("bob1 1"), "{lost}");
            let p = json!({"swarm_id": SWARM, "session": w.latest("x"), "ttl_ms": 600_000,
                "operation_id": "issue"});
            w.gated("session.credential.issue", &p).unwrap();
            let p = match change {
                Change::Online => w.before_hand_back(Back::Online),
                Change::Offline => w.before_hand_back(Back::Offline),
                Change::Kernel => {
                    w.hand_back(Back::Offline);
                    w.as_an_older_kernel_left_it();
                    w.before_take_over(&[], &[LEAD_BACK])
                }
            };
            let open = [lost.clone(), "lead1 open -".into(), "x1 open -".into()];
            assert_eq!(w.sessions(), open, "{change:?}: too early");
            let intents = w.rows("SELECT intent_id FROM intents ORDER BY 1");
            let answer = w.finish(change, &p).unwrap();
            let now = w.h.clock.wall().0;
            let mut over = vec![
                lost,
                format!("lead1 {now} authority_changed"),
                format!("x1 {now} authority_changed"),
            ];
            if change == Change::Kernel {
                over.insert(2, "lead2 open -".into());
            }
            assert_eq!(w.sessions(), over, "{change:?}");
            let live = w.rows("SELECT member FROM credentials WHERE state = 'live'");
            assert_eq!(live, Vec::<String>::new(), "{change:?}");
            let after = w.rows("SELECT intent_id FROM intents ORDER BY 1");
            assert_eq!(after, intents, "{change:?}");
            let stored = w.h.service.store().snapshot().unwrap();
            assert_eq!(w.finish(change, &p).unwrap(), answer, "{change:?}");
            assert_eq!(w.h.service.store().snapshot().unwrap(), stored);
            let record = w.rows("SELECT CAST(canonical AS TEXT) FROM paseo_handback_items");
            for text in record.iter().chain([&answer]) {
                for word in ["authority_changed", "owner_changed"] {
                    assert!(!text.contains(word), "{change:?}: {text}");
                }
            }
        }
    }

    /// Each strands every bound delivery that stays open, also one whose session was over
    /// before and that nothing had stranded (D5).
    #[test]
    fn a_change_of_authority_strands_every_bound_delivery() {
        for change in CHANGES {
            let (mut w, p) = World::before(change);
            w.change(&ended("member = 'bob'", 1, "lost"), -1);
            w.finish(change, &p).unwrap();
            for name in ["bob", "x"] {
                assert_eq!(
                    w.uncertain(name).1,
                    "uncertain stranded",
                    "{change:?} {name}"
                );
            }
        }
    }

    /// Messages that a hand-back passed over stop the switch, before it begins, and end in a
    /// `native` Swarm at their deadline. The answer says how many and until when. What the
    /// driver may have delivered stays uncertain.
    #[test]
    fn a_switch_waits_for_messages_of_before_the_hand_back() {
        // The approval is used up, as with every refusal.
        const STATES: &str = "SELECT delivery_id || state FROM deliveries UNION ALL
            SELECT transition_id || phase FROM paseo_swarm_transitions ORDER BY 1";
        let mut w = World::native_with_messages();
        let deadline = "SELECT CAST(max(expires_at) AS TEXT) FROM deliveries";
        let deadline: u64 = w.rows(deadline).remove(0).parse().unwrap();
        let stopped = |w: &mut World, count: u64| {
            let p = w.take_over_request(&[]);
            let before = w.rows(STATES);
            let c = w.h.caller("operator").unwrap().on(ConnectionId(3));
            let r = w.h.call(&c, "paseo.swarm.mode.begin", &p);
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let data = json!({"reason": "open_deliveries", "count": count,
                "expires_at_ms": deadline});
            assert_eq!(raw["error"]["code"], "conflict", "{raw}");
            assert_eq!(raw["error"]["data"], data);
            assert_eq!(w.rows(STATES), before);
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()));
        };
        stopped(&mut w, 2);
        // A lease without an attachment lapses with the next pass.
        w.h.tick().unwrap();
        assert_eq!(w.uncertain("bob").1, "uncertain");
        stopped(&mut w, 1);
        let now = w.h.clock.wall().0;
        w.h.clock.advance(deadline.checked_sub(now).unwrap());
        w.h.tick().unwrap();
        assert_eq!(w.uncertain("lead").1, "expired");
        let bindings = [LEAD_BACK, ("bob", A, "agent-bob")];
        let r = w.take_over(&[], &bindings).unwrap();
        assert_eq!(r["settled"], json!([]));
        assert!(w.lease("a").is_empty());
    }

    /// The statements of the SPEC or its extension that begin with `first`, for this Swarm.
    /// The text of the repair is what a human runs, so it is what the tests run.
    fn repair_of_the_spec(first: &str) -> String {
        let spec = concat!(
            include_str!("../../../protocol/SPEC.md"),
            include_str!("../../../protocol/EXT-PASEO.md")
        );
        let mut blocks = spec.split("```sql").skip(1).map(|b| b.split("```").next());
        let block = blocks.find_map(|b| b.filter(|b| b.trim_start().starts_with(first)));
        block.unwrap().replace("<swarm_id>", SWARM)
    }

    /// A message whose Swarm cannot be read gets past the hand-back, and it stops the next
    /// switch, in the same run of the kernel: before it begins, and before its commit. It marks
    /// no Swarm. After the repair it is one of before the hand-back, which nobody gets any more.
    /// (The probe of `verifier-critical`, F1.)
    #[test]
    fn a_message_without_a_swarm_stops_the_switch() {
        const PHASES: &str = "SELECT phase FROM paseo_swarm_transitions ORDER BY started_at, 1";
        for leased in [false, true] {
            for more in ["", ", state = '?'", ", terminal_at = 1"] {
                let case = format!("leased {leased}{more}");
                let mut w = World::empty(&json!({"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}));
                w.attach("a");
                w.send("a", "lead", "bob").unwrap();
                let state = if leased { "'dispatching'" } else { "'queued'" };
                if leased {
                    assert_eq!(w.lease("a").len(), 1);
                }
                let set = |w: &World, to: &str| {
                    let db = w.loose();
                    db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                    let sql = format!("UPDATE deliveries SET {to}");
                    assert_eq!(db.execute(&sql, []).unwrap(), 1, "{case} {to}");
                };
                let hidden = format!("swarm = 'x'{more}");
                set(&w, &hidden);
                w.hand_back(Back::Online);
                let served = |w: &World| w.h.service.is_served(&SWARM.parse().unwrap());
                let p = w.take_over_request(&[]);
                let r = w.call("operator", "paseo.swarm.mode.begin", &p);
                assert_eq!(r, Err(refused("corrupt_store", "")), "{case}");
                assert_eq!(w.rows(PHASES), ["committed"], "{case}");
                assert!(served(&w), "{case}");
                // One that is over stops nothing.
                set(&w, "swarm = 'x', state = 'expired', terminal_at = 1");
                let p = w.before_take_over(&[], &[LEAD_BACK, ("bob", A, "agent-bob")]);
                set(&w, &format!("state = {state}, terminal_at = NULL"));
                set(&w, &hidden);
                let before = w.h.service.store().snapshot().unwrap();
                let r = w.finish(Change::Kernel, &p);
                assert_eq!(r.unwrap_err(), "corrupt_store", "{case}");
                assert_eq!(w.h.service.store().snapshot().unwrap(), before, "{case}");
                assert!(served(&w), "{case}");
                set(&w, &format!("state = {state}, terminal_at = NULL"));
                let repair = repair_of_the_spec("UPDATE deliveries SET swarm =");
                w.db().execute_batch(&repair).unwrap();
                assert_eq!(w.rows("SELECT swarm FROM deliveries"), [SWARM], "{case}");
                w = w.restarted();
                assert!(served(&w), "{case}");
                assert_eq!(
                    w.finish(Change::Kernel, &p).unwrap_err(),
                    "conflict",
                    "{case}"
                );
                w.h.clock.advance(3_600_000);
                w.h.tick().unwrap();
                w.finish(Change::Kernel, &p).unwrap();
                w.attach("a");
                assert!(w.lease("a").is_empty(), "{case}");
                let (delivery, state) = w.uncertain("bob");
                let ended = if leased {
                    "uncertain stranded"
                } else {
                    "expired"
                };
                assert_eq!(state, ended, "{case}");
                assert!(w.requeue(&delivery).is_err(), "{case}");
            }
        }
    }

    /// The repair gives each message back to its own Swarm, also when two Swarms are damaged
    /// that have the same message numbers, whichever of them comes first. (A find of
    /// `verifier`.)
    #[test]
    fn the_repair_does_not_mix_up_two_swarms() {
        for other in [
            "swarm_0000000000ABCDEFGHJKMNPQRS",
            "swarm_zzzzzzzzzzABCDEFGHJKMNPQRS",
        ] {
            for (here, there) in [("a", "x"), ("x", "a")] {
                let mut w = World::empty(&json!({"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}));
                w.attach("a");
                w.send("a", "lead", "bob").unwrap();
                w.send("a", "bob", "lead").unwrap();
                let db = w.loose();
                db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                let mut copy = String::new();
                for (table, set) in [
                    ("swarms", ", team_id = 'other'"),
                    ("messages", ", delivery_id = 'o' || delivery_id"),
                    (
                        "deliveries",
                        ", delivery_id = 'o' || delivery_id, admission_order = admission_order + 9",
                    ),
                ] {
                    let swarm = if table == "swarms" {
                        "swarm_id"
                    } else {
                        "swarm"
                    };
                    copy += &format!(
                        "CREATE TEMP TABLE c AS SELECT * FROM {table};
                         UPDATE c SET {swarm} = '{other}'{set};
                         INSERT INTO {table} SELECT * FROM c;
                         DROP TABLE c;"
                    );
                }
                db.execute_batch(&copy).unwrap();
                db.execute_batch(&format!(
                    "UPDATE deliveries SET swarm = iif(swarm = '{SWARM}', '{here}', '{there}')"
                ))
                .unwrap();
                let repair = repair_of_the_spec("UPDATE deliveries SET swarm =");
                assert_eq!(
                    db.execute(repair.trim().trim_end_matches(';'), []).unwrap(),
                    4
                );
                let right: i64 = db
                    .query_row(
                        "SELECT count(*) FROM deliveries AS d JOIN messages AS m
                         USING (delivery_id, swarm, node, seq)",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(right, 4, "{other} {here} {there}");
            }
        }
    }

    /// A member that has open messages and no session, as after a hand-back that passed over
    /// them, takes them with it when it is removed on `native`: the switch waits for none, and
    /// whoever listens hears of each. (The probe of `verifier-critical`, F3.)
    #[test]
    fn a_removal_on_native_ends_messages_without_a_session() {
        const STATES: &str = "SELECT recipient || ' ' || state FROM deliveries ORDER BY 1";
        let mut w = World::native_with_messages();
        // No session any more, as this kernel leaves it.
        w.change(&ended("true", 1, "authority_changed"), -2);
        w = w.restarted();
        assert_eq!(w.rows(STATES), ["bob dispatching", "lead queued"]);
        let (mut policy, revision) = w.policy();
        let members = policy["members"].as_array_mut().unwrap();
        members.retain(|m| m["member_id"] != "bob");
        let p = json!({"swarm_id": SWARM, "expected_revision": revision,
            "digest": digest("dd"), "policy": policy, "operation_id": w.op()});
        w.approve("policy.commit", &p);
        let c = w.h.caller("operator").unwrap().on(ConnectionId(3));
        let r = w.h.call(&c, "policy.commit", &p);
        assert!(r.ok().is_some(), "{:?}", r.code());
        assert_eq!(w.rows(STATES), ["bob uncertain", "lead expired"]);
        let heard = r.events.iter();
        let heard = heard.filter(|e| matches!(e, Event::MessageState { .. }));
        assert_eq!(heard.count(), 2, "{:?}", r.events);
        w.take_over(&[], &[LEAD_BACK]).unwrap();
    }

    /// What a hand-back left uncertain ends at its deadline in the `native` Swarm. The timer
    /// does not say that it was not delivered, and nothing makes it wait again.
    #[test]
    fn what_a_hand_back_left_uncertain_ends_at_its_deadline() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            let all =
                "SELECT recipient || ' ' || state || ' ' || stranded || ' ' || outcome_unknown
                       FROM deliveries ORDER BY recipient";
            assert_eq!(
                w.rows(all),
                ["bob uncertain 1 1", "x uncertain 1 1"],
                "{how:?}"
            );
            let deadline = w.rows("SELECT CAST(max(expires_at) AS TEXT) FROM deliveries");
            let deadline: u64 = deadline[0].parse().unwrap();
            let now = w.h.clock.wall().0;
            w.h.clock.advance(deadline.checked_sub(now).unwrap());
            w.h.tick().unwrap();
            assert_eq!(w.rows(all), ["bob expired 1 1", "x expired 1 1"], "{how:?}");
            let (id, _) = w.uncertain("bob");
            w.requeue(&id).unwrap_err();
            w = w.restarted();
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{how:?}");
            assert_eq!(w.rows(all), ["bob expired 1 1", "x expired 1 1"], "{how:?}");
        }
    }

    /// The host runs the generated members of a handed-back Swarm: a policy that removes the
    /// parent leaves them and gives nobody work for them. The next switch retires them.
    #[test]
    fn generated_members_stay_when_their_parent_is_removed_on_native() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            let lineage = "SELECT member_id || ' ' || state || ' ' || quote(terminated_reason)
                           FROM lineage";
            let revision = "SELECT CAST(lineage_revision AS TEXT) FROM swarm_authority";
            let work = "SELECT intent_id || kind || state FROM intents ORDER BY 1";
            let before = [lineage, revision, work].map(|sql| w.rows(sql));
            assert_eq!(before[0], ["x active NULL"], "{how:?}");
            let (mut policy, expected) = w.policy();
            policy["orchestrator_member_id"] = json!("bob");
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| m["member_id"] != "lead");
            let p = json!({"swarm_id": SWARM, "expected_revision": expected,
                "digest": digest("dd"), "policy": policy, "operation_id": w.op()});
            w.gated("policy.commit", &p).unwrap();
            assert_eq!(
                [lineage, revision, work].map(|sql| w.rows(sql)),
                before,
                "{how:?}"
            );
            w = w.restarted();
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{how:?}");
            assert_eq!(
                [lineage, revision, work].map(|sql| w.rows(sql)),
                before,
                "{how:?}"
            );
            w.take_over(&[], &[("bob", A, "agent-bob")]).unwrap();
            assert_eq!(
                w.rows(lineage),
                ["x terminated 'switch_retired'"],
                "{how:?}"
            );
            assert_eq!(w.rows(work), before[2], "{how:?}");
        }
    }

    /// The commit asks again: a message that came back between the two stops it, and the
    /// switch stays open.
    #[test]
    fn a_switch_that_has_begun_waits_too() {
        let mut w = World::native_with_messages();
        let hide = |w: &World, state: &str, was: &str| {
            let sql = "UPDATE deliveries SET state = ?1 WHERE state = ?2";
            assert!(w.db().execute(sql, [state, was]).unwrap() > 0);
        };
        w.h.tick().unwrap();
        hide(&w, "uncertain", "queued");
        let p = w.before_take_over(&[], &[LEAD_BACK]);
        let sql = "UPDATE deliveries SET state = 'queued' WHERE recipient = 'lead'";
        assert_eq!(w.db().execute(sql, []).unwrap(), 1);
        let before = w.h.service.store().snapshot().unwrap();
        let r = w.call("operator", "paseo.swarm.mode.commit", &p);
        assert_eq!(r.err(), Some(refused("conflict", "open_deliveries")));
        assert_eq!(w.h.service.store().snapshot().unwrap(), before);
        hide(&w, "uncertain", "queued");
        // One that is there only after the first look is found in the transaction.
        let db = w.db();
        let appears = move || assert_eq!(db.execute(sql, []).unwrap(), 1);
        w.h.faults.hook(points::SWITCH, appears);
        let r = w.call("operator", "paseo.swarm.mode.commit", &p);
        assert_eq!(r.err(), Some(refused("conflict", "open_deliveries")));
        assert_eq!(w.h.service.store().snapshot().unwrap(), before);
        hide(&w, "uncertain", "queued");
        w.call("operator", "paseo.swarm.mode.commit", &p).unwrap();
    }

    /// The driver that held the lease may still say what became of the message, and nobody
    /// else (Lead #850). As after every advance of the driver epoch, `driver.reconcile`
    /// takes the evidence and `driver.report` does not (SPEC §14.2 "Old epochs").
    #[test]
    fn late_evidence_for_a_lease_of_before_the_switch_counts() {
        for (evidence, state) in [
            ("handed_off", "handed_off stranded"),
            ("not_attempted", "uncertain stranded"),
            ("unknown", "uncertain stranded"),
        ] {
            let mut w = World::native_with_messages();
            // The lease lapses with a pass, and the message for `lead` with its deadline, which
            // leaves this one as it is.
            w.h.tick().unwrap();
            let lead = "DELETE FROM deliveries WHERE recipient = 'lead'";
            assert_eq!(w.db().execute(lead, []).unwrap(), 1);
            w.take_over(&[], &[LEAD_BACK, ("bob", A, "agent-bob")])
                .unwrap();
            let (id, _) = w.uncertain("bob");
            let report = json!({"delivery_id": id, "lease_epoch": 1,
                "outcome": {"kind": "handed_off"}});
            assert_eq!(
                w.call("a", "driver.report", &report).err(),
                Some(refused("conflict", "epoch_advanced"))
            );
            let p = json!({"sessions": [], "deliveries": [{"delivery_id": id,
                "lease_epoch": 1, "evidence": evidence}]});
            let r = w.call("b", "driver.reconcile", &p);
            assert_eq!(w.uncertain("bob").1, "uncertain stranded", "{r:?}");
            w.call("a", "driver.reconcile", &p).unwrap();
            assert_eq!(w.uncertain("bob").1, state, "{evidence}");
        }
    }

    /// None of the three goes past a session row of the Swarm that cannot be read, or past
    /// an open one that names a member and no Swarm: it could stay open unseen. After the
    /// repair the same request works.
    #[test]
    fn a_change_of_authority_stops_at_a_session_it_cannot_read() {
        let damages = [
            ("binding", "x'00'"),
            ("driver", "'x'"),
            ("member", "''"),
            ("member", "'?'"),
            ("epoch", "0"),
            ("epoch", "-1"),
            ("ended_at", "5"),
            ("ended_at", "-1"),
            ("replaced_at", "5"),
            ("swarm_id", "'x'"),
        ];
        let configured = damages.map(|(column, value)| ("bob", column, value));
        // While `x` is generated, only the lineage says that it is a member.
        let all = configured.into_iter().chain([("x", "swarm_id", "'x'")]);
        for change in CHANGES {
            for (member, column, value) in all.clone() {
                let case = format!("{change:?} {member} {column} = {value}");
                let (mut w, p) = World::before(change);
                let row: i64 = w
                    .db()
                    .query_row(
                        "SELECT rowid FROM sessions WHERE member = ?1",
                        [member],
                        |r| r.get(0),
                    )
                    .unwrap();
                // The end of a session that is open is a row of the sessions that are over.
                let over = ["ended_at", "replaced_at"].contains(&column);
                let old = if over {
                    Vec::new()
                } else {
                    w.rows(&format!(
                        "SELECT quote({column}) FROM sessions WHERE rowid = {row}"
                    ))
                };
                let set = |w: &World, to: &str| {
                    let sql = format!("UPDATE sessions SET {column} = {to} WHERE rowid = {row}");
                    assert_eq!(w.loose().execute(&sql, []).unwrap(), 1, "{case}");
                };
                let id = format!("session_id = '{BOB}'");
                if over {
                    let end = if column == "ended_at" {
                        ended(&id, 5, "lost")
                    } else {
                        replaced(&id, 5)
                    };
                    w.change(&(end + &old_page(&id)), 0);
                    let sql = format!("UPDATE past_sessions SET {column} = {value} WHERE {id}");
                    assert_eq!(w.loose().execute(&sql, []).unwrap(), 1, "{case}");
                } else {
                    set(&w, value);
                }
                let before = w.h.service.store().snapshot().unwrap();
                let r = w.finish(change, &p);
                assert_eq!(r, Err("corrupt_store".to_owned()), "{case}");
                assert_eq!(w.h.service.store().snapshot().unwrap(), before, "{case}");
                if over {
                    let sql = format!("DELETE FROM past_sessions WHERE {id}");
                    assert_eq!(w.db().execute(&sql, []).unwrap(), 1, "{case}");
                } else {
                    set(&w, &old[0]);
                }
                // The kernel serves a Swarm again only after a start.
                let World { h, n } = w;
                let mut w = World {
                    h: h.restart().unwrap(),
                    n,
                };
                assert!(w.h.service.take_notes().is_empty(), "{case}");
                w.finish(change, &p)
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
                let open = w.rows("SELECT member FROM sessions");
                let bound: &[&str] = if change == Change::Kernel {
                    &["lead"]
                } else {
                    &[]
                };
                assert_eq!(open, bound, "{case}");
            }
        }
    }

    /// Whether anything of `bob`'s first session still works, with a message to him.
    fn bobs_first_session_is_over(w: &mut World, old: &Value, case: &str) {
        let p = json!({"swarm_id": SWARM, "from": old, "to": "lead", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": w.op()});
        assert!(w.call("a", "message.send", &p).is_err(), "{case}: it sends");
        let p = json!({"swarm_id": SWARM, "session": old});
        let r = w.call("a", "session.credential.issue", &p);
        assert!(r.is_err(), "{case}: it gets a credential");
        w.send("a", "lead", "bob").unwrap();
        assert_eq!(
            w.lease("a"),
            Vec::<Value>::new(),
            "{case}: it gets messages"
        );
    }

    /// `bob` was removed while the Swarm was `native`, and an older kernel left his session
    /// open, so neither the policy nor the lineage names him. His row names no Swarm either: only the switch can
    /// still end his session, and it stops (D7, #882). After the repair the same request ends
    /// it, and it stays over when the name comes back. `damaged: false` is the sound control.
    #[test]
    fn a_switch_stops_beside_the_hidden_session_of_a_member_that_was_removed() {
        for only_repaired in [true, false] {
            for damaged in [false, true] {
                for named_before_the_repair in [false, true] {
                    let case = format!("{only_repaired} {damaged} {named_before_the_repair}");
                    let mut w = if only_repaired {
                        World::native()
                    } else {
                        let mut w = World::new();
                        w.hand_back(Back::Online);
                        w.as_an_older_kernel_left_it();
                        w
                    };
                    let old = w.latest("bob");
                    assert_eq!(old["session_id"], BOB);
                    w.commit(&[], "bob", None).unwrap();
                    let his = format!("session_id = '{BOB}' AND end_reason = 'terminated'");
                    w.change(&reopened(&his), 1);
                    let mut p = w.before_take_over(&[], &[LEAD_BACK]);
                    let set = |w: &World, to: &str| {
                        let sql = "UPDATE sessions SET swarm_id = ?1 WHERE session_id = ?2";
                        assert_eq!(w.db().execute(sql, [to, BOB]).unwrap(), 1);
                    };
                    let bob = json!({"member_id": "bob", "role_id": "worker", "pool": "p"});
                    if damaged {
                        set(&w, "x");
                        let before = w.h.service.store().snapshot().unwrap();
                        let r = w.finish(Change::Kernel, &p);
                        assert_eq!(r.unwrap_err(), "corrupt_store", "{case}");
                        assert_eq!(w.h.service.store().snapshot().unwrap(), before, "{case}");
                        assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{case}");
                    }
                    if named_before_the_repair {
                        let abort = json!({"transition_id": p["transition_id"],
                            "operation_id": w.op(), "reason": "damage"});
                        w.done("operator", "paseo.swarm.mode.abort", &abort);
                        let r = w.commit(std::slice::from_ref(&bob), "", None);
                        // Not while a row that may be his names no Swarm (SPEC §15.11).
                        let expected = damaged.then(|| refused("corrupt_store", ""));
                        assert_eq!(r.err(), expected, "{case}");
                    }
                    if damaged {
                        set(&w, SWARM);
                        let World { h, n } = w;
                        w = World {
                            h: h.restart().unwrap(),
                            n,
                        };
                    }
                    if named_before_the_repair {
                        if damaged {
                            w.commit(std::slice::from_ref(&bob), "", None).unwrap();
                        }
                        p = w.before_take_over(&[], &[LEAD_BACK]);
                    }
                    w.finish(Change::Kernel, &p)
                        .unwrap_or_else(|e| panic!("{case}: {e}"));
                    let why = format!(
                        "SELECT end_reason FROM {EVERY_SESSION} WHERE session_id = '{BOB}'"
                    );
                    assert_eq!(w.rows(&why), ["authority_changed"], "{case}");
                    for who in ["a", "b"] {
                        w.attach(who);
                    }
                    if !named_before_the_repair {
                        w.commit(&[bob], "", Some(json!([]))).unwrap();
                    }
                    bobs_first_session_is_over(&mut w, &old, &case);
                }
            }
        }
    }

    /// The two directions beside an open row without a Swarm that names nobody of this one, or
    /// nobody readably (#886): the hand-backs go on, the switch does not. What a hand-back
    /// passed over ends at the next switch after the repair. A row that names a member of the
    /// policy stops both, also when another row says that it is over.
    #[test]
    fn a_row_without_a_swarm_that_names_no_member_stops_only_the_switch() {
        let damages = [
            "member = 'zed'",
            "member = '?'",
            "member = ''",
            "ended_at = -1",
        ];
        for change in CHANGES {
            for damage in damages {
                let case = format!("{change:?} {damage}");
                let (mut w, mut p) = World::before(change);
                let set = |w: &World, to: &str| {
                    let sql = format!("UPDATE sessions SET {to} WHERE session_id = '{BOB}'");
                    assert_eq!(w.loose().execute(&sql, []).unwrap(), 1, "{case}");
                };
                let over = format!(
                    "SELECT coalesce(end_reason, 'open') FROM {EVERY_SESSION}
                     WHERE session_id = '{BOB}' ORDER BY ended_at"
                );
                let id = format!("session_id = '{BOB}'");
                let twice = damage.starts_with("ended_at");
                if twice {
                    // The row is open and over at once, and its end cannot be read.
                    set(&w, "swarm_id = 'x'");
                    w.change(&(ended(&id, 5, "lost") + &old_page(&id)), 0);
                    let sql = format!("UPDATE past_sessions SET {damage} WHERE {id}");
                    assert_eq!(w.loose().execute(&sql, []).unwrap(), 1, "{case}");
                } else {
                    set(&w, &format!("swarm_id = 'x', {damage}"));
                }
                if change != Change::Kernel && twice {
                    // The row is open and names `bob`, whom the policy has.
                    let r = w.finish(change, &p);
                    assert_eq!(r, Err("corrupt_store".to_owned()), "{case}");
                    continue;
                }
                if change != Change::Kernel {
                    w.finish(change, &p)
                        .unwrap_or_else(|e| panic!("{case}: {e}"));
                    p = w.before_take_over(&[], &[LEAD_BACK]);
                }
                let before = w.h.service.store().snapshot().unwrap();
                let r = w.finish(Change::Kernel, &p);
                assert_eq!(r.unwrap_err(), "corrupt_store", "{case}");
                assert_eq!(w.h.service.store().snapshot().unwrap(), before, "{case}");
                let both: &[&str] = if twice { &["open", "lost"] } else { &["open"] };
                assert_eq!(w.rows(&over), both, "{case}");
                set(&w, &format!("swarm_id = '{SWARM}', member = 'bob'"));
                if twice {
                    let sql = format!("DELETE FROM past_sessions WHERE {id}");
                    assert_eq!(w.db().execute(&sql, []).unwrap(), 1, "{case}");
                }
                let World { h, n } = w;
                let mut w = World {
                    h: h.restart().unwrap(),
                    n,
                };
                w.finish(Change::Kernel, &p)
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
                assert_eq!(w.rows(&over), ["authority_changed"], "{case}");
            }
        }
    }

    /// The switch to `kernel` takes every launch of its Swarm with it, also one that names
    /// nobody or cannot be read, and none of another Swarm. A write that fails keeps them all.
    #[test]
    fn a_switch_takes_the_launches_of_its_swarm_and_no_other() {
        const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
        let (mut w, p) = World::before(Change::Kernel);
        let add = "INSERT INTO member_launch (swarm_id, member_id, generation, launch_digest,
            prompt_digest, binding_kind) VALUES (?1, ?2, 0, ?3, ?3, 'paseo')";
        for (swarm, member, digest) in [
            (SWARM, "bob", vec![7_u8; 32]),
            (SWARM, "?", vec![7; 32]),
            (SWARM, "lead", vec![1]),
            (OTHER, "bob", vec![7; 32]),
        ] {
            let row = rusqlite::params![swarm, member, digest];
            assert_eq!(w.db().execute(add, row).unwrap(), 1);
        }
        let left = "SELECT swarm_id || ' ' || member_id FROM member_launch ORDER BY 1";
        let all = w.rows(left);
        assert!(all.len() >= 4, "{all:?}");
        let writes = [
            points::SWITCH,
            points::SWITCH_AFTER_CAS,
            points::SWITCH_AFTER_ROWS,
            points::SWITCH_COMMIT,
        ];
        for point in writes {
            w.h.faults.arm(point, 1);
            w.finish(Change::Kernel, &p).unwrap_err();
            assert_eq!(w.rows(left), all, "{point}");
        }
        w.finish(Change::Kernel, &p).unwrap();
        assert_eq!(w.rows(left), [format!("{OTHER} bob")]);
    }

    /// A generation that ended before the last switch of its own Swarm says nothing about an
    /// open session: only a committed switch counts, and one without a readable time counts as
    /// the latest.
    #[test]
    fn what_is_left_over_goes_by_the_last_switch_of_the_swarm() {
        const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
        let mut w = World::new();
        let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "x",
            "operation_id": "end-x"});
        w.done("operator", "member.terminate", &p);
        let db = w.db();
        w.change(&reopened("member = 'x'"), 1);
        let ended: i64 = db
            .query_row(
                "SELECT terminated_at FROM lineage WHERE member_id = 'x'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        for (swarm, phase, after, left) in [
            (SWARM, "committed", Some(-1), true),
            (SWARM, "committed", Some(0), true),
            (SWARM, "committed", Some(1), false),
            (SWARM, "committed", None, false),
            (SWARM, "aborted", None, true),
            (SWARM, "draining_out", None, true),
            (OTHER, "committed", Some(1), true),
            (OTHER, "committed", None, true),
        ] {
            let at = after.map(|n: i64| ended.checked_add(n).unwrap());
            let add = "INSERT INTO paseo_swarm_transitions (transition_id, swarm_id, operation_id,
                from_authority, to_authority, phase, started_at, drain_deadline, committed_at,
                principal, begin_params, mode_revision, policy_revision, lineage_revision,
                placement_revision, closed_at)
                VALUES ('t', ?1, 'o', 'native', 'kernel', ?2, 1, 1, ?3, 'op', x'7b7d', 0, 0, 0, 0,
                iif(?2 = 'draining_out', NULL, 1))";
            db.execute(add, rusqlite::params![swarm, phase, at])
                .unwrap();
            let found = w.h.service.store().sessions_left_over(&w.h.swarm).unwrap();
            let found: Vec<&str> = found.iter().map(|s| s.member.as_str()).collect();
            let want: &[&str] = if left { &["x"] } else { &[] };
            assert_eq!(found, want, "{swarm} {phase} {after:?}");
            db.execute(
                "DELETE FROM paseo_swarm_transitions WHERE transition_id = 't'",
                [],
            )
            .unwrap();
        }
    }

    /// Without a readable time of the last switch the start ends no session, but nothing can use
    /// one either: the Swarm is not served. After the repair the next start ends it.
    #[test]
    fn a_session_left_over_has_no_power_beside_an_unreadable_switch() {
        let mut w = World::new();
        w.hand_back(Back::Online);
        w.take_over(&[], &[LEAD_BACK]).unwrap();
        w.spawn("a", "kid");
        w.bind("a", "kid", "agent-kid").unwrap();
        let kid = w.latest("kid");
        w.h.clock.advance(1_000);
        let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
            "operation_id": "end-kid"});
        w.done("operator", "member.terminate", &p);
        let id = kid["session_id"].as_str().unwrap();
        w.change(&reopened(&format!("session_id = '{id}'")), 1);
        let times = w.rows(
            "SELECT transition_id || ' ' || committed_at FROM paseo_swarm_transitions ORDER BY 1",
        );
        assert_eq!(times.len(), 2, "{times:?}");
        let db = w.db();
        db.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE paseo_swarm_transitions SET committed_at = NULL",
        )
        .unwrap();
        drop(db);

        let mut w = w.restarted();
        let swarm = SWARM.parse().unwrap();
        assert!(!w.h.service.is_served(&swarm));
        assert!(!w.ended(&kid));
        let calls = [
            (
                "message.send",
                json!({"swarm_id": SWARM, "from": kid, "to": "lead",
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "late"}),
            ),
            ("message.list", json!({"swarm_id": SWARM, "viewer": kid})),
            (
                "session.credential.issue",
                json!({"swarm_id": SWARM, "session": kid}),
            ),
        ];
        for (method, p) in &calls {
            let e = w.call("a", method, p).unwrap_err();
            assert_eq!(e.0, "corrupt_store", "{method}");
        }

        for t in &times {
            let (id, at) = t.split_once(' ').unwrap();
            let sql =
                "UPDATE paseo_swarm_transitions SET committed_at = ?2 WHERE transition_id = ?1";
            let at: i64 = at.parse().unwrap();
            w.db().execute(sql, rusqlite::params![id, at]).unwrap();
        }
        let w = w.restarted();
        assert!(w.h.service.is_served(&swarm));
        assert!(w.ended(&kid));
    }

    /// A launch that its index does not show is not left behind in silence: the switch is
    /// refused, and everything stays as it was.
    #[test]
    fn a_launch_that_the_index_does_not_show_stops_the_switch() {
        let (mut w, p) = World::before(Change::Kernel);
        let sql = "INSERT INTO member_launch (swarm_id, member_id, generation, launch_digest,
            prompt_digest, binding_kind) VALUES (?1, 'bob', 0, zeroblob(32), zeroblob(32), 'paseo')";
        let db = w.db();
        assert_eq!(db.execute(sql, [SWARM]).unwrap(), 1);
        let (index, row) = ("sqlite_autoindex_member_launch_1", db.last_insert_rowid());
        drop(db);
        lose(|| w.db(), index, "member_launch", row);
        let left = "SELECT authority || member_id FROM member_launch NOT INDEXED
            JOIN swarm_authority USING (swarm_id)";
        let before = w.rows(left);
        assert!(before.contains(&"nativebob".to_owned()), "{before:?}");
        assert_eq!(w.finish(Change::Kernel, &p).unwrap_err(), "corrupt_store");
        assert_eq!(w.rows(left), before);
    }

    /// A session that is over cannot act again: its row stops no switch, whatever it names.
    #[test]
    fn a_row_without_a_swarm_that_is_over_stops_no_switch() {
        let id = format!("session_id = '{BOB}'");
        for over in [ended(&id, 5, "archived"), replaced(&id, 5)] {
            let (mut w, p) = World::before(Change::Kernel);
            w.change(&over, -1);
            let sql = format!("UPDATE past_sessions SET swarm_id = 'x', member = '?' WHERE {id}");
            assert_eq!(w.db().execute(&sql, []).unwrap(), 1, "{over}");
            w.finish(Change::Kernel, &p)
                .unwrap_or_else(|e| panic!("{over}: {e}"));
        }
    }

    /// Sessions that are open though the Swarm was handed back: a start settles nothing, and
    /// the switch ends what is left.
    #[test]
    fn a_start_leaves_open_sessions_and_the_switch_ends_them() {
        let mut w = World::new();
        w.hand_back(Back::Online);
        w.as_an_older_kernel_left_it();
        let all = format!(
            "SELECT session_id || swarm_id || member || epoch || driver || hex(binding) ||
                 quote(ended_at) || quote(end_reason) || quote(replaced_at) FROM {EVERY_SESSION}
             ORDER BY ended_at, replaced_at, row"
        );
        let before = w.rows(&all);
        assert_eq!(before.len(), 3);
        let World { h, n } = w;
        let mut w = World {
            h: h.restart().unwrap(),
            n,
        };
        assert!(w.h.service.take_notes().is_empty());
        assert_eq!(w.rows(&all), before);
        w.take_over(&[], &[LEAD_BACK]).unwrap();
        let open = w.rows("SELECT member || epoch FROM sessions");
        assert_eq!(open, ["lead2"]);
    }

    /// GATE-DAMAGE G: a damaged `mode_revision` makes a Swarm that was handed back look never
    /// switched. An operator without a passphrase would then need no approval.
    #[test]
    fn a_switched_swarm_never_passes_the_gate_as_never_switched() {
        let commit = |w: &mut World| {
            let (policy, revision) = w.policy();
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": w.op()});
            w.call("operator", "policy.commit", &p)
        };
        let refused = |code: &str, reason: &str| Err((code.to_owned(), reason.to_owned()));
        let no_passphrase = "DELETE FROM operator_passphrase;
            UPDATE principals SET has_passphrase = 0";
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            w.db().execute_batch(no_passphrase).unwrap();
            let asked = commit(&mut w).map(drop);
            assert_eq!(asked, refused("forbidden", "approval_required"), "{how:?}");
            let sql = "UPDATE paseo_swarms SET mode_revision = 0";
            assert_eq!(w.db().execute(sql, []).unwrap(), 1);
            let before = w.rows("SELECT CAST(max(revision) AS TEXT) FROM policies");
            // Before anything marks the Swarm. A read that needs no approval goes on.
            w.policy();
            let got = commit(&mut w).map(drop);
            assert_eq!(got, refused("corrupt_store", ""), "{how:?}");
            let after = w.rows("SELECT CAST(max(revision) AS TEXT) FROM policies");
            assert_eq!(before, after, "{how:?}");
            assert!(!w.h.service.is_served(&SWARM.parse().unwrap()), "{how:?}");
        }
        // One that was never switched needs no approval, as before.
        let mut w = World::never();
        w.db().execute_batch(no_passphrase).unwrap();
        commit(&mut w).unwrap();
    }

    /// The same Swarm without its row of the extension: whoever reads its authority learns
    /// that it is damaged, never what holds for one that was never switched.
    #[test]
    fn a_handed_back_swarm_without_its_row_is_damaged_for_every_request() {
        let one = json!({"swarm_id": SWARM});
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        let send = json!({"swarm_id": SWARM, "to": "bob", "thread_id": "t", "summary": "s",
            "from": {"session_id": LEAD, "epoch": 1}, "body": "b",
            "idempotency_key": "k"});
        for how in BACK {
            for (who, method, params) in [
                ("operator", "swarm.status", Some(&one)),
                ("operator", "paseo.swarm.mode.get", Some(&one)),
                ("operator", "policy.commit", None),
                ("a", "driver.attach", Some(&attach)),
                ("a", "driver.intents", Some(&one)),
                ("a", "message.send", Some(&send)),
            ] {
                let mut w = World::new();
                w.hand_back(how);
                let (policy, revision) = w.policy();
                let commit = json!({"swarm_id": SWARM, "expected_revision": revision,
                    "digest": digest("dd"), "policy": policy, "operation_id": "commit"});
                let params = params.unwrap_or(&commit);
                let gone = "DELETE FROM paseo_swarms";
                assert_eq!(w.db().execute(gone, []).unwrap(), 1);
                // The first request marks the Swarm, the second one meets the mark.
                for n in 0..2 {
                    let got = w.call(who, method, params).map(drop);
                    let want = Err(("corrupt_store".to_owned(), String::new()));
                    assert_eq!(got, want, "{how:?} {method} {n}");
                    let swarm = SWARM.parse().unwrap();
                    assert!(!w.h.service.is_served(&swarm), "{how:?} {method}");
                }
            }
        }
    }

    /// Handed back, taken over again, and handed back in the way of `how`: revision 4.
    fn handed_back_twice(how: Back) -> World {
        let mut w = World::new();
        w.hand_back(Back::Online);
        w.take_over(&[], &[LEAD_BACK]).unwrap();
        w.hand_back(how);
        w
    }

    /// Takes the text of the newest hand-back record away. Returns its ID.
    fn lose_the_last_record(w: &World) -> String {
        let last = "SELECT handback_id FROM paseo_handbacks ORDER BY created_at DESC, rowid DESC
                    LIMIT 1";
        let id = w.rows(last).remove(0);
        let sql = "UPDATE paseo_handback_items SET canonical = CAST('?' AS BLOB)
                   WHERE handback_id = ?1 AND part = 'header'";
        assert_eq!(w.loose().execute(sql, [&id]).unwrap(), 1);
        id
    }

    /// `mode.get` names the record of the last switch, and never an earlier one in its place.
    #[test]
    fn an_earlier_hand_back_does_not_stand_in_for_the_last() {
        let one = json!({"swarm_id": SWARM});
        for how in BACK {
            let mut w = handed_back_twice(how);
            let before = w.done("operator", "paseo.swarm.mode.get", &one);
            assert_eq!(before["handback_damaged"], Value::Null, "{how:?} {before}");
            let id = lose_the_last_record(&w);
            assert_eq!(before["last_handback"]["handback_id"], json!(id), "{how:?}");
            let after = w.done("operator", "paseo.swarm.mode.get", &one);
            assert_eq!(after["handback_damaged"], json!(true), "{how:?} {after}");
            assert_eq!(after.get("last_handback"), None, "{how:?} {after}");
        }
    }

    /// The lost record of an offline downgrade explains a revision that is higher than the last
    /// one known. It never explains one that went back.
    #[test]
    fn a_lost_record_explains_no_revision_that_went_back() {
        for (revision, served) in [(4, true), (3, false), (2, false), (1, false)] {
            let w = handed_back_twice(Back::Offline);
            lose_the_last_record(&w);
            let sql = "UPDATE paseo_swarms SET mode_revision = ?1";
            assert_eq!(w.loose().execute(sql, [revision]).unwrap(), 1);
            let w = w.restarted();
            let swarm = SWARM.parse().unwrap();
            assert_eq!(w.h.service.is_served(&swarm), served, "{revision}");
        }
    }

    /// The authority of before the last hand-back is put back from a copy of the ledger, as a
    /// repair may do. The number beside the record says that a later one happened, also when the
    /// record of an offline hand-back is damaged or lost: no kernel serves a Swarm that the
    /// native host has. The number that cannot be read, or is lost, proves nothing.
    #[test]
    fn a_copy_from_before_the_hand_back_is_no_authority() {
        const LAST: &str = "(SELECT handback_id FROM paseo_handbacks ORDER BY rowid DESC LIMIT 1)";
        let header = |canonical: &str| {
            format!(
                "UPDATE paseo_handback_items SET canonical = {canonical}
                 WHERE part = 'header' AND handback_id = {LAST};"
            )
        };
        let record = format!(
            "DELETE FROM paseo_handback_items WHERE handback_id = {LAST};
             DELETE FROM paseo_handbacks WHERE handback_id = {LAST};"
        );
        let damages = [
            String::new(),
            header("CAST('?' AS BLOB)"),
            header("CAST('{}' AS BLOB)"),
            format!("DELETE FROM paseo_handback_items WHERE handback_id = {LAST};"),
            format!("UPDATE paseo_handbacks SET digest = 'x' WHERE handback_id = {LAST};"),
            format!("UPDATE paseo_handbacks SET transition_id = 'x' WHERE handback_id = {LAST};"),
            record.clone(),
            // Of the number, what it is about is enough.
            format!("{record} UPDATE paseo_handed_back SET node = 'x', handback_id = 'x';"),
            format!("{record} UPDATE paseo_handed_back SET last_origin_seq = -1;"),
        ];
        for how in BACK {
            for damage in &damages {
                for raised in [false, true] {
                    let mut w = World::new();
                    w.hand_back(Back::Online);
                    w.take_over(&[], &[LEAD_BACK]).unwrap();
                    let sql = "SELECT authority || mode_revision FROM swarm_authority
                                   NATURAL JOIN paseo_swarms";
                    assert_eq!(w.rows(sql), ["kernel3"]);
                    // The copy lives as long as this connection.
                    let db = w.loose();
                    let copy = "CREATE TEMP TABLE copy AS SELECT * FROM swarm_authority;
                                CREATE TEMP TABLE copy_paseo AS SELECT * FROM paseo_swarms;";
                    db.execute_batch(copy).unwrap();
                    w.hand_back(how);
                    assert_eq!(w.rows(sql), ["native4"]);
                    db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                    db.execute_batch(damage).unwrap();
                    // SPEC §15.11 asks for a `driver_epoch` that is high enough.
                    let epoch = "UPDATE copy SET driver_epoch =
                                     (SELECT driver_epoch FROM swarm_authority)";
                    if raised {
                        db.execute_batch(epoch).unwrap();
                    }
                    db.execute_batch(
                        "DELETE FROM paseo_swarms; DELETE FROM swarm_authority;
                         INSERT INTO swarm_authority SELECT * FROM copy;
                         INSERT INTO paseo_swarms SELECT * FROM copy_paseo;",
                    )
                    .unwrap();
                    drop(db);
                    assert_eq!(w.rows(sql), ["kernel3"]);
                    let mut w = w.restarted();
                    let at = format!("{how:?} {raised} {damage}");
                    assert!(!w.h.service.is_served(&SWARM.parse().unwrap()), "{at}");
                    let one = json!({"swarm_id": SWARM});
                    let mode = w.call("operator", "paseo.swarm.mode.get", &one);
                    assert_eq!(mode.unwrap_err().0, "corrupt_store", "{at}");
                    let p = json!({"swarm_id": SWARM, "worker_generation": 99,
                        "binding_kinds": ["paseo"], "operation_id": "op-late"});
                    let attach = w.call("a", "driver.attach", &p);
                    assert_eq!(attach.unwrap_err().0, "corrupt_store", "{at}");
                }
            }
        }
    }

    /// The number beside the record only refuses. Every state that a change of authority leaves
    /// is served with it, and one that nothing else explains is not served because of it.
    #[test]
    fn the_number_beside_the_record_makes_no_authority_right() {
        let swarm = SWARM.parse().unwrap();
        let served = |w: World| w.restarted().h.service.is_served(&swarm);
        for how in BACK {
            let mut w = World::new();
            for round in 0..2 {
                w.hand_back(how);
                w = w.restarted();
                assert!(w.h.service.is_served(&swarm), "{how:?} {round} native");
                w.take_over(&[], &[LEAD_BACK]).unwrap();
                w = w.restarted();
                assert!(w.h.service.is_served(&swarm), "{how:?} {round} kernel");
            }
            // One that is damaged and says nothing later marks nothing. Nor does a lost one.
            for sql in [
                "UPDATE paseo_handed_back SET mode_revision = -1",
                "UPDATE paseo_handed_back SET handback_id = 'x', node = 'x'",
                "DELETE FROM paseo_handed_back",
            ] {
                let w = handed_back_twice(how);
                assert_eq!(w.loose().execute(sql, []).unwrap(), 1);
                assert!(served(w), "{how:?} {sql}");
            }
        }
        // `native` with the revision of the number: the lost row of an offline record explained
        // nothing before, and the number does not explain it either.
        let w = handed_back_twice(Back::Offline);
        let db = w.loose();
        db.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DELETE FROM paseo_handback_items WHERE handback_id =
                 (SELECT handback_id FROM paseo_handed_back);
             DELETE FROM paseo_handbacks WHERE handback_id =
                 (SELECT handback_id FROM paseo_handed_back);",
        )
        .unwrap();
        drop(db);
        assert!(!served(w));
    }

    /// Somebody puts the rows of the authority back from a copy that is older than the last
    /// hand-back, as SPEC §15.11 lets them do when the row is lost. Whatever else is damaged
    /// of the record: the native host has the Swarm, so the kernel never serves it as its own.
    #[test]
    fn an_older_authority_never_gives_a_handed_back_swarm_to_the_kernel() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let one = json!({"swarm_id": SWARM});
        let last = "(SELECT handback_id FROM paseo_handbacks ORDER BY rowid DESC LIMIT 1)";
        let item = "UPDATE paseo_handback_items SET canonical = CAST('?' AS BLOB)";
        let damages = [
            ("nothing", String::new()),
            (
                "the header",
                format!("{item} WHERE part = 'header' AND handback_id = {last}"),
            ),
            (
                "the policy",
                format!("{item} WHERE part = 'policy' AND handback_id = {last}"),
            ),
            (
                "the header is gone",
                format!(
                    "DELETE FROM paseo_handback_items WHERE part = 'header' AND handback_id = {last}"
                ),
            ),
            (
                "the digest",
                format!("UPDATE paseo_handbacks SET digest = 'x' WHERE handback_id = {last}"),
            ),
            (
                "the switch",
                format!(
                    "UPDATE paseo_handbacks SET transition_id = 'x' WHERE handback_id = {last}"
                ),
            ),
            (
                "the whole record",
                format!(
                    "DELETE FROM paseo_handback_items WHERE handback_id = {last};
                     DELETE FROM paseo_handbacks WHERE handback_id = {last}"
                ),
            ),
        ];
        let tables = ["swarm_authority", "paseo_swarms"];
        let attach = json!({"swarm_id": SWARM, "worker_generation": 99,
            "binding_kinds": ["paseo"], "operation_id": "op-older-attach"});
        let mut cases = Vec::new();
        for how in BACK {
            for periods in [1, 2] {
                for damage in &damages {
                    for (older, raised) in [
                        (&tables[..], false),
                        (&tables[..], true),
                        (&tables[..1], false),
                        (&tables[1..], false),
                    ] {
                        cases.push((how, periods, damage, older, raised));
                    }
                }
            }
        }
        let next = AtomicUsize::new(0);
        let wrong = std::sync::Mutex::new(Vec::new());
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
        let try_one = |how: Back, periods: u8, sql: &str, older: &[&str], raised: bool| {
            let mut w = World::new();
            if periods == 2 {
                w.hand_back(Back::Online);
                w.take_over(&[], &[LEAD_BACK]).unwrap();
            }
            // The copy lives in this connection, and the kernel goes on.
            let db = w.loose();
            for table in tables {
                let copy = format!("CREATE TEMP TABLE old_{table} AS SELECT * FROM main.{table}");
                db.execute_batch(&copy).unwrap();
            }
            w.hand_back(how);
            let epoch = "SELECT driver_epoch FROM swarm_authority";
            let epoch: i64 = db.query_row(epoch, [], |r| r.get(0)).unwrap();
            db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            db.execute_batch(sql).unwrap();
            for table in older {
                db.execute_batch(&format!(
                    "DELETE FROM main.{table};
                     INSERT INTO main.{table} SELECT * FROM temp.old_{table}"
                ))
                .unwrap();
            }
            if raised {
                let sql = "UPDATE swarm_authority SET driver_epoch = ?1";
                db.execute(sql, [epoch]).unwrap();
            }
            drop(db);
            let World { h, n } = w;
            // A ledger that does not start serves nobody.
            let mut w = World {
                h: h.restart().ok()?,
                n,
            };
            let mode = w.call("operator", "paseo.swarm.mode.get", &one);
            let authority = mode.map_or_else(|e| json!(e.0), |m| m["record"]["authority"].clone());
            let attached = w.call("a", "driver.attach", &attach).is_ok();
            (authority == json!("kernel") || attached)
                .then(|| format!("authority {authority}, attached: {attached}"))
        };
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    while let Some((how, periods, (damage, sql), older, raised)) =
                        cases.get(next.fetch_add(1, Ordering::Relaxed))
                    {
                        if let Some(said) = try_one(*how, *periods, sql, older, *raised) {
                            wrong.lock().unwrap().push(format!(
                                "{how:?}, period {periods}, damaged: {damage}, older: {older:?}, \
                                 driver_epoch raised: {raised}: {said}"
                            ));
                        }
                    }
                });
            }
        });
        let mut wrong = wrong.into_inner().unwrap();
        wrong.sort();
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    /// The other side of the test above: a kernel that starts again after an honest hand-back
    /// or an honest second switch says and does what it did before, also when the numbers of
    /// the last hand-back are damaged or gone.
    #[test]
    fn an_honest_history_is_served_after_a_start() {
        let one = json!({"swarm_id": SWARM});
        let attach = json!({"swarm_id": SWARM, "worker_generation": 99,
            "binding_kinds": ["paseo"], "operation_id": "op-honest-attach"});
        for how in BACK {
            for numbers in [
                "",
                "UPDATE paseo_handed_back SET node = 'x'",
                "UPDATE paseo_handed_back SET handback_id = 'x'",
                "DELETE FROM paseo_handed_back",
            ] {
                for back_again in [false, true] {
                    let case = format!("{how:?}, {numbers:?}, back again: {back_again}");
                    let mut w = World::new();
                    w.hand_back(how);
                    if back_again {
                        w.take_over(&[], &[LEAD_BACK]).unwrap();
                    }
                    w.loose().execute_batch(numbers).unwrap();
                    let mut w = w.restarted();
                    assert!(
                        w.h.service.is_served(&SWARM.parse().unwrap()),
                        "{case}: {:?}",
                        w.h.service.take_notes()
                    );
                    let mode = w.done("operator", "paseo.swarm.mode.get", &one);
                    let expected = if back_again { "kernel" } else { "native" };
                    assert_eq!(mode["record"]["authority"], json!(expected), "{case}");
                    let attached = w.call("a", "driver.attach", &attach);
                    assert_eq!(attached.is_ok(), back_again, "{case}: {attached:?}");
                }
            }
        }
    }

    /// One damaged value anywhere in the ledger, beside a record that is there or lost, met by a
    /// kernel that runs and by the next start. `mode.get` may refuse, but it never gives another
    /// record or another number than the last hand-back had, and never says both that the record
    /// is there and that it is lost. A lost record is never passed over in silence.
    /// Every case of the two tables that the number rests on, and a part of the others:
    /// `VERIFIER_PART=n/of` takes another part, and `0/1` all of them.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn no_damaged_value_gives_another_record_or_number() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const VALUES: [&str; 7] = ["'x'", "NULL", "-1", "7", "x'00'", "$C + 1", "$C - 1"];
        let one = json!({"swarm_id": SWARM});
        let mut cases = Vec::new();
        for how in BACK {
            let w = handed_back_twice(how);
            let tables = "SELECT name FROM sqlite_schema WHERE type = 'table'
                          AND name NOT LIKE 'sqlite_%' ORDER BY name";
            for table in w.rows(tables) {
                let columns = format!("SELECT name FROM pragma_table_info('{table}')");
                for column in w.rows(&columns) {
                    for value in VALUES {
                        let value = value.replace("$C", &column);
                        for last in ["min", "max"] {
                            let sql = format!(
                                "UPDATE {table} SET {column} = {value}
                                 WHERE rowid = (SELECT {last}(rowid) FROM {table})"
                            );
                            cases.extend([(how, false, sql.clone()), (how, true, sql)]);
                        }
                    }
                }
            }
        }
        let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/25".into());
        let (first, of) = part.split_once('/').unwrap();
        let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
        let always = |sql: &str| {
            sql.starts_with("UPDATE seqs ") || sql.starts_with("UPDATE paseo_handed_back ")
        };
        let (mut cases, others): (Vec<_>, Vec<_>) =
            cases.into_iter().partition(|(_, _, sql)| always(sql));
        assert!(cases.len() >= 400, "{}", cases.len());
        cases.extend(others.into_iter().skip(first).step_by(of));
        // What the last hand-back of `w` really left.
        let truth = |w: &mut World| {
            let mode = w.done("operator", "paseo.swarm.mode.get", &one);
            let id = mode["last_handback"]["handback_id"].clone();
            let sql = "SELECT CAST(json_extract(CAST(canonical AS TEXT), '$.last_origin_seq') AS
                           TEXT) FROM paseo_handback_items
                       WHERE part = 'header' AND handback_id = '$ID'";
            let last = w.rows(&sql.replace("$ID", id.as_str().unwrap())).remove(0);
            let last: u64 = last.parse().unwrap();
            assert!(last > 0);
            (id, json!(last))
        };
        let [changed, refused, numbers, stopped] = [const { AtomicUsize::new(0) }; 4];
        let next = AtomicUsize::new(0);
        let wrong = std::sync::Mutex::new(Vec::new());
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
        let count = |of: &AtomicUsize| of.fetch_add(1, Ordering::Relaxed);
        let look = |w: &mut World, (id, last): &(Value, Value), lost: bool, what: &str| {
            let Ok(mode) = w.call("operator", "paseo.swarm.mode.get", &one) else {
                count(&refused);
                return;
            };
            let said = mode["handback_damaged"] == json!(true);
            let record = mode.get("last_handback").map(|r| &r["handback_id"]);
            let number = mode.get("last_origin_seq");
            let native = mode["record"]["authority"] == json!("native");
            let right = said != record.is_some()
                && record.is_none_or(|r| r == id && !lost)
                && number.is_none_or(|n| n == last && said)
                && native;
            if number.is_some() {
                count(&numbers);
            }
            if !right {
                wrong
                    .lock()
                    .unwrap()
                    .push(format!("lost {lost}, {what}: {mode}"));
            }
        };
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    while let Some((how, lost, sql)) = cases.get(count(&next)) {
                        let mut w = handed_back_twice(*how);
                        let own = truth(&mut w);
                        if *lost {
                            lose_the_last_record(&w);
                        }
                        let db = w.loose();
                        db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                        if !db.execute(sql, []).is_ok_and(|n| n > 0) {
                            continue;
                        }
                        drop(db);
                        count(&changed);
                        look(&mut w, &own, *lost, &format!("{how:?}, running, {sql}"));
                        let World { h, n } = w;
                        match h.restart() {
                            Ok(h) => {
                                let what = format!("{how:?}, started, {sql}");
                                look(&mut World { h, n }, &own, *lost, &what);
                            }
                            Err(_) => {
                                count(&stopped);
                            }
                        }
                    }
                });
            }
        });
        let wrong = wrong.into_inner().unwrap();
        let counts = [&changed, &refused, &numbers, &stopped].map(|n| n.load(Ordering::Relaxed));
        println!("changed, refused, with a number, not started: {counts:?}");
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
        assert!(counts.iter().all(|n| *n > 0), "{counts:?}");
    }

    const PARTS: [&str; 5] = ["header", "policy", "lineage", "intents", "deliveries"];

    /// The ID and the digest of the newest hand-back record, as the answer to it named them.
    fn last_record(w: &mut World) -> (String, String) {
        let one = json!({"swarm_id": SWARM});
        let mode = w.done("operator", "paseo.swarm.mode.get", &one);
        let text = |field: &str| mode["last_handback"][field].as_str().unwrap().to_owned();
        (text("handback_id"), text("handback_digest"))
    }

    /// Every request for record `id`: each part, and a consumption with the digest that the
    /// hand-back gave and with another one.
    fn of_record(id: &str, digest: &str) -> Vec<(&'static str, Value)> {
        let mut all: Vec<_> = PARTS
            .iter()
            .map(|part| {
                let p = json!({"swarm_id": SWARM, "handback_id": id, "part": part});
                ("paseo.swarm.handback.get", p)
            })
            .collect();
        for digest in [format!("sha256:{}", "7".repeat(64)), digest.to_owned()] {
            let p = json!({"swarm_id": SWARM, "handback_id": id, "handback_digest": digest,
                "consumer_operation_id": "consumer"});
            all.push(("paseo.swarm.handback.consume", p));
        }
        all
    }

    /// The lines of the log that keep a record back.
    fn kept_back(w: &mut World) -> usize {
        let lines = w.h.take_notes();
        let of = lines
            .iter()
            .filter(|l| l.contains("that record is not shown"));
        of.count()
    }

    /// Damage that comes while the kernel runs. The first call that meets it keeps the record
    /// back, and from then on the kernel says of the record what it says after a restart. A call
    /// that does not meet it changes nothing.
    #[test]
    fn a_running_kernel_keeps_a_damaged_record_back_as_a_start_does() {
        let item = |part: &str, to: &str| {
            format!(
                "UPDATE paseo_handback_items SET canonical = CAST({to} AS BLOB)
                     WHERE part = '{part}' AND seq = 0"
            )
        };
        let row = |set: &str| format!("UPDATE paseo_handbacks SET {set}");
        let name = "replace(CAST(canonical AS TEXT), '\"lead\"', '\"leaf\"')";
        let no_policy = "DELETE FROM paseo_handback_items WHERE part = 'policy'";
        let used =
            "state = 'consumed', consumed_at = 1, consumer = 'p', consumer_operation_id = ''";
        // What was changed, whether its digest was made anew, and which calls meet it: 0 to 4
        // are the parts, and 5 and 6 a consumption with a wrong digest and with the right one.
        let zero = row("digest = 'sha256:' || lower(hex(zeroblob(32)))");
        let more = row("deliveries_count = deliveries_count + 1");
        let cases: [(String, bool, &[usize]); 9] = [
            (zero, false, &[5, 6]),
            (item("deliveries", name), false, &[5, 6]),
            (item("policy", "'?'"), false, &[1, 5, 6]),
            (item("deliveries", "'?'"), false, &[4, 5, 6]),
            (item("deliveries", "'{}'"), true, &[4, 5, 6]),
            (no_policy.to_owned(), false, &[1, 5, 6]),
            (more, false, &[4, 5, 6]),
            (row("transition_id = NULL"), false, &[0, 1, 2, 3, 4, 5, 6]),
            (row(used), false, &[0, 5]),
        ];
        let one = json!({"swarm_id": SWARM});
        for (sql, anew, meet) in &cases {
            let mut met = Vec::new();
            for n in 0..7 {
                let mut w = World::new();
                w.hand_back(Back::Online);
                let (id, digest) = last_record(&mut w);
                let all = of_record(&id, &digest);
                assert_eq!(w.loose().execute(sql, []).unwrap(), 1, "{sql}");
                if *anew {
                    digest_anew(&w, &id);
                }
                let at = format!("{sql}: call {n}");
                w.h.take_notes();
                let before = w.done("operator", "paseo.swarm.mode.get", &one);
                let (method, p) = &all[n];
                let first = w.call("operator", method, p);
                if first.as_ref().err().is_none_or(|e| e.0 != "corrupt_store") {
                    let after = w.done("operator", "paseo.swarm.mode.get", &one);
                    // The stored digest may be the changed one.
                    assert_eq!(after, before, "{at}");
                    assert_eq!(kept_back(&mut w), 0, "{at}");
                    continue;
                }
                met.push(n);
                let ask = |w: &mut World| -> Vec<Result<Value, Refused>> {
                    let mut said = vec![w.call("operator", "paseo.swarm.mode.get", &one)];
                    said.extend(all.iter().map(|(method, p)| w.call("operator", method, p)));
                    said
                };
                let now = ask(&mut w);
                let mode = now[0].as_ref().unwrap();
                assert_eq!(mode["handback_damaged"], true, "{at}");
                assert_eq!(mode.get("last_handback"), None, "{at}");
                assert!(mode["last_origin_seq"].is_u64(), "{at}: {mode}");
                assert!(now[1..].iter().all(|r| r == &first), "{at}: {now:?}");
                assert_eq!(kept_back(&mut w), 1, "{at}");
                let swarm = SWARM.parse().unwrap();
                assert!(w.h.service.is_served(&swarm), "{at}");
                let mut w = w.restarted();
                assert_eq!(ask(&mut w), now, "{at}");
                assert!(w.h.service.is_served(&swarm), "{at}");
            }
            assert_eq!(met, *meet, "{sql}");
        }
    }

    /// A request for a sound record that meets damage of its Swarm keeps no record back, and
    /// the log names the Swarm only. After the repair the record is there as before.
    #[test]
    fn damage_outside_a_record_keeps_no_record_back() {
        let one = json!({"swarm_id": SWARM});
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            let (id, digest) = last_record(&mut w);
            let before = w.done("operator", "paseo.swarm.mode.get", &one);
            let was = w.rows("SELECT team_id FROM swarms").remove(0);
            let set = |w: &World, team: &str| {
                let sql = "UPDATE swarms SET team_id = ?1";
                assert_eq!(w.loose().execute(sql, [team]).unwrap(), 1);
            };
            set(&w, "");
            w.h.take_notes();
            for (method, p) in of_record(&id, &digest) {
                let e = w.call("operator", method, &p).unwrap_err();
                assert_eq!(e.0, "corrupt_store", "{how:?}: {method} {p}");
            }
            let log = w.h.take_notes();
            let of_swarm = |l: &String| l.contains("this swarm is not served until");
            assert!(
                log.len() == 1 && log.iter().all(of_swarm),
                "{how:?}: {log:?}"
            );
            set(&w, &was);
            let mut w = w.restarted();
            // The test set-up adds a transition of its own to a Swarm without one.
            let mut after = w.done("operator", "paseo.swarm.mode.get", &one);
            if before.get("last_transition").is_none() {
                after.as_object_mut().unwrap().remove("last_transition");
            }
            assert_eq!(after, before, "{how:?}");
            let (method, p) = &of_record(&id, &digest)[0];
            w.done("operator", method, p);
        }
    }

    /// As above, but the damage is that of the operator who consumes the record. The Swarm and
    /// its record are served as before, and the consumption works when the operator is repaired.
    #[test]
    fn damage_of_an_operator_keeps_no_record_back() {
        let one = json!({"swarm_id": SWARM});
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            let (id, digest) = last_record(&mut w);
            let before = w.done("operator", "paseo.swarm.mode.get", &one);
            let operator = format!("principal_id = '{OP}'");
            let sql = format!("SELECT CAST(epoch AS TEXT) FROM principals WHERE {operator}");
            let was = w.rows(&sql).remove(0);
            let set = |w: &World, epoch: &str| {
                let sql = format!("UPDATE principals SET epoch = {epoch} WHERE {operator}");
                assert_eq!(w.loose().execute(&sql, []).unwrap(), 1);
            };
            set(&w, "-1");
            w.h.take_notes();
            let all = of_record(&id, &digest);
            let (method, consume) = all.last().unwrap();
            for _ in 0..2 {
                let e = w.call("operator", method, consume).unwrap_err();
                assert_eq!(e.0, "corrupt_store", "{how:?}");
            }
            assert_eq!(kept_back(&mut w), 0, "{how:?}");
            for (method, p) in &all[..PARTS.len()] {
                w.done("operator", method, p);
            }
            let after = w.done("operator", "paseo.swarm.mode.get", &one);
            assert_eq!(after, before, "{how:?}");
            set(&w, &was);
            w.done("operator", method, consume);
        }
    }

    /// Damages one stored value after another while the kernel runs, and asks for the record in
    /// each way. What the kernel says of the record then is what it says after a restart: no
    /// sound record is kept back, and no record that a call met damage in is called sound.
    ///
    /// Every case of the tables of the record, and a part of the others: `VERIFIER_PART=n/of`
    /// takes another part, and `0/1` all of them.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_running_kernel_says_of_a_record_what_a_start_says() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const VALUES: [&str; 8] = [
            "'x'",
            "NULL",
            "-1",
            "7",
            "x'00'",
            "$C + 1",
            "$C - 1",
            "CAST(replace(CAST($C AS TEXT), '1', '2') AS BLOB)",
        ];
        let one = json!({"swarm_id": SWARM});
        let mut cases = Vec::new();
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            let tables = "SELECT name FROM sqlite_schema WHERE type = 'table'
                          AND name NOT LIKE 'sqlite_%' ORDER BY name";
            for table in w.rows(tables) {
                let columns = format!("SELECT name FROM pragma_table_info('{table}')");
                for column in w.rows(&columns) {
                    for value in VALUES {
                        let value = value.replace("$C", &column);
                        for row in ["min", "max"] {
                            cases.push((
                                how,
                                format!(
                                    "UPDATE {table} SET {column} = {value}
                                     WHERE rowid = (SELECT {row}(rowid) FROM {table})"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/25".into());
        let (first, of) = part.split_once('/').unwrap();
        let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
        let (mut cases, others): (Vec<_>, Vec<_>) = cases
            .into_iter()
            .partition(|(_, sql)| sql.starts_with("UPDATE paseo_hand"));
        assert!(cases.len() >= 200, "{}", cases.len());
        cases.extend(others.into_iter().skip(first).step_by(of));
        let [changed, kept, sound, refused, stopped] = [const { AtomicUsize::new(0) }; 5];
        let next = AtomicUsize::new(0);
        let wrong = std::sync::Mutex::new(Vec::new());
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
        let count = |of: &AtomicUsize| of.fetch_add(1, Ordering::Relaxed);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    while let Some((how, sql)) = cases.get(count(&next)) {
                        let mut w = World::new();
                        w.hand_back(*how);
                        let (id, digest) = last_record(&mut w);
                        let db = w.loose();
                        db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                        if !db.execute(sql, []).is_ok_and(|n| n > 0) {
                            continue;
                        }
                        drop(db);
                        count(&changed);
                        // The last one consumes a record that is sound.
                        let met = of_record(&id, &digest)
                            .iter()
                            .map(|(method, p)| w.call("operator", method, p))
                            .filter(|r| r.as_ref().is_err_and(|e| e.0 == "corrupt_store"))
                            .count();
                        // The test set-up adds a transition of its own to a Swarm without one.
                        let ask = |w: &mut World| {
                            let mut mode = w.call("operator", "paseo.swarm.mode.get", &one)?;
                            mode.as_object_mut().unwrap().remove("last_transition");
                            Ok::<Value, Refused>(mode)
                        };
                        let running = ask(&mut w);
                        let World { h, n } = w;
                        let Ok(h) = h.restart() else {
                            count(&stopped);
                            continue;
                        };
                        let started = ask(&mut World { h, n });
                        let (Ok(running), Ok(started)) = (&running, &started) else {
                            // The Swarm itself is damaged: a start can find more than a call.
                            count(&refused);
                            if running.is_err() && started.is_ok() {
                                let line = format!("{how:?} {sql}: {running:?}, then {started:?}");
                                wrong.lock().unwrap().push(line);
                            }
                            continue;
                        };
                        let said = |mode: &Value| mode["handback_damaged"] == json!(true);
                        count(if said(running) { &kept } else { &sound });
                        // Without a call that met it, the damage can stay unseen until the start.
                        let same = running == started || (met == 0 && !said(running));
                        if !same {
                            wrong.lock().unwrap().push(format!(
                                "{how:?}, {met} calls met damage, {sql}: {running}, then {started}"
                            ));
                        }
                    }
                });
            }
        });
        let wrong = wrong.into_inner().unwrap();
        let counts =
            [&changed, &kept, &sound, &refused, &stopped].map(|n| n.load(Ordering::Relaxed));
        println!("changed, kept back, sound, refused, not started: {counts:?}");
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
        assert!(counts.iter().all(|n| *n > 0), "{counts:?}");
    }

    /// Makes the digest of record `id` anew from its items.
    fn digest_anew(w: &World, id: &str) {
        let db = w.db();
        let part = |part: &str| -> Vec<Vec<u8>> {
            let sql = "SELECT canonical FROM paseo_handback_items
                       WHERE handback_id = ?1 AND part = ?2 ORDER BY seq";
            let mut items = db.prepare(sql).unwrap();
            let items = items.query_map([id, part], |r| r.get(0)).unwrap();
            items.map(Result::unwrap).collect()
        };
        let [header, policy, lineage, intents, deliveries] = PARTS.map(part);
        let digest = swarm_kernel_proto::ext_paseo::handback::handback_digest(
            &header[0],
            &policy[0],
            lineage.iter().map(Vec::as_slice),
            intents.iter().map(Vec::as_slice),
            deliveries.iter().map(Vec::as_slice),
        );
        let sql = "UPDATE paseo_handbacks SET digest = ?2 WHERE handback_id = ?1";
        assert_eq!(db.execute(sql, [id, digest.as_str()]).unwrap(), 1);
    }

    /// Only the damaged record is kept back: the other one of the Swarm is read and consumed.
    #[test]
    fn a_record_kept_back_takes_no_other_with_it() {
        let one = json!({"swarm_id": SWARM});
        for last in [true, false] {
            let mut w = World::new();
            w.hand_back(Back::Online);
            let first = last_record(&mut w);
            w.take_over(&[], &[LEAD_BACK]).unwrap();
            w.hand_back(Back::Online);
            let second = last_record(&mut w);
            let before = w.done("operator", "paseo.swarm.mode.get", &one);
            let (bad, good) = if last {
                (&second, &first)
            } else {
                (&first, &second)
            };
            let sql = "UPDATE paseo_handback_items SET canonical = CAST('?' AS BLOB)
                       WHERE handback_id = ?1 AND part = 'policy'";
            assert_eq!(w.loose().execute(sql, [&bad.0]).unwrap(), 1);
            let (method, p) = of_record(&bad.0, &bad.1).pop().unwrap();
            let got = w.call("operator", method, &p).unwrap_err();
            assert_eq!(got.0, "corrupt_store");
            let after = w.done("operator", "paseo.swarm.mode.get", &one);
            assert_eq!(after["handback_damaged"] == true, last, "{after}");
            assert_eq!(after == before, !last, "{after}");
            for (n, (method, p)) in of_record(&good.0, &good.1).iter().enumerate() {
                let got = w.call("operator", method, p).map_err(|(code, _)| code);
                let want = (n == 5).then(|| "conflict".to_owned());
                assert_eq!(got.err(), want, "{last} {n}");
            }
        }
    }

    /// A client with a wrong digest changes nothing, and neither does a read that fails: the
    /// record is sound, whichever read of whichever call it is.
    #[test]
    fn what_is_no_damage_keeps_no_record_back() {
        fn fail(faults: Arc<Failpoints>, nth: u64) {
            let f = faults.clone();
            faults.hook(points::READ, move || match nth.checked_sub(1) {
                Some(rest) => fail(f, rest),
                None => f.arm(points::READ, 1),
            });
        }
        let one = json!({"swarm_id": SWARM});
        let mut w = World::new();
        w.hand_back(Back::Online);
        let (id, digest) = last_record(&mut w);
        let before = w.done("operator", "paseo.swarm.mode.get", &one);
        w.h.take_notes();
        let all = of_record(&id, &digest);
        let wrong = Err(("conflict".to_owned(), "digest_differs".to_owned()));
        assert_eq!(w.call("operator", all[5].0, &all[5].1), wrong);
        let mut failed = 0;
        // The last one consumes the record.
        for (n, (method, p)) in all.iter().enumerate() {
            for nth in 0.. {
                fail(w.h.faults.clone(), nth);
                let got = w.call("operator", method, p);
                let reached = !w.h.faults.hooked();
                // Takes away what the call did not come to.
                w.h.faults.hook(points::READ, || ());
                let after = w.done("operator", "paseo.swarm.mode.get", &one);
                assert_eq!(after, before, "call {n}, read {nth}");
                assert_eq!(kept_back(&mut w), 0, "call {n}, read {nth}");
                if !reached {
                    break;
                }
                let code = got.err().map(|(code, _)| code);
                assert_ne!(
                    code.as_deref(),
                    Some("corrupt_store"),
                    "call {n}, read {nth}"
                );
                failed += 1;
            }
        }
        assert!(failed > 40, "{failed}");
        let sql = "SELECT state FROM paseo_handbacks";
        assert_eq!(w.rows(sql), ["consumed"]);
    }

    /// A switch to the kernel compares the policy with its own digest before it compares the
    /// client's: a changed policy is damage of the Swarm, and no mistake of the client.
    #[test]
    fn a_switch_takes_no_changed_policy() {
        for begun in [false, true] {
            let mut w = World::new();
            w.hand_back(Back::Online);
            let request = w.take_over_request(&[]);
            let commit = begun.then(|| w.before_take_over(&[], &[LEAD_BACK]));
            let sql = "UPDATE policies SET policy =
                       CAST(replace(CAST(policy AS TEXT), 'worker', 'walker') AS BLOB)";
            assert_eq!(w.db().execute(sql, []).unwrap(), 1);
            let got = match commit {
                Some(p) => w.call("operator", "paseo.swarm.mode.commit", &p),
                None => w.call("operator", "paseo.swarm.mode.begin", &request),
            };
            assert_eq!(
                got,
                Err(("corrupt_store".to_owned(), String::new())),
                "{begun}"
            );
            assert!(!w.h.service.is_served(&SWARM.parse().unwrap()), "{begun}");
        }
    }

    /// The list of an open switch needs the stored answer of its `begin`. A switch that names
    /// another request is damage of its Swarm, and the first call marks it.
    #[test]
    fn a_switch_that_names_no_begin_marks_its_swarm() {
        let mut w = World::new();
        let p = w.before_hand_back(Back::Online);
        let p = json!({"swarm_id": SWARM, "transition_id": p["transition_id"]});
        w.done("operator", "paseo.swarm.mode.manifest", &p);
        let sql = "UPDATE paseo_swarm_transitions SET operation_id = 'x'
                   WHERE phase = 'draining_out'";
        assert_eq!(w.db().execute(sql, []).unwrap(), 1);
        let got = w.call("operator", "paseo.swarm.mode.manifest", &p);
        assert_eq!(got, Err(("corrupt_store".to_owned(), String::new())));
        assert!(!w.h.service.is_served(&SWARM.parse().unwrap()));
    }

    /// Every attach takes the new `driver_epoch` of the Swarm as its number (SPEC §15.4). So no
    /// number is given twice, and none is above `driver_epoch`, whatever happens in between: a
    /// switch in either direction, an offline downgrade, a rotation after a leak, a restart, and
    /// a grant that a human wrote again after its row was lost. A ledger in which it held is
    /// always served, and a report under a number from before is never taken.
    #[test]
    fn no_number_of_an_attachment_comes_back() {
        let number = |w: &World, sql: &str| -> i64 {
            let sql = format!("SELECT coalesce(({sql}), 0)");
            w.db().query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        let (mut met, mut late) = ([0_u32; 7], 0_u32);
        for seed in 1..=20_u64 {
            let mut random = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut below = |n: u64| {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                random % n
            };
            let mut w = World::new();
            let mut last = number(&w, "SELECT driver_epoch FROM swarm_authority");
            let mut given: Vec<i64> = vec![last];
            let mut leased: Vec<(Value, i64)> = Vec::new();
            for _ in 0..40 {
                let who = ["a", "b"][usize::try_from(below(2)).unwrap()];
                let id = if who == "a" { A } else { B };
                let on_kernel = number(&w, "SELECT authority = 'kernel' FROM swarm_authority") == 1;
                let step = usize::try_from(below(10)).unwrap().min(6);
                met[step] = met[step].saturating_add(1);
                match step {
                    0 => {
                        if on_kernel {
                            let how = BACK[usize::try_from(below(2)).unwrap()];
                            w.hand_back(how);
                        } else {
                            let p = w.before_take_over(&[], &[LEAD_BACK, ("bob", A, "agent-bob")]);
                            w.finish(Change::Kernel, &p).unwrap();
                        }
                    }
                    1 => {
                        let forms = swarm_kernel_testkit::fakes::forms();
                        let of = PrincipalRef::Driver(id.parse().unwrap());
                        let at = w.h.clock.wall();
                        let store = w.h.service.store_mut();
                        let mut token = [9; 32];
                        token[..8].copy_from_slice(&below(u64::MAX).to_be_bytes());
                        store.rotate_leaked(&of, token, at, &forms).unwrap();
                    }
                    2 => w = w.restarted(),
                    // The row of the grant was lost, and a human wrote it again.
                    3 => {
                        let sql = "UPDATE grants SET attach_epoch = 0, worker_generation = 0,
                                       kinds = '' WHERE principal = ?1";
                        assert_eq!(w.db().execute(sql, [id]).unwrap(), 1);
                        w = w.restarted();
                    }
                    4 if on_kernel => {
                        if w.send("a", "lead", "bob").is_err() {
                            w.attach("a");
                            let _ = w.send("a", "lead", "bob");
                        }
                        let r = w.call("a", "driver.lease", &json!({"max": 8}));
                        let own =
                            format!("SELECT attach_epoch FROM grants WHERE principal = '{A}'");
                        let own = number(&w, &own);
                        for l in r.iter().flat_map(|r| r["leases"].as_array().unwrap()) {
                            leased.push((l.clone(), own));
                        }
                    }
                    5 => {
                        for (l, n) in std::mem::take(&mut leased) {
                            let own = "SELECT attach_epoch FROM grants WHERE principal = ";
                            let own = number(&w, &format!("{own}'{A}'"));
                            let p = json!({"delivery_id": l["delivery_id"],
                                "lease_epoch": l["lease_epoch"],
                                "outcome": {"kind": "handed_off"}});
                            let r = w.call("a", "driver.report", &p);
                            assert!(r.is_err() || own == n, "{seed}: {l} {n} {own} {r:?}");
                            late += u32::from(own != n);
                        }
                    }
                    _ if on_kernel => w.attach(who),
                    _ => {}
                }
                let now = number(&w, "SELECT driver_epoch FROM swarm_authority");
                assert!(now >= last, "{seed}: {last} {now}");
                let own = format!("SELECT attach_epoch FROM grants WHERE principal = '{id}'");
                let own = number(&w, &own);
                if step == 6 && on_kernel {
                    assert!(
                        own == now && !given.contains(&own),
                        "{seed}: {own} {given:?}"
                    );
                    given.push(own);
                }
                last = now;
                let above = "SELECT count(*) FROM (SELECT attach_epoch AS n FROM grants UNION ALL
                        SELECT holder_attach_epoch FROM deliveries UNION ALL
                        SELECT lease_attach_epoch FROM intents)
                    WHERE n > (SELECT driver_epoch FROM swarm_authority)";
                assert_eq!(number(&w, above), 0, "{seed}");
            }
            let w = w.restarted();
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{seed}");
        }
        assert!(met.iter().all(|n| *n > 10) && late > 10, "{met:?} {late}");
    }

    // ------------------------------------------ what no kernel writes in a `native` Swarm

    /// The columns that name a Swarm, but for those of the rows that a Swarm has whoever has the
    /// authority. A new table of either kind has to be named here or in the rule.
    fn only_under_the_kernel(w: &World) -> Vec<(String, String)> {
        const ALWAYS: [&str; 10] = [
            "swarms",
            "swarm_authority",
            "paseo_swarms",
            "policies",
            "used_members",
            "grants",
            "operator_grants",
            "paseo_swarm_transitions",
            "paseo_shadow_windows",
            "audit",
        ];
        let named = "SELECT t.name || ' ' || c.name FROM sqlite_schema AS t,
                         pragma_table_info(t.name) AS c
                     WHERE t.type = 'table' AND c.name IN ('swarm', 'swarm_id') ORDER BY 1";
        let all = w.rows(named).into_iter().map(|r| {
            let (table, column) = r.split_once(' ').unwrap();
            (table.to_owned(), column.to_owned())
        });
        all.filter(|(t, _)| !ALWAYS.contains(&t.as_str())).collect()
    }

    /// One row in `table` that names the Swarm. Nothing else of it is sound.
    fn plant(w: &World, table: &str, column: &str) {
        let db = w.db();
        // The counters are of the whole ledger: a row above them would refuse the start.
        db.execute_batch(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;
             UPDATE counters SET value = 9",
        )
        .unwrap();
        let columns = w.rows(&format!(
            "SELECT name || ' ' || type FROM pragma_table_info('{table}')"
        ));
        let values = columns.iter().map(|c| match c.split_once(' ').unwrap() {
            (name, _) if name == column => format!("'{SWARM}'"),
            (_, "INTEGER") => "1".to_owned(),
            (_, "BLOB") => "x'01'".to_owned(),
            _ => "'x'".to_owned(),
        });
        let values: Vec<String> = values.collect();
        let sql = format!("INSERT INTO {table} VALUES ({})", values.join(", "));
        assert_eq!(db.execute(&sql, []).unwrap(), 1, "{table}");
    }

    /// What the next start says about the Swarm.
    fn notes_of(w: World) -> Vec<String> {
        let dir = w.h.service.store().dir().unwrap().to_owned();
        let mut store = SqliteStore::open_to_serve(&dir, Arc::new(Failpoints::new())).unwrap();
        store.take_start_notes()
    }

    /// A Swarm that was never under the kernel has no row of it and no number above 0. Each one
    /// alone stops the switch, before it begins and before the commit, and marks the Swarm
    /// at the next start, with the name of the table. The repair of SPEC §15.11 helps against
    /// each, and the open switch goes on after it.
    #[test]
    fn a_swarm_that_was_never_under_the_kernel_has_nothing_of_it() {
        type Plant = Box<dyn Fn(&World)>;
        let mut cases: Vec<(String, Plant)> = Vec::new();
        for (table, column) in only_under_the_kernel(&World::never()) {
            let of = table.clone();
            cases.push((table, Box::new(move |w| plant(w, &of, &column))));
        }
        assert_eq!(cases.len(), 17);
        for (table, set) in [
            ("swarm_authority", "driver_epoch = 1"),
            ("swarm_authority", "worker_generation = 1"),
            ("swarm_authority", "lineage_revision = 1"),
            ("swarm_authority", "placement_revision = 1"),
            (
                "paseo_swarms",
                "placement_project = 'p', placement_workspace = 'w', placed_by = 'operator'",
            ),
            ("grants", "attach_epoch = 1, kinds = 'paseo'"),
        ] {
            let sql = format!("UPDATE {table} SET {set}");
            let sql = if table == "grants" {
                format!("{sql} WHERE principal = '{A}'")
            } else {
                sql
            };
            let change = move |w: &World| assert_eq!(w.db().execute(&sql, []).unwrap(), 1);
            cases.push((table.to_owned(), Box::new(change)));
        }
        const BEGUN: &str = "SELECT phase FROM paseo_swarm_transitions";
        for (table, change) in cases {
            // Before it begins.
            let mut w = World::never();
            // The request names the numbers as they are.
            let number = table == "swarm_authority";
            let early = (!number).then(|| w.take_over_request(&[]));
            change(&w);
            let p = early.unwrap_or_else(|| w.take_over_request(&[]));
            let r = w.call("operator", "paseo.swarm.mode.begin", &p);
            assert_eq!(r.err(), Some(refused("corrupt_store", "")), "{table}");
            assert_eq!(w.rows(BEGUN), [""; 0], "{table}");
            let notes = notes_of(w);
            let says = format!("never under the kernel, but these tables say otherwise: {table}");
            assert!(
                notes.iter().any(|n| n.ends_with(&says)),
                "{table}: {notes:?}"
            );
            // Between the begin and the commit.
            let mut w = World::never();
            let p = w.before_take_over(&[], &[]);
            change(&w);
            let r = w.finish(Change::Kernel, &p);
            let changed = number && r == Err("conflict".to_owned());
            assert!(
                changed || r == Err("corrupt_store".to_owned()),
                "{table} {r:?}"
            );
            assert_eq!(w.rows(BEGUN), ["fencing_in"], "{table}");
            // At the start, for this Swarm.
            w = w.restarted();
            assert!(!w.h.service.is_served(&SWARM.parse().unwrap()), "{table}");
            // The written repair, whichever it is.
            let repair = repair_of_the_spec("DELETE FROM idempotency");
            w.db().execute_batch(&repair).unwrap();
            w = w.restarted();
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{table}");
            w.finish(Change::Kernel, &p)
                .unwrap_or_else(|e| panic!("{table}: {e}"));
        }
    }

    /// What honestly happens to a Swarm that was never under the kernel leaves nothing of it: a
    /// policy, a switch that was begun or aborted, a refused attach and downgrade.
    #[test]
    fn a_swarm_that_was_never_under_the_kernel_stays_sound() {
        let mut w = World::never();
        let swarm = SWARM.parse().unwrap();
        w.commit(&[], "bob", None).unwrap();
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        w.call("a", "driver.attach", &attach).unwrap_err();
        let begun = w.before_take_over(&[], &[]);
        w = w.restarted();
        assert!(w.h.service.is_served(&swarm));
        let abort = json!({"transition_id": begun["transition_id"], "operation_id": w.op(),
            "reason": "test"});
        w.done("operator", "paseo.swarm.mode.abort", &abort);
        let mut down = w.switch_params(&json!({"native_mode": "off"}));
        down.as_object_mut().unwrap().remove("to");
        w.finish(Change::Offline, &down).unwrap_err();
        // The row of a grant was lost, and a human wrote it again.
        let all = "SELECT principal || ' ' || attach_epoch FROM grants ORDER BY principal";
        let grants = w.rows(all);
        let lost = "DELETE FROM grants WHERE principal = ?1";
        assert_eq!(w.db().execute(lost, [A]).unwrap(), 1);
        w = w.restarted();
        assert!(w.h.service.is_served(&swarm));
        let again =
            "INSERT INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds)
             VALUES (?1, ?2, 0, 0, '')";
        assert_eq!(w.db().execute(again, [A, SWARM]).unwrap(), 1);
        assert_eq!(w.rows(all), grants);
        w = w.restarted();
        assert!(w.h.service.is_served(&swarm));
        assert_eq!(notes_of(w), [""; 0]);
    }

    /// The written way for an operator who does not want to wait for the messages of before the
    /// hand-back (SPEC §15.11), for one that was held and for one that may have arrived too.
    #[test]
    fn messages_of_before_the_hand_back_are_ended_by_hand() {
        for held in [false, true] {
            for unknown in [0, 1] {
                let case = format!("held {held} unknown {unknown}");
                let mut w = World::native_with_messages();
                w.h.tick().unwrap();
                let week = NOW + 7 * 24 * 3_600_000;
                let hold = if held {
                    format!(
                        ", hold = 'held', expires_at = {week}, hard_end = {week}, held_remaining = 1000"
                    )
                } else {
                    String::new()
                };
                let sql = format!(
                    "UPDATE deliveries SET outcome_unknown = {unknown}{hold} WHERE recipient = 'lead'"
                );
                assert_eq!(w.db().execute(&sql, []).unwrap(), 1);
                w = w.restarted();
                assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{case}");
                w.h.tick().unwrap();
                let p = w.take_over_request(&[]);
                let r = w.call("operator", "paseo.swarm.mode.begin", &p);
                assert_eq!(
                    r.err(),
                    Some(refused("conflict", "open_deliveries")),
                    "{case}"
                );
                // The repair, with the kernel stopped.
                let repair = "UPDATE deliveries SET expires_at = ?1,
                        hard_end = CASE WHEN hard_end IS NOT NULL THEN ?1 END
                    WHERE state IN ('queued', 'dispatching')";
                assert_eq!(
                    w.db()
                        .execute(repair, [i64::try_from(NOW).unwrap()])
                        .unwrap(),
                    1,
                    "{case}"
                );
                w = w.restarted();
                assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{case}");
                w.h.tick().unwrap();
                let end = "SELECT state || ' ' || outcome_unknown FROM deliveries WHERE recipient = 'lead'";
                let state = if unknown == 1 { "uncertain" } else { "expired" };
                assert_eq!(w.rows(end), [format!("{state} {unknown}")], "{case}");
                w.take_over(&[], &[LEAD_BACK]).unwrap();
                assert!(w.lease("a").is_empty(), "{case}");
            }
        }
    }

    impl World {
        /// [`Self::native`], and `lead` has a live credential that the hand-back passed over.
        fn with_a_credential() -> Self {
            let mut w = Self::native();
            let host = w.h.to_kernel().unwrap();
            w.attach("a");
            let p = json!({"swarm_id": SWARM, "session": w.latest("lead")});
            w.done("a", "session.credential.issue", &p);
            w.h.to_host(host).unwrap();
            w.restarted()
        }

        /// The same rows in a Swarm that says it was never under the kernel. Its next start
        /// marks it.
        fn looks_never_switched(self) -> Self {
            let sql = "DELETE FROM paseo_handback_items; DELETE FROM paseo_handbacks;
                 DELETE FROM paseo_switch_settlements; DELETE FROM paseo_switch_manifest;
                 DELETE FROM paseo_swarm_transitions; UPDATE paseo_swarms SET mode_revision = 0";
            self.db().execute_batch(sql).unwrap();
            let w = self.restarted();
            assert!(!w.h.service.is_served(&SWARM.parse().unwrap()));
            w
        }

        /// The current sessions of `lead` and `bob`, and the live credentials.
        fn power(&self) -> (Vec<String>, Vec<String>) {
            let open = "SELECT member || ' ' || suspended FROM sessions ORDER BY 1";
            let live = "SELECT state FROM credentials WHERE state = 'live'";
            (self.rows(open), self.rows(live))
        }

        fn leaked(&mut self) {
            let forms = swarm_kernel_testkit::fakes::forms();
            let of = PrincipalRef::Driver(A.parse().unwrap());
            let at = self.h.clock.wall();
            let store = self.h.service.store_mut();
            store.rotate_leaked(&of, [9; 32], at, &forms).unwrap();
        }
    }

    /// Revoking a driver, rotating it as leaked and revoking a credential take the power of a
    /// session away in a `native` Swarm, also in one that is marked.
    #[test]
    fn what_takes_power_away_asks_for_no_authority() {
        for marked in [false, true] {
            let world = || {
                let w = World::with_a_credential();
                let both = vec!["bob 0".to_owned(), "lead 0".to_owned()];
                assert_eq!(w.power(), (both, vec!["live".to_owned()]));
                if marked { w.looks_never_switched() } else { w }
            };
            let none: Vec<String> = Vec::new();
            let mut w = world();
            let of = PrincipalRef::Driver(A.parse().unwrap());
            w.h.service.revoke_principal(&of).unwrap();
            assert_eq!(w.power(), (none.clone(), none.clone()), "{marked}: revoked");
            let mut w = world();
            w.leaked();
            let (sessions, live) = w.power();
            assert!(sessions.iter().all(|s| !s.ends_with(" 0")), "{sessions:?}");
            assert_eq!(
                (sessions.len(), live),
                (2, none.clone()),
                "{marked}: leaked"
            );
            let mut w = world();
            let id = w.rows("SELECT credential_id FROM credentials").remove(0);
            let p = json!({"swarm_id": SWARM, "credential_id": id});
            w.done("operator", "session.credential.revoke", &p);
            assert_eq!(w.power().1, none, "{marked}: credential");
        }
    }

    /// A human who accepts a suspended session in a `native` Swarm gives it nothing: neither
    /// there, nor after the next switch, which ends it.
    #[test]
    fn an_accepted_session_gets_nothing_on_native() {
        use swarm_kernel_core::operator::{Acceptance, SeenSession};
        let mut w = World::with_a_credential();
        w.leaked();
        let swarm = SWARM.parse().unwrap();
        let shown = w.h.service.store().show_sessions(&swarm).unwrap();
        let seen: Vec<SeenSession> = (shown.iter())
            .filter_map(|s| {
                Some(SeenSession {
                    member: s.member.clone()?,
                    session: s.session?,
                    epoch: s.epoch?,
                    suspended: s.suspended??,
                })
            })
            .collect();
        assert_eq!(seen.len(), 2);
        let (op, at) = (OP.parse().unwrap(), w.h.clock.wall());
        let done = harness::accept_sessions(w.h.service.store_mut(), &op, 1, &swarm, &seen, at);
        assert_eq!(done, Ok(Acceptance::Done { still_suspended: 0 }));
        let accepted = w.power();
        assert_eq!(
            accepted,
            (vec!["bob 0".to_owned(), "lead 0".to_owned()], vec![])
        );
        let nothing = |w: &mut World, session: &Value, why: &[&str]| {
            let send = json!({"swarm_id": SWARM, "from": session, "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": w.op()});
            let issue = json!({"swarm_id": SWARM, "session": session});
            for (m, p) in [("message.send", send), ("session.credential.issue", issue)] {
                let (code, reason) = w.call("a", m, &p).unwrap_err();
                assert!(
                    why.contains(&format!("{code} {reason}").trim()),
                    "{m}: {code} {reason}"
                );
            }
        };
        let old = w.latest("lead");
        nothing(&mut w, &old, &["conflict not_kernel_authority"]);
        assert!(w.lease("a").is_empty());
        w.take_over(&[], &[LEAD_BACK]).unwrap();
        assert_eq!(w.power().0, ["lead 0"]);
        assert_ne!(w.latest("lead"), old);
        nothing(&mut w, &old, &["conflict stale_session", "conflict"]);
    }

    // --------------------------------------------- a used ID whose own record is lost

    /// The request is refused, the Swarm is marked, and nothing writes the record again: the
    /// next start finds the loss too.
    fn finds_the_loss(mut w: World, method: &str, name: &str, p: &Value) {
        let case = format!("{method} {name}");
        let lost = format!("SELECT member_id FROM used_members WHERE member_id = '{name}'");
        assert_eq!(w.rows(&lost), [""; 0], "{case}");
        let who = if method == "member.spawn" {
            "a"
        } else {
            "operator"
        };
        let corrupt = Err(refused("corrupt_store", ""));
        assert_eq!(w.call(who, method, p), corrupt, "{case}");
        for restarted in [false, true] {
            if restarted {
                w = w.restarted();
            }
            let status = w.call("operator", "swarm.status", &json!({"swarm_id": SWARM}));
            assert_eq!(status, corrupt, "{case} {restarted}");
            assert_eq!(w.rows(&lost), [""; 0], "{case} {restarted}");
        }
    }

    impl World {
        fn lose(&self, name: &str) {
            let sql = format!("DELETE FROM used_members WHERE member_id = '{name}'");
            assert_eq!(self.db().execute(&sql, []).unwrap(), 1, "{name}");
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
    }

    /// `carol` is only in the policy: she never had a session. `x` is only in the lineage and
    /// the sessions.
    #[test]
    fn a_spawn_finds_a_lost_record() {
        for name in ["carol", "x"] {
            let mut w = World::new();
            let carol = json!({"member_id": "carol", "role_id": "worker", "pool": "p"});
            w.commit(&[carol], "", Some(json!([]))).unwrap();
            w.remove("x");
            let p = w.ask(name);
            assert_eq!(
                w.call("a", "member.spawn", &p),
                Err(refused("conflict", "member_exists"))
            );
            w.lose(name);
            let p = w.ask(name);
            finds_the_loss(w, "member.spawn", name, &p);
        }
    }

    /// Only the current session of `x` still has the ID.
    #[test]
    fn a_current_session_alone_shows_a_lost_record() {
        let mut w = World::new();
        w.change("DELETE FROM lineage WHERE member_id = 'x'", 0);
        w.lose("x");
        let p = w.ask("x");
        finds_the_loss(w, "member.spawn", "x", &p);
    }

    #[test]
    fn an_approval_finds_a_lost_record() {
        for lost in [false, true] {
            let mut w = World::new();
            w.remove("x");
            let (mut policy, revision) = w.policy();
            policy["spawn_policy"]["auto_approve"] = json!(false);
            policy["spawn_policy"]["out_of_policy"] = json!("propose");
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": w.op(), "plan": []});
            w.gated("policy.commit", &p).unwrap();
            let p = w.ask("z");
            let r = w.done("a", "member.spawn", &p);
            assert_eq!(r["outcome"], "pending", "{r}");
            let p = json!({"swarm_id": SWARM, "proposal_id": r["proposal"]["proposal_id"],
                "proposal_digest": r["proposal"]["proposal_digest"], "operation_id": w.op()});
            w.approve("member.approve", &p);
            if !lost {
                w.done("operator", "member.approve", &p);
                continue;
            }
            // Somebody had the name, and only the lineage still says so.
            w.change(
                "UPDATE lineage SET member_id = 'z' WHERE member_id = 'x'",
                0,
            );
            finds_the_loss(w, "member.approve", "z", &p);
        }
    }

    /// For a name that comes back, for one that the policy adopts, and for one that stays.
    #[test]
    fn a_policy_finds_a_lost_record() {
        for (name, live) in [("x", false), ("x", true), ("bob", true)] {
            let mut w = World::new();
            if !live {
                w.remove("x");
            }
            let (mut policy, revision) = w.policy();
            let x = json!({"member_id": "x", "role_id": "worker", "pool": "p"});
            policy["members"].as_array_mut().unwrap().push(x);
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": w.op(), "plan": []});
            w.approve("policy.commit", &p);
            w.lose(name);
            finds_the_loss(w, "policy.commit", name, &p);
        }
    }

    /// The policy of the native time named `new` below `lead`; nothing else has that ID.
    #[test]
    fn a_switch_to_the_kernel_finds_a_lost_record() {
        let new = json!({"member_id": "new", "role_id": "worker", "pool": "p",
            "parent_member_id": "lead"});
        for name in ["new", "bob"] {
            for begun in [false, true] {
                let mut w = World::new();
                w.hand_back(Back::Online);
                w.commit(std::slice::from_ref(&new), "", None).unwrap();
                let (method, p) = if begun {
                    let p = w.before_take_over(&["new"], &[LEAD_BACK]);
                    ("paseo.swarm.mode.commit", p)
                } else {
                    ("paseo.swarm.mode.begin", w.take_over_request(&["new"]))
                };
                w.lose(name);
                finds_the_loss(w, method, name, &p);
            }
        }
    }

    /// Whose session row is lost may still run, so nobody starts a second agent beside it.
    #[test]
    fn no_create_is_planned_beside_a_lost_session() {
        for restarted in [false, true] {
            let mut w = World::new();
            let before = w.rows("SELECT intent_id FROM intents ORDER BY 1");
            let (policy, revision) = w.policy();
            let plan = w.plan("create", "bob", None);
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": w.op(), "plan": plan});
            w.approve("policy.commit", &p);
            w.change("DELETE FROM sessions WHERE member = 'bob'", -1);
            if restarted {
                w = w.restarted();
            }
            let corrupt = Err(refused("corrupt_store", ""));
            assert_eq!(w.call("operator", "policy.commit", &p), corrupt);
            assert_eq!(w.rows("SELECT intent_id FROM intents ORDER BY 1"), before);
            let status = w.call("operator", "swarm.status", &json!({"swarm_id": SWARM}));
            assert_eq!(status, corrupt, "{restarted}");
        }
    }

    /// What SPEC §15.11 says that nothing reports: the record was the only place that still
    /// had the ID.
    #[test]
    fn an_id_that_only_its_lost_record_had_is_new() {
        for generated in [false, true] {
            for restarted in [false, true] {
                let mut w = World::new();
                if generated {
                    w.spawn("a", "carol");
                    w.remove("carol");
                    for _ in 0..3 {
                        w.h.clock.advance(31 * 24 * 60 * 60_000);
                        w.h.tick().unwrap();
                    }
                } else {
                    let carol = json!({"member_id": "carol", "role_id": "worker", "pool": "p"});
                    w.commit(&[carol], "", Some(json!([]))).unwrap();
                    w.commit(&[], "carol", Some(json!([]))).unwrap();
                }
                let p = w.ask("carol");
                let taken = Err(refused("conflict", "member_exists"));
                assert_eq!(w.call("a", "member.spawn", &p), taken);
                w.lose("carol");
                if restarted {
                    w = w.restarted();
                    w.attach("a");
                }
                w.spawn("a", "carol");
                w = w.restarted();
                w.done("operator", "swarm.status", &json!({"swarm_id": SWARM}));
            }
        }
    }

    /// A former member whose lineage was pruned is still known by its record, so a switch
    /// imports it.
    #[test]
    fn a_switch_imports_a_former_member_without_lineage() {
        let mut w = World::new();
        w.remove("x");
        for _ in 0..3 {
            w.h.clock.advance(31 * 24 * 60 * 60_000);
            w.h.tick().unwrap();
        }
        let left = "SELECT member_id FROM lineage";
        assert_eq!(w.rows(left), [""; 0]);
        w.hand_back(Back::Online);
        w.commit(&[generated_x()], "", None).unwrap();
        w.take_over(&["x"], &[LEAD_BACK]).unwrap();
        assert_eq!(w.rows(left), ["x"]);
    }
}
