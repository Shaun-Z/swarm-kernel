//! GATE-DAMAGE G and H (Lead #999): an operator without a passphrase acts without an approval
//! only on a Swarm that was never switched, and one damaged value makes no switched Swarm look
//! like one (SPEC §12.4, §15.11). A stale index gives no member another launch than the last
//! one that was approved (SPEC §14.8). SQLite only, without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{OfflineRequest, Service};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::fakes::{Failpoints, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    /// A Swarm on the native path that was never switched.
    const ELSEWHERE: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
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
                "authority": {SWARM: authority,
                    ELSEWHERE: {"authority": "native", "native_mode": "off", "mode_revision": 0}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, ELSEWHERE], "capabilities": ["ext.paseo"]},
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
                facts_digest: Some(self.h.facts_digest(method, p)),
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
            let p = self.before_hand_back(how);
            self.finish(how, &p).unwrap();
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
        fn finish(&mut self, how: Back, p: &Value) -> Result<String, String> {
            if matches!(how, Back::Online) {
                let r = self.call("operator", "paseo.swarm.mode.commit", p);
                return r.map(|r| r.to_string()).map_err(|(code, _)| code);
            }
            let faults = Arc::new(Failpoints::new());
            let store =
                SqliteStore::open(self.h.service.store().dir().unwrap(), faults.clone()).unwrap();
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
            off.offline_downgrade(&request, 1)
                .map(|r| serde_json::to_string(&r).unwrap())
                .map_err(|e| e.code().to_string())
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

        fn before_take_over(&mut self, import: &[&str], bindings: &[(&str, &str, &str)]) -> Value {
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
            let t = self.gated("paseo.swarm.mode.begin", &p).unwrap();
            let bindings: Vec<Value> = bindings
                .iter()
                .map(|(m, d, a)| json!({"member_id": m, "driver_id": d, "binding": agent(a)}))
                .collect();
            json!({"operation_id": self.op(), "transition_id": t["transition_id"],
                "bindings": bindings})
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

    /// Takes one row out of one index. The row is deleted and written again, while the index
    /// stands for that of a helper table, which gets the entry instead.
    fn lose(h: &H, index: &str, table: &str, row: i64) {
        let db = raw(h);
        let columns = texts(
            &db,
            &format!("SELECT name FROM pragma_table_info('{table}')"),
        );
        let columns = columns.join(", ");
        let n = texts(
            &db,
            &format!("SELECT CAST(seqno AS TEXT) FROM pragma_index_info('{index}')"),
        )
        .len();
        let keys: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        let keys = keys.join(", ");
        db.execute_batch(&format!(
            "CREATE TABLE helper ({keys}, UNIQUE ({keys}));
             CREATE TABLE kept AS SELECT rowid AS id, {columns} FROM {table} WHERE rowid = {row};
             DELETE FROM {table} WHERE rowid = {row};"
        ))
        .unwrap();
        let root = |name: &str| -> i64 {
            let sql = "SELECT rootpage FROM sqlite_schema WHERE name = ?1";
            db.query_row(sql, [name], |r| r.get(0)).unwrap()
        };
        let (own, other) = (root(index), root("sqlite_autoindex_helper_1"));
        drop(db);
        let point = |to: i64| {
            let db = raw(h);
            let version: i64 = db
                .query_row("PRAGMA schema_version", [], |r| r.get(0))
                .unwrap();
            db.execute_batch(&format!(
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET rootpage = {to} WHERE name = '{index}';
                 PRAGMA schema_version = {}",
                version.wrapping_add(1)
            ))
            .unwrap();
        };
        point(other);
        raw(h)
            .execute_batch(&format!(
                "INSERT INTO {table} (rowid, {columns}) SELECT id, {columns} FROM kept"
            ))
            .unwrap();
        point(own);
        raw(h)
            .execute_batch("DROP TABLE helper; DROP TABLE kept")
            .unwrap();
    }

    fn indexes(h: &H, table: &str) -> Vec<String> {
        let sql = format!("SELECT name FROM pragma_index_list('{table}')");
        texts(&raw(h), &sql)
    }

    type H = Harness<SqliteStore>;

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    fn texts(c: &Connection, sql: &str) -> Vec<String> {
        let mut s = c.prepare(sql).unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    // ------------------------------------------------------------ G: the gate

    fn no_passphrase(w: &World) {
        let sql = "DELETE FROM operator_passphrase";
        assert_eq!(raw(&w.h).execute(sql, []).unwrap(), 1);
        let sql = "UPDATE principals SET has_passphrase = 0 WHERE has_passphrase = 1";
        assert_eq!(raw(&w.h).execute(sql, []).unwrap(), 1);
    }

    const LOOKS_NEVER_SWITCHED: &str = "UPDATE paseo_swarms SET mode_revision = 0 WHERE swarm_id = 'swarm_0123456789ABCDEFGHJKMNPQRS'";

    /// Every operator needs an approval for these on a Swarm that was ever switched.
    fn always_gated(w: &World) -> Vec<(&'static str, Value)> {
        let intent = &w.rows("SELECT intent_id FROM intents ORDER BY seq LIMIT 1")[0];
        let refs = json!({"project_ref": "p", "workspace_ref": "w"});
        vec![
            ("policy.commit", w.commit_of(SWARM)),
            (
                "paseo.placement.change",
                json!({"swarm_id": SWARM, "expected_placement_revision": 0, "placement": refs,
                    "operation_id": "o", "rebind": []}),
            ),
            (
                "delivery.resolve",
                json!({"swarm_id": SWARM, "delivery_id": "dlv_7123456789ABCDEFGHJKMNPQRS",
                    "action": "requeue", "accept_duplicate": true, "operation_id": "o"}),
            ),
            (
                "member.approve",
                json!({"swarm_id": SWARM, "proposal_id": "prop_7123456789ABCDEFGHJKMNPQRS",
                    "proposal_digest": digest("aa"), "operation_id": "o"}),
            ),
            (
                "intent.resolve",
                json!({"intent_id": intent, "action": "retry", "accept_duplicate": true,
                    "operation_id": "o"}),
            ),
        ]
    }

    impl World {
        /// A commit of the policy that is stored now, which works without a session.
        fn commit_of(&self, swarm: &str) -> Value {
            let db = raw(&self.h);
            let sql = "SELECT CAST(coalesce(max(revision), 0) AS INTEGER) FROM policies
                       WHERE swarm_id = ?1";
            let revision: i64 = db.query_row(sql, [swarm], |r| r.get(0)).unwrap();
            let member = |m: &str| json!({"member_id": m, "role_id": "boss", "provider": "p"});
            json!({"swarm_id": swarm, "expected_revision": revision, "digest": digest("dd"),
                "policy": {"format": 1, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"}]}],
                    "members": [member("lead"), member("bob")],
                    "concurrency": {"per_provider": {"p": 9}, "expiry_minutes": 30}},
                "operation_id": format!("commit-{swarm}-{revision}")})
        }

        fn served(&self) -> bool {
            self.h.service.is_served(&SWARM.parse().unwrap())
        }

        /// What a request could change.
        fn state(&self) -> Vec<String> {
            [
                "policies",
                "intents",
                "deliveries",
                "proposals",
                "operations",
                "swarm_authority",
                "paseo_swarms",
            ]
            .iter()
            .flat_map(|t| {
                let names = texts(
                    &raw(&self.h),
                    &format!("SELECT name FROM pragma_table_info('{t}')"),
                );
                let row = names
                    .iter()
                    .map(|n| format!("quote({n})"))
                    .collect::<Vec<_>>();
                self.rows(&format!("SELECT {} FROM {t}", row.join(" || '|' || ")))
            })
            .collect()
        }
    }

    /// The Swarm of a passphrase-less operator after each way back to the native host.
    fn back(how: Back, both_ways: bool) -> World {
        let mut w = if both_ways {
            let mut w = World::native();
            w.take_over(&[], &[("lead", A, "agent-lead")]).unwrap();
            w.spawn("a", "x");
            w
        } else {
            World::new()
        };
        w.hand_back(how);
        no_passphrase(&w);
        w
    }

    #[test]
    fn a_damaged_revision_opens_no_gated_method() {
        let mut gated = 0_usize;
        for how in BACK {
            for both_ways in [false, true] {
                let n = always_gated(&back(how, both_ways)).len();
                for i in 0..n {
                    let mut w = back(how, both_ways);
                    let (method, p) = always_gated(&w).swap_remove(i);
                    let case = format!("{method} {how:?} {both_ways}");
                    let sound = w.call("operator", method, &p).unwrap_err();
                    assert_eq!(raw(&w.h).execute(LOOKS_NEVER_SWITCHED, []).unwrap(), 1);
                    let before = w.state();
                    let got = w.call("operator", method, &p).unwrap_err();
                    if sound.1 == "approval_required" {
                        gated = gated.saturating_add(1);
                        assert_eq!(got.0, "corrupt_store", "{case}");
                        assert!(!w.served(), "{case}");
                    } else {
                        // Refused before the gate: it is only for a Swarm on `kernel`.
                        assert_eq!(sound.1, "not_kernel_primary", "{case}");
                        assert_eq!(got, sound, "{case}");
                    }
                    assert_eq!(w.state(), before, "{case}");
                    // Another Swarm that was never switched needs no approval, before and after.
                    let p = w.commit_of(ELSEWHERE);
                    w.done("operator", "policy.commit", &p);
                }
            }
        }
        assert_eq!(gated, 12, "three of the five methods, in four worlds");
    }

    /// The hand-back is consumed or not, an index lost the switch or the hand-back, the damage
    /// came before the start or after it: the answer is the same. After the repair the Swarm is
    /// as before.
    #[test]
    fn a_damaged_revision_is_found_whatever_else_the_ledger_says() {
        let mut met = 0;
        for how in BACK {
            for consumed in [false, true] {
                for restart in [false, true] {
                    let lost: Vec<Option<(&str, String)>> = {
                        let w = back(how, true);
                        let of = |t: &'static str| {
                            indexes(&w.h, t).into_iter().map(move |i| Some((t, i)))
                        };
                        let all = of("paseo_swarm_transitions").chain(of("paseo_handbacks"));
                        all.chain([None]).collect()
                    };
                    for index in lost {
                        let case = format!("{how:?} consumed {consumed} {restart} {index:?}");
                        let mut w = back(how, true);
                        if consumed {
                            let sql = "UPDATE paseo_handbacks SET consumed_at = created_at,
                                consumer_operation_id = 'c', consumer = 'human'";
                            assert_eq!(raw(&w.h).execute(sql, []).unwrap(), 1, "{case}");
                        }
                        if let Some((table, index)) = &index {
                            for id in texts(
                                &raw(&w.h),
                                &format!("SELECT CAST(rowid AS TEXT) FROM {table}"),
                            ) {
                                lose(&w.h, index, table, id.parse().unwrap());
                            }
                            met += usize::from(lost_any(&w.h));
                        }
                        let kept = w.rows("SELECT CAST(mode_revision AS TEXT) FROM paseo_swarms ORDER BY swarm_id");
                        assert_eq!(raw(&w.h).execute(LOOKS_NEVER_SWITCHED, []).unwrap(), 1);
                        if restart {
                            match w.h.restart() {
                                Ok(h) => w.h = h,
                                // SQLite's own check found the index: nothing is served.
                                Err(_) if index.is_some() => continue,
                                Err(e) => panic!("{case}: {e}"),
                            }
                        }
                        let p = w.commit_of(SWARM);
                        let got = w.call("operator", "policy.commit", &p).unwrap_err();
                        assert_eq!(got.0, "corrupt_store", "{case}");
                        assert!(!w.served(), "{case}");
                        if index.is_some() {
                            continue;
                        }
                        let sql = format!(
                            "UPDATE paseo_swarms SET mode_revision = {} WHERE swarm_id = '{SWARM}'",
                            kept[0]
                        );
                        raw(&w.h).execute(&sql, []).unwrap();
                        w.h = w.h.restart().unwrap();
                        let got = w.call("operator", "policy.commit", &p).unwrap_err();
                        assert_eq!(got.1, "approval_required", "{case}: repaired");
                        assert!(w.served(), "{case}: repaired");
                    }
                }
            }
        }
        assert!(met >= 16, "{met}");
    }

    /// Each of the two records is enough alone, also when its index lost it. A kernel before
    /// schema 10 left a switch without a hand-back; a Swarm can have a hand-back and no switch.
    #[test]
    fn a_switch_or_a_hand_back_is_enough() {
        for (kept, gone) in [
            ("paseo_swarm_transitions", "paseo_handbacks"),
            ("paseo_handbacks", "paseo_swarm_transitions"),
        ] {
            let index_of = |w: &World| indexes(&w.h, kept);
            for index in index_of(&back(Back::Online, true))
                .into_iter()
                .map(Some)
                .chain([None])
            {
                let mut w = back(Back::Online, true);
                raw(&w.h)
                    .execute_batch(&format!(
                        "DELETE FROM paseo_handback_items; DELETE FROM {gone}; {LOOKS_NEVER_SWITCHED}"
                    ))
                    .unwrap();
                if let Some(index) = &index {
                    let sql = format!("SELECT CAST(rowid AS TEXT) FROM {kept}");
                    for id in texts(&raw(&w.h), &sql) {
                        lose(&w.h, index, kept, id.parse().unwrap());
                    }
                }
                let p = w.commit_of(SWARM);
                let got = w.call("operator", "policy.commit", &p).map(|_| ());
                assert_eq!(got.unwrap_err().0, "corrupt_store", "{kept} {index:?}");
            }
        }
    }

    /// Whether SQLite finds an index that lacks a row.
    fn lost_any(h: &H) -> bool {
        texts(&raw(h), "PRAGMA integrity_check") != ["ok"]
    }

    /// With a passphrase the caller has to bring an approval, and learns nothing.
    #[test]
    fn an_operator_with_a_passphrase_learns_nothing_of_the_damage() {
        for how in BACK {
            let mut w = World::new();
            w.hand_back(how);
            raw(&w.h).execute(LOOKS_NEVER_SWITCHED, []).unwrap();
            for (method, p) in always_gated(&w) {
                let got = w.call("operator", method, &p).unwrap_err();
                let early = got.1 == "not_kernel_primary";
                assert!(early || got.1 == "approval_required", "{method}: {got:?}");
            }
            assert!(w.served());
        }
    }

    /// A switch that was begun and never committed is none (Lead #1002).
    #[test]
    fn a_switch_that_never_happened_asks_for_no_approval() {
        let mut w = World::native();
        let t = w.before_take_over(&[], &[]);
        no_passphrase(&w);
        let p = w.commit_of(SWARM);
        let open = w.call("operator", "policy.commit", &p);
        assert!(
            !matches!(&open, Err((code, reason)) if code == "corrupt_store" || reason == "approval_required"),
            "{open:?}"
        );
        assert!(w.served());
        let abort = json!({"transition_id": t["transition_id"], "operation_id": "abort",
            "reason": "test"});
        w.done("operator", "paseo.swarm.mode.abort", &abort);
        for _ in 0..2 {
            let p = w.commit_of(SWARM);
            w.done("operator", "policy.commit", &p);
            w.h = w.h.restart().unwrap();
        }
    }

    #[test]
    fn no_changed_value_opens_the_gate_after_a_switch_back() {
        changed_values("online", || back(Back::Online, true));
    }

    #[test]
    fn no_changed_value_opens_the_gate_after_a_downgrade() {
        changed_values("offline", || back(Back::Offline, true));
    }

    #[test]
    fn no_changed_value_opens_the_gate_of_a_swarm_with_only_a_hand_back() {
        changed_values("registered as kernel", || back(Back::Offline, false));
    }

    #[test]
    fn no_changed_value_opens_the_gate_on_the_kernel() {
        changed_values("on kernel", || {
            let w = World::new();
            no_passphrase(&w);
            w
        });
    }

    #[test]
    fn no_changed_value_opens_the_gate_of_a_created_swarm() {
        changed_values("created", || {
            let w = World::with(&json!({"origin": "created", "authority": "kernel",
                "native_mode": "off"}));
            no_passphrase(&w);
            w
        });
    }

    /// One value of a Swarm that was switched, or that the kernel made, is another one. No
    /// request of an operator without a passphrase is served without an approval.
    fn changed_values(name: &str, make: fn() -> World) {
        let (mut seen, mut wrong) = (0_usize, Vec::new());
        {
            let mut w = make();
            for table in [
                "swarm_authority",
                "paseo_swarms",
                "paseo_swarm_transitions",
                "paseo_handbacks",
                "swarms",
            ] {
                let columns = texts(
                    &raw(&w.h),
                    &format!("SELECT name FROM pragma_table_info('{table}')"),
                );
                let ids = texts(
                    &raw(&w.h),
                    &format!("SELECT CAST(rowid AS TEXT) FROM {table} WHERE swarm_id = '{SWARM}'"),
                );
                for (column, id) in columns.iter().flat_map(|c| ids.iter().map(move |i| (c, i))) {
                    let texts_of = [
                        "''",
                        "'x y'",
                        "'native'",
                        "'kernel'",
                        "'off'",
                        "'shadow'",
                        "'committed'",
                        "'aborted'",
                        "'draining_out'",
                        "'registered'",
                        "'created'",
                    ];
                    let all = ["0", "1", "-1", "7", "9223372036854775807", "NULL"];
                    for value in all.iter().chain(&texts_of) {
                        let db = raw(&w.h);
                        db.execute_batch("CREATE TEMP TABLE was (v)").unwrap();
                        db.execute(
                            &format!(
                                "INSERT INTO was SELECT {column} FROM {table} WHERE rowid = {id}"
                            ),
                            [],
                        )
                        .unwrap();
                        let set = format!(
                            "UPDATE {table} SET {column} = {value} WHERE rowid = {id} AND {column} IS NOT {value}"
                        );
                        if !matches!(db.execute(&set, []), Ok(1)) {
                            continue;
                        }
                        seen = seen.saturating_add(1);
                        let p = w.commit_of(SWARM);
                        let before = w.rows("SELECT CAST(count(*) AS TEXT) FROM policies");
                        let got = w.call("operator", "policy.commit", &p);
                        let refused = matches!(&got, Err((c, r)) if c == "corrupt_store" || r == "approval_required" || c == "not_found");
                        if !refused
                            || w.rows("SELECT CAST(count(*) AS TEXT) FROM policies") != before
                        {
                            wrong.push(format!("{name}: {set}: {got:?}"));
                        }
                        db.execute(&format!("UPDATE {table} SET {column} = (SELECT v FROM was) WHERE rowid = {id}"), []).unwrap();
                        drop(db);
                        w.h = w.h.restart().unwrap();
                    }
                }
            }
            // As at the beginning, so that every refusal above is one of the changed value.
            let p = w.commit_of(SWARM);
            let got = w.call("operator", "policy.commit", &p).unwrap_err();
            assert_eq!(got.1, "approval_required", "{name}");
            assert!(w.served(), "{name}");
        }
        assert!(wrong.is_empty(), "{} of {seen}: {wrong:#?}", wrong.len());
        assert!(seen > 100, "{seen}");
    }

    // ------------------------------------------------------------ H: the launch

    impl World {
        /// The operator approves the launch `byte` for `member`, and it is bound.
        fn launched(&mut self, member: &str, byte: &str, to: &str) {
            let session = self.latest(member);
            let mut plan = self.plan("reset", member, Some(&session));
            plan[0]["launch_digest"] = json!(digest(byte));
            self.commit(&[], "", Some(plan)).unwrap();
            self.bind("a", member, to).unwrap();
        }

        /// The launch that `member.reset` starts.
        fn reset(&mut self, member: &str) -> Result<String, Refused> {
            let p = json!({"swarm_id": SWARM, "member_id": member,
                "expected_session": self.latest(member), "replay_key": self.op(),
                "operation_id": self.op()});
            self.call("operator", "member.reset", &p)?;
            let sql = "SELECT lower(hex(launch_digest)) FROM intents WHERE kind = 'reset' ORDER BY seq DESC LIMIT 1";
            Ok(self.rows(sql).remove(0))
        }
    }

    /// The operator approves another launch for a member, and an index of `member_launch` has
    /// lost its row before that, after that, or at both times. The next reset starts the
    /// launch that was approved last (SPEC §14.8), or none.
    #[test]
    fn a_reset_starts_the_last_launch_that_was_approved() {
        let mut wrong = Vec::new();
        for early in [false, true] {
            for late in [false, true] {
                for restart in [false, true] {
                    let mut w = World::new();
                    let lose_it = |w: &World| {
                        let sql = "SELECT CAST(rowid AS TEXT) FROM member_launch WHERE member_id = 'bob' ORDER BY rowid DESC";
                        let id = w.rows(sql)[0].parse().unwrap();
                        let index = &indexes(&w.h, "member_launch")[0];
                        lose(&w.h, index, "member_launch", id);
                        assert!(lost_any(&w.h));
                    };
                    w.launched("bob", "e1", "agent-1");
                    if early {
                        lose_it(&w);
                    }
                    w.launched("bob", "e2", "agent-2");
                    if late && !lost_any(&w.h) {
                        lose_it(&w);
                    }
                    if restart {
                        match w.h.restart() {
                            Ok(h) => w.h = h,
                            Err(_) => continue,
                        }
                        w.attach("a");
                    }
                    let got = w.reset("bob");
                    if got != Ok("e2".repeat(32)) {
                        wrong.push(format!("early {early} late {late} restart {restart}: {got:?} {:?}",
                            w.rows("SELECT generation || ' ' || hex(launch_digest) FROM member_launch WHERE member_id = 'bob'")));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The same for a member that the policy adopted: its next bind removes the launch of its
    /// generation. SQLite deletes no row that its index has lost, so then the bind is refused
    /// and the Swarm is marked. Nothing starts the launch that was replaced.
    #[test]
    fn an_adopted_member_never_starts_its_first_launch_again() {
        for lost in [false, true] {
            let mut w = World::new();
            let x = json!({"member_id": "x", "role_id": "worker", "provider": "p"});
            w.commit(&[x], "", Some(json!([]))).unwrap();
            if lost {
                let sql = "SELECT CAST(rowid AS TEXT) FROM member_launch WHERE member_id = 'x'";
                let id = w.rows(sql)[0].parse().unwrap();
                let index = &indexes(&w.h, "member_launch")[0];
                lose(&w.h, index, "member_launch", id);
            }
            let session = w.latest("x");
            let mut plan = w.plan("reset", "x", Some(&session));
            plan[0]["launch_digest"] = json!(digest("e2"));
            w.commit(&[], "", Some(plan)).unwrap();
            let bound = w.bind("a", "x", "agent-x2").map(drop);
            let started = w.reset("x");
            if lost {
                assert_eq!(bound.unwrap_err().0, "corrupt_store");
                assert_eq!(started.unwrap_err().0, "corrupt_store");
                assert!(!w.served());
            } else {
                bound.unwrap();
                assert_eq!(started.unwrap(), "e2".repeat(32));
            }
        }
    }

    // ------------------------------------------------------------ PLAN-ROWS (Lead #1111)

    /// H3: a spawned member that no driver has bound yet, beside every index that lost a row
    /// of its `create` or its launch. What the driver gets, and what a reset starts later, is
    /// the launch of the spawn, or nothing.
    #[test]
    fn a_spawned_member_starts_with_the_launch_of_its_spawn() {
        let probe = World::new();
        let mut all: Vec<Option<(&str, String)>> = vec![None];
        for t in ["intents", "member_launch", "lineage"] {
            all.extend(indexes(&probe.h, t).into_iter().map(|i| Some((t, i))));
        }
        let mut started = 0;
        for restart in [false, true] {
            for index in &all {
                let case = format!("{index:?} restart {restart}");
                let mut w = World::new();
                w.spawn("a", "y");
                if let Some((t, i)) = index {
                    let ids = w.rows(&format!(
                        "SELECT CAST(rowid AS TEXT) FROM {t} WHERE member_id = 'y'"
                    ));
                    let Some(id) = ids.first() else {
                        continue;
                    };
                    lose(&w.h, i, t, id.parse().unwrap());
                }
                if restart {
                    match w.h.restart() {
                        Ok(h) => w.h = h,
                        Err(_) => continue,
                    }
                    if !w.served() {
                        continue;
                    }
                    w.attach("a");
                }
                let r = w.call("a", "driver.intents", &json!({"swarm_id": SWARM}));
                let Ok(r) = r else {
                    continue;
                };
                let of: Vec<&Value> = r["intents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|i| i["member_id"] == "y")
                    .collect();
                assert!(of.len() <= 1, "{case}: {of:?}");
                let Some(i) = of.first() else {
                    continue;
                };
                assert_eq!(i["launch_digest"], json!(digest("bb")), "{case}");
                let p = json!({"swarm_id": SWARM, "operation_id": w.op(), "member_id": "y",
                    "intent_id": i["intent_id"], "binding": agent("agent-y")});
                let b = w.call("a", "session.bind", &p).map(drop);
                if b.is_err() {
                    continue;
                }
                let got = w.reset("y");
                started += u32::from(got.is_ok());
                assert!(
                    got.is_err() || got == Ok("bb".repeat(32)),
                    "{case}: {got:?}"
                );
            }
        }
        // Without damage it starts, and some lost rows change nothing.
        assert!(started >= 2, "{started}");
    }
}
