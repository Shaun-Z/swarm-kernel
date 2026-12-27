//! HANDED-BACK-SESSIONS with A-2 (verifier): a session belongs to one period of authority
//! of its Swarm, and a member of the policy ends completely (SPEC §14.8 to §14.10, §15.4,
//! §15.9). `sequences` compares the kernel with a small model of who is a member and which
//! session is current. The other tests take one transaction each. SQLite only, no Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::OfflineRequest;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::in_parts;
    use swarm_kernel_testkit::parts::Part;
    use swarm_kernel_testkit::session_rows::{
        COUNT_EPOCHS, EVERY_SESSION, ended, reopened, replaced,
    };
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    /// A second Swarm with the same drivers, member names and native sessions.
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// The error code and reason of a refused request.
    type Refused = (String, String);

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "w",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    /// The driver of a member, as its label: `bob` has another one than the rest.
    fn driver_of(member: &str) -> &'static str {
        if member == "bob" { "b" } else { "a" }
    }

    fn binding(member: &str) -> Value {
        json!({"kind": "paseo", "handle": format!("agent-{member}")})
    }

    /// What the model knows of a member.
    #[derive(Clone, Debug, Default)]
    struct Member {
        /// In the policy.
        configured: bool,
        /// The parent of its live generation.
        parent: Option<String>,
        /// Its current session.
        session: Option<Value>,
    }

    struct World {
        h: Harness<SqliteStore>,
        n: u32,
        kernel: bool,
        members: BTreeMap<String, Member>,
        /// Every session there ever was: its member, and why it ended.
        sessions: BTreeMap<String, (String, Value, Option<&'static str>)>,
        /// Every delivery that a driver was given in the current period.
        given: BTreeSet<String>,
        /// Those of an earlier period.
        before: BTreeSet<String>,
        /// The sessions with a credential.
        trusted: BTreeSet<String>,
        /// Everybody who was a member once.
        ever: BTreeSet<String>,
        what: String,
    }

    fn session_id(session: &Value) -> String {
        session["session_id"].as_str().unwrap().to_owned()
    }

    impl World {
        /// `lead` and `dora` may spawn, `bob` may not. `dora` spawned `x`, which spawned `y`.
        fn new() -> Self {
            let mut w = Self::with(&json!({"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}));
            for who in ["a", "b"] {
                w.attach(who);
            }
            w.spawn();
            w.spawn();
            w
        }

        /// Handed back. The sessions are open, as a repair leaves rows that the hand-back
        /// could not read (SPEC §14.9 "Damage").
        fn native() -> Self {
            let mut w = Self::with(&json!({"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}));
            let last = w.prepare('b');
            w.finish(&last).unwrap();
            let open = reopened(&format!("swarm_id = '{SWARM}'"));
            assert_eq!(w.sql(&open), 3);
            w.kernel = false;
            w
        }

        fn with(authority: &Value) -> Self {
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM, OTHER], "operator": OP,
                    "capabilities": ["lifecycle"]})
            };
            let names = [("lead", "boss"), ("dora", "boss"), ("bob", "worker")];
            let configured: Vec<Value> = names
                .iter()
                .map(|(m, r)| json!({"member_id": m, "role_id": r, "pool": "p"}))
                .collect();
            let session = |n: usize, m: &str| {
                json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                    "epoch": 1, "member_id": m, "driver_id": if m == "bob" { B } else { A },
                    "binding": binding(m)})
            };
            let seeded: Vec<Value> = (names.iter().enumerate())
                .map(|(n, (m, _))| session(n, m))
                .collect();
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2, "orchestrator_member_id": "lead",
                    "roles": [
                        {"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                            {"capability": "team.message", "scope": "*"}]},
                        {"role_id": "worker",
                            "grants": [{"capability": "team.message", "scope": "*"}]}],
                    "members": configured,
                    "concurrency": {"pools": {"p": 64}, "expiry_minutes": 600},
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 9,
                        "max_depth": 3, "allowed_pools": ["p"]}},
                "authority": {SWARM: authority,
                    OTHER: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER], "capabilities": ["ext.paseo"]},
                    "a": driver(A), "b": driver(B)},
                "passphrases": ["operator"],
                "sessions": seeded});
            let h = authority_harness::<SqliteStore>(&f).unwrap();
            let mut w = Self {
                h,
                n: 0,
                kernel: authority["authority"] == "kernel",
                members: BTreeMap::new(),
                sessions: BTreeMap::new(),
                given: BTreeSet::new(),
                before: BTreeSet::new(),
                trusted: BTreeSet::new(),
                ever: BTreeSet::new(),
                what: "start".to_owned(),
            };
            for (n, (m, _)) in names.iter().enumerate() {
                let s = session(n, m);
                let s = json!({"session_id": s["session_id"], "epoch": 1});
                w.sessions
                    .insert(session_id(&s), ((*m).to_owned(), s.clone(), None));
                let member = Member {
                    configured: true,
                    parent: None,
                    session: Some(s),
                };
                w.members.insert((*m).to_owned(), member);
            }
            w.neighbour();
            w
        }

        /// The second Swarm: the same policy, sessions, used IDs, a credential and a message that may
        /// have arrived.
        fn neighbour(&mut self) {
            let db = self.db();
            for t in ["policies", "sessions", "used_members"] {
                let names = self.rows(&format!("SELECT name FROM pragma_table_info('{t}')"));
                let all: Vec<String> = names
                    .into_iter()
                    .map(|n| match n.as_str() {
                        "swarm" | "swarm_id" => format!("'{OTHER}'"),
                        "session_id" => "'sess_' || (4 + substr(session_id, 6, 1)) || \
                             substr(session_id, 7)"
                            .to_owned(),
                        _ => n,
                    })
                    .collect();
                let sql = format!("INSERT INTO {t} SELECT {} FROM {t}", all.join(", "));
                assert!(db.execute(&sql, []).unwrap() > 0);
            }
            let pin = |n: u32| {
                json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                    "epoch": 1})
            };
            let p = json!({"swarm_id": OTHER, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "other-attach"});
            for who in ["a", "b"] {
                self.done(who, "driver.attach", &p);
            }
            let p = json!({"swarm_id": OTHER, "from": pin(4), "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "other"});
            self.done("a", "message.send", &p);
            let p = json!({"swarm_id": OTHER, "session": pin(6)});
            self.done("b", "session.credential.issue", &p);
            let r = self.done("b", "driver.lease", &json!({"max": 8}));
            assert_eq!(r["leases"].as_array().unwrap().len(), 1);
            let l = &r["leases"][0];
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "uncertain", "reason": "turn_canceled"}});
            self.done("b", "driver.report", &p);
        }

        // -------------------------------------------------------------- requests

        fn db(&self) -> Connection {
            let file = self.h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = Connection::open(file).unwrap();
            db.pragma_update(None, "synchronous", "OFF").unwrap();
            db
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let db = self.db();
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// Every row of every table, as text; the audit log and the grants of the test are
        /// left out.
        fn dump(&self) -> Vec<String> {
            let names = self.rows(
                "SELECT name FROM sqlite_schema WHERE type = 'table'
                 AND name NOT LIKE 'sqlite%' AND name NOT IN ('audit', 'grants',
                 'approval_grants', 'operator_grants') ORDER BY name",
            );
            let mut out = Vec::new();
            for t in names {
                let columns = self.rows(&format!(
                    "SELECT 'quote(\"' || name || '\")' FROM pragma_table_info('{t}')"
                ));
                let sql = format!(
                    "SELECT '{t} ' || {} FROM \"{t}\" ORDER BY 1",
                    columns.join(" || ' ' || ")
                );
                out.extend(self.rows(&sql));
            }
            out
        }

        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, Refused> {
            let on = ConnectionId(match who {
                "a" => 1,
                "b" => 2,
                _ => 3,
            });
            let c = self.h.caller(who).unwrap().on(on);
            let r = self.h.call(&c, method, p);
            let text = String::from_utf8_lossy(&r.raw).into_owned();
            let what = &self.what;
            assert!(
                !text.contains("authority_changed"),
                "{what} {method}: {text}"
            );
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
            r.unwrap_or_else(|e| panic!("{}: {method} {p}: {e:?}", self.what))
        }

        /// The approval of the operator for `p`.
        fn approve(&mut self, method: &str, p: &Value) {
            self.n = self.n.wrapping_add(1);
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
                swarm: p.get("swarm_id").map(|_| SWARM.parse().unwrap()),
                operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
                request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
                facts_digest: Some(self.h.facts_digest(method, p)),
                issued_at: at,
                expires_at: WallMs(at.0.wrapping_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
        }

        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, Refused> {
            self.approve(method, p);
            self.call("operator", method, p)
        }

        fn op(&mut self) -> String {
            self.n = self.n.wrapping_add(1);
            format!("op-{}", self.n)
        }

        fn attach(&mut self, who: &str) {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": self.op()});
            self.done(who, "driver.attach", &p);
        }

        /// Runs `f` while the kernel has this `native` Swarm. So come its messages and
        /// leases, which no kernel gives a `native` Swarm (SPEC §14.2).
        fn under_the_kernel(&mut self, f: impl FnOnce(&mut Self)) {
            let host = self.h.to_kernel().unwrap();
            for who in ["a", "b"] {
                self.attach(who);
            }
            f(self);
            self.h.to_host(host).unwrap();
        }

        fn restart(self) -> Self {
            let h = self.h.restart().unwrap();
            let mut w = Self { h, ..self };
            if w.kernel {
                for who in ["a", "b"] {
                    w.attach(who);
                }
            }
            w
        }

        // ------------------------------------------------------------ the model

        fn is_member(&self, name: &str) -> bool {
            self.members.contains_key(name)
        }

        /// `x` or `y` of a live generation that no policy names.
        fn generated(&self) -> Vec<String> {
            let all = self.members.iter();
            all.filter(|(_, m)| !m.configured)
                .map(|(id, _)| id.clone())
                .collect()
        }

        fn over(&mut self, name: &str, why: &'static str) {
            if let Some(s) = self.members.get_mut(name).and_then(|m| m.session.take()) {
                self.sessions.get_mut(&session_id(&s)).unwrap().2 = Some(why);
            }
        }

        fn began(&mut self, name: &str, session: &Value) {
            self.over(name, "other");
            // Also one of an earlier holder of the name that an older kernel left open.
            for (m, _, end) in self.sessions.values_mut() {
                if m == name {
                    end.get_or_insert("other");
                }
            }
            let s = json!({"session_id": session["session_id"], "epoch": session["epoch"]});
            self.sessions
                .insert(session_id(&s), (name.to_owned(), s.clone(), None));
            self.members.get_mut(name).unwrap().session = Some(s);
        }

        /// The generation of `name` is over, and with it all below that no policy names.
        fn ended(&mut self, name: &str) {
            self.over(name, "other");
            self.members.remove(name);
            let below: Vec<String> = (self.members.iter())
                .filter(|(_, m)| !m.configured && m.parent.as_deref() == Some(name))
                .map(|(id, _)| id.clone())
                .collect();
            for id in below {
                self.ended(&id);
            }
        }

        /// Every open session of the Swarm is over.
        fn changed(&mut self) {
            // Also that of a member that a policy removed on a native Swarm.
            for (_, _, end) in self.sessions.values_mut() {
                end.get_or_insert("authority_changed");
            }
            for m in self.members.values_mut() {
                m.session = None;
            }
            let given = std::mem::take(&mut self.given);
            self.before.extend(given);
        }

        // ------------------------------------------------------------ the steps

        fn bind(&mut self, name: &str) -> Value {
            let who = driver_of(name);
            let r = self.done(who, "driver.intents", &json!({"swarm_id": SWARM}));
            let all = r["intents"].as_array().unwrap().clone();
            let of = |i: &&Value| i["member_id"] == name && i["kind"] == "create";
            let create = all.iter().find(of).unwrap_or_else(|| panic!("{all:?}"));
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "member_id": name,
                "intent_id": create["intent_id"], "binding": binding(name)});
            let r = self.done(who, "session.bind", &p);
            self.began(name, &r["session"]);
            r
        }

        /// Imitates the ledger of a kernel before schema 19, which kept no record of used
        /// IDs, so that the next spawn can give `name` to a second holder as that kernel did.
        /// The spawn records the ID again, as the upgrade of such a ledger does. That kernel did
        /// not ask the lineage and the sessions either: until [`Self::known_again`] they say
        /// `earlier`.
        fn unknown_as_to_an_older_kernel(&mut self, name: &str) {
            self.renamed(name, "earlier");
            let sql = format!(
                "DELETE FROM used_members WHERE swarm_id = '{SWARM}' AND member_id = '{name}'"
            );
            assert_eq!(self.sql(&sql), 1, "{}: {name} was not used", self.what);
        }

        fn renamed(&self, from: &str, to: &str) {
            for (table, column) in [
                ("lineage", "member_id"),
                ("sessions", "member"),
                ("past_sessions", "member"),
            ] {
                self.sql(&format!(
                    "UPDATE {table} SET {column} = '{to}'
                     WHERE swarm_id = '{SWARM}' AND {column} = '{from}'"
                ));
            }
        }

        /// After the spawn of the second holder of `name`: the first one has its name again, and
        /// the second is the next generation.
        fn known_again(&self, name: &str, op: &str) {
            let next = "(SELECT coalesce(max(generation), 0) + 1 FROM lineage
                WHERE member_id = 'earlier')";
            let own = format!("swarm_id = '{SWARM}' AND member_id = '{name}'");
            let last = format!("seq = (SELECT max(seq) FROM intents WHERE {own})");
            for (table, of) in [
                ("intents", format!("{own} AND {last}")),
                ("member_launch", own.clone()),
                ("lineage", own),
            ] {
                let sql = format!("UPDATE {table} SET generation = {next} WHERE {of}");
                let n = self.sql(&sql);
                assert!(n == 1 || table == "member_launch", "{}: {table}", self.what);
            }
            // The stored answer to the spawn says it too.
            let answer = format!(
                "UPDATE operations SET result = CAST(replace(CAST(result AS TEXT),
                     '\"generation\":1,', '\"generation\":' || {next} || ',') AS BLOB)
                 WHERE operation_id = '{op}'"
            );
            assert_eq!(self.sql(&answer), 1, "{}: its answer", self.what);
            self.renamed("earlier", name);
            self.sql(COUNT_EPOCHS);
        }

        /// `x`, or else `y`, under the member that is there and has a session.
        fn spawn(&mut self) -> bool {
            let Some(name) = ["x", "y"].into_iter().find(|n| !self.is_member(n)) else {
                return false;
            };
            let has = |w: &Self, m: &str| w.members.get(m).is_some_and(|m| m.session.is_some());
            let above = if name == "y" { "x" } else { "dora" };
            let parent = if has(self, above) { above } else { "lead" };
            if !has(self, parent) {
                return false;
            }
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "operation_id": op,
                "parent": self.members[parent].session, "member_id": name,
                "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": op, "binding_kind": "paseo", "pool": "p"});
            // A name that somebody had before names the same member for good (MEMBER-ID). Only
            // the ledger of an older kernel has it a second time.
            let used = format!(
                "SELECT member_id FROM used_members
                 WHERE swarm_id = '{SWARM}' AND member_id = '{name}'"
            );
            let again = self.sessions.values().any(|(m, ..)| m == name);
            if again {
                let before = self.dump();
                let r = self.call("a", "member.spawn", &p).unwrap_err();
                assert_eq!(
                    r,
                    ("conflict".into(), "member_exists".into()),
                    "{}",
                    self.what
                );
                assert!(self.dump() == before, "{}: a refused spawn", self.what);
                self.unknown_as_to_an_older_kernel(name);
            }
            assert_eq!(self.done("a", "member.spawn", &p)["outcome"], "admitted");
            if again {
                self.known_again(name, p["operation_id"].as_str().unwrap());
            }
            assert_eq!(
                self.rows(&used),
                [name],
                "{}: not recorded again",
                self.what
            );
            let member = Member {
                parent: Some(parent.to_owned()),
                ..Member::default()
            };
            self.members.insert(name.to_owned(), member);
            let r = self.bind(name);
            assert_eq!(r.get("revoked"), None, "{}: {r}", self.what);
            true
        }

        fn policy(&mut self) -> (Value, Value) {
            let r = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            (r["policy"].clone(), r["revision"].clone())
        }

        /// The policy with `add` and without `out`; on `kernel` with `plan`.
        fn commit(&mut self, add: &[Value], out: &str, plan: &Value) -> Result<Value, Refused> {
            let (mut policy, revision) = self.policy();
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| m["member_id"] != out);
            members.extend(add.iter().cloned());
            let mut p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": self.op()});
            if self.kernel {
                p["plan"] = plan.clone();
            }
            self.gated("policy.commit", &p)
        }

        /// The policy takes `x` over; with `out` the same commit removes that member.
        fn adopt(&mut self, out: &str) -> bool {
            if self.members.get("x").is_none_or(|m| m.configured) || !self.may_remove(out) {
                return false;
            }
            let x = json!({"member_id": "x", "role_id": "boss", "pool": "p"});
            let plan = self.archive(out);
            self.commit(&[x], out, &plan)
                .unwrap_or_else(|e| panic!("{}: {e:?}", self.what));
            self.members.get_mut("x").unwrap().configured = true;
            self.gone(out);
            true
        }

        fn may_remove(&self, name: &str) -> bool {
            name.is_empty() || self.members.get(name).is_some_and(|m| m.configured)
        }

        fn archive(&mut self, name: &str) -> Value {
            let session = self.members.get(name).and_then(|m| m.session.clone());
            match session {
                Some(s) if self.kernel => json!([{"action": "archive", "member_id": name,
                    "replay_key": self.op(), "expected_session": s}]),
                _ => json!([]),
            }
        }

        fn gone(&mut self, name: &str) {
            if name.is_empty() {
                return;
            }
            if self.kernel {
                self.ended(name);
            } else {
                // Its session ends there too (H1-6 part 5), also one that an older kernel left
                // open, and nothing below it.
                self.over(name, "other");
                for (m, _, end) in self.sessions.values_mut() {
                    if m == name {
                        end.get_or_insert("other");
                    }
                }
                self.members.remove(name);
            }
        }

        fn remove(&mut self, name: &str) -> bool {
            if !self.may_remove(name) {
                return false;
            }
            let plan = self.archive(name);
            self.commit(&[], name, &plan)
                .unwrap_or_else(|e| panic!("{}: {e:?}", self.what));
            self.gone(name);
            true
        }

        /// The first configured member without a session gets one.
        /// The driver ends the session of a member that stays, so that a change of authority
        /// also finds a configured member without one.
        fn end(&mut self, name: &str) -> bool {
            let Some(session) = self.members[name].session.clone() else {
                return false;
            };
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "session": session,
                "reason": "lost"});
            let r = self.done(driver_of(name), "session.end", &p);
            assert_eq!(r, json!({"ended": true}), "{}", self.what);
            self.over(name, "other");
            true
        }

        /// The policy names `dora` again.
        fn name_again(&mut self) -> bool {
            let open = |(m, _, end): &(String, Value, Option<&str>)| m == "dora" && end.is_none();
            // On `kernel` only an older kernel left her a session: SPEC §15.4 says what then.
            if self.is_member("dora") || self.kernel && self.sessions.values().any(open) {
                return false;
            }
            let dora = json!({"member_id": "dora", "role_id": "boss", "pool": "p"});
            let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": "dora", "replay_key": self.op(),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
            self.commit(&[dora], "", &plan)
                .unwrap_or_else(|e| panic!("{}: {e:?}", self.what));
            let member = Member {
                configured: true,
                ..Member::default()
            };
            self.members.insert("dora".to_owned(), member);
            if self.kernel {
                let r = self.bind("dora");
                assert_eq!(r.get("revoked"), None, "{}: {r}", self.what);
            }
            true
        }

        /// The ledger as an older kernel leaves it after the same change: the last session of
        /// every member is open unless the change bound a new one.
        fn as_an_older_kernel(&mut self) {
            let last = format!(
                "swarm_id = '{SWARM}' AND end_reason = 'authority_changed'
                 AND epoch = (SELECT max(epoch) FROM {EVERY_SESSION} AS l
                    WHERE l.swarm_id = past_sessions.swarm_id
                    AND l.member = past_sessions.member)"
            );
            let open = self.rows(&format!(
                "SELECT session_id FROM past_sessions WHERE {last}"
            ));
            self.sql(&reopened(&last));
            for id in open {
                let (name, pin, end) = self.sessions.get_mut(&id).unwrap();
                *end = None;
                // A configured member works on with it (SPEC §15.4).
                let of = self.members.get_mut(name).filter(|m| m.configured);
                if let Some(m) = of.filter(|_| self.kernel) {
                    m.session = Some(pin.clone());
                }
            }
        }

        fn create(&mut self) -> bool {
            let none = |m: &Member| m.configured && m.session.is_none();
            let Some(name) = (self.members.iter()).find_map(|(n, m)| none(m).then(|| n.clone()))
            else {
                return false;
            };
            let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": name, "replay_key": self.op(),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
            self.commit(&[], "", &plan)
                .unwrap_or_else(|e| panic!("{}: {name} {e:?}", self.what));
            let r = self.bind(&name);
            assert_eq!(r.get("revoked"), None, "{}: {r}", self.what);
            true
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

        fn begin_hand_back(&mut self) -> Value {
            let p = self.switch_params(&json!({"to": "native", "native_mode": "off",
                "drain_timeout_ms": 60_000, "host": host()}));
            let t = self.gated("paseo.swarm.mode.begin", &p).unwrap();
            json!({"operation_id": self.op(), "transition_id": t["transition_id"]})
        }

        fn offline_request(&mut self) -> OfflineRequest {
            // Read from the ledger, as `swarm downgrade prepare` does: a running kernel may
            // have marked the Swarm.
            let p = self.rows(&format!(
                "SELECT json_object('swarm_id', a.swarm_id, 'native_mode', 'off',
                    'expected_mode_revision', e.mode_revision,
                    'expected_policy_revision', p.revision,
                    'expected_lineage_revision', a.lineage_revision,
                    'expected_placement_revision', a.placement_revision,
                    'expected_driver_epoch', a.driver_epoch)
                 FROM swarm_authority AS a JOIN policies AS p USING (swarm_id)
                     JOIN paseo_swarms AS e USING (swarm_id)
                 WHERE a.swarm_id = '{SWARM}'"
            ));
            let mut p: Value = serde_json::from_str(&p[0]).unwrap();
            p["operation_id"] = json!(self.op());
            OfflineRequest {
                operator: OP.parse().unwrap(),
                params: serde_json::from_value(p).unwrap(),
                request_digest: [1; 32],
            }
        }

        /// The members to import, with their parents.
        fn imports(&self) -> Vec<(String, String)> {
            let of = |id: &str| self.members[id].parent.clone().unwrap();
            let here = |p: String| if self.is_member(&p) { p } else { "lead".into() };
            let all = self.generated().into_iter();
            all.map(|id| (id.clone(), here(of(&id)))).collect()
        }

        /// The `import`ed members in the policy.
        fn added(import: &[(String, String)]) -> Vec<Value> {
            let of = |(id, parent): &(String, String)| {
                json!({"member_id": id, "role_id": "boss", "pool": "p",
                    "parent_member_id": parent})
            };
            import.iter().map(of).collect()
        }

        /// The begin of the switch, and the params of its commit.
        fn begin_take_over(&mut self, import: bool, bound: bool) -> Value {
            let import = if import { self.imports() } else { Vec::new() };
            if !import.is_empty() {
                self.commit(&Self::added(&import), "", &Value::Null)
                    .unwrap();
            }
            let ids: Vec<String> = import.iter().map(|(id, _)| id.clone()).collect();
            let (mut policy, _) = self.policy();
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| m.get("parent_member_id").is_none());
            let kept: Vec<String> = members
                .iter()
                .map(|m| m["member_id"].as_str().unwrap().to_owned())
                .collect();
            let resulting: PolicyWire = serde_json::from_value(policy).unwrap();
            let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
            let p = self.switch_params(&json!({"to": "kernel",
                "manifest_digest": none.as_str(), "manifest_count": 0, "import": ids,
                "parentless_generated": [],
                "placement": {"project_ref": "p", "workspace_ref": "w"},
                "resulting_policy_digest": resulting.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [A, B], "last_native_seq": 0,
                "drain_timeout_ms": 60_000, "host": host()}));
            let t = self.gated("paseo.swarm.mode.begin", &p).unwrap();
            let bindings: Vec<Value> = kept
                .iter()
                .chain(&ids)
                .filter(|m| bound || *m == "lead")
                .map(|m| {
                    let d = if driver_of(m) == "b" { B } else { A };
                    json!({"member_id": m, "driver_id": d, "binding": binding(m)})
                })
                .collect();
            json!({"operation_id": self.op(), "transition_id": t["transition_id"],
                "bindings": bindings})
        }

        /// The model after the commit of the switch, whose answer is `r`.
        fn taken_over(&mut self, p: &Value, r: &Value) {
            let imports = self.imports();
            self.changed();
            self.kernel = true;
            let live: BTreeSet<String> = self
                .rows("SELECT member_id FROM lineage WHERE state <> 'terminated'")
                .into_iter()
                .collect();
            for id in self.generated() {
                self.members.remove(&id);
            }
            for m in self.members.values_mut() {
                m.parent = None;
            }
            for (id, parent) in imports {
                if live.contains(&id) {
                    let m = Member {
                        parent: Some(parent),
                        ..Member::default()
                    };
                    self.members.insert(id, m);
                }
            }
            let all = r["sessions"].as_array().unwrap();
            assert_eq!(all.len(), p["bindings"].as_array().unwrap().len());
            for s in all {
                self.began(s["member_id"].as_str().unwrap(), &s["session"]);
            }
            for who in ["a", "b"] {
                self.attach(who);
            }
        }

        /// One step of a sequence; `false` when it means nothing here.
        fn step(mut self, step: char) -> Option<Self> {
            if step.is_ascii_uppercase() {
                let mut w = self.step(step.to_ascii_lowercase())?;
                w.what.push('*');
                w.as_an_older_kernel();
                w.check();
                return Some(w);
            }
            self.what.push(' ');
            self.what.push(step);
            let intents = "SELECT intent_id FROM intents ORDER BY 1";
            let issued = self.rows(intents);
            let others = self.of_the_other();
            let did = match step {
                // On the kernel only.
                's' | 'c' | 'e' | 'b' | 'o' if !self.kernel => false,
                // On the native host only.
                'n' | 'i' | 'k' if self.kernel => false,
                's' => self.spawn(),
                'c' => self.create(),
                'a' => self.adopt(""),
                'd' => self.adopt("dora"),
                'r' => self.remove("dora"),
                'x' => self.remove("x"),
                'e' => self.end("bob"),
                'g' => self.name_again(),
                't' => {
                    self = self.restart();
                    true
                }
                'b' => {
                    let p = self.begin_hand_back();
                    self.h.clock.advance(60_000);
                    let r = self.done("operator", "paseo.swarm.mode.commit", &p);
                    self.changed();
                    self.kernel = false;
                    self.record(&r["handback_id"]);
                    true
                }
                'o' => {
                    let request = self.offline_request();
                    let r = swarm_kernel_testkit::harness::offline_downgrade(
                        &mut self.h.service,
                        &request,
                        1,
                    )
                    .unwrap();
                    let text = serde_json::to_string(&r).unwrap();
                    assert!(!text.contains("_changed"), "{}: {text}", self.what);
                    self.changed();
                    self.kernel = false;
                    let id = self
                        .rows("SELECT max(handback_id) FROM paseo_handbacks")
                        .remove(0);
                    self.record(&json!(id));
                    true
                }
                'n' | 'i' | 'k' => {
                    let p = self.begin_take_over(step != 'n', step == 'k');
                    let r = self.done("operator", "paseo.swarm.mode.commit", &p);
                    self.taken_over(&p, &r);
                    true
                }
                _ => unreachable!("{step}"),
            };
            if !did {
                return None;
            }
            if "bonik".contains(step) {
                assert_eq!(self.rows(intents), issued, "{}: intents", self.what);
            }
            // A start drops the attachments of every Swarm, and the harness adds a row.
            if step != 't' {
                let now = self.of_the_other();
                let new: Vec<&String> = now.iter().filter(|r| !others.contains(r)).collect();
                assert!(now == others, "{}: the other Swarm: {new:?}", self.what);
            }
            self.check();
            Some(self)
        }

        /// The hand-back record as the plugin's 0.3 client reads it.
        fn record(&mut self, id: &Value) {
            for part in ["header", "policy", "lineage", "intents", "deliveries"] {
                let p = json!({"swarm_id": SWARM, "handback_id": id, "part": part});
                let r = self.call("operator", "paseo.swarm.handback.get", &p);
                let r = r.unwrap_or_else(|e| panic!("{}: {part} {e:?}", self.what));
                for d in r["deliveries"].as_array().into_iter().flatten() {
                    let reason = d["reason"].as_str().unwrap_or("switch_abandoned");
                    let known = ["switch_abandoned", "downgraded"];
                    assert!(known.contains(&reason), "{}: {d}", self.what);
                }
            }
        }

        fn of_the_other(&self) -> Vec<String> {
            let all = self.dump().into_iter();
            all.filter(|r| r.contains(OTHER)).collect()
        }

        // ----------------------------------------------------------- the checks

        fn check(&mut self) {
            let what = self.what.clone();
            // The sessions: who has one, and why the others ended.
            let sql = format!(
                "SELECT session_id || ' ' || member || ' ' ||
                 CASE WHEN ended_at IS NULL AND replaced_at IS NULL THEN 'open'
                 WHEN end_reason IS 'authority_changed' THEN 'authority_changed'
                 ELSE 'other' END FROM {EVERY_SESSION} AS s WHERE swarm_id = '{SWARM}' ORDER BY 1"
            );
            let expected: Vec<String> = (self.sessions.iter())
                .map(|(id, (m, _, end))| format!("{id} {m} {}", end.unwrap_or("open")))
                .collect();
            assert_eq!(self.rows(&sql), expected, "{what}: sessions");
            // No credential outlives its session.
            let live = "SELECT c.member FROM credentials c JOIN past_sessions s
                USING (session_id) WHERE c.state = 'live' AND s.ended_at IS NOT NULL";
            assert!(self.rows(live).is_empty(), "{what}: credentials");
            // What a driver was given before the change is stranded while it is open.
            let open = "SELECT delivery_id FROM deliveries WHERE stranded = 0
                AND state IN ('queued', 'dispatching', 'uncertain')";
            for id in self.rows(open) {
                assert!(!self.before.contains(&id), "{what}: {id} not stranded");
            }
            if !self.kernel {
                return;
            }
            let live: BTreeSet<String> = self
                .rows("SELECT member_id FROM lineage WHERE state <> 'terminated'")
                .into_iter()
                .collect();
            let of: BTreeSet<String> = (self.members.iter())
                .filter(|(_, m)| m.parent.is_some())
                .map(|(id, _)| id.clone())
                .collect();
            assert_eq!(live, of, "{what}: generations");
            // Nothing waits for or from somebody who is not a member.
            let waits = "SELECT DISTINCT name FROM (SELECT sender AS name, state FROM deliveries
                UNION ALL SELECT recipient, state FROM deliveries)
                WHERE state IN ('queued', 'dispatching')";
            for name in self.rows(waits) {
                assert!(self.is_member(&name), "{what}: a message of {name} waits");
            }
            self.archives();
            self.talk();
            self.ever.extend(self.members.keys().cloned());
        }

        /// The drivers end the native sessions that they are told to end.
        fn archives(&mut self) {
            for who in ["a", "b"] {
                let r = self.done(who, "driver.intents", &json!({"swarm_id": SWARM}));
                for i in r["intents"].as_array().unwrap() {
                    if i["kind"] == "archive" {
                        let p = json!({"intent_id": i["intent_id"],
                            "lease_epoch": i["lease_epoch"], "outcome": {"kind": "done"}});
                        self.done(who, "driver.intent_report", &p);
                    }
                }
            }
        }

        fn send(&mut self, from: &str, pin: &Value, to: &str) -> Result<Value, Refused> {
            let p = json!({"swarm_id": SWARM, "from": pin, "to": to, "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": self.op()});
            self.call(driver_of(from), "message.send", &p)
        }

        /// Only the current sessions can send. Then the drivers take some of the messages:
        /// of these one lease lapses and one stays open.
        fn talk(&mut self) {
            let what = self.what.clone();
            for (id, (m, pin, end)) in self.sessions.clone() {
                let to = if m == "lead" { "bob" } else { "lead" };
                let current = self.members.get(&m).and_then(|m| m.session.as_ref()) == Some(&pin);
                if end.is_some() || !current {
                    let r = self.send(&m, &pin, to);
                    assert!(r.is_err(), "{what}: {m} {id} ({end:?}) sends: {r:?}");
                } else {
                    // Every member has the grant: a generated one from its parent, one that a
                    // policy adopted from its Role alone, also when that parent is gone
                    // (SPEC §14.8). `bob` is always there.
                    let r = self.send(&m, &pin, to);
                    assert!(r.is_ok(), "{what}: {m} {id} cannot send: {r:?}");
                    if self.trusted.insert(id.clone()) {
                        let p = json!({"swarm_id": SWARM, "session": pin});
                        let r = self.call(driver_of(&m), "session.credential.issue", &p);
                        assert!(r.is_ok(), "{what}: {m} {id} gets no credential: {r:?}");
                    }
                }
            }
            let lead = self.members["lead"].session.clone();
            if let Some(pin) = lead {
                for (to, m) in self.members.clone() {
                    if to == "lead" {
                        continue;
                    }
                    // An imported member without a binding is `admitted` (SPEC §14.3).
                    let receives = m.configured || m.session.is_some();
                    let r = self.send("lead", &pin, &to);
                    assert_eq!(r.is_ok(), receives, "{what}: to {to}: {r:?}");
                }
            }
            for lapse in [true, false] {
                for who in ["a", "b"] {
                    self.lease(who, 2);
                }
                if lapse {
                    self.h.clock.advance(180_000);
                    self.h.tick().unwrap();
                }
            }
        }

        fn lease(&mut self, who: &str, max: u32) -> usize {
            let r = self.done(who, "driver.lease", &json!({"max": max}));
            let all = r["leases"].as_array().unwrap().clone();
            for l in &all {
                let id = l["delivery_id"].as_str().unwrap();
                assert!(
                    !self.before.contains(id),
                    "{}: {id} goes out in a second period",
                    self.what
                );
                let to = l["recipient"]["session"]["session_id"].as_str().unwrap();
                let end = self.sessions[to].2;
                assert_eq!(end, None, "{}: {id} goes to {to}", self.what);
                self.given.insert(id.to_owned());
            }
            all.len()
        }

        /// The end of a sequence: nothing of an earlier period goes out, also when the
        /// operator asks for it.
        fn last(&mut self) {
            if !self.kernel {
                return;
            }
            for id in self.rows("SELECT delivery_id FROM deliveries WHERE state = 'uncertain'") {
                let p = json!({"swarm_id": SWARM, "delivery_id": id, "action": "requeue",
                    "accept_duplicate": true, "operation_id": self.op()});
                let r = self.gated("delivery.resolve", &p);
                if self.before.contains(&id) {
                    let no = ("conflict".to_owned(), "owner_changed".to_owned());
                    assert_eq!(r.err(), Some(no), "{}: requeue of {id}", self.what);
                }
            }
            for who in ["a", "b"] {
                while self.lease(who, 64) > 0 {}
            }
        }
    }

    /// Runs the sequence; `false` when one of its steps means nothing.
    fn sequence(native: bool, steps: &str) -> bool {
        let mut w = if native {
            World::native()
        } else {
            World::new()
        };
        w.what = format!("{} {steps}:", if native { "native" } else { "kernel" });
        if !native {
            w.check();
        }
        for s in steps.chars() {
            match w.step(s) {
                Some(next) => w = next,
                None => return false,
            }
        }
        w.last();
        // Every start reads the ledger that an honest history leaves as a sound one.
        let w = w.restart();

        let served = w.h.service.is_served(&SWARM.parse().unwrap());
        assert!(served, "{}: marked", w.what);
        true
    }

    /// Every sequence of up to `most` steps that ends with a full one; a sequence with a
    /// step that means nothing is left out, and with it everything that begins so.
    fn sequences(native: bool, most: usize) -> Vec<String> {
        sequences_of("scadrxegtbonik", native, most)
    }

    fn sequences_of(steps: &str, native: bool, most: usize) -> Vec<String> {
        let all = std::env::var("VERIFIER_STEPS").unwrap_or_else(|_| steps.to_owned());
        let mut out = Vec::new();
        let mut now = vec![String::new()];
        for n in 0..most {
            let mut next = Vec::new();
            for s in &now {
                for c in all.chars() {
                    let s = format!("{s}{c}");
                    // Cheap: what the letters alone rule out.
                    let mut kernel = !native;
                    let mut fits = true;
                    for c in s.chars() {
                        fits &= match c {
                            's' | 'c' | 'e' | 'b' | 'o' | 'B' => kernel,
                            'n' | 'i' | 'k' | 'N' => !kernel,
                            _ => true,
                        };
                        kernel = match c {
                            'b' | 'o' | 'B' => false,
                            'n' | 'i' | 'k' | 'N' => true,
                            _ => kernel,
                        };
                    }
                    let twice = [
                        "tt", "dr", "aa", "dd", "rr", "xx", "da", "rd", "ad", "ee", "gg",
                    ];
                    if fits && !twice.iter().any(|t| s.ends_with(t)) {
                        next.push(s);
                    }
                }
            }
            now = next;
            if n.wrapping_add(1) == most {
                out.extend(now.iter().cloned());
            }
        }
        out
    }

    /// The part of `VERIFIER_PART`, "0/1" when it is not set.
    fn part<T>(cases: Vec<T>) -> Vec<T> {
        let of = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/1".to_owned());
        let (n, all) = of.split_once('/').unwrap();
        let (n, all): (usize, usize) = (n.parse().unwrap(), all.parse().unwrap());
        let cases = cases.into_iter().enumerate();
        cases
            .filter(|(i, _)| i.checked_rem(all) == Some(n))
            .map(|(_, c)| c)
            .collect()
    }

    /// Runs the cases on four threads, or `VERIFIER_THREADS`, and names every one that fails.
    /// Many worlds in one process slow each other down; for a long sweep take one thread and
    /// many processes with `VERIFIER_PART`.
    fn sweep<T: Sync>(cases: &[T], of: impl Fn(&T) -> Result<bool, String> + Sync) -> usize {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results = std::sync::Mutex::new((0_usize, Vec::new()));
        let threads = std::env::var("VERIFIER_THREADS").map_or(4, |n| n.parse().unwrap());
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    loop {
                        let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(case) = cases.get(n) else { return };
                        let run = std::panic::AssertUnwindSafe(|| of(case));
                        let r = std::panic::catch_unwind(run).unwrap_or_else(|e| {
                            let text = e.downcast_ref::<String>().cloned();
                            Err(text.unwrap_or_else(|| "panic".to_owned()))
                        });
                        let mut all = results.lock().unwrap();
                        match r {
                            Ok(did) => all.0 = all.0.wrapping_add(usize::from(did)),
                            Err(e) => all.1.push(e),
                        }
                    }
                });
            }
        });
        let (did, mut failed) = results.into_inner().unwrap();
        failed.sort();
        assert!(
            failed.is_empty(),
            "{} of {} failed:\n{}",
            failed.len(),
            cases.len(),
            failed.join("\n")
        );
        did
    }

    fn all_sequences(native: bool, most: usize, p: Part) {
        let cases = p.take(part(sequences(native, most)));
        let did = sweep(&cases, |s| Ok(sequence(native, s)));
        println!("{did} of {} sequences", cases.len());
    }

    /// `VERIFIER_ALL=1` takes one step more.
    fn steps(few: usize) -> usize {
        few.wrapping_add(usize::from(std::env::var("VERIFIER_ALL").is_ok()))
    }

    /// The one sequence of `VERIFIER_SEQUENCE`, for example `bk`; from a native Swarm when it
    /// begins with a switch.
    #[test]
    fn one_sequence() {
        let steps = std::env::var("VERIFIER_SEQUENCE").unwrap_or_else(|_| "bk".to_owned());
        assert!(sequence(steps.starts_with(['n', 'i', 'k']), &steps));
    }

    fn who_can_act_after_any_sequence_of_changes(p: Part) {
        all_sequences(false, steps(3), p);
    }

    in_parts!(who_can_act_after_any_sequence_of_changes: part_0 part_1 part_2 part_3 part_4);

    fn who_can_act_after_any_sequence_from_a_native_swarm(p: Part) {
        all_sequences(true, steps(3), p);
    }

    in_parts!(who_can_act_after_any_sequence_from_a_native_swarm: part_0 part_1);

    // ------------------------------------------------------------ one transaction

    const CHANGES: [char; 4] = ['b', 'o', 'n', 'k'];

    /// A Swarm just before the change `how`: for a hand-back the one of `new` with messages
    /// under way, for a switch one that was never under the kernel.
    fn before(how: char) -> World {
        let mut w = if "bo".contains(how) {
            World::new()
        } else {
            World::native()
        };
        w.what = format!("{how}:");
        if w.kernel {
            w.check();
        }
        w
    }

    /// What is left to do after everything that comes first: the commit, or the whole
    /// offline command.
    enum Last {
        Commit(Value),
        Offline(Box<OfflineRequest>),
    }

    /// Whether the change gives `name` a new session.
    fn binds(last: &Last, name: &str) -> bool {
        let Last::Commit(p) = last else { return false };
        let all = p["bindings"].as_array();
        all.is_some_and(|all| all.iter().any(|b| b["member_id"] == name))
    }

    impl World {
        fn prepare(&mut self, how: char) -> Last {
            match how {
                'b' => {
                    let p = self.begin_hand_back();
                    self.h.clock.advance(60_000);
                    Last::Commit(p)
                }
                'o' => Last::Offline(Box::new(self.offline_request())),
                _ => Last::Commit(self.begin_take_over(how != 'n', how == 'k')),
            }
        }

        /// The same beside the damage of the statement `lose`, which `repair` takes back. An
        /// import gives used names again, so its policy waits for the repair unless the row is
        /// `over` (MEMBER-ID). A `gap` in the epochs of a member of this Swarm marks it (SPEC
        /// §15.4), whether the row is over or not. Then the damage is back for the switch.
        fn prepare_beside(
            mut self,
            how: char,
            (lose, repair): (&str, &str),
            over: bool,
            gap: bool,
        ) -> (Self, Last) {
            let import = self.imports();
            if over && !gap || how != 'k' || import.is_empty() {
                let last = self.prepare(how);
                return (self, last);
            }
            let before = self.dump();
            let r = self.commit(&Self::added(&import), "", &Value::Null);
            let no = ("corrupt_store".into(), String::new());
            assert_eq!(r, Err(no), "{}", self.what);
            assert!(self.dump() == before, "{}: changed", self.what);
            let served = self.h.service.is_served(&SWARM.parse().unwrap());
            assert_eq!(served, !gap, "{}: marked", self.what);
            assert_eq!(self.sql(repair), 1, "{}", self.what);
            if gap {
                self = self.restart();
            }
            let last = self.prepare(how);
            assert_eq!(self.sql(lose), 1, "{}", self.what);
            (self, last)
        }

        fn finish(&mut self, last: &Last) -> Result<Value, String> {
            match last {
                // As the plugin's 0.3 client asks for it.
                Last::Commit(p) => (self.call("operator", "paseo.swarm.mode.commit", p))
                    .map_err(|(code, reason)| format!("{code} {reason}")),
                Last::Offline(r) => match swarm_kernel_testkit::harness::offline_downgrade(
                    &mut self.h.service,
                    r,
                    1,
                ) {
                    Ok(r) => Ok(serde_json::to_value(&r).unwrap()),
                    Err(e) => Err(format!("{e:?}")),
                },
            }
        }

        /// The model after the change, and the checks.
        fn changed_by(&mut self, how: char, last: &Last, r: &Value) {
            match last {
                Last::Commit(p) if "nk".contains(how) => self.taken_over(p, r),
                _ => {
                    self.changed();
                    self.kernel = false;
                }
            }
            self.check();
        }

        /// How many rows the last statement of `sql` changed. For a move from one session table
        /// to the other that is how many rows moved.
        fn sql(&self, sql: &str) -> u64 {
            let db = self.db();
            let off = "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF";
            db.execute_batch(off).unwrap();
            db.execute_batch(sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
            db.changes()
        }
    }

    /// The begin of a switch, its settle and its abort, and a commit that is refused, end no
    /// session and strand nothing.
    #[test]
    fn nothing_ends_before_the_commit() {
        for how in ['b', 'n', 'k'] {
            let mut w = before(how);
            let state = |w: &World| {
                let mut all = w.rows(&format!(
                    "SELECT quote(session_id) || quote(ended_at) FROM {EVERY_SESSION} AS s"
                ));
                all.extend(w.rows("SELECT delivery_id || state || stranded FROM deliveries"));
                all.extend(w.rows("SELECT credential_id || state FROM credentials"));
                all
            };
            let first = state(&w);
            let Last::Commit(p) = (match how {
                // The drain is not over yet.
                'b' => Last::Commit(w.begin_hand_back()),
                _ => w.prepare(how),
            }) else {
                unreachable!()
            };
            assert_eq!(state(&w), first, "{how}: begin");
            if how == 'b' {
                let r = w.call("operator", "paseo.swarm.mode.commit", &p);
                let no = ("conflict".to_owned(), "drain_pending".to_owned());
                assert_eq!(r.err(), Some(no));
            } else {
                let mut bad = p.clone();
                let ghost = json!({"member_id": "ghost", "driver_id": A,
                    "binding": binding("ghost")});
                bad["bindings"].as_array_mut().unwrap().push(ghost);
                let r = w.call("operator", "paseo.swarm.mode.commit", &bad);
                assert!(r.is_err(), "{how}: {r:?}");
            }
            assert_eq!(state(&w), first, "{how}: refused commit");
            let abort = json!({"transition_id": p["transition_id"], "operation_id": "abort",
                "reason": "test"});
            w.done("operator", "paseo.swarm.mode.abort", &abort);
            assert_eq!(state(&w), first, "{how}: abort");
            w.check();
            w = w.restart();
            w.what.push_str(" restart");
            w.check();
        }
    }

    /// The same request once more gives the first answer and does nothing.
    #[test]
    fn a_repeated_change_does_nothing() {
        for how in CHANGES {
            let mut w = before(how);
            let last = w.prepare(how);
            let first = w.finish(&last).unwrap();
            let after = w.dump();
            w.h.clock.advance(1_000);
            assert_eq!(w.finish(&last).unwrap(), first, "{how}");
            assert_eq!(w.dump(), after, "{how}");
            w.changed_by(how, &last, &first);
        }
    }

    /// A write that fails anywhere in the transaction undoes all of it, and the same
    /// request then works.
    #[test]
    fn a_change_is_done_whole_or_not_at_all() {
        let mut cases = Vec::new();
        for how in CHANGES {
            let mut w = before(how);
            let last = w.prepare(how);
            let old: BTreeSet<String> = w.dump().into_iter().collect();
            w.finish(&last).unwrap();
            let tables: BTreeSet<String> = (w.dump().iter())
                .filter(|r| !old.contains(*r))
                .map(|r| r.split(' ').next().unwrap().to_owned())
                .collect();
            assert!(tables.contains("past_sessions"), "{how}: {tables:?}");
            for t in tables {
                for event in ["INSERT", "UPDATE", "DELETE"] {
                    cases.push((how, t.clone(), event));
                }
            }
        }
        let did = sweep(&cases, |(how, table, event)| {
            let mut w = before(*how);
            let last = w.prepare(*how);
            let old = w.dump();
            // The last row that is written fails, so all the others were written before.
            let trigger = format!(
                "CREATE TRIGGER stop AFTER {event} ON {table} BEGIN
                 SELECT RAISE(ABORT, 'stop'); END"
            );
            w.sql(&trigger);
            let r = w.finish(&last);
            w.sql("DROP TRIGGER stop");
            let case = format!("{how} {event} {table}");
            if let Ok(r) = r {
                w.changed_by(*how, &last, &r);
                return Ok(false);
            }
            let new = w.dump();
            if new != old {
                return Err(format!("{case}: something was written"));
            }
            let r = w.finish(&last).map_err(|e| format!("{case}: then {e}"))?;
            w.changed_by(*how, &last, &r);
            Ok(true)
        });
        println!("{did} of {} writes failed", cases.len());
        assert!(did >= CHANGES.len());
    }

    /// Values that no kernel writes, for the columns of an open session.
    const UNREADABLE: [(&str, &str); 14] = [
        ("session_id", "'x'"),
        ("session_id", "''"),
        ("swarm_id", "'x'"),
        ("swarm_id", "'swarm_7123456789ABCDEFGHJKMNPQRS'"),
        ("member", "''"),
        ("epoch", "0"),
        ("epoch", "-1"),
        ("driver", "'x'"),
        ("binding", "X'00'"),
        ("binding", "X'7B7D'"),
        ("ended_at", "-1"),
        ("end_reason", "'x'"),
        ("replaced_at", "-1"),
        ("member", "'\u{7}'"),
    ];

    /// These columns only a session has that is over.
    const OF_THE_END: [&str; 3] = ["ended_at", "end_reason", "replaced_at"];

    /// The open session in `row` is also in `past_sessions`, where only `columns` say `values`
    /// of its end. Whether it is over cannot be read.
    fn also_over(row: &str, columns: &str, values: &str) -> String {
        const OF: &str = "session_id, swarm_id, member, epoch, driver, binding, suspended";
        format!(
            "INSERT INTO past_sessions ({OF}, {columns})
                 SELECT {OF}, {values} FROM sessions WHERE rowid = {row}"
        )
    }

    /// What `old` leaves behind in a ledger from before this rule: the sessions of the
    /// kernel period are open on the native host.
    fn from_before(how: char) -> World {
        let mut w = World::new().step('b').unwrap();
        w.what = format!("old {how}:");
        w.sql(&reopened(&format!(
            "swarm_id = '{SWARM}' AND end_reason = 'authority_changed'"
        )));
        w
    }

    /// Beside an open session that cannot be read, a change of authority is refused and
    /// changes nothing. After the repair it does what it does in a sound Swarm.
    fn no_change_goes_past_a_session_that_cannot_be_read(p: Part) {
        let mut cases = Vec::new();
        for (old, how) in [
            (false, 'b'),
            (false, 'o'),
            (false, 'n'),
            (false, 'k'),
            (true, 'n'),
            (true, 'k'),
        ] {
            let names: &[&str] = if !old && "nk".contains(how) {
                &["lead", "dora", "bob"]
            } else {
                &["lead", "dora", "bob", "x", "y"]
            };
            for name in names {
                for (column, value) in UNREADABLE {
                    for restart in [false, true] {
                        cases.push((old, how, *name, column, value, restart));
                    }
                }
            }
        }
        let cases = p.take(part(cases));
        let did = sweep(&cases, |(old, how, name, column, value, restart)| {
            let mut w = if *old {
                from_before(*how)
            } else {
                before(*how)
            };
            let last = w.prepare(*how);
            let row = format!("swarm_id = '{SWARM}' AND member = '{name}'");
            let row = w.rows(&format!("SELECT '' || rowid FROM sessions WHERE {row}"));
            assert_eq!(row.len(), 1, "{how} {name}");
            let row = &row[0];
            let case = format!("old {old} {how} {name} {column} {value} restart {restart}");
            let repair = if OF_THE_END.contains(column) {
                assert_eq!(w.sql(&also_over(row, column, value)), 1);
                format!("DELETE FROM past_sessions WHERE {column} IS {value}")
            } else {
                let sql = format!("SELECT quote({column}) FROM sessions WHERE rowid = {row}");
                let was = w.rows(&sql).remove(0);
                w.sql(&format!(
                    "UPDATE sessions SET {column} = {value} WHERE rowid = {row}"
                ));
                format!("UPDATE sessions SET {column} = {was} WHERE rowid = {row}")
            };
            if *restart {
                // A kernel that has not read the row marks nothing on its own.
                let Ok(h) = w.h.restart() else {
                    // A row of no Swarm stops the start (SPEC §15.11), so nothing changes.
                    let known = *column == "swarm_id";
                    return known
                        .then_some(false)
                        .ok_or(format!("{case}: does not start"));
                };
                w.h = h;
            }
            let beside = w.dump();
            let r = w.finish(&last);
            let no = r.as_ref().err().cloned().unwrap_or_default().to_lowercase();
            if !no.contains("corrupt") {
                return Err(format!("{case}: {}", short(&r)));
            }
            if w.dump() != beside {
                return Err(format!("{case}: refused, and something changed"));
            }
            assert_eq!(w.sql(&repair), 1);
            let h = w.h.restart().map_err(|e| format!("{case}: {e}"))?;
            w.h = h;
            w.what = format!("{case}, repaired:");
            let r = w.finish(&last).map_err(|e| format!("{case}: then {e}"))?;
            w.changed_by(*how, &last, &r);
            Ok(true)
        });
        println!("{did} of {}", cases.len());
    }

    in_parts!(no_change_goes_past_a_session_that_cannot_be_read: part_0 part_1 part_2);

    /// How somebody leaves the policy and the lineage beside the hidden row.
    const LEAVES: [&str; 4] = ["", "remove", "stop_all", "policy"];

    impl World {
        /// The member and epoch of every open session, of whomever, and its ID in this world.
        fn open(&self) -> Vec<(String, u64, String)> {
            self.sessions
                .iter()
                .filter(|(_, (_, _, end))| end.is_none())
                .map(|(id, (m, s, _))| (m.clone(), s["epoch"].as_u64().unwrap(), id.clone()))
                .collect()
        }

        fn set_swarm(&self, id: &str, to: &str) {
            // A change of authority may have ended it.
            let set = |table: &str| {
                self.sql(&format!(
                    "UPDATE {table} SET swarm_id = '{to}' WHERE session_id = '{id}'"
                ))
            };
            let all = set("sessions").checked_add(set("past_sessions"));
            assert_eq!(all, Some(1), "{}", self.what);
        }

        /// Everybody who can leaves past the row `id` of `name`; `false` when nobody does.
        fn leave(&mut self, how: &str, id: &str, name: &str) -> bool {
            let generated = self.members.get(name).is_some_and(|m| !m.configured);
            let gone: Vec<String> = match how {
                "remove" | "stop_all" if !self.kernel || !generated => return false,
                "remove" => vec![name.to_owned()],
                "stop_all" => self.generated(),
                _ if !self.kernel || !self.may_remove(name) || name == "lead" => return false,
                _ => {
                    // The commit needs the session that it archives, so it is refused.
                    let plan = self.archive(name);
                    let r = self.commit(&[], name, &plan);
                    assert!(r.is_err(), "{}: {r:?}", self.what);
                    return false;
                }
            };
            let mut p = json!({"swarm_id": SWARM, "scope": how, "operation_id": self.op()});
            if how == "remove" {
                p["target_member_id"] = json!(name);
            }
            self.done("operator", "member.terminate", &p);
            for m in gone {
                if self.is_member(&m) {
                    self.ended(&m);
                }
            }
            self.sessions.get_mut(id).unwrap().2 = None;
            true
        }

        /// The rows of the Swarm show by themselves that a session is missing: the latest one of
        /// a member says that it was replaced. That is damage of this Swarm.
        fn lacks_one(&self) -> bool {
            let missing = format!(
                "SELECT member FROM past_sessions AS s WHERE swarm_id = '{SWARM}'
                 AND ended_at IS NULL AND replaced_at IS NOT NULL
                 AND epoch = (SELECT max(epoch) FROM {EVERY_SESSION} AS l
                    WHERE l.swarm_id = s.swarm_id AND l.member = s.member)"
            );
            !self.rows(&missing).is_empty()
        }

        /// The change is refused beside the hidden row, changes nothing and marks no Swarm,
        /// unless the Swarm lacks a session. The offline command never marks one.
        fn refused(&mut self, last: &Last) {
            let own = self.lacks_one();
            self.refused_and(last, own);
        }

        fn refused_and(&mut self, last: &Last, marked: bool) {
            let beside = self.dump();
            let served = |w: &Self, swarm: &str| w.h.service.is_served(&swarm.parse().unwrap());
            // An end past the row has marked the Swarm before.
            let was = served(self, SWARM);
            let r = self.finish(last);
            let no = r.as_ref().err().cloned().unwrap_or_default().to_lowercase();
            assert!(no.contains("corrupt"), "{}: {}", self.what, short(&r));
            assert!(self.dump() == beside, "{}: changed", self.what);
            let own = matches!(last, Last::Commit(_)) && marked;
            assert_eq!(served(self, SWARM), was && !own, "{}: served", self.what);
            assert!(served(self, OTHER), "{}: the other Swarm", self.what);
        }

        fn repaired(self, id: &str) -> Self {
            self.set_swarm(id, SWARM);
            let mut w = self.restart();
            w.what.push_str(" repaired");
            w
        }

        /// The hidden session has no power, also when its name is given again.
        fn powerless(mut self, id: &str, name: &str) {
            let again = match name {
                "dora" => self.name_again(),
                // `stop_all` turns spawning off (SPEC §14.6).
                "x" | "y" if !self.is_member(name) && !self.what.contains("stop_all") => {
                    self.spawn()
                }
                _ => false,
            };
            if again {
                self.what.push_str(" named again");
                self.check();
            }
            let pin = self.sessions[id].1.clone();
            let p = json!({"swarm_id": SWARM, "session": pin});
            let r = self.call(driver_of(name), "session.credential.issue", &p);
            assert!(r.is_err(), "{}: a credential: {r:?}", self.what);
            self.last();
        }
    }

    /// One open row of `w` names no Swarm any more. What this returns says how far it went.
    fn hidden(
        mut w: World,
        id: &str,
        name: &str,
        to: &str,
        how: char,
        leave: &str,
        late: u8,
    ) -> bool {
        w.what
            .push_str(&format!(" {name} {to} {how} {leave} {late}:"));
        // The begin comes before the damage or after it.
        let early = leave.is_empty() && to == "x";
        let mut last = early.then(|| w.prepare(how));
        w.set_swarm(id, to);
        if !leave.is_empty() && !w.leave(leave, id, name) {
            return false;
        }
        if !leave.is_empty() && (how != 'o' || late == 2) {
            // The end past the row has marked the Swarm: the online hand-back is refused, and
            // so is everything else until the repair and a start.
            let r = w.call(
                "operator",
                "paseo.swarm.mode.get",
                &json!({"swarm_id": SWARM}),
            );
            assert_eq!(r.unwrap_err().0, "corrupt_store", "{}", w.what);
            return false;
        }
        let set =
            |to: &str| format!("UPDATE sessions SET swarm_id = '{to}' WHERE session_id = '{id}'");
        let (lose, repair) = (set(to), set(SWARM));
        let last = match last.take() {
            Some(last) => last,
            None => {
                let last;
                (w, last) = w.prepare_beside(how, (&lose, &repair), false, false);
                last
            }
        };
        if w.kernel {
            if w.is_member(name) {
                if late > 0 {
                    return false;
                }
                w.refused(&last);
                w.set_swarm(id, SWARM);
                let h = w.h.restart().unwrap();
                w.h = h;
                w.what.push_str(" repaired");
                let r = w.finish(&last).unwrap();
                w.changed_by(how, &last, &r);
                return true;
            }
            if late == 0 {
                w.set_swarm(id, SWARM);
            } else if w.lacks_one() {
                w.refused(&last);
                return false;
            }
            let r = w.finish(&last);
            assert!(r.is_ok(), "{}: {}", w.what, short(&r));
            w.changed();
            w.kernel = false;
            if late > 0 {
                // The hand-back passed over it, and nothing else.
                w.sessions.get_mut(id).unwrap().2 = None;
                let sql = "SELECT session_id FROM sessions WHERE swarm_id <> 'OTHER'";
                let left = w.rows(&sql.replace("OTHER", OTHER));
                assert_eq!(left, [id], "{}", w.what);
            }
            if late < 2 {
                w = w.repaired(id);
                w.check();
                // Open again, but on the native host nobody acts for the kernel.
                let pin = w.sessions[id].1.clone();
                let p = json!({"swarm_id": SWARM, "from": pin, "to": "bob", "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": "native"});
                let r = w.call(driver_of(name), "message.send", &p);
                assert!(r.is_err(), "{}: sends on native: {r:?}", w.what);
            }
            for next in ['n', 'k'] {
                if (next == 'n') != (to == "x") {
                    continue;
                }
                let last = if late == 2 {
                    let last;
                    (w, last) = w.prepare_beside(next, (&lose, &repair), false, false);
                    last
                } else {
                    w.prepare(next)
                };
                if late == 2 {
                    w.refused(&last);
                    w = w.repaired(id);
                }
                let r = w.finish(&last).unwrap();
                w.what.push_str(" back");
                w.changed_by(next, &last, &r);
                w.powerless(id, name);
                return true;
            }
            unreachable!();
        }
        if late > 0 {
            return false;
        }
        w.refused(&last);
        w = w.repaired(id);
        let r = w.finish(&last).unwrap();
        w.changed_by(how, &last, &r);
        w.powerless(id, name);
        true
    }

    /// An open row that names a member and no Swarm of the ledger (SPEC §14.9 "Damage"). The
    /// switch toward `kernel` is refused beside it, whoever it names: a policy can remove a
    /// member on `native`, and nothing else says then whose session it is. A hand-back is
    /// refused only when it names somebody who is a member; what it passes over ends at the
    /// next switch.
    fn no_switch_goes_past_a_session_that_names_no_swarm(p: Part) {
        let mut cases = Vec::new();
        for native in [false, true] {
            for most in 0..=steps(2) {
                for s in sequences_of("srxgbnBN", native, most) {
                    cases.push((native, s));
                }
            }
        }
        let cases: Vec<_> = part(cases).into_iter().enumerate().collect();
        let world = |native: bool, steps: &str| {
            let w = if native {
                World::native()
            } else {
                World::new()
            };
            let mut w = steps.chars().try_fold(w, World::step)?;
            w.what = format!("{} '{steps}'", if native { "native" } else { "kernel" });
            Some(w)
        };
        let count = std::sync::Mutex::new(BTreeMap::<String, u32>::new());
        sweep(&cases, |(n, (native, steps))| {
            let Some(w) = world(*native, steps) else {
                return Ok(false);
            };
            let (kernel, mut open) = (w.kernel, w.open());
            // The parts count the same rows, and the IDs of sessions are random.
            open.sort();
            let of: Vec<bool> = open.iter().map(|(m, ..)| w.is_member(m)).collect();
            drop(w);
            // The sequences take very different times, so each part has a share of every one.
            let mut n = *n;
            for ((name, epoch, _), member) in open.iter().zip(of) {
                for (to, hows) in [("x", ['b', 'n']), (NOWHERE, ['o', 'k'])] {
                    let how = hows[usize::from(!kernel)];
                    for leave in LEAVES {
                        for late in 0..3 {
                            n = n.wrapping_add(1);
                            if n.checked_rem(p.of) != Some(p.n) {
                                continue;
                            }
                            let w = world(*native, steps).unwrap();
                            let all = w.open();
                            let same = |s: &&(String, u64, String)| s.0 == *name && s.1 == *epoch;
                            let id = &all.iter().find(same).unwrap().2;
                            if hidden(w, id, name, to, how, leave, late) {
                                let key = format!("{how} member {member} '{leave}' {late}");
                                let mut all = count.lock().unwrap();
                                let n = all.entry(key).or_default();
                                *n = n.wrapping_add(1);
                            }
                        }
                    }
                }
            }
            Ok(true)
        });
        println!("CASES {:?}", count.into_inner().unwrap());
    }

    in_parts!(no_switch_goes_past_a_session_that_names_no_swarm: part_0 part_1 part_2 part_3 part_4);

    /// What a row without a Swarm may have lost besides, and whether it still says that the
    /// session is over. Without a readable end the row is open.
    /// The open row changes, or it gets a second one in `past_sessions` that does not say
    /// readably that it is over, or it is over and only there.
    const LOST: [(&str, Lost); 7] = [
        (", member = '?'", Lost::Open),
        (", member = ''", Lost::Open),
        ("", Lost::Both("ended_at", "-1")),
        ("", Lost::Both("ended_at, end_reason", "5, '?'")),
        (", member = '?'", Lost::Both("replaced_at", "-1")),
        (", member = '?'", Lost::Ended),
        (", member = '?'", Lost::Replaced),
    ];

    #[derive(Clone, Copy, Debug)]
    enum Lost {
        Open,
        Both(&'static str, &'static str),
        Ended,
        Replaced,
    }

    /// The switch beside the open row `id` of `name` in the Swarm `of`, which has lost its
    /// Swarm and more. A hand-back finds no member in it and passes over it.
    fn nameless(mut w: World, row: (&str, &str, &str), to: &str, lost: (&str, Lost), how: char) {
        let ((id, name, of), (more, lost)) = (row, lost);
        w.what
            .push_str(&format!(" {name} {of} {to} {more} {lost:?} {how}:"));
        let it = format!("session_id = '{id}'");
        let set = |to: &str| format!("UPDATE sessions SET {to} WHERE {it};");
        let over = matches!(lost, Lost::Ended | Lost::Replaced);
        let lose = set(&format!("swarm_id = '{to}'{more}"))
            + &match lost {
                Lost::Open => String::new(),
                Lost::Both(columns, values) => {
                    let row = format!("(SELECT rowid FROM sessions WHERE {it})");
                    also_over(&row, columns, values)
                }
                Lost::Ended => ended(&it, 5, "archived"),
                Lost::Replaced => replaced(&it, 5),
            };
        let back = if over {
            reopened(&it)
        } else {
            format!("DELETE FROM past_sessions WHERE {it};")
        };
        let repair = back + &set(&format!("swarm_id = '{of}', member = '{name}'"));
        let early = to == "x";
        let next = if w.kernel {
            let last = early.then(|| w.prepare(how));
            assert_eq!(w.sql(&lose), 1, "{}", w.what);
            let last = last.unwrap_or_else(|| w.prepare(how));
            // A row that reads and names a member stops it, whatever `past_sessions` has.
            let named = matches!(lost, Lost::Both(..)) && more.is_empty() && w.is_member(name);
            if named || w.lacks_one() {
                w.refused(&last);
                return;
            }
            let r = w.finish(&last);
            assert!(r.is_ok(), "{}: {}", w.what, short(&r));
            w.changed();
            w.kernel = false;
            if of == SWARM {
                w.sessions.get_mut(id).unwrap().2 = None;
            }
            w.what.push_str(" passed");
            let next = if early { 'n' } else { 'k' };
            let last;
            (w, last) = w.prepare_beside(next, (&lose, &repair), over, over && of == SWARM);
            (next, last)
        } else {
            let last = early.then(|| w.prepare(how));
            assert_eq!(w.sql(&lose), 1, "{}", w.what);
            if let Some(last) = last {
                (how, last)
            } else {
                let last;
                (w, last) = w.prepare_beside(how, (&lose, &repair), over, over && of == SWARM);
                (how, last)
            }
        };
        let (how, last) = next;
        // The rows of a member that gets a session have to show all that it had (SPEC §15.4).
        let short_of_one = of == SWARM && binds(&last, name);
        if over && !short_of_one {
            let r = w.finish(&last);
            assert!(r.is_ok(), "{}: {}", w.what, short(&r));
            return;
        }
        let marked = short_of_one && over || w.lacks_one();
        w.refused_and(&last, marked);
        assert_eq!(w.sql(&repair), 1, "{}", w.what);
        w = w.restart();
        w.what.push_str(" repaired");
        let r = w.finish(&last).unwrap();
        w.changed_by(how, &last, &r);
        if of == SWARM {
            w.powerless(id, name);
        } else {
            // A session of the other Swarm goes on.
            let open = format!(
                "SELECT session_id FROM sessions WHERE session_id = '{id}'
                 AND swarm_id = '{OTHER}'"
            );
            assert_eq!(w.rows(&open), [id], "{}", w.what);
        }
    }

    /// The same when the row has lost more than its Swarm: whatever else of it can be read,
    /// and of whichever Swarm it was, an open one stops the switch and one that is over does
    /// not.
    #[test]
    fn no_switch_goes_past_a_nameless_open_session() {
        let mut cases = Vec::new();
        for native in [false, true] {
            for most in 0..=steps(1) {
                for s in sequences_of("srxgbnBN", native, most) {
                    for lost in LOST {
                        cases.push((native, s.clone(), lost));
                    }
                }
            }
        }
        let cases = part(cases);
        let count = std::sync::Mutex::new(0_u32);
        sweep(&cases, |(native, steps, lost)| {
            let world = || {
                let w = if *native {
                    World::native()
                } else {
                    World::new()
                };
                let mut w = steps.chars().try_fold(w, World::step)?;
                w.what = format!("{} '{steps}'", if *native { "native" } else { "kernel" });
                Some(w)
            };
            let Some(w) = world() else {
                return Ok(false);
            };
            let (kernel, open) = (w.kernel, w.open());
            drop(w);
            let of_us = open.iter().map(|(m, epoch, _)| (m.clone(), *epoch, SWARM));
            let rows = of_us.chain([("bob".to_owned(), 1, OTHER)]);
            for (name, epoch, of) in rows {
                for (to, hows) in [("x", ['b', 'n']), (NOWHERE, ['o', 'k'])] {
                    let w = world().unwrap();
                    let id = w.rows(&format!(
                        "SELECT session_id FROM sessions WHERE swarm_id = '{of}'
                         AND member = '{name}' AND epoch = {epoch}"
                    ));
                    let how = hows[usize::from(!kernel)];
                    nameless(w, (&id[0], &name, of), to, *lost, how);
                    let mut n = count.lock().unwrap();
                    *n = n.wrapping_add(1);
                }
            }
            Ok(true)
        });
        println!("NAMELESS {}", count.into_inner().unwrap());
    }

    // ------------------------------------------------------------ one name, one member

    fn refused_as(code: &str, reason: &str) -> Refused {
        (code.to_owned(), reason.to_owned())
    }

    impl World {
        /// The policy with these members besides, by a commit without a plan.
        fn with_names(&mut self, names: &[&str]) -> Result<Value, Refused> {
            let add: Vec<Value> = names
                .iter()
                .map(|n| json!({"member_id": n, "role_id": "boss", "pool": "p"}))
                .collect();
            self.commit(&add, "", &json!([]))
        }

        /// What `lead` asks for `name`; the provider `q` is not in the spawn policy.
        fn ask(&mut self, name: &str, provider: &str) -> Value {
            let op = self.op();
            let lead = self.members["lead"].session.clone().unwrap();
            json!({"swarm_id": SWARM, "operation_id": op, "parent": lead,
                "member_id": name, "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": op, "binding_kind": "paseo", "pool": provider})
        }

        /// The name is known: no request of an agent gets it, and none changes anything.
        fn is_taken(&mut self, name: &str) {
            for provider in ["p", "q"] {
                let p = self.ask(name, provider);
                let before = self.dump();
                // The second time as a repeat of the refused operation.
                for _ in 0..2 {
                    let r = self.call("a", "member.spawn", &p);
                    let no = Err(refused_as("conflict", "member_exists"));
                    assert_eq!(r, no, "{}: {name} {provider}", self.what);
                }
                assert!(self.dump() == before, "{}: {name} changed", self.what);
            }
        }

        /// Nobody had the name: a spawn gets it. It is ended again and is taken from then on.
        fn is_free(&mut self, name: &str) {
            let p = self.ask(name, "p");
            let r = self.done("a", "member.spawn", &p);
            assert_eq!(r["outcome"], "admitted", "{}: {name}", self.what);
            self.end_of(name);
            self.is_taken(name);
        }

        fn end_of(&mut self, name: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": name,
                "operation_id": self.op()});
            self.done("operator", "member.terminate", &p);
        }

        fn later(&mut self, minutes: u64) {
            self.h.clock.advance(minutes.wrapping_mul(60_000));
            self.h.tick().unwrap();
        }

        /// The retention has removed everything that is old enough. The latest generation of a
        /// member stays while a live one names it as its parent (SPEC §15.11), also when the
        /// policy has taken the member over.
        fn pruned(&mut self) {
            for _ in 0..3 {
                self.later(31 * 24 * 60);
            }
            let old = "SELECT member_id FROM lineage AS m WHERE state = 'terminated'
                AND (EXISTS (SELECT 1 FROM lineage AS n WHERE n.swarm_id = m.swarm_id
                        AND n.member_id = m.member_id AND n.generation > m.generation)
                    OR NOT EXISTS (SELECT 1 FROM lineage AS c WHERE c.swarm_id = m.swarm_id
                        AND c.parent_member_id = m.member_id AND c.state <> 'terminated'))
                UNION ALL SELECT member_id FROM spawn_history";
            assert_eq!(self.rows(old), [""; 0], "{}: not pruned", self.what);
        }

        /// The spawn policy asks the operator about the provider `q`.
        fn proposing(&mut self) {
            let (mut policy, revision) = self.policy();
            policy["spawn_policy"]["out_of_policy"] = json!("propose");
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": policy, "operation_id": self.op(),
                "plan": []});
            self.gated("policy.commit", &p).unwrap();
        }

        fn propose(&mut self, name: &str) -> Value {
            let p = self.ask(name, "q");
            let r = self.done("a", "member.spawn", &p);
            assert_eq!(r["outcome"], "pending", "{r}");
            r["proposal"].clone()
        }

        fn approval(&mut self, proposal: &Value) -> Result<Value, Refused> {
            let p = json!({"swarm_id": SWARM, "proposal_id": proposal["proposal_id"],
                "proposal_digest": proposal["proposal_digest"], "operation_id": self.op()});
            self.gated("member.approve", &p)
        }

        fn leased(&mut self, who: &str) -> Vec<Value> {
            let r = self.done(who, "driver.intents", &json!({"swarm_id": SWARM}));
            r["intents"].as_array().unwrap().clone()
        }

        fn report(&mut self, who: &str, i: &Value, outcome: &Value) {
            let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                "outcome": outcome});
            self.done(who, "driver.intent_report", &p);
        }
    }

    /// Who was a member once, in whatever way and however long ago, is known for good: no
    /// spawn gets the name. The operator brings everybody back, without a session.
    #[test]
    fn a_used_name_is_given_again_only_by_the_operator() {
        let mut cases = Vec::new();
        for native in [false, true] {
            for most in 0..=steps(2) {
                for s in sequences_of("scadrxgbonik", native, most) {
                    cases.push((native, s));
                }
            }
        }
        let cases = part(cases);
        sweep(&cases, |(native, steps)| {
            let w = if *native {
                World::native()
            } else {
                World::new()
            };
            let Some(mut w) = steps.chars().try_fold(w, World::step) else {
                return Ok(false);
            };
            if !w.kernel {
                w = w.step('k').unwrap();
            }
            w.ever.extend(w.members.keys().cloned());
            let all = w.ever.clone();
            let gone: Vec<&str> = (all.iter())
                .filter(|n| !w.is_member(n))
                .map(String::as_str)
                .collect();
            for name in &all {
                w.is_taken(name);
            }
            w.is_free("fresh");
            // Upper and lower case are two names.
            w.is_free("X");
            w.pruned();
            w.what.push_str(" pruned");
            for name in all.iter().map(String::as_str).chain(["fresh"]) {
                w.is_taken(name);
            }
            w = w.restart();
            w.what.push_str(" restarted");
            for name in all.iter().map(String::as_str).chain(["fresh"]) {
                w.is_taken(name);
            }
            // The operator, and nothing of the old sessions with it.
            let r = w.with_names(&gone);
            assert!(r.is_ok(), "{}: {gone:?} {r:?}", w.what);
            for name in &gone {
                let open = format!(
                    "SELECT session_id FROM sessions WHERE swarm_id = '{SWARM}'
                     AND member = '{name}'"
                );
                assert_eq!(w.rows(&open), [""; 0], "{}: {name}", w.what);
                w.is_taken(name);
            }
            Ok(true)
        });
    }

    /// A member that never bound had the name too, however it ended; and so had one that the
    /// operator approved.
    #[test]
    fn a_member_that_never_bound_had_its_name() {
        for how in ["never_bound", "remove", "stop_all", "parent", "refused"] {
            for approved in [false, true] {
                let mut w = World::new();
                w.proposing();
                w.what = format!("{how} approved {approved}");
                if approved {
                    let proposal = w.propose("z");
                    w.approval(&proposal).unwrap();
                } else {
                    let p = w.ask("z", "p");
                    w.done("a", "member.spawn", &p);
                }
                match how {
                    "never_bound" => w.later(16),
                    "remove" => w.end_of("z"),
                    "stop_all" => {
                        let p = json!({"swarm_id": SWARM, "scope": "stop_all",
                            "operation_id": w.op()});
                        w.done("operator", "member.terminate", &p);
                    }
                    "refused" => {
                        for i in w.leased("a") {
                            if i["member_id"] == "z" {
                                w.report(
                                    "a",
                                    &i,
                                    &json!({"kind": "refused", "retryable": false,
                                    "reason": "r"}),
                                );
                            }
                        }
                        w.later(16);
                    }
                    // Its parent goes, and another orchestrator asks.
                    _ => {
                        let (mut policy, revision) = w.policy();
                        policy["orchestrator_member_id"] = json!("dora");
                        policy["members"]
                            .as_array_mut()
                            .unwrap()
                            .retain(|m| m["member_id"] != "lead");
                        let plan = w.archive("lead");
                        let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                            "digest": digest("dd"), "policy": policy, "operation_id": w.op(),
                            "plan": plan});
                        w.gated("policy.commit", &p).unwrap();
                        let dora = w.members["dora"].clone();
                        w.members.insert("lead".into(), dora);
                    }
                }
                let live = "SELECT member_id FROM lineage WHERE member_id = 'z'
                    AND state <> 'terminated'";
                assert_eq!(w.rows(live), [""; 0], "{}", w.what);
                w.is_taken("z");
                w.pruned();
                w = w.restart();
                w.is_taken("z");
                w.with_names(&["z"]).unwrap();
            }
        }
    }

    /// Who was only proposed was never a member: the name stays free.
    #[test]
    fn a_name_that_was_only_proposed_is_free() {
        for how in ["reject", "expire", "refuse", "parent"] {
            let mut w = World::new();
            w.proposing();
            w.what = how.to_owned();
            let proposal = w.propose("z");
            match how {
                "reject" => {
                    let p = json!({"swarm_id": SWARM, "proposal_id": proposal["proposal_id"],
                        "operation_id": w.op()});
                    w.done("operator", "member.reject", &p);
                }
                "expire" => w.later(24 * 60 + 1),
                "refuse" => {
                    let (mut policy, revision) = w.policy();
                    policy["spawn_policy"]["out_of_policy"] = json!("refuse");
                    let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                        "digest": digest("dd"), "policy": policy, "operation_id": w.op(),
                        "plan": []});
                    w.gated("policy.commit", &p).unwrap();
                }
                _ => {
                    // `x` asks for it and ends.
                    let mut p = w.ask("w", "q");
                    p["parent"] = w.members["x"].session.clone().unwrap();
                    assert_eq!(w.done("a", "member.spawn", &p)["outcome"], "pending");
                    w.end_of("x");
                    w.is_free("w");
                    let p = json!({"swarm_id": SWARM, "proposal_id": proposal["proposal_id"],
                        "operation_id": w.op()});
                    w.done("operator", "member.reject", &p);
                }
            }
            w = w.restart();
            w.is_free("z");
        }
        // A spawn that was refused leaves nothing, and a name is one of its Swarm.
        let mut w = World::new();
        let mut p = w.ask("z", "p");
        p["grants"] = json!([{"capability": "paseo:read", "scope": "*"}]);
        assert!(w.call("a", "member.spawn", &p).is_err());
        w.is_free("z");
        let mut p = w.ask("z", "p");
        p["swarm_id"] = json!(OTHER);
        p["parent"] = json!({"session_id": "sess_4123456789ABCDEFGHJKMNPQRS", "epoch": 1});
        assert_eq!(w.done("a", "member.spawn", &p)["outcome"], "admitted");
    }

    /// An approval that comes after its name was used: by the policy, or by a spawn.
    #[test]
    fn an_old_approval_does_not_give_a_used_name() {
        for by in ["policy", "spawn"] {
            let mut w = World::new();
            w.proposing();
            w.what = by.to_owned();
            let proposal = w.propose("z");
            if by == "policy" {
                w.with_names(&["z"]).unwrap();
                let r = w.commit(&[], "z", &json!([]));
                assert!(r.is_ok(), "{r:?}");
            } else {
                // A spawn within the policy closes the proposal or gets `proposal_exists`.
                let p = w.ask("z", "p");
                if w.call("a", "member.spawn", &p).is_err() {
                    continue;
                }
                w.end_of("z");
            }
            let members = "SELECT member_id || state || generation FROM lineage ORDER BY 1";
            let before = w.rows(members);
            let r = w.approval(&proposal).unwrap_err();
            let known = [
                refused_as("conflict", "member_exists"),
                refused_as("conflict", "proposal_closed"),
            ];
            assert!(known.contains(&r), "{by}: {r:?}");
            assert_eq!(w.rows(members), before, "{by}");
            let of = "SELECT state FROM proposals WHERE member_id = 'z'";
            assert_eq!(w.rows(of), ["superseded"], "{by}");
            w.is_taken("z");
        }
    }

    /// A repeated operation gets its first answer and makes nobody.
    #[test]
    fn a_repeated_spawn_makes_no_second_member() {
        let mut w = World::new();
        w.proposing();
        let p = w.ask("z", "p");
        let first = w.done("a", "member.spawn", &p);
        let proposal = w.propose("v");
        let a = json!({"swarm_id": SWARM, "proposal_id": proposal["proposal_id"],
            "proposal_digest": proposal["proposal_digest"], "operation_id": w.op()});
        let approved = w.gated("member.approve", &a).unwrap();
        w.end_of("z");
        w.end_of("v");
        for restarted in [false, true] {
            if restarted {
                w = w.restart();
            }
            let before = w.dump();
            assert_eq!(w.done("a", "member.spawn", &p), first);
            assert_eq!(w.gated("member.approve", &a).unwrap(), approved);
            let mut other = p.clone();
            other["pool"] = json!("q");
            assert_eq!(
                w.call("a", "member.spawn", &other),
                Err(refused_as("conflict", "operation_conflict"))
            );
            assert!(w.dump() == before, "restarted {restarted}");
            w.is_taken("z");
            w.is_taken("v");
        }
    }

    /// The member that comes back is the same one: it reads its history, finds its open mail,
    /// can acknowledge it, and its old idempotency key names its old message.
    #[test]
    fn who_comes_back_has_its_own_mail() {
        let mut w = World::new();
        let (lead, x) = (
            w.members["lead"].session.clone().unwrap(),
            w.members["x"].session.clone().unwrap(),
        );
        let say = |from: &Value, to: &str, key: &str| {
            json!({"swarm_id": SWARM, "from": from, "to": to, "thread_id": "mail",
                "summary": "s", "body": key, "idempotency_key": key})
        };
        w.done("a", "message.send", &say(&lead, "x", "to-x"));
        let sent = w.done("a", "message.send", &say(&x, "lead", "by-x"));
        let r = w.done("a", "driver.lease", &json!({"max": 8}));
        let mut all = r["leases"].as_array().unwrap().clone();
        all.retain(|l| l["message"]["body"] == "to-x");
        assert_eq!(all.len(), 1, "{r}");
        let p = json!({"delivery_id": all[0]["delivery_id"], "lease_epoch": all[0]["lease_epoch"],
            "outcome": {"kind": "uncertain", "reason": "turn_canceled"}});
        w.done("a", "driver.report", &p);
        w.end_of("x");
        w.members.remove("x");
        w.members.remove("y");
        for i in w.leased("a") {
            if i["kind"] == "archive" {
                w.report("a", &i, &json!({"kind": "done"}));
            }
        }
        w.is_taken("x");
        let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": "x", "replay_key": "back",
            "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
        let member = json!({"member_id": "x", "role_id": "boss", "pool": "p"});
        w.commit(&[member], "", &plan).unwrap();
        w.members.insert(
            "x".into(),
            Member {
                configured: true,
                ..Member::default()
            },
        );
        w.bind("x");
        let new = w.members["x"].session.clone().unwrap();
        assert_ne!(new, x);
        let state = "SELECT state FROM deliveries WHERE recipient = 'x' AND swarm = 'S'";
        assert_eq!(
            w.rows(&state.replace("'S'", &format!("'{SWARM}'"))),
            ["uncertain"]
        );
        // The old session is over, the key is the old one's.
        assert!(
            w.call("a", "message.send", &say(&x, "lead", "late"))
                .is_err()
        );
        let again = w.done("a", "message.send", &say(&new, "lead", "by-x"));
        assert_eq!(again["duplicate"], true, "{again}");
        assert_eq!(again["message_id"], sent["message_id"]);
    }

    // --------------------------------------------------------- the object of an `archive`

    /// `dora` is removed, and `z` gets a session on a native object before or after the
    /// `archive` of hers goes out.
    fn archive_and(
        state: &str,
        owner: &str,
        handle: &str,
        elsewhere: bool,
    ) -> (World, Vec<String>) {
        let mut w = World::new();
        w.what = format!("{state} {owner} {handle} elsewhere {elsewhere}");
        if !elsewhere {
            // The other Swarm has the same native sessions.
            let of = format!("swarm_id = '{OTHER}' AND member = 'dora'");
            let sql = ended(&of, 1, "exited");
            assert_eq!(w.sql(&sql), 1);
        }
        let p = w.ask("z", "p");
        w.done("a", "member.spawn", &p);
        let create = w.leased(owner);
        let create = create
            .iter()
            .find(|i| i["member_id"] == "z")
            .unwrap()
            .clone();
        assert!(w.remove("dora"));
        if state != "pending" {
            let all = w.leased("a");
            let i = all
                .iter()
                .find(|i| i["kind"] == "archive" && i["member_id"] == "dora");
            let Some(i) = i.cloned() else {
                assert!(elsewhere, "{}", w.what);
                return (w, Vec::new());
            };
            w.report("a", &i, &json!({"kind": "uncertain"}));
        }
        let p = json!({"swarm_id": SWARM, "operation_id": w.op(), "member_id": "z",
            "intent_id": create["intent_id"],
            "binding": {"kind": "paseo", "handle": handle}});
        w.done(owner, "session.bind", &p);
        if state != "pending" {
            let id = w
                .rows(
                    "SELECT intent_id FROM intents WHERE kind = 'archive'
                AND member_id = 'dora'",
                )
                .remove(0);
            let p = json!({"intent_id": id, "action": "retry", "accept_duplicate": true,
                "operation_id": w.op()});
            w.gated("intent.resolve", &p).unwrap();
        }
        let mut out = Vec::new();
        for who in ["a", "b"] {
            for i in w.leased(who) {
                if i["kind"] == "archive" && i["member_id"] == "dora" {
                    out.push(who.to_owned());
                }
            }
        }
        (w, out)
    }

    /// No `archive` goes out for a native object that another current session of its owner
    /// uses, in whichever Swarm. The member of the cancelled one is not busy any more.
    #[test]
    fn an_archive_never_names_the_object_of_another_session() {
        for state in ["pending", "uncertain"] {
            for (owner, handle, elsewhere) in [
                ("a", "agent-dora", false),
                ("a", "agent-dora", true),
                ("a", "agent-z", true),
            ] {
                let (mut w, out) = archive_and(state, owner, handle, elsewhere);
                assert_eq!(out, [""; 0], "{}", w.what);
                let of = "SELECT state || ' ' || coalesce(reason, '-') FROM intents
                    WHERE kind = 'archive' AND member_id = 'dora'";
                assert_eq!(w.rows(of), ["cancelled superseded"], "{}", w.what);
                let dora = json!({"member_id": "dora", "role_id": "boss", "pool": "p"});
                let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": "dora", "replay_key": "dora-2",
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
                let r = w.commit(&[dora], "", &plan);
                assert!(r.is_ok(), "{}: {r:?}", w.what);
            }
            for (owner, handle) in [("a", "agent-z"), ("b", "agent-dora"), ("b", "agent-z")] {
                let (w, out) = archive_and(state, owner, handle, false);
                assert_eq!(out, ["a"], "{}", w.what);
            }
        }
    }

    /// The object is the same when the stored text of the binding differs (SPEC §14.7).
    #[test]
    fn an_archive_is_compared_by_value() {
        for (text, out) in [
            (r#"{ "handle" : "agent-dora", "kind":"paseo" }"#, false),
            (r#"{"kind":"paseo","handle":"agent-dorb"}"#, true),
        ] {
            let mut w = World::new();
            w.what = text.to_owned();
            // `z` waits for its bind while `dora` goes.
            let p = w.ask("z", "p");
            w.done("a", "member.spawn", &p);
            let all = w.leased("a");
            let create = all.iter().find(|i| i["member_id"] == "z").unwrap();
            let p = json!({"swarm_id": SWARM, "operation_id": w.op(), "member_id": "z",
                "intent_id": create["intent_id"], "binding": binding("dora")});
            assert!(w.remove("dora"));
            let sql = format!(
                "UPDATE intents SET binding = CAST('{text}' AS BLOB)
                 WHERE kind = 'archive' AND member_id = 'dora'"
            );
            assert_eq!(w.sql(&sql), 1);
            w.done("a", "session.bind", &p);
            let all = w.leased("a");
            let went = |i: &Value| i["kind"] == "archive" && i["member_id"] == "dora";
            assert_eq!(all.iter().any(went), out, "{text}");
        }
    }

    /// On a native Swarm too, a member of a policy and its record are written together.
    #[test]
    fn a_native_policy_and_its_records_are_written_together() {
        for table in ["used_members", "policies", "operations", "audit"] {
            let mut w = World::native();
            w.what = table.to_owned();
            let sql = format!(
                "CREATE TRIGGER fails BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'x'); END"
            );
            w.db().execute_batch(&sql).unwrap();
            let before = w.dump();
            assert!(w.with_names(&["new"]).is_err(), "{table}");
            assert!(w.dump() == before, "{table}: half of it was written");
            w.db().execute_batch("DROP TRIGGER fails").unwrap();
            w.with_names(&["new"]).unwrap();
            let used = "SELECT member_id FROM used_members WHERE member_id = 'new'";
            assert_eq!(w.rows(used), ["new"], "{table}");
        }
    }

    /// A handle names an object only together with its kind.
    #[test]
    fn the_same_handle_of_another_kind_is_another_object() {
        let mut w = World::new();
        let sql = format!("DELETE FROM sessions WHERE swarm_id = '{OTHER}' AND member = 'dora'");
        assert_eq!(w.sql(&sql), 1);
        w.sql(COUNT_EPOCHS);
        let p = json!({"swarm_id": SWARM, "worker_generation": 2,
            "binding_kinds": ["paseo", "acme.chat"], "operation_id": w.op()});
        w.done("a", "driver.attach", &p);
        // `z` waits for its bind while `dora` goes.
        let z = json!({"member_id": "z", "role_id": "boss", "pool": "p"});
        let plan = json!([{"action": "create", "member_id": "z", "binding_kind": "acme.chat",
            "replay_key": "z-1", "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
        w.commit(&[z], "", &plan).unwrap();
        let all = w.leased("a");
        let create = all.iter().find(|i| i["member_id"] == "z").unwrap();
        let p = json!({"swarm_id": SWARM, "operation_id": w.op(), "member_id": "z",
            "intent_id": create["intent_id"],
            "binding": {"kind": "acme.chat", "handle": "agent-dora"}});
        assert!(w.remove("dora"));
        w.done("a", "session.bind", &p);
        let all = w.leased("a");
        assert!(
            all.iter()
                .any(|i| i["kind"] == "archive" && i["member_id"] == "dora"),
            "{all:?}"
        );
    }

    /// An `archive` that the operator plans for a member that stays names its current session.
    #[test]
    fn a_planned_archive_of_a_current_session_goes_out() {
        let mut w = World::new();
        let sql = format!("DELETE FROM sessions WHERE swarm_id = '{OTHER}' AND member = 'dora'");
        w.sql(&sql);
        w.sql(COUNT_EPOCHS);
        let plan = w.archive("dora");
        w.commit(&[], "", &plan).unwrap();
        let all = w.leased("a");
        assert!(
            all.iter()
                .any(|i| i["kind"] == "archive" && i["member_id"] == "dora"),
            "{all:?}"
        );
    }

    /// The operator can always end an `archive` that keeps a member busy, whatever its state,
    /// and it does not go out afterwards.
    #[test]
    fn no_archive_keeps_a_member_away_for_long() {
        for state in [
            "pending",
            "dispatching",
            "uncertain",
            "refused",
            "lapsed",
            "revoked",
        ] {
            let mut w = World::new();
            w.what = state.to_owned();
            let of = format!("swarm_id = '{OTHER}' AND member = 'dora'");
            let sql = ended(&of, 1, "exited");
            assert_eq!(w.sql(&sql), 1);
            assert!(w.remove("dora"));
            if state != "pending" && state != "revoked" {
                let all = w.leased("a");
                let i = all
                    .iter()
                    .find(|i| i["kind"] == "archive" && i["member_id"] == "dora")
                    .unwrap()
                    .clone();
                match state {
                    "uncertain" => w.report("a", &i, &json!({"kind": "uncertain"})),
                    "refused" => w.report(
                        "a",
                        &i,
                        &json!({"kind": "refused", "retryable": true,
                        "reason": "r"}),
                    ),
                    "lapsed" => w = w.restart(),
                    _ => {}
                }
            }
            if state == "revoked" {
                let id = swarm_kernel_core::traits::PrincipalRef::Driver(A.parse().unwrap());
                w.h.service.revoke_principal(&id).unwrap();
            }
            let dora = json!({"member_id": "dora", "role_id": "boss", "pool": "p"});
            let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": "dora", "replay_key": "again",
                "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
            let r = w.commit(std::slice::from_ref(&dora), "", &plan);
            assert_eq!(r, Err(refused_as("conflict", "member_busy")), "{state}");
            let id = w
                .rows(
                    "SELECT intent_id FROM intents WHERE kind = 'archive'
                AND member_id = 'dora'",
                )
                .remove(0);
            let p = json!({"intent_id": id, "action": "abandon", "operation_id": w.op()});
            w.gated("intent.resolve", &p).unwrap();
            let r = w.commit(&[dora], "", &plan);
            assert!(r.is_ok(), "{state}: {r:?}");
            if state != "revoked" {
                let all = w.leased("a");
                assert!(
                    all.iter().all(|i| i["intent_id"] != json!(id)),
                    "{state}: {all:?}"
                );
            }
        }
    }

    // --------------------------------------------------------- adopted before it has bound

    /// The policy adopts a member whose `create` is still open: the member and the `create`
    /// stay, and the bind gives the session to the member of the policy.
    #[test]
    fn a_member_adopted_before_its_bind_completes_it() {
        for state in ["pending", "leased", "uncertain"] {
            for between in ["", "restart", "parent", "remove", "sixteen minutes"] {
                let mut w = World::new();
                w.what = format!("{state} {between}");
                // `dora` is the parent, so that it can go.
                let mut p = w.ask("z", "p");
                p["parent"] = w.members["dora"].session.clone().unwrap();
                w.done("a", "member.spawn", &p);
                let of = |all: Vec<Value>| all.into_iter().find(|i| i["member_id"] == "z");
                let mut create = None;
                if state != "pending" {
                    create = of(w.leased("a"));
                }
                if state == "uncertain" {
                    let i = create.clone().unwrap();
                    w.report("a", &i, &json!({"kind": "uncertain"}));
                }
                w.with_names(&["z"]).unwrap();
                w.ever.insert("z".into());
                match between {
                    "restart" => w = w.restart(),
                    "parent" => assert!(w.remove("dora")),
                    "remove" => {
                        let r = w.commit(&[], "z", &json!([]));
                        assert!(r.is_ok(), "{}: {r:?}", w.what);
                    }
                    "sixteen minutes" => w.later(16),
                    _ => {}
                }
                let (policy, _) = w.policy();
                let named = policy["members"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["member_id"] == "z");
                assert_eq!(named, between != "remove", "{}", w.what);
                w.is_taken("z");
                if between == "remove" || between == "sixteen minutes" {
                    let open = "SELECT intent_id FROM intents WHERE member_id = 'z'
                        AND kind = 'create' AND state IN ('pending', 'dispatching', 'uncertain')";
                    // A `create` that a driver has does not expire (SPEC §14.7).
                    let ends = between == "remove" || state == "pending";
                    assert_eq!(w.rows(open).is_empty(), ends, "{}", w.what);
                    if between == "remove" {
                        continue;
                    }
                    // The operator plans another one, once nothing of the first is open.
                    let ids = w.rows(
                        "SELECT intent_id FROM intents WHERE member_id = 'z'
                        AND state IN ('pending', 'dispatching', 'uncertain')",
                    );
                    for id in ids {
                        let p = json!({"intent_id": id, "action": "abandon",
                            "operation_id": w.op()});
                        w.gated("intent.resolve", &p).unwrap();
                    }
                    let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": "z",
                        "replay_key": "again", "launch_digest": digest("bb"),
                        "prompt_digest": digest("cc")}]);
                    let r = w.commit(&[], "", &plan);
                    assert!(r.is_ok(), "{}: {r:?}", w.what);
                    create = of(w.leased("a"));
                } else if state == "uncertain" || state != "pending" && between == "restart" {
                    let id = w
                        .rows("SELECT intent_id FROM intents WHERE member_id = 'z'")
                        .remove(0);
                    let p = json!({"intent_id": id, "action": "retry", "accept_duplicate": true,
                        "operation_id": w.op()});
                    w.gated("intent.resolve", &p).unwrap();
                    create = of(w.leased("a"));
                } else if state == "pending" {
                    create = of(w.leased("a"));
                }
                let create = create.unwrap_or_else(|| panic!("{}: no create", w.what));
                let p = json!({"swarm_id": SWARM, "operation_id": w.op(), "member_id": "z",
                    "intent_id": create["intent_id"], "binding": binding("z")});
                let r = w.call("a", "session.bind", &p);
                let r = r.unwrap_or_else(|e| panic!("{}: bind {e:?}", w.what));
                // The generation from before the adoption lives on.
                let state = "SELECT state FROM lineage WHERE member_id = 'z'";
                assert_eq!(w.rows(state), ["active"], "{}", w.what);
                let z = Member {
                    configured: true,
                    parent: Some("dora".into()),
                    ..Member::default()
                };
                w.members.insert("z".into(), z);
                w.began("z", &r["session"]);
                w.check();
                // A reset finds the launch that the bind completed.
                let p = json!({"swarm_id": SWARM, "member_id": "z", "operation_id": w.op(),
                    "expected_session": w.members["z"].session, "replay_key": "reset-z"});
                let r = w.call("operator", "member.reset", &p);
                assert!(r.is_ok(), "{}: reset {r:?}", w.what);
                w = w.restart();
                assert!(w.h.service.is_served(&SWARM.parse().unwrap()), "{}", w.what);
            }
        }
    }

    const NOWHERE: &str = "swarm_7123456789ABCDEFGHJKMNPQRS";

    fn short(r: &Result<Value, String>) -> String {
        format!("{r:?}").chars().take(160).collect()
    }

    /// Messages of a member that a policy removes on a native Swarm, of every state, as
    /// sender and as recipient: the removal settles them (A1). The switch waits for the others,
    /// settles none, and what was given to a driver is stranded.
    #[test]
    fn a_removal_settles_the_messages_of_everybody_who_left() {
        for how in ['n', 'k'] {
            let mut w = World::native();
            w.what = format!("left {how}:");
            let pins: BTreeMap<String, Value> = (w.members.iter())
                .map(|(m, s)| (m.clone(), s.session.clone().unwrap()))
                .collect();
            let pairs = [
                ("lead", "dora"),
                ("dora", "lead"),
                ("lead", "bob"),
                ("bob", "lead"),
                ("dora", "bob"),
                ("bob", "dora"),
            ];
            // Per pair one that may have arrived, one with an open lease, one that waits.
            w.under_the_kernel(|w| {
                for round in 0..3 {
                    for (from, to) in pairs {
                        let p = json!({"swarm_id": SWARM, "from": pins[from], "to": to,
                            "thread_id": format!("t{round}"), "summary": "s", "body": "b",
                            "idempotency_key": w.op()});
                        w.call(driver_of(from), "message.send", &p).unwrap();
                    }
                    if round < 2 {
                        for who in ["a", "b"] {
                            let r = w.call(who, "driver.lease", &json!({"max": 8}));
                            for l in r.unwrap()["leases"].as_array().unwrap() {
                                w.given
                                    .insert(l["delivery_id"].as_str().unwrap().to_owned());
                                if round == 0 {
                                    let p = json!({"delivery_id": l["delivery_id"],
                                        "lease_epoch": l["lease_epoch"], "outcome":
                                            {"kind": "uncertain", "reason": "turn_canceled"}});
                                    w.call(who, "driver.report", &p).unwrap();
                                }
                            }
                        }
                    }
                }
            });
            let of = |w: &World, dora: bool| {
                let not = if dora { "" } else { "NOT" };
                w.rows(&format!(
                    "SELECT state || ' ' || stranded || ' ' || count(*) FROM deliveries
                     WHERE swarm = '{SWARM}' AND {not} (sender = 'dora' OR recipient = 'dora')
                     GROUP BY state, stranded ORDER BY 1"
                ))
            };
            let first = of(&w, true);
            println!("{how}: {first:?} {:?}", of(&w, false));
            for state in ["queued", "dispatching", "uncertain"] {
                assert!(first.iter().any(|s| s.starts_with(state)), "{first:?}");
            }
            w.remove("dora");
            let waits = |of: &[String]| {
                let open = ["queued", "dispatching"];
                of.iter().any(|s| open.iter().any(|o| s.starts_with(o)))
            };
            assert!(!waits(&of(&w, true)), "{how}: {:?}", of(&w, true));
            assert!(waits(&of(&w, false)), "{how}: {:?}", of(&w, false));
            // The policy says that a message lives ten hours.
            w.h.clock.advance(600 * 60_000);
            w.h.tick().unwrap();
            assert!(!waits(&of(&w, false)), "{how}: {:?}", of(&w, false));
            let last = w.prepare(how);
            let r = w.finish(&last).unwrap();
            println!("{how}: {:?} {:?}", of(&w, true), of(&w, false));
            println!("{how}: {}", r["settled"]);
            let settled = r["settled"].as_array().unwrap().iter();
            assert_eq!(
                settled.filter(|s| s["kind"] == "delivery").count(),
                0,
                "{how}"
            );
            w.changed_by(how, &last, &r);
            w.last();
        }
    }

    /// The driver that was given a message can still say, after the change, that it arrived
    /// (SPEC §14.9, `driver.reconcile`). Another driver cannot, and what it does not know
    /// changes nothing.
    #[test]
    fn late_evidence_counts_only_from_the_driver_of_the_lease() {
        for (how, back) in [('b', true), ('o', true), ('k', false)] {
            for evidence in ["handed_off", "not_attempted", "unknown"] {
                let mut w = before(how);
                w.what = format!("evidence {how} {back} {evidence}:");
                if !w.kernel {
                    let pin = w.members["lead"].session.clone();
                    let p = json!({"swarm_id": SWARM, "from": pin, "to": "bob",
                        "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": "one"});
                    w.under_the_kernel(|w| {
                        w.call("a", "message.send", &p).unwrap();
                        let r = w.call("b", "driver.lease", &json!({"max": 1}));
                        let id = r.unwrap()["leases"][0]["delivery_id"].clone();
                        w.given.insert(id.as_str().unwrap().to_owned());
                    });
                }
                if !w.kernel {
                    // A lease that nobody holds lapses with the first pass after a start.
                    w.h = w.h.restart().unwrap();
                    w.h.tick().unwrap();
                }
                let last = w.prepare(how);
                let r = w.finish(&last).unwrap();
                println!("answer {how}: {r}");
                w.changed_by(how, &last, &r);
                if back {
                    w = w.step('k').unwrap();
                }
                if !w.kernel {
                    continue;
                }
                let of = |w: &World| {
                    w.rows(&format!(
                        "SELECT delivery_id || ' ' || lease_epoch || ' ' || state || ' ' ||
                         stranded FROM deliveries WHERE swarm = '{SWARM}' AND recipient = 'bob'
                         AND stranded = 1 ORDER BY admission_order"
                    ))
                };
                let first = of(&w);
                assert!(!first.is_empty(), "{}", w.what);
                let one: Vec<&str> = first[0].split(' ').collect();
                for who in ["a", "b"] {
                    let p = json!({"sessions": [], "deliveries": [{"delivery_id": one[0],
                        "lease_epoch": one[1].parse::<u64>().unwrap(), "evidence": evidence}]});
                    let r = w.call(who, "driver.reconcile", &p);
                    let after = of(&w);
                    let arrived = who == "b" && evidence == "handed_off";
                    let expected = if arrived {
                        format!("{} {} handed_off 1", one[0], one[1])
                    } else {
                        first[0].clone()
                    };
                    assert_eq!(after[0], expected, "{} {who}: {r:?}", w.what);
                }
                w.last();
            }
        }
    }

    /// A ledger from before this rule: the start leaves the sessions as they are, and the
    /// next switch ends those that it does not bind.
    #[test]
    fn a_start_sweeps_no_session_from_before() {
        for how in ['n', 'i', 'k'] {
            let mut w = from_before(how);
            let open = "SELECT session_id FROM sessions ORDER BY 1";
            let first = w.rows(open);
            assert_eq!(first.len(), 8, "{first:?}");
            w.h = w.h.restart().unwrap();
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()));
            assert_eq!(w.rows(open), first);
            let w = w.step(how).unwrap().restart();
            assert!(w.h.service.is_served(&SWARM.parse().unwrap()));
        }
    }

    /// Such a session of a member that is under the kernel again without a binding: its
    /// driver ends it, nobody is told to do anything, and the member can start anew.
    #[test]
    fn a_session_from_before_is_cleared_by_its_driver() {
        for start in [false, true] {
            let mut w = World::new().step('b').unwrap().step('n').unwrap();
            let bob = w.rows(&format!(
                "SELECT session_id FROM past_sessions WHERE swarm_id = '{SWARM}'
                 AND member = 'bob'"
            ));
            assert_eq!(bob.len(), 1);
            let sql = reopened(&format!("session_id = '{}'", bob[0]));
            assert_eq!(w.sql(&sql), 1);
            if start {
                w = w.restart();
                assert!(w.h.service.is_served(&SWARM.parse().unwrap()));
            }
            let intents = w.rows("SELECT intent_id || state FROM intents ORDER BY 1");
            let p = json!({"swarm_id": SWARM, "operation_id": "clear", "reason": "lost",
                "session": {"session_id": bob[0], "epoch": 1}});
            w.done("b", "session.end", &p);
            let after = w.rows("SELECT intent_id || state FROM intents ORDER BY 1");
            assert_eq!(after, intents);
            w.sessions.get_mut(&bob[0]).unwrap().2 = Some("other");
            w.what = "cleared".to_owned();
            w.check();
            assert!(w.create());
            w.check();
        }
    }
}
