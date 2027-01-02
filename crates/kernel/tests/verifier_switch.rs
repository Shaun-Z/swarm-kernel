//! What a human reads before a switch is what the switch does (SPEC §12.4, §14.9). Every method
//! of the protocol runs between the approval and the call. The ledger and the answers of the
//! kernel after the switch are compared with the text alone. Without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use serde_json::{Value, json};
    use swarm_kernel::operator;
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::traits::NoFaults;
    use swarm_kernel_proto::envelope::{Method, parse_params};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore as _;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::session_rows::{EVERY_SESSION, reopened};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_2: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const DRV_3: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const BEGIN: &str = "paseo.swarm.mode.begin";

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// `boss` may spawn and hand on; `hand` may read files and has two rights that `boss` does
    /// not have.
    fn base() -> Value {
        json!({"format": 2,
            "roles": [
                {"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"},
                    {"capability": "files.read", "scope": ["docs", "src"]},
                    {"capability": "acme:deploy", "scope": ["stage", "test"]}]},
                {"role_id": "hand", "grants": [{"capability": "files.read", "scope": ["src", "etc"]},
                    {"capability": "team.message", "scope": ["lead"]},
                    {"capability": "shell"},
                    {"capability": "acme:deploy", "scope": ["stage", "live"]}]},
                {"role_id": "guest", "grants": []},
                {"role_id": "free"}],
            "members": [{"member_id": "lead", "role_id": "boss", "pool": "fast"},
                {"member_id": "alice", "role_id": "boss", "pool": "fast"},
                {"member_id": "bob", "role_id": "free", "pool": "slow"},
                {"member_id": "carol", "role_id": "guest"}],
            "concurrency": {"pools": {"fast": 4, "slow": 3}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 9, "max_depth": 3,
                "allowed_pools": ["fast", "slow"], "out_of_policy": "propose"}})
    }

    /// The policy of the host, with its generated members.
    fn hosted() -> Value {
        let mut p = base();
        for (name, role, pool, parent) in [
            ("kid", "hand", "fast", "alice"),
            ("grandkid", "boss", "slow", "kid"),
            ("temp", "free", "slow", "lead"),
            ("mute", "guest", "fast", "lead"),
        ] {
            let m = json!({"member_id": name, "role_id": role, "pool": pool,
                "parent_member_id": parent});
            p["members"].as_array_mut().unwrap().push(m);
        }
        p
    }

    struct World {
        h: Harness<SqliteStore>,
        n: u32,
    }

    impl World {
        fn on(authority: &Value, policy: &Value) -> Self {
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]})
            };
            let session = |id: &str, name: &str| {
                json!({"session_id": id, "member_id": name, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("agent-{name}")}})
            };
            let h = authority_harness(&json!({
            "clock": {"now_utc_ms": NOW}, "policy": policy,
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "observer": {"kind": "observer", "id": OBS, "scopes": [SWARM],
                    "operator": OP, "capabilities": ["ext.paseo"]},
                "driver": driver(DRV), "driver_2": driver(DRV_2), "driver_3": driver(DRV_3)},
            "passphrases": ["operator"],
            "authority": {SWARM: authority},
            // No kernel makes a session in a Swarm that was never switched.
            "sessions": if authority["authority"] == "kernel" {
                json!([session(LEAD, "lead"), session(ALICE, "alice")])
            } else {
                json!([])
            }}))
            .unwrap();
            // The restart adds what every real ledger has beside such an authority.
            Self {
                h: h.restart().unwrap(),
                n: 0,
            }
        }

        /// The kernel serves the Swarm; everything that can be open is.
        fn kernel() -> Self {
            let on = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
            let mut w = Self::on(&on, &base());
            w.attach("driver", 1);
            w.spawn("alice", "kid", "fast");
            w.bind("kid");
            w.spawn("lead", "later", "slow");
            w.spawn("lead", "asked", "other");
            for n in 0..4 {
                w.send("kid", &format!("kid-{n}"));
                w.send("alice", &format!("alice-{n}"));
            }
            // One message of each has been offered, one is with the agent, and what became of a
            // third is not known.
            for kind in ["uncertain", "handed_off", ""] {
                let r = w.done("driver", "driver.lease", &json!({"max": 8}));
                for l in r["leases"].as_array().unwrap() {
                    let p = json!({"delivery_id": l["delivery_id"],
                        "lease_epoch": l["lease_epoch"], "outcome": {"kind": kind}});
                    if !kind.is_empty() {
                        w.done("driver", "driver.report", &p);
                    }
                }
            }
            w.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            w
        }

        /// The native path has the Swarm, and the kernel never did.
        fn never() -> Self {
            let mut host = hosted();
            let left = json!({"member_id": "left", "role_id": "free", "pool": "slow"});
            host["members"].as_array_mut().unwrap().push(left);
            let mut w = Self::on(&json!({"authority": "native", "native_mode": "off"}), &host);
            let p = w.host_commit(&hosted());
            w.approve("policy.commit", &p);
            w.done("operator", "policy.commit", &p);
            // The host compares its decisions with those of the kernel.
            let p = window(&mut w);
            w.approve("paseo.shadow.window.open", &p);
            w.done("operator", "paseo.shadow.window.open", &p);
            w
        }

        /// The native path has the Swarm again. `kid` was a generated member of the kernel.
        fn back() -> Self {
            let mut w = Self::kernel();
            let p = w.away();
            w.approve(BEGIN, &p);
            let begun = w.done("operator", BEGIN, &p);
            w.h.clock.advance(60_001);
            let p = json!({"operation_id": w.op(), "transition_id": begun["transition_id"]});
            w.done("operator", "paseo.swarm.mode.commit", &p);
            let p = w.host_commit(&hosted());
            w.approve("policy.commit", &p);
            w.done("operator", "policy.commit", &p);
            w
        }

        fn op(&mut self) -> String {
            self.n = self.n.checked_add(1).unwrap();
            format!("op-{}", self.n)
        }

        fn call_as(&mut self, c: &Caller, method: &str, p: &Value) -> Result<Value, String> {
            let r = self.h.call(c, method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let why = format!("{} {}", text(&e["code"]), text(&e["data"]["reason"]));
            Err(why.trim_end().to_owned())
        }

        /// The answer, or `<code> <reason>` of a refusal.
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let at = if who == "operator" { 2 } else { 1 };
            let c = self.h.caller(who).unwrap().on(ConnectionId(at));
            self.call_as(&c, method, p)
        }

        #[track_caller]
        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            self.call(who, method, p)
                .unwrap_or_else(|e| panic!("{method} {p}: {e}"))
        }

        /// What `operator approve` shows, from a store of its own beside the kernel's, or why it
        /// asks for no passphrase.
        fn shown(&self, method: &str, p: &Value) -> Result<String, String> {
            let file = json!({"format": 1, "operator": OP, "kind": "operation",
                "method": method, "params": p});
            let r = operator::parse_request(file.to_string().as_bytes())?;
            let dir = self.h.service.store().temp_dir().unwrap();
            let beside = SqliteStore::open_beside_damage(&dir, Arc::new(NoFaults), false);
            let mut service = Service::without_leases(
                beside.map_err(|e| e.to_string())?,
                self.h.clock.clone(),
                Arc::new(SeededRandom::new(5)),
                Arc::new(NoFaults),
                Config::new(self.h.node),
            );
            // As the command does it: a Swarm with damaged records gets no text.
            let params = parse_params(r.method, r.params.clone()).map_err(|e| e.to_string())?;
            let named = service.damaged_swarm_named(&params);
            if named.map_err(|e| e.to_string())?.is_some() {
                return Err("corrupt_store: damaged records".into());
            }
            let both = service
                .store()
                .at_one_commit(|| operator::approval(&service, &r));
            Ok(both.map_err(|e| e.to_string())??.text)
        }

        fn approve(&mut self, method: &str, p: &Value) {
            self.h.approve("operator", method, p).unwrap();
        }

        fn rows(&self, sql: &str) -> Vec<String> {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            let mut s = db.prepare(sql).unwrap();
            let rows = s.query_map([], |r| r.get::<_, String>(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        fn session(&self, member: &str) -> Value {
            let sql = format!(
                "SELECT json_object('session_id', session_id, 'epoch', epoch) FROM {EVERY_SESSION}
                 WHERE member = '{member}' ORDER BY epoch DESC LIMIT 1"
            );
            let row = self.rows(&sql);
            row.first().map_or(
                json!({"session_id": "sess_7123456789ABCDEFGHJKMNPQRS", "epoch": 1}),
                |r| serde_json::from_str(r).unwrap(),
            )
        }

        fn attach(&mut self, who: &str, worker: u64) {
            let p = json!({"swarm_id": SWARM, "worker_generation": worker,
                "binding_kinds": ["paseo"], "operation_id": self.op()});
            self.done(who, "driver.attach", &p);
        }

        fn spawn(&mut self, parent: &str, name: &str, pool: &str) {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "parent": self.session(parent), "member_id": name,
                "binding_kind": "paseo", "pool": pool, "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("ee"), "prompt_digest": digest("cc"),
                "replay_key": op, "operation_id": op});
            self.done("driver", "member.spawn", &p);
        }

        fn bind(&mut self, name: &str) {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            let all = r["intents"].as_array().unwrap();
            let i = all.iter().find(|i| i["member_id"] == name).unwrap();
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "member_id": name,
                "intent_id": i["intent_id"],
                "binding": {"kind": "paseo", "handle": format!("agent-{name}")}});
            self.done("driver", "session.bind", &p);
        }

        fn send(&mut self, to: &str, key: &str) {
            let p = json!({"swarm_id": SWARM, "from": self.session("lead"), "to": to,
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
            self.done("driver", "message.send", &p);
        }

        fn number(&self, sql: &str) -> u64 {
            let sql = format!("SELECT CAST(({sql}) AS TEXT)");
            self.rows(&sql)[0].parse().unwrap()
        }

        fn host_commit(&mut self, policy: &Value) -> Value {
            let revision = self.number("SELECT max(revision) FROM policies");
            json!({"swarm_id": SWARM, "expected_revision": revision, "digest": digest("dd"),
                "policy": policy, "operation_id": self.op()})
        }

        /// What both directions name.
        fn both(&mut self, to: &str) -> Value {
            let host = json!({"control_revision": 7, "worker_ref": "worker-1", "barrier": {
                "closed_at_ms": 5, "last_admission_ms": 4, "workers_quiesced": true}});
            json!({"swarm_id": SWARM, "operation_id": self.op(), "to": to,
                "expected_mode_revision": self.number(
"SELECT coalesce(max(mode_revision), 0) FROM paseo_swarms"),
                "expected_policy_revision": self.number("SELECT max(revision) FROM policies"),
                "drain_timeout_ms": 60_000, "host": host})
        }

        fn away(&mut self) -> Value {
            let mut p = self.both("native");
            p["native_mode"] = json!("off");
            p
        }

        fn home(&mut self) -> Value {
            let mut p = self.both("kernel");
            let of = |c: &str| {
                format!("SELECT {c} FROM swarm_authority JOIN paseo_swarms USING (swarm_id)")
            };
            let policy = self
                .rows("SELECT CAST(policy AS TEXT) FROM policies ORDER BY revision DESC LIMIT 1");
            let mut wire: PolicyWire = serde_json::from_str(&policy[0]).unwrap();
            let gone = wire.members.iter().filter(|m| m.parent_member_id.is_some());
            let import: Vec<String> = gone.map(|m| m.member_id.0.to_string()).collect();
            wire.members.retain(|m| m.parent_member_id.is_none());
            let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
            for (name, v) in [
                (
                    "expected_placement_revision",
                    json!(self.number(&of("placement_revision"))),
                ),
                (
                    "expected_lineage_revision",
                    json!(self.number(&of("lineage_revision"))),
                ),
                (
                    "expected_driver_epoch",
                    json!(self.number(&of("driver_epoch"))),
                ),
                ("manifest_digest", json!(none.as_str())),
                ("manifest_count", json!(0)),
                (
                    "placement",
                    json!({"project_ref": "p", "workspace_ref": "w"}),
                ),
                ("import", json!(import)),
                ("parentless_generated", json!([])),
                (
                    "resulting_policy_digest",
                    json!(wire.digest().unwrap().as_str()),
                ),
                ("confirmed_differences", json!(["round_robin_order"])),
                ("drivers", json!([DRV, DRV_2])),
                ("last_native_seq", json!(41)),
            ] {
                p[name] = v;
            }
            p
        }

        /// The commit toward `kernel`, with a session for each of `bound`.
        fn commit(&mut self, begun: &Value, bound: &[(&str, &str)]) -> Result<Value, String> {
            let bindings: Vec<Value> = bound
                .iter()
                .map(|(m, d)| {
                    json!({"member_id": m, "driver_id": d,
                        "binding": {"kind": "paseo", "handle": format!("again-{m}")}})
                })
                .collect();
            let p = json!({"operation_id": self.op(), "transition_id": begun["transition_id"],
                "bindings": bindings});
            self.call("operator", "paseo.swarm.mode.commit", &p)
        }
    }

    /// A line `<label>: <value>` of the head of the text.
    fn field<'a>(text: &'a str, label: &str) -> &'a str {
        let start = format!("  {label}:");
        let line = text.lines().find_map(|l| l.strip_prefix(&start));
        line.unwrap_or_else(|| panic!("{label}: {text}")).trim()
    }

    /// The text without what is the request's own and what it calls the state of now.
    fn bound_lines(text: &str) -> Vec<&str> {
        let now = [
            "  operation_id:",
            "  request digest:",
            "  open now:",
            "  closes:",
            "      open mail now:",
        ];
        text.lines()
            .filter(|l| !now.iter().any(|n| l.starts_with(n)))
            .collect()
    }

    fn window(w: &mut World) -> Value {
        let policy = w.number("SELECT max(revision) FROM policies");
        let mode = w.number("SELECT mode_revision FROM paseo_swarms");
        json!({"swarm_id": SWARM, "observer": OBS, "operation_id": w.op(),
            "policy_revision": policy, "control_revision": 4, "mode_revision": mode,
            "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                "members_sandboxed": true}})
    }

    type Start = fn() -> World;

    /// One request of a method, made for the world as it is.
    type Make = fn(&mut World) -> Value;

    /// A request for every method of the protocol, who makes it, and whether the Swarm's ID is
    /// all it needs.
    fn every() -> Vec<(&'static str, &'static str, Make)> {
        fn of(_: &mut World) -> Value {
            json!({"swarm_id": SWARM})
        }
        fn first(w: &World, sql: &str, else_: &str) -> String {
            w.rows(sql)
                .first()
                .cloned()
                .unwrap_or_else(|| else_.to_owned())
        }
        fn transition(w: &World) -> String {
            // Not the one that the fixture has in place of the first switch.
            let sql =
                "SELECT transition_id FROM paseo_swarm_transitions WHERE begin_params IS NOT NULL
                ORDER BY phase IN ('fencing_in', 'draining_out') DESC, rowid";
            first(w, sql, "trn_7123456789ABCDEFGHJKMNPQRS")
        }
        fn window_id(w: &World) -> String {
            let sql = "SELECT window_id FROM paseo_shadow_windows ORDER BY rowid DESC";
            first(w, sql, "win_7123456789ABCDEFGHJKMNPQRS")
        }
        fn delivery(w: &World, state: &str) -> String {
            let sql = format!("SELECT delivery_id FROM deliveries WHERE state = '{state}'");
            first(w, &sql, "dlv_7123456789ABCDEFGHJKMNPQRS")
        }
        fn intent(w: &World) -> String {
            let sql = "SELECT intent_id FROM intents WHERE state <> 'done'";
            first(w, sql, "int_7123456789ABCDEFGHJKMNPQRS")
        }
        fn handback(w: &World) -> (String, String) {
            let sql = "SELECT handback_id FROM paseo_handbacks";
            let id = first(w, sql, "hbk_7123456789ABCDEFGHJKMNPQRS");
            let sql = "SELECT digest FROM paseo_handbacks";
            (id, first(w, sql, &digest("aa")))
        }
        fn proposal(w: &World) -> (String, String) {
            let sql = "SELECT proposal_id FROM proposals WHERE state = 'pending'";
            let id = first(w, sql, "prop_7123456789ABCDEFGHJKMNPQRS");
            let sql = "SELECT 'sha256:' || lower(hex(proposal_digest)) FROM proposals WHERE state = 'pending'";
            (id, first(w, sql, &digest("aa")))
        }
        vec![
            ("operator", "policy.commit", |w| {
                let kernel = w.rows("SELECT authority FROM swarm_authority")[0] == "kernel";
                let mut policy = if kernel { base() } else { hosted() };
                policy["concurrency"]["expiry_minutes"] = json!(31);
                let mut p = w.host_commit(&policy);
                if kernel {
                    p["plan"] = json!([]);
                }
                p
            }),
            ("operator", "policy.get", of),
            ("operator", "swarm.create", |w| {
                json!({"operation_id": w.op(), "policy": base(),
                    "registration": {"locator": "/other", "team_id": "t", "title": "T"}})
            }),
            ("driver", "session.bind", |w| {
                json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": w.op(),
                    "binding": {"kind": "paseo", "handle": "bob-1"}})
            }),
            ("driver", "message.send", |w| {
                json!({"swarm_id": SWARM, "from": w.session("lead"), "to": "bob", "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": w.op()})
            }),
            ("operator", "message.get", |w| {
                let sql = "SELECT json_object('swarm_id', swarm, 'origin_node', node,
                    'origin_seq', seq) FROM messages";
                let none = json!({"swarm_id": SWARM,
                    "origin_node": swarm_kernel_testkit::harness::NODE, "origin_seq": 1});
                let id = first(w, sql, &none.to_string());
                json!({"message_id": serde_json::from_str::<Value>(&id).unwrap()})
            }),
            ("operator", "message.list", of),
            ("driver", "driver.lease", |_| json!({"max": 8})),
            ("driver", "driver.report", |w| {
                json!({"delivery_id": delivery(w, "dispatching"), "lease_epoch": 1,
                    "outcome": {"kind": "handed_off"}})
            }),
            ("driver", "driver.reconcile", |w| {
                json!({"sessions": [], "deliveries": [{"delivery_id": delivery(w, "dispatching"),
                    "lease_epoch": 1, "evidence": "not_attempted"}]})
            }),
            (
                "driver",
                "driver.occupancy",
                |w| json!({"sessions": [{"session": w.session("lead"), "state": "running"}]}),
            ),
            ("driver", "driver.availability", |w| {
                json!({"swarm_id": SWARM, "session": w.session("lead"), "report_id": "r-1",
                    "state": "unavailable", "reason": "network"})
            }),
            ("operator", "delivery.resolve", |w| {
                json!({"swarm_id": SWARM, "delivery_id": delivery(w, "uncertain"),
                    "action": "abandon", "operation_id": w.op()})
            }),
            ("operator", "swarm.list", |_| json!({})),
            (
                "operator",
                "operation.lookup",
                |_| json!({"method": "policy.commit", "operation_id": "op-1"}),
            ),
            ("driver_2", "driver.attach", |w| {
                json!({"swarm_id": SWARM, "worker_generation": 9, "binding_kinds": ["paseo"],
                    "operation_id": w.op()})
            }),
            ("driver", "member.spawn", |w| {
                let op = w.op();
                json!({"swarm_id": SWARM, "parent": w.session("lead"), "member_id": "new",
                    "binding_kind": "paseo", "pool": "fast", "grants": [], "request_digest": digest("aa"),
                    "launch_digest": digest("ee"), "prompt_digest": digest("cc"),
                    "replay_key": op, "operation_id": op})
            }),
            ("operator", "member.approve", |w| {
                let (id, digest) = proposal(w);
                json!({"swarm_id": SWARM, "proposal_id": id, "proposal_digest": digest,
                    "operation_id": w.op()})
            }),
            (
                "operator",
                "member.reject",
                |w| json!({"swarm_id": SWARM, "proposal_id": proposal(w).0, "operation_id": w.op()}),
            ),
            (
                "operator",
                "member.terminate",
                |w| json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": w.op()}),
            ),
            ("operator", "lineage.get", of),
            ("operator", "member.proposals", of),
            ("driver", "driver.intents", of),
            ("driver", "driver.intent_report", |w| {
                json!({"intent_id": intent(w), "lease_epoch": 1,
                    "outcome": {"kind": "uncertain"}})
            }),
            (
                "operator",
                "intent.resolve",
                |w| json!({"intent_id": intent(w), "action": "abandon", "operation_id": w.op()}),
            ),
            ("operator", "intent.list", of),
            ("operator", "approval.list", of),
            ("operator", "audit.list", of),
            ("operator", "credential.list", of),
            ("operator", "member.reset", |w| {
                json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": w.session("kid"),
                    "replay_key": w.op(), "operation_id": w.op()})
            }),
            (
                "operator",
                "member.release",
                |w| json!({"swarm_id": SWARM, "member_id": "kid", "operation_id": w.op()}),
            ),
            (
                "driver",
                "driver.detach",
                |w| json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": w.op()}),
            ),
            ("driver", "session.end", |w| {
                json!({"swarm_id": SWARM, "session": w.session("alice"), "reason": "lost",
                    "operation_id": w.op()})
            }),
            ("operator", "session.open", |w| {
                json!({"swarm_id": SWARM, "member_id": "alice",
                    "expected_session": w.session("alice"), "operation_id": w.op()})
            }),
            (
                "operator",
                "session.credential.issue",
                |w| json!({"swarm_id": SWARM, "session": w.session("alice"), "operation_id": w.op()}),
            ),
            (
                "operator",
                "session.credential.revoke",
                |w| json!({"swarm_id": SWARM, "session": w.session("alice")}),
            ),
            ("driver", "capability.check", |w| {
                json!({"swarm_id": SWARM, "actor": w.session("lead"), "capability": "files.read",
                    "purpose": "use", "scope": "src"})
            }),
            ("operator", "swarm.status", of),
            ("operator", "paseo.swarm.register", |w| {
                let sql = "SELECT json_object('locator', locator, 'team_id', team_id) FROM swarms";
                let mut p: Value = serde_json::from_str(&first(w, sql, "{}")).unwrap();
                p["operation_id"] = json!(w.op());
                p["registration"] = json!({"project_ref": "p-9", "workspace_ref": "w-9",
                    "team_title": "Another title"});
                p
            }),
            ("operator", "paseo.shadow.window.open", window),
            (
                "operator",
                "paseo.shadow.window.close",
                |w| json!({"window_id": window_id(w), "operation_id": w.op(), "reason": "enough"}),
            ),
            (
                "operator",
                "paseo.shadow.window.discard",
                |w| json!({"window_id": window_id(w), "operation_id": w.op()}),
            ),
            ("observer", "paseo.shadow.submit", |w| {
                json!({"window_id": window_id(w), "observations": [{"observation_id": "b-lead",
                    "observed_at": NOW, "capture": {"run_id": "run-1", "ordinal": 1},
                    "kind": "fact", "fact": "session_bound", "data": {"member_id": "lead",
                        "agent_ref": "agent-lead", "provider": "codex", "generation": 1}}]})
            }),
            ("observer", "paseo.shadow.gap", |w| {
                json!({"window_id": window_id(w), "gap_id": "g", "reason": "restart", "count": 1,
                    "from": NOW, "to": NOW})
            }),
            ("operator", "paseo.shadow.report", of),
            ("operator", "paseo.shadow.windows", of),
            ("operator", "paseo.shadow.stages", of),
            ("operator", "paseo.swarm.mode.get", of),
            ("operator", "paseo.placement.change", |w| {
                let at = w.number("SELECT placement_revision FROM swarm_authority");
                json!({"swarm_id": SWARM, "expected_placement_revision": at, "rebind": [],
                    "placement": {"project_ref": "x", "workspace_ref": "y"},
                    "operation_id": w.op()})
            }),
            ("operator", "paseo.swarm.mode.begin", |w| {
                if w.rows("SELECT authority FROM swarm_authority")[0] == "kernel" {
                    w.away()
                } else {
                    w.home()
                }
            }),
            ("operator", "paseo.swarm.mode.settle", |w| {
                json!({"transition_id": transition(w), "operation_id": w.op(),
                    "items": [{"item_ref": "m1", "kind": "message", "disposition": "delivered"}]})
            }),
            (
                "operator",
                "paseo.swarm.mode.commit",
                |w| json!({"transition_id": transition(w), "operation_id": w.op()}),
            ),
            (
                "operator",
                "paseo.swarm.mode.abort",
                |w| json!({"transition_id": transition(w), "operation_id": w.op(), "reason": "r"}),
            ),
            (
                "operator",
                "paseo.swarm.handback.get",
                |w| json!({"swarm_id": SWARM, "handback_id": handback(w).0, "part": "header"}),
            ),
            ("operator", "paseo.swarm.handback.consume", |w| {
                let (id, digest) = handback(w);
                json!({"swarm_id": SWARM, "handback_id": id, "handback_digest": digest,
                    "consumer_operation_id": w.op()})
            }),
            (
                "operator",
                "paseo.swarm.mode.manifest",
                |w| json!({"swarm_id": SWARM, "transition_id": transition(w)}),
            ),
        ]
    }

    /// The methods of a session and of a connection. No request of a session names a mode.
    const APART: [&str; 6] = [
        "session.info",
        "session.members",
        "message.ack",
        "message.inbox",
        "hello",
        "auth",
    ];

    /// Runs every method between the approval of a switch and its call, each in a world of its
    /// own. Returns what each of them did, and those that ended the approval, with the reason.
    /// The human reads the same text after every other one, up to what it calls the state of
    /// now, and one that ends the approval is refused with its reason before the passphrase.
    fn sweep(world: Start, ask: Make) -> [BTreeMap<String, String>; 2] {
        let (mut did, mut ended) = (BTreeMap::new(), BTreeMap::new());
        for (who, method, make) in every() {
            let mut w = world();
            let p = ask(&mut w);
            let before = w.shown(BEGIN, &p).unwrap();
            w.approve(BEGIN, &p);
            let request = make(&mut w);
            // Whatever needs no approval ignores it.
            w.h.approve("operator", method, &request).ok();
            let answer = w.call(who, method, &request);
            assert_ne!(answer, Err("invalid_params".into()), "{method} {request}");
            match (w.shown(BEGIN, &p), w.call("operator", BEGIN, &p)) {
                (Ok(after), Ok(_)) => {
                    assert_eq!(bound_lines(&before), bound_lines(&after), "{method}");
                }
                (Err(told), Err(why)) => {
                    let reason = why.rsplit(' ').next().unwrap().to_owned();
                    assert!(told.ends_with(&reason), "{method}: {told}: {why}");
                    ended.insert(method.to_owned(), reason);
                }
                other => panic!("{method}: {other:?}"),
            }
            let answer = answer.map_or_else(|e| e, |_| "done".to_owned());
            did.insert(method.to_owned(), answer);
        }
        for m in Method::ALL {
            let m = m.as_str();
            assert!(
                did.contains_key(m) != APART.contains(&m),
                "{m}: make a request for it"
            );
        }
        [did, ended]
    }

    #[track_caller]
    fn only_these_end_it(ended: &BTreeMap<String, String>, want: &[(&str, &str)]) {
        let ended: Vec<(&str, &str)> = ended.iter().map(|(m, r)| (&**m, &**r)).collect();
        assert_eq!(ended, want);
    }

    /// Toward `native` only an operator ends the approval: with another policy, a stop of
    /// everybody, which closes the spawning, or another switch.
    #[test]
    fn what_ends_the_approval_of_a_switch_to_native() {
        let [did, ended] = sweep(World::kernel, World::away);
        only_these_end_it(
            &ended,
            &[
                ("member.terminate", "revision_mismatch"),
                (BEGIN, "transition_in_progress"),
                ("policy.commit", "revision_mismatch"),
            ],
        );
        // What drivers and agents do is done, and not refused.
        for m in [
            "message.send",
            "driver.lease",
            "driver.report",
            "driver.reconcile",
            "driver.occupancy",
            "driver.availability",
            "driver.attach",
            "driver.detach",
            "driver.intents",
            "driver.intent_report",
            "member.spawn",
            "session.end",
        ] {
            assert_eq!(did[m], "done", "{m}");
        }
    }

    /// Toward `kernel` every other change is one of what the text calls the state of now.
    #[test]
    fn what_ends_the_approval_of_a_switch_to_kernel() {
        let writes: [(Start, &[&str]); 2] = [
            (
                World::never,
                &[
                    "driver.lease",
                    "paseo.shadow.window.open",
                    "paseo.shadow.window.close",
                    "paseo.shadow.submit",
                ],
            ),
            (
                World::back,
                &[
                    "delivery.resolve",
                    "paseo.shadow.window.open",
                    "paseo.swarm.handback.consume",
                ],
            ),
        ];
        for (world, writes) in writes {
            let [did, ended] = sweep(world, World::home);
            let want = [
                (BEGIN, "transition_in_progress"),
                ("policy.commit", "revision_mismatch"),
            ];
            only_these_end_it(&ended, &want);
            for m in writes {
                assert_eq!(did[*m], "done", "{m}");
            }
            // The kernel takes no session and no message of a Swarm that it does not have.
            for m in ["session.bind", "message.send"] {
                assert_eq!(did[m], "conflict not_kernel_authority", "{m}");
            }
        }
    }

    /// The rights in a line of the text: `None` stands for every scope.
    fn rights(line: &str) -> BTreeMap<String, Option<Vec<String>>> {
        let text = line.split(" grants: ").nth(1).unwrap();
        if let Some(names) = text.strip_prefix("default rules: ") {
            let names = names.strip_suffix(" (unscoped)").unwrap().split(", ");
            return names.map(|n| (n.to_owned(), None)).collect();
        }
        if text == "none" {
            return BTreeMap::new();
        }
        let one = |g: &str| {
            let (name, scope) = g.split_once(' ').unwrap();
            let scope = scope
                .strip_prefix("scope ")
                .map(|s| serde_json::from_str(s).unwrap());
            (serde_json::from_str(name).unwrap(), scope)
        };
        text.split("; ").map(one).collect()
    }

    /// The word in quotes after `label`.
    fn after<'a>(line: &'a str, label: &str) -> &'a str {
        let rest = line
            .split(label)
            .nth(1)
            .unwrap_or_else(|| panic!("{label}: {line}"));
        rest.trim_start_matches([' ', '"'])
            .split(['"', ' '])
            .next()
            .unwrap()
    }

    /// The kernel serves what the human read, taken from the text alone: who may do what, who
    /// generated whom, the mail, the policy, the numbers, the drivers, and how the old work ends.
    #[test]
    fn the_kernel_serves_what_the_human_read() {
        const CAPS: [&str; 7] = [
            "files.read",
            "files.write",
            "web.fetch",
            "shell",
            "web.search",
            "swarm.spawn",
            "team.message",
        ];
        for (world, again) in [(World::never as Start, false), (World::back, true)] {
            let mut w = world();
            let p = w.home();
            let seen = w.shown(BEGIN, &p).unwrap();
            let open: Vec<String> = w.rows(
                "SELECT delivery_id || ' ' || CASE WHEN outcome_unknown OR state IN ('uncertain', 'dispatching')
                    THEN 'uncertain' WHEN recipient = 'left' THEN 'expired' ELSE 'queued' END
                 FROM deliveries WHERE state IN ('queued', 'dispatching', 'uncertain')
                 ORDER BY 1",
            );
            let numbers = field(&seen, "open now");
            assert_eq!(after(numbers, "messages"), open.len().to_string(), "{seen}");
            for (label, sql) in [
                (
                    "generated members",
                    "SELECT count(*) FROM lineage WHERE state <> 'terminated'",
                ),
                ("sessions", "SELECT count(*) FROM sessions"),
                (
                    "intents",
                    "SELECT count(*) FROM intents WHERE state NOT IN ('done', 'failed')",
                ),
            ] {
                assert_eq!(
                    after(numbers, label),
                    w.number(sql).to_string(),
                    "{label}: {seen}"
                );
            }
            let before: BTreeMap<String, u64> = [("kid", u64::from(again))]
                .into_iter()
                .map(|(m, g)| (m.to_owned(), g))
                .collect();
            w.approve(BEGIN, &p);
            let begun = w.done("operator", BEGIN, &p);

            // Only a driver of the list, and then each of them for any member.
            let r = w.commit(&begun, &[("lead", DRV_3)]);
            assert_eq!(r, Err("invalid_params".into()));
            assert!(!seen.contains(DRV_3) && seen.contains(DRV) && seen.contains(DRV_2));
            let all = [
                ("lead", DRV),
                ("alice", DRV_2),
                ("bob", DRV),
                ("carol", DRV_2),
                ("kid", DRV),
                ("grandkid", DRV_2),
                ("temp", DRV),
                ("mute", DRV_2),
            ];
            w.commit(&begun, &all).unwrap();
            assert_eq!(
                w.rows("SELECT policy_digest FROM policies"),
                [field(&seen, "new policy")]
            );

            // The rights and the seat of everybody.
            let seats = || {
                seen.lines()
                    .filter(|l| l.starts_with("    \"") && l.contains(" grants: "))
            };
            let seats = seats().filter(|l| l.contains(" role ") || l.contains(" generated by "));
            let seats: BTreeMap<&str, &str> = seats.map(|l| (after(l, "    "), l)).collect();
            assert_eq!(seats.len(), all.len(), "{seen}");
            w.attach("driver", 7);
            w.attach("driver_2", 7);
            for (name, of) in all {
                let owner = if of == DRV { "driver" } else { "driver_2" };

                let line = seats[name];
                let rights = rights(line);
                for cap in CAPS {
                    // The number of checks has a limit over time.
                    w.h.clock.advance(5_000);
                    // A message goes to a member, and nobody writes to itself.
                    let mail = cap == "team.message";
                    let scopes = if mail {
                        ["lead", "bob", "kid"]
                    } else {
                        ["docs", "src", "etc"]
                    };
                    for scope in scopes.into_iter().filter(|s| *s != name) {
                        let may = match rights.get(cap) {
                            None => false,
                            Some(None) => true,
                            // A generated member that may write at all may write to its parent.
                            Some(Some(scopes)) => {
                                scopes.iter().any(|s| s == scope)
                                    || mail && line.contains(&format!("generated by \"{scope}\""))
                            }
                        };
                        let p = json!({"swarm_id": SWARM, "actor": w.session(name), "capability": cap,
                            "scope": scope, "purpose": "other"});
                        let r = w.done(owner, "capability.check", &p);
                        assert_eq!(r["allowed"], may, "{name} {cap} {scope}: {line}");
                    }
                }
                if !line.contains(" generated by ") {
                    continue;
                }
                let sql = format!(
                    "SELECT parent_member_id || ' ' || depth || ' ' || pool || ' ' || generation
                     FROM lineage WHERE member_id = '{name}' AND state <> 'terminated'"
                );
                let next = before.get(name).map_or(1, |g| g + 1);
                let told = format!(
                    "{} {} {} {next}",
                    after(line, "generated by"),
                    after(line, "depth"),
                    after(line, "pool")
                );
                assert_eq!(w.rows(&sql), [told], "{line}");
            }
            let was = "had this name before under the kernel, last as generation 1 (not ended;";
            assert_eq!(seen.contains(was), again, "{seen}");

            // The old work ends as the text says, and nothing else is left of the old period.
            let ended = w.rows("SELECT delivery_id || ' ' || state FROM deliveries ORDER BY 1");
            for d in &open {
                assert!(ended.contains(d), "{d}: {ended:?}");
            }
            let left = "SELECT count(*) FROM lineage WHERE state <> 'terminated'";
            assert_eq!(w.number(left), 4);
            let left = "SELECT count(*) FROM sessions";
            assert_eq!(w.number(left), all.len() as u64);
            let window = field(&seen, "closes").contains("the open shadow window");
            assert_eq!(window, !again);
            let left = "SELECT count(*) FROM paseo_shadow_windows WHERE state = 'open'";
            assert_eq!(w.number(left), 0);

            // The mail that a member finds.
            let mut told = BTreeMap::new();
            let mut last = "";
            for l in seen.lines() {
                if let Some(n) = l.strip_prefix("      open mail now: ") {
                    told.insert(last, n.parse::<usize>().unwrap());
                } else if l.starts_with("    \"") {
                    last = after(l, "    ");
                }
            }
            assert_eq!(
                told,
                if again {
                    BTreeMap::from([("kid", 3)])
                } else {
                    BTreeMap::new()
                },
                "{seen}"
            );
            for name in ["kid", "temp"] {
                let p =
                    json!({"swarm_id": SWARM, "session": w.session(name), "operation_id": w.op()});
                w.approve("session.credential.issue", &p);
                let c = w.done("operator", "session.credential.issue", &p);
                let c = c["credential_id"].as_str().unwrap().parse().unwrap();
                let c = Caller::session(c, SWARM.parse().unwrap()).on(ConnectionId(9));
                let inbox = w.call_as(&c, "message.inbox", &json!({})).unwrap();
                let found = inbox["items"].as_array().unwrap().len();
                assert_eq!(
                    found,
                    told.get(name).copied().unwrap_or(0),
                    "{name}: {inbox}"
                );
            }

            // The numbers go on from the one of the host.
            let last: u64 = field(&seen, "last_native_seq")
                .split(';')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            let p = json!({"swarm_id": SWARM, "from": w.session("lead"), "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "next"});
            let sent = w.done("driver", "message.send", &p);
            assert_eq!(sent["message_id"]["origin_seq"], last + 1);
        }
    }

    /// A created Swarm never switches (§15.12), so nobody is asked for a passphrase for it.
    #[test]
    fn no_switch_of_a_created_swarm_is_approved() {
        let made = json!({"origin": "created", "created_title": "T", "authority": "kernel",
            "native_mode": "off"});
        let mut w = World::on(&made, &base());
        let p = w.away();
        w.approve(BEGIN, &p);
        let refused = w.call("operator", BEGIN, &p).unwrap_err();
        assert_eq!(refused, "conflict not_extension_swarm");
        let shown = w.shown(BEGIN, &p);
        assert!(shown.is_err_and(|e| e.contains("not_extension_swarm")));
    }

    /// Without a driver the text says that nobody gets a session, and the commit gives none.
    #[test]
    fn a_switch_without_a_driver_opens_no_session() {
        let none = "    No member gets a session with the commit.";
        let native = json!({"authority": "native", "native_mode": "off"});
        let mut w = World::on(&native, &base());
        let mut p = w.home();
        assert!(!w.shown(BEGIN, &p).unwrap().lines().any(|l| l == none));
        p["drivers"] = json!([]);
        assert!(w.shown(BEGIN, &p).unwrap().lines().any(|l| l == none));
        w.approve(BEGIN, &p);
        let begun = w.done("operator", BEGIN, &p);
        assert!(w.commit(&begun, &[("lead", DRV)]).is_err());
        w.commit(&begun, &[]).unwrap();
        assert_eq!(w.number("SELECT count(*) FROM sessions"), 0);
    }

    /// The tables that the text rests on.
    const SHOWN: [&str; 11] = [
        "policies",
        "swarm_authority",
        "paseo_swarms",
        "paseo_intents",
        "sessions",
        "past_sessions",
        "lineage",
        "intents",
        "deliveries",
        "proposals",
        "paseo_shadow_windows",
    ];

    /// A value of the ledger that cannot be read refuses the text or is not in it.
    #[test]
    fn no_damage_changes_what_the_human_reads() {
        let mut tried = 0;
        for (world, ask) in [
            (World::kernel as Start, World::away as Make),
            (World::never, World::home),
            (World::back, World::home),
        ] {
            let mut w = world();
            let p = ask(&mut w);
            let sound = w.shown(BEGIN, &p).unwrap();
            w.approve(BEGIN, &p);
            let dir = w.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            db.pragma_update(None, "foreign_keys", false).unwrap();
            db.execute_batch("ATTACH ':memory:' AS kept").unwrap();
            for t in SHOWN {
                db.execute_batch(&format!(
                    "CREATE TABLE kept.{t} AS SELECT rowid AS id, * FROM main.{t}"
                ))
                .unwrap();
                let ids = w.rows(&format!(
                    "SELECT CAST(max(rowid) AS TEXT) FROM {t} HAVING count(*) > 0"
                ));
                for c in w.rows(&format!("SELECT name FROM pragma_table_info('{t}')")) {
                    for (id, bad) in ids.iter().flat_map(|id| [(id, "'?'"), (id, "-1")]) {
                        let set = format!("UPDATE main.{t} SET {c} = {bad} WHERE rowid = {id}");
                        // A table takes only the type of the column, and some only known values.
                        if db.execute(&set, []).is_err() {
                            continue;
                        }
                        match w.shown(BEGIN, &p) {
                            Ok(text) => assert_eq!(text, sound, "{t}.{c} = {bad}"),
                            Err(e) => assert!(!e.is_empty()),
                        }
                        let back = format!(
                            "UPDATE main.{t} SET {c} = (SELECT {c} FROM kept.{t} WHERE id = {id})
                            WHERE rowid = {id}"
                        );
                        assert_eq!(db.execute(&back, []).unwrap(), 1);
                        tried += 1;
                    }
                }
            }
            // A session that is open, and over as well.
            for c in ["ended_at", "end_reason", "replaced_at"] {
                for bad in ["'?'", "-1"] {
                    let twice = format!(
                        "INSERT INTO past_sessions (session_id, swarm_id, member, epoch, driver,
                             binding, suspended, {c})
                         SELECT session_id, swarm_id, member, epoch, driver, binding, suspended,
                             {bad} FROM main.sessions ORDER BY rowid DESC LIMIT 1"
                    );
                    if db.execute(&twice, []).unwrap() == 0 {
                        continue;
                    }
                    match w.shown(BEGIN, &p) {
                        Ok(text) => assert_eq!(text, sound, "{c} = {bad} beside an open session"),
                        Err(e) => assert!(!e.is_empty()),
                    }
                    let back = "DELETE FROM main.past_sessions
                        WHERE rowid = (SELECT max(rowid) FROM main.past_sessions)";
                    assert_eq!(db.execute(back, []).unwrap(), 1);
                    tried += 1;
                }
            }
            // Nothing is left of it.
            assert_eq!(w.shown(BEGIN, &p).unwrap(), sound);
            w.done("operator", BEGIN, &p);
        }
        assert!(tried > 200, "{tried}");
    }

    impl World {
        /// One switch toward the other authority, as the plugin makes it.
        fn switched(&mut self) {
            let home = self.rows("SELECT authority FROM swarm_authority")[0] == "native";
            let p = if home { self.home() } else { self.away() };
            self.approve(BEGIN, &p);
            let begun = self.done("operator", BEGIN, &p);
            if home {
                self.commit(&begun, &[("lead", DRV), ("alice", DRV)])
                    .unwrap();
                for (who, worker) in [("driver", 1), ("driver_2", 9)] {
                    self.attach(who, worker);
                }
            } else {
                self.h.clock.advance(60_001);
                let p = json!({"operation_id": self.op(), "transition_id": begun["transition_id"]});
                self.done("operator", "paseo.swarm.mode.commit", &p);
            }
        }

        /// Every row, without the audit log, the grants and what a refusal may count.
        fn dump(&self) -> Vec<String> {
            let mut all = Vec::new();
            for t in self.rows(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%'
                 AND name NOT IN ('audit', 'operator_grants', 'operations') ORDER BY name",
            ) {
                let columns = self.rows(&format!(
                    "SELECT 'quote(\"' || name || '\")' FROM pragma_table_info('{t}')"
                ));
                let row = columns.join(" || ' ' || ");
                all.extend(self.rows(&format!("SELECT '{t} ' || {row} FROM \"{t}\" ORDER BY 1")));
            }
            all
        }
    }

    impl World {
        fn sql(&self, sql: &str) -> usize {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            let off = "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF";
            db.execute_batch(off).unwrap();
            db.execute(sql, []).unwrap_or_else(|e| panic!("{sql}: {e}"))
        }

        fn batch(&self, sql: &str) {
            let dir = self.h.service.store().temp_dir().unwrap();
            let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
            db.execute_batch(sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
        }

        fn restarted(self) -> Self {
            let Self { h, n } = self;
            Self {
                h: h.restart().unwrap(),
                n,
            }
        }

        fn is_served(&self) -> bool {
            self.h.service.is_served(&SWARM.parse().unwrap())
        }

        /// A connection of the session itself, with a credential that its driver asked for.
        fn holder(&mut self, member: &str) -> Caller {
            let p = json!({"swarm_id": SWARM, "session": self.session(member)});
            let r = self.done("driver", "session.credential.issue", &p);
            let id = r["credential_id"].as_str().unwrap().parse().unwrap();
            let mut c = Caller::session(id, SWARM.parse().unwrap());
            c.credential_epoch = Some(1);
            c
        }
    }

    /// Requests of a session itself, each at a version that has the method.
    fn of_a_session() -> [(&'static str, Value); 3] {
        [
            (
                "message.send",
                json!({"to": "alice", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "late"}),
            ),
            ("message.inbox", json!({})),
            ("session.info", json!({})),
        ]
    }

    /// The steps of a switch in both directions, with an abort after every one of them.
    const WAYS: [(Start, &str); 9] = [
        (World::never, "b12c"),
        (World::never, "ba"),
        (World::never, "b1a"),
        (World::never, "b12a"),
        (World::back, "b12c"),
        (World::back, "b1a"),
        (World::kernel, "bdc"),
        (World::kernel, "ba"),
        (World::kernel, "bda"),
    ];

    impl World {
        /// The request of one step: begin, settle the first or the second item, wait for the end
        /// of the drain, commit, abort.
        fn step(&mut self, step: char) -> Option<(&'static str, Value)> {
            let open =
                "SELECT transition_id FROM paseo_swarm_transitions WHERE begin_params IS NOT NULL
                ORDER BY started_at DESC, rowid DESC";
            let t = self.rows(open).first().cloned();
            let item =
                |r: &str| json!([{"item_ref": r, "kind": "message", "disposition": "delivered"}]);
            Some(match step {
                'd' => {
                    self.h.clock.advance(60_001);
                    return None;
                }
                'b' if self.rows("SELECT authority FROM swarm_authority")[0] == "kernel" => {
                    (BEGIN, self.away())
                }
                'b' => {
                    let mut p = self.home();
                    let two = [
                        ("m1", SettlementKind::Message),
                        ("m2", SettlementKind::Message),
                    ];
                    p["manifest_digest"] = json!(manifest_digest(two).unwrap().as_str());
                    p["manifest_count"] = json!(2);
                    (BEGIN, p)
                }
                '1' | '2' => (
                    "paseo.swarm.mode.settle",
                    json!({"transition_id": t,
                    "operation_id": self.op(), "items": item(if step == '1' { "m1" } else { "m2" })}),
                ),
                'c' => {
                    let mut p = json!({"transition_id": t, "operation_id": self.op()});
                    if self.rows("SELECT authority FROM swarm_authority")[0] == "native" {
                        p["bindings"] = json!([{"member_id": "lead", "driver_id": DRV,
                            "binding": {"kind": "paseo", "handle": "again-lead"}}]);
                    }
                    ("paseo.swarm.mode.commit", p)
                }
                _ => (
                    "paseo.swarm.mode.abort",
                    json!({"transition_id": t, "operation_id": self.op(),
                    "reason": "test"}),
                ),
            })
        }

        fn take(&mut self, asked: &Option<(&'static str, Value)>) -> Result<Value, String> {
            let Some((method, p)) = asked else {
                return Ok(Value::Null);
            };
            if *method == BEGIN {
                self.approve(BEGIN, p);
            }
            self.call("operator", method, p)
        }
    }

    /// What still does something when it was asked for in an earlier period: requests that name
    /// nothing of that period. The operator and the drivers keep their own rights.
    const NOT_BOUND: [&str; 8] = [
        // Another Swarm.
        "swarm.create",
        // The driver itself comes back or leaves.
        "driver.attach",
        "driver.detach",
        // The operator stops everybody who is there now, or settles what is left of a message.
        "member.terminate",
        "delivery.resolve",
        // The record of the hand-back, by its digest, and the comparison of the host.
        "paseo.swarm.handback.consume",
        "paseo.shadow.window.discard",
        "paseo.shadow.window.open",
    ];

    /// What answers and changes nothing.
    const ONLY_ANSWERS: [&str; 24] = [
        "approval.list",
        "audit.list",
        "credential.list",
        "driver.intents",
        "driver.lease",
        "driver.occupancy",
        "driver.reconcile",
        "intent.list",
        "lineage.get",
        "member.proposals",
        "message.get",
        "message.list",
        "operation.lookup",
        "paseo.shadow.report",
        "paseo.shadow.stages",
        "paseo.shadow.submit",
        "paseo.shadow.windows",
        "paseo.swarm.handback.get",
        "paseo.swarm.mode.get",
        "paseo.swarm.register",
        "policy.get",
        "session.credential.revoke",
        "session.end",
        "swarm.status",
    ];

    /// Runs `each` for every case, several at once.
    fn all_at_once<T: Send>(cases: Vec<T>, each: impl Fn(T) + Sync) {
        let cases = std::sync::Mutex::new(cases);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    while let Some(c) = { cases.lock().unwrap().pop() } {
                        each(c);
                    }
                });
            }
        });
    }

    /// Every request of the protocol, made and approved in one period and sent after one, two
    /// and three switches: nothing that names a session, a lease, an intent, a proposal, a
    /// revision or a switch of that period does anything, and a credential of it opens nothing.
    #[test]
    fn nothing_from_an_earlier_period_has_power() {
        let mut cases = Vec::new();
        for (name, world) in [
            ("kernel", World::kernel as Start),
            ("back", World::back),
            ("never", World::never),
        ] {
            for n in 0..every().len() {
                cases.push((name, world, n));
            }
        }
        all_at_once(cases, |(name, world, n)| {
            let (who, method, make) = every().swap_remove(n);
            for times in 1..=3 {
                let case = format!("{name} {method} after {times}");
                let mut w = world();
                let request = make(&mut w);
                let holder = (name == "kernel").then(|| w.holder("alice"));
                w.h.approve("operator", method, &request).ok();
                for _ in 0..times {
                    w.switched();
                }
                let before = w.dump();
                let answer = w.call(who, method, &request);
                let changed = w.dump() != before;
                if answer.is_err() || !NOT_BOUND.contains(&method) {
                    assert!(!changed, "{case}: {answer:?}");
                }
                let answers = [NOT_BOUND.contains(&method), ONLY_ANSWERS.contains(&method)];
                let free = answers.contains(&true) || method == "swarm.list";
                assert!(answer.is_err() || free, "{case}: {answer:?}");
                for (method, p) in holder.iter().flat_map(|_| of_a_session()) {
                    let e = w.call_as(holder.as_ref().unwrap(), method, &p).unwrap_err();
                    assert_eq!(e, "unauthenticated", "{case}: {method}");
                }
            }
        });
    }

    /// Every row that is about a switch or an authority has one of the states of the SPEC.
    #[track_caller]
    fn states_have_names(w: &mut World, case: &str) {
        let bad = "SELECT transition_id || ' ' || phase FROM paseo_swarm_transitions
            WHERE begin_params IS NOT NULL AND NOT CASE phase
                WHEN 'fencing_in' THEN to_authority = 'kernel' AND committed_at IS NULL
                    AND closed_at IS NULL
                WHEN 'draining_out' THEN to_authority = 'native' AND committed_at IS NULL
                    AND closed_at IS NULL
                WHEN 'committed' THEN committed_at IS NOT NULL
                WHEN 'aborted' THEN committed_at IS NULL AND closed_at IS NOT NULL
                    AND abort_reason IS NOT NULL
                ELSE 0 END";
        assert_eq!(w.rows(bad), [""; 0], "{case}");
        let open = w.rows(
            "SELECT t.transition_id FROM paseo_swarm_transitions AS t JOIN swarm_authority AS a
             USING (swarm_id) WHERE t.phase IN ('fencing_in', 'draining_out')
             AND t.from_authority = a.authority",
        );
        let all = w.number(
            "SELECT count(*) FROM paseo_swarm_transitions WHERE phase IN ('fencing_in', 'draining_out')",
        );
        assert_eq!(
            u64::try_from(open.len()).unwrap(),
            all,
            "{case}: open under the other"
        );
        assert!(all <= 1, "{case}: {open:?}");
        assert!(w.is_served(), "{case}");
        let got = w.done(
            "operator",
            "paseo.swarm.mode.get",
            &json!({"swarm_id": SWARM}),
        );
        let said = got["record"]["transition"]["transition_id"].as_str();
        assert_eq!(said, open.first().map(String::as_str), "{case}: {got}");
    }

    /// Each write of each step fails, the kernel starts again, and the step is done once more.
    #[test]
    fn a_step_of_a_switch_is_done_whole_or_not_at_all() {
        let failed = std::sync::atomic::AtomicUsize::new(0);
        let mut cases = Vec::new();
        for (start, steps) in WAYS {
            for at in 0..steps.len() {
                cases.push((start, steps, at));
            }
        }
        all_at_once(cases, |(start, steps, at)| {
            let until = |w: &mut World| {
                for s in steps[..at].chars() {
                    let p = w.step(s);
                    w.take(&p).unwrap();
                }
                w.step(steps[at..].chars().next().unwrap())
            };
            // The tables that the step writes; the last two are not in the dump.
            let mut w = start();
            let p = until(&mut w);
            let before = w.dump();
            w.take(&p).unwrap();
            let after = w.dump();
            let mut tables: BTreeSet<String> = (after.iter().filter(|r| !before.contains(r)))
                .chain(before.iter().filter(|r| !after.contains(r)))
                .map(|r| r.split(' ').next().unwrap().to_owned())
                .collect();
            tables.extend(["audit", "operations"].map(str::to_owned));
            for (table, event) in tables
                .iter()
                .flat_map(|t| ["INSERT", "UPDATE", "DELETE"].map(|e| (t, e)))
            {
                let case = format!("{steps} {at}: {event} {table}");
                let mut w = start();
                let p = until(&mut w);
                let before = w.dump();
                w.sql(&format!(
                    "CREATE TRIGGER stop AFTER {event} ON {table}
                     BEGIN SELECT RAISE(ABORT, 'stop'); END"
                ));
                let r = w.take(&p);
                w.sql("DROP TRIGGER stop");
                if r.is_ok() {
                    continue;
                }
                failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                assert!(w.dump() == before, "{case}: something was written");
                let mut w = w.restarted();
                states_have_names(&mut w, &case);
                w.take(&p).unwrap_or_else(|e| panic!("{case}: then {e}"));
                states_have_names(&mut w, &case);
            }
        });
        let failed = failed.into_inner();
        assert!(failed > 60, "{failed}");
    }

    /// An abort after any step leaves the Swarm as it was before the begin, but for the record of
    /// the switch and, toward `native`, for the proposals that the begin superseded. The next
    /// switch then works.
    #[test]
    fn an_abort_leaves_only_its_record() {
        for (start, steps) in WAYS.into_iter().filter(|(_, s)| s.ends_with('a')) {
            let mut w = start();
            let first = w.dump();
            for s in steps.chars() {
                let p = w.step(s);
                w.take(&p).unwrap();
                states_have_names(&mut w, steps);
            }
            let last = w.dump();
            let of = |r: &&String| r.split(' ').next().unwrap().to_owned();
            let new: Vec<String> = last
                .iter()
                .filter(|r| !first.contains(r))
                .map(|r| of(&r))
                .collect();
            let old: Vec<String> = first
                .iter()
                .filter(|r| !last.contains(r))
                .map(|r| of(&r))
                .collect();
            let record = [
                "paseo_swarm_transitions",
                "paseo_switch_settlements",
                "paseo_switch_manifest",
                "proposals",
            ];
            assert!(
                new.iter().all(|t| record.contains(&t.as_str())),
                "{steps}: {new:?}"
            );
            assert!(old.iter().all(|t| t == "proposals"), "{steps}: {old:?}");
            let mut w = w.restarted();
            states_have_names(&mut w, steps);
            w.switched();
            states_have_names(&mut w, steps);
        }
    }

    /// The session of a member that has ended, as an older kernel left it open, after no switch,
    /// after one with a time, and after one whose time cannot be read.
    #[test]
    fn a_session_left_over_beside_the_last_switch() {
        const NULL: &str = "UPDATE paseo_swarm_transitions SET committed_at = NULL";
        let one = format!("{NULL} WHERE rowid = (SELECT min(rowid) FROM paseo_swarm_transitions)");
        for (switches, damage) in [(0, None), (2, None), (2, Some(NULL)), (2, Some(&*one))] {
            for restart in [false, true] {
                let case = format!("{switches} {damage:?} {restart}");
                let mut w = World::kernel();
                for _ in 0..switches {
                    w.switched();
                }
                w.spawn("lead", "gone", "slow");
                w.bind("gone");
                let holder = w.holder("gone");
                let pin = w.session("gone");
                w.h.clock.advance(1_000);
                let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "gone",
                    "operation_id": w.op()});
                w.done("operator", "member.terminate", &p);
                w.batch(&reopened("member = 'gone'"));
                let reopen =
                    "UPDATE credentials SET state = 'live', state_at = NULL, end_cause = NULL
                     WHERE member = 'gone'";
                assert_eq!(w.sql(reopen), 1);
                let ended =
                    &format!("SELECT quote(end_reason) FROM {EVERY_SESSION} WHERE member = 'gone'");
                assert_eq!(w.rows(ended), ["NULL"], "{case}");
                let open = w.number("SELECT count(*) FROM sessions");
                let times = "SELECT CAST(rowid AS TEXT) || ' ' || committed_at FROM paseo_swarm_transitions";
                let times = w.rows(times);
                if let Some(sql) = damage {
                    assert!(w.sql(sql) > 0);
                }
                if restart {
                    w = w.restarted();
                }
                if restart && damage.is_some() {
                    assert!(!w.is_served(), "{case}");
                    assert_eq!(w.rows(ended), ["NULL"], "{case}: ended without a time");
                    let p = w.away();
                    let shown = w.shown(BEGIN, &p);
                    assert!(
                        shown.is_err_and(|e| e.starts_with("corrupt_store")),
                        "{case}"
                    );
                    powerless(&mut w, &holder, &pin);
                    for t in &times {
                        let (id, at) = t.split_once(' ').unwrap();
                        w.sql(&format!(
                            "UPDATE paseo_swarm_transitions SET committed_at = {at} WHERE rowid = {id}"
                        ));
                    }
                    w = w.restarted();
                }
                assert!(w.is_served(), "{case}");
                let end = if restart { "'terminated'" } else { "NULL" };
                assert_eq!(w.rows(ended), [end], "{case}");
                // The human reads how many sessions the hand-back ends, and it ends them all.
                let now = open - u64::from(restart);
                let p = w.away();
                match w.shown(BEGIN, &p) {
                    Ok(text) => {
                        let line = field(&text, "open now");
                        assert!(line.ends_with(&format!("sessions {now}")), "{case}: {line}");
                    }
                    // The command reads the ledger itself, also beside a kernel that has not met
                    // the row yet.
                    Err(e) => assert!(
                        damage.is_some() && !restart && e.starts_with("corrupt_store"),
                        "{case}: {e}"
                    ),
                }
                w.switched();
                assert_eq!(w.number("SELECT count(*) FROM sessions"), 0);
                let end = if restart {
                    "'terminated'"
                } else {
                    "'authority_changed'"
                };
                assert_eq!(w.rows(ended), [end], "{case}");
                let live = "SELECT count(*) FROM credentials WHERE state = 'live'";
                assert_eq!(w.number(live), 0, "{case}");
            }
        }
    }

    /// Nothing that the session, its driver or the operator asks for is done in the Swarm.
    fn powerless(w: &mut World, holder: &Caller, pin: &Value) {
        let before = w.dump();
        for (method, p) in of_a_session() {
            let r = w.call_as(holder, method, &p);
            assert!(r.is_err(), "{method}: {r:?}");
        }
        let op = w.op();
        for (method, p) in [
            (
                "message.send",
                json!({"from": pin, "to": "lead", "thread_id": "t", "summary": "s",
                "body": "b", "idempotency_key": op}),
            ),
            ("message.list", json!({"viewer": pin})),
            (
                "capability.check",
                json!({"actor": pin, "capability": "team.message",
                "purpose": "use", "scope": "lead"}),
            ),
            (
                "member.spawn",
                json!({"parent": pin, "member_id": "new", "binding_kind": "paseo", "pool": "fast",
                "grants": [], "request_digest": digest("aa"), "launch_digest": digest("ee"),
                "prompt_digest": digest("cc"), "replay_key": op, "operation_id": op}),
            ),
            ("session.credential.issue", json!({"session": pin})),
            (
                "driver.availability",
                json!({"session": pin, "report_id": "r", "state": "unavailable",
                "reason": "network"}),
            ),
        ] {
            let mut p = p;
            p["swarm_id"] = json!(SWARM);
            let e = w.call("driver", method, &p).unwrap_err();
            assert_eq!(e, "corrupt_store", "{method} {p}");
        }
        let p = json!({"sessions": [{"session": pin, "state": "running"}]});
        w.call("driver", "driver.occupancy", &p).ok();
        // What only takes power away works beside damage too (SPEC §15.11).
        let less = [
            "session.end",
            "driver.detach",
            "session.credential.revoke",
            "member.terminate",
        ];
        for (who, method, make) in every() {
            if less.contains(&method) {
                continue;
            }
            let p = make(w);
            w.h.approve("operator", method, &p).ok();
            let answer = w.call(who, method, &p);
            if let Ok(r) = answer {
                // These are not about one Swarm.
                let rest = [
                    "swarm.list",
                    "swarm.create",
                    "operation.lookup",
                    "driver.lease",
                    "driver.occupancy",
                    "driver.reconcile",
                ];
                // Diagnostic reads of one Swarm work beside damage too (SPEC §15.11, Q1/C5).
                let diagnostic = ["audit.list", "credential.list"];
                assert!(
                    rest.contains(&method) || diagnostic.contains(&method),
                    "{method}: {r}"
                );
                if method == "driver.lease" {
                    assert_eq!(r["leases"], json!([]));
                }
                if method == "credential.list" {
                    assert!(
                        r["credentials"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|c| c["usable"] == json!(false)),
                        "{r}"
                    );
                }
            }
        }
        let now: Vec<String> = w.dump().into_iter().filter(|r| r.contains(SWARM)).collect();
        let before: Vec<String> = before.into_iter().filter(|r| r.contains(SWARM)).collect();
        assert!(now == before, "something was written");
    }

    /// The audit event of the begin and the stored switch have the numbers of the call and not
    /// those of the approval, and the hand-back record reports the same.
    #[test]
    fn a_hand_back_records_the_numbers_of_the_call() {
        let mut w = World::kernel();
        let p = w.away();
        w.approve(BEGIN, &p);
        let of =
            |c: &str| format!("SELECT {c} FROM swarm_authority JOIN paseo_swarms USING (swarm_id)");
        let numbers = |w: &World| {
            (
                w.number(&of("lineage_revision")),
                w.number(&of("driver_epoch")),
            )
        };
        let then = numbers(&w);
        w.attach("driver_2", 9);
        w.spawn("alice", "late", "fast");
        let (lineage, epoch) = numbers(&w);
        assert!(lineage > then.0 && epoch > then.1);
        let generated = w.number("SELECT count(*) FROM lineage WHERE state <> 'terminated'");
        let sessions = w.number("SELECT count(*) FROM sessions");
        let begun = w.done("operator", BEGIN, &p);
        let sql = "SELECT detail FROM audit WHERE kind = 'swarm.mode.begin'";
        let event = w.rows(sql).remove(0);
        for part in [
            format!(" lineage_revision {lineage} "),
            format!(" driver_epoch {epoch} "),
            format!(" generated {generated} sessions {sessions} "),
        ] {
            assert!(event.contains(&part), "{part}: {event}");
        }
        let kept = w.rows(
            "SELECT CAST(begin_params AS TEXT) FROM paseo_swarm_transitions
             WHERE to_authority = 'native'",
        );
        let kept: Value = serde_json::from_str(&kept[0]).unwrap();
        assert_eq!(kept["expected_lineage_revision"], lineage);
        assert_eq!(kept["expected_driver_epoch"], epoch);
        w.h.clock.advance(60_001);
        let p = json!({"operation_id": w.op(), "transition_id": begun["transition_id"]});
        let done = w.done("operator", "paseo.swarm.mode.commit", &p);
        let p = json!({"swarm_id": SWARM, "handback_id": done["handback_id"], "part": "header"});
        let record = w.done("operator", "paseo.swarm.handback.get", &p);
        let revisions = &record["header"]["revisions"];
        assert_eq!(revisions["lineage_revision"]["before"], lineage);
        assert_eq!(revisions["driver_epoch"]["before"], epoch);
    }

    /// Every object in `v`, as a JSON pointer.
    fn objects(v: &Value, at: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => {
                out.push(at.to_owned());
                for (k, v) in o {
                    objects(v, &format!("{at}/{k}"), out);
                }
            }
            Value::Array(a) => {
                for (n, v) in a.iter().enumerate() {
                    objects(v, &format!("{at}/{n}"), out);
                }
            }
            _ => {}
        }
    }

    /// A field that nobody knows, at every place of every gated request: the message names it,
    /// and nothing of the name acts on a terminal or fills it.
    #[test]
    fn an_unknown_field_is_named_wherever_it_is() {
        let long = "y".repeat(10_000);
        let names = [
            "zz",
            "z\u{202e}\n  authority: kernel\u{1b}[2J",
            "zz`, expected `to",
            &*long,
        ];
        let mut tried = 0;
        for world in [World::kernel as Start, World::back] {
            let mut w = world();
            for (_, method, make) in every() {
                if swarm_kernel_core::operator::gate_kind(method)
                    != Some(swarm_kernel_core::operator::GateKind::Operation)
                {
                    continue;
                }
                let p = make(&mut w);
                let ask = |p: &Value| {
                    let file = json!({"format": 1, "operator": OP, "kind": "operation",
                        "method": method, "params": p});
                    operator::parse_request(file.to_string().as_bytes())
                };
                ask(&p).map_err(|e| format!("{method}: {e}")).unwrap();
                let mut places = Vec::new();
                objects(&p, "", &mut places);
                // The keys there are the names of the pools.
                places.retain(|at| !at.ends_with("/pools"));
                for at in places {
                    for name in names {
                        let mut bad = p.clone();
                        let o = bad.pointer_mut(&at).unwrap().as_object_mut().unwrap();
                        o.insert(name.to_owned(), json!(1));
                        let e = ask(&bad).unwrap_err();
                        let start = if name == long { &long[..64] } else { "z" };
                        let told = format!("request file: params: unknown field \"{start}");
                        assert!(e.starts_with(&told), "{method} {at}: {e}");
                        assert!(e.len() < 400, "{method} {at}: {}", e.len());
                        assert!(
                            !e.chars().any(|c| c.is_control() || c == '\u{202e}'),
                            "{e:?}"
                        );
                        tried += 1;
                    }
                }
            }
        }
        assert!(tried > 400, "{tried}");
    }

    /// The open work, and whether it may have been carried out.
    const WORK: &str = "SELECT intent_id || ' ' || state || ' ' || outcome_unknown FROM intents
        UNION ALL SELECT delivery_id || ' ' || state || ' ' || outcome_unknown FROM deliveries";

    /// The seven kinds of work that a driver does.
    const KINDS: [&str; 7] = [
        "create",
        "reset",
        "rebind",
        "archive",
        "cleanup",
        "publish",
        "workspace",
    ];

    impl World {
        fn asked(&mut self, method: &str, p: &Value) -> Value {
            self.approve(method, p);
            self.done("operator", method, p)
        }

        fn leased(&mut self) -> Vec<Value> {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            r["intents"].as_array().unwrap().clone()
        }

        /// The kernel serves the Swarm, and work of every kind is open.
        fn busy() -> Self {
            let mut w = Self::kernel();
            w.spawn("lead", "gone", "slow");
            w.bind("gone");
            w.spawn("lead", "lost", "slow");
            w.leased();
            for m in ["gone", "lost"] {
                let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": m,
                    "operation_id": w.op()});
                w.asked("member.terminate", &p);
            }
            let p = json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": w.session("kid"),
                "replay_key": w.op(), "operation_id": w.op()});
            w.asked("member.reset", &p);
            let at = w.number("SELECT placement_revision FROM swarm_authority");
            let p = json!({"swarm_id": SWARM, "expected_placement_revision": at,
                "rebind": [{"member_id": "alice", "expected_session": w.session("alice"),
                    "replay_key": w.op()}],
                "placement": {"project_ref": "x", "workspace_ref": "y"}, "operation_id": w.op()});
            w.asked("paseo.placement.change", &p);
            let mut p = w.host_commit(&base());
            p["plan"] = json!([{"action": "create", "member_id": "bob", "binding_kind": "paseo",
                "launch_digest": digest("ee"), "prompt_digest": digest("cc"), "replay_key": w.op()}]);
            p["publication"] = json!({ "binding_kind": "paseo", "publication_digest": digest("ab"),
                "replay_key": w.op()});
            w.asked("policy.commit", &p);
            let mut p = w.host_commit(&base());
            p["plan"] = json!([]);
            p["workspace"] = json!({"binding_kind": "paseo", "project_ref": "p-new",
                "replay_key": w.op()});
            w.asked("policy.commit", &p);
            w
        }

        /// What a driver may answer for an intent that it has.
        fn call_answer(&mut self, i: &Value, how: &str) -> Result<Value, String> {
            let kind = i["kind"].as_str().unwrap();
            if how == "done" && ["create", "reset", "rebind"].contains(&kind) {
                let p = json!({"swarm_id": SWARM, "operation_id": self.op(),
                    "member_id": i["member_id"], "intent_id": i["intent_id"],
                    "binding": {"kind": "paseo", "handle": format!("new-{}", i["member_id"].as_str().unwrap())}});
                return self.call("driver", "session.bind", &p);
            }
            if how.starts_with("evidence") {
                let p = json!({"sessions": [], "deliveries": [], "intents": [{"intent_id": i["intent_id"],
                    "lease_epoch": i["lease_epoch"], "evidence": how.split(':').nth(1)}]});
                return self.call("driver", "driver.reconcile", &p);
            }
            let outcome = match how {
                "done" if kind == "workspace" => json!({"kind": "done",
                    "placement": {"project_ref": "p-new", "workspace_ref": "w-new"}}),
                "done" | "uncertain" => json!({"kind": how}),
                _ => json!({"kind": "refused", "retryable": how == "later",
                    "reason": "provider_unavailable"}),
            };
            let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                "outcome": outcome});
            self.call("driver", "driver.intent_report", &p)
        }
    }

    impl World {
        /// The intents that a driver has.
        fn held(&self) -> Vec<Value> {
            let sql = "SELECT json_object('intent_id', intent_id, 'kind', kind, 'member_id',
                member_id, 'lease_epoch', lease_epoch) FROM intents WHERE state = 'dispatching'
                ORDER BY seq";
            let rows = self.rows(sql);
            rows.iter()
                .map(|r| serde_json::from_str(r).unwrap())
                .collect()
        }

        /// The commit toward `native`, compared with what the text says of everything that is
        /// open. Returns what is not so.
        fn handed_back(&mut self, begun: &Value) -> Vec<String> {
            let state = |w: &Self| -> BTreeMap<String, (String, String)> {
                let rows = w.rows(WORK);
                let rows = rows.iter().map(|r| r.split(' ').collect::<Vec<_>>());
                rows.map(|r| (r[0].to_owned(), (r[1].to_owned(), r[2].to_owned())))
                    .collect()
            };
            let before = state(self);
            let p = json!({"operation_id": self.op(), "transition_id": begun["transition_id"]});
            if let Err(e) = self.call("operator", "paseo.swarm.mode.commit", &p) {
                return vec![format!("commit: {e}")];
            }
            let mut wrong = Vec::new();
            for (id, (now, unknown)) in state(self) {
                let (was, ran) = &before[&id];
                let told = match (&**was, &**ran) {
                    ("queued", "0") => "expired",
                    ("queued" | "dispatching", _) => "uncertain",
                    ("pending", _) => "failed",
                    (ended, _) => ended,
                };
                // What may have been carried out is marked so.
                let marked = unknown == "1" || (ran == "0" && now != "uncertain");
                if now != told || !marked {
                    wrong.push(format!("{id} was {was} {ran}, is {now} {unknown}"));
                }
            }
            for left in [
                "SELECT count(*) FROM sessions",
                "SELECT count(*) FROM proposals WHERE state = 'pending'",
                "SELECT count(*) FROM swarm_authority WHERE authority = 'kernel'
                 AND swarm_id = (SELECT swarm_id FROM paseo_handbacks)",
            ] {
                if self.number(left) != 0 {
                    wrong.push(left.to_owned());
                }
            }
            // The kernel sends nothing again.
            let r = self.call("driver", "driver.lease", &json!({"max": 8}));
            if r.is_ok_and(|r| r["leases"] != json!([])) {
                wrong.push("a message is sent again".to_owned());
            }
            let r = self.call("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            if r.is_ok_and(|r| r["intents"] != json!([])) {
                wrong.push("work is given again".to_owned());
            }
            // The host is given every generated member that lives.
            let live = "SELECT member_id FROM lineage WHERE state <> 'terminated' ORDER BY 1";
            let live = self.rows(live);
            let id = self.rows("SELECT handback_id FROM paseo_handbacks");
            let p = json!({"swarm_id": SWARM, "handback_id": id[0], "part": "lineage"});
            let given = self.done("operator", "paseo.swarm.handback.get", &p);
            let given = given["lineage"].as_array().unwrap().iter();
            let given = given.filter(|m| m["state"] != "terminated");
            let given: Vec<&str> = given.map(|m| m["member_id"].as_str().unwrap()).collect();
            if given != live {
                wrong.push(format!("given {given:?}, there are {live:?}"));
            }
            wrong
        }

        /// Approves and calls a switch to `native`; `between` runs after the approval.
        fn leaves(&mut self, between: impl FnOnce(&mut Self)) -> Result<Value, String> {
            let p = self.away();
            self.approve(BEGIN, &p);
            between(self);
            self.call("operator", BEGIN, &p)
        }
    }

    /// What a driver may answer, and nothing at all.
    const ANSWERS: [&str; 10] = [
        "done",
        "later",
        "never",
        "uncertain",
        "evidence:done",
        "evidence:refused",
        "evidence:not_attempted",
        "evidence:unknown",
        "left",
        "nothing",
    ];

    /// A driver has work of every kind and gives each answer before the call, in the drain and
    /// after it, for one kind and for all at once. The switch goes on, and what is open ends as
    /// the human read.
    #[test]
    fn no_answer_of_a_driver_stops_a_switch_to_native() {
        let mut cases = Vec::new();
        for when in ["before", "drain", "late"] {
            for how in ANSWERS {
                for kind in KINDS.into_iter().chain(["every"]) {
                    // Without an answer the kind is the same.
                    if kind == "every" || !["left", "nothing"].contains(&how) {
                        cases.push((when, how, kind));
                    }
                }
            }
        }
        let taken = std::sync::Mutex::new(BTreeMap::new());
        let wrong = std::sync::Mutex::new(Vec::new());
        all_at_once(cases, |(when, how, kind)| {
            let what = format!("{when} {how} {kind}");
            let mut w = World::busy();
            w.leased();
            let held = w.held();
            let kinds: BTreeSet<&str> = held.iter().map(|i| i["kind"].as_str().unwrap()).collect();
            assert_eq!(kinds, BTreeSet::from(KINDS));
            let answers = |w: &mut World| match how {
                "nothing" => {}
                "left" => {
                    let p =
                        json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": w.op()});
                    w.done("driver", "driver.detach", &p);
                }
                _ => {
                    for i in held.iter().filter(|i| kind == "every" || i["kind"] == kind) {
                        let r = w.call_answer(i, how);
                        let id = i["intent_id"].as_str().unwrap();
                        let now = format!("SELECT state FROM intents WHERE intent_id = '{id}'");
                        let r = r.map_or_else(|e| e, |_| w.rows(&now).remove(0));
                        let k = i["kind"].as_str().unwrap().to_owned();
                        if kind != "every" {
                            taken
                                .lock()
                                .unwrap()
                                .insert((when.to_owned(), how.to_owned(), k), r);
                        }
                    }
                }
            };
            let begun = w.leaves(|w| {
                if when == "before" {
                    answers(w);
                }
            });
            let Ok(begun) = begun else {
                wrong.lock().unwrap().push(format!("{what}: {begun:?}"));
                return;
            };
            if when == "drain" {
                answers(&mut w);
            }
            w.h.clock.advance(60_001);
            if when == "late" {
                answers(&mut w);
            }
            let found = w.handed_back(&begun);
            let found = found.into_iter().map(|f| format!("{what}: {f}"));
            wrong.lock().unwrap().extend(found);
        });
        let taken = taken.into_inner().unwrap();
        // Every answer was one that the kernel took, in each of the three periods.
        for ((when, how, kind), now) in &taken {
            let by_bind = ["create", "reset", "rebind"].contains(&&**kind);
            let want = match &**how {
                "done" => "done",
                // It proves nothing that the kernel can apply (§14.7).
                "evidence:done" if by_bind || kind == "workspace" => "dispatching",
                "evidence:done" => "done",
                "later" | "evidence:not_attempted" => "pending",
                "never" | "evidence:refused" => "failed",
                _ => "uncertain",
            };
            assert_eq!(now, want, "{when} {how} {kind}");
        }
        assert_eq!(taken.len(), 3 * 8 * KINDS.len());
        let wrong = wrong.into_inner().unwrap();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Every method runs between the call of a switch and its commit, each in a world of its
    /// own, also those of a session. Returns what they did.
    fn in_the_middle(start: Start) -> BTreeMap<String, String> {
        let away = start().rows("SELECT authority FROM swarm_authority")[0] == "kernel";
        let mut cases = Vec::new();
        for restart in [false, true] {
            for (who, method, make) in every() {
                cases.push((restart, who, method, Some(make)));
            }
            // A session has a credential only while the kernel serves the Swarm.
            let of = of_a_session().map(|(method, _)| method).into_iter();
            for method in of.chain(["message.ack"]).filter(|_| away) {
                cases.push((restart, "session", method, None));
            }
        }
        let wrong = std::sync::Mutex::new(Vec::new());
        let did = std::sync::Mutex::new(BTreeMap::new());
        all_at_once(cases, |(restart, who, method, make)| {
            let mut w = start();
            if away {
                w.leased();
            }
            let holder = (who == "session").then(|| w.holder("alice"));
            let p = if away { w.away() } else { w.home() };
            w.approve(BEGIN, &p);
            let begun = w.done("operator", BEGIN, &p);
            let answer = match (make, holder) {
                (Some(make), _) => {
                    let request = make(&mut w);
                    w.h.approve("operator", method, &request).ok();
                    w.call(who, method, &request)
                }
                (None, c) => {
                    let c = c.unwrap();
                    let mut of: BTreeMap<_, _> = of_a_session().into_iter().collect();
                    let inbox = w.call_as(&c, "message.inbox", &json!({})).unwrap();
                    let ids = inbox["items"].as_array().unwrap().iter();
                    let ids: Vec<&Value> = ids.map(|m| &m["message"]["message_id"]).collect();
                    of.insert("message.ack", json!({"message_ids": ids}));
                    w.call_as(&c, method, &of[method])
                }
            };
            let answer = answer.map_or_else(|e| e, |_| "done".to_owned());
            let ended = answer == "done"
                && ["paseo.swarm.mode.abort", "paseo.swarm.mode.commit"].contains(&method);
            let name = format!("{who} {method}");
            did.lock().unwrap().insert(name.clone(), answer.clone());
            if ended {
                return;
            }
            if restart {
                w = w.restarted();
            }
            let found: Vec<String> = if away {
                w.h.clock.advance(60_001);
                w.handed_back(&begun)
            } else {
                let r = w.commit(&begun, &[("lead", DRV), ("alice", DRV)]);
                let r = r.err().map(|e| format!("commit: {e}"));
                r.into_iter().collect()
            };
            // Only the operator can spoil its own switch, with an item that is not in the
            // manifest (§14.9).
            let spoilt = name == "operator paseo.swarm.mode.settle"
                && found == ["commit: conflict settlement_incomplete"];
            let found = found.into_iter().filter(|_| !spoilt);
            let found = found.map(|f| format!("{name} (restart {restart}, {answer}): {f}"));
            wrong.lock().unwrap().extend(found);
        });
        let wrong = wrong.into_inner().unwrap();
        assert!(wrong.is_empty(), "{wrong:#?}");
        did.into_inner().unwrap()
    }

    /// In the drain drivers finish what is open, and nothing new is admitted.
    #[track_caller]
    fn only_finishes(did: &BTreeMap<String, String>) {
        for (name, answer) in did.iter().filter(|(n, _)| !n.starts_with("operator ")) {
            let want = match &**name {
                "driver member.spawn" | "driver message.send" | "session message.send" => {
                    "conflict transition_in_progress"
                }
                // Without an intent.
                "driver session.bind" => "conflict intent_required",
                "observer paseo.shadow.submit" | "observer paseo.shadow.gap" => "not_found",
                _ => "done",
            };
            assert_eq!(answer, want, "{name}");
        }
        // The commit does not compare the placement, so nobody may move it now.
        for m in ["paseo.placement.change", "policy.commit", BEGIN] {
            let refused = "conflict transition_in_progress";
            assert_eq!(did[&format!("operator {m}")], refused, "{m}");
        }
    }

    #[test]
    fn nothing_in_the_drain_stops_the_commit() {
        only_finishes(&in_the_middle(World::kernel));
    }

    #[test]
    fn nothing_in_a_drain_with_every_work_stops_the_commit() {
        only_finishes(&in_the_middle(World::busy));
    }

    #[test]
    fn nothing_in_the_first_switch_to_kernel_stops_the_commit() {
        let did = in_the_middle(World::never);
        // Nothing is handed out before the switch, so there is nothing to report.
        assert_eq!(did["driver driver.lease"], "done");
        assert_eq!(did["driver driver.report"], "not_found");
        for m in ["session.bind", "message.send"] {
            let m = format!("driver {m}");
            assert_eq!(did[&m], "conflict not_kernel_authority", "{m}");
        }
    }

    #[test]
    fn nothing_in_a_later_switch_to_kernel_stops_the_commit() {
        in_the_middle(World::back);
    }

    /// The two values that a switch to `native` still names change only with an operator: nobody
    /// else commits a policy, stops everybody or switches (§12.4).
    #[test]
    fn only_an_operator_changes_what_a_switch_to_native_names() {
        let mut w = World::kernel();
        let named = "SELECT mode_revision || ' ' || (SELECT max(revision) FROM policies)
            FROM paseo_swarms";
        let before = w.rows(named);
        let holder = w.holder("lead");
        for (who, method, make) in every() {
            if who != "operator" {
                continue;
            }
            let p = make(&mut w);
            for c in [
                w.h.caller("driver").unwrap().on(ConnectionId(1)),
                holder.clone(),
            ] {
                w.call_as(&c, method, &p).ok();
                assert_eq!(w.rows(named), before, "{method}");
            }
        }
        // Whatever a driver may stop, it is never everybody.
        for more in [json!({}), json!({"actor": w.session("lead")})] {
            let mut p = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": w.op()});
            let more = more.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            assert!(w.call("driver", "member.terminate", &p).is_err());
            assert_eq!(w.rows(named), before);
        }
    }

    /// A request toward `native` names no value that a driver can change (§12.4): the other two
    /// and this one are refused there.
    #[test]
    fn a_switch_to_native_names_nothing_that_a_driver_can_change() {
        for name in [
            "expected_placement_revision",
            "expected_lineage_revision",
            "expected_driver_epoch",
        ] {
            let mut w = World::kernel();
            let mut p = w.away();
            assert!(p.get(name).is_none());
            p[name] = json!(0);
            assert!(w.shown(BEGIN, &p).is_err(), "{name}");
            w.approve(BEGIN, &p);
            assert_eq!(
                w.call("operator", BEGIN, &p),
                Err("invalid_params".into()),
                "{name}"
            );
            // Toward `kernel` each of them is needed.
            let mut w = World::back();
            let mut p = w.home();
            p.as_object_mut().unwrap().remove(name).unwrap();
            w.approve(BEGIN, &p);
            assert_eq!(
                w.call("operator", BEGIN, &p),
                Err("invalid_params".into()),
                "{name}"
            );
        }
    }

    const OPEN: &str = "SELECT member || ' ' || driver FROM sessions ORDER BY 1";

    impl World {
        /// A switch to `kernel` that gives these members a session. The drivers attach.
        fn comes(&mut self, change: impl FnOnce(&mut Value), bound: &[(&str, &str)]) -> String {
            let mut p = self.home();
            change(&mut p);
            let text = self.shown(BEGIN, &p).unwrap();
            self.approve(BEGIN, &p);
            let begun = self.done("operator", BEGIN, &p);
            self.commit(&begun, bound).unwrap();
            self.attach("driver", 7);
            self.attach("driver_2", 7);
            text
        }

        /// Whom the driver is given a message for, by key.
        fn given(&mut self, who: &str) -> Vec<String> {
            let r = self.done(who, "driver.lease", &json!({"max": 8}));
            let ids = r["leases"].as_array().unwrap().iter();
            let ids: Vec<String> = ids
                .map(|l| l["delivery_id"].as_str().unwrap().to_owned())
                .collect();
            ids.iter()
                .map(|id| {
                    let sql =
                        format!("SELECT recipient FROM deliveries WHERE delivery_id = '{id}'");
                    self.rows(&sql).remove(0)
                })
                .collect()
        }
    }

    /// The commit ends every session, intent and generated member that is there before it, and
    /// only the sessions that it binds are open afterwards.
    #[test]
    fn only_what_the_commit_binds_is_open_afterwards() {
        for world in [World::never as Start, World::back] {
            let mut w = world();
            let sessions = w.rows(&format!("SELECT session_id FROM {EVERY_SESSION}"));
            let living = "SELECT member_id || ' ' || generation FROM lineage WHERE state <> 'terminated' ORDER BY 1";
            let lived = w.rows(living);
            w.comes(|_| (), &[("lead", DRV), ("bob", DRV_2)]);
            assert_eq!(
                w.rows(OPEN),
                [format!("bob {DRV_2}"), format!("lead {DRV}")]
            );
            let open = w.rows("SELECT session_id FROM sessions");
            assert!(open.iter().all(|s| !sessions.contains(s)));
            assert!(w.rows(living).iter().all(|m| !lived.contains(m)));
            assert_eq!(w.number("SELECT count(*) FROM intents WHERE state NOT IN ('done', 'failed', 'cancelled')"), 0);
            let at = "SELECT placement_project || ' ' || placement_workspace FROM paseo_swarms";
            assert_eq!(w.rows(at), ["p w"]);
        }
    }

    /// A member may get no session: an imported one ends when its admission deadline passes.
    #[test]
    fn an_imported_member_without_a_session_ends() {
        let mut w = World::never();
        w.comes(|_| (), &[("lead", DRV), ("kid", DRV)]);
        let sql = "SELECT member_id || ' ' || state FROM lineage ORDER BY 1";
        assert_eq!(
            w.rows(sql),
            [
                "grandkid admitted",
                "kid active",
                "mute admitted",
                "temp admitted"
            ]
        );
        for _ in 0..40 {
            w.h.clock.advance(60_000);
            w.h.tick().unwrap();
        }
        assert_eq!(
            w.rows(sql),
            [
                "grandkid terminated",
                "kid active",
                "mute terminated",
                "temp terminated"
            ]
        );
        // Nobody gave `alice` one either, and she stays a member.
        let p = json!({"swarm_id": SWARM});
        let policy = w.done("operator", "policy.get", &p);
        assert!(policy.to_string().contains("\"alice\""));
    }

    /// The numbers go on after the one of the host, or after the own ones when these are higher.
    #[test]
    fn messages_are_numbered_after_the_higher_number() {
        let mut w = World::back();
        let own = w.number("SELECT max(seq) FROM messages");
        for (host, next) in [(1, own + 1), (own, own + 1), (own + 5, own + 6)] {
            let mut w = World::back();
            w.comes(|p| p["last_native_seq"] = json!(host), &[("lead", DRV)]);
            let p = json!({"swarm_id": SWARM, "from": w.session("lead"), "to": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "next"});
            let sent = w.done("driver", "message.send", &p);
            assert_eq!(sent["message_id"]["origin_seq"], next, "{host}");
        }
        w.op();
    }

    /// `member_level_lease_authorization`: a waiting message is delivered whether its sender is
    /// live or not.
    #[test]
    fn a_message_that_waited_is_delivered_after_its_sender_ended() {
        for ends in [false, true] {
            let mut w = World::never();
            w.comes(|_| (), &[("lead", DRV), ("bob", DRV)]);
            w.send("bob", "waits");
            if ends {
                let p = json!({"swarm_id": SWARM, "session": w.session("lead"),
                    "reason": "lost", "operation_id": w.op()});
                w.done("driver", "session.end", &p);
            }
            assert_eq!(w.given("driver"), ["bob"], "{ends}");
        }
    }

    /// `label_routing_recovery`: from a member that lost its binding a message is refused, and one
    /// to it waits for its next session.
    #[test]
    fn a_message_waits_for_the_next_session_of_a_member() {
        let mut w = World::never();
        w.comes(|_| (), &[("lead", DRV), ("alice", DRV)]);
        w.given("driver");
        let old = w.session("alice");
        let p =
            json!({"swarm_id": SWARM, "session": old, "reason": "lost", "operation_id": w.op()});
        w.done("driver", "session.end", &p);
        let mut p = json!({"swarm_id": SWARM, "from": old, "to": "lead", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": "from"});
        assert!(w.call("driver", "message.send", &p).is_err());
        p["from"] = w.session("lead");
        p["to"] = json!("alice");
        p["idempotency_key"] = json!("to");
        w.done("driver", "message.send", &p);
        assert_eq!(w.given("driver"), [""; 0]);
        let mut p = w.host_commit(&{
            let sql = "SELECT CAST(policy AS TEXT) FROM policies ORDER BY revision DESC LIMIT 1";
            serde_json::from_str(&w.rows(sql)[0]).unwrap()
        });
        p["plan"] = json!([{"action": "create", "member_id": "alice", "binding_kind": "paseo",
            "launch_digest": digest("ee"), "prompt_digest": digest("cc"), "replay_key": w.op()}]);
        w.asked("policy.commit", &p);
        w.bind("alice");
        assert_eq!(w.given("driver"), ["alice"]);
    }

    /// `manual_approval_pending`: the spawn policy of the text decides about a spawn.
    #[test]
    fn a_spawn_is_decided_by_the_policy_that_was_shown() {
        let mut w = World::never();
        w.comes(|_| (), &[("lead", DRV)]);
        w.spawn("lead", "inside", "slow");
        w.spawn("lead", "outside", "other");
        assert_eq!(
            w.rows("SELECT member_id FROM intents WHERE state = 'pending'"),
            ["inside"]
        );
        assert_eq!(
            w.number("SELECT count(*) FROM proposals WHERE state = 'pending'"),
            1
        );
        let p = json!({"swarm_id": SWARM});
        let asked = w.done("operator", "member.proposals", &p);
        assert!(asked.to_string().contains("outside"));
    }

    /// `native_provider_block`: the pool caps of the text decide when a message waits.
    #[test]
    fn the_caps_that_were_shown_decide_when_a_message_waits() {
        for cap in [1, 2, 3] {
            let mut host = hosted();
            host["concurrency"]["pools"]["fast"] = json!(cap);
            let mut w = World::never();
            let p = w.host_commit(&host);
            w.asked("policy.commit", &p);
            let text = w.comes(
                |_| (),
                &[("lead", DRV), ("alice", DRV), ("kid", DRV), ("mute", DRV)],
            );
            assert!(
                text.contains(&format!("\"fast\" {cap}")) || text.contains(&format!("fast {cap}")),
                "{text}"
            );
            // One for `kid` has waited since before the switch.
            for to in ["alice", "mute", "kid"] {
                w.send(to, &format!("new-{to}"));
            }
            assert_eq!(w.given("driver").len(), cap, "{cap}");
        }
    }

    /// What an operator gave out a second time after an unknown outcome: the message is
    /// uncertain, and the intent fails with the mark that it may have been carried out.
    #[test]
    fn a_second_try_ends_with_the_switch() {
        let mut w = World::kernel();
        let i = w.held().remove(0);
        w.call_answer(&i, "uncertain").unwrap();
        let p = json!({"intent_id": i["intent_id"], "action": "retry", "accept_duplicate": true,
            "operation_id": w.op()});
        w.asked("intent.resolve", &p);
        let d = w
            .rows("SELECT delivery_id FROM deliveries WHERE state = 'uncertain'")
            .remove(0);
        let p = json!({"swarm_id": SWARM, "delivery_id": d, "action": "requeue",
            "accept_duplicate": true, "operation_id": w.op()});
        w.asked("delivery.resolve", &p);
        let begun = w.leaves(|_| ()).unwrap();
        w.h.clock.advance(60_001);
        assert_eq!(w.handed_back(&begun), [""; 0]);
        let of = |id: &Value| {
            format!(
                "SELECT state || outcome_unknown FROM intents WHERE intent_id = '{}'",
                id.as_str().unwrap()
            )
        };
        assert_eq!(w.rows(&of(&i["intent_id"])), ["failed1"]);
        assert_eq!(
            w.rows(&format!(
                "SELECT state FROM deliveries WHERE delivery_id = '{d}'"
            )),
            ["uncertain"]
        );
    }

    /// The commit toward `kernel` waits for a report of every item of the manifest, and asks for
    /// nothing else about it.
    #[test]
    fn every_item_of_the_manifest_needs_a_report() {
        for (steps, goes) in [
            ("bc", false),
            ("b1c", false),
            ("b2c", false),
            ("b12c", true),
        ] {
            let mut w = World::never();
            let mut last = Ok(Value::Null);
            for step in steps.chars() {
                let asked = w.step(step);
                last = w.take(&asked);
            }
            assert_eq!(last.is_ok(), goes, "{steps}: {last:?}");
        }
    }
}
