//! K-LOST-RACE: a command of another process commits between the checks of a request and its
//! write. The request runs once more, and its answer and the ledger are what they would be had
//! the command come just before the request (SPEC §14.13). Driver A's member `lead` asked for
//! the members that driver B runs, and the commands are about A.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use rusqlite::Connection;
    use rusqlite::types::Value as Cell;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::ids::NodeId;
    use swarm_kernel_core::traits::{
        Clock as _, NoFaults, PrincipalRef, PrincipalStore as _, WallMs,
    };
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{Failpoints, ManualClock, SeededRandom, forms};
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN: u64 = 60_000;

    fn digest(b: &str) -> String {
        format!("sha256:{}", b.repeat(32))
    }

    /// The answer, or the code and the reason, and the events.
    fn heard(h: &mut H, who: &str, method: &str, p: &Value) -> (Result<Value, String>, String) {
        let n = if who == "a" { 1 } else { 2 };
        let c = h.caller(who).unwrap().on(ConnectionId(n));
        let r = h.call(&c, method, p);
        let answer = match r.ok() {
            Some(result) => {
                let mut result = result.clone();
                if let Some(token) = result.get_mut("token") {
                    *token = json!("a token");
                }
                Ok(Value::Object(result))
            }
            None => {
                let e: Value = serde_json::from_slice(&r.raw).unwrap();
                let (code, reason) = (&e["error"]["code"], &e["error"]["data"]["reason"]);
                Err(format!("{code} {reason}").replace('"', ""))
            }
        };
        (answer, format!("{:?}", r.events))
    }

    fn done(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        if who == "operator" {
            h.approve(who, method, p).unwrap();
        }
        heard(h, who, method, p)
            .0
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// `lead` is at A, `bob` and `carol` are at B, `dave` has no session.
    fn start() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]})
        };
        let session = |id: &str, member: &str, driver: &str| json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1});
        let members = ["lead", "bob", "carol", "dave"]
            .map(|m| json!({"member_id": m, "role_id": "w", "pool": "p"}));
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [
                    {"capability": "team.message", "scope": "*"}, {"capability": "swarm.spawn"}]}],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 9,
                    "max_depth": 3, "allowed_pools": ["p"]},
                "members": members, "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["availability", "ext.paseo"]},
                "a": driver(DRV_A), "b": driver(DRV_B)},
            "sessions": [session(LEAD, "lead", DRV_A), session(BOB, "bob", DRV_B),
                session(CAROL, "carol", DRV_B)],
            "grants": []
        }))
        .unwrap();
        for who in ["a", "b"] {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "attach"});
            done(&mut h, who, "driver.attach", &p);
        }
        h
    }

    /// `lead` asks for `name`, and B leases the work of it. The intent.
    fn asked(h: &mut H, name: &str) -> Value {
        let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
            "member_id": name, "binding_kind": "paseo", "pool": "p", "grants": [],
            "request_digest": digest("aa"), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "replay_key": name, "operation_id": name});
        done(h, "a", "member.spawn", &p);
        leased(h, name)
    }

    fn leased(h: &mut H, name: &str) -> Value {
        let got = done(h, "b", "driver.intents", &json!({"swarm_id": SWARM}));
        let of = |i: &&Value| i["member_id"] == name;
        let found = got["intents"].as_array().unwrap().iter().find(of);
        found.expect("work").clone()
    }

    fn binds(intent: &Value) -> Value {
        json!({"swarm_id": SWARM, "member_id": intent["member_id"], "operation_id": "bind",
            "intent_id": intent["intent_id"], "binding": {"kind": "paseo", "handle": "kid"}})
    }

    /// The generated member `kid` with a session at B. The session.
    fn kid(h: &mut H) -> Value {
        let intent = asked(h, "kid");
        done(h, "b", "session.bind", &binds(&intent))["session"].clone()
    }

    /// Who asks, the method and its parameters.
    type Request = (&'static str, &'static str, Value);

    /// The requests, each with the ledger that it is made in.
    fn requests() -> Vec<(&'static str, H, Request)> {
        let mut all = Vec::new();
        let mut add = |name, h: H, who, method, p| all.push((name, h, (who, method, p)));

        for name in ["dave", "kid"] {
            let mut h = start();
            let expected = if name == "kid" {
                kid(&mut h)
            } else {
                Value::Null
            };
            let p = json!({"swarm_id": SWARM, "member_id": name, "expected_session": expected,
                "credential": {}, "operation_id": "open"});
            let label = if name == "kid" {
                "open kid"
            } else {
                "open dave"
            };
            add(label, h, "operator", "session.open", p);
        }

        let mut h = start();
        let session = kid(&mut h);
        let p = json!({"swarm_id": SWARM, "expected_placement_revision": 0,
            "placement": {"project_ref": "p", "workspace_ref": "w"}, "operation_id": "place",
            "rebind": [{"member_id": "kid", "expected_session": session, "replay_key": "move"}]});
        add("placement", h, "operator", "paseo.placement.change", p);

        let out = |session: Value, id: &str| {
            json!({"swarm_id": SWARM, "session": session, "report_id": id,
            "state": "unavailable", "reason": "network"})
        };
        let mut h = start();
        let session = kid(&mut h);
        done(&mut h, "b", "driver.availability", &out(session, "1"));
        let p = json!({"swarm_id": SWARM, "member_id": "kid", "operation_id": "release"});
        add("release", h, "operator", "member.release", p);

        let mut h = start();
        let session = kid(&mut h);
        add(
            "availability",
            h,
            "b",
            "driver.availability",
            out(session, "1"),
        );
        let mut h = start();
        let session = kid(&mut h);
        let first = out(session.clone(), "1");
        done(&mut h, "b", "driver.availability", &first);
        add(
            "still out",
            h,
            "b",
            "driver.availability",
            out(session, "2"),
        );
        let mut h = start();
        let session = kid(&mut h);
        let first = out(session.clone(), "1");
        done(&mut h, "b", "driver.availability", &first);
        let p = json!({"swarm_id": SWARM, "session": session, "report_id": "2",
            "state": "available"});
        add("available", h, "b", "driver.availability", p);

        let mut h = start();
        let p = binds(&asked(&mut h, "kid"));
        add("bind", h, "b", "session.bind", p);
        let mut h = start();
        let session = kid(&mut h);
        let p = json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": session,
            "replay_key": "reset", "operation_id": "reset"});
        done(&mut h, "operator", "member.reset", &p);
        let mut p = binds(&leased(&mut h, "kid"));
        p["operation_id"] = json!("again");
        p["binding"]["handle"] = json!("kid-2");
        add("bind reset", h, "b", "session.bind", p);

        let refused = |retry: bool| json!({"kind": "refused", "retryable": retry, "reason": "r"});
        let handed = json!({"kind": "handed_off"});
        for (name, outcome) in [
            ("report handed_off", handed),
            ("report refused", refused(false)),
            ("report retry", refused(true)),
            (
                "report uncertain",
                json!({"kind": "uncertain", "reason": "r"}),
            ),
        ] {
            let mut h = start();
            kid(&mut h);
            let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": "kid", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "m"});
            done(&mut h, "a", "message.send", &p);
            let l = done(&mut h, "b", "driver.lease", &json!({"max": 1}))["leases"][0].clone();
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": outcome});
            add(name, h, "b", "driver.report", p);
        }

        for (name, outcome) in [
            ("create refused", refused(false)),
            ("create retry", refused(true)),
            ("create uncertain", json!({"kind": "uncertain"})),
            ("archive done", json!({"kind": "done"})),
            ("archive refused", refused(false)),
        ] {
            let mut h = start();
            let intent = if name.starts_with("create") {
                asked(&mut h, "kid")
            } else {
                kid(&mut h);
                let p = json!({"swarm_id": SWARM, "scope": "one", "target_member_id": "kid",
                    "actor": {"session_id": LEAD, "epoch": 1}, "operation_id": "end"});
                done(&mut h, "a", "member.terminate", &p);
                leased(&mut h, "kid")
            };
            let p = json!({"intent_id": intent["intent_id"], "lease_epoch": intent["lease_epoch"],
                "outcome": outcome});
            add(name, h, "b", "driver.intent_report", p);
        }

        let mut h = start();
        let session = kid(&mut h);
        let p = json!({"swarm_id": SWARM, "session": session, "reason": "lost",
            "operation_id": "end"});
        add("end", h, "b", "session.end", p);

        let mut h = start();
        kid(&mut h);
        let p = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "detach"});
        add("detach", h, "b", "driver.detach", p);

        let mut h = start();
        kid(&mut h);
        h.service.store_mut().seed_switches().unwrap();
        let begin = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": DRAIN,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let begun = done(&mut h, "operator", "paseo.swarm.mode.begin", &begin);
        h.clock.advance(DRAIN + 1);
        let p = json!({"transition_id": begun["transition_id"], "operation_id": "commit"});
        add("commit native", h, "operator", "paseo.swarm.mode.commit", p);

        let (h, p) = to_kernel();
        add("commit kernel", h, "operator", "paseo.swarm.mode.commit", p);
        all
    }

    /// A `native` Swarm at the end of its switch to `kernel`, and the commit. B gets the sessions.
    fn to_kernel() -> (H, Value) {
        let member = |id: &str| json!({"member_id": id, "role_id": "w", "pool": "p"});
        let mut kept = json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "w", "grants": []}], "members": [member("lead")],
            "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30}});
        let resulting: PolicyWire = serde_json::from_value(kept.clone()).unwrap();
        let mut gen_member = member("gen");
        gen_member["parent_member_id"] = json!("lead");
        kept["members"].as_array_mut().unwrap().push(gen_member);
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW}, "policy": kept, "passphrases": ["operator"],
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["availability", "ext.paseo"]},
                "a": driver(DRV_A), "b": driver(DRV_B)},
            "authority": {SWARM: {"authority": "native", "native_mode": "off", "mode_revision": 2}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "gen", "driver_id": DRV_A, "epoch": 1}]
        }))
        .unwrap();
        h.service.store_mut().seed_switches().unwrap();
        let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
        let begin = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "kernel",
            "expected_mode_revision": 2, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 0, "drain_timeout_ms": DRAIN,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
            "manifest_digest": none.as_str(), "manifest_count": 0, "import": ["gen"],
            "parentless_generated": [], "placement": {"project_ref": "p", "workspace_ref": "w"},
            "resulting_policy_digest": resulting.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [DRV_B], "last_native_seq": 0});
        let begun = done(&mut h, "operator", "paseo.swarm.mode.begin", &begin);
        let bind = |m: &str| json!({"member_id": m, "driver_id": DRV_B, "binding": {"kind": "paseo", "handle": m}});
        let p = json!({"transition_id": begun["transition_id"], "operation_id": "commit",
            "bindings": [bind("lead"), bind("gen")]});
        (h, p)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Command {
        /// `principal revoke` of A.
        Revoke,
        /// `principal rotate --leaked` of A.
        Leaked,
        /// `principal revoke` of B, which runs the members.
        Owner,
        /// What each write compares gets another value that the request can live with: the
        /// revision after a command about others, the state of a delivery under way, and since
        /// when a member is out.
        Other,
    }

    /// The command in a process of its own.
    fn runs(command: Command, dir: &Path, at: u64) {
        let about = if command == Command::Owner {
            DRV_B
        } else {
            DRV_A
        };
        let about = PrincipalRef::Driver(about.parse().unwrap());
        if command == Command::Other {
            let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
            let sql = "UPDATE swarm_authority SET lineage_revision = lineage_revision + 1;
                UPDATE deliveries SET outcome_unknown = 1, state = iif(state = 'dispatching',
                    'uncertain', 'dispatching') WHERE state IN ('dispatching', 'uncertain');
                UPDATE availability SET since = since - 1;";
            db.execute_batch(sql).unwrap();
            return;
        }
        let mut store = SqliteStore::open_beside_damage(dir, Arc::new(NoFaults), false).unwrap();
        if command == Command::Leaked {
            let done = store.rotate_leaked(&about, [9; 32], WallMs(at), &forms());
            assert!(done.unwrap().is_some());
            return;
        }
        let mut other = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(at))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(NoFaults),
            Config::new(NodeId::from_u128(0)),
        )
        .unwrap();
        other.revoke_principal(&about).unwrap();
    }

    const KNOWN: [&str; 7] = [SWARM, OP, DRV_A, DRV_B, LEAD, BOB, CAROL];

    /// The text with one name for every ID that chance has given.
    fn plain(text: &str, before: &str) -> String {
        let mut out = String::new();
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let mut rest = text;
        while !rest.is_empty() {
            let end = rest.find(|c| !word(c)).unwrap_or(rest.len());
            let (this, after) = rest.split_at(end);
            let of_chance = this.rsplit_once('_').is_some_and(|(_, id)| {
                id.len() >= 26 && !KNOWN.contains(&this) && !before.contains(this)
            });
            if of_chance || (this.len() == 64 && !before.contains(this)) {
                out.push_str("new");
            } else {
                out.push_str(this);
            }
            let next = after.chars().next().map_or(0, char::len_utf8);
            out.push_str(&after[..next]);
            rest = &after[next..];
        }
        out
    }

    /// Every row that says what holds, and every event with its actor, in any order.
    fn rows(dir: &Path) -> Vec<String> {
        let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
        let mut found = Vec::new();
        for (table, columns) in [
            ("sessions", "*"),
            ("past_sessions", "*"),
            ("deliveries", "*"),
            ("intents", "*"),
            ("lineage", "*"),
            ("proposals", "*"),
            ("availability", "*"),
            ("swarm_authority", "*"),
            ("policies", "swarm_id, revision, policy_digest, policy"),
            ("used_members", "*"),
            ("member_launch", "*"),
            (
                "credentials",
                "swarm_id, member, epoch, issued_by, state, end_cause",
            ),
            ("operations", "principal, method, operation_id, auth_method"),
            ("operator_grants", "principal_id, method, used, consumed_at"),
            (
                "paseo_swarm_transitions",
                "transition_id, phase, committed_at",
            ),
            ("audit", "swarm, kind, detail, actor"),
        ] {
            let mut read = db
                .prepare(&format!("SELECT {columns} FROM {table}"))
                .unwrap();
            let n = read.column_count();
            let mut rows = read.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                let cells = (0..n).map(|i| match row.get::<_, Cell>(i).unwrap() {
                    Cell::Text(t) => t,
                    Cell::Blob(b) => String::from_utf8_lossy(&b).into_owned(),
                    other => format!("{other:?}"),
                });
                found.push(format!("{table} {}", cells.collect::<Vec<_>>().join("|")));
            }
        }
        found
    }

    /// What the caller hears, the events of it, what the ledger holds then, and what the drivers
    /// and the timer get next, which shows what the kernel has in memory.
    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        answer: String,
        events: String,
        rows: Vec<String>,
        next: Vec<String>,
    }

    const WRITES: [&str; 4] = [
        points::LIFECYCLE,
        points::APPLY,
        points::AVAILABILITY,
        points::SWITCH,
    ];

    /// `action` runs in the window of the next write, whichever it is.
    fn in_the_window(faults: &Failpoints, action: impl FnOnce() + Send + 'static) {
        let action = Arc::new(Mutex::new(Some(action)));
        for point in WRITES {
            let action = Arc::clone(&action);
            faults.hook(point, move || {
                let action = action.lock().unwrap().take();
                if let Some(action) = action {
                    action();
                }
            });
        }
    }

    fn sorted(dir: &Path, known: &str) -> Vec<String> {
        let mut rows: Vec<String> = rows(dir).iter().map(|r| plain(r, known)).collect();
        rows.sort();
        rows
    }

    /// Asks, and looks at everything afterwards. With it, how often the request ran.
    fn ask(h: &mut H, request: &Request, known: &str, owner_out: bool) -> (Seen, u64) {
        let (who, method, p) = request;
        let runs = |h: &H| WRITES.iter().map(|w| h.faults.hits(w)).sum::<u64>();
        let first = runs(h);
        let (answer, events) = heard(h, who, method, p);
        let tries = runs(h).checked_sub(first).unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        let rows = sorted(&dir, known);
        let mut next = vec![format!("{:?}", h.tick())];
        for (who, method, p) in [
            ("operator", "swarm.status", json!({"swarm_id": SWARM})),
            ("b", "driver.lease", json!({"max": 8})),
            ("b", "driver.intents", json!({"swarm_id": SWARM})),
        ] {
            if who == "operator" || !owner_out {
                next.push(format!("{:?}", heard(h, who, method, &p)));
            }
        }
        let seen = Seen {
            answer: plain(&format!("{answer:?}"), known),
            events: plain(&events, known),
            rows,
            next: next.iter().map(|n| plain(n, known)).collect(),
        };
        (seen, tries)
    }

    fn case(ready: &Prepared, request: &Request, command: Command, before: bool) -> (Seen, u64) {
        let mut h = ready.copy().unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        let known = rows(&dir).join("\n");
        let at = h.clock.wall().0;
        if before {
            runs(command, &dir, at);
        } else {
            in_the_window(&h.faults, move || runs(command, &dir, at));
        }
        ask(&mut h, request, &known, command == Command::Owner)
    }

    /// The requests, approved where they need it.
    fn ready() -> Vec<(&'static str, Prepared, Request)> {
        let gated = ["session.open", "paseo.placement.change", "member.release"];
        let approved = requests().into_iter().map(|(name, mut h, request)| {
            if gated.contains(&request.1) {
                h.approve("operator", request.1, &request.2).unwrap();
            }
            (name, h.prepared().unwrap(), request)
        });
        approved.collect()
    }

    const COMMANDS: [Command; 4] = [
        Command::Revoke,
        Command::Leaked,
        Command::Owner,
        Command::Other,
    ];

    const OUT: (u64, &str) = (1, "unauthenticated null");
    const OVER: (u64, &str) = (1, "conflict null");
    const CHANGED: (u64, &str) = (1, "conflict revision_mismatch");
    const FIRST: (u64, &str) = (1, "ok");
    const AGAIN: (u64, &str) = (2, "ok");

    /// For each command of [`COMMANDS`] how many runs of the request came to a write, and the
    /// answer. A first run that lost and a second one that has nothing to write are 1 as well.
    const ANSWERS: [(&str, [(u64, &str); 4]); 22] = [
        ("open dave", [FIRST, FIRST, FIRST, AGAIN]),
        (
            "open kid",
            [FIRST, (1, "forbidden ceiling_exceeds"), CHANGED, AGAIN],
        ),
        ("placement", [FIRST, FIRST, CHANGED, AGAIN]),
        ("release", [FIRST, FIRST, FIRST, AGAIN]),
        ("availability", [FIRST, FIRST, OUT, FIRST]),
        ("still out", [FIRST, FIRST, OUT, AGAIN]),
        ("available", [FIRST, FIRST, OUT, AGAIN]),
        ("bind", [FIRST, (1, "not_found null"), OUT, AGAIN]),
        (
            "bind reset",
            [FIRST, (1, "conflict intent_stale"), OUT, AGAIN],
        ),
        ("report handed_off", [FIRST, OVER, OUT, AGAIN]),
        ("report refused", [FIRST, OVER, OUT, AGAIN]),
        // What the delivery has become is all that this outcome could say.
        ("report retry", [FIRST, OVER, OUT, FIRST]),
        ("report uncertain", [FIRST, OVER, OUT, FIRST]),
        ("create refused", [FIRST, OVER, OUT, AGAIN]),
        ("create retry", [FIRST, OVER, OUT, AGAIN]),
        ("create uncertain", [FIRST, OVER, OUT, AGAIN]),
        ("archive done", [FIRST, FIRST, OUT, AGAIN]),
        ("archive refused", [FIRST, FIRST, OUT, AGAIN]),
        ("end", [FIRST, FIRST, OUT, AGAIN]),
        ("detach", [FIRST, FIRST, OUT, AGAIN]),
        ("commit native", [AGAIN, FIRST, AGAIN, AGAIN]),
        (
            "commit kernel",
            [AGAIN, FIRST, (1, "invalid_params null"), CHANGED],
        ),
    ];

    /// The command in the window of the write gives what the command just before the request
    /// gives: the answer, the events, every row with its audit line, and what the kernel does
    /// next. So nothing of the first run is left, and nothing happens twice.
    #[test]
    fn a_request_that_a_command_overtakes_ends_as_if_it_came_first() {
        let mut found = Vec::new();
        for (name, ready, request) in ready() {
            let answers = COMMANDS.map(|command| {
                let (overtaken, tries) = case(&ready, &request, command, false);
                let (mut first, _) = case(&ready, &request, command, true);
                if command == Command::Owner && request.0 == "b" {
                    // Without the lost race the login answers this. Here nobody logs in.
                    first.answer.clone_from(&overtaken.answer);
                }
                assert_eq!(overtaken, first, "{name} {command:?}");
                let answer = overtaken.answer.strip_prefix("Err(\"");
                let answer = answer.and_then(|a| a.strip_suffix("\")"));
                (tries, answer.unwrap_or("ok").to_owned())
            });
            found.push((name.to_owned(), answers));
        }
        let expected =
            ANSWERS.map(|(name, a)| (name.to_owned(), a.map(|(n, t)| (n, t.to_owned()))));
        for (found, expected) in found.iter().zip(&expected) {
            assert_eq!(found, expected);
        }
        assert_eq!(found.len(), expected.len());
    }

    /// `kid` has a `create` under way at B, and meanwhile a session of `owner`. No request leads
    /// here, so the rows are written into the ledger.
    fn create_with_session(owner: &str) -> (Prepared, Request) {
        let mut h = start();
        let intent = asked(&mut h, "kid");
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let sql = format!(
            "CREATE TEMP TABLE t AS SELECT * FROM sessions WHERE member = 'bob';
             UPDATE t SET session_id = 'sess_7123456789ABCDEFGHJKMNPQRS', member = 'kid',
                 driver = '{owner}',
                 binding = CAST(replace(CAST(binding AS TEXT), 'bob', 'kid') AS BLOB);
             INSERT INTO sessions SELECT * FROM t;
             UPDATE lineage SET state = 'active', activated_at = {NOW}, activated_epoch = 1
                 WHERE member_id = 'kid';
             UPDATE used_members SET last_epoch = 1 WHERE member_id = 'kid';"
        );
        Connection::open(file).unwrap().execute_batch(&sql).unwrap();
        (h.prepared().unwrap(), ("b", "session.bind", binds(&intent)))
    }

    /// `session.bind` of a `create` whose member has a session already, overtaken: the outcome is
    /// that of one order or the other (from a probe of `verifier-critical`, #2645).
    #[test]
    fn a_create_whose_member_has_a_session_is_judged_in_one_order() {
        let mut found = Vec::new();
        for owner in [DRV_A, DRV_B] {
            let (ready, request) = create_with_session(owner);
            for command in COMMANDS {
                let (over, tries) = case(&ready, &request, command, false);
                let (mut first, _) = case(&ready, &request, command, true);
                let out = command == Command::Owner;
                if out {
                    // Without the lost race the login answers this. Here nobody logs in.
                    first.answer.clone_from(&over.answer);
                }
                let order = [Turn::Asks, Turn::Runs(command)];
                let last = in_order(&ready, &request, &order, out);
                let kept = |s: &Seen| (s.answer.clone(), s.rows.clone(), s.next.clone());
                assert!(
                    over == first || kept(&over) == kept(&last),
                    "{owner} {command:?}: {over:?}\n{first:?}\n{last:?}"
                );
                found.push((tries, over.answer));
            }
        }
        let [stale, out] = ["conflict intent_stale", "unauthenticated null"];
        let of_one = [(1, stale), (1, stale), (1, out), (2, stale)];
        let expected = [of_one, of_one].concat();
        let expected = expected.iter().map(|(n, a)| (*n, format!("Err(\"{a}\")")));
        assert_eq!(found, expected.collect::<Vec<_>>());
    }

    /// Something else comes in between twice: the caller is asked to try again, and nothing of
    /// the request is stored but that its approval is used up.
    #[test]
    fn a_request_that_is_overtaken_twice_is_busy() {
        for ((name, ready, request), (_, answers)) in ready().into_iter().zip(ANSWERS) {
            // The others do not come to a second write that this can overtake.
            if answers[3] != AGAIN {
                continue;
            }
            let mut h = ready.copy().unwrap();
            let dir = h.service.store().dir().unwrap().to_owned();
            let known = rows(&dir).join("\n");
            let at = h.clock.wall().0;
            let left = Arc::new(Mutex::new(Vec::new()));
            let (faults, found, texts) = (h.faults.clone(), Arc::clone(&left), known.clone());
            in_the_window(&h.faults, move || {
                runs(Command::Other, &dir, at);
                in_the_window(&faults, move || {
                    runs(Command::Other, &dir, at);
                    *found.lock().unwrap() = sorted(&dir, &texts);
                });
            });
            let (seen, tries) = ask(&mut h, &request, &known, false);
            assert_eq!((tries, &*seen.answer), (2, "Err(\"busy null\")"), "{name}");
            assert_eq!(seen.rows, *left.lock().unwrap(), "{name}");
            // A hint that waited from before the request may go out with any answer.
            let told = seen.events.contains("MessageState") || seen.events.contains("Inbox");
            assert!(!told, "{name}: {}", seen.events);
        }
    }

    /// What the request names has ended or changed hands in the window. The second run judges it
    /// again: a lease that is really over is stale, and nothing is bound for work that is over.
    #[test]
    fn the_second_run_judges_the_lease_the_session_and_the_intent_again() {
        const LINEAGE: &str = "UPDATE swarm_authority SET lineage_revision = lineage_revision + 1;";
        let intents =
            |set: &str| format!("{LINEAGE} UPDATE intents SET {set} WHERE state = 'dispatching'");
        let over = "state = 'cancelled', reason = 'superseded', settled_at = issued_at";
        for (request, change, answer) in [
            (
                "report handed_off",
                "UPDATE deliveries SET lease_epoch = lease_epoch + 1".to_owned(),
                "stale_lease null",
            ),
            (
                "create refused",
                intents("lease_epoch = lease_epoch + 1"),
                "stale_lease null",
            ),
            ("create refused", intents(over), "conflict null"),
            (
                "archive done",
                intents("state = 'uncertain', outcome_unknown = 1"),
                "stale_lease null",
            ),
            ("bind", intents(over), "conflict intent_stale"),
            (
                "bind",
                intents("state = 'uncertain', outcome_unknown = 1"),
                "conflict intent_stale",
            ),
            ("bind reset", intents(over), "conflict intent_stale"),
            (
                "bind reset",
                format!("{LINEAGE} UPDATE sessions SET epoch = epoch + 1 WHERE member = 'kid'"),
                "conflict intent_stale",
            ),
        ] {
            let mut all = ready().into_iter();
            let (_, ready, (who, method, p)) = all.find(|(name, ..)| *name == request).unwrap();
            let mut h = ready.copy().unwrap();
            let dir = h.service.store().dir().unwrap().to_owned();
            let file = dir.join("ledger.sqlite3");
            let left = Arc::new(Mutex::new(Vec::new()));
            let (found, said) = (Arc::clone(&left), change.clone());
            in_the_window(&h.faults, move || {
                Connection::open(file)
                    .unwrap()
                    .execute_batch(&said)
                    .unwrap();
                *found.lock().unwrap() = rows(&dir);
            });
            let (got, _) = heard(&mut h, who, method, &p);
            assert_eq!(got, Err(answer.to_owned()), "{request}: {change}");
            let dir = h.service.store().dir().unwrap();
            assert_eq!(rows(dir), *left.lock().unwrap(), "{request}: {change}");
        }
    }
    #[derive(Clone, Copy, Debug)]
    enum Turn {
        Runs(Command),
        Asks,
    }

    /// Everything one after the other.
    fn in_order(ready: &Prepared, request: &Request, order: &[Turn], owner_out: bool) -> Seen {
        let (mut h, said, known) = ordered(ready, request, order);
        look(&mut h, said, &known, owner_out)
    }

    fn ordered(ready: &Prepared, request: &Request, order: &[Turn]) -> (H, Option<Heard>, String) {
        let mut h = ready.copy().unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        let known = rows(&dir).join("\n");
        let at = h.clock.wall().0;
        let mut said = None;
        for turn in order {
            match turn {
                Turn::Runs(command) => runs(*command, &dir, at),
                Turn::Asks => said = Some(heard(&mut h, request.0, request.1, &request.2)),
            }
        }
        (h, said, known)
    }

    fn look(
        h: &mut H,
        said: Option<(Result<Value, String>, String)>,
        known: &str,
        owner_out: bool,
    ) -> Seen {
        let dir = h.service.store().dir().unwrap().to_owned();
        let rows = sorted(&dir, known);
        let mut next = vec![format!("{:?}", h.tick())];
        for (who, method, p) in [
            ("operator", "swarm.status", json!({"swarm_id": SWARM})),
            ("b", "driver.lease", json!({"max": 8})),
            ("b", "driver.intents", json!({"swarm_id": SWARM})),
        ] {
            if who == "operator" || !owner_out {
                next.push(format!("{:?}", heard(h, who, method, &p)));
            }
        }
        let (answer, events) = said.map_or_else(Default::default, |(a, e)| (format!("{a:?}"), e));
        Seen {
            answer: plain(&answer, known),
            events: plain(&events, known),
            rows,
            next: next.iter().map(|n| plain(n, known)).collect(),
        }
    }

    /// The first write has not come yet.
    const WAITS: u64 = u64::MAX;

    /// The command runs at the `nth` step of the request, or of what follows the change that
    /// overtakes its first write. `None` when the request ends before.
    fn at_step(
        ready: &Prepared,
        request: &Request,
        command: Command,
        overtaken: bool,
        nth: u64,
    ) -> Option<Seen> {
        let mut h = ready.copy().unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        let known = rows(&dir).join("\n");
        let at = h.clock.wall().0;
        let left = Arc::new(AtomicU64::new(if overtaken { WAITS } else { nth }));
        // While something is hooked the harness does not hold what the command ends to the
        // events of the request.
        h.faults.hook(points::SHADOW_PRUNE, || {});
        if overtaken {
            let (left, dir) = (Arc::clone(&left), dir.clone());
            in_the_window(&h.faults, move || {
                runs(Command::Other, &dir, at);
                left.store(nth, Ordering::Relaxed);
            });
        }
        let counter = Arc::clone(&left);
        let handler = move || {
            match counter.load(Ordering::Relaxed) {
                0 | WAITS => {}
                1 => {
                    let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
                    db.busy_timeout(std::time::Duration::ZERO).unwrap();
                    // Not while the request writes: then the command would wait.
                    if db.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_ok() {
                        counter.store(0, Ordering::Relaxed);
                        runs(command, &dir, at);
                    }
                }
                n => counter.store(n.saturating_sub(1), Ordering::Relaxed),
            }
            false
        };
        h.service.store_mut().at_each_step(handler).unwrap();
        let said = heard(&mut h, request.0, request.1, &request.2);
        if left.swap(0, Ordering::Relaxed) != 0 {
            return None;
        }
        Some(look(&mut h, Some(said), &known, command == Command::Owner))
    }

    /// Three more, with more that can happen twice: the expiry that a report meets first and
    /// that is a commit of its own (SPEC §15.9), leases that a detach lets go, and a commit to
    /// `native` that settles messages, an intent and a proposal.
    fn more() -> Vec<(&'static str, Prepared, Request)> {
        let send = |h: &mut H, to: &str| {
            let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": to});
            done(h, "a", "message.send", &p);
        };
        let lease =
            |h: &mut H| done(h, "b", "driver.lease", &json!({"max": 1}))["leases"][0].clone();
        let mut all = Vec::new();

        let mut h = start();
        kid(&mut h);
        send(&mut h, "kid");
        let l = lease(&mut h);
        let sql = format!(
            "UPDATE deliveries SET state = 'uncertain', outcome_unknown = 1, stranded = 1,
                 expires_at = {}",
            NOW + 5
        );
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        Connection::open(file).unwrap().execute(&sql, []).unwrap();
        h.clock.advance(10);
        let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
            "outcome": {"kind": "handed_off"}});
        let request = ("b", "driver.report", p);
        all.push(("report too late", h.prepared().unwrap(), request));

        let mut h = start();
        kid(&mut h);
        for to in ["kid", "bob"] {
            send(&mut h, to);
            lease(&mut h);
        }
        let p = json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "detach"});
        all.push((
            "detach with leases",
            h.prepared().unwrap(),
            ("b", "driver.detach", p),
        ));

        let mut h = start();
        kid(&mut h);
        asked(&mut h, "second");
        for to in ["kid", "bob", "dave"] {
            send(&mut h, to);
        }
        lease(&mut h);
        h.service.store_mut().seed_switches().unwrap();
        let begin = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": DRAIN,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let begun = done(&mut h, "operator", "paseo.swarm.mode.begin", &begin);
        h.clock.advance(DRAIN + 1);
        let p = json!({"transition_id": begun["transition_id"], "operation_id": "commit"});
        let request = ("operator", "paseo.swarm.mode.commit", p);
        all.push(("commit native with work", h.prepared().unwrap(), request));
        all
    }

    /// The command comes at any step of the request, also after another change has overtaken its
    /// first write. What the caller hears, the ledger and what the kernel does next are those of
    /// one of the two orders, or the answer is `busy` and nothing of the request is stored but
    /// that its approval is used up.
    #[test]
    fn at_any_step_one_of_the_two_came_first() {
        let stride = std::env::var("STRIDE").map_or(173, |s| s.parse().unwrap());
        let (all, more) = (ready(), more());
        let mut jobs = Vec::new();
        for (name, ready, request) in &all {
            for command in COMMANDS {
                for overtaken in [false, true] {
                    jobs.push((*name, ready, request, command, overtaken));
                }
            }
        }
        // A report and a detach have a commit of their own first, so what ends B itself can come
        // between their two, and [`Command::Other`] does not fit these messages.
        for (name, ready, request) in &more {
            for command in [Command::Revoke, Command::Leaked, Command::Owner] {
                if command != Command::Owner || request.0 != "b" {
                    jobs.push((*name, ready, request, command, false));
                }
            }
        }
        let next = AtomicU64::new(0);
        let found = Mutex::new(BTreeMap::<String, u64>::new());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    while let Some((name, ready, request, command, overtaken)) =
                        jobs.get(next.fetch_add(1, Ordering::Relaxed) as usize)
                    {
                        let (command, other) = (*command, Turn::Runs(Command::Other));
                        let before = if *overtaken { vec![other] } else { vec![] };
                        let out = command == Command::Owner;
                        let order = |then: &[Turn]| {
                            let order: Vec<Turn> = before.iter().chain(then).copied().collect();
                            in_order(ready, request, &order, out)
                        };
                        let mut first = order(&[Turn::Runs(command), Turn::Asks]);
                        let last = order(&[Turn::Asks, Turn::Runs(command)]);
                        let none = order(&[Turn::Runs(command)]);
                        let mut nth = 1;
                        while let Some(got) = at_step(ready, request, command, *overtaken, nth) {
                            let label = format!("{name} {command:?} {overtaken} step {nth}");
                            let approval = |r: &&String| {
                                !r.starts_with("operator_grants") && !r.contains("operator.grant")
                            };
                            let which = if got.answer == "Err(\"busy null\")" {
                                let kept = |s: &Seen| -> Vec<String> {
                                    s.rows.iter().filter(approval).cloned().collect()
                                };
                                assert_eq!(kept(&got), kept(&none), "{label}");
                                assert_eq!(got.next[1..], none.next[1..], "{label}");
                                // A hint that waited from before may go out with any answer.
                                assert!(!got.events.contains("MessageState"), "{label}");
                                "busy"
                            } else if got == last {
                                "the request first"
                            } else if (&got.answer, &got.rows, &got.next)
                                == (&last.answer, &last.rows, &last.next)
                            {
                                // The command came between the write and the reads for the event,
                                // which tells the state of its own moment.
                                let told = |s: &Seen| s.events.matches("MessageState {").count();
                                assert_eq!(told(&got), told(&last), "{label}");
                                "the request first, its event later"
                            } else {
                                // Nobody logs in here, which would answer this.
                                if out && request.0 == "b" && got.answer.starts_with("Err") {
                                    first.answer.clone_from(&got.answer);
                                }
                                assert_eq!(got, first, "{label}, or {last:#?}");
                                "the command first"
                            };
                            let mut found = found.lock().unwrap();
                            *found.entry(which.to_owned()).or_insert(0) += 1;
                            nth += stride;
                        }
                    }
                });
            }
        });
        let found = found.into_inner().unwrap();
        println!("{found:?}");
        assert!(
            found.len() == 4 && found.values().all(|n| *n > 5),
            "{found:?}"
        );
    }

    /// One statement stops at any step of the request, also after another change has overtaken its
    /// first write. An error leaves nothing of the request but a used approval, and the answer of the
    /// request says that all of it is stored. What it reads after its commit can only cost an event or
    /// the mark that the session is running. Two requests have two commits: what the first one
    /// leaves open, the next pass finishes.
    #[test]
    fn a_statement_that_stops_at_any_step_leaves_all_or_nothing() {
        let stride = std::env::var("STRIDE").map_or(173, |s| s.parse().unwrap());
        let (all, more) = (ready(), more());
        let mut jobs = Vec::new();
        for (name, ready, request) in &all {
            jobs.extend([false, true].map(|overtaken| (*name, ready, request, overtaken)));
        }
        jobs.extend(
            more.iter()
                .map(|(name, ready, request)| (*name, ready, request, false)),
        );
        let next = AtomicU64::new(0);
        let found = Mutex::new(BTreeMap::<&str, u64>::new());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    while let Some((name, ready, request, overtaken)) =
                        jobs.get(next.fetch_add(1, Ordering::Relaxed) as usize)
                    {
                        let mut order = if *overtaken {
                            vec![Turn::Runs(Command::Other)]
                        } else {
                            vec![]
                        };
                        let none = in_the_end(ordered(ready, request, &order));
                        order.push(Turn::Asks);
                        let done = in_the_end(ordered(ready, request, &order));
                        let judge = |nth: u64, got: &End| {
                            let two = ["report too late", "detach with leases"].contains(name);
                            let which = judged(got, &none, &done, two).unwrap_or_else(|wrong| {
                                panic!("{name}, overtaken: {overtaken}, step {nth}: {wrong}")
                            });
                            *found.lock().unwrap().entry(which).or_default() += 1;
                            which
                        };
                        let mut own = Vec::new();
                        let mut nth = 1;
                        while let Some(got) = stopped(ready, request, *overtaken, nth) {
                            // Without a used approval, the same request can simply be asked again.
                            if got.0.starts_with("Err") && got.0 != done.0 && got.2 == none.2 {
                                let again = again(ready, request, *overtaken, nth);
                                assert_eq!(
                                    (&again.0, &again.2),
                                    (&done.0, &done.2),
                                    "{name} {nth}, asked again"
                                );
                                *found.lock().unwrap().entry("asked again").or_default() += 1;
                            }
                            if judge(nth, &got) == COMMIT {
                                own.push(nth);
                            }
                            nth += stride;
                        }
                        // The first step after which something is stored is the last one of a commit.
                        // From then on, no stop may turn the answer into an error.
                        let (mut before, mut stored) = (0, nth);
                        while stored - before > 1 {
                            let middle = before.midpoint(stored);
                            match stopped(ready, request, *overtaken, middle) {
                                Some(got) if but_approvals(&got.2) == but_approvals(&none.2) => {
                                    before = middle;
                                }
                                _ => stored = middle,
                            }
                        }
                        for nth in stored..stored + 25 {
                            let Some(got) = stopped(ready, request, *overtaken, nth) else {
                                break;
                            };
                            if judge(nth, &got) == COMMIT {
                                own.push(nth);
                            }
                        }
                        assert!(
                            own.iter().all(|n| *n == stored),
                            "{name}, {overtaken}: {own:?}"
                        );
                    }
                });
            }
        });
        let found = found.into_inner().unwrap();
        println!("{found:?}");
        for which in [
            "nothing",
            "asked again",
            "all",
            "all, an event lost",
            "all, not marked as running",
            COMMIT,
        ] {
            assert!(found.get(which).is_some_and(|n| *n > 1), "{found:?}");
        }
    }

    /// The answer, the events, the rows at once, those after two more passes, and the pools.
    type End = (String, Vec<String>, Vec<String>, Vec<String>, String);

    fn in_the_end((mut h, said, known): (H, Option<Heard>, String)) -> End {
        let dir = h.service.store().dir().unwrap().to_owned();
        let at_once = sorted(&dir, &known);
        let (answer, events) = said.map_or_else(Default::default, |(a, e)| (format!("{a:?}"), e));
        let events = plain(&events, &known);
        let one = |e: &str| e.split_once("exposed: ").map_or(e, |(e, _)| e).to_owned();
        let mut events: Vec<String> = events.split("MessageState {").skip(1).map(one).collect();
        events.sort();
        for _ in 0..2 {
            let _ = h.tick();
            h.clock.advance(60 * 60 * 1000);
        }
        let _ = h.tick();
        let (status, _) = heard(
            &mut h,
            "operator",
            "swarm.status",
            &json!({"swarm_id": SWARM}),
        );
        let status = status.map(|s| format!("{} {}", s["pools"], s["members"]));
        (
            plain(&answer, &known),
            events,
            at_once,
            sorted(&dir, &known),
            plain(&status.unwrap_or_else(|e| e), &known),
        )
    }

    /// The stop has hit the last step of `COMMIT`. SQLite then reports an error although all is stored.
    const COMMIT: &str = "all, and an error of the commit itself";

    fn but_approvals(rows: &[String]) -> Vec<String> {
        let approval = |r: &str| r.starts_with("operator_grants") || r.contains("operator.grant");
        rows.iter().filter(|r| !approval(r)).cloned().collect()
    }

    fn judged(
        got: &End,
        none: &End,
        done: &End,
        two_commits: bool,
    ) -> Result<&'static str, String> {
        // The pass says in the audit that it was the pass.
        let but_audit = |rows: &[String]| {
            rows.iter()
                .filter(|r| !r.starts_with("audit "))
                .cloned()
                .collect::<Vec<_>>()
        };
        let differ = |a: &[String], b: &[String]| {
            let only = |a: &[String], b: &[String]| {
                a.iter()
                    .filter(|r| !b.contains(r))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            format!(
                "{} only stored {:?} only expected {:?}",
                got.0,
                only(a, b),
                only(b, a)
            )
        };
        if got.0.starts_with("Err") && got.0 != done.0 {
            // SQLite reports the stop of its `COMMIT` also when that has done its work.
            let committed = got.0.contains("internal") && got.2 == done.2 && got.3 == done.3;
            return if but_approvals(&got.2) == but_approvals(&none.2) {
                if but_approvals(&got.3) != but_approvals(&none.3) {
                    return Err(format!("later: {}", differ(&got.3, &none.3)));
                }
                Ok("nothing")
            } else if committed {
                Ok(COMMIT)
            } else if two_commits && but_audit(&got.3) == but_audit(&done.3) {
                Ok("the first of two commits")
            } else {
                Err(if two_commits {
                    differ(&got.3, &done.3)
                } else {
                    differ(&got.2, &none.2)
                })
            };
        }
        if got.0 != done.0 {
            return Err(format!("{} instead of {}", got.0, done.0));
        }
        if got.2 != done.2 {
            return if two_commits && but_audit(&got.3) == but_audit(&done.3) {
                Ok("all with the next pass")
            } else {
                Err(if two_commits {
                    differ(&got.3, &done.3)
                } else {
                    differ(&got.2, &done.2)
                })
            };
        }
        if got.4 != done.4 {
            return if got.4.contains("\"occupied\":0") && done.4.contains("\"occupied\":1") {
                Ok("all, not marked as running")
            } else {
                Err(format!("status {} instead of {}", got.4, done.4))
            };
        }
        if got.1 == done.1 {
            Ok("all")
        } else if got.1.iter().all(|e| done.1.contains(e)) {
            Ok("all, an event lost")
        } else {
            Err(format!("events {:?} instead of {:?}", got.1, done.1))
        }
    }

    /// The request while its `nth` statement step stops, counted from the start or from the change that
    /// overtakes it. None: it has fewer steps.
    fn stopped(ready: &Prepared, request: &Request, overtaken: bool, nth: u64) -> Option<End> {
        let (h, said, known, stopped) = stops(ready, request, overtaken, nth);
        stopped.then(|| in_the_end((h, Some(said), known)))
    }

    /// The same, and then the request once more.
    fn again(ready: &Prepared, request: &Request, overtaken: bool, nth: u64) -> End {
        let (mut h, _, known, _) = stops(ready, request, overtaken, nth);
        let said = heard(&mut h, request.0, request.1, &request.2);
        in_the_end((h, Some(said), known))
    }

    type Heard = (Result<Value, String>, String);

    fn stops(
        ready: &Prepared,
        request: &Request,
        overtaken: bool,
        nth: u64,
    ) -> (H, Heard, String, bool) {
        let (mut h, _, known) = ordered(ready, request, &[]);
        let dir = h.service.store().dir().unwrap().to_owned();
        let at = h.clock.wall().0;
        let left = Arc::new(AtomicU64::new(if overtaken { WAITS } else { nth }));
        h.faults.hook(points::SHADOW_PRUNE, || {});
        if overtaken {
            let left = Arc::clone(&left);
            in_the_window(&h.faults, move || {
                runs(Command::Other, &dir, at);
                left.store(nth, Ordering::Relaxed);
            });
        }
        let counter = Arc::clone(&left);
        let handler = move || {
            let n = counter.load(Ordering::Relaxed);
            if n != 0 && n != WAITS {
                counter.store(n.saturating_sub(1), Ordering::Relaxed);
            }
            n == 1
        };
        h.service.store_mut().at_each_step(handler).unwrap();
        let said = heard(&mut h, request.0, request.1, &request.2);
        let stopped = left.swap(0, Ordering::Relaxed) == 0;
        (h, said, known, stopped)
    }
}
