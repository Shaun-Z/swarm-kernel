//! By the verifier (H1-LIMITS part 2b): what a caller learns of a Swarm that it may not see while
//! that Swarm has leases of a closed connection: by waiting, by the answer and by the events. The
//! requests are those of all vectors, with every identifier replaced by one of the other Swarm.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeMap;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::shadow::ShadowStore as _;
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::lineage::LifecycleStore as _;
    use swarm_kernel_proto::envelope::{Method, Named, Params, parse_params};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, Prepared, Response, SWARM};
    use swarm_kernel_testkit::vectors::{authority_harness, load_all, vectors_dir};

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const ONE: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OWN: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    /// The Swarm that the strangers may see. It has no lease at all.
    const MINE: &str = SWARM;
    const OTHER: &str = "swarm_00000000000000000000000001";
    const OBSERVER: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const WINDOW: &str = "win_00000000000000000000000001";
    const INTENT: &str = "int_00000000000000000000000001";

    fn session(member: usize) -> String {
        format!("sess_00{member:024}")
    }

    fn ledger(h: &H) -> Connection {
        let dir = h.service.store().dir().expect("dir");
        Connection::open(dir.join("ledger.sqlite3")).expect("open")
    }

    fn who(h: &H, who: &str, connection: u64) -> Caller {
        h.caller(who).expect("caller").on(ConnectionId(connection))
    }

    /// The driver of the other Swarm holds two leases there.
    fn world() -> H {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let sessions: Vec<Value> = (["lead", "bob", "eve"].iter().enumerate())
            .map(|(n, m)| {
                json!({"session_id": session(n), "member_id": m, "swarm_id": OTHER,
                    "driver_id": DRV, "epoch": 1, "binding": {"kind": "paseo", "handle": m}})
            })
            .collect();
        let member = |m: &str| json!({"member_id": m, "role_id": "w"});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("lead"), member("bob"), member("eve")],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [MINE, OTHER]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [OTHER], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "one": {"kind": "operator", "id": ONE, "scopes": [MINE]},
                "own": {"kind": "driver", "id": OWN, "scopes": [MINE], "operator": ONE,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {MINE: kernel, OTHER: kernel},
            "sessions": sessions
        }))
        .expect("harness");
        let db = ledger(&h);
        let sql = "INSERT INTO policies SELECT ?1, revision, digest, policy_digest, policy,
                committed_at, committed_by FROM policies WHERE swarm_id = ?2";
        assert_eq!(db.execute(sql, [OTHER, MINE]), Ok(1));
        let mut call = |method: &str, p: Value| {
            let caller = who(&h, "driver", 1);
            let r = h.call(&caller, method, &p);
            let notes = h.take_notes();
            assert!(r.ok().is_some(), "{method}: {:?} {notes:?}", r.result);
        };
        call(
            "driver.attach",
            json!({"swarm_id": OTHER, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "att"}),
        );
        for to in ["bob", "eve"] {
            call(
                "message.send",
                json!({"swarm_id": OTHER, "from": {"session_id": session(0), "epoch": 1},
                    "to": to, "thread_id": "t", "summary": "s", "body": "x",
                    "idempotency_key": to}),
            );
        }
        call("driver.lease", json!({"max": 64}));
        let db = ledger(&h);
        let sql = format!(
            "INSERT INTO paseo_shadow_windows VALUES ('{WINDOW}', '{OTHER}', '{OBSERVER}', '{OP}',
                'open', 1, NULL, NULL, NULL, 1, 1, 1, x'7b7d', 0, 0, 'v', x'7b7d', 'open', NULL,
                NULL, 0, 0, 0, '', '')"
        );
        assert_eq!(db.execute(&sql, []), Ok(1));
        let sql = format!(
            "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, origin, depends_on, replay_key,
                state, lease_epoch, outcome_unknown, issued_at, expires_at, exempt, binding_kind,
                placement, has_part)
             VALUES ('{INTENT}', '{OTHER}', 1, 'create', 'eve', 'apply', '', 'r', 'pending', 0, 0, 1,
                9000000000000, 0, 'paseo', '', 0)"
        );
        assert_eq!(db.execute(&sql, []), Ok(1));
        // Both rows can be read, so a request with their ID names the other Swarm.
        let store = h.service.store();
        let window = store.shadow_window(&WINDOW.parse().expect("id"));
        assert!(matches!(window, Ok(Some(_))), "{window:?}");
        let intent = store.intent(&INTENT.parse().expect("id"));
        assert!(matches!(intent, Ok(Some(_))), "{intent:?}");
        for (method, p) in [
            ("intent.list", json!({"swarm_id": OTHER})),
            ("swarm.status", json!({"swarm_id": OTHER})),
        ] {
            let caller = who(&h, "operator", 2);
            let r = h.call(&caller, method, &p);
            assert!(r.result.is_ok(), "{method}: {:?}", r.result);
        }
        h
    }

    fn leases(h: &H) -> Vec<String> {
        let db = ledger(h);
        let sql = "SELECT delivery_id FROM deliveries WHERE state = 'dispatching'";
        let mut stmt = db.prepare(sql).expect("sql");
        let got = stmt.query_map([], |r| r.get(0)).expect("rows");
        got.collect::<Result<_, _>>().expect("row")
    }

    /// Every identifier becomes one of the other Swarm.
    fn aim(v: &mut Value, delivery: &str) {
        match v {
            Value::String(s) => {
                for (prefix, id) in [
                    ("swarm_", OTHER),
                    ("dlv_", delivery),
                    ("win_", WINDOW),
                    ("int_", INTENT),
                ] {
                    if s.starts_with(prefix) && s.len() == prefix.len() + 26 {
                        id.clone_into(s);
                    }
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|v| aim(v, delivery)),
            Value::Object(o) => o.values_mut().for_each(|v| aim(v, delivery)),
            _ => {}
        }
    }

    /// One request for each method and set of members in the vectors.
    fn requests(delivery: &str) -> Vec<(String, Value)> {
        fn walk(v: &Value, delivery: &str, out: &mut BTreeMap<(String, String), Value>) {
            match v {
                Value::Object(o) => {
                    if let (Some(Value::String(m)), Some(Value::Object(p))) =
                        (o.get("method"), o.get("params"))
                        && !["hello", "auth"].contains(&m.as_str())
                    {
                        let mut p = Value::Object(p.clone());
                        aim(&mut p, delivery);
                        let ok = Method::parse(m).is_some_and(|method| {
                            parse_params(method, p.as_object().expect("object").clone()).is_ok()
                        });
                        let mut keys: Vec<&str> = p
                            .as_object()
                            .expect("object")
                            .keys()
                            .map(String::as_str)
                            .collect();
                        keys.sort_unstable();
                        let mut key = keys.join(" ");
                        for k in ["scope", "action"] {
                            key.push_str(p[k].as_str().unwrap_or(""));
                        }
                        if ok {
                            out.entry((m.clone(), key)).or_insert(p);
                        }
                    }
                    o.values().for_each(|v| walk(v, delivery, out));
                }
                Value::Array(a) => a.iter().for_each(|v| walk(v, delivery, out)),
                _ => {}
            }
        }
        let mut out = BTreeMap::new();
        for vector in load_all(&vectors_dir()).expect("vectors") {
            walk(&vector.input, delivery, &mut out);
        }
        out.into_iter().map(|((m, _), p)| (m, p)).collect()
    }

    fn params(method: &str, p: &Value) -> Params {
        let p = p.as_object().expect("object").clone();
        parse_params(Method::parse(method).expect("method"), p).expect("params")
    }

    /// What the ledger says of the two leases.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Phase {
        /// Nothing is left to do.
        Settled,
        Waiting,
        /// The write failed, and the disk still fails.
        Failed,
    }

    fn code(r: &Response) -> Option<String> {
        let e = r.result.as_ref().err();
        e.map(|e| e.code.0.as_str().to_owned())
    }

    fn at(ready: &Prepared, phase: Phase, broken: bool) -> H {
        let mut h: H = ready.copy().expect("copy");
        if phase == Phase::Failed {
            h.faults.arm(points::APPLY, u32::MAX);
        }
        if phase == Phase::Waiting {
            h.service.connection_ended(ConnectionId(1));
        } else {
            h.service.connection_closed(ConnectionId(1));
        }
        if broken {
            h.faults.arm(points::APPLY, u32::MAX);
        }
        h
    }

    #[test]
    fn a_stranger_learns_nothing() {
        let ready: Prepared = world().prepared().expect("prepared");
        let other: SwarmId = OTHER.parse().expect("id");
        let h: H = ready.copy().expect("copy");
        let delivery = leases(&h).first().expect("a lease").clone();
        assert_eq!(leases(&h).len(), 2);
        let requests = requests(&delivery);
        let methods: std::collections::BTreeSet<&str> =
            requests.iter().map(|(m, _)| m.as_str()).collect();
        assert!(methods.len() >= 50, "{} methods", methods.len());
        let (mut told, mut named) = (Vec::new(), BTreeMap::<&str, usize>::new());
        for (method, p) in &requests {
            let parsed = params(method, p);
            // Whoever may see it does wait: the request is one that names the other Swarm.
            let mut h = at(&ready, Phase::Waiting, false);
            assert!(h.service.is_unsettled(&other), "nothing waits");
            let caller = who(&h, "operator", 2);
            let control = h.service.waits_for(&caller, &parsed, true).contains(&other);
            if control && !matches!(parsed.named(), Named::None)
                || ["driver.report", "intent.resolve"].contains(&method.as_str())
            {
                assert!(control, "{method} {p}");
                *named.entry(method).or_default() += 1;
            }
            for name in ["one", "own"] {
                for phase in [Phase::Waiting, Phase::Failed] {
                    let mut h = at(&ready, phase, false);
                    let caller = who(&h, name, 2);
                    let busy = h.service.is_settling();
                    if !h.service.waits_for(&caller, &parsed, true).is_empty() {
                        told.push(format!("{method} {name} {phase:?}: waits"));
                    }
                    if h.service.is_settling() != busy {
                        told.push(format!("{method} {name} {phase:?}: a new try"));
                    }
                    let mut h = at(&ready, phase, false);
                    let got = h.call(&caller, method, p);
                    let mut calm = at(&ready, Phase::Settled, phase == Phase::Failed);
                    let want = calm.call(&caller, method, p);
                    if code(&got) != code(&want) {
                        told.push(format!(
                            "{method} {name} {phase:?}: {:?} and not {:?}",
                            code(&got),
                            code(&want)
                        ));
                    }
                    if format!("{:?}", got.events) != format!("{:?}", want.events) {
                        told.push(format!("{method} {name} {phase:?}: events"));
                    }
                }
            }
        }
        println!(
            "MEASURED {} requests, {} name it: {named:?}",
            requests.len(),
            named.len()
        );
        assert!(named.len() >= 30, "{named:?}");
        assert!(
            told.is_empty(),
            "{} differences:\n{}",
            told.len(),
            told.join("\n")
        );
    }

    /// Damages the lease, the intent or the window of the other Swarm so that it cannot be read.
    fn damage(h: &H, what: &str, delivery: &str) {
        let (table, key, id) = match what {
            "delivery" => ("deliveries", "delivery_id", delivery),
            "intent" => ("intents", "intent_id", INTENT),
            _ => ("paseo_shadow_windows", "window_id", WINDOW),
        };
        let db = ledger(h);
        db.execute_batch("PRAGMA ignore_check_constraints = ON")
            .expect("pragma");
        let sql = format!("UPDATE {table} SET state = 'x' WHERE {key} = ?1");
        assert_eq!(db.execute(&sql, [id]), Ok(1));
    }

    /// Something of the Swarm that the strangers may see is open, or something of the other one,
    /// or nothing.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Open {
        Nothing,
        Mine,
        Other,
        /// The write for the other one failed, but the disk works again.
        OtherFailed,
    }

    fn opened(ready: &Prepared, open: Open) -> H {
        let mut h: H = ready.copy().expect("copy");
        let caller = who(&h, "own", 7);
        let attach = json!({"swarm_id": MINE, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "own"});
        let r = h.call(&caller, "driver.attach", &attach);
        assert!(r.ok().is_some(), "{:?}", r.result);
        match open {
            Open::Nothing => {}
            Open::Mine => h.service.connection_ended(ConnectionId(7)),
            Open::Other => h.service.connection_ended(ConnectionId(1)),
            Open::OtherFailed => {
                h.faults.arm(points::APPLY, u32::MAX);
                h.service.connection_closed(ConnectionId(1));
                h.faults.disarm(points::APPLY);
            }
        }
        h
    }

    /// SPEC §6, §15.11: a damaged record of a Swarm is an unknown one for whoever may not see the
    /// Swarm. Nobody waits longer or shorter for it, hears of it, or stops the Swarm by naming it.
    /// Asked as the transport does (`handle_waited` behind `waits_for`) and as a caller in the
    /// process does.
    fn damaged_records(what: &str) {
        let ready: Prepared = world().prepared().expect("prepared");
        let other: SwarmId = OTHER.parse().expect("id");
        let h: H = ready.copy().expect("copy");
        let delivery = leases(&h).first().expect("a lease").clone();
        drop(h);
        let unknown = "dlv_7123456789ABCDEFGHJKMNPQRS";
        let (mut told, mut marks) = (Vec::new(), std::collections::BTreeSet::new());
        // Only a record that the request names can be met.
        let prefix = match what {
            "delivery" => delivery.as_str(),
            "intent" => INTENT,
            _ => WINDOW,
        };
        let requests: Vec<_> = (requests(&delivery).into_iter())
            .filter(|(_, p)| p.to_string().contains(prefix))
            .collect();
        assert!(!requests.is_empty());
        for (method, p) in &requests {
            let missing = p.to_string().replace(
                prefix,
                match what {
                    "delivery" => unknown,
                    "intent" => "int_7123456789ABCDEFGHJKMNPQRS",
                    _ => "win_7123456789ABCDEFGHJKMNPQRS",
                },
            );
            let missing: Value = serde_json::from_str(&missing).expect("json");
            for open in [Open::Nothing, Open::Mine, Open::Other, Open::OtherFailed] {
                for (name, parks) in [("one", true), ("one", false), ("own", true), ("own", false)]
                {
                    let ask = |p: &Value| {
                        let mut h = opened(&ready, open);
                        damage(&h, what, &delivery);
                        let caller = who(&h, name, 8).with_extension(true);
                        let waits = h.service.waits_for(&caller, &params(method, p), true);
                        let got = if parks {
                            while h.service.is_settling() {
                                let _ = h.service.settle_some();
                            }
                            let m = Method::parse(method).expect("method");
                            let got = h.service.handle_waited(&caller, m, params(method, p), None);
                            got.result.err().map(|e| format!("{e:?}"))
                        } else {
                            let got = h.call(&caller, method, p);
                            got.result.err().map(|e| format!("{e:?}"))
                        };
                        (waits, got, h.service.serves(&other))
                    };
                    // The kernel itself meets the damage when it settles the other Swarm.
                    let itself = open == Open::Other && parks && what != "window";
                    let (got, want) = (ask(p), ask(&missing));
                    if got != want || got.2 == itself {
                        told.push(format!(
                            "{method} {name} {open:?} parks {parks}: {got:?} and not {want:?}"
                        ));
                    }
                }
                // The control: whoever may see the Swarm meets the damage and contains it.
                let mut h = opened(&ready, open);
                damage(&h, what, &delivery);
                for name in ["operator", "driver"] {
                    let caller = who(&h, name, 8).with_extension(true);
                    let _ = h.call(&caller, method, p);
                }
                if !h.service.serves(&other) {
                    marks.insert((method.clone(), format!("{open:?}")));
                }
            }
        }
        println!(
            "MEASURED {what}: {} requests, marks {marks:?}",
            requests.len()
        );
        assert!(marks.len() >= 4, "{marks:?}");
        assert!(told.is_empty(), "{}:\n{}", told.len(), told.join("\n"));
    }

    #[test]
    fn a_stranger_that_names_a_damaged_delivery_stops_nothing() {
        damaged_records("delivery");
    }

    #[test]
    fn a_stranger_that_names_a_damaged_intent_stops_nothing() {
        damaged_records("intent");
    }

    #[test]
    fn a_stranger_that_names_a_damaged_window_stops_nothing() {
        damaged_records("window");
    }

    /// Refuse when uncertain: a caller whose grants cannot be read for a moment does not stop
    /// waiting. Otherwise its request could run right after that, and see leases that have ended.
    #[test]
    fn who_waits_is_not_asked_less_after_a_failed_read() {
        let mut h = world();
        let other: SwarmId = OTHER.parse().expect("id");
        let db = ledger(&h);
        h.service.connection_ended(ConnectionId(1));
        let caller = who(&h, "operator", 2);
        for (method, p) in [
            ("swarm.status", json!({"swarm_id": OTHER})),
            ("swarm.list", json!({})),
        ] {
            let parsed = params(method, &p);
            assert_eq!(h.service.waits_for(&caller, &parsed, true), [other]);
            db.execute_batch("ALTER TABLE grants RENAME TO away")
                .expect("away");
            let waits = h.service.waits_for(&caller, &parsed, true);
            db.execute_batch("ALTER TABLE away RENAME TO grants")
                .expect("back");
            assert_eq!(waits, [other], "{method}");
            assert_eq!(h.service.waits_for(&caller, &parsed, true), [other]);
            assert!(h.service.serves(&other), "{method}");
        }
    }
}
