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
}
