//! H1-LIMITS: which Swarms a request has to wait for is asked as the caller (SPEC §6, §15.11). A
//! stranger that names a damaged record of a Swarm stops nothing by that, also while the kernel
//! settles what a closed connection left.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::sync::atomic::Ordering::Relaxed;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::shadow::ShadowStore as _;
    use swarm_kernel_core::lineage::LifecycleStore as _;
    use swarm_kernel_core::traits::DamageStore as _;
    use swarm_kernel_proto::envelope::{Method, Params, parse_params};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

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

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Beside {
        Nothing,
        /// The Swarm MINE waits for the kernel, because a connection to it closed.
        Open,
        /// The leases of OTHER could not lapse.
        Failed,
    }

    /// `caller` names the damaged record of OTHER. Its answer, and whether OTHER is served then.
    fn names(name: &str, what: &str, beside: Beside) -> (String, bool) {
        let mut h = world();
        let db = ledger(&h);
        let attach = json!({"swarm_id": MINE, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "own"});
        let r = h.call(&who(&h, "own", 7), "driver.attach", &attach);
        assert!(r.ok().is_some(), "{:?}", r.result);
        match beside {
            Beside::Nothing => {}
            Beside::Open => h.service.connection_ended(ConnectionId(7)),
            Beside::Failed => {
                h.faults.arm(points::APPLY, u32::MAX);
                h.service.connection_closed(ConnectionId(1));
                h.faults.disarm(points::APPLY);
            }
        }
        let id: String = db
            .query_row("SELECT min(delivery_id) FROM deliveries", [], |r| r.get(0))
            .expect("delivery");
        let (table, key, id, method, p) = match what {
            "delivery" => {
                let p = json!({"delivery_id": id, "lease_epoch": 1,
                    "outcome": {"kind": "handed_off"}});
                ("deliveries", "delivery_id", id, "driver.report", p)
            }
            "intent" => {
                let p = json!({"intent_id": INTENT, "action": "abandon", "operation_id": "o"});
                (
                    "intents",
                    "intent_id",
                    INTENT.to_owned(),
                    "intent.resolve",
                    p,
                )
            }
            _ => {
                let p = json!({"window_id": WINDOW, "operation_id": "o", "reason": "r"});
                let method = "paseo.shadow.window.close";
                (
                    "paseo_shadow_windows",
                    "window_id",
                    WINDOW.to_owned(),
                    method,
                    p,
                )
            }
        };
        db.execute_batch("PRAGMA ignore_check_constraints = ON")
            .expect("pragma");
        let sql = format!("UPDATE {table} SET state = 'x' WHERE {key} = ?1");
        assert_eq!(db.execute(&sql, [&id]), Ok(1));
        let caller = who(&h, name, 8).with_extension(true);
        let r = h.call(&caller, method, &p);
        let code = r.result.err().map_or("ok", |e| e.code.0.as_str());
        (
            code.to_owned(),
            h.service.serves(&OTHER.parse().expect("id")),
        )
    }

    /// Each with a caller who may see OTHER, and one who may not.
    const RECORDS: [(&str, &str, &str); 3] = [
        ("delivery", "driver", "own"),
        ("intent", "operator", "one"),
        ("window", "operator", "one"),
    ];

    #[test]
    fn what_a_stranger_names_stops_no_swarm() {
        for (what, _, stranger) in RECORDS {
            for beside in [Beside::Nothing, Beside::Open, Beside::Failed] {
                let got = names(stranger, what, beside);
                assert_eq!(got, ("not_found".to_owned(), true), "{what} {beside:?}");
            }
        }
    }

    /// The question is over with its answer: what the kernel reads then for itself is not hidden.
    #[test]
    fn the_kernel_reads_for_itself_again() {
        let mut h = world();
        h.service.connection_ended(ConnectionId(1));
        let caller = who(&h, "one", 8);
        let list = parse_params(Method::SwarmList, serde_json::Map::new()).expect("params");
        assert!(h.service.waits_for(&caller, &list, true).is_empty());
        let store = h.service.store();
        assert!(!store.conceals(&OTHER.parse().expect("id")));
    }

    /// A request that names a record of OTHER, by a caller who may see it.
    fn naming(h: &H, what: &str) -> (Caller, &'static str, Value) {
        let id: String = ledger(h)
            .query_row("SELECT min(delivery_id) FROM deliveries", [], |r| r.get(0))
            .expect("delivery");
        let (name, method, p) = match what {
            "delivery" => {
                let p = json!({"delivery_id": id, "lease_epoch": 1,
                    "outcome": {"kind": "handed_off"}});
                ("driver", "driver.report", p)
            }
            "intent" => {
                let p = json!({"intent_id": INTENT, "action": "abandon", "operation_id": "o"});
                ("operator", "intent.resolve", p)
            }
            _ => {
                let p = json!({"window_id": WINDOW, "operation_id": "o", "reason": "r"});
                ("operator", "paseo.shadow.window.close", p)
            }
        };
        (who(h, name, 8).with_extension(true), method, p)
    }

    fn parsed(method: &str, p: &Value) -> Params {
        let method = Method::parse(method).expect("method");
        parse_params(method, p.as_object().expect("object").clone()).expect("params")
    }

    /// A read that fails at any step makes nobody wait for less: the request would then see a
    /// Swarm that is not settled.
    #[test]
    fn a_failed_read_makes_nobody_wait_for_less() {
        let mut h = world();
        h.service.connection_ended(ConnectionId(1));
        let mut asked: Vec<_> = (RECORDS.iter())
            .map(|(what, _, _)| naming(&h, what))
            .collect();
        asked.push((who(&h, "operator", 8), "swarm.list", json!({})));
        let left = h.service.store_mut().stop_at_step().expect("steps");
        for (caller, method, p) in asked {
            let params = parsed(method, &p);
            let mut step = 0;
            loop {
                step += 1;
                left.store(step, Relaxed);
                let waits = h.service.waits_for(&caller, &params, true);
                let over = left.swap(0, Relaxed) > 0;
                assert_eq!(waits, [OTHER.parse().expect("id")], "{method} {step}");
                if over {
                    break;
                }
            }
            assert!(step > 10, "{method}: {step} steps are no test");
        }
    }

    /// The request that names a record of an open Swarm stops at each of its steps, with the
    /// question for whom it waits among them. It says "later", and never that there is no such
    /// record or that the access has ended. Then nobody waits any more.
    fn stops_at_each_step(what: &str) {
        let mut h = world();
        if what == "intent" {
            // Without an approval the answer is the same as for an unknown intent.
            let (_, method, p) = naming(&h, what);
            h.approve("operator", method, &p).expect("approval");
        }
        h.service.connection_ended(ConnectionId(1));
        let ready = h.prepared().expect("ready");
        let mut sound = String::new();
        let mut step = 0;
        loop {
            let mut h = ready.copy().expect("copy");
            let (caller, method, p) = naming(&h, what);
            let left = h.service.store_mut().stop_at_step().expect("steps");
            let ask = |h: &mut H, step: u64| {
                left.store(step, Relaxed);
                let r = h.call(&caller, method, &p);
                let stopped = step > 0 && left.swap(0, Relaxed) == 0;
                let code = r.result.err().map_or("ok", |e| e.code.0.as_str());
                (code.to_owned(), stopped)
            };
            let (code, stopped) = ask(&mut h, step);
            if step == 0 {
                sound.clone_from(&code);
                println!("{what}: {code}");
                assert!(
                    ![
                        "not_found",
                        "forbidden",
                        "unauthenticated",
                        "busy",
                        "internal"
                    ]
                    .contains(&code.as_str())
                );
            } else if !stopped {
                assert!(step > 100, "{what}: {step} steps are no test");
                break;
            }
            let later = ["busy", "internal"].contains(&code.as_str());
            assert!(later || code == sound, "{what} {step}: {code}, not {sound}");
            let mut turns = 0;
            while h.service.is_settling() {
                let _ = h.service.settle_some();
                turns += 1;
                assert!(turns < 10, "{what} {step}: it goes on for ever");
            }
            let params = parsed(method, &p);
            assert!(h.service.waits_for(&caller, &params, false).is_empty());
            step += 1;
        }
    }

    #[test]
    fn a_report_that_stops_at_a_step_comes_later() {
        stops_at_each_step("delivery");
    }

    #[test]
    fn an_intent_that_stops_at_a_step_comes_later() {
        stops_at_each_step("intent");
    }

    #[test]
    fn a_window_that_stops_at_a_step_comes_later() {
        stops_at_each_step("window");
    }

    /// Whoever may see the Swarm hears of the damage, and the Swarm is not served any more.
    #[test]
    fn what_its_own_caller_names_is_contained() {
        for (what, own, _) in RECORDS {
            for beside in [Beside::Nothing, Beside::Open, Beside::Failed] {
                let (code, served) = names(own, what, beside);
                // The failure that is kept comes first.
                let want = if beside == Beside::Failed {
                    "internal"
                } else {
                    "corrupt_store"
                };
                assert_eq!(code, want, "{what} {beside:?}");
                assert!(!served, "{what} {beside:?}");
            }
        }
    }
}
