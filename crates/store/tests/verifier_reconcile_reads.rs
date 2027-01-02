//! H1-GROWTH-3 (#2603), by `verifier`: one `driver.reconcile` with entries that count, entries that
//! are ignored and a deadline that has passed, stopped at every step of the store. An error leaves
//! nothing: no row, no event of a message, no occupancy. An answer says what is stored.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_proto::envelope::{Method, parse_params};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Prepared};
    use swarm_kernel_testkit::vectors::authority_harness;

    /// Two Swarms count, the third is served by nobody because it is damaged, and the fourth is `native`.
    const SWARMS: [&str; 4] = [
        "swarm_0123456789ABCDEFGHJKMNPQRS",
        "swarm_1123456789ABCDEFGHJKMNPQRS",
        "swarm_2123456789ABCDEFGHJKMNPQRS",
        "swarm_3123456789ABCDEFGHJKMNPQRS",
    ];
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// Counts, is past its deadline, belongs to another driver, is unknown.
    const DELIVERIES: [&str; 4] = [
        "dlv_0123456789ABCDEFGHJKMNPQRS",
        "dlv_1123456789ABCDEFGHJKMNPQRS",
        "dlv_2123456789ABCDEFGHJKMNPQRS",
        "dlv_3123456789ABCDEFGHJKMNPQRS",
    ];

    fn intent(n: usize) -> String {
        format!("int_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn ledger() -> Prepared {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let message = |n: u64| json!({"swarm_id": SWARMS[0], "origin_node": NODE, "origin_seq": n});
        let sent = |n: u64| {
            json!({"message_id": message(n), "from_member_id": "alice", "to_member_id": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW})
        };
        let leased = |n: usize, holder: &str, until: u64, stranded: bool| {
            json!({"delivery_id": DELIVERIES[n], "message_id": message(n as u64 + 1),
                "state": "uncertain", "outcome_unknown": true, "stranded": stranded,
                "lease_epoch": 1, "lease_open": true, "lease_holder": holder,
                "expires_at_utc_ms": NOW + until})
        };
        let intents: Vec<Value> = (0..4)
            .map(|n| {
                json!({"intent_id": intent(n), "swarm_id": SWARMS[n], "kind": "cleanup",
                    "origin": "apply", "member_id": "alice", "replay_key": intent(n),
                    "state": "uncertain", "lease_epoch": 1, "driver_epoch": 1,
                    "outcome_unknown": true})
            })
            .collect();
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": SWARMS, "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let fixture = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "roles": [{"role_id": "r"}],
                "members": [{"member_id": "alice", "role_id": "r"},
                    {"member_id": "bob", "role_id": "r"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": SWARMS.map(|s| (s, kernel.clone())).into_iter().collect::<BTreeMap<_, _>>(),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": SWARMS},
                "driver": driver(DRV), "other": driver(OTHER)},
            "sessions": [{"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1}],
            "intents": intents,
            "messages": [sent(1), sent(2), sent(3)],
            "deliveries": [leased(0, "driver", 1_800_000, false), leased(1, "driver", 5, true),
                leased(2, "other", 1_800_000, false)]
        });
        let h = authority_harness::<SqliteStore>(&fixture).unwrap();
        // The fixture gives the policy to the first Swarm only.
        for swarm in &SWARMS[1..] {
            let copy = format!(
                "CREATE TEMP TABLE p AS SELECT * FROM policies WHERE swarm_id = '{}';
                 UPDATE p SET swarm_id = '{swarm}'; INSERT INTO policies SELECT * FROM p;
                 DROP TABLE p",
                SWARMS[0]
            );
            file(&h).execute_batch(&copy).unwrap();
        }
        h.prepared().unwrap()
    }

    fn file(h: &Harness<SqliteStore>) -> Connection {
        let dir = h.service.store().dir().unwrap().to_owned();
        Connection::open(dir.join("ledger.sqlite3")).unwrap()
    }

    /// The driver is attached everywhere. Then one deadline passes, one Swarm is damaged, and one goes
    /// back to `native`.
    fn attached(ledger: &Prepared) -> (Harness<SqliteStore>, Caller) {
        let mut h = ledger.copy().unwrap();
        let driver = h.caller("driver").unwrap().on(ConnectionId(1));
        for swarm in SWARMS {
            let p = json!({"swarm_id": swarm, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": swarm});
            assert!(h.call(&driver, "driver.attach", &p).ok().is_some());
        }
        for (swarm, authority) in [(SWARMS[2], "garbage"), (SWARMS[3], "native")] {
            let sql = format!(
                "UPDATE swarm_authority SET authority = '{authority}' WHERE swarm_id = '{swarm}'"
            );
            assert_eq!(h.service.store_mut().change_silently(&sql), Ok(1));
        }
        h.clock.advance(10);
        (h, driver)
    }

    /// The answer or its error, and the messages whose state was told.
    type Said = (Result<Value, String>, usize);

    fn asked(h: &mut Harness<SqliteStore>, driver: &Caller) -> Said {
        let delivery = |id| json!({"delivery_id": id, "lease_epoch": 1, "evidence": "handed_off"});
        let done = |n| json!({"intent_id": intent(n), "lease_epoch": 1, "evidence": "done"});
        // The entries that are ignored stand before those that count.
        let p = json!({"sessions": [{"session": {"session_id": BOB, "epoch": 1}, "state": "running"}],
            "deliveries": DELIVERIES.iter().rev().map(delivery).collect::<Vec<_>>(),
            "intents": (0..4).rev().map(done).collect::<Vec<_>>()});
        let params = parse_params(Method::DriverReconcile, p.as_object().unwrap().clone()).unwrap();
        let r = h.service.handle(driver, Method::DriverReconcile, params);
        let told = |e: &&Event| matches!(e, Event::MessageState { .. });
        let told = r.events.iter().filter(told).count();
        (
            r.result.map(Value::Object).map_err(|e| format!("{e:?}")),
            told,
        )
    }

    /// The states of all deliveries and intents, and what the kernel holds of `bob`.
    fn stored(h: &mut Harness<SqliteStore>) -> (Vec<String>, Value) {
        let read = |sql: &str| -> Vec<String> {
            let db = file(h);
            let mut rows = db.prepare(sql).unwrap();
            let rows = rows.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        };
        let mut all = read("SELECT state FROM deliveries ORDER BY delivery_id");
        all.extend(read("SELECT state FROM intents ORDER BY intent_id"));
        let operator = h.caller("operator").unwrap();
        let params = json!({"swarm_id": SWARMS[0]});
        let params =
            parse_params(Method::SwarmStatus, params.as_object().unwrap().clone()).unwrap();
        let status = h.service.handle(&operator, Method::SwarmStatus, params);
        let status = Value::Object(status.result.unwrap());
        let members = status["members"].as_array().unwrap();
        let bob = members.iter().find(|m| m["member_id"] == "bob").unwrap();
        (all, bob["occupancy"].clone())
    }

    #[test]
    fn a_call_with_ignored_entries_that_stops_at_any_step_leaves_all_or_nothing() {
        let ledger = ledger();
        let (mut h, driver) = attached(&ledger);
        let nothing = stored(&mut h);
        let steps = h.service.store_mut().count_steps().unwrap();
        let whole = asked(&mut h, &driver);
        let steps = steps.load(Relaxed);
        let all = stored(&mut h);
        assert_eq!(nothing.0, ["uncertain"; 7]);
        let states = [
            "handed_off",
            "expired",
            "uncertain",
            "done",
            "done",
            "uncertain",
            "uncertain",
        ];
        assert_eq!(all.0, states);
        assert_eq!(all.1, "running");
        // Both deliveries that changed are told, and the answer names the one with evidence.
        assert_eq!(whole.1, 2);
        let resolved = whole.0.as_ref().unwrap()["resolved"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            resolved.iter().any(|r| r["delivery_id"] == DELIVERIES[0]),
            "{resolved:?}"
        );

        let next = AtomicU64::new(1);
        let found = Mutex::new(BTreeMap::<&str, Vec<u64>>::new());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    loop {
                        let at = next.fetch_add(1, Relaxed);
                        if at > steps {
                            return;
                        }
                        let (mut h, driver) = attached(&ledger);
                        let left = h.service.store_mut().stop_at_step().unwrap();
                        left.store(at, Relaxed);
                        let said = asked(&mut h, &driver);
                        left.store(0, Relaxed);
                        let now = stored(&mut h);
                        let which = match &said.0 {
                            Ok(_) => {
                                assert_eq!(said.0, whole.0, "step {at}");
                                assert_eq!(now, all, "step {at}");
                                assert!(said.1 <= whole.1, "step {at}");
                                "answered"
                            }
                            // The commit had done its work already (SPEC §7.1).
                            Err(_) if now.0 == all.0 => "stopped in the commit",
                            Err(_) => {
                                assert_eq!(now, nothing, "step {at}: {said:?}");
                                assert_eq!(said.1, 0, "step {at}");
                                let again = asked(&mut h, &driver);
                                assert_eq!(again, whole, "asked again after step {at}");
                                assert_eq!(stored(&mut h), all, "asked again after step {at}");
                                "failed"
                            }
                        };
                        found.lock().unwrap().entry(which).or_default().push(at);
                    }
                });
            }
        });
        let found = found.into_inner().unwrap();
        let count = |which: &str| found.get(which).map_or(0, Vec::len);
        println!(
            "{steps} steps: {:?}",
            found.iter().map(|(k, v)| (k, v.len())).collect::<Vec<_>>()
        );
        assert!(count("failed") > 1_000 && count("answered") > 10);
        assert!(
            count("stopped in the commit") <= 1,
            "{:?}",
            found.get("stopped in the commit")
        );
    }
}
