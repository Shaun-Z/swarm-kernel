//! Independent checks of `delivery.resolve` with `cancel` (SPEC §7.1, §9, §12.4): who may
//! cancel, how it is recorded, and who hears that the next message of the pair can go.
//! On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::authority::AuthMethod;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::{ControlStore, OperationKey};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const HOUR: u64 = 3_600_000;

    macro_rules! both {
        ($($name:ident => $run:ident;)*) => {$(
            mod $name {
                #[test]
                fn sqlite() {
                    super::$run::<super::SqliteStore>();
                }

                #[test]
                fn memory() {
                    super::$run::<super::MemoryStore>();
                }
            }
        )*};
    }

    both! {
        nobody_but_an_operator_of_the_swarm_cancels => who;
        the_operation_says_that_the_token_was_enough => operation;
        the_audit_event_says_that_the_token_was_enough => audited;
        the_driver_hears_that_the_next_message_can_go => next;
        the_mark_stands_only_where_the_state_does_not_say_it => mark;
        the_result_says_whether_the_kernel_gave_the_message_out => result;
    }

    fn seq(n: u64) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n})
    }

    fn dlv(n: u64) -> String {
        format!("dlv_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn op(n: u64) -> String {
        format!("op_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn drv(n: u64) -> String {
        format!("drv_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// Alice wrote these texts to bob, and nobody has leased one.
    fn fixture(bodies: &[&str]) -> Value {
        let rows = || (1..).zip(bodies);
        let messages: Vec<Value> = rows()
            .map(|(n, body)| {
                json!({"message_id": seq(n), "from_member_id": "alice",
                    "to_member_id": "bob", "thread_id": "t", "summary": "s", "body": body,
                    "admitted_at_utc_ms": NOW})
            })
            .collect();
        let deliveries: Vec<Value> = rows()
            .map(|(n, _)| {
                json!({"message_id": seq(n), "delivery_id": dlv(n), "state": "queued",
                    "lease_epoch": 0, "lease_open": false, "expires_at_utc_ms": NOW + HOUR})
            })
            .collect();
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "codex"});
        let session = |m: &str, n: u64| {
            json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                "member_id": m, "driver_id": drv(0), "epoch": 1})
        };
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("alice"), member("bob")],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": op(0), "scopes": [SWARM]},
                "stranger": {"kind": "operator", "id": op(1), "scopes": [OTHER]},
                "driver": {"kind": "driver", "id": drv(0), "scopes": [SWARM],
                    "operator": op(0), "capabilities": ["ack", "lifecycle"]},
                "second": {"kind": "driver", "id": drv(1), "scopes": [SWARM],
                    "operator": op(0), "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "authority": {
                SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1},
                OTHER: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [session("alice", 0), session("bob", 1)],
            "messages": messages, "deliveries": deliveries, "grants": []
        })
    }

    fn harness<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let connection = u64::from(who == "driver");
        let c = h.caller(who).unwrap().on(ConnectionId(connection));
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    fn cancel(n: u64) -> Value {
        json!({"swarm_id": SWARM, "delivery_id": dlv(n), "action": "cancel",
            "operation_id": format!("cancel-{n}")})
    }

    fn state<S: FixtureStore>(h: &Harness<S>, n: u64) -> DeliveryState {
        h.status(&dlv(n).parse().unwrap()).unwrap().state
    }

    fn who<S: FixtureStore>() {
        let mut h = harness::<S>(&fixture(&["one"]));
        for (caller, code) in [
            ("driver", "forbidden"),
            ("second", "forbidden"),
            ("stranger", "not_found"),
        ] {
            let r = call(&mut h, caller, "delivery.resolve", &cancel(1));
            assert_eq!((r.code(), r.events.len()), (Some(code), 0), "{caller}");
        }
        for (member, n) in [("alice", 0), ("bob", 1)] {
            let p = json!({"swarm_id": SWARM, "session":
                {"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"), "epoch": 1}});
            let issued = ok(&call(&mut h, "driver", "session.credential.issue", &p));
            let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
            let mut c = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
            c.credential_epoch = Some(1);
            let r = h.call(&c, "delivery.resolve", &cancel(1));
            assert_eq!(r.code(), Some("forbidden"), "the session of {member}");
        }
        // An operator of another Swarm names its own, and the delivery of this one.
        let mut foreign = cancel(1);
        foreign["swarm_id"] = json!(OTHER);
        let r = call(&mut h, "stranger", "delivery.resolve", &foreign);
        assert_eq!((r.code(), r.events.len()), (Some("not_found"), 0));
        assert_eq!(state(&h, 1), DeliveryState::Queued);
        // What they tried has used up nothing.
        let r = call(&mut h, "operator", "delivery.resolve", &cancel(1));
        assert_eq!(ok(&r), json!({"state": "expired"}));
    }

    fn operation<S: FixtureStore>() {
        let mut h = harness::<S>(&fixture(&["one"]));
        ok(&call(&mut h, "operator", "delivery.resolve", &cancel(1)));
        let key = OperationKey {
            principal: h.caller("operator").unwrap().principal,
            method: "delivery.resolve",
            operation_id: "cancel-1".parse().unwrap(),
        };
        let stored = ControlStore::operation(h.service.store(), &key).unwrap();
        let auth = stored.unwrap().auth.unwrap();
        assert_eq!(auth.method, AuthMethod::Token);
        assert!(auth.grant.is_none());
    }

    /// §12.4 "Recording": in the audit event too.
    fn audited<S: FixtureStore>() {
        let mut h = harness::<S>(&fixture(&["one"]));
        ok(&call(&mut h, "operator", "delivery.resolve", &cancel(1)));
        let all = h.service.store().audit_details();
        let of: Vec<&(String, String)> =
            all.iter().filter(|a| a.0 == "delivery.resolved").collect();
        assert_eq!(of.len(), 1, "{all:?}");
        assert!(
            of.iter()
                .all(|a| a.1.contains(&op(0)) && a.1.contains("auth_method token")),
            "{of:?}"
        );
    }

    /// A message that no lease can take any more, because `max_frame` was lowered, holds up
    /// the pair. When an operator ends it, the Swarm gains leasable work (§7.1, §9).
    fn next<S: FixtureStore>() {
        let big = "x".repeat(17_000);
        for (second, hints) in [("small", 1), (big.as_str(), 0)] {
            let mut f = fixture(&[big.as_str(), second]);
            f["config"] = json!({"max_frame": 16_384});
            let mut h = harness::<S>(&f);
            let lease = |h: &mut Harness<S>| -> Vec<Value> {
                let r = ok(&call(h, "driver", "driver.lease", &json!({"max": 8})));
                let leases = r["leases"].as_array().unwrap();
                leases.iter().map(|l| l["delivery_id"].clone()).collect()
            };
            assert_eq!(lease(&mut h), [json!(null); 0]);
            h.clock.advance(1_000);
            h.tick().unwrap();
            h.clock.advance(1_000);
            let r = call(&mut h, "operator", "delivery.resolve", &cancel(1));
            ok(&r);
            let mut heard = r.events;
            h.clock.advance(1_000);
            heard.extend(h.tick().unwrap());
            let available = |e: &&Event| matches!(e, Event::DeliveryAvailable { .. });
            // A hint too many costs one empty lease; none leaves the message to a poll.
            if hints == 1 {
                assert!(heard.iter().any(|e| available(&e)), "{heard:?}");
                assert_eq!(lease(&mut h), [json!(dlv(2))]);
            } else {
                assert_eq!(lease(&mut h), [json!(null); 0]);
            }
        }
    }

    /// §15.9: `exposed` stands beside `queued`, `expired` and `failed`, and nowhere else.
    fn mark<S: FixtureStore>() {
        for (state, shown) in [
            ("queued", true),
            ("expired", true),
            ("failed", true),
            ("dispatching", false),
            ("handed_off", false),
            ("uncertain", false),
            ("consumed", false),
        ] {
            let mut f = fixture(&["one"]);
            let d = &mut f["deliveries"][0];
            d["state"] = json!(state);
            d["exposed"] = json!(true);
            d["lease_epoch"] = json!(1);
            d["lease_holder"] = json!("driver");
            d["lease_open"] = json!(state == "dispatching");
            d["outcome_unknown"] = json!(state == "uncertain");
            let mut h = harness::<S>(&f);
            let p = json!({"message_id": seq(1)});
            let r = ok(&call(&mut h, "operator", "message.get", &p));
            let d = &r["message"]["delivery"];
            assert_eq!(d["exposed"] == true, shown, "{state}: {d}");
            if state != "dispatching" {
                assert_eq!(d["state"], json!(state));
            }
        }
    }

    /// §15.9: the result has the mark `exposed` of the message, whether a driver had it or not.
    /// That it is in the history of its recipient alone does not count.
    fn result<S: FixtureStore>() {
        for (leased, in_history, exposed) in [
            (0, false, false),
            (0, true, false),
            (1, true, false),
            (0, true, true),
            (1, true, true),
        ] {
            let mut f = fixture(&["one"]);
            let d = &mut f["deliveries"][0];
            d["lease_epoch"] = json!(leased);
            if leased == 1 {
                d["lease_holder"] = json!("driver");
            }
            d["in_history"] = json!(in_history);
            d["exposed"] = json!(exposed);
            let mut h = harness::<S>(&f);
            let r = ok(&call(&mut h, "operator", "delivery.resolve", &cancel(1)));
            let at = format!("{leased} {in_history} {exposed}: {r}");
            assert_eq!(r["state"], "expired", "{at}");
            assert_eq!(r["exposed"] == true, exposed, "{at}");
            let stored = h.record(&dlv(1).parse().unwrap()).unwrap();
            assert_eq!(
                (stored.in_history, stored.exposed),
                (in_history, exposed),
                "{at}"
            );
        }
    }
}
