//! H1-5 group A, tests of the verifier (SPEC §15.9): nothing that settles, lapses, strands
//! or resolves a delivery touches a consumed one; a late report is held to its holder and
//! its epoch whatever the delivery was before; and the exposure mark and its lease are one
//! write. On both stores and without Paseo. The acknowledgement is written to the store
//! directly, as `consumed.rs` does.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState, DriverTraits, transition};
    use swarm_kernel_core::traits::{AuditEvent, DeliveryRecord, TransitionWrite};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER_DRV: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const HOUR: u64 = 3_600_000;

    /// How bob's delivery came to be where the acknowledgement finds it.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Before {
        Queued,
        /// Refused with `retryable`: `queued` again, its lease closed.
        QueuedAgain,
        Dispatching,
        HandedOff,
        Uncertain,
        Stranded,
    }

    const ALL: [Before; 6] = [
        Before::Queued,
        Before::QueuedAgain,
        Before::Dispatching,
        Before::HandedOff,
        Before::Uncertain,
        Before::Stranded,
    ];

    /// Requests that an operator has to confirm.
    fn gated() -> Vec<(&'static str, Value)> {
        let resolve = |action: &str| {
            let mut p = json!({"swarm_id": SWARM, "delivery_id": DLV, "action": action,
                "operation_id": format!("op-{action}")});
            if action == "requeue" {
                p["accept_duplicate"] = json!(true);
            }
            p
        };
        let mut narrowed = policy();
        narrowed["roles"][0]["grants"] = json!([]);
        vec![
            ("delivery.resolve", resolve("abandon")),
            ("delivery.resolve", resolve("requeue")),
            (
                "policy.commit",
                json!({"swarm_id": SWARM, "expected_revision": 1, "policy": narrowed,
                    "digest": format!("sha256:{}", "a".repeat(64)), "operation_id": "op-commit",
 "plan": []}),
            ),
        ]
    }

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "alice",
            "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [{"member_id": "alice", "role_id": "w", "pool": "codex"},
                {"member_id": "bob", "role_id": "w", "pool": "codex"}],
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
    }

    fn harness<S: FixtureStore>(before: Before) -> Harness<S> {
        let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability"]})
        };
        let mut d = json!({"message_id": id, "delivery_id": DLV, "state": "queued",
            "expires_at_utc_ms": NOW + HOUR});
        if before == Before::Stranded {
            d = json!({"message_id": id, "delivery_id": DLV, "state": "uncertain",
                "stranded": true, "lease_epoch": 1, "lease_open": true,
                "lease_holder": "driver", "driver_epoch": 1, "expires_at_utc_ms": NOW + HOUR});
        }
        let grants: Vec<Value> = gated()
            .into_iter()
            .map(|(method, p)| {
                json!({"operator": "operator", "kind": "operation", "method": method,
                    "swarm_id": SWARM, "operation_id": p["operation_id"],
                    "request": {"method": method, "params": p}})
            })
            .collect();
        let f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": driver(DRV), "stranger": driver(OTHER_DRV)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1}],
            "messages": [{"message_id": id, "from_member_id": "alice", "to_member_id": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW}],
            "deliveries": [d],
            "grants": grants
        });
        let mut h = authority_harness::<S>(&f).unwrap();
        for who in ["driver", "stranger"] {
            attach(&mut h, who, 1);
        }
        let outcome = match before {
            Before::Queued | Before::Stranded => return h,
            Before::Dispatching => None,
            Before::QueuedAgain => {
                Some(json!({"kind": "refused", "retryable": true, "reason": "r"}))
            }
            Before::HandedOff => Some(json!({"kind": "handed_off"})),
            Before::Uncertain => Some(json!({"kind": "uncertain", "reason": "r"})),
        };
        assert_eq!(leases(&mut h), 1);
        if let Some(outcome) = outcome {
            ok(&report(&mut h, "driver", 1, &outcome));
        }
        h
    }

    fn attach<S: FixtureStore>(h: &mut Harness<S>, who: &str, generation: u64) {
        let p = json!({"swarm_id": SWARM, "worker_generation": generation,
            "binding_kinds": ["paseo"], "operation_id": format!("attach-{generation}")});
        ok(&call(h, who, "driver.attach", &p));
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let labels = ["driver", "stranger", "operator"];
        let n = (1..).zip(labels).find(|(_, l)| *l == who).unwrap().0;
        let c = h.caller(who).unwrap().on(ConnectionId(n));
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    fn report<S: FixtureStore>(
        h: &mut Harness<S>,
        who: &str,
        epoch: u64,
        outcome: &Value,
    ) -> Response {
        let p = json!({"delivery_id": DLV, "lease_epoch": epoch, "outcome": outcome});
        call(h, who, "driver.report", &p)
    }

    fn reason(r: &Response) -> String {
        let v: Value = serde_json::from_slice(&r.raw).unwrap();
        v["error"]["data"]["reason"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    fn leases<S: FixtureStore>(h: &mut Harness<S>) -> usize {
        let r = ok(&call(h, "driver", "driver.lease", &json!({"max": 8})));
        r["leases"].as_array().unwrap().len()
    }

    fn stored<S: FixtureStore>(h: &Harness<S>) -> DeliveryRecord {
        let d = h.service.store().delivery(&DLV.parse().unwrap());
        d.unwrap().unwrap()
    }

    fn ack<S: FixtureStore>(h: &mut Harness<S>) {
        let d = stored(h);
        let next = transition(
            d.status,
            DeliveryEvent::Acknowledge,
            DriverTraits::default(),
        );
        let write = TransitionWrite {
            delivery_id: d.delivery_id,
            expected: d.status,
            expected_lease: d.lease_epoch,
            next: next.unwrap().next,
            close_lease: false,
            lease: None,
            deadline: None,
            domain: None,
            audit: AuditEvent {
                kind: "message.consumed",
                detail: String::new(),
            },
            also_audit: None,
            at: h.service.observe_wall(),
        };
        h.service.store_mut().apply(&[write], &[], None).unwrap();
        assert_eq!(stored(h).status.state, DeliveryState::Consumed);
    }

    type Event<S> = (&'static str, fn(Harness<S>) -> Harness<S>);

    /// Everything that settles, lapses, strands or resolves an open delivery.
    fn events<S: FixtureStore>() -> Vec<Event<S>> {
        fn resolve<S: FixtureStore>(mut h: Harness<S>, n: usize) -> Harness<S> {
            let (method, p) = gated().remove(n);
            let consumed = stored(&h).status.state == DeliveryState::Consumed;
            h.approve("operator", method, &p).unwrap();
            let r = call(&mut h, "operator", method, &p);
            if consumed {
                // SPEC §15.9: "`delivery.resolve` on `consumed` gets `conflict`."
                assert_eq!(r.code(), Some("conflict"), "{:?}", r.result);
            }
            h
        }
        vec![
            ("deadline", |mut h| {
                h.clock.advance(2 * HOUR);
                h.tick().unwrap();
                h
            }),
            ("connection", |mut h| {
                h.service.connection_closed(ConnectionId(1));
                h.tick().unwrap();
                h
            }),
            ("restart", |h| {
                let mut h = h.restart().unwrap();
                h.tick().unwrap();
                // The driver comes back and knows nothing of the delivery.
                attach(&mut h, "driver", 2);
                h.clock.advance(HOUR / 2);
                h.tick().unwrap();
                h
            }),
            ("session.end", |mut h| {
                let p = json!({"swarm_id": SWARM, "reason": "lost", "operation_id": "op-end",
                    "session": {"session_id": BOB, "epoch": 1}});
                ok(&call(&mut h, "driver", "session.end", &p));
                h
            }),
            ("driver.detach", |mut h| {
                let p = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "op-d"});
                ok(&call(&mut h, "driver", "driver.detach", &p));
                h
            }),
            ("driver.availability", |mut h| {
                let p = json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1},
                    "report_id": "r", "state": "unavailable", "reason": "usage_limit",
                    "retry_after_ms": 60_000});
                ok(&call(&mut h, "driver", "driver.availability", &p));
                h.clock.advance(2 * HOUR);
                h.tick().unwrap();
                h
            }),
            ("driver.reconcile", |mut h| {
                for evidence in ["unknown", "not_attempted", "refused", "handed_off"] {
                    let p = json!({"sessions": [{"state": "idle",
                            "session": {"session_id": BOB, "epoch": 1}}],
                        "deliveries": [{"delivery_id": DLV, "lease_epoch": 1,
                            "evidence": evidence}]});
                    ok(&call(&mut h, "driver", "driver.reconcile", &p));
                }
                h
            }),
            ("policy.commit", |mut h| {
                let (method, p) = gated().remove(2);
                ok(&call(&mut h, "operator", method, &p));
                assert_eq!(leases(&mut h), 0);
                h
            }),
            ("resolve abandon", |h| resolve(h, 0)),
            ("resolve requeue", |h| resolve(h, 1)),
        ]
    }

    /// Without the acknowledgement each event changes the delivery in at least one of its
    /// states; with it, in none.
    fn untouched<S: FixtureStore>() {
        for (name, event) in events::<S>() {
            let mut control = 0_usize;
            for before in ALL {
                let h = harness::<S>(before);
                let was = stored(&h);
                control = control.saturating_add(usize::from(stored(&event(h)) != was));
                let mut h = harness::<S>(before);
                ack(&mut h);
                let was = stored(&h);
                let mut h = event(h);
                assert_eq!(stored(&h), was, "{name} {before:?}");
                h.clock.advance(HOUR);
                h.tick().unwrap();
                assert_eq!(leases(&mut h), 0, "{name} {before:?}");
                assert_eq!(stored(&h), was, "{name} {before:?}");
            }
            assert!(control > 0, "{name} changes nothing");
        }
    }

    /// The attachment that got the lease is gone: the driver attached again after a restart.
    fn reattached<S: FixtureStore>(h: Harness<S>) -> Harness<S> {
        let mut h = h.restart().unwrap();
        attach(&mut h, "driver", 2);
        attach(&mut h, "stranger", 2);
        h
    }

    /// Lead #421, ruling 1, for every state the acknowledgement can meet, also when the
    /// report comes after the deadline. After a new attachment the gate of §14.12 answers
    /// first, as it does for a delivery that was only handed off.
    fn reports<S: FixtureStore>() {
        let refused = json!({"kind": "refused", "retryable": false, "reason": "r"});
        let retry = json!({"kind": "refused", "retryable": true, "reason": "r"});
        let uncertain = json!({"kind": "uncertain", "reason": "r"});
        let handed = json!({"kind": "handed_off"});
        let mut h = reattached(harness::<S>(Before::HandedOff));
        let gate = report(&mut h, "driver", 1, &handed);
        assert_eq!(reason(&gate), "epoch_advanced", "{:?}", gate.result);
        for later in ["at once", "after the deadline", "after a restart"] {
            for before in ALL {
                let mut h = harness::<S>(before);
                ack(&mut h);
                if later == "after the deadline" {
                    h.clock.advance(2 * HOUR);
                } else if later == "after a restart" {
                    h = reattached(h);
                }
                let was = stored(&h);
                let current = was.lease_epoch;
                // Never leased: nobody may know it.
                let leased = before != Before::Queued;
                assert_eq!(current, u64::from(leased));
                for (outcome, answer) in [
                    (&handed, "consumed"),
                    (&refused, "conflict"),
                    (&retry, "conflict"),
                    (&uncertain, "conflict"),
                ] {
                    for (who, epoch, want) in [
                        ("stranger", 1, "not_found"),
                        ("stranger", 2, "not_found"),
                        ("driver", 1, if leased { answer } else { "not_found" }),
                        (
                            "driver",
                            2,
                            if leased { "stale_lease" } else { "not_found" },
                        ),
                    ] {
                        let r = report(&mut h, who, epoch, outcome);
                        let got = r.ok().map_or_else(
                            || r.code().unwrap().to_owned(),
                            |m| m["state"].as_str().unwrap().to_owned(),
                        );
                        let want = if later == "after a restart" && want != "not_found" {
                            assert_eq!(reason(&r), "epoch_advanced");
                            gate.code().unwrap()
                        } else {
                            want
                        };
                        let what = format!("{before:?} {later} {who} {epoch} {outcome}");
                        assert_eq!(got, want, "{what}");
                        assert_eq!(stored(&h), was, "{what}");
                    }
                }
            }
        }
    }

    /// The mark stays when the lease is taken back, over a restart too.
    fn mark<S: FixtureStore>() {
        let mut h = harness::<S>(Before::QueuedAgain);
        for _ in 0..2 {
            let d = stored(&h);
            assert_eq!(d.status.state, DeliveryState::Queued);
            assert!(d.in_history && !d.exposed && !d.lease_open);
            h = h.restart().unwrap();
        }
    }

    #[test]
    fn a_lease_that_does_not_commit_leaves_no_mark() {
        torn::<MemoryStore>(&[points::APPLY]);
        torn::<SqliteStore>(&[
            points::APPLY,
            points::APPLY_AFTER_CAS,
            points::APPLY_AFTER_AUDIT,
            points::APPLY_COMMIT,
        ]);
    }

    fn torn<S: FixtureStore>(at: &[&'static str]) {
        for point in at {
            let mut h = harness::<S>(Before::Queued);
            let was = stored(&h);
            assert!(!was.in_history);
            h.faults.arm(point, 1);
            let r = call(&mut h, "driver", "driver.lease", &json!({"max": 8}));
            h.faults.disarm(point);
            assert!(r.code().is_some(), "{point}");
            let mut h = h.restart().unwrap();
            assert_eq!(stored(&h), was, "{point}");
            attach(&mut h, "driver", 2);
            assert_eq!(leases(&mut h), 1, "{point}");
            let d = stored(&h);
            assert!(d.in_history && !d.exposed, "{point}");
            assert!(d.lease_open && d.lease_epoch == 1, "{point}");
        }
    }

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
        nothing_touches_a_consumed_delivery => untouched;
        a_late_report_is_held_to_holder_and_epoch => reports;
        the_mark_outlives_its_lease => mark;
    }
}
