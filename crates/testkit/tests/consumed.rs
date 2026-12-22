//! The state `consumed` and the exposure mark (SPEC §15.9), on both stores and without
//! Paseo. `message.ack` is not there yet: the transition it will commit is written to
//! the store directly.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState, DriverTraits, transition};
    use swarm_kernel_core::traits::{AuditEvent, DeliveryRecord, TransitionWrite, WallMs};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER_DRV: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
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
        every_open_state_can_be_acknowledged => terminal;
        the_next_message_of_the_pair_is_leased => fifo;
        an_acknowledged_message_leaves_its_place_in_the_queue => limits;
        only_a_matching_late_report_is_answered => reports;
        history_follows_the_mark => history;
        a_probe_ends_at_the_next_idle => probe;
        a_switch_does_not_freeze_it => switch;
    }

    fn dlv(n: u64) -> String {
        format!("dlv_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// Message `n` from alice to bob in `state`, after a lease when its state needs one.
    fn delivery(n: u64, state: &str) -> (Value, Value) {
        let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n});
        let leased = u64::from(state != "queued");
        let mut d = json!({"message_id": id, "delivery_id": dlv(n), "state": state,
            "lease_epoch": leased, "lease_open": leased == 1,
            "expires_at_utc_ms": NOW + HOUR});
        if leased == 1 {
            d["lease_holder_driver_id"] = json!(DRV);
        }
        let m = json!({"message_id": id, "from_member_id": "alice", "to_member_id": "bob",
            "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW});
        (m, d)
    }

    fn fixture(states: &[&str]) -> Value {
        let (messages, deliveries): (Vec<Value>, Vec<Value>) =
            (1..).zip(states).map(|(n, s)| delivery(n, s)).unzip();
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability"]})
        };
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "alice", "role_id": "w", "provider": "codex"},
                    {"member_id": "bob", "role_id": "w", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": driver(DRV), "stranger": driver(OTHER_DRV)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1}],
            "messages": messages,
            "deliveries": deliveries,
            "grants": []
        })
    }

    fn harness<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).unwrap();
        attach(&mut h, "driver");
        h
    }

    fn attach<S: FixtureStore>(h: &mut Harness<S>, who: &str) {
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(h, who, "driver.attach", &p));
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let labels = ["driver", "stranger", "operator"];
        let n = (1..).zip(labels).find(|(_, l)| *l == who).unwrap().0;
        let c = h.caller(who).unwrap().on(ConnectionId(n));
        h.call_at(&c, "0.4".parse().unwrap(), method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    fn stored<S: FixtureStore>(h: &Harness<S>, n: u64) -> Option<DeliveryRecord> {
        h.service
            .store()
            .delivery(&dlv(n).parse().unwrap())
            .unwrap()
    }

    /// The write of an acknowledgement.
    fn ack<S: FixtureStore>(h: &mut Harness<S>, n: u64) {
        let d = stored(h, n).unwrap();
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
    }

    fn lease<S: FixtureStore>(h: &mut Harness<S>) -> Vec<String> {
        ok(&call(h, "driver", "driver.lease", &json!({"max": 8})))["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["delivery_id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// No deadline and no lapse changes it, nothing counts it as open, and retention
    /// starts with the acknowledgement, also after a handoff.
    fn terminal<S: FixtureStore>() {
        for state in ["queued", "dispatching", "handed_off", "uncertain"] {
            let mut h = harness::<S>(&fixture(&[state]));
            h.clock.advance(HOUR / 2);
            let before = stored(&h, 1).unwrap();
            assert_eq!(before.exposed, state != "queued", "{state}");
            ack(&mut h, 1);
            let d = stored(&h, 1).unwrap();
            assert_eq!(d.status.state, DeliveryState::Consumed, "{state}");
            assert!(d.exposed && !d.lease_open, "{state}");
            assert_eq!(d.lease_epoch, before.lease_epoch);
            h.clock.advance(10 * HOUR);
            assert_eq!(h.tick().unwrap(), [], "{state}");
            assert_eq!(stored(&h, 1), Some(d), "{state}");
            assert_eq!(lease(&mut h), [""; 0]);
            let status = ok(&call(
                &mut h,
                "operator",
                "swarm.status",
                &json!({"swarm_id": SWARM}),
            ));
            let bob = status["members"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["member_id"] == "bob")
                .unwrap()
                .to_string();
            for open in ["queued", "dispatching", "uncertain"] {
                assert!(!bob.contains(&format!("\"{open}\":1")), "{state} {bob}");
            }
            let at = NOW + HOUR / 2;
            let mut prune = |terminal_before: u64| {
                let far = WallMs(NOW + 100 * HOUR);
                let s = h.service.store_mut();
                s.prune(WallMs(terminal_before), far, 10, far)
                    .unwrap()
                    .messages
            };
            assert_eq!((prune(at), prune(at + 1)), (0, 1), "{state}");
        }
    }

    /// The head of a pair, `queued` or `dispatching`, and one behind it.
    fn fifo<S: FixtureStore>() {
        for (head, acked, next) in [("queued", 1, 2), ("dispatching", 1, 2), ("queued", 2, 1)] {
            let mut h = harness::<S>(&fixture(&[head, "queued", "queued"]));
            ack(&mut h, acked);
            assert_eq!(lease(&mut h), [dlv(next)], "{head} {acked}");
        }
    }

    fn limits<S: FixtureStore>() {
        let mut f = fixture(&["queued"]);
        f["config"] = json!({"per_recipient": 1});
        let mut h = harness::<S>(&f);
        let send = json!({"swarm_id": SWARM, "to": "bob", "thread_id": "t",
            "from": {"session_id": ALICE, "epoch": 1}, "summary": "s", "body": "b",
            "idempotency_key": "k"});
        let r = call(&mut h, "driver", "message.send", &send);
        assert_eq!(r.code(), Some("busy"));
        ack(&mut h, 1);
        ok(&call(&mut h, "driver", "message.send", &send));
    }

    /// Rulings #420 A1 and #421: ownership, then the epoch, then the state; the closed
    /// lease does not matter.
    fn reports<S: FixtureStore>() {
        let mut h = harness::<S>(&fixture(&["queued"]));
        attach(&mut h, "stranger");
        for epoch in [1, 2] {
            assert_eq!(lease(&mut h), [dlv(1)]);
            if epoch == 1 {
                let p = json!({"delivery_id": dlv(1), "lease_epoch": 1,
                    "outcome": {"kind": "refused", "retryable": true, "reason": "r"}});
                ok(&call(&mut h, "driver", "driver.report", &p));
            }
        }
        ack(&mut h, 1);
        let d = stored(&h, 1);
        let refused = json!({"kind": "refused", "retryable": false, "reason": "r"});
        for (who, epoch, outcome, answer) in [
            ("stranger", 2, json!({"kind": "handed_off"}), "not_found"),
            ("driver", 1, json!({"kind": "handed_off"}), "stale_lease"),
            ("driver", 1, refused.clone(), "stale_lease"),
            ("driver", 2, json!({"kind": "handed_off"}), "consumed"),
            ("driver", 2, refused, "conflict"),
            (
                "driver",
                2,
                json!({"kind": "uncertain", "reason": "r"}),
                "conflict",
            ),
        ] {
            let p = json!({"delivery_id": dlv(1), "lease_epoch": epoch, "outcome": outcome});
            let audits = |h: &Harness<S>| {
                let all = h.service.store().audit_view();
                all.iter()
                    .filter(|a| a.3 == "driver.report.conflict")
                    .count()
            };
            let before = audits(&h);
            let r = call(&mut h, who, "driver.report", &p);
            let got = r.ok().map_or_else(
                || r.code().unwrap().to_owned(),
                |m| m["state"].as_str().unwrap().to_owned(),
            );
            assert_eq!(got, answer, "{p}");
            let written = usize::from(answer == "conflict");
            assert_eq!(audits(&h), before.saturating_add(written), "{p}");
            assert_eq!(stored(&h, 1), d, "{p}");
        }
        // Evidence for it is ignored, and the rest of the call goes on.
        for evidence in ["handed_off", "refused", "not_attempted", "unknown"] {
            let p = json!({"sessions": [], "deliveries": [{"delivery_id": dlv(1),
                "lease_epoch": 2, "evidence": evidence}]});
            let r = ok(&call(&mut h, "driver", "driver.reconcile", &p));
            assert_eq!(r["resolved"], json!([]), "{evidence}");
            assert_eq!(stored(&h, 1), d, "{evidence}");
        }
    }

    /// A session sees what was exposed, whether by a lease or by the mark alone.
    fn history<S: FixtureStore>() {
        for exposed in [false, true] {
            let mut f = fixture(&["queued"]);
            f["deliveries"][0]["exposed"] = json!(exposed);
            let mut h = harness::<S>(&f);
            let p = json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1}});
            let issued = ok(&call(&mut h, "driver", "session.credential.issue", &p));
            let credential = issued["credential_id"].as_str().unwrap().parse().unwrap();
            let mut bob = Caller::session(credential, SWARM.parse().unwrap()).on(ConnectionId(9));
            bob.credential_epoch = Some(1);
            let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
            let mut ask = |method: &str, p: Value| {
                let r = h.call_at(&bob, "0.4".parse().unwrap(), method, &p);
                r.ok()
                    .cloned()
                    .map(Value::Object)
                    .ok_or_else(|| r.code().unwrap())
            };
            let got = ask("message.get", json!({"message_id": id}));
            assert_eq!(got.is_ok(), exposed, "{got:?}");
            if !exposed {
                assert_eq!(got, Err("not_found"));
            }
            let listed = ask("message.list", json!({"swarm_id": SWARM})).unwrap();
            let n = listed["messages"].as_array().unwrap().len();
            assert_eq!(n, usize::from(exposed), "{listed}");
        }
    }

    /// It is no refusal: the probe waits for the session to be idle, as after a handoff.
    fn probe<S: FixtureStore>() {
        let mut f = fixture(&["queued", "queued"]);
        f["availability"] = json!({"bob": {"state": "probing"}});
        let mut h = harness::<S>(&f);
        assert_eq!(lease(&mut h), [dlv(1)]);
        ack(&mut h, 1);
        assert_eq!(lease(&mut h), [""; 0]);
        let idle = json!({"sessions": [{"state": "idle",
            "session": {"session_id": BOB, "epoch": 1}}]});
        ok(&call(&mut h, "driver", "driver.occupancy", &idle));
        assert_eq!(lease(&mut h), [dlv(2)]);
    }

    /// Nothing about an acknowledged delivery is left for a hand-back to settle.
    fn switch<S: FixtureStore>() {
        let p = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 1, "drain_timeout_ms": 600_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let mut f = fixture(&["queued", "queued"]);
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "swarm.mode.begin", "swarm_id": SWARM, "operation_id": "begin",
            "request": {"method": "swarm.mode.begin", "params": p}}]);
        let mut h = harness::<S>(&f);
        ack(&mut h, 1);
        let begun = ok(&call(&mut h, "operator", "swarm.mode.begin", &p));
        let p = json!({"swarm_id": SWARM, "transition_id": begun["transition_id"]});
        let manifest = ok(&call(&mut h, "operator", "swarm.mode.manifest", &p)).to_string();
        assert!(manifest.contains(&dlv(2)), "{manifest}");
        assert!(!manifest.contains(&dlv(1)), "{manifest}");
    }
}
