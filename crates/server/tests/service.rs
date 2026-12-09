//! Service behaviour beyond the conformance vectors: failure atomicity at every store
//! failpoint (P1-6 AC6), loss of a response after commit, timers, restart and
//! connection rules. Uses the testkit harness over the in-memory store.

/// The same tests on each store backend.
macro_rules! service_tests {
    ($store:ty) => {
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_server::Event;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_server::service::AFTER_COMMIT;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NoTokens, SWARM};
    use swarm_kernel_testkit::store::points;

    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}, {"role_id": "worker"}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"},
                {"member_id": "carol", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30}})
    }

    fn msg(seq: u64, from: &str, to: &str) -> Value {
        json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "from_member_id": from, "to_member_id": to, "thread_id": "t", "summary": "s",
            "body": "b", "admitted_at_utc_ms": NOW})
    }

    fn dlv(id: &str, seq: u64, state: &str, epoch: u64, unknown: bool) -> Value {
        json!({"delivery_id": id, "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "state": state, "outcome_unknown": unknown, "lease_epoch": epoch,
            "lease_open": epoch > 0 && state != "queued",
            "lease_holder": if epoch > 0 { json!("driver") } else { Value::Null },
            "expires_at_utc_ms": NOW + 1_800_000})
    }

    const D1: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const D2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const D3: &str = "dlv_2123456789ABCDEFGHJKMNPQRS";

    /// alice, bob and carol bound through `driver`; D1 alice→bob and D2 carol→bob queued.
    fn fixture(idempotent: bool) -> Value {
        let caps = if idempotent {
            json!(["ack", "idempotent_deliver"])
        } else {
            json!(["ack"])
        };
        json!({
            "policy": policy(), "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "capabilities": caps}},
            "sessions": [
                {"member_id": "alice", "session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV},
                {"member_id": "bob", "session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV},
                {"member_id": "carol", "session_id": "sess_2123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV}],
            "messages": [msg(1, "alice", "bob"), msg(2, "carol", "bob"), msg(3, "alice", "carol")],
            "deliveries": [dlv(D1, 1, "queued", 0, false), dlv(D2, 2, "queued", 0, false),
                dlv(D3, 3, "handed_off", 1, false)],
            "clock": {"now_utc_ms": NOW, "monotonic_ms": 0}
        })
    }

    fn harness() -> Harness<S> {
        Harness::<S>::from_fixture(&fixture(false)).unwrap()
    }

    fn send(
        h: &mut Harness<S>,
        from: &str,
        to: &str,
        key: &str,
    ) -> swarm_kernel_testkit::harness::Response {
        let params = json!({"swarm_id": SWARM, "from": h.session_of(from).unwrap(), "to": to,
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
        let d = h.caller("driver").unwrap();
        h.call(&d, "message.send", &params)
    }

    fn commit(h: &mut Harness<S>, revision: u64, op: &str) -> swarm_kernel_testkit::harness::Response {
        let params = json!({"swarm_id": SWARM, "expected_revision": revision,
            "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy(), "operation_id": op});
        let o = h.caller("operator").unwrap();
        h.call(&o, "policy.commit", &params)
    }

    fn id(s: &str) -> DeliveryId {
        s.parse().unwrap()
    }

    /// Arms `point`, runs `op`, and checks the call failed with `internal` and changed
    /// nothing; then disarms and checks the same call succeeds.
    fn atomic(
        point: &'static str,
        op: impl Fn(&mut Harness<S>) -> swarm_kernel_testkit::harness::Response,
    ) {
        let mut h = harness();
        let before = h.service.store().snapshot_text();
        h.faults.arm(point, 1);
        let r = op(&mut h);
        assert_eq!(r.code(), Some("internal"), "{point}");
        assert_eq!(
            h.service.store().snapshot_text(),
            before,
            "{point} left partial state"
        );
        let again = op(&mut h);
        assert!(
            again.ok().is_some(),
            "{point}: retry refused with {:?}",
            again.code()
        );
    }

    #[test]
    fn every_store_failpoint_leaves_no_partial_state() {
        atomic(points::ADMIT, |h| send(h, "alice", "bob", "k1"));
        atomic(points::COMMIT_POLICY, |h| commit(h, 1, "op-1"));
        atomic(points::REGISTER_SWARM, |h| {
            let o = h.caller("operator").unwrap();
            h.call(
                &o,
                "swarm.register",
                &json!({"locator": "loc", "team_id": "t", "operation_id": "r1"}),
            )
        });
        atomic(points::BIND_SESSION, |h| {
            let d = h.caller("driver").unwrap();
            h.call(
                &d,
                "session.bind",
                &json!({"swarm_id": SWARM, "member_id": "lead",
                "binding": {"kind": "paseo", "agent_id": "a"}, "operation_id": "b1"}),
            )
        });
        // One lease call moves two deliveries in one transaction.
        atomic(points::APPLY, |h| {
            let d = h.caller("driver").unwrap();
            h.call(&d, "driver.lease", &json!({"max": 16}))
        });
        // The audit of a conflicting report on a terminal delivery.
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let report = json!({"delivery_id": D3, "lease_epoch": 1, "outcome": {"kind": "refused", "retryable": false}});
        let before = h.service.store().snapshot_text();
        h.faults.arm(points::AUDIT, 1);
        assert_eq!(
            h.call(&d, "driver.report", &report).code(),
            Some("internal")
        );
        assert_eq!(h.service.store().snapshot_text(), before);
        assert_eq!(
            h.call(&d, "driver.report", &report).code(),
            Some("conflict")
        );
        assert_eq!(h.service.store().audit_len(), 1);
    }

    #[test]
    fn a_fault_after_commit_loses_only_the_response() {
        let mut h = harness();
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(commit(&mut h, 1, "op-1").code(), Some("internal"));
        // The change is durable, and the retry returns the original result.
        let retry = commit(&mut h, 1, "op-1");
        assert_eq!(retry.ok().unwrap()["revision"], json!(2));
        assert_eq!(commit(&mut h, 1, "op-2").code(), Some("conflict"));
    }

    #[test]
    fn a_failed_send_uses_no_sequence_number() {
        let mut h = harness();
        h.faults.arm(points::ADMIT, 1);
        assert_eq!(send(&mut h, "alice", "bob", "k").code(), Some("internal"));
        let r = send(&mut h, "alice", "bob", "k");
        assert_eq!(r.ok().unwrap()["message_id"]["origin_seq"], json!(4));
    }

    #[test]
    fn deadlines_expire_queued_work_and_respect_outcome_unknown() {
        let mut fx = fixture(false);
        fx["deliveries"][1] = dlv(D2, 2, "queued", 1, true);
        let mut h = Harness::<S>::from_fixture(&fx).unwrap();
        h.clock.advance(1_800_000 - 1);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Queued);
        h.clock.advance(1);
        let events = h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Expired);
        assert_eq!(h.status(&id(D2)).unwrap().state, DeliveryState::Uncertain);
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::MessageState { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn a_wall_clock_rollback_does_not_extend_a_deadline() {
        let mut h = harness();
        h.clock
            .set_wall(swarm_kernel_core::traits::WallMs(NOW - 3_600_000));
        h.clock.advance_monotonic(1_800_000);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Expired);
    }

    /// Retention (SPEC §8, 20fa43a) on every backend: only messages terminal for the
    /// period AND admitted before the idempotency window are pruned, in bounded passes;
    /// audit events and sequence numbers survive.
    #[test]
    fn retention_is_window_gated_bounded_and_keeps_audit() {
        let day = 86_400_000;
        let mut h = Harness::<S>::from_fixture_with(&fixture(false), |c| {
            c.retention_ms = Some(day);
            c.retention_batch = 1;
        })
        .unwrap();
        let o = h.caller("operator").unwrap();
        let get = |h: &mut Harness<S>, seq: u64| {
            let m = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq});
            h.call(&o, "message.get", &json!({"message_id": m})).code()
        };
        let pruned_events = |h: &Harness<S>| {
            h.service
                .store()
                .audit_view()
                .into_iter()
                .filter(|(.., k)| k == "retention.pruned")
                .count()
        };
        let audits = h.service.store().audit_len();
        // Message 4 is admitted on day 0; every queued delivery is leased and handed
        // off, so messages 1-4 are terminal from day 0 (D3 already is).
        let first = send(&mut h, "alice", "carol", "k");
        let dl = first.ok().unwrap()["delivery_id"].clone();
        let d = h.caller("driver").unwrap();
        let leased = h.call(&d, "driver.lease", &json!({"max": 16}));
        for l in leased.ok().unwrap()["leases"].as_array().unwrap() {
            h.call(&d, "driver.report", &json!({"delivery_id": l["delivery_id"],
                "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}}))
                .ok()
                .unwrap();
        }
        // Day 3: retention (1 day) is shorter than the 7-day window. All four have
        // been terminal longer than the period but are inside the window, so nothing
        // is pruned and a duplicate retry still resolves.
        h.clock.advance(3 * day);
        h.tick().unwrap();
        for seq in 1..=4 {
            assert_eq!(get(&mut h, seq), None, "seq {seq} at day 3");
        }
        assert_eq!(send(&mut h, "alice", "carol", "k").ok().unwrap()["duplicate"], json!(true));
        // A pass that removed nothing wrote no audit event (b7513bd).
        assert_eq!(pruned_events(&h), 0);
        // Day 8: past the window. One message per pass (batch 1), oldest terminal
        // first; a full batch makes the next tick run another pass at once.
        h.clock.advance(5 * day);
        h.tick().unwrap();
        // All four became terminal at day 0; ties go by local admission order.
        assert_eq!(get(&mut h, 1), Some("not_found"));
        assert_eq!(get(&mut h, 2), None);
        assert_eq!(pruned_events(&h), 1);
        for _ in 0..3 {
            h.tick().unwrap();
        }
        for seq in 1..=4 {
            assert_eq!(get(&mut h, seq), Some("not_found"), "seq {seq} at day 8");
        }
        assert_eq!(pruned_events(&h), 4);
        // Audit events, including those about pruned messages, remain; each carries
        // the transaction's time and its swarm.
        let view = h.service.store().audit_view();
        assert!(view.len() > audits);
        let dl = dl.as_str().unwrap();
        assert!(view.iter().any(|(at, swarm, d, k)| d.as_deref() == Some(dl)
            && k == "message.admitted"
            && swarm.as_deref() == Some(SWARM)
            && *at == NOW));
        // The idempotency row went with its message; the key admits anew, and the
        // sequence number is not reused.
        let next = send(&mut h, "alice", "carol", "k");
        assert_eq!(next.ok().unwrap()["duplicate"], json!(false));
        assert_eq!(next.ok().unwrap()["message_id"]["origin_seq"], json!(5));
    }

    #[test]
    fn idempotency_keys_are_forgotten_after_the_window() {
        let mut h = harness();
        let first = send(&mut h, "alice", "carol", "k");
        let seq = first.ok().unwrap()["message_id"]["origin_seq"].clone();
        assert_eq!(
            send(&mut h, "alice", "carol", "k").ok().unwrap()["duplicate"],
            json!(true)
        );
        h.clock.advance(7 * 86_400_000 + 1);
        let later = send(&mut h, "alice", "carol", "k");
        assert_eq!(later.ok().unwrap()["duplicate"], json!(false));
        assert_ne!(later.ok().unwrap()["message_id"]["origin_seq"], seq);
    }

    #[test]
    fn lease_fairness_survives_a_restart() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        // Both heads were never leased: the lower head (alice's D1) goes first.
        let first = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(first.ok().unwrap()["leases"][0]["delivery_id"], json!(D1));
        h.call(
            &d,
            "driver.report",
            &json!({"delivery_id": D1, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}),
        );
        // A newer alice → bob message is queued behind; carol was served least recently.
        send(&mut h, "alice", "bob", "again").ok().unwrap();
        let mut h = h.restart().unwrap();
        let next = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(next.ok().unwrap()["leases"][0]["delivery_id"], json!(D2));
    }

    #[test]
    fn restart_grace_then_lapse_rule() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap();
        let mut h = h.restart().unwrap();
        h.clock.advance_monotonic(59_999);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Dispatching);
        h.clock.advance_monotonic(1);
        h.tick().unwrap();
        let s = h.status(&id(D1)).unwrap();
        assert_eq!(
            (s.state, s.outcome_unknown),
            (DeliveryState::Uncertain, true)
        );
    }

    #[test]
    fn delivery_available_is_paced_per_driver() {
        let mut h = harness();
        let available = |events: &[Event]| {
            events
                .iter()
                .filter(|e| matches!(e, Event::DeliveryAvailable { .. }))
                .count()
        };
        assert_eq!(available(&send(&mut h, "alice", "carol", "a").events), 1);
        assert_eq!(available(&send(&mut h, "bob", "carol", "b").events), 0);
        h.clock.advance_monotonic(100);
        assert_eq!(available(&h.tick().unwrap()), 1);
        assert_eq!(available(&h.tick().unwrap()), 0);
    }

    #[test]
    fn connection_keeps_forbidden_open_and_closes_on_unknown_methods() {
        let h = harness();
        let mut conn = Connection::authenticated(h.caller("driver").unwrap());
        let r = SeededRandom::new(1);
        let forbidden = br#"{"id":1,"method":"policy.get","params":{"swarm_id":"swarm_0123456789ABCDEFGHJKMNPQRS"}}"#;
        match conn.on_payload(forbidden, &r, &NoTokens) {
            Step::Respond {
                reply: Some(reply),
                close: false,
            } => {
                assert!(String::from_utf8(reply).unwrap().contains("forbidden"));
            }
            other => panic!("{other:?}"),
        }
        let invalid = br#"{"id":2,"method":"driver.lease","params":{"max":0}}"#;
        assert!(matches!(
            conn.on_payload(invalid, &r, &NoTokens),
            Step::Respond { close: false, .. }
        ));
        let unknown = br#"{"id":3,"method":"message.delete","params":{}}"#;
        assert!(matches!(
            conn.on_payload(unknown, &r, &NoTokens),
            Step::Respond {
                reply: Some(_),
                close: true
            }
        ));
        assert!(conn.is_closed());
    }

    #[test]
    fn corrupt_store_is_reported_and_nothing_is_skipped() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let params = json!({"swarm_id": SWARM, "from": h.session_of("alice").unwrap(), "to": "bob",
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k"});
        h.set_corrupt(true);
        assert_eq!(
            h.call(&d, "driver.lease", &json!({})).code(),
            Some("corrupt_store")
        );
        assert_eq!(
            h.call(&d, "message.send", &params).code(),
            Some("corrupt_store")
        );
        h.set_corrupt(false);
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Queued);
    }

    #[test]
    fn a_delivery_still_leases_after_its_sender_rebinds() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        // alice rebinds (epoch 2) after D1 was admitted.
        let bind = json!({"swarm_id": SWARM, "member_id": "alice",
            "binding": {"kind": "paseo", "agent_id": "new"}, "operation_id": "rebind"});
        assert_eq!(
            h.call(&d, "session.bind", &bind).ok().unwrap()["session"]["epoch"],
            json!(2)
        );
        let lease = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(lease.ok().unwrap()["leases"][0]["delivery_id"], json!(D1));
    }

    #[test]
    fn a_handoff_holds_the_slot_until_the_next_occupancy_report() {
        let mut fx = fixture(false);
        fx["policy"]["concurrency"]["per_provider"]["codex"] = json!(1);
        // D1 alice→bob and D2 alice→carol: different recipients, one codex slot.
        fx["messages"][1] = msg(2, "alice", "carol");
        let mut h = Harness::<S>::from_fixture(&fx).unwrap();
        let d = h.caller("driver").unwrap();
        let first = h.call(&d, "driver.lease", &json!({"max": 16}));
        assert_eq!(first.ok().unwrap()["leases"].as_array().unwrap().len(), 1);
        h.call(
            &d,
            "driver.report",
            &json!({"delivery_id": D1, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}),
        )
        .ok()
        .unwrap();
        // Bob counts as running until the driver reports otherwise.
        let held = h.call(&d, "driver.lease", &json!({"max": 16}));
        assert_eq!(held.ok().unwrap()["leases"], json!([]));
        let idle =
            json!({"sessions": [{"session": h.session_of("bob").unwrap(), "state": "idle"}]});
        h.call(&d, "driver.occupancy", &idle).ok().unwrap();
        let next = h.call(&d, "driver.lease", &json!({"max": 16}));
        assert_eq!(next.ok().unwrap()["leases"][0]["delivery_id"], json!(D2));
    }

    #[test]
    fn leases_are_listed_in_selection_order() {
        // Within one recipient lane with both senders never served, the earliest
        // admission wins; the result lists deliveries in selection order.
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let lease = h.call(&d, "driver.lease", &json!({"max": 16}));
        let ids: Vec<Value> = lease.ok().unwrap()["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["delivery_id"].clone())
            .collect();
        assert_eq!(ids, vec![json!(D1), json!(D2)]);
    }

    #[test]
    fn a_lost_lease_response_still_lapses_after_the_ttl() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(
            h.call(&d, "driver.lease", &json!({"max": 1})).code(),
            Some("internal")
        );
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Dispatching);
        h.clock.advance_monotonic(120_000);
        h.tick().unwrap();
        let s = h.status(&id(D1)).unwrap();
        assert_eq!(
            (s.state, s.outcome_unknown),
            (DeliveryState::Uncertain, true)
        );
    }

    #[test]
    fn a_failed_lapse_write_is_retried_on_the_next_tick() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap();
        h.clock.advance_monotonic(120_000);
        h.faults.arm(points::APPLY, 1);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Dispatching);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Uncertain);
    }

    #[test]
    fn a_failed_grace_write_is_retried_and_keeps_the_others() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 16}))
            .ok()
            .unwrap();
        let mut h = h.restart().unwrap();
        h.clock.advance_monotonic(60_000);
        // The first lapse write fails; the second delivery still lapses.
        h.faults.arm(points::APPLY, 1);
        h.tick().unwrap();
        let states = |h: &Harness<S>| {
            (
                h.status(&id(D1)).unwrap().state,
                h.status(&id(D2)).unwrap().state,
            )
        };
        assert_eq!(
            states(&h),
            (DeliveryState::Dispatching, DeliveryState::Uncertain)
        );
        h.tick().unwrap();
        assert_eq!(
            states(&h),
            (DeliveryState::Uncertain, DeliveryState::Uncertain)
        );
    }

    #[test]
    fn requests_beyond_the_in_flight_cap_get_busy_and_the_connection_stays_open() {
        let h = harness();
        let mut conn =
            Connection::authenticated(h.caller("operator").unwrap()).with_in_flight_limit(2, 500);
        let r = SeededRandom::new(1);
        let req = |id: u64| {
            format!(r#"{{"id":{id},"method":"policy.get","params":{{"swarm_id":"{SWARM}"}}}}"#)
        };
        for id in 1..=2 {
            assert!(matches!(
                conn.on_payload(req(id).as_bytes(), &r, &NoTokens),
                Step::Execute { .. }
            ));
        }
        match conn.on_payload(req(3).as_bytes(), &r, &NoTokens) {
            Step::Respond {
                reply: Some(reply),
                close: false,
            } => {
                let v: Value = serde_json::from_slice(&reply).unwrap();
                assert_eq!(v["error"]["code"], json!("busy"));
                assert_eq!(v["error"]["data"]["retry_after_ms"], json!(500));
            }
            other => panic!("{other:?}"),
        }
        assert!(!conn.is_closed());
        conn.complete(
            1,
            &swarm_kernel_server::Reply::error(swarm_kernel_core::KernelError::NotFound),
        )
        .unwrap();
        assert!(matches!(
            conn.on_payload(req(3).as_bytes(), &r, &NoTokens),
            Step::Execute { .. }
        ));
    }

    #[test]
    fn a_failed_reconcile_leaves_occupancy_unchanged() {
        let mut fx = fixture(false);
        fx["policy"]["concurrency"]["per_provider"]["codex"] = json!(1);
        fx["messages"][1] = msg(2, "alice", "carol");
        let mut h = Harness::<S>::from_fixture(&fx).unwrap();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap(); // D1 to bob
        // The reconcile reports alice (codex) running, but its write fails: nothing may
        // change, so alice must not take the only codex slot.
        let rec = json!({"sessions": [{"session": h.session_of("alice").unwrap(), "state": "running"}],
            "deliveries": [{"delivery_id": D1, "lease_epoch": 1, "evidence": "handed_off"}]});
        h.faults.arm(points::APPLY, 1);
        assert_eq!(
            h.call(&d, "driver.reconcile", &rec).code(),
            Some("internal")
        );
        // Once D1 is resolved, idle carol's delivery needs the free codex slot.
        h.call(&d, "driver.report", &json!({"delivery_id": D1, "lease_epoch": 1, "outcome": {"kind": "refused", "retryable": false}}))
            .ok()
            .unwrap();
        let next = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(next.ok().unwrap()["leases"][0]["delivery_id"], json!(D2));
    }

    #[test]
    fn the_capability_recorded_with_a_lease_governs_its_transitions() {
        // Leased by a driver without idempotent_deliver...
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap();
        h.clock.advance_monotonic(120_000);
        h.tick().unwrap(); // lapse: uncertain, outcome_unknown
        let resolve = json!({"swarm_id": SWARM, "delivery_id": D1, "action": "requeue",
            "accept_duplicate": true, "operation_id": "rq"});
        let op = h.caller("operator").unwrap();
        h.call(&op, "delivery.resolve", &resolve).ok().unwrap();
        h.call(&d, "driver.lease", &json!({"max": 16}))
            .ok()
            .unwrap(); // D1 epoch 2, non-idempotent
        // ...which reconnects declaring it: a retryable refusal must not clear the flag.
        let mut again = d.clone();
        again.idempotent_deliver = true;
        let refuse = json!({"delivery_id": D1, "lease_epoch": 2,
            "outcome": {"kind": "refused", "retryable": true}});
        h.call(&again, "driver.report", &refuse).ok().unwrap();
        let s = h.status(&id(D1)).unwrap();
        assert_eq!((s.state, s.outcome_unknown), (DeliveryState::Queued, true));
    }
    };
}

#[cfg(test)]
mod memory {
    type S = swarm_kernel_testkit::store::MemoryStore;
    service_tests!(S);
}

#[cfg(test)]
mod sqlite {
    type S = swarm_kernel_store::SqliteStore;
    service_tests!(S);
}
