//! EVENTS-AUDIT (Lead #312, #318): once a write of a request has committed, the
//! request keeps its result. Building the `message.state` events of that write reads
//! the store again; when such a read fails, only that event is missing (the change
//! is in the ledger, and readers see it on their next `message.get`,
//! `message.list` or `swarm.status`), and the operator's log notes it. Before,
//! the failed read turned the reply into an error although the write stood, and
//! a timer pass returned an error and dropped the events it had built.
//!
//! Each test fails every store read from the commit point of the method's write
//! on (`arm_after(commit, INTEGRITY)`), on SQLite, without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{DeliveryId, DriverId};
    use swarm_kernel_core::traits::OutboxStore;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::{Event, Reply};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{Failpoints, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const D2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// A `kernel` Swarm: `driver_a` owns lead's and alice's sessions, `driver_b`
    /// bob's. D2 (alice → bob) is queued.
    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"},
                    {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                    {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                    {"member_id": "bob", "role_id": "worker", "pool": "codex"}],
                "concurrency": {"pools": {"claude": 1, "codex": 4}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "messages": [{"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
                "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": "alice", "to_member_id": "bob", "admitted_at_utc_ms": NOW}],
            "deliveries": [{"delivery_id": D2,
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
                "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
                "expires_at_utc_ms": NOW + 1_800_000}],
            "grants": []
        })
    }

    fn harness() -> H {
        authority_harness::<SqliteStore>(&fixture()).expect("harness")
    }

    fn d2() -> DeliveryId {
        D2.parse().expect("delivery id")
    }

    fn caller(h: &H, who: &str) -> Caller {
        h.caller(who).expect("caller").on(ConnectionId(1))
    }

    fn call(h: &mut H, who: &str, method: &str, params: &Value) -> Response {
        let c = caller(h, who);
        h.call(&c, method, params)
    }

    /// Executes `params` as `who` the way the transport does and returns the reply
    /// with its notes.
    fn wire(h: &mut H, who: &str, method: &str, params: &Value) -> Reply {
        use swarm_kernel_server::conn::{Connection, Step};
        use swarm_kernel_testkit::harness::NoTokens;
        let c = caller(h, who);
        let payload = json!({"id": 1, "method": method, "params": params}).to_string();
        let mut conn = Connection::authenticated(c.clone());
        let Step::Execute { id, method, params } =
            conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
        else {
            panic!("{method} was not executed");
        };
        let digest = conn.request_digest(id);
        h.service.handle_request(&c, method, params, digest)
    }

    /// Every store read fails from the commit point `commit` on.
    fn reads_fail_after(h: &H, commit: &'static str) {
        h.faults.arm_after(commit, points::INTEGRITY);
    }

    fn reads_work(h: &H) {
        h.faults.disarm(points::INTEGRITY);
    }

    /// The reply kept its result, and the log says which event was not sent.
    fn kept(reply: &Reply, id: &str) {
        assert!(reply.result.is_ok(), "{reply:?}");
        assert!(
            reply
                .notes
                .iter()
                .any(|n| n.contains(id) && n.contains("not sent")),
            "{reply:?}"
        );
    }

    fn state(h: &H) -> DeliveryState {
        h.service
            .store()
            .delivery(&d2())
            .unwrap()
            .unwrap()
            .status
            .state
    }

    fn attach(h: &mut H, who: &str) {
        let a = call(
            h,
            who,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("op-attach-{who}")}),
        );
        assert!(a.ok().is_some(), "{a:?}");
    }

    fn leased(h: &mut H) {
        attach(h, "driver_b");
        let l = call(h, "driver_b", "driver.lease", &json!({"max": 8}));
        assert_eq!(
            l.ok().unwrap()["leases"][0]["delivery_id"],
            json!(D2),
            "{l:?}"
        );
    }

    /// `driver.lease`: the lease committed, so the driver gets it.
    #[test]
    fn a_lease_keeps_its_result_when_its_event_cannot_be_built() {
        let mut h = harness();
        attach(&mut h, "driver_b");
        reads_fail_after(&h, points::APPLY_COMMIT);
        let r = wire(&mut h, "driver_b", "driver.lease", &json!({"max": 8}));
        reads_work(&h);
        kept(&r, D2);
        let leases = &r.result.as_ref().unwrap()["leases"];
        assert_eq!(leases[0]["delivery_id"], json!(D2), "{r:?}");
        assert_eq!(state(&h), DeliveryState::Dispatching);
    }

    /// `driver.report`: the `handed_off` committed; the occupancy hold and the
    /// event that read the store afterwards are noted, the reply stands.
    #[test]
    fn a_report_keeps_its_result_when_its_event_cannot_be_built() {
        let mut h = harness();
        leased(&mut h);
        reads_fail_after(&h, points::APPLY_COMMIT);
        let r = wire(
            &mut h,
            "driver_b",
            "driver.report",
            &json!({"delivery_id": D2, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}),
        );
        reads_work(&h);
        kept(&r, D2);
        assert_eq!(state(&h), DeliveryState::HandedOff);
    }

    /// K-FAILED-READ: the session of the lease cannot be read after the handoff. Its slot counts
    /// as taken all the same, until the driver says how it is.
    #[test]
    fn a_failed_read_after_a_handoff_does_not_free_the_slot() {
        let occupancy = |h: &mut H| {
            let s = call(h, "operator", "swarm.status", &json!({"swarm_id": SWARM}));
            let members = s.ok().unwrap()["members"].as_array().unwrap().clone();
            let bob = members.iter().find(|m| m["member_id"] == "bob").unwrap();
            bob["occupancy"].clone()
        };
        for fails in [false, true] {
            let mut h = harness();
            leased(&mut h);
            let before = occupancy(&mut h);
            if fails {
                reads_fail_after(&h, points::APPLY_COMMIT);
            }
            let p = json!({"delivery_id": D2, "lease_epoch": 1, "outcome": {"kind": "handed_off"}});
            let r = wire(&mut h, "driver_b", "driver.report", &p);
            reads_work(&h);
            assert!(r.result.is_ok(), "{r:?}");
            assert_ne!(before, "running");
            assert_eq!(occupancy(&mut h), "running", "{fails}");
            let said = |r: &Reply| r.notes.iter().any(|n| n.contains("counts as taken"));
            assert_eq!(said(&r), fails, "{r:?}");
            let idle = json!({"sessions": [
                {"session": {"session_id": BOB, "epoch": 1}, "state": "idle"}]});
            let r = call(&mut h, "driver_b", "driver.occupancy", &idle);
            assert!(r.ok().is_some(), "{r:?}");
            assert_eq!(occupancy(&mut h), "idle", "{fails}");
        }
    }

    /// `driver.reconcile` with delivery evidence.
    #[test]
    fn a_reconcile_keeps_its_result_when_its_event_cannot_be_built() {
        let mut h = harness();
        leased(&mut h);
        reads_fail_after(&h, points::APPLY_COMMIT);
        let r = wire(
            &mut h,
            "driver_b",
            "driver.reconcile",
            &json!({"sessions": [], "deliveries": [{"delivery_id": D2,
                "lease_epoch": 1, "evidence": "handed_off"}]}),
        );
        reads_work(&h);
        kept(&r, D2);
        assert_eq!(state(&h), DeliveryState::HandedOff);
    }

    /// `delivery.resolve`: the operator's requeue committed (and its grant was
    /// consumed before it).
    #[test]
    fn a_resolve_keeps_its_result_when_its_event_cannot_be_built() {
        let requeue = json!({"swarm_id": SWARM, "delivery_id": D2, "operation_id": "op-rq",
            "action": "requeue", "accept_duplicate": true});
        let mut f = fixture();
        f["deliveries"][0]["state"] = json!("uncertain");
        f["deliveries"][0]["lease_epoch"] = json!(1);
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "delivery.resolve", "swarm_id": SWARM, "operation_id": "op-rq",
            "request": {"method": "delivery.resolve", "params": requeue}}]);
        let mut h = authority_harness::<SqliteStore>(&f).expect("harness");
        reads_fail_after(&h, points::APPLY_COMMIT);
        let r = wire(&mut h, "operator", "delivery.resolve", &requeue);
        reads_work(&h);
        kept(&r, D2);
        assert_eq!(state(&h), DeliveryState::Queued);
    }

    /// `message.send`: the admission committed; the sender gets its ids.
    #[test]
    fn a_send_keeps_its_result_when_its_event_cannot_be_built() {
        let mut h = harness();
        attach(&mut h, "driver_a");
        reads_fail_after(&h, points::ADMIT_COMMIT);
        let r = wire(
            &mut h,
            "driver_a",
            "message.send",
            &json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "k1"}),
        );
        reads_work(&h);
        let id = r.result.as_ref().map_or(String::new(), |m| {
            m["delivery_id"].as_str().unwrap_or_default().to_owned()
        });
        assert!(id.starts_with("dlv_"), "{r:?}");
        kept(&r, &id);
        let admitted = h
            .service
            .store()
            .delivery(&id.parse().expect("delivery id"))
            .unwrap()
            .expect("the admitted delivery");
        assert_eq!(admitted.status.state, DeliveryState::Queued);
    }

    /// `member.terminate` (Stop All by the operator): the lifecycle write
    /// committed, terminated the generated member `kid` and ended D2, which is
    /// queued for it.
    #[test]
    fn a_termination_keeps_its_result_when_its_event_cannot_be_built() {
        const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
        let mut f = fixture();
        f["sessions"].as_array_mut().expect("sessions").push(
            json!({"session_id": KID, "member_id": "kid", "driver_id": DRV_B,
                "epoch": 1}),
        );
        f["lineage"] = json!([{"member_id": "kid", "parent_member_id": "lead",
            "pool": "codex", "depth": 1, "state": "active", "activated_epoch": 1,
            "grants": [{"capability": "team.message", "scope": "*"}]}]);
        f["messages"][0]["to_member_id"] = json!("kid");
        let mut h = authority_harness::<SqliteStore>(&f).expect("harness");
        assert_eq!(state(&h), DeliveryState::Queued);
        reads_fail_after(&h, points::LIFECYCLE_COMMIT);
        let r = wire(
            &mut h,
            "operator",
            "member.terminate",
            &json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"}),
        );
        reads_work(&h);
        kept(&r, D2);
        assert_ne!(state(&h), DeliveryState::Queued);
    }

    /// `driver.detach` lapses the attachment's leases after the detach committed.
    /// The lapse committed too: the log says its event was not sent, and no
    /// longer that the revocation failed and is left to the timer.
    #[test]
    fn a_detach_notes_a_committed_lapse_whose_event_cannot_be_built() {
        let mut h = harness();
        leased(&mut h);
        reads_fail_after(&h, points::APPLY_COMMIT);
        let r = wire(
            &mut h,
            "driver_b",
            "driver.detach",
            &json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "op-det"}),
        );
        reads_work(&h);
        kept(&r, D2);
        assert!(
            !r.notes.iter().any(|n| n.contains("retried by the timer")),
            "{r:?}"
        );
        assert_ne!(state(&h), DeliveryState::Dispatching);
    }

    /// A timer pass that lapses an expired lease goes on when the lapse's event
    /// cannot be built; before, it returned an error after the lapse committed and
    /// dropped every event it had built.
    #[test]
    fn a_tick_keeps_going_when_the_event_of_a_lapse_cannot_be_built() {
        let mut h = harness();
        leased(&mut h);
        let ttl = h.service.config().lease_ttl_ms;
        h.clock.advance_monotonic(ttl + 1);
        h.clock.advance(ttl + 1);
        // Only the first read after the lapse committed fails: the one that
        // builds its event. Every later phase of the pass reads normally.
        let faults = h.faults.clone();
        h.faults.hook(points::APPLY_COMMIT, move || {
            faults.arm(points::INTEGRITY, 1)
        });
        let t = h.tick();
        assert!(t.is_ok(), "{t:?}");
        assert_ne!(state(&h), DeliveryState::Dispatching);
    }

    /// How many wake-ups of bob's driver are in `events`.
    fn wakes(events: &[Event]) -> usize {
        let bobs: DriverId = DRV_B.parse().expect("driver");
        events
            .iter()
            .filter(|e| matches!(e, Event::DeliveryAvailable { driver, .. } if *driver == bobs))
            .count()
    }

    /// The `inbox.available` events for bob.
    fn hints(events: &[Event]) -> usize {
        events
            .iter()
            .filter(
                |e| matches!(e, Event::InboxAvailable { member, .. } if member.as_str() == "bob"),
            )
            .count()
    }

    fn next_interval(h: &H) {
        h.clock
            .advance(h.service.config().available_interval_ms.saturating_add(1));
    }

    /// The wake-ups of the next three intervals.
    fn later_wakes(h: &mut H) -> usize {
        (0..3)
            .map(|_| {
                next_interval(h);
                wakes(&h.tick().expect("tick"))
            })
            .sum()
    }

    /// The `n`th check of `point` from now on fails, and no other.
    fn fail_nth(faults: &Arc<Failpoints>, point: &'static str, n: u64) {
        let f = faults.clone();
        faults.hook(point, move || match n.checked_sub(1) {
            None => f.arm(point, 1),
            Some(left) => fail_nth(&f, point, left),
        });
    }

    /// `f` after bob's driver reported him unavailable, with every wake-up of that
    /// time sent.
    fn back_from_an_outage(mut f: Value) -> H {
        f["principals"]["driver_b"]["capabilities"] = json!(["ack", "availability", "lifecycle"]);
        let mut h = authority_harness::<SqliteStore>(&f).expect("harness");
        attach(&mut h, "driver_b");
        let out = call(
            &mut h,
            "driver_b",
            "driver.availability",
            &json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1},
                "state": "unavailable", "reason": "usage_limit", "report_id": "r1"}),
        );
        assert!(out.ok().is_some(), "{out:?}");
        next_interval(&h);
        let _ = h.tick().expect("tick");
        h
    }

    fn bob_is_back() -> Value {
        json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1},
            "state": "available", "report_id": "r2"})
    }

    /// A request after which bob has a delivery he can get: its caller, method,
    /// params, commit point and the store it starts from.
    type Waking = (&'static str, &'static str, Value, &'static str, H);

    /// Requests that wake bob's driver by the three ways: an admission, a delivery
    /// that is `queued` again, and a member that can work again.
    fn waking() -> Vec<Waking> {
        let mut send = harness();
        attach(&mut send, "driver_a");
        // The fixture's own delivery to bob is out of the way.
        next_interval(&send);
        let _ = send.tick().expect("tick");

        let requeue = json!({"swarm_id": SWARM, "delivery_id": D2, "operation_id": "op-rq",
            "action": "requeue", "accept_duplicate": true});
        let mut f = fixture();
        f["deliveries"][0]["state"] = json!("uncertain");
        f["deliveries"][0]["lease_epoch"] = json!(1);
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "delivery.resolve", "swarm_id": SWARM, "operation_id": "op-rq",
            "request": {"method": "delivery.resolve", "params": requeue}}]);
        let resolve = authority_harness::<SqliteStore>(&f).expect("harness");

        let able = back_from_an_outage(fixture());
        vec![
            (
                "driver_a",
                "message.send",
                json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                    "to": "bob", "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": "k1"}),
                points::ADMIT_COMMIT,
                send,
            ),
            (
                "operator",
                "delivery.resolve",
                requeue,
                points::APPLY_COMMIT,
                resolve,
            ),
            (
                "driver_b",
                "driver.availability",
                bob_is_back(),
                points::AVAILABILITY_COMMIT,
                able,
            ),
        ]
    }

    /// Lead #336, #342: whichever single read fails after the commit, the driver is
    /// woken exactly once: by the request, or by a tick when that read lost the
    /// wake-up. A read that fails after the mark costs no second one.
    #[test]
    fn one_failed_read_after_the_commit_gives_one_wake_up() {
        for case in 0..waking().len() {
            let mut n = 0;
            loop {
                let (who, method, params, commit, mut h) = waking().swap_remove(case);
                let faults = h.faults.clone();
                let before = Arc::new(AtomicU64::new(0));
                let at_commit = before.clone();
                h.faults.hook(commit, move || {
                    at_commit.store(faults.hits(points::READ), Ordering::SeqCst);
                    fail_nth(&faults, points::READ, n);
                });
                let r = wire(&mut h, who, method, &params);
                assert!(r.result.is_ok(), "{method} read {n}: {r:?}");
                // Unused hooks and faults never reach the ticks.
                let reached = h.faults.hits(points::READ) - before.load(Ordering::SeqCst);
                h.faults.hook(points::READ, || {});
                h.faults.disarm(points::READ);
                let (mut total, mut hinted) = (wakes(&r.events), hints(&r.events));
                for _ in 0..3 {
                    next_interval(&h);
                    let events = h.tick().expect("tick");
                    total += wakes(&events);
                    hinted += hints(&events);
                }
                assert_eq!(total, 1, "{method} read {n}");
                // bob's inbox has something new only when a delivery became `queued`.
                let new = usize::from(method != "driver.availability");
                assert_eq!(hinted, new, "{method} read {n}: inbox.available");
                // Every read of the reply had its turn.
                if reached <= n {
                    assert!(n > 1, "{method} reads after its commit");
                    break;
                }
                n += 1;
            }
        }
    }

    /// A member that can work again and has no delivery waiting wakes nobody, also
    /// when the tick has to look again.
    #[test]
    fn no_wake_up_without_a_waiting_delivery() {
        for fails in [false, true] {
            let mut f = fixture();
            f["deliveries"][0]["state"] = json!("expired");
            let mut h = back_from_an_outage(f);
            if fails {
                h.faults
                    .arm_after(points::AVAILABILITY_COMMIT, points::READ);
            }
            let r = wire(&mut h, "driver_b", "driver.availability", &bob_is_back());
            h.faults.disarm(points::READ);
            assert!(r.result.is_ok(), "{r:?}");
            assert_eq!(wakes(&r.events).saturating_add(later_wakes(&mut h)), 0);
        }
    }

    /// While every read fails, a wake-up is neither sent nor forgotten; the first
    /// tick that reads again sends it, once.
    #[test]
    fn a_missed_wake_up_waits_until_the_store_reads_again() {
        for (who, method, params, commit, mut h) in waking() {
            h.faults.arm_after(commit, points::READ);
            let r = wire(&mut h, who, method, &params);
            assert!(r.result.is_ok(), "{method}: {r:?}");
            assert_eq!(wakes(&r.events), 0, "{method}");
            for _ in 0..2 {
                next_interval(&h);
                assert!(!h.tick().is_ok_and(|e| wakes(&e) > 0), "{method}");
            }
            h.faults.disarm(points::READ);
            assert_eq!(later_wakes(&mut h), 1, "{method}");
        }
    }

    /// A damaged row fails on every tick: its wake-up is dropped and noted, and the
    /// driver finds the delivery by polling (Lead #354).
    #[test]
    fn a_wake_up_that_meets_a_damaged_row_is_dropped_and_noted() {
        for (who, method, params, commit, mut h) in waking() {
            reads_fail_after(&h, commit);
            let r = wire(&mut h, who, method, &params);
            reads_work(&h);
            assert!(r.result.is_ok(), "{method}: {r:?}");
            assert!(
                r.notes
                    .iter()
                    .any(|n| n.contains("no delivery.available for")),
                "{method}: {r:?}"
            );
            assert_eq!(wakes(&r.events) + later_wakes(&mut h), 0, "{method}");
        }
    }
}
