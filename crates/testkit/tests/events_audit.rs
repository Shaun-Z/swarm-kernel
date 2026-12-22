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
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_core::traits::OutboxStore;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Reply;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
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
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"},
                    {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
                "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}},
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
        h.caller(who)
            .expect("caller")
            .on(ConnectionId(1))
            .at(Version::V0_3)
    }

    fn call(h: &mut H, who: &str, method: &str, params: &Value) -> Response {
        let c = caller(h, who);
        h.call_at(&c, Version::V0_3, method, params)
    }

    /// Executes `params` as `who` the way the transport does and returns the reply
    /// with its notes.
    fn wire(h: &mut H, who: &str, method: &str, params: &Value) -> Reply {
        use swarm_kernel_server::conn::{Connection, Step};
        use swarm_kernel_testkit::harness::NoTokens;
        let c = caller(h, who);
        let payload = json!({"id": 1, "method": method, "params": params}).to_string();
        let mut conn = Connection::authenticated_at(c.clone(), Version::V0_3);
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
            "provider": "codex", "depth": 1, "state": "active", "activated_epoch": 1,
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

    /// Lead #336: the read that failed after the commit would also have woken the
    /// recipient's driver. The tick does it once the store reads again, once only;
    /// while reads still fail, the wake-up is kept.
    #[test]
    fn a_tick_wakes_the_driver_of_a_delivery_whose_event_could_not_be_built() {
        use swarm_kernel_server::event::Event;
        let bobs: swarm_kernel_core::ids::DriverId = DRV_B.parse().expect("driver");
        let woken = |events: &[Event]| {
            events
                .iter()
                .any(|e| matches!(e, Event::DeliveryAvailable { driver, .. } if *driver == bobs))
        };
        let mut h = harness();
        attach(&mut h, "driver_a");
        // The fixture's own delivery to bob is out of the way.
        h.clock
            .advance(h.service.config().available_interval_ms + 1);
        let _ = h.tick().expect("tick");
        reads_fail_after(&h, points::ADMIT_COMMIT);
        let r = wire(
            &mut h,
            "driver_a",
            "message.send",
            &json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "k1"}),
        );
        assert!(r.result.is_ok(), "{r:?}");
        assert!(!woken(&r.events), "{r:?}");
        // The store still fails: nothing is sent and nothing is forgotten.
        let failing = h.tick();
        assert!(!failing.is_ok_and(|e| woken(&e)));
        reads_work(&h);
        assert!(woken(&h.tick().expect("tick")), "the missed wake-up");
        h.clock
            .advance(h.service.config().available_interval_ms + 1);
        assert!(!woken(&h.tick().expect("tick")), "once only");
    }
}
