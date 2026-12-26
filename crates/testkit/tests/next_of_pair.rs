//! Who hears that the next message of a pair can go when the one before it ends without a
//! lease (SPEC §7.1 "Events"). On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn dlv(n: u64) -> String {
        format!("dlv_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// Alice's messages to bob. The first does not fit a frame any more, so no lease takes it,
    /// and it ends in a second.
    fn world<S: FixtureStore>(messages: u64, unknown: bool) -> Harness<S> {
        let id = |n: u64| json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n});
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "codex"});
        let session = |m: &str, n: u64| {
            json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                "member_id": m, "driver_id": DRV, "epoch": 1})
        };
        let rows = |f: &dyn Fn(u64) -> Value| (1..=messages).map(f).collect::<Vec<_>>();
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW}, "config": {"max_frame": 16_384},
            "policy": {"format": 2,
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("alice"), member("bob")],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM],
                    "operator": OP, "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [session("alice", 0), session("bob", 1)],
            "messages": rows(&|n| json!({"message_id": id(n), "from_member_id": "alice",
                "to_member_id": "bob", "thread_id": "t", "summary": "s",
                "body": "x".repeat(if n == 1 { 17_000 } else { 1 }), "admitted_at_utc_ms": NOW})),
            "deliveries": rows(&|n| json!({"message_id": id(n), "delivery_id": dlv(n),
                "state": "queued", "outcome_unknown": unknown && n == 1, "lease_epoch": u64::from(unknown && n == 1), "lease_holder": "driver",
                "lease_open": false, "expires_at_utc_ms": if n == 1 { NOW + 1_000 } else { NOW + 60_000 }})),
        }))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        assert!(h.call(&c, "driver.attach", &p).ok().is_some());
        h
    }

    fn lease<S: FixtureStore>(h: &mut Harness<S>) -> Vec<Value> {
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        let r = h.call(&c, "driver.lease", &json!({"max": 8}));
        let leases = r.ok().unwrap()["leases"].as_array().unwrap().clone();
        leases.iter().map(|l| l["delivery_id"].clone()).collect()
    }

    fn told(events: &[Event]) -> usize {
        let hint = |e: &&Event| matches!(e, Event::DeliveryAvailable { .. });
        events.iter().filter(hint).count()
    }

    fn after_the_deadline<S: FixtureStore>() {
        for (messages, unknown) in [(2, false), (2, true), (1, false), (1, true)] {
            let mut h = world::<S>(messages, unknown);
            assert_eq!(lease(&mut h), [json!(null); 0], "{messages} {unknown}");
            h.clock.advance(500);
            assert_eq!(told(&h.tick().unwrap()), 0);
            h.clock.advance(500);
            // The first one ends in this pass, and with it goes the only reason to wait.
            let waits = messages == 2;
            assert_eq!(
                told(&h.tick().unwrap()),
                usize::from(waits),
                "{messages} {unknown}"
            );
            let next = if waits { vec![json!(dlv(2))] } else { vec![] };
            assert_eq!(lease(&mut h), next, "{messages} {unknown}");
            // Once is enough.
            h.clock.advance(500);
            assert_eq!(told(&h.tick().unwrap()), 0);
        }
    }

    #[test]
    fn sqlite() {
        after_the_deadline::<SqliteStore>();
    }

    #[test]
    fn memory() {
        after_the_deadline::<MemoryStore>();
    }
}
