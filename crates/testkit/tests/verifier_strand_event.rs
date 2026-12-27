//! SPEC §15.9: a delivery that strands says so with `message.state`, also one that
//! `driver.lease` meets and that nobody stranded before. The lease of another delivery in the
//! same call goes out beside it. Without Paseo.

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
    const LOST: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const SOUND: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// `alice` wrote to `bob` and to `carol`. The one to `bob` may have run, and its record does
    /// not say where. No kernel writes that; the test prepares it.
    fn harness<S: FixtureStore>() -> Harness<S> {
        let names = ["alice", "bob", "carol"];
        let members: Vec<Value> = names
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "w", "pool": "codex"}))
            .collect();
        let sessions: Vec<Value> = names
            .iter()
            .zip(1..)
            .map(|(m, n)| {
                json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                    "member_id": m, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": m}})
            })
            .collect();
        let message = |n: u64, to: &str| {
            json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n},
                "from_member_id": "alice", "to_member_id": to, "thread_id": "t",
                "summary": "s", "body": "b", "admitted_at_utc_ms": NOW})
        };
        let (one, two) = (message(1, "bob"), message(2, "carol"));
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "members": members,
                "roles": [{"role_id": "w", "grants": [
                    {"capability": "team.message", "scope": "*"}]}],
                "concurrency": {"pools": {"codex": 8}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": sessions,
            "deliveries": [
                {"message_id": one["message_id"], "delivery_id": LOST, "state": "queued",
                    "lease_epoch": 1, "lease_open": false, "outcome_unknown": true,
                    "domain": null, "expires_at_utc_ms": NOW + 3_600_000},
                {"message_id": two["message_id"], "delivery_id": SOUND, "state": "queued",
                    "lease_epoch": 0, "expires_at_utc_ms": NOW + 3_600_000}],
            "messages": [one, two]
        }))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        assert!(h.call(&c, "driver.attach", &p).ok().is_some());
        h
    }

    /// The `message.state` events as a client reads them.
    fn said(events: &[Event]) -> Vec<Value> {
        events
            .iter()
            .filter(|e| matches!(e, Event::MessageState { .. }))
            .map(|e| {
                let frame: Value = serde_json::from_slice(&e.frame().unwrap()).unwrap();
                let d = &frame["params"];
                json!([d["delivery_id"], d["state"], d["stranded"]])
            })
            .collect()
    }

    fn says_so<S: FixtureStore>() {
        let mut h = harness::<S>();
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        let r = h.call(&c, "driver.lease", &json!({"max": 5}));
        let leases = r.ok().unwrap()["leases"].as_array().unwrap();
        let leased: Vec<&str> = leases
            .iter()
            .map(|l| l["delivery_id"].as_str().unwrap())
            .collect();
        assert_eq!(leased, [SOUND]);
        let states = said(&r.events);
        let want = [
            json!([LOST, "uncertain", true]),
            json!([SOUND, "dispatching", null]),
        ];
        assert_eq!(states, want, "{:?}", r.events);
        // It is said once: the next lease finds nothing new.
        let r = h.call(&c, "driver.lease", &json!({"max": 5}));
        assert_eq!(r.ok().unwrap()["leases"], json!([]));
        assert_eq!(said(&r.events), Vec::<Value>::new());
    }

    #[test]
    fn a_strand_that_a_lease_meets_is_an_event_too() {
        says_so::<MemoryStore>();
        says_so::<SqliteStore>();
    }
}
