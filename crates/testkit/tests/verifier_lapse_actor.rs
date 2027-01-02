//! SPEC §8 "Audit": a lease that lapses is booked to the caller only when its call ended the
//! attachment of that lease. One call can meet two deliveries: the one it leased itself, and
//! one whose driver was gone before. `audit_actor.rs` has the same for an older intent.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::{MemoryStore, points};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const GONE: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAVES: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

    fn sess(n: u64) -> String {
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Value {
        let on = ConnectionId(if who == "gone" { 1 } else { 2 });
        let caller = h.caller(who).unwrap().on(on);
        let r = h.call(&caller, method, p);
        let result = r.ok().cloned();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap())
    }

    /// Each of the two drivers holds one delivery.
    fn leased<S: FixtureStore>() -> Harness<S> {
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "codex"});
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack"]})
        };
        let bound = |n: u64, m: &str, d: &str| json!({"session_id": sess(n), "member_id": m, "driver_id": d, "epoch": 1});
        let f = json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("alice"), member("bob"), member("carol")],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": false, "max_generated_members": 0,
                    "max_depth": 1, "allowed_pools": ["codex"], "out_of_policy": "refuse"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "gone": driver(GONE), "leaves": driver(LEAVES)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [bound(1, "alice", GONE), bound(2, "bob", GONE), bound(3, "carol", LEAVES)],
            "messages": [], "deliveries": [], "grants": []
        });
        let mut h = authority_harness::<S>(&f).unwrap();
        for (who, to) in [("gone", "bob"), ("leaves", "carol")] {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach"});
            call(&mut h, who, "driver.attach", &p);
            let p = json!({"swarm_id": SWARM, "from": {"session_id": sess(1), "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": to});
            call(&mut h, "gone", "message.send", &p);
            let lease = call(&mut h, who, "driver.lease", &json!({"max": 1}));
            assert_eq!(lease["leases"].as_array().unwrap().len(), 1);
        }
        h
    }

    /// `(actor, the last word of the detail)` of each lapse that `f` writes.
    fn lapses<S: FixtureStore>(
        h: &mut Harness<S>,
        f: impl FnOnce(&mut Harness<S>),
    ) -> Vec<(String, String)> {
        let mark = h.service.store().audit_mark();
        f(h);
        let rows = h.service.store().audit_after(mark);
        let mut found: Vec<_> = rows
            .into_iter()
            .filter(|(kind, ..)| kind == "delivery.lapsed")
            .map(|(_, actor, detail)| (actor, detail.rsplit(' ').next().unwrap().to_owned()))
            .collect();
        found.sort();
        found
    }

    fn own_and_older<S: FixtureStore>() {
        let mut h = leased::<S>();
        // The lapse at the closed connection cannot be written, so the lease stays open.
        h.faults.arm(points::APPLY, 1);
        let none = lapses(&mut h, |h| {
            h.service.connection_closed(ConnectionId(1));
        });
        assert_eq!(none, []);
        let both = lapses(&mut h, |h| {
            let p = json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "detach"});
            call(h, "leaves", "driver.detach", &p);
        });
        let want = [(LEAVES, "revoked"), ("kernel", "gone")];
        assert_eq!(both, want.map(|(a, why)| (a.to_owned(), why.to_owned())));
    }

    #[test]
    fn a_call_is_the_actor_of_its_own_lease_only_sqlite() {
        own_and_older::<SqliteStore>();
    }

    #[test]
    fn a_call_is_the_actor_of_its_own_lease_only_memory() {
        own_and_older::<MemoryStore>();
    }
}
