//! SPEC §15.9: a lease that ends after the session of its recipient strands the delivery. A
//! member with the same ID in another Swarm is somebody else, so its session changes nothing.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{NoFaults, PrincipalRef};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const SECOND: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const ELSEWHERE: &str = "sess_2123456789ABCDEFGHJKMNPQRS";

    fn call(h: &mut H, method: &str, p: &Value) {
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        assert!(r.ok().is_some(), "{method}: {r:?}");
    }

    fn db(h: &H) -> Connection {
        Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap()
    }

    /// `bob` has a message under way. With `both`, a `bob` runs in the second Swarm as well.
    fn world(both: bool) -> H {
        let driver = |id: &str, swarm: &str| {
            json!({"kind": "driver", "id": id, "scopes": [swarm], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let session = |id: &str, swarm: &str, member: &str, driver: &str| {
            json!({"session_id": id, "swarm_id": swarm, "member_id": member,
                "driver_id": driver, "epoch": 1})
        };
        let mut sessions = vec![
            session(LEAD, SWARM, "lead", DRV),
            session(BOB, SWARM, "bob", DRV),
        ];
        if both {
            sessions.push(session(ELSEWHERE, SECOND, "bob", OTHER));
        }
        let member = |id: &str| json!({"member_id": id, "role_id": "r", "pool": "p"});
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "r",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("lead"), member("bob")],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 600}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, SECOND]},
                "driver": driver(DRV, SWARM), "other": driver(OTHER, SECOND)},
            "authority": {SWARM: kernel, SECOND: kernel},
            "sessions": sessions
        }))
        .unwrap();
        // The fixture writes a policy for one Swarm only.
        let copy = "INSERT INTO policies (swarm_id, revision, digest, policy_digest, policy,
                committed_at, committed_by)
            SELECT ?1, revision, digest, policy_digest, policy, committed_at, committed_by
            FROM policies";
        db(&h).execute(copy, [SECOND]).unwrap();
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        call(&mut h, "driver.attach", &attach);
        let from = json!({"session_id": LEAD, "epoch": 1});
        let send = json!({"swarm_id": SWARM, "from": from, "to": "bob", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": "m"});
        call(&mut h, "message.send", &send);
        call(&mut h, "driver.lease", &json!({"max": 1}));
        let leased = "SELECT count(*) FROM deliveries WHERE state = 'dispatching'";
        let leased: i64 = db(&h).query_row(leased, [], |r| r.get(0)).unwrap();
        assert_eq!(leased, 1);
        h
    }

    /// `principal revoke` commits between the look of the timer pass and its write.
    #[test]
    fn a_namesake_in_another_swarm_is_not_the_recipient() {
        for both in [false, true] {
            let mut h = world(both);
            let dir = h.service.store().dir().unwrap().to_owned();
            let (clock, config) = (h.clock.clone(), Config::new(h.node));
            h.faults.hook(points::APPLY, move || {
                let faults = Arc::new(NoFaults);
                let store = SqliteStore::open_to_revoke(&dir, faults.clone(), false).unwrap();
                let random = Arc::new(SeededRandom::new(9));
                let mut cli = Service::new(store, clock, random, faults, config).unwrap();
                cli.revoke_principal(&PrincipalRef::Driver(DRV.parse().unwrap()))
                    .unwrap();
            });
            h.clock.advance(60 * 60_000);
            h.service.tick().unwrap();
            assert!(!h.faults.hooked(), "the command did not run");
            h.service.tick().unwrap();
            let sql = "SELECT state, stranded FROM deliveries";
            let found: (String, i64) =
                (db(&h).query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))).unwrap();
            assert_eq!(found, ("uncertain".to_owned(), 1), "both: {both}");
        }
    }
}
