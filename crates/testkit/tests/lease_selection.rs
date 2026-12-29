//! Work performed by `driver.lease` selection (SPEC §7.1).

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::{OutboxStore as _, PolicyRecord, policy_digest};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRIVERS: [(&str, &str, u64); 2] = [
        ("driver_a", "drv_0123456789ABCDEFGHJKMNPQRS", 1),
        ("driver_b", "drv_1123456789ABCDEFGHJKMNPQRS", 2),
    ];
    struct Run {
        h: Harness<MemoryStore>,
        n: usize,
    }

    impl Run {
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Response {
            let on = DRIVERS.iter().find(|d| d.0 == who).unwrap().2;
            let c = self.h.caller(who).unwrap().on(ConnectionId(on));
            self.h.call(&c, method, p)
        }

        fn next(&mut self) -> usize {
            self.n += 1;
            self.n
        }

        fn attach(&mut self) {
            for swarm in [SWARM, OTHER] {
                for (who, ..) in DRIVERS {
                    let n = self.next();
                    let p = json!({"swarm_id": swarm, "worker_generation": n,
                        "binding_kinds": ["paseo"], "operation_id": format!("attach-{n}")});
                    let r = self.call(who, "driver.attach", &p);
                    assert!(r.ok().is_some(), "{r:?}");
                }
            }
        }

        fn commit(&mut self, swarm: &str, revision: u64, policy: Value) {
            let policy = serde_json::to_vec(&policy).unwrap();
            let record = PolicyRecord {
                swarm: swarm.parse().unwrap(),
                revision,
                digest: format!("sha256:{:064}", 0),
                policy_digest: policy_digest(&policy),
                policy,
                committed_at: swarm_kernel_core::traits::WallMs(NOW),
            };
            FixtureStore::seed_policy(self.h.service.store_mut(), record).unwrap();
        }
    }

    const WIDE: usize = 512;

    fn wide(n: usize) -> String {
        format!("m{n:04}")
    }

    fn wide_session(n: usize) -> String {
        let d = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let (a, b) = (char::from(d[n / 32]), char::from(d[n % 32]));
        format!("sess_0{a}{b}3456789ABCDEFGHJKMNPQRS")
    }

    /// The largest Swarm: half of the members are generated ones. The first half of the
    /// configured members, with the parent of all generated ones, is in the role `r0`.
    fn wide_policy(first: &Value) -> Value {
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        let members: Vec<Value> = (0..WIDE / 2)
            .map(|n| json!({"member_id": wide(n), "role_id": if n < 128 { "r0" } else { "r1" }}))
            .collect();
        json!({"format": 2, "members": members, "roles": [
                {"role_id": "r0", "grants": first}, {"role_id": "r1", "grants": any}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}})
    }

    /// `messages` wait, spread over all members, no two of the same pair.
    fn wide_run(messages: usize) -> Run {
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM, OTHER], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability"]})
        };
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": wide_policy(&any),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER]},
                "driver_a": driver(DRIVERS[0].1),
                "driver_b": driver(DRIVERS[1].1)},
            "authority": {SWARM: kernel, OTHER: kernel}
        });
        f["lineage"] = (WIDE / 2..WIDE)
            .map(|n| {
                json!({"member_id": wide(n), "parent_member_id": wide(1), "depth": 1,
                "state": "active", "activated_epoch": 1, "grants": any})
            })
            .collect();
        f["sessions"] = (0..WIDE)
            .map(|n| {
                json!({"swarm_id": SWARM, "session_id": wide_session(n), "member_id": wide(n),
                "driver_id": DRIVERS[0].1, "epoch": 1})
            })
            .collect();
        let mut run = Run {
            h: authority_harness::<MemoryStore>(&f).unwrap(),
            n: 0,
        };
        run.commit(OTHER, 1, wide_policy(&any));
        run.attach();
        for i in 0..messages {
            let (from, to) = (i % WIDE, (i + 1 + i / WIDE) % WIDE);
            let p = json!({"swarm_id": SWARM, "to": wide(to), "thread_id": "t", "summary": "s",
                "from": {"session_id": wide_session(from), "epoch": 1}, "body": "b",
                "idempotency_key": format!("k{i}")});
            let r = run.call(DRIVERS[0].0, "message.send", &p);
            assert!(r.ok().is_some(), "{r:?}");
        }
        run
    }

    /// The work of one `driver.lease` for 64 messages: how often a sender was asked about, and how
    /// often the members were copied for that. And how many messages ended without a lease.
    fn work(run: &mut Run) -> (u64, u64, u64) {
        let queued = |run: &Run| {
            let open = [DeliveryState::Queued];
            let swarm = SWARM.parse().unwrap();
            (run.h
                .service
                .store()
                .deliveries_open(&swarm, &open)
                .unwrap())
            .len() as u64
        };
        let before = queued(run);
        run.h.service.selection_test.take_work();
        let r = run.call(DRIVERS[0].0, "driver.lease", &json!({"max": 64}));
        assert_eq!(r.ok().unwrap()["leases"].as_array().unwrap().len(), 64);
        let (asked, copied) = run.h.service.selection_test.take_work();
        (asked, copied, before - queued(run) - 64)
    }

    /// A lease looks at a message once, and again only when it gives it out. So the largest Swarm
    /// needs no more work for 64 leases than one question for each recipient, two for each lease,
    /// and one for each message that is lost.
    #[test]
    fn the_work_does_not_grow_with_the_square() {
        let all = WIDE as u64;
        for messages in [WIDE, 1_000] {
            let mut run = wide_run(messages);
            let (asked, copied, lost) = work(&mut run);
            assert_eq!(lost, 0);
            assert!(asked <= all + 2 * 64, "{messages}: {asked}");
            assert!(copied <= 4, "{messages}: {copied}");
        }
        // Half of the senders, and more, may not write any more.
        let mut run = wide_run(1_000);
        run.commit(SWARM, 2, wide_policy(&json!([])));
        let (asked, copied, lost) = work(&mut run);
        assert!(lost > 200, "{lost}");
        assert!(asked <= all + 2 * 64 + lost, "{asked}, {lost} lost");
        assert!(copied <= 4, "{copied}, {lost} lost");
        println!("{asked} questions, {copied} copies, {lost} lost");
    }
}
