//! By the verifier (H1-LIMITS part 2a, #2776): two Swarms have everything to end at once. The
//! lease of a third one waits for the rest of a pass and its own kind in the next one, and a
//! store that refuses to write is not asked again without a pause.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const IDS: [&str; 3] = [
        SWARM,
        "swarm_7123456789ABCDEFGHJKMNPQRS",
        "swarm_7223456789ABCDEFGHJKMNPQRS",
    ];
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    const MEMBERS: usize = 256;
    /// Each member of a full Swarm writes to so many others with an even number, twice. Those with
    /// an odd one have a wait: it would move the deadlines of the messages to them.
    const TO: usize = 2;
    /// Of each kind for one pass, and items of one slice.
    const OF_PASS: usize = 256;
    const IN_SLICE: usize = 64;

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 1_000 + member)
    }

    /// Three Swarms with one driver. The first two are full: leases with one more message behind
    /// each, waits and leased intents, and all of them, and the time of all messages, end at
    /// `NOW` + 30 minutes. The third one has a single lease, which ends 1 ms later.
    fn world() -> H {
        let digest = &format!("sha256:{}", "b".repeat(64));
        let (mut sessions, mut intents) = (Vec::new(), Vec::new());
        for (n, swarm) in IDS.iter().enumerate() {
            for m in 0..MEMBERS {
                sessions.push(
                    json!({"session_id": session(n, m), "member_id": format!("m{m}"),
                    "swarm_id": swarm, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{m}-{n}")}}),
                );
                if n < 2 {
                    intents.push(
                        json!({"intent_id": format!("int_0{n}{m:024}"), "kind": "create",
                        "swarm_id": swarm, "member_id": format!("m{m}"), "state": "pending",
                        "origin": "apply", "replay_key": format!("new-{m}"),
                        "expires_at_ms": NOW + 60 * MINUTE,
                        "launch_digest": digest, "prompt_digest": digest}),
                    );
                }
            }
        }
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let members: Vec<Value> = (0..MEMBERS)
            .map(|m| json!({"member_id": format!("m{m}"), "role_id": "w"}))
            .collect();
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": IDS},
                "driver": {"kind": "driver", "id": DRV, "scopes": IDS, "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: kernel.clone(), IDS[1]: kernel.clone(), IDS[2]: kernel},
            "sessions": sessions, "intents": intents
        }))
        .expect("harness");
        for (n, swarm) in IDS.iter().enumerate() {
            if n > 0 {
                let sql = format!(
                    "INSERT INTO policies SELECT '{swarm}', revision, digest, policy_digest, policy,
                         committed_at, committed_by FROM policies WHERE swarm_id = '{SWARM}'"
                );
                assert_eq!(ledger(&h).execute(&sql, []), Ok(1));
            }
            let p = json!({"swarm_id": swarm, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": format!("att{n}")});
            call(&mut h, "driver.attach", &p);
        }
        for n in 0..2 {
            for from in 0..MEMBERS {
                for to in (1..=TO).map(|by| (from / 2 + by) * 2 % MEMBERS) {
                    send(&mut h, n, from, to, 1);
                    send(&mut h, n, from, to, 2);
                }
            }
        }
        let ttl = h.service.config().lease_ttl_ms;
        h.clock.advance(30 * MINUTE - ttl);
        assert_eq!(lease(&mut h), 2 * MEMBERS * TO);
        for (n, swarm) in IDS.iter().enumerate().take(2) {
            let p = json!({"swarm_id": swarm, "max": 64});
            while !(call(&mut h, "driver.intents", &p)["intents"].as_array())
                .expect("intents")
                .is_empty()
            {}
            for m in (1..MEMBERS).step_by(2) {
                let p = json!({"swarm_id": swarm, "report_id": "a", "reason": "overloaded",
                    "session": {"session_id": session(n, m), "epoch": 1},
                    "state": "unavailable", "retry_after_ms": ttl});
                call(&mut h, "driver.availability", &p);
            }
        }
        h.clock.advance(1);
        send(&mut h, 2, 0, 1, 1);
        assert_eq!(lease(&mut h), 1);
        h.clock.advance(ttl - 1);
        assert_eq!(
            due(&h),
            [2 * MEMBERS * TO, 2 * MEMBERS * TO, MEMBERS, 2 * MEMBERS]
        );
        h
    }

    fn ledger(h: &H) -> Connection {
        let dir = h.service.store().dir().expect("dir");
        Connection::open(dir.join("ledger.sqlite3")).expect("open")
    }

    fn call(h: &mut H, method: &str, p: &Value) -> Value {
        let caller = h.caller("driver").expect("caller").on(ConnectionId(1));
        let r = h.call(&caller, method, p);
        let done = r.ok().cloned();
        Value::Object(done.unwrap_or_else(|| panic!("{method} {p}: {r:?}")))
    }

    fn send(h: &mut H, n: usize, from: usize, to: usize, which: usize) {
        let p = json!({"swarm_id": IDS[n], "to": format!("m{to}"), "thread_id": "t",
            "from": {"session_id": session(n, from), "epoch": 1}, "summary": "s", "body": "x",
            "idempotency_key": format!("k{from}-{to}-{which}")});
        call(h, "message.send", &p);
    }

    fn lease(h: &mut H) -> usize {
        let mut all = 0;
        loop {
            let r = call(h, "driver.lease", &json!({"max": 64}));
            let n = r["leases"].as_array().expect("leases").len();
            if n == 0 {
                return all;
            }
            all += n;
        }
    }

    fn count(h: &H, what: &str) -> usize {
        let sql = format!("SELECT count(*) FROM {what}");
        let n: i64 = ledger(h).query_row(&sql, [], |r| r.get(0)).expect("count");
        usize::try_from(n).expect("count")
    }

    /// The leases, waiting messages, waits and intent leases of the full Swarms that have not
    /// ended. All of them are over.
    fn due(h: &H) -> [usize; 4] {
        let third = IDS[2];
        [
            &format!("deliveries WHERE state = 'dispatching' AND swarm <> '{third}'"),
            &format!(
                "deliveries WHERE state = 'queued' AND expires_at <= {}",
                NOW + 30 * MINUTE
            ),
            "availability WHERE wait_end IS NOT NULL",
            "intents WHERE state = 'dispatching'",
        ]
        .map(|what| count(h, what))
    }

    /// Until the pass ends, but never for more than a pass can have.
    fn pass(h: &mut H) -> Next {
        for _ in 0..200 {
            let next = h.service.slice().1;
            if next != Next::GoOn {
                return next;
            }
        }
        panic!("the pass never ends");
    }

    #[test]
    fn a_lease_waits_for_the_rest_of_a_pass_and_its_own_kind_when_every_kind_is_full() {
        let mut h = world();
        assert_eq!(h.service.slice().1, Next::GoOn);
        // It runs out right behind the list of the leases.
        h.clock.advance(1);
        let of = format!(
            "deliveries WHERE state = 'dispatching' AND swarm = '{}'",
            IDS[2]
        );
        let (mut slices, mut ms, mut longest) = (0, 0, 0);
        while count(&h, &of) == 1 {
            let began = Instant::now();
            h.service.slice();
            let took = began.elapsed().as_millis();
            (slices, ms, longest) = (slices + 1, ms + took, longest.max(took));
            assert!(slices < 1_000, "it never ends");
        }
        println!(
            "{slices} slices, {ms} ms, the longest {longest} ms, left {:?}",
            due(&h)
        );
        // Four kinds of the pass under way and the leases of the next one, and a few slices for
        // the end of each and for the steps that every Swarm has.
        assert!(slices <= 5 * OF_PASS / IN_SLICE + 4, "{slices} slices");
        assert!(due(&h)[0] > 0, "the full Swarms have more leases");
        while pass(&mut h) != Next::Later {}
        assert_eq!(due(&h), [0; 4], "and nothing of theirs is lost");
    }

    /// As long as nothing can be written, each pass says `Later`: with `Again` the timer would try
    /// all of them again and again without a pause.
    #[test]
    fn a_pass_that_can_write_nothing_is_followed_by_a_pause() {
        let mut h = world();
        let before = due(&h);
        let all = [points::APPLY, points::AVAILABILITY, points::LIFECYCLE];
        for point in all {
            h.faults.arm(point, u32::MAX);
        }
        for _ in 0..3 {
            assert_eq!(pass(&mut h), Next::Later);
            assert_eq!(due(&h), before);
        }
        for point in all {
            h.faults.disarm(point);
        }
        assert_eq!(pass(&mut h), Next::Again, "now it can");
        while pass(&mut h) != Next::Later {}
        assert_eq!(due(&h), [0; 4]);
    }

    /// The work of a pass in which the waits of `waits` members of one Swarm end, with the same
    /// messages waiting for all of them. In steps of SQLite, so no clock counts.
    fn work_of(waits: usize) -> u64 {
        let of: Vec<Value> = (0..MEMBERS)
            .map(|m| {
                json!({"session_id": session(0, m), "member_id": format!("m{m}"),
                "swarm_id": SWARM, "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "paseo", "handle": format!("{m}")}})
            })
            .collect();
        let members: Vec<Value> = (0..MEMBERS)
            .map(|m| json!({"member_id": format!("m{m}"), "role_id": "w"}))
            .collect();
        let waiting = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": MINUTE, "wait_end_ms": NOW + MINUTE});
        let all: serde_json::Map<_, _> = (0..waits)
            .map(|m| (format!("{SWARM}/m{m}"), waiting.clone()))
            .collect();
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": of, "availability": all
        }))
        .expect("harness");
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "att"});
        call(&mut h, "driver.attach", &p);
        for from in 0..MEMBERS {
            for to in (1..=4).map(|by| (from + by) % MEMBERS) {
                send(&mut h, 0, from, to, 1);
            }
        }
        h.clock.advance(MINUTE);
        let steps = h.service.store_mut().count_steps().expect("steps");
        let before = steps.load(Ordering::Relaxed);
        while pass(&mut h) != Next::Later {}
        let after = steps.load(Ordering::Relaxed);
        assert_eq!(count(&h, "availability WHERE wait_end IS NOT NULL"), 0);
        after - before
    }

    /// An outage ends for many members of a Swarm at once, and just then many messages wait. What
    /// waits is read once and not once more for each of them: with `n` members and `m` messages
    /// that would be `n` times `m`, and every other Swarm waits for it.
    #[test]
    fn the_end_of_many_waits_does_not_read_the_queue_again_for_each_of_them() {
        let (few, many) = (work_of(4), work_of(64));
        assert!(many < 6 * few, "4 waits: {few} steps, 64 waits: {many}");
    }
}
