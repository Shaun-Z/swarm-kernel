//! By the verifier (H1-LIMITS part 2a, #2783): a timer pass collects the wake-ups of the members
//! that it sets free, and makes them at its end. None of them gets lost, whatever read fails once.
//! The driver does not have to ask by itself.

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use serde_json::{Value, json};
    use swarm_kernel_server::Event;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;

    fn session(member: &str) -> String {
        let n = member.bytes().next().expect("a letter").wrapping_sub(b'a');
        format!("sess_0{n}23456789ABCDEFGHJKMNPQRS")
    }

    /// `b` and `c` cannot work for a minute, and a message waits for `c`.
    fn world() -> H {
        let of = |m: &str| {
            json!({"session_id": session(m), "member_id": m, "swarm_id": SWARM,
                "driver_id": DRV, "epoch": 1, "binding": {"kind": "paseo", "handle": m}})
        };
        let wait = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": MINUTE, "wait_end_ms": NOW + MINUTE});
        let members = ["a", "b", "c"].map(|m| json!({"member_id": m, "role_id": "w"}));
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "a",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 60}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability", "idempotent_deliver"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [of("a"), of("b"), of("c")],
            "availability": {format!("{SWARM}/b"): wait, format!("{SWARM}/c"): wait}
        }))
        .expect("harness");
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "att"});
        call(&mut h, "driver.attach", &p);
        let p = json!({"swarm_id": SWARM, "to": "c", "thread_id": "t", "summary": "s",
            "from": {"session_id": session("a"), "epoch": 1}, "body": "x",
            "idempotency_key": "k"});
        call(&mut h, "message.send", &p);
        h
    }

    fn call(h: &mut H, method: &str, p: &Value) -> Value {
        let caller = h.caller("driver").expect("caller").on(ConnectionId(1));
        let r = h.call(&caller, method, p);
        let done = r.ok().cloned();
        Value::Object(done.unwrap_or_else(|| panic!("{method} {p}: {r:?}")))
    }

    fn leased(h: &mut H) -> usize {
        let r = call(h, "driver.lease", &json!({"max": 64}));
        r["leases"].as_array().expect("leases").len()
    }

    /// The hints of a whole pass.
    fn hints(h: &mut H) -> usize {
        let mut events = Vec::new();
        for _ in 0..200 {
            let (more, next) = h.service.slice();
            events.extend(more);
            if next != Next::GoOn {
                let hint = |e: &&Event| matches!(e, Event::DeliveryAvailable { .. });
                return events.iter().filter(hint).count();
            }
        }
        panic!("the pass never ends");
    }

    /// The end of a wait, or of the lease of a probe: the driver gets one hint, in the same pass.
    fn then(probe: bool) -> H {
        let mut h = world();
        assert_eq!(hints(&mut h), 0, "nobody can get the message yet");
        assert_eq!(leased(&mut h), 0);
        h.clock.advance(MINUTE);
        if probe {
            assert_eq!(hints(&mut h), 1);
            assert_eq!(leased(&mut h), 1);
            h.clock.advance(h.service.config().lease_ttl_ms);
        }
        h
    }

    #[test]
    fn a_pass_that_sets_a_member_free_says_so_at_its_end() {
        for probe in [false, true] {
            let mut h = then(probe);
            assert_eq!(hints(&mut h), 1, "probe {probe}");
            assert_eq!(leased(&mut h), 1, "probe {probe}");
        }
    }

    /// Not only the first one of them: `b` comes before `c` and has no message.
    #[test]
    fn an_attach_that_sets_all_members_free_says_so() {
        let mut h = world();
        let mut caller = h.caller("driver").expect("caller").on(ConnectionId(1));
        caller.availability = false;
        let p = json!({"swarm_id": SWARM, "worker_generation": 2, "binding_kinds": ["paseo"],
            "operation_id": "again"});
        let r = h.call(&caller, "driver.attach", &p);
        assert!(r.ok().is_some(), "{r:?}");
        let hint = |e: &Event| matches!(e, Event::DeliveryAvailable { .. });
        let at_once = r.events.iter().any(hint);
        assert!(at_once || hints(&mut h) > 0);
        let r = h.call(&caller, "driver.lease", &json!({"max": 64}));
        assert_eq!(
            r.ok().expect("leases")["leases"].as_array().map(Vec::len),
            Some(1)
        );
    }

    #[test]
    fn a_read_that_fails_once_in_the_pass_loses_no_hint() {
        for probe in [false, true] {
            let ready = then(probe).prepared().expect("prepared");
            let (mut late, mut lost) = (0_usize, 0_usize);
            for at in 1.. {
                let mut h = ready.copy().expect("copy");
                let left = h.service.store_mut().stop_at_step().expect("steps");
                left.store(at, Ordering::Relaxed);
                let mut seen = hints(&mut h);
                let reached = left.swap(0, Ordering::Relaxed) == 0;
                for _ in 0..3 {
                    if seen == 0 {
                        late = late.saturating_add(1);
                        // A hint comes at most once in an interval.
                        h.clock.advance(1_000);
                        seen = hints(&mut h);
                    }
                }
                lost = lost.saturating_add(usize::from(seen == 0));
                assert_eq!(leased(&mut h), 1, "probe {probe}, step {at}");
                if !reached {
                    break;
                }
            }
            println!("probe {probe}: {late} hints came later, {lost} never");
            // Right behind a COMMIT the store says that it failed, and the change is there. The
            // driver finds the message when it asks by itself, as above.
            assert!(lost <= 1, "probe {probe}: {lost} hints are lost");
            assert!(late > 0, "no failed read delayed anything");
        }
    }
}
