//! H1-LIMITS: one pass takes a limited number of each kind of timer, and of each Swarm in turn:
//! leases, deadlines (see `timer_slices.rs`), waits and intent leases.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::sync::atomic::Ordering;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::Event;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_7123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    /// Of each kind for one pass.
    const OF_PASS: usize = 256;
    /// Of each Swarm. A pass has no room for one timer of each member of both.
    const MEMBERS: usize = 200;

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 1_000 + member)
    }

    /// Two Swarms with one driver. `more` is added to the fixture.
    fn world(more: Value) -> H {
        let ids = [SWARM, OTHER];
        let mut sessions = Vec::new();
        for (n, swarm) in ids.iter().enumerate() {
            for m in 0..MEMBERS {
                sessions.push(
                    json!({"session_id": session(n, m), "member_id": format!("m{m}"),
                    "swarm_id": swarm, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{m}-{n}")}}),
                );
            }
        }
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let members: Vec<Value> = (0..MEMBERS)
            .map(|m| json!({"member_id": format!("m{m}"), "role_id": "w"}))
            .collect();
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": ids},
                "driver": {"kind": "driver", "id": DRV, "scopes": ids, "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability", "idempotent_deliver",
                        "idempotent_lifecycle"]}},
            "authority": {SWARM: kernel.clone(), OTHER: kernel},
            "sessions": sessions
        });
        let Value::Object(more) = more else {
            panic!("no object")
        };
        f.as_object_mut().expect("object").extend(more);
        let mut h = authority_harness::<SqliteStore>(&f).expect("harness");
        let sql = format!(
            "INSERT INTO policies SELECT '{OTHER}', revision, digest, policy_digest, policy,
                 committed_at, committed_by FROM policies WHERE swarm_id = '{SWARM}'"
        );
        assert_eq!(ledger(&h).execute(&sql, []), Ok(1));
        for (n, swarm) in ids.iter().enumerate() {
            let p = json!({"swarm_id": swarm, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": format!("att{n}")});
            call(&mut h, "driver.attach", &p);
        }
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

    fn count(h: &H, what: &str) -> usize {
        let sql = format!("SELECT count(*) FROM {what}");
        let n: i64 = ledger(h).query_row(&sql, [], |r| r.get(0)).expect("count");
        usize::try_from(n).expect("count")
    }

    fn pass(h: &mut H) -> Next {
        for _ in 1..1_000 {
            let next = h.service.slice().1;
            if next != Next::GoOn {
                return next;
            }
        }
        panic!("the pass never ends");
    }

    #[test]
    fn waits_that_end_together_are_for_two_passes() {
        let waiting = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": MINUTE, "wait_end_ms": NOW + MINUTE});
        let all: serde_json::Map<_, _> = [SWARM, OTHER]
            .iter()
            .flat_map(|s| (0..MEMBERS).map(move |m| format!("{s}/m{m}")))
            .map(|m| (m, waiting.clone()))
            .collect();
        let mut h = world(json!({"availability": all}));
        let of = |swarm: &str| {
            format!("availability WHERE wait_end IS NOT NULL AND swarm_id = '{swarm}'")
        };
        h.clock.advance(MINUTE);
        h.faults.arm(points::AVAILABILITY, u32::MAX);
        assert_eq!(pass(&mut h), Next::Later, "nothing can be written");
        h.faults.disarm(points::AVAILABILITY);
        assert_eq!(pass(&mut h), Next::Again);
        for swarm in [SWARM, OTHER] {
            assert_eq!(count(&h, &of(swarm)), MEMBERS - OF_PASS / 2, "{swarm}");
        }
        assert_eq!(pass(&mut h), Next::Later);
        assert_eq!(count(&h, "availability WHERE wait_end IS NOT NULL"), 0);
    }

    /// The lifecycle of a Swarm comes after all of its intent leases, also when they need two
    /// passes.
    #[test]
    fn intent_leases_that_end_together_are_for_two_passes() {
        let digest = &format!("sha256:{}", "b".repeat(64));
        let intents: Vec<Value> = [SWARM, OTHER]
            .iter()
            .zip(0..)
            .flat_map(|(s, n)| (0..MEMBERS).map(move |m| (s, n, m)))
            .map(|(s, n, m)| {
                json!({"intent_id": format!("int_0{n}{m:024}"), "kind": "create", "swarm_id": s,
                    "member_id": format!("m{m}"), "state": "pending", "origin": "apply",
                    "replay_key": format!("new-{m}"), "expires_at_ms": NOW + MINUTE,
                    "launch_digest": digest, "prompt_digest": digest})
            })
            .collect();
        let mut h = world(json!({"intents": intents}));
        for swarm in [SWARM, OTHER] {
            let p = json!({"swarm_id": swarm, "max": 64});
            while !call(&mut h, "driver.intents", &p)["intents"]
                .as_array()
                .expect("intents")
                .is_empty()
            {}
        }
        let before = count(&h, "intents WHERE state = 'dispatching'");
        assert_eq!(before, 2 * MEMBERS);
        h.clock.advance(5 * MINUTE);
        assert_eq!(pass(&mut h), Next::Again);
        let left = count(&h, "intents WHERE state = 'dispatching'");
        assert_eq!(left, 2 * MEMBERS - OF_PASS);
        let of = |state: &str| format!("intents WHERE kind = 'create' AND state = '{state}'");
        // Their time is over too, but the lifecycle waits for all leases.
        assert_eq!(count(&h, &of("pending")), OF_PASS);
        assert_eq!(pass(&mut h), Next::Later);
        assert_eq!(count(&h, &of("dispatching")), 0);
        assert_eq!(count(&h, &of("pending")), 0);
    }

    /// A lease that was left out keeps its deadline: at the same instant the lease ends first.
    #[test]
    fn a_lease_that_is_left_out_keeps_its_deadline() {
        let mut h = world(json!({}));
        for (swarm, n) in [SWARM, OTHER].iter().zip(0..) {
            for m in 1..MEMBERS {
                // Nobody sends or gets more than 256.
                let p = json!({"swarm_id": swarm, "to": format!("m{m}"), "thread_id": "t",
                    "from": {"session_id": session(n, 0), "epoch": 1}, "summary": "s", "body": "x",
                    "idempotency_key": format!("k{m}")});
                call(&mut h, "message.send", &p);
            }
        }
        let all = 2 * (MEMBERS - 1);
        h.clock.advance(29 * MINUTE);
        while !call(&mut h, "driver.lease", &json!({"max": 64}))["leases"]
            .as_array()
            .expect("leases")
            .is_empty()
        {}
        let of = |state: &str| format!("deliveries WHERE state = '{state}'");
        assert_eq!(count(&h, &of("dispatching")), all);
        h.clock.advance(5 * MINUTE);
        assert_eq!(pass(&mut h), Next::Again);
        assert_eq!(count(&h, &of("dispatching")), all - OF_PASS);
        assert_eq!(count(&h, &of("queued")), OF_PASS);
        assert_eq!(count(&h, &of("uncertain")), 0);
        while pass(&mut h) != Next::Later {}
        // The deadlines of the leases that ended last.
        pass(&mut h);
        assert_eq!(count(&h, &of("uncertain")), all);
    }

    /// Of both Swarms more is over than one pass takes, and the driver of one of them has just gone.
    /// While that one is not settled, it takes no place from the other one (SPEC §14.2).
    #[test]
    fn a_swarm_that_is_not_settled_takes_no_place() {
        let waiting = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": MINUTE, "wait_end_ms": NOW + MINUTE});
        let digest = &format!("sha256:{}", "b".repeat(64));
        let (mut waits, mut intents) = (serde_json::Map::new(), Vec::new());
        for (n, swarm) in [SWARM, OTHER].iter().enumerate() {
            for m in 0..MEMBERS {
                waits.insert(format!("{swarm}/m{m}"), waiting.clone());
                intents.push(
                    json!({"intent_id": format!("int_0{n}{m:024}"), "kind": "create",
                    "swarm_id": swarm, "member_id": format!("m{m}"), "state": "pending",
                    "origin": "apply", "replay_key": format!("new-{m}"),
                    "expires_at_ms": NOW + 60 * MINUTE, "launch_digest": digest,
                    "prompt_digest": digest}),
                );
            }
        }
        let leased = "deliveries WHERE state = 'dispatching' AND swarm";
        let queued = "deliveries WHERE state = 'queued' AND swarm";
        for (more, lease, minutes, what) in [
            (json!({}), Some("driver.lease"), 5, leased),
            (json!({}), None, 31, queued),
            (
                json!({"availability": waits}),
                None,
                1,
                "availability WHERE wait_end IS NOT NULL AND swarm_id",
            ),
            (
                json!({"intents": intents}),
                Some("driver.intents"),
                5,
                "intents WHERE state = 'dispatching' AND swarm_id",
            ),
        ] {
            let mut h = world(more);
            let by = |h: &mut H, connection: u64, method: &str, p: &Value| {
                let caller = h.caller("driver").expect("caller");
                let r = h.call(&caller.on(ConnectionId(connection)), method, p);
                r.ok().cloned().unwrap_or_else(|| panic!("{method} {r:?}"))
            };
            let attach = json!({"swarm_id": OTHER, "worker_generation": 2,
                "binding_kinds": ["paseo"], "operation_id": "again"});
            by(&mut h, 2, "driver.attach", &attach);
            for (n, (swarm, of)) in [SWARM, OTHER].iter().zip(1..).enumerate() {
                for m in (1..MEMBERS).filter(|_| what.starts_with("deliveries")) {
                    let p = json!({"swarm_id": swarm, "to": format!("m{m}"), "thread_id": "t",
                        "from": {"session_id": session(n, 0), "epoch": 1}, "summary": "s",
                        "body": "x", "idempotency_key": format!("k{m}")});
                    by(&mut h, of, "message.send", &p);
                }
                if let Some(method) = lease {
                    let mut p = json!({"max": 64});
                    if method == "driver.intents" {
                        p["swarm_id"] = json!(swarm);
                    }
                    for _ in 0..MEMBERS.div_ceil(64) {
                        by(&mut h, of, method, &p);
                    }
                }
            }
            let of = |h: &H, swarm: &str| count(h, &format!("{what} = '{swarm}'"));
            let both = [SWARM, OTHER].map(|s| of(&h, s));
            assert!(
                both[0] >= MEMBERS - 1 && both[0] == both[1],
                "{what} {both:?}"
            );
            h.clock.advance(minutes * MINUTE);
            h.service.connection_ended(ConnectionId(2));
            assert_eq!(pass(&mut h), Next::Later, "{what}");
            assert_eq!([SWARM, OTHER].map(|s| of(&h, s)), [0, both[1]], "{what}");
        }
    }

    /// How often each value stands in the column `what`.
    fn kinds(h: &H, what: &str, from: &str) -> Vec<(String, i64)> {
        let db = ledger(h);
        let sql = format!("SELECT {what}, count(*) FROM {from} GROUP BY 1 ORDER BY 1");
        let mut rows = db.prepare(&sql).expect("sql");
        rows.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("row")
    }

    /// 1 ms before the instant `T` the first slice of a pass begins, and the rest of it runs at
    /// `T`. Or one `tick` does all at `T`.
    fn around_the_instant(h: &mut H, sliced: bool) {
        if sliced {
            assert_eq!(h.service.slice().1, Next::GoOn, "the first slice is full");
            h.clock.advance(1);
            pass(h);
        } else {
            h.clock.advance(1);
            h.tick().expect("tick");
        }
    }

    /// At the same instant the lease ends before the deadline (SPEC §7.1), also when the instant
    /// falls between two slices.
    #[test]
    fn a_lease_ends_before_a_deadline_at_the_same_instant() {
        let left = |sliced: bool| {
            let mut h = world(json!({}));
            for m in 1..=88 {
                send(&mut h, 0, m, m);
            }
            let ttl = h.service.config().lease_ttl_ms;
            // All deadlines are at T. 64 leases end 1 ms before T and 24 at T.
            h.clock.advance(30 * MINUTE - ttl - 1);
            for want in [64, 24] {
                let r = call(&mut h, "driver.lease", &json!({"max": 64}));
                assert_eq!(r["leases"].as_array().map(Vec::len), Some(want));
                h.clock.advance(u64::from(want == 64));
            }
            h.clock.advance(ttl - 1);
            around_the_instant(&mut h, sliced);
            if sliced {
                let open = count(&h, "deliveries WHERE state = 'dispatching'");
                assert_eq!(open, 24, "they are for the next pass, leases first");
            }
            for _ in 0..3 {
                pass(&mut h);
            }
            (
                kinds(&h, "state", "deliveries"),
                kinds(&h, "kind", "audit WHERE kind LIKE 'delivery.%'"),
            )
        };
        let (states, audit) = left(true);
        assert!(
            audit.contains(&("delivery.lapsed".to_owned(), 88)),
            "{audit:?}"
        );
        assert_eq!((states, audit), left(false));
    }

    /// At the same instant a message ends before the wait of its member (SPEC §14.15), also when
    /// the instant falls between two slices.
    #[test]
    fn a_message_ends_before_a_wait_at_the_same_instant() {
        let day = 24 * 60 * MINUTE;
        let waiting = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": day, "wait_end_ms": NOW + day});
        for sliced in [true, false] {
            let mut h = world(json!({"availability": {format!("{SWARM}/m1"): waiting.clone()}}));
            send(&mut h, 0, 1, 1);
            for m in 2..66 {
                send(&mut h, 0, m, m);
            }
            let sent = format!(
                "deliveries WHERE state = 'queued' AND expires_at = {}",
                NOW + day
            );
            let waits = "availability WHERE wait_end IS NOT NULL";
            assert_eq!((count(&h, &sent), count(&h, waits)), (1, 1));
            h.clock.advance(day - 1);
            around_the_instant(&mut h, sliced);
            for _ in 0..3 {
                let left = (count(&h, &sent), count(&h, waits));
                assert_ne!(left, (1, 0), "the wait ended first, sliced: {sliced}");
                pass(&mut h);
            }
            assert_eq!((count(&h, &sent), count(&h, waits)), (0, 0));
        }
    }

    const WAITING: usize = 900;

    /// The work of `then`, which sets the first `free` members of a Swarm free. `WAITING` messages
    /// wait for ten others, who have a longer wait. In steps of SQLite, so no clock counts.
    fn work(free: usize, probes: bool, then: &impl Fn(&mut H)) -> u64 {
        let wait = |m: usize, ms: u64| {
            let of = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
                "reported_at_ms": NOW, "retry_after_ms": ms, "wait_end_ms": NOW + ms});
            (format!("{SWARM}/m{m}"), of)
        };
        let all: serde_json::Map<_, _> = (0..free)
            .map(|m| wait(m, MINUTE))
            .chain((MEMBERS - 10..MEMBERS).map(|m| wait(m, 20 * MINUTE)))
            .collect();
        let mut h = world(json!({"availability": all}));
        for n in 0..WAITING {
            let (from, to) = (n % 100, MEMBERS - 1 - n / 100);
            send(&mut h, from, to, n);
        }
        if probes {
            h.clock.advance(MINUTE);
            while pass(&mut h) != Next::Later {}
            for m in 0..free {
                send(&mut h, 100, m, WAITING + m);
            }
            while !(call(&mut h, "driver.lease", &json!({"max": 64}))["leases"].as_array())
                .expect("leases")
                .is_empty()
            {}
            let probes = "availability WHERE probe IS NOT NULL";
            assert_eq!(count(&h, probes), free);
        }
        let waiting = "deliveries WHERE state = 'queued'";
        assert_eq!(count(&h, waiting), WAITING);
        let steps = h.service.store_mut().count_steps().expect("steps");
        let before = steps.load(Ordering::Relaxed);
        then(&mut h);
        steps.load(Ordering::Relaxed) - before
    }

    fn send(h: &mut H, from: usize, to: usize, n: usize) {
        let p = json!({"swarm_id": SWARM, "to": format!("m{to}"), "thread_id": "t",
            "from": {"session_id": session(0, from), "epoch": 1}, "summary": "s", "body": "x",
            "idempotency_key": format!("w{n}")});
        call(h, "message.send", &p);
    }

    /// What waits in a Swarm is read once for all members that get free together, and not once
    /// more for each of them: that alone would be more than `each` steps.
    fn woken_together(probes: bool, each: u64, then: impl Fn(&mut H)) {
        let (few, many) = (work(4, probes, &then), work(64, probes, &then));
        assert!(many - few < 60 * each, "4 members: {few} steps, 64: {many}");
    }

    /// A driver that cannot report waits any more ends all of its Swarm.
    #[test]
    fn members_that_get_free_with_an_attach_are_woken_together() {
        woken_together(false, 5_000, |h| {
            let mut caller = h.caller("driver").expect("caller").on(ConnectionId(1));
            caller.availability = false;
            let p = json!({"swarm_id": SWARM, "worker_generation": 2, "binding_kinds": ["paseo"],
                "operation_id": "again"});
            assert!(h.call(&caller, "driver.attach", &p).ok().is_some());
            assert_eq!(count(h, "availability"), 0);
        });
    }

    #[test]
    fn members_whose_probe_lapses_are_woken_together() {
        woken_together(true, 25_000, |h| {
            let ttl = h.service.config().lease_ttl_ms;
            h.clock.advance(ttl);
            while pass(h) != Next::Later {}
            assert_eq!(count(h, "availability WHERE probe IS NOT NULL"), 0);
        });
    }

    /// Only a pass collects them: a request behind one wakes the member at once.
    #[test]
    fn a_member_that_a_request_sets_free_is_woken_at_once() {
        let wait = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": 20 * MINUTE,
            "wait_end_ms": NOW + 20 * MINUTE});
        let mut h = world(json!({"availability": {format!("{SWARM}/m1"): wait}}));
        send(&mut h, 0, 1, 1);
        assert_eq!(pass(&mut h), Next::Later);
        h.clock.advance(MINUTE);
        let caller = h.caller("driver").expect("caller").on(ConnectionId(1));
        let p = json!({"swarm_id": SWARM, "report_id": "back", "state": "available",
            "session": {"session_id": session(0, 1), "epoch": 1}});
        let r = h.call(&caller, "driver.availability", &p);
        assert!(r.ok().is_some(), "{r:?}");
        let hint = |e: &Event| matches!(e, Event::DeliveryAvailable { .. });
        assert!(r.events.iter().any(hint), "{:?}", r.events);
    }

    /// Wherever the store begins to fail: a pass that settles none of too many waits is followed
    /// by a pause, and nothing is lost by it.
    #[test]
    fn a_pass_that_can_read_nothing_is_followed_by_a_pause() {
        let waiting = json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
            "reported_at_ms": NOW, "retry_after_ms": MINUTE, "wait_end_ms": NOW + MINUTE});
        let all: serde_json::Map<_, _> = [SWARM, OTHER]
            .iter()
            .flat_map(|s| (0..MEMBERS).map(move |m| format!("{s}/m{m}")))
            .map(|m| (m, waiting.clone()))
            .collect();
        let h = world(json!({"availability": all}));
        h.clock.advance(MINUTE);
        let ready = h.prepared().expect("prepared");
        let open = "availability WHERE wait_end IS NOT NULL";
        // What the next pass is when each step from `at` on fails, if no wait ended.
        let failing = |at: u64| {
            let mut h = ready.copy().expect("copy");
            let mut n = 0_u64;
            let stop = move || {
                n += 1;
                n >= at
            };
            h.service.store_mut().at_each_step(stop).expect("steps");
            let next = pass(&mut h);
            h.service.store_mut().at_each_step(|| false).expect("steps");
            (count(&h, open) == 2 * MEMBERS).then_some(next)
        };
        let (mut none, mut one) = (1, 1_000_000);
        while one - none > 1 {
            let at = u64::midpoint(none, one);
            if failing(at).is_some() {
                none = at;
            } else {
                one = at;
            }
        }
        // The first wait is read again right before that, behind the list of all.
        for at in none - 150..=none {
            assert_eq!(failing(at), Some(Next::Later), "from step {at}");
        }
    }
}
