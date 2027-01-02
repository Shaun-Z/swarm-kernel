//! H1-LIMITS: a pass of the timer works in slices, and time goes on between them. Whatever instant
//! falls between two slices, the pass does what an undivided one does (SPEC §7.1, §14.15).

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{Actor, Clock, MonoMs, PrincipalStore as _, WallMs};
    use swarm_kernel_server::Event;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    /// One for each Swarm.
    const DRIVERS: [&str; 2] = [
        "drv_0123456789ABCDEFGHJKMNPQRS",
        "drv_1123456789ABCDEFGHJKMNPQRS",
    ];
    const SWARMS: [&str; 2] = [SWARM, "swarm_7123456789ABCDEFGHJKMNPQRS"];
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    /// The instant at which most things end.
    const T: u64 = NOW + 24 * 60 * MINUTE;
    /// A slice ends after so many ms.
    const SLICE: u64 = 25;
    const MEMBERS: usize = 9;

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 10 + member)
    }

    /// Two Swarms with a driver each. `m1` cannot work before T. `g0` and `g1` have been admitted
    /// and never got a session; that ends at T too. So do all intents. Without `lifecycle` there are none
    /// of these, and only the first two members.
    fn world(lifecycle: bool) -> H {
        let members = if lifecycle { MEMBERS } else { 2 };
        let digest = &format!("sha256:{}", "b".repeat(64));
        let (mut sessions, mut lineage, mut intents) = (Vec::new(), Vec::new(), Vec::new());
        let mut waits = serde_json::Map::new();
        for (n, swarm) in SWARMS.iter().enumerate() {
            for m in 0..members {
                sessions.push(
                    json!({"session_id": session(n, m), "member_id": format!("m{m}"),
                    "swarm_id": swarm, "driver_id": DRIVERS[n], "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{m}-{n}")}}),
                );
            }
            for g in ["g0", "g1"].iter().filter(|_| lifecycle) {
                lineage.push(
                    json!({"swarm_id": swarm, "member_id": g, "parent_member_id": "m0",
                    "pool": "p", "depth": 1, "state": "admitted", "grants": [],
                    "admitted_at_ms": T - 15 * MINUTE}),
                );
            }
            let of = ["m6", "g0", "m7", "g1", "m8"];
            for (i, m) in of.iter().enumerate().filter(|_| lifecycle) {
                intents.push(
                    json!({"intent_id": format!("int_0{n}{i:024}"), "kind": "create",
                    "swarm_id": swarm, "member_id": m, "state": "pending", "origin": "apply",
                    "replay_key": format!("new-{m}"), "expires_at_ms": T,
                    "launch_digest": digest, "prompt_digest": digest}),
                );
            }
            waits.insert(
                format!("{swarm}/m1"),
                json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
                    "reported_at_ms": NOW, "retry_after_ms": T - NOW, "wait_end_ms": T}),
            );
        }
        let members: Vec<Value> = (0..members)
            .map(|m| {
                let pool = if m < 5 { "p" } else { "one" };
                json!({"member_id": format!("m{m}"), "role_id": "w", "pool": pool})
            })
            .collect();
        let driver = |n: usize| {
            json!({"kind": "driver", "id": DRIVERS[n], "scopes": [SWARMS[n]], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability", "idempotent_deliver",
                    "session_client"]})
        };
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {"p": 64, "one": 1}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": SWARMS},
                "0": driver(0), "1": driver(1)},
            "authority": {SWARMS[0]: kernel.clone(), SWARMS[1]: kernel},
            "availability": waits, "lineage": lineage, "intents": intents, "sessions": sessions
        }))
        .expect("harness");
        let sql = format!(
            "INSERT INTO policies SELECT '{}', revision, digest, policy_digest, policy,
                 committed_at, committed_by FROM policies WHERE swarm_id = '{SWARM}'",
            SWARMS[1]
        );
        assert_eq!(ledger(&h).execute(&sql, []), Ok(1));
        for (n, swarm) in SWARMS.iter().enumerate() {
            let p = json!({"swarm_id": swarm, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": format!("att{n}")});
            call(&mut h, n, "driver.attach", &p);
        }
        h
    }

    fn ledger(h: &H) -> Connection {
        let dir = h.service.store().dir().expect("dir");
        Connection::open(dir.join("ledger.sqlite3")).expect("open")
    }

    /// By the driver of Swarm `n`.
    fn call(h: &mut H, n: usize, method: &str, p: &Value) -> Value {
        let connection = ConnectionId(u64::try_from(n).expect("small") + 1);
        let caller = h.caller(&n.to_string()).expect("caller").on(connection);
        let r = h.call(&caller, method, p);
        let done = r.ok().cloned();
        Value::Object(done.unwrap_or_else(|| panic!("{method} {p}: {r:?}")))
    }

    fn send(h: &mut H, n: usize, to: usize) {
        let p = json!({"swarm_id": SWARMS[n], "to": format!("m{to}"), "thread_id": "t",
            "from": {"session_id": session(n, 0), "epoch": 1}, "summary": "s", "body": "x",
            "idempotency_key": format!("k{to}")});
        call(h, n, "message.send", &p);
    }

    fn at(h: &H, wall: u64) {
        h.clock.advance(wall - h.clock.wall().0);
    }

    fn some(got: &Value, what: &str, want: usize) {
        assert_eq!(got[what].as_array().map(Vec::len), Some(want), "{what}");
    }

    /// Of each kind of timer some that were over long ago and some that are over at T.
    fn ready() -> Prepared {
        let mut h = world(true);
        let ttl = h.service.config().lease_ttl_ms;
        for n in 0..2 {
            // Its hard end is T, as that of the wait.
            send(&mut h, n, 1);
        }
        at(&h, T - 30 * MINUTE);
        for n in 0..2 {
            // `m5` and `m6` share one slot, so one of these stays queued.
            for to in 2..7 {
                send(&mut h, n, to);
            }
        }
        at(&h, T - 5 * MINUTE);
        for (n, swarm) in SWARMS.iter().enumerate() {
            let p = json!({"swarm_id": swarm, "ttl_ms": 5 * MINUTE,
                "session": {"session_id": session(n, 0), "epoch": 1}});
            call(&mut h, n, "session.credential.issue", &p);
        }
        for (before, max, leases, more) in [(5_000, 2, 2, 1), (0, 64, 2, 2)] {
            at(&h, T - before - ttl);
            for (n, swarm) in SWARMS.iter().enumerate() {
                let got = call(&mut h, n, "driver.lease", &json!({"max": max}));
                some(&got, "leases", leases);
                let p = json!({"swarm_id": swarm, "max": more});
                let got = call(&mut h, n, "driver.intents", &p);
                some(&got, "intents", more);
            }
        }
        h.prepared().expect("prepared")
    }

    /// While a slice runs, time goes on by `SLICE` as soon as it has begun, so it ends after one
    /// item.
    struct Goes(Arc<ManualClock>, AtomicU64);

    impl Clock for Goes {
        fn wall(&self) -> WallMs {
            self.0.wall()
        }
        fn monotonic(&self) -> MonoMs {
            // A pass reads the time twice when it begins or goes on.
            if self.1.fetch_add(1, Ordering::Relaxed) == 2 {
                self.0.advance(SLICE);
            }
            self.0.monotonic()
        }
    }

    /// The events without the hints, which depend on the time since the last one.
    fn told(events: &[Event]) -> Vec<String> {
        let hint = |e: &&Event| {
            !matches!(
                e,
                Event::DeliveryAvailable { .. }
                    | Event::LifecycleAvailable { .. }
                    | Event::InboxAvailable { .. }
            )
        };
        events
            .iter()
            .filter(hint)
            .map(|e| format!("{e:?}"))
            .collect()
    }

    /// The ledger without the times at which something was written.
    fn left(h: &H) -> Vec<String> {
        lines(
            h,
            &[
                "SELECT delivery_id, state, outcome_unknown, lease_open FROM deliveries ORDER BY 1",
                "SELECT swarm_id, member_id, state, wait_end FROM availability ORDER BY 1, 2",
                "SELECT intent_id, state, outcome_unknown, reason FROM intents ORDER BY 1",
                "SELECT swarm_id, member_id, state, terminated_reason FROM lineage ORDER BY 1, 2",
                "SELECT swarm_id, member, state, end_cause FROM credentials ORDER BY 1, 2",
                "SELECT id, swarm, kind, detail FROM audit ORDER BY id",
            ],
        )
    }

    /// The same of Swarm `n` alone. What the audit tells is in no order.
    fn left_in(h: &H, n: usize) -> Vec<String> {
        let of = SWARMS[n];
        let sql = [
            "SELECT delivery_id, state, outcome_unknown, lease_open FROM deliveries
             WHERE swarm = '?' ORDER BY 1",
            "SELECT member_id, state, wait_end, reason FROM availability
             WHERE swarm_id = '?' ORDER BY 1",
            "SELECT intent_id, state, outcome_unknown, reason FROM intents
             WHERE swarm_id = '?' ORDER BY 1",
            "SELECT member_id, state, terminated_reason, depth FROM lineage
             WHERE swarm_id = '?' ORDER BY 1",
            "SELECT member, state, end_cause, credential_id FROM credentials
             WHERE swarm_id = '?' ORDER BY 1, 4",
            "SELECT kind, detail, delivery_id, swarm FROM audit WHERE swarm = '?'
             ORDER BY 1, 2, 3",
        ]
        .map(|sql| sql.replace('?', of));
        lines(h, &sql.each_ref().map(String::as_str))
    }

    fn lines(h: &H, sql: &[&str]) -> Vec<String> {
        let db = ledger(h);
        sql.iter()
            .flat_map(|sql| {
                let mut stmt = db.prepare(sql).expect("sql");
                stmt.query_map([], |r| {
                    (0..4)
                        .map(|i| Ok(format!("{:?}", r.get::<_, rusqlite::types::Value>(i)?)))
                        .collect::<Result<Vec<_>, rusqlite::Error>>()
                        .map(|v| v.join(" "))
                })
                .expect("rows")
                .collect::<Result<Vec<_>, _>>()
                .expect("row")
            })
            .collect()
    }

    /// A kernel at T whose clock goes on by a slice in each slice, once `begin` was called.
    fn sliced(ready: &Prepared) -> (H, Arc<Goes>) {
        let mut h = ready.copy().expect("copy");
        at(&h, T);
        let looks = Arc::new(Goes(h.clock.clone(), AtomicU64::new(10)));
        let dir = h.service.store().dir().expect("dir").to_owned();
        let mut store = SqliteStore::open(&dir, h.faults.clone()).expect("open");
        store.act_as(Actor::Kernel);
        let random = Arc::new(SeededRandom::new(1));
        h.service = (h.service).copy_over(store, looks.clone(), random, h.faults.clone());
        (h, looks)
    }

    fn slice(h: &mut H, looks: &Goes) -> (Vec<Event>, Next) {
        looks.1.store(0, Ordering::Relaxed);
        let done = h.service.slice();
        looks.1.store(10, Ordering::Relaxed);
        done
    }

    /// The driver of the second Swarm goes away behind the first slice, behind the second one and
    /// so on. While its Swarm is not settled, a pass changes and tells nothing there, also not
    /// what it had listed before, and does everything for the other one. Then the next one does
    /// what an undivided settling leaves (SPEC §14.2).
    #[test]
    fn a_pass_leaves_out_a_swarm_that_is_not_settled() {
        let ready = ready();
        let of_second = |e: &Event| match e {
            Event::MessageState { swarm, .. } | Event::InboxAvailable { swarm, .. } => {
                swarm.to_string() == SWARMS[1]
            }
            _ => false,
        };
        let last = |h: &mut H| {
            for _ in 0..3 {
                h.service.tick().expect("pass");
            }
            [0, 1].map(|n| left_in(h, n))
        };
        let mut left_out = BTreeSet::new();
        for k in 0.. {
            let (mut h, looks) = sliced(&ready);
            let (mut once, once_looks) = sliced(&ready);
            let mut ended = false;
            for _ in 0..k {
                ended |= slice(&mut h, &looks).1 != Next::GoOn;
                slice(&mut once, &once_looks);
            }
            if ended {
                assert!(k > 12, "{k} slices");
                break;
            }
            once.service.connection_closed(ConnectionId(2));
            h.service.connection_ended(ConnectionId(2));
            let before = left_in(&h, 1);
            // The rest of this pass and a whole one.
            for _ in 0..2 {
                loop {
                    let (events, next) = slice(&mut h, &looks);
                    assert!(!events.iter().any(of_second), "slice {k}: {events:?}");
                    if next != Next::GoOn {
                        break;
                    }
                }
            }
            assert!(h.service.is_settling());
            assert_eq!(left_in(&h, 1), before, "slice {k}");
            let first = left_in(&h, 0);
            while h.service.is_settling() {
                h.service.settle_some();
            }
            let (got, want) = (last(&mut h), last(&mut once));
            assert_eq!(got, want, "slice {k}");
            assert_eq!(got[0], first, "slice {k}: the other Swarm had to wait");
            left_out.extend(got[1].iter().filter(|l| !before.contains(l)).cloned());
        }
        for kind in [
            "delivery.lapsed",
            "delivery.deadline",
            "probing",
            "intent.expired",
            "member.terminated",
            "credential.expired",
        ] {
            assert!(left_out.iter().any(|l| l.contains(kind)), "{kind}");
        }
    }

    /// Four passes, the first one `early` ms before T: what each of them told and left, and the
    /// number of slices of the first one.
    fn passes(ready: &Prepared, early: u64, sliced: bool) -> (Vec<[Vec<String>; 2]>, u64) {
        let mut h = ready.copy().expect("copy");
        at(&h, T - early);
        let looks = Arc::new(Goes(h.clock.clone(), AtomicU64::new(10)));
        let dir = h.service.store().dir().expect("dir").to_owned();
        let mut store = SqliteStore::open(&dir, h.faults.clone()).expect("open");
        store.act_as(Actor::Kernel);
        let random = Arc::new(SeededRandom::new(1));
        h.service = (h.service).copy_over(store, looks.clone(), random, h.faults.clone());
        let mut slices = 0;
        let all = (0..4)
            .map(|n| {
                if n == 1 && h.clock.wall().0 < T {
                    at(&h, T);
                }
                let mut events = Vec::new();
                if sliced {
                    loop {
                        looks.1.store(0, Ordering::Relaxed);
                        let (more, next) = h.service.slice();
                        looks.1.store(10, Ordering::Relaxed);
                        slices += u64::from(n == 0);
                        events.extend(more);
                        if next != Next::GoOn {
                            break;
                        }
                    }
                } else {
                    events = h.service.tick().expect("tick");
                }
                [told(&events), left(&h)]
            })
            .collect();
        (all, slices)
    }

    #[test]
    fn an_instant_between_two_slices_changes_nothing() {
        let ready = ready();
        let (_, slices) = passes(&ready, 1, true);
        assert!(slices > 12, "{slices} slices");
        let mut seen = BTreeSet::new();
        // T falls behind the first slice, behind the second one and so on.
        for k in 0..=slices {
            let early = k * SLICE + 1;
            let (one, _) = passes(&ready, early, false);
            let (many, _) = passes(&ready, early, true);
            for (n, (one, many)) in one.iter().zip(&many).enumerate() {
                for (one, many) in one.iter().zip(many) {
                    let first = (one.iter().zip(many)).find(|(a, b)| a != b);
                    assert_eq!(first, None, "T behind slice {k}, pass {n}");
                    assert_eq!(one.len(), many.len(), "T behind slice {k}, pass {n}");
                }
            }
            seen.extend(many.into_iter().flatten().flatten());
        }
        for kind in [
            "delivery.lapsed",
            "delivery.deadline",
            "intent.expired",
            "member.terminated",
            "credential.expired",
        ] {
            assert!(seen.iter().any(|l| l.contains(kind)), "{kind}");
        }
    }

    /// The drivers that got a hint in one pass.
    fn hinted(h: &mut H) -> BTreeSet<String> {
        let mut drivers = BTreeSet::new();
        loop {
            let (events, next) = h.service.slice();
            for e in events {
                if let Event::DeliveryAvailable { driver } = e {
                    drivers.insert(driver.to_string());
                }
            }
            if next != Next::GoOn {
                return drivers;
            }
        }
    }

    /// `m1` can work again in both Swarms, and each driver gets its hint. A read that fails for
    /// one Swarm is repeated by a later pass, whatever happens to the other one in between.
    #[test]
    fn a_failed_read_loses_the_hint_of_no_swarm() {
        let mut h = world(false);
        at(&h, NOW + MINUTE);
        for n in 0..2 {
            send(&mut h, n, 1);
        }
        while !hinted(&mut h).is_empty() {}
        at(&h, T);
        let ready = h.prepared().expect("prepared");
        let mut lost = Vec::new();
        for step in 1.. {
            let mut h = ready.copy().expect("copy");
            let left = h.service.store_mut().stop_at_step().expect("steps");
            left.store(step, Ordering::Relaxed);
            let mut drivers = hinted(&mut h);
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            for _ in 0..3 {
                // A driver gets at most one hint in an interval.
                h.clock.advance(1_000);
                drivers.extend(hinted(&mut h));
            }
            if drivers.len() < 2 {
                lost.push(step);
            }
            if !reached {
                assert!(drivers.len() == 2 && step > 100, "{step} steps");
                break;
            }
        }
        // Right behind the commit that ends a wait the store can say that it failed, and the wait
        // has ended. Then nobody repeats the hint; the driver finds the message when it asks.
        assert!(
            lost.len() <= 2,
            "a hint is lost when one of these fails: {lost:?}"
        );
    }
}
