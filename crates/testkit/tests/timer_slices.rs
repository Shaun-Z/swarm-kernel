//! H1-LIMITS: the timer works in slices, so that a request does not wait for a whole pass, and a
//! pass takes a limited number of deadlines of each Swarm, so that no Swarm waits for the others.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{Actor, Clock, MonoMs, PrincipalStore as _, WallMs};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    const SWARMS: usize = 12;
    const MEMBERS: [&str; 10] = [
        "lead", "bob", "m2", "m3", "m4", "m5", "m6", "m7", "m8", "m9",
    ];
    /// Items of one slice.
    const IN_SLICE: usize = 64;
    /// Due deliveries that one pass settles, and those of a Swarm before the next one's turn.
    const OF_PASS: usize = 256;
    const OF_SWARM: usize = 64;

    fn ids() -> Vec<String> {
        (1..SWARMS)
            .map(|i| format!("swarm_00{i:024}"))
            .chain([SWARM.to_owned()])
            .collect()
    }

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 10 + member)
    }

    fn world() -> H {
        world_with(&[])
    }

    /// `more` are further capabilities of the driver.
    fn world_with(more: &[&str]) -> H {
        let capabilities = [&["ack", "lifecycle"], more].concat();
        let ids = ids();
        let members: Vec<Value> = (MEMBERS.iter())
            .map(|m| json!({"member_id": m, "role_id": "w", "pool": "p"}))
            .collect();
        let mut sessions = Vec::new();
        for (n, swarm) in ids.iter().enumerate() {
            for (m, member) in MEMBERS.into_iter().enumerate() {
                sessions.push(json!({"session_id": session(n, m), "member_id": member,
                    "swarm_id": swarm, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{member}-{n}")}}));
            }
        }
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let authority: serde_json::Map<_, _> =
            ids.iter().map(|id| (id.clone(), kernel.clone())).collect();
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": ids},
                "driver": {"kind": "driver", "id": DRV, "scopes": ids, "operator": OP,
                    "capabilities": capabilities}},
            "authority": authority,
            "sessions": sessions
        }))
        .expect("harness");
        let sql = format!(
            "INSERT INTO policies SELECT s.swarm_id, p.revision, p.digest, p.policy_digest,
                 p.policy, p.committed_at, p.committed_by
             FROM swarms s JOIN policies p ON p.swarm_id = '{SWARM}'
             WHERE s.swarm_id != '{SWARM}'"
        );
        assert_eq!(ledger(&h).execute(&sql, []), Ok(SWARMS - 1));
        for (n, swarm) in ids.iter().enumerate() {
            let p = json!({"swarm_id": swarm, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": format!("att{n}")});
            call(&mut h, "driver", "driver.attach", &p);
        }
        h
    }

    fn ledger(h: &H) -> Connection {
        let dir = h.service.store().dir().expect("dir");
        Connection::open(dir.join("ledger.sqlite3")).expect("open")
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        let mut caller = h.caller(who).expect("caller");
        caller.connection = Some(ConnectionId(1));
        let r = h.call(&caller, method, p);
        let r = r.ok().cloned();
        Value::Object(r.unwrap_or_else(|| panic!("{method} {p}")))
    }

    /// Lead of Swarm `n` writes to bob, and later ones to the next: nobody sends or takes more
    /// than 256.
    fn send(h: &mut H, n: usize, key: usize) {
        let from = key / 250;
        let p = json!({"swarm_id": ids()[n], "from": {"session_id": session(n, from), "epoch": 1},
            "to": MEMBERS[from + 1], "thread_id": "t", "summary": "s", "body": "x",
            "idempotency_key": format!("m{key}")});
        call(h, "driver", "message.send", &p);
    }

    fn count(h: &H, n: usize, state: &str) -> usize {
        let sql = "SELECT count(*) FROM deliveries WHERE swarm = ?1 AND state = ?2";
        let n: i64 = ledger(h)
            .query_row(sql, [ids()[n].as_str(), state], |r| r.get(0))
            .expect("count");
        usize::try_from(n).expect("count")
    }

    /// Slices until the pass has ended: what it says, and how many there were.
    fn pass(h: &mut H) -> (Next, usize) {
        for n in 1..1_000 {
            let next = h.service.slice().1;
            if next != Next::GoOn {
                return (next, n);
            }
        }
        panic!("the pass never ends");
    }

    /// A clock that is `step` further at each look.
    struct Steps(Arc<dyn Clock>, u64, AtomicU64);

    impl Clock for Steps {
        fn wall(&self) -> WallMs {
            self.0.wall()
        }
        fn monotonic(&self) -> MonoMs {
            let more = self.2.fetch_add(self.1, Ordering::Relaxed);
            MonoMs(self.0.monotonic().0 + more)
        }
    }

    fn with_clock(h: &mut H, clock: Arc<dyn Clock>) {
        let dir = h.service.store().dir().expect("dir").to_owned();
        let mut store = SqliteStore::open(&dir, h.faults.clone()).expect("open");
        store.act_as(Actor::Kernel);
        let random = Arc::new(SeededRandom::new(1));
        h.service = (h.service).copy_over(store, clock, random, h.faults.clone());
    }

    /// The clock of the harness stands still while the kernel works.
    #[test]
    fn a_slice_ends_when_the_clock_stands_still() {
        let mut h = world();
        for key in 0..OF_PASS + 10 {
            send(&mut h, 0, key);
        }
        h.clock.advance(31 * MINUTE);
        assert_eq!(h.service.slice().1, Next::GoOn);
        assert_eq!(count(&h, 0, "expired"), IN_SLICE);
        assert_eq!(pass(&mut h).0, Next::Again);
        assert_eq!(count(&h, 0, "expired"), OF_PASS, "that is all for one pass");
        assert_eq!(pass(&mut h).0, Next::Later);
        assert_eq!(count(&h, 0, "queued"), 0);
    }

    #[test]
    fn a_slice_ends_when_its_time_is_over() {
        let mut h = world();
        for key in 0..5 {
            send(&mut h, 0, key);
        }
        h.clock.advance(31 * MINUTE);
        let clock = Steps(h.clock.clone(), 30, AtomicU64::new(0));
        with_clock(&mut h, Arc::new(clock));
        for done in 1..=5 {
            assert_eq!(h.service.slice().1, Next::GoOn);
            assert_eq!(count(&h, 0, "expired"), done, "one item, and not none");
        }
        assert_eq!(pass(&mut h).0, Next::Later);
    }

    /// Whatever the first Swarm has left, a deadline and a lease of the second one end in the pass
    /// that begins next.
    #[test]
    fn a_swarm_with_much_to_do_does_not_keep_another_one_waiting() {
        let mut h = world();
        for key in 0..OF_PASS * 4 {
            send(&mut h, 0, key);
        }
        h.clock.advance(31 * MINUTE);
        assert_eq!(pass(&mut h).0, Next::Again);
        // Now the second Swarm: one message is with the driver, one waits.
        for key in 0..2 {
            send(&mut h, 1, key);
        }
        let got = call(&mut h, "driver", "driver.lease", &json!({"max": 1}));
        let l = &got["leases"][0];
        assert_eq!(l["message"]["message_id"]["swarm_id"], json!(ids()[1]));
        // The lease runs out while a pass is under way.
        assert_eq!(h.service.slice().1, Next::GoOn);
        h.clock.advance(l["lease_ttl_ms"].as_u64().expect("ttl"));
        assert_eq!(pass(&mut h).0, Next::Again);
        assert_eq!(count(&h, 1, "dispatching"), 1, "the pass did not know it");
        h.service.slice();
        assert_eq!(count(&h, 1, "dispatching"), 0);
        // The deadline of the other one comes while this pass is under way.
        h.clock.advance(31 * MINUTE);
        assert_eq!(pass(&mut h).0, Next::Again);
        assert_eq!(count(&h, 1, "queued"), 1, "the pass did not know it");
        assert_eq!(pass(&mut h).0, Next::Again, "the first Swarm has more");
        assert_eq!(count(&h, 1, "queued"), 0);
        assert!(count(&h, 0, "queued") > 0);
    }

    /// More Swarms than one pass has room for: the next one begins where it stopped.
    #[test]
    fn no_swarm_is_passed_over_for_good() {
        let mut h = world();
        for n in 0..SWARMS {
            for key in 0..OF_SWARM * 2 {
                send(&mut h, n, key);
            }
        }
        h.clock.advance(31 * MINUTE);
        let done = |h: &H| {
            (0..SWARMS)
                .map(|n| count(h, n, "expired"))
                .collect::<Vec<_>>()
        };
        assert_eq!(pass(&mut h).0, Next::Again);
        let first = done(&h);
        assert_eq!(first.iter().sum::<usize>(), OF_PASS);
        assert_eq!(first.iter().filter(|n| **n == 0).count(), 8);
        assert_eq!(pass(&mut h).0, Next::Again);
        assert_eq!(pass(&mut h).0, Next::Again);
        let third = done(&h);
        assert!(third.iter().all(|n| *n >= OF_SWARM), "{third:?}");
        assert_eq!(third.iter().sum::<usize>(), OF_PASS * 3);
        while pass(&mut h).0 != Next::Later {}
        assert_eq!(done(&h), [OF_SWARM * 2; SWARMS]);
    }

    /// A store that writes nothing is not asked again and again without a pause.
    #[test]
    fn a_pass_that_settles_nothing_does_not_begin_again_at_once() {
        let mut h = world();
        for key in 0..OF_PASS + 1 {
            send(&mut h, 0, key);
        }
        h.clock.advance(31 * MINUTE);
        h.faults.arm(points::APPLY, u32::MAX);
        assert_eq!(pass(&mut h).0, Next::Later);
        assert_eq!(count(&h, 0, "expired"), 0);
        h.faults.disarm(points::APPLY);
        assert_eq!(pass(&mut h).0, Next::Again);
        assert_eq!(count(&h, 0, "expired"), OF_PASS);
    }

    /// What a request ended between two slices stays as the request left it.
    #[test]
    fn a_request_between_two_slices_is_not_undone() {
        for outcome in ["handed_off", "uncertain"] {
            a_report_between_two_slices(outcome);
        }
    }

    fn a_report_between_two_slices(outcome: &str) {
        let mut h = world();
        send(&mut h, 1, 0);
        send(&mut h, 0, 0);
        h.clock.advance(29 * MINUTE + MINUTE / 2);
        let got = call(&mut h, "driver", "driver.lease", &json!({"max": 2}));
        h.clock.advance(MINUTE);
        let clock = Steps(h.clock.clone(), 30, AtomicU64::new(0));
        with_clock(&mut h, Arc::new(clock));
        assert_eq!(h.service.slice().1, Next::GoOn);
        assert_eq!(count(&h, 1, "uncertain"), 1, "the first deadline");
        assert_eq!(count(&h, 0, "dispatching"), 1, "the second one is listed");
        let mine = |l: &&Value| l["message"]["message_id"]["swarm_id"] == json!(ids()[0]);
        let l = got["leases"].as_array().and_then(|l| l.iter().find(mine));
        let l = l.expect("lease");
        let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
            "outcome": {"kind": outcome}});
        call(&mut h, "driver", "driver.report", &p);
        assert_eq!(count(&h, 0, outcome), 1);
        // The rest of this pass; it has the delivery in its list.
        pass(&mut h);
        assert_eq!(count(&h, 0, outcome), 1);
        let log = "SELECT delivery_id FROM audit WHERE kind = 'delivery.deadline'";
        assert_eq!(rows(&h, log).len(), 1, "only of the first one");
    }

    fn rows(h: &H, sql: &str) -> Vec<String> {
        let db = ledger(h);
        let mut stmt = db.prepare(sql).expect("sql");
        let width = stmt.column_count();
        stmt.query_map([], |r| {
            (0..width)
                .map(|i| r.get_ref(i).map(|v| format!("{v:?}")))
                .collect::<Result<Vec<_>, _>>()
                .map(|v| v.join("|"))
        })
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("row")
    }

    /// SPEC §14.15: at the same instant a deadline comes before the end of a wait.
    #[test]
    fn deadlines_come_before_waits() {
        for sliced in [true, false] {
            let mut h = world_with(&["availability"]);
            send(&mut h, 0, 0);
            let p = json!({"swarm_id": ids()[1], "session": {"session_id": session(1, 1),
                "epoch": 1}, "state": "unavailable", "report_id": "turn", "reason": "overloaded",
                "retry_after_ms": 30 * MINUTE});
            call(&mut h, "driver", "driver.availability", &p);
            let since = rows(&h, "SELECT id FROM audit").len();
            h.clock.advance(30 * MINUTE);
            if sliced {
                assert_eq!(pass(&mut h).0, Next::Later);
            } else {
                h.tick().expect("pass");
            }
            let done = rows(
                &h,
                &format!("SELECT swarm FROM audit WHERE id > {since} ORDER BY id"),
            );
            let of = |n: usize| format!("Text({:?})", ids()[n].as_bytes());
            assert_eq!(done, [of(0), of(1)], "{sliced}");
        }
    }

    /// A delivery whose lease and deadline ended since the last pass changes once in this one.
    #[test]
    fn a_lease_and_a_deadline_are_for_two_passes() {
        for sliced in [true, false] {
            let mut h = world_with(&["idempotent_deliver"]);
            send(&mut h, 0, 0);
            h.clock.advance(29 * MINUTE);
            call(&mut h, "driver", "driver.lease", &json!({"max": 1}));
            h.clock.advance(5 * MINUTE);
            for state in ["queued", "uncertain"] {
                if sliced {
                    pass(&mut h);
                } else {
                    h.tick().expect("pass");
                }
                assert_eq!(count(&h, 0, state), 1, "{sliced} {state}");
            }
        }
    }

    /// Slices end with the ledger of the undivided pass.
    #[test]
    fn slices_do_what_an_undivided_pass_does() {
        let mut h = world();
        let mut key = 0;
        for n in 0..SWARMS {
            for _ in 0..(n * 37) % 180 {
                send(&mut h, n, key % 2_000);
                key += 1;
            }
        }
        call(&mut h, "driver", "driver.lease", &json!({"max": 8}));
        let ready: Prepared = h.prepared().expect("prepared");
        let end = |sliced: bool| {
            let mut h = ready.copy().expect("copy");
            for ms in [MINUTE, 28 * MINUTE, 2 * MINUTE, 40 * MINUTE] {
                h.clock.advance(ms);
                if sliced {
                    while pass(&mut h).0 != Next::Later {}
                } else {
                    h.tick().expect("pass");
                }
            }
            let kinds: BTreeSet<String> = rows(&h, "SELECT kind, detail FROM audit")
                .into_iter()
                .collect();
            (
                rows(&h, "SELECT * FROM deliveries ORDER BY delivery_id"),
                kinds,
            )
        };
        assert_eq!(end(true), end(false));
    }
}
