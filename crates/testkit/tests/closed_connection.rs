//! H1-LIMITS: a driver goes away and leaves leases in several Swarms (SPEC §14.2). The kernel
//! settles them one after the other, and no request sees a Swarm that waits.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::traits::{Actor, Clock, MonoMs, PrincipalStore as _, WallMs};
    use swarm_kernel_proto::envelope::{Method, Params, parse_params};
    use swarm_kernel_server::Event;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    /// An operator who sees the first Swarm only.
    const ONE: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    const SWARMS: usize = 4;
    /// The last one is a generated member, the others are configured.
    const MEMBERS: [&str; 10] = [
        "lead", "bob", "m2", "m3", "m4", "m5", "m6", "m7", "m8", "m9",
    ];

    fn ids() -> Vec<String> {
        (1..SWARMS)
            .map(|i| format!("swarm_00{i:024}"))
            .chain([SWARM.to_owned()])
            .collect()
    }

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 10 + member)
    }

    /// `more` are further capabilities of the driver.
    fn world_with(more: &[&str]) -> H {
        let capabilities = [&["ack", "lifecycle"], more].concat();
        let ids = ids();
        let (generated, configured) = MEMBERS.split_last().expect("members");
        let members: Vec<Value> = (configured.iter())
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
        let lineage: Vec<Value> = (ids.iter())
            .map(|id| {
                json!({"swarm_id": id, "member_id": generated, "parent_member_id": "lead",
                    "pool": "p", "depth": 1, "state": "active", "grants": []})
            })
            .collect();
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let authority: serde_json::Map<_, _> =
            ids.iter().map(|id| (id.clone(), kernel.clone())).collect();
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {"p": 64}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": ids},
                "one": {"kind": "operator", "id": ONE, "scopes": [ids[0]]},
                "driver": {"kind": "driver", "id": DRV, "scopes": ids, "operator": OP,
                    "capabilities": capabilities}},
            "authority": authority,
            "lineage": lineage,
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

    fn count(h: &H, n: usize, state: &str) -> usize {
        let sql = "SELECT count(*) FROM deliveries WHERE swarm = ?1 AND state = ?2";
        let n: i64 = ledger(h)
            .query_row(sql, [ids()[n].as_str(), state], |r| r.get(0))
            .expect("count");
        usize::try_from(n).expect("count")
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

    /// Bob and the others of every Swarm have a message each, and the driver holds all of them.
    fn leased(more: &[&str]) -> H {
        let mut h = world_with(more);
        for n in 0..SWARMS {
            for (n_to, to) in MEMBERS.iter().enumerate().skip(1) {
                let p = json!({"swarm_id": ids()[n], "from": {"session_id": session(n, 0),
                    "epoch": 1}, "to": to, "thread_id": "t", "summary": "s", "body": "x",
                    "idempotency_key": format!("m{n_to}")});
                call(&mut h, "driver", "message.send", &p);
            }
        }
        call(&mut h, "driver", "driver.lease", &json!({"max": 64}));
        for n in 0..SWARMS {
            assert_eq!(count(&h, n, "dispatching"), MEMBERS.len() - 1);
        }
        h
    }

    fn who(h: &H, who: &str, connection: u64) -> Caller {
        let mut caller = h.caller(who).expect("caller");
        caller.connection = Some(ConnectionId(connection));
        caller
    }

    fn params(method: &str, p: &Value) -> Params {
        let Value::Object(p) = p else {
            panic!("no object")
        };
        parse_params(Method::parse(method).expect("method"), p.clone()).expect("params")
    }

    fn waits(h: &mut H, name: &str, method: &str, p: &Value) -> Vec<SwarmId> {
        let caller = who(h, name, 2);
        h.service.waits_for(&caller, &params(method, p), true)
    }

    fn swarm(n: usize) -> SwarmId {
        ids()[n].parse().expect("id")
    }

    fn lease_of(h: &H, n: usize) -> Value {
        let sql = format!(
            "SELECT delivery_id FROM deliveries WHERE swarm = '{}' ORDER BY rowid LIMIT 1",
            ids()[n]
        );
        let id: String = ledger(h).query_row(&sql, [], |r| r.get(0)).expect("lease");
        json!({"delivery_id": id, "lease_epoch": 1, "outcome": {"kind": "handed_off"}})
    }

    fn stop_all(n: usize) -> Value {
        json!({"swarm_id": ids()[n], "scope": "stop_all", "operation_id": format!("stop{n}")})
    }

    /// The states that a `message.state` event of each delivery told, in the order sent.
    fn told(events: &[Event]) -> Vec<String> {
        (events.iter())
            .filter_map(|e| match e {
                Event::MessageState { params, .. } => {
                    Some(serde_json::to_string(params).expect("json"))
                }
                _ => None,
            })
            .collect()
    }

    /// The Swarms settled one by one, with the events in steps of one, end with the ledger, the
    /// audit and the events of an undivided one.
    #[test]
    fn steps_do_what_one_call_does() {
        for more in [&[][..], &["idempotent_deliver"]] {
            let ready: Prepared = leased(more).prepared().expect("prepared");
            let end = |steps: bool| {
                let mut h = ready.copy().expect("copy");
                let events = if steps {
                    let clock = Steps(h.clock.clone(), 30, AtomicU64::new(0));
                    with_clock(&mut h, Arc::new(clock));
                    h.service.connection_ended(ConnectionId(1));
                    let mut events = Vec::new();
                    let mut n = 0;
                    while h.service.is_settling() {
                        events.extend(h.service.settle_some());
                        n += 1;
                    }
                    assert_eq!(n, SWARMS * (MEMBERS.len() - 1), "one event each");
                    events
                } else {
                    h.service.connection_closed(ConnectionId(1))
                };
                let told = told(&events);
                assert_eq!(told.len(), SWARMS * (MEMBERS.len() - 1));
                // Swarm by Swarm, and in the order in which the messages were accepted.
                for of in told.chunks(MEMBERS.len() - 1) {
                    let ids = of.iter().map(|t| {
                        let t: Value = serde_json::from_str(t).expect("json");
                        let id = &t["message_id"];
                        (id["swarm_id"].clone(), id["origin_seq"].as_u64())
                    });
                    let ids: Vec<_> = ids.collect();
                    assert!(ids.windows(2).all(|w| w[0].0 == w[1].0 && w[0].1 < w[1].1));
                }
                (
                    told,
                    rows(&h, "SELECT * FROM deliveries ORDER BY delivery_id"),
                    rows(
                        &h,
                        "SELECT kind, detail, swarm, actor FROM audit ORDER BY id",
                    ),
                )
            };
            assert_eq!(end(true), end(false), "{more:?}");
        }
    }

    /// A request waits for the Swarms that it can touch and for no other one.
    #[test]
    fn a_request_waits_only_for_what_it_can_touch() {
        let mut h = leased(&[]);
        let report = lease_of(&h, 2);
        h.service.connection_ended(ConnectionId(1));
        let all: Vec<SwarmId> = (0..SWARMS).map(swarm).collect();
        let status = json!({"swarm_id": ids()[1]});
        assert_eq!(
            waits(&mut h, "operator", "swarm.status", &status),
            [swarm(1)]
        );
        assert_eq!(
            waits(&mut h, "driver", "driver.report", &report),
            [swarm(2)]
        );
        assert_eq!(waits(&mut h, "one", "swarm.list", &json!({})), [swarm(0)]);
        for (name, method, p) in [
            ("operator", "swarm.list", json!({})),
            ("driver", "driver.lease", json!({"max": 1})),
        ] {
            let mut got = waits(&mut h, name, method, &p);
            got.sort();
            let mut want = all.clone();
            want.sort();
            assert_eq!(got, want, "{method}");
        }
        // Nobody waits for the first one as soon as its events are out.
        h.service.settle_some();
        let settled: Vec<usize> = (0..SWARMS)
            .filter(|n| count(&h, *n, "dispatching") == 0)
            .collect();
        assert_eq!(settled.len(), 1, "one step settles one Swarm");
        assert!(!h.service.is_unsettled(&swarm(settled[0])));
        assert_eq!(
            waits(&mut h, "operator", "swarm.list", &json!({})).len(),
            SWARMS - 1
        );
    }

    /// Whoever calls the service without asking first gets no other picture.
    #[test]
    fn a_direct_call_settles_what_it_can_touch() {
        let mut h = leased(&[]);
        h.service.connection_ended(ConnectionId(1));
        let caller = who(&h, "operator", 2);
        let r = h.call(
            &caller,
            "swarm.status",
            &json!({"swarm_id": ids()[SWARMS - 1]}),
        );
        assert_eq!(told(&r.events).len() % (MEMBERS.len() - 1), 0);
        assert_eq!(count(&h, SWARMS - 1, "dispatching"), 0);
        let status = r.ok().expect("status");
        let members = status["members"].as_array().expect("members");
        assert!(
            members
                .iter()
                .all(|m| m["dispatching"].as_u64().unwrap_or(0) == 0)
        );
    }

    /// The disk fails while the Swarms wait: whoever needs a true picture gets an error that he
    /// may try again, and what takes power away runs all the same.
    #[test]
    fn a_failing_disk() {
        let mut h = leased(&[]);
        let calls = |h: &mut H, name: &str, method: &str, p: &Value| {
            let caller = who(h, name, 2);
            h.call(&caller, method, p).result
        };
        h.faults.arm(points::APPLY, u32::MAX);
        h.service.connection_closed(ConnectionId(1));
        assert!(!h.service.is_settling(), "each was tried once");
        let kept = rows(&h, "SELECT * FROM deliveries ORDER BY delivery_id");
        for (name, method, p) in [
            ("operator", "swarm.list", json!({})),
            ("operator", "swarm.status", json!({"swarm_id": ids()[1]})),
            ("driver", "driver.lease", json!({"max": 1})),
        ] {
            let got = calls(&mut h, name, method, &p);
            let code = got.err().map(|e| e.code.0.as_str());
            assert!(
                matches!(code, Some("internal" | "busy")),
                "{method} {code:?}"
            );
        }
        assert_eq!(
            rows(&h, "SELECT * FROM deliveries ORDER BY delivery_id"),
            kept
        );
        let revoke = json!({"swarm_id": ids()[1], "session": {"session_id": session(1, 1),
            "epoch": 1}});
        let remove = json!({"swarm_id": ids()[2], "scope": "remove", "target_member_id": "m9",
            "operation_id": "remove"});
        for (name, method, p) in [
            ("operator", "member.terminate", stop_all(0)),
            ("operator", "session.credential.revoke", revoke),
            ("operator", "member.terminate", remove),
        ] {
            let got = calls(&mut h, name, method, &p);
            assert!(got.is_ok(), "{method} {got:?}");
        }
        // The generated member ended with its delivery; the other leases still wait.
        for n in [0, 2] {
            assert_eq!(count(&h, n, "dispatching"), MEMBERS.len() - 2, "{n}");
            assert_eq!(count(&h, n, "uncertain"), 1, "{n}");
        }
        // The disk is well again: the next request finds everything settled.
        h.faults.disarm(points::APPLY);
        assert!(calls(&mut h, "operator", "swarm.list", &json!({})).is_ok());
        for n in 0..SWARMS {
            assert_eq!(count(&h, n, "dispatching"), 0, "{n}");
        }
    }

    /// The timer settles what failed, also when nobody asks.
    #[test]
    fn the_timer_tries_again() {
        let mut h = leased(&[]);
        h.faults.arm(points::APPLY, u32::MAX);
        h.service.connection_closed(ConnectionId(1));
        h.faults.disarm(points::APPLY);
        h.tick().expect("pass");
        for n in 0..SWARMS {
            assert_eq!(count(&h, n, "dispatching"), 0, "{n}");
            let status = json!({"swarm_id": ids()[n]});
            assert!(waits(&mut h, "operator", "swarm.status", &status).is_empty());
        }
    }

    /// A Swarm that cannot be settled for damage is marked, and the others are served.
    #[test]
    fn damage_of_one_swarm() {
        let mut h = leased(&[]);
        let spoil = format!(
            "UPDATE sessions SET binding = x'00' WHERE swarm_id = '{}'",
            ids()[1]
        );
        assert_eq!(ledger(&h).execute(&spoil, []), Ok(MEMBERS.len()));
        h.service.connection_ended(ConnectionId(1));
        while h.service.is_settling() {
            h.service.settle_some();
        }
        assert!(!h.service.is_served(&swarm(1)));
        for n in [0, 2, 3] {
            assert_eq!(count(&h, n, "dispatching"), 0, "{n}");
            assert!(h.service.is_served(&swarm(n)));
        }
        let list = call(&mut h, "operator", "swarm.list", &json!({}));
        assert_eq!(list["swarms"].as_array().expect("swarms").len(), SWARMS);
        call(&mut h, "operator", "member.terminate", &stop_all(1));
        call(&mut h, "operator", "member.terminate", &stop_all(2));
    }

    /// The kernel ends while Swarms wait. The next one lapses the leases, as after a crash.
    #[test]
    fn the_kernel_ends_in_between() {
        let mut h = leased(&[]);
        h.service.connection_ended(ConnectionId(1));
        h.service.settle_some();
        let h = h.prepared().expect("prepared").copy().expect("copy");
        let mut h = h.restart().expect("restart");
        assert!(!h.service.is_settling());
        h.tick().expect("pass");
        for n in 0..SWARMS {
            assert_eq!(count(&h, n, "uncertain"), MEMBERS.len() - 1, "{n}");
        }
        let lapses = "SELECT delivery_id FROM audit WHERE kind = 'delivery.lapsed'";
        assert_eq!(
            rows(&h, lapses).len(),
            SWARMS * (MEMBERS.len() - 1),
            "each once"
        );
    }

    /// Without the actor, which says who noticed it.
    fn settled(h: &H) -> (Vec<String>, Vec<String>) {
        let lapses = "SELECT delivery_id, detail FROM audit WHERE kind = 'delivery.lapsed'
             ORDER BY delivery_id";
        let deliveries = "SELECT * FROM deliveries ORDER BY delivery_id";
        (rows(h, deliveries), rows(h, lapses))
    }

    fn sorted(mut told: Vec<String>) -> Vec<String> {
        told.sort();
        told
    }

    /// What a disconnect without a failure leaves and tells.
    struct Whole(Prepared, (Vec<String>, Vec<String>), Vec<String>);

    fn whole() -> Whole {
        let ready = leased(&[]).prepared().expect("prepared");
        let mut h = ready.copy().expect("copy");
        let told = told(&h.service.connection_closed(ConnectionId(1)));
        Whole(ready, settled(&h), sorted(told))
    }

    /// The driver goes away and `arm` lets something fail while the Swarms are settled. The
    /// kernel goes on or ends there. Either way every lease lapses once, and a kernel that goes
    /// on tells each once or logs that it could not. Gives back whether something failed.
    fn stops(whole: &Whole, arm: &dyn Fn(&mut H), disarm: &dyn Fn(&mut H), at: &str) -> bool {
        let Whole(ready, want, all) = whole;
        let mut h = ready.copy().expect("copy");
        arm(&mut h);
        h.service.connection_closed(ConnectionId(1));
        disarm(&mut h);
        let failed = settled(&h) != *want;
        // A read whose end was stopped ends before the next one.
        let any = "dlv_0123456789ABCDEFGHJKMNPQRS".parse().expect("id");
        assert_eq!(h.service.delivery_status(&any), Ok(None), "{at}");
        let again = h.prepared().expect("prepared");
        let mut dead = again.copy().expect("copy").restart().expect("restart");
        dead.tick().expect("pass");
        assert_eq!(settled(&dead), *want, "{at}: ended");
        // The same once more, for a kernel that goes on.
        let mut h = ready.copy().expect("copy");
        arm(&mut h);
        let mut events = h.service.connection_closed(ConnectionId(1));
        disarm(&mut h);
        assert!(
            SWARMS
                == (0..SWARMS)
                    .filter(|n| h.service.is_served(&swarm(*n)))
                    .count()
        );
        for n in 0..SWARMS {
            let caller = who(&h, "operator", 2);
            let r = h.call(&caller, "swarm.status", &json!({"swarm_id": ids()[n]}));
            assert!(r.result.is_ok(), "{at}: {:?}", r.result);
            events.extend(r.events);
        }
        assert_eq!(settled(&h), *want, "{at}");
        // An event whose delivery cannot be read is not sent, and the log says so.
        let told = sorted(told(&events));
        assert!(told.windows(2).all(|w| w[0] != w[1]), "{at}: told twice");
        assert!(told.iter().all(|t| all.contains(t)), "{at}");
        let notes = h.take_notes();
        let not_sent = notes.iter().filter(|n| n.contains(" not sent (")).count();
        assert_eq!(told.len() + not_sent, all.len(), "{at}: {notes:?}");
        failed
    }

    #[test]
    fn a_stop_at_each_write() {
        let whole = whole();
        let mut failed = 0;
        for point in [
            points::APPLY,
            points::APPLY_AFTER_CAS,
            points::APPLY_AFTER_AUDIT,
            points::APPLY_COMMIT,
        ] {
            let mut h = whole.0.copy().expect("copy");
            let before = h.faults.hits(point);
            h.service.connection_closed(ConnectionId(1));
            for nth in 1..=h.faults.hits(point) - before {
                for further in [false, true] {
                    let arm = |h: &mut H| {
                        h.faults.arm_at(point, nth);
                        if further {
                            h.faults.arm_after(point, points::APPLY);
                        }
                    };
                    let disarm = |h: &mut H| {
                        h.faults.disarm(point);
                        h.faults.disarm(points::APPLY);
                    };
                    let at = format!("{point} {nth} {further}");
                    failed += usize::from(stops(&whole, &arm, &disarm, &at));
                }
            }
        }
        assert!(failed > 20, "{failed}");
    }

    /// The same at the steps of the database: reads and writes.
    #[test]
    fn one_failure_of_the_database() {
        at_steps_of_the_database(false);
    }

    #[test]
    fn a_database_that_goes_on_failing() {
        at_steps_of_the_database(true);
    }

    fn at_steps_of_the_database(further: bool) {
        let whole = whole();
        let count = Arc::new(AtomicU64::new(0));
        let failing = |at: u64, further: bool| {
            let count = Arc::clone(&count);
            move |h: &mut H| {
                count.store(0, Ordering::Relaxed);
                let here = Arc::clone(&count);
                let stop = move || {
                    let n = here.fetch_add(1, Ordering::Relaxed) + 1;
                    n == at || further && n > at
                };
                h.service.store_mut().at_each_step(stop).expect("steps");
            }
        };
        let disarm = |h: &mut H| h.service.store_mut().at_each_step(|| false).expect("steps");
        let mut h = whole.0.copy().expect("copy");
        failing(0, false)(&mut h);
        h.service.connection_closed(ConnectionId(1));
        let steps = count.load(Ordering::Relaxed);
        let mut failed = 0;
        for n in 0..90 {
            // Prime, so that the places in the statements differ.
            let at = 1 + n * 1_009 % steps;
            let name = format!("step {at} of {steps}");
            failed += usize::from(stops(&whole, &failing(at, further), &disarm, &name));
        }
        assert!(failed > 30, "{failed}");
    }

    /// A clock that is 30 ms further at every second look, so that a step of the settling ends
    /// after one event or after all of them.
    struct Uneven(Arc<dyn Clock>, AtomicU64);

    impl Clock for Uneven {
        fn wall(&self) -> WallMs {
            self.0.wall()
        }
        fn monotonic(&self) -> MonoMs {
            let odd = self.1.fetch_add(1, Ordering::Relaxed) % 2;
            MonoMs(self.0.monotonic().0 + odd * 30)
        }
    }

    /// What a history leaves: the answers, the `message.state` events of each Swarm in their
    /// order, and the ledger.
    struct Left {
        answers: Vec<String>,
        told: Vec<Vec<String>>,
        ledger: Vec<Vec<String>>,
        lapses: usize,
    }

    /// Random requests of two connections of the driver and of the operator, while the driver's
    /// connections close again and again. With `late`, the Swarms are settled in steps with
    /// those requests in between.
    fn history(ready: &Prepared, seed: u64, late: bool) -> Left {
        let mut h = ready.copy().expect("copy");
        let clock: Arc<dyn Clock> = if late {
            Arc::new(Uneven(h.clock.clone(), AtomicU64::new(seed)))
        } else {
            h.clock.clone()
        };
        with_clock(&mut h, clock);
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut pick = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from((state >> 16) % u64::try_from(n).expect("n")).expect("small")
        };
        let mut left = Left {
            answers: Vec::new(),
            told: vec![Vec::new(); SWARMS],
            ledger: Vec::new(),
            lapses: 0,
        };
        let mut connection = 1;
        let mut sent = MEMBERS.len();
        for step in 0..60 {
            let n = pick(SWARMS);
            let id = ids()[n].clone();
            let sql = format!("SELECT delivery_id FROM deliveries WHERE swarm = '{id}'");
            let deliveries = rows(&h, &sql);
            let delivery: (String, i64) = ledger(&h)
                .query_row(
                    "SELECT delivery_id, max(lease_epoch, 1) FROM deliveries WHERE swarm = ?1
                     ORDER BY rowid LIMIT 1 OFFSET ?2",
                    rusqlite::params![id, i64::try_from(pick(deliveries.len())).expect("n")],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("delivery");
            let to = 1 + pick(MEMBERS.len() - 1);
            let who = session(n, to);
            let outcome = pick(3);
            let reported = [
                json!({"kind": "handed_off"}),
                json!({"kind": "refused", "retryable": true}),
                json!({"kind": "uncertain"}),
            ][outcome]
                .clone();
            let occupied = ["busy", "idle"][outcome % 2];
            let evidence = ["handed_off", "not_attempted", "unknown"][outcome];
            let act = pick(18);
            let mut events = Vec::new();
            let requests = match act {
                0 | 1 => {
                    if late {
                        h.service.connection_ended(ConnectionId(connection));
                    } else {
                        events = h.service.connection_closed(ConnectionId(connection));
                    }
                    connection += 1;
                    Vec::new()
                }
                2 => {
                    h.clock
                        .advance([1_000, 40_000, 130_000, 31 * MINUTE][outcome + pick(2)]);
                    events = h.tick().expect("pass");
                    Vec::new()
                }
                3 => vec![attach(n, step)],
                4 | 5 => (0..SWARMS).map(|n| attach(n, step)).collect(),
                6 | 7 => vec![("driver", "driver.lease", json!({"max": 1 + pick(40)}))],
                8 | 9 => {
                    sent += 1;
                    vec![(
                        "driver",
                        "message.send",
                        json!({"swarm_id": id,
                        "from": {"session_id": session(n, 0), "epoch": 1}, "to": MEMBERS[to],
                        "thread_id": "t", "summary": "s", "body": "x",
                        "idempotency_key": format!("m{sent}")}),
                    )]
                }
                10 | 11 => vec![(
                    "driver",
                    "driver.report",
                    json!({"delivery_id": delivery.0,
                    "lease_epoch": delivery.1, "outcome": reported}),
                )],
                12 => vec![(
                    "driver",
                    "driver.occupancy",
                    json!({"sessions": [{"session":
                    {"session_id": who, "epoch": 1}, "state": occupied}]}),
                )],
                16 | 17 => {
                    let state = ["unavailable", "available"][outcome / 2];
                    let mut p = json!({"swarm_id": id, "report_id": format!("r{step}"),
                        "session": {"session_id": who, "epoch": 1},
                        "state": state});
                    if outcome < 2 {
                        p["reason"] = json!("overloaded");
                        p["retry_after_ms"] = json!(MINUTE);
                    }
                    vec![("driver", "driver.availability", p)]
                }
                13 => vec![(
                    "driver",
                    "driver.reconcile",
                    json!({"sessions": [{"session":
                    {"session_id": who, "epoch": 1}, "state": "idle"}], "deliveries":
                    [{"delivery_id": delivery.0, "lease_epoch": delivery.1,
                        "evidence": evidence}]}),
                )],
                14 => vec![("operator", "swarm.status", json!({"swarm_id": id}))],
                _ if outcome == 0 => vec![("operator", "member.terminate", stop_all(n))],
                _ => vec![("operator", "swarm.list", json!({}))],
            };
            for (name, method, p) in requests {
                let c = if name == "driver" { connection } else { 1_000 };
                let caller = self::who(&h, name, c);
                let r = h.call(&caller, method, &p);
                left.answers.push(format!("{step} {method} {:?}", r.result));
                events.extend(r.events);
            }
            if late {
                for _ in 0..pick_late(seed, step) {
                    events.extend(h.service.settle_some());
                }
            }
            keep(&mut left, &events);
        }
        while late && h.service.is_settling() {
            keep(&mut left, &h.service.settle_some());
        }
        for id in ids() {
            for sql in [
                "SELECT * FROM deliveries WHERE swarm = ?1 ORDER BY delivery_id",
                "SELECT kind, detail, actor, at FROM audit WHERE swarm = ?1 ORDER BY id",
                "SELECT * FROM sessions WHERE swarm_id = ?1 ORDER BY 1",
            ] {
                let sql = sql.replace("?1", &format!("'{id}'"));
                left.ledger.push(even(rows(&h, &sql)));
            }
        }
        left.answers = even(left.answers);
        left.lapses = rows(&h, "SELECT id FROM audit WHERE kind = 'delivery.lapsed'").len();
        left
    }

    fn attach(n: usize, step: u64) -> (&'static str, &'static str, Value) {
        let p = json!({"swarm_id": ids()[n], "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": format!("a{step}-{n}")});
        ("driver", "driver.attach", p)
    }

    /// Without the 30 ms of [`Uneven`]: all other times are whole seconds, and so is what is
    /// left of one.
    fn even(lines: Vec<String>) -> Vec<String> {
        let whole = |part: &str| {
            let digits = part
                .rfind(|c: char| !c.is_ascii_digit())
                .map_or(0, |at| at + 1);
            let (text, number) = part.split_at(digits);
            match number.parse::<u64>() {
                Ok(n) if n % 1_000 == 30 && n > 1_000 => format!("{text}{}", n - 30),
                Ok(n) if n % 1_000 == 970 => format!("{text}{}", n + 30),
                _ => part.to_owned(),
            }
        };
        (lines.iter())
            .map(|line| line.split(')').map(whole).collect::<Vec<_>>().join(")"))
            .collect()
    }

    /// How many steps follow a request. It takes nothing from the source of the history.
    fn pick_late(seed: u64, step: u64) -> u64 {
        (seed.wrapping_mul(31).wrapping_add(step.wrapping_mul(step))) % 3
    }

    fn same(once: &[String], late: &[String], seed: u64) {
        if let Some((a, b)) = once.iter().zip(late).find(|(a, b)| a != b) {
            panic!("history {seed}\n{a}\n{b}");
        }
        assert_eq!(once.len(), late.len(), "history {seed}");
    }

    fn keep(left: &mut Left, events: &[Event]) {
        for e in events {
            if let Event::MessageState { swarm, params, .. } = e {
                let n = ids().iter().position(|id| *id == swarm.to_string());
                left.told[n.expect("swarm")].push(serde_json::to_string(params).expect("json"));
            }
        }
    }

    /// Whether the Swarms are settled at once or in steps with requests in between: every
    /// answer, every event and the ledger are the same.
    fn the_same_with_requests_in_between(seeds: std::ops::Range<u64>, more: &[&str]) {
        let ready = leased(more).prepared().expect("prepared");
        let mut lapses = 0;
        for seed in seeds {
            let (once, late) = (history(&ready, seed, false), history(&ready, seed, true));
            same(&once.answers, &late.answers, seed);
            for n in 0..SWARMS {
                same(&once.told[n], &late.told[n], seed);
            }
            for (once, late) in once.ledger.iter().zip(&late.ledger) {
                same(once, late, seed);
            }
            lapses += once.lapses;
        }
        assert!(lapses > 200, "{lapses} leases lapsed");
    }

    #[test]
    fn a_history_with_requests_in_between_1() {
        the_same_with_requests_in_between(0..6, &["availability"]);
    }

    #[test]
    fn a_history_with_requests_in_between_2() {
        the_same_with_requests_in_between(6..12, &["availability"]);
    }

    #[test]
    fn a_history_with_requests_in_between_3() {
        the_same_with_requests_in_between(12..18, &["availability", "idempotent_deliver"]);
    }

    #[test]
    fn a_history_with_requests_in_between_4() {
        the_same_with_requests_in_between(18..24, &["availability", "idempotent_deliver"]);
    }
}
