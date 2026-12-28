//! H1-GROWTH-2 (G1): `principal revoke` runs in another process beside a serving kernel, and it
//! moves sessions from one table to another. Wherever between two reads that commits, a sound
//! ledger stays sound: one read of the store, one request and the checks of a start see the
//! ledger before the revocation or after it, and never half of each.
//!
//! The revocation is placed by a hook at a step of SQLite's virtual machine, and not by time.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::lineage::LifecycleStore as _;
    use swarm_kernel_core::traits::{
        ControlStore as _, DamageStore as _, NoFaults, OpenRows, PrincipalRef, PrincipalStore as _,
    };
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const GEN: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, String> {
        let mut c = h.caller(who).unwrap().on(ConnectionId(1));
        c.extension = who == "operator";
        let r = h.call(&c, method, p);
        match r.ok() {
            Some(result) => Ok(Value::Object(result.clone())),
            None => Err(r.code().unwrap().to_owned()),
        }
    }

    /// `lead` and the generated member `gen` have a session each, with a message under way.
    fn world() -> H {
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "p"}],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["p"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}]
        }))
        .unwrap();
        let lead = json!({"session_id": LEAD, "epoch": 1});
        for (method, p) in [
            (
                "driver.attach",
                json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                    "operation_id": "att"}),
            ),
            (
                "member.spawn",
                json!({"swarm_id": SWARM, "parent": lead, "member_id": "gen",
                    "binding_kind": "paseo", "pool": "p", "grants": [], "replay_key": "gen",
                    "request_digest": digest("a"), "launch_digest": digest("b"),
                    "prompt_digest": digest("c"), "operation_id": "spawn"}),
            ),
        ] {
            call(&mut h, "driver", method, &p).unwrap();
        }
        let work = call(
            &mut h,
            "driver",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        )
        .unwrap();
        let bind = json!({"swarm_id": SWARM, "member_id": "gen", "operation_id": "bind",
            "intent_id": work["intents"][0]["intent_id"],
            "binding": {"kind": "paseo", "handle": "gen"}});
        call(&mut h, "driver", "session.bind", &bind).unwrap();
        let send = json!({"swarm_id": SWARM, "from": lead, "to": "gen", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": "m"});
        call(&mut h, "driver", "message.send", &send).unwrap();
        // What the fixture gave the Swarm needs its switch, or a start finds damage.
        h.service.store_mut().seed_switches().unwrap();
        h
    }

    /// `principal revoke` for the driver, on a connection of its own.
    struct Command {
        dir: PathBuf,
        clock: Arc<ManualClock>,
        config: Config,
    }

    impl Command {
        fn of(h: &H) -> Self {
            Self {
                dir: h.service.store().dir().unwrap().to_owned(),
                clock: h.clock.clone(),
                config: Config::new(h.node),
            }
        }

        /// `false` while the kernel writes: the command waits for that.
        fn run(&self) -> bool {
            let db = Connection::open(self.dir.join("ledger.sqlite3")).unwrap();
            db.busy_timeout(std::time::Duration::ZERO).unwrap();
            if db.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
                return false;
            }
            drop(db);
            let faults = Arc::new(NoFaults);
            let store = SqliteStore::open_to_revoke(&self.dir, faults.clone(), false).unwrap();
            let random = Arc::new(SeededRandom::new(9));
            let clock = self.clock.clone();
            let mut cli = Service::new(store, clock, random, faults, self.config).unwrap();
            cli.revoke_principal(&PrincipalRef::Driver(DRV.parse().unwrap()))
                .unwrap();
            true
        }
    }

    /// Runs `command` once, as soon as `left` more steps are done and the kernel does not write.
    fn revoke_at(left: &Arc<AtomicU64>, command: Command) -> impl FnMut() -> bool + Send + 'static {
        let left = Arc::clone(left);
        move || {
            match left.load(Ordering::Relaxed) {
                0 => {}
                1 => left.store(u64::from(!command.run()), Ordering::Relaxed),
                n => left.store(n.wrapping_sub(1), Ordering::Relaxed),
            }
            false
        }
    }

    /// Runs `case` for every `stride`-th step, each with a copy of the ledger, until one says that
    /// its step was not reached. Returns every different answer.
    fn at_steps(
        ready: &Prepared,
        stride: u64,
        case: impl Fn(H, u64) -> (bool, String) + Sync,
    ) -> BTreeSet<String> {
        let (next, answers) = (AtomicU64::new(0), Mutex::new(BTreeSet::new()));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    loop {
                        let nth = next.fetch_add(1, Ordering::Relaxed);
                        let at = nth.wrapping_mul(stride).wrapping_add(1);
                        let (reached, answer) = case(ready.copy().unwrap(), at);
                        answers.lock().unwrap().insert(answer);
                        if !reached {
                            break;
                        }
                    }
                });
            }
        });
        println!("{} cases", next.into_inner());
        answers.into_inner().unwrap()
    }

    /// `read` with the revocation at each step of it says what it says before the revocation or
    /// after it, and meets no damage.
    fn read_beside_a_revocation(stride: u64, read: impl Fn(&SqliteStore) -> String + Sync) {
        let ready = world().prepared().unwrap();
        let mut h = ready.copy().unwrap();
        let before = read(h.service.store_mut());
        assert!(Command::of(&h).run());
        let after = read(h.service.store_mut());
        let answers = at_steps(&ready, stride, |mut h, at| {
            let left = Arc::new(AtomicU64::new(0));
            let command = Command::of(&h);
            let store = h.service.store_mut();
            store.at_each_step(revoke_at(&left, command)).unwrap();
            left.store(at, Ordering::Relaxed);
            let answer = read(store);
            assert_eq!(store.take_damage(), BTreeSet::new(), "step {at}: {answer}");
            (left.swap(0, Ordering::Relaxed) == 0, answer)
        });
        assert_eq!(answers, BTreeSet::from([before, after]));
    }

    #[test]
    fn the_latest_session_is_of_one_commit() {
        let (swarm, member) = (SWARM.parse().unwrap(), "lead".parse().unwrap());
        read_beside_a_revocation(1, |store| {
            let found = store.latest_session(&swarm, &member);
            format!("{:?}", found.map(|s| s.map(|s| s.ended.is_some())))
        });
    }

    #[test]
    fn the_open_rows_are_of_one_commit() {
        let swarm = SWARM.parse().unwrap();
        // Half a move is there for many steps, so not each one is needed.
        read_beside_a_revocation(5, |store| {
            let found = store.open_rows(&swarm);
            assert_eq!(found, Ok(OpenRows::Sound), "{:?}", store.take_details());
            let member = "gen".parse().unwrap();
            let gone = store.latest_session(&swarm, &member).unwrap().unwrap();
            format!("{}", gone.ended.is_some())
        });
    }

    #[test]
    fn the_checks_of_a_start_are_of_one_commit() {
        let ready = world().prepared().unwrap();
        at_steps(&ready, 7, |h, at| {
            let (left, command) = (Arc::new(AtomicU64::new(at)), Command::of(&h));
            let dir: PathBuf = command.dir.clone();
            let handler = revoke_at(&left, command);
            // The files go with `h`.
            let store = SqliteStore::open_to_serve_with(&dir, Arc::new(NoFaults), handler);
            let store = store.unwrap_or_else(|e| panic!("step {at}: {e:?}"));
            assert_eq!(store.take_damage(), BTreeSet::new(), "step {at}");
            (left.swap(0, Ordering::Relaxed) == 0, String::new())
        });
    }

    /// A whole request answers as before the revocation or as after it. It stops no Swarm, and
    /// the next request works.
    #[test]
    fn a_request_beside_a_revocation_stops_no_swarm() {
        let open = |expected: Value, id: &str| {
            json!({"swarm_id": SWARM, "member_id": "lead", "operation_id": id,
                "expected_session": expected})
        };
        let p = open(json!({"session_id": LEAD, "epoch": 1}), "open");
        let mut h = world();
        h.approve("operator", "session.open", &p).unwrap();
        let ready = h.prepared().unwrap();
        let ask = |h: &mut H| match call(h, "operator", "session.open", &p) {
            Ok(_) => "ok".to_owned(),
            Err(code) => code,
        };
        let before = ask(&mut ready.copy().unwrap());
        assert_eq!(before, "ok");
        let mut h = ready.copy().unwrap();
        assert!(Command::of(&h).run());
        let after = ask(&mut h);
        assert_ne!(after, "corrupt_store");

        let swarm = SWARM.parse().unwrap();
        let answers = at_steps(&ready, 5, |mut h, at| {
            // The events of the command do not name the caller of the request.
            h.faults.hook("never", || {});
            let left = Arc::new(AtomicU64::new(0));
            let handler = revoke_at(&left, Command::of(&h));
            h.service.store_mut().at_each_step(handler).unwrap();
            left.store(at, Ordering::Relaxed);
            let answer = ask(&mut h);
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            assert!(h.service.is_served(&swarm), "step {at}: {answer}");
            assert_eq!(h.take_notes(), Vec::<String>::new(), "step {at}: {answer}");
            let next = call(
                &mut h,
                "operator",
                "policy.get",
                &json!({"swarm_id": SWARM}),
            );
            assert!(next.is_ok(), "step {at}: {answer}, then {next:?}");
            let p = open(Value::Null, "again");
            let _ = h.approve("operator", "session.open", &p);
            let next = call(&mut h, "operator", "session.open", &p);
            assert_ne!(next, Err("corrupt_store".into()), "step {at}: {answer}");
            assert!(h.service.is_served(&swarm), "step {at}: {answer}");
            (reached, answer)
        });
        assert_eq!(answers, BTreeSet::from([before, after]));
    }

    /// The import of a switch to `kernel` gives a member the epoch after its latest session. In a
    /// Swarm that an older kernel handed back that one is still open, and the revocation of its
    /// driver ends it.
    #[test]
    fn a_switch_beside_a_revocation_stops_no_swarm() {
        let member = |id: &str| json!({"member_id": id, "role_id": "boss", "pool": "p"});
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let mut policy = json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": []}],
            "members": [member("lead"), member("gen")],
            "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30}});
        policy["members"][1]["parent_member_id"] = json!("lead");
        let mut kept = policy.clone();
        kept["members"].as_array_mut().unwrap().pop();
        let kept: PolicyWire = serde_json::from_value(kept).unwrap();
        let session = |id: &str, member: &str| json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy,
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "driver": driver(DRV), "other": driver(OTHER)},
            "passphrases": ["operator"],
            "authority": {SWARM: {"authority": "native", "native_mode": "off", "mode_revision": 2}},
            "sessions": [session(LEAD, "lead"), session(GEN, "gen")]
        }))
        .unwrap();
        let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
        let begin = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "kernel",
            "expected_mode_revision": 2, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 0, "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
            "manifest_digest": none.as_str(), "manifest_count": 0, "import": ["gen"],
            "parentless_generated": [],
            "placement": {"project_ref": "p", "workspace_ref": "w"},
            "resulting_policy_digest": kept.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [OTHER], "last_native_seq": 0});
        let method = "paseo.swarm.mode.begin";
        h.approve("operator", method, &begin).unwrap();
        h.service.store_mut().seed_switches().unwrap();
        let t = call(&mut h, "operator", method, &begin).unwrap();
        let bind = |m: &str| json!({"member_id": m, "driver_id": OTHER, "binding": {"kind": "paseo", "handle": m}});
        let commit = json!({"operation_id": "commit", "transition_id": t["transition_id"],
            "bindings": [bind("lead"), bind("gen")]});
        let ready = h.prepared().unwrap();

        let swarm = SWARM.parse().unwrap();
        let answers = at_steps(&ready, 5, |mut h, at| {
            h.faults.hook("never", || {});
            let left = Arc::new(AtomicU64::new(0));
            let handler = revoke_at(&left, Command::of(&h));
            h.service.store_mut().at_each_step(handler).unwrap();
            left.store(at, Ordering::Relaxed);
            let r = call(&mut h, "operator", "paseo.swarm.mode.commit", &commit);
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            assert!(h.service.is_served(&swarm), "step {at}: {r:?}");
            if r.is_err() {
                // The write met the newer state, and the next try starts from it.
                let again = call(&mut h, "operator", "paseo.swarm.mode.commit", &commit);
                assert!(again.is_ok(), "step {at}: {r:?}, then {again:?}");
            }
            let r = r.map(|r| {
                let of = |s: &Value| s["session"]["epoch"].clone();
                (r["sessions"].as_array().unwrap().iter().map(of)).collect::<Vec<_>>()
            });
            let next = json!({"swarm_id": SWARM});
            let next = call(&mut h, "operator", "paseo.swarm.mode.get", &next);
            assert!(next.is_ok(), "step {at}: {r:?}, then {next:?}");
            (reached, format!("{r:?}"))
        });
        println!("{answers:?}");
        assert!(
            answers.contains("Ok([Number(2), Number(2)])"),
            "{answers:?}"
        );
        assert!(
            !answers.iter().any(|a| a.contains("corrupt")),
            "{answers:?}"
        );
    }

    /// All reads of a request see one commit up to a write, and all reads after it a newer one.
    #[test]
    fn a_request_reads_one_commit_until_it_writes() {
        let (swarm, member) = (SWARM.parse().unwrap(), "lead".parse().unwrap());
        for writes in [false, true] {
            let mut h = world();
            let command = Command::of(&h);
            let store = h.service.store_mut();
            let over = |store: &SqliteStore| {
                let found = store.latest_session(&swarm, &member).unwrap();
                found.unwrap().ended.is_some()
            };
            assert!(!store.read_together(true));
            assert!(!over(store));
            assert!(command.run());
            assert!(!over(store), "another commit in the same request");
            if writes {
                store.hold_writes().unwrap();
                assert!(over(store), "the write is on the newest commit");
                store.release_writes(true).unwrap();
                assert!(over(store));
            }
            assert!(store.read_together(false));
            assert!(over(store), "the next request");
        }
    }

    /// A read whose transaction does not begin or end is refused as unavailable. That is no
    /// damage, and nothing stays open: the next read sees the newest commit.
    #[test]
    fn a_read_that_cannot_begin_or_end_leaves_nothing_open() {
        let ready = world().prepared().unwrap();
        let (swarm, member) = (SWARM.parse().unwrap(), "lead".parse().unwrap());
        // The steps of one read, with the begin and the end of its transaction.
        let mut h = ready.copy().unwrap();
        let count = h.service.store_mut().count_steps().unwrap();
        let _ = h.service.store().latest_session(&swarm, &member);
        let whole = count.load(Ordering::Relaxed);
        for together in [false, true] {
            let answers = at_steps(&ready, 1, |mut h, at| {
                let command = Command::of(&h);
                let left = Arc::new(AtomicU64::new(0));
                let stop = Arc::clone(&left);
                let store = h.service.store_mut();
                // From this step on, everything fails until the test ends that.
                let handler = move || match stop.load(Ordering::Relaxed) {
                    0 => false,
                    1 => true,
                    n => {
                        stop.store(n.wrapping_sub(1), Ordering::Relaxed);
                        false
                    }
                };
                store.at_each_step(handler).unwrap();
                let read = |store: &SqliteStore| {
                    let found = store.latest_session(&swarm, &member);
                    found.map(|s| s.unwrap().ended.is_some())
                };
                left.store(at, Ordering::Relaxed);
                store.read_together(together);
                let found = [read(store), read(store)];
                store.read_together(false);
                let reached = left.swap(0, Ordering::Relaxed) == 1;
                assert_eq!(store.take_damage(), BTreeSet::new(), "step {at}: {found:?}");
                if !together {
                    assert_eq!(found[0].is_ok(), at > whole, "step {at} of {whole}");
                }
                assert!(command.run());
                assert_eq!(read(store), Ok(true), "step {at}: {found:?}");
                (reached, format!("{found:?}"))
            });
            let (read, not) = ("Ok(false)", "Err(Unavailable)");
            let all = [[read, read], [read, not], [not, not]];
            let all = all.map(|[a, b]| format!("[{a}, {b}]"));
            assert_eq!(answers, BTreeSet::from(all), "together: {together}");
        }
    }

    /// As above, but only one step fails. The read is refused also when the rest of it could go
    /// on, and no transaction is open after the error, not even until the next read.
    #[test]
    fn a_read_refused_once_leaves_nothing_open() {
        let ready = world().prepared().unwrap();
        let (swarm, member) = (SWARM.parse().unwrap(), "lead".parse().unwrap());
        for together in [false, true] {
            let answers = at_steps(&ready, 1, |mut h, at| {
                let command = Command::of(&h);
                let store = h.service.store_mut();
                let stop = store.stop_at_step().unwrap();
                stop.store(at, Ordering::Relaxed);
                store.read_together(together);
                let found = store.latest_session(&swarm, &member);
                store.read_together(false);
                let reached = stop.swap(0, Ordering::Relaxed) == 0;
                // The end of a request is after its answer.
                assert!(
                    found.is_err() == reached || together,
                    "step {at}: {found:?}"
                );
                assert_eq!(store.take_damage(), BTreeSet::new(), "step {at}");
                assert!(command.run());
                // It has to wait for whoever still reads an older commit.
                let db = Connection::open(command.dir.join("ledger.sqlite3")).unwrap();
                db.busy_timeout(std::time::Duration::ZERO).unwrap();
                let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
                let busy: i64 = db.query_row(sql, [], |r| r.get(0)).unwrap();
                assert_eq!(busy, 0, "step {at}: a transaction is still open");
                (reached, format!("{:?}", found.map(|s| s.is_some())))
            });
            let all = ["Ok(true)", "Err(Unavailable)"].map(String::from);
            assert_eq!(answers, BTreeSet::from(all), "together: {together}");
        }
    }

    /// A read inside another one ends nothing, also when it panics, and neither leaves the
    /// outer one open for good.
    #[test]
    fn a_nested_read_that_panics_puts_back_what_was_before() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let h = world();
        let store = h.service.store();
        let panics = || {
            let read = || store.as_one_read(|| -> () { panic!("in a nested read") });
            assert!(catch_unwind(AssertUnwindSafe(read)).is_err());
        };
        store.as_one_read(|| {
            panics();
            assert!(store.read_together(true), "the outer read has ended");
        });
        assert!(!store.read_together(false), "the outer read goes on");
        panics();
        assert!(!store.read_together(false), "a read that panicked goes on");
    }
}
