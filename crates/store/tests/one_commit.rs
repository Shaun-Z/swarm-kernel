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
        WallMs,
    };
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom, forms};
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

    fn one(h: &H, sql: &str) -> String {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        db.query_row(sql, [], |r| r.get(0)).unwrap()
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

    /// The operator approves that a live member is taken over, and `principal rotate --leaked`
    /// ends it at any step of the request. The request never brings back a member that had ended
    /// before its write (SPEC §12.4 "Bound facts").
    #[test]
    fn an_approval_never_brings_back_who_ends_beside_it() {
        for authority in ["kernel", "native"] {
            no_approval_brings_back(authority);
        }
    }

    fn no_approval_brings_back(authority: &str) {
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let mut h = world();
        let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
            "member_id": "kid", "binding_kind": "paseo", "pool": "p", "grants": [],
            "replay_key": "kid", "request_digest": digest("a"), "launch_digest": digest("b"),
            "prompt_digest": digest("c"), "operation_id": "kid"});
        call(&mut h, "driver", "member.spawn", &p).unwrap();
        let stored = h.service.store().policy(&SWARM.parse().unwrap()).unwrap();
        let mut policy: Value = serde_json::from_slice(&stored.unwrap().policy).unwrap();
        let kid = json!({"member_id": "kid", "role_id": "boss", "pool": "p"});
        policy["members"].as_array_mut().unwrap().push(kid);
        let mut p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("d"),
            "policy": policy, "operation_id": "commit"});
        if authority == "kernel" {
            p["plan"] = json!([]);
        }
        // As after a switch, as far as the commit reads it.
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let native = "UPDATE swarm_authority SET authority = ?1";
        let db = Connection::open(file).unwrap();
        assert_eq!(db.execute(native, [authority]).unwrap(), 1);
        drop(db);
        h.approve("operator", "policy.commit", &p).unwrap();
        let ready = h.prepared().unwrap();
        let answers = at_steps(&ready, 13, |mut h, at| {
            // The events of the command do not name the caller of the request.
            h.faults.hook("never", || {});
            let left = Arc::new(AtomicU64::new(0));
            // 1 when the command ended `kid` and no commit had named it before.
            let ended = Arc::new(AtomicU64::new(0));
            let (counter, seen) = (Arc::clone(&left), Arc::clone(&ended));
            let dir = h.service.store().dir().unwrap().to_owned();
            let command = move || {
                let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
                db.busy_timeout(std::time::Duration::ZERO).unwrap();
                if db.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
                    return false;
                }
                let revision = "SELECT revision FROM policies";
                let revision: i64 = db.query_row(revision, [], |r| r.get(0)).unwrap();
                let faults = Arc::new(NoFaults);
                let mut store = SqliteStore::open_beside_damage(&dir, faults, false).unwrap();
                let who = PrincipalRef::Driver(DRV.parse().unwrap());
                let done = store.rotate_leaked(&who, [9; 32], WallMs(NOW + 1), &forms());
                let ends = done.unwrap().unwrap().total.members_terminated;
                seen.store(u64::from(revision == 1 && ends == 1), Ordering::Relaxed);
                true
            };
            let handler = move || {
                match counter.load(Ordering::Relaxed) {
                    0 => {}
                    1 => counter.store(u64::from(!command()), Ordering::Relaxed),
                    n => counter.store(n.wrapping_sub(1), Ordering::Relaxed),
                }
                false
            };
            h.service.store_mut().at_each_step(handler).unwrap();
            left.store(at, Ordering::Relaxed);
            let answer = call(&mut h, "operator", "policy.commit", &p);
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            let answer = answer.map_or_else(|e| e, |_| "ok".to_owned());
            let ended = ended.load(Ordering::Relaxed) == 1;
            assert_eq!(answer != "ok", ended, "{authority} step {at}: {answer}");
            (reached, answer)
        });
        // `forbidden` is `approval_required`.
        let expected = ["forbidden", "ok"].map(str::to_owned);
        assert_eq!(answers, BTreeSet::from(expected), "{authority}");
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

    // ------------------------------------------------ what a write rests on is still so

    /// Asks `ask` with the revocation at each `stride`-th step, runs the command afterwards if it
    /// did not fit in, and `check`s what is left. Returns every different answer.
    fn write_beside_a_revocation(
        ready: &Prepared,
        stride: u64,
        ask: impl Fn(&mut H) -> String + Sync,
        check: impl Fn(&mut H, &str) + Sync,
    ) -> BTreeSet<String> {
        at_steps(ready, stride, |mut h, at| {
            h.faults.hook("never", || {});
            let left = Arc::new(AtomicU64::new(0));
            let handler = revoke_at(&left, Command::of(&h));
            h.service.store_mut().at_each_step(handler).unwrap();
            left.store(at, Ordering::Relaxed);
            let answer = ask(&mut h);
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            if !reached {
                assert!(Command::of(&h).run(), "step {at}: the kernel kept the lock");
            }
            check(&mut h, &format!("step {at}: {answer}"));
            (reached, answer)
        })
    }

    fn count(h: &H, sql: &str) -> i64 {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        db.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// SPEC §15.4 "Stale resets end with it": also when the session ends while the request for the
    /// reset runs.
    #[test]
    fn no_reset_waits_for_a_session_that_is_over() {
        let h = world();
        let (swarm, member) = (SWARM.parse().unwrap(), "gen".parse().unwrap());
        let gen_ = h
            .service
            .store()
            .latest_session(&swarm, &member)
            .unwrap()
            .unwrap();
        let session = json!({"session_id": gen_.session_id.to_string(), "epoch": 1});
        let p = json!({"swarm_id": SWARM, "member_id": "gen", "expected_session": session,
            "replay_key": "again", "operation_id": "reset"});
        let ready = h.prepared().unwrap();
        let ask = |h: &mut H| match call(h, "operator", "member.reset", &p) {
            Ok(_) => "ok".to_owned(),
            Err(code) => code,
        };
        let answers = write_beside_a_revocation(&ready, 3, ask, |h, step| {
            assert_eq!(count(h, STRANGE_RESETS), 0, "{step}");
        });
        println!("{answers:?}");
        assert!(answers.contains("ok"));
        assert!(!answers.contains("unavailable"), "{answers:?}");
    }

    /// The human's approval for this one request, and the caller sends it.
    fn approved(h: &mut H, method: &str, p: &Value) -> String {
        h.approve("operator", method, p).unwrap();
        match call(h, "operator", method, p) {
            Ok(_) => "ok".to_owned(),
            Err(code) => code,
        }
    }

    const STRANGE_RESETS: &str = "SELECT count(*) FROM intents AS i WHERE i.kind = 'reset'
        AND i.state NOT IN ('done', 'failed', 'cancelled') AND NOT EXISTS
        (SELECT 1 FROM sessions AS s WHERE s.session_id = i.expected_session)";
    const UNMARKED: &str = "SELECT count(*) FROM deliveries AS d WHERE d.state = 'dispatching' OR
        d.state IN ('queued', 'uncertain') AND d.outcome_unknown = 1 AND d.stranded = 0
        AND NOT EXISTS (SELECT 1 FROM sessions AS s WHERE s.member = d.recipient)";
    /// A stranded delivery waits for no lease, so such a row counts as damaged.
    const WAITS_STRANDED: &str =
        "SELECT count(*) FROM deliveries WHERE state = 'queued' AND stranded = 1";

    /// The same for the reset of an Apply plan (SPEC §14.8).
    #[test]
    fn no_reset_of_a_plan_waits_for_a_session_that_is_over() {
        let h = world();
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let stored = h.service.store().policy(&SWARM.parse().unwrap()).unwrap();
        let stored = stored.unwrap();
        let policy: PolicyWire = serde_json::from_slice(&stored.policy).unwrap();
        let p = json!({"swarm_id": SWARM, "expected_revision": stored.revision,
            "digest": digest("d"), "policy": policy, "operation_id": "commit",
            "publication": {"publication_digest": digest("e"), "binding_kind": "paseo",
                "replay_key": "publication"},
            "plan": [{"action": "reset", "member_id": "lead", "binding_kind": "paseo",
                "expected_session": {"session_id": LEAD, "epoch": 1},
                "launch_digest": digest("b"), "prompt_digest": digest("c"),
                "replay_key": "plan"}]});
        let ready = h.prepared().unwrap();
        let ask = |h: &mut H| approved(h, "policy.commit", &p);
        let answers = write_beside_a_revocation(&ready, 7, ask, |h, step| {
            assert_eq!(count(h, STRANGE_RESETS), 0, "{step}");
        });
        // The plan names a session that is over.
        let all = ["ok", "invalid_params"].map(String::from);
        assert_eq!(answers, BTreeSet::from(all));
    }

    /// A `requeue` rests on the session of the recipient as well.
    #[test]
    fn a_requeue_beside_a_revocation_strands_its_delivery() {
        let mut h = world();
        call(&mut h, "driver", "driver.lease", &json!({"max": 1})).unwrap();
        h.clock.advance(10 * 60_000);
        h.service.tick().unwrap();
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        let sql = "SELECT delivery_id, state FROM deliveries";
        let (id, state): (String, String) =
            (db.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))).unwrap();
        assert_eq!(state, "uncertain");
        drop(db);
        let p = json!({"swarm_id": SWARM, "delivery_id": id, "action": "requeue",
            "accept_duplicate": true, "operation_id": "requeue"});
        let ready = h.prepared().unwrap();
        // Also the request that loses the race is told why, because it is run again.
        let ask = |h: &mut H| {
            h.approve("operator", "delivery.resolve", &p).unwrap();
            let c = h.caller("operator").unwrap().on(ConnectionId(1));
            let r = h.call(&c, "delivery.resolve", &p);
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let reason = raw["error"]["data"]["reason"].as_str();
            r.code()
                .map_or("ok".to_owned(), |code| format!("{code} {reason:?}"))
        };
        let answers = write_beside_a_revocation(&ready, 3, ask, |h, step| {
            assert_eq!(count(h, UNMARKED), 0, "{step}");
            assert_eq!(count(h, WAITS_STRANDED), 0, "{step}");
        });
        let all = ["ok", "conflict Some(\"owner_changed\")"].map(String::from);
        assert_eq!(answers, BTreeSet::from(all));
    }

    /// SPEC §8: a session that is only suspended may be accepted again, so its message may wait.
    #[test]
    fn a_suspended_sender_has_not_lost_its_right() {
        let mut h = world();
        call(&mut h, "driver", "driver.lease", &json!({"max": 1})).unwrap();
        h.clock.advance(10 * 60_000);
        h.service.tick().unwrap();
        let id = one(&h, "SELECT delivery_id FROM deliveries");
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let suspend = "UPDATE sessions SET suspended = 1 WHERE member = 'lead'";
        let db = Connection::open(file).unwrap();
        assert_eq!(db.execute(suspend, []).unwrap(), 1);
        let p = json!({"swarm_id": SWARM, "delivery_id": id, "action": "requeue",
            "accept_duplicate": true, "operation_id": "requeue"});
        assert_eq!(approved(&mut h, "delivery.resolve", &p), "ok");
        let leased = call(&mut h, "driver", "driver.lease", &json!({"max": 1})).unwrap();
        assert_eq!(leased["leases"], json!([]));
        assert_eq!(one(&h, "SELECT state FROM deliveries"), "queued");
    }

    /// The driver refuses a message for now that an earlier driver may have handed over.
    #[test]
    fn a_refusal_for_now_beside_a_revocation_strands_its_delivery() {
        let mut h = world();
        call(&mut h, "driver", "driver.lease", &json!({"max": 1})).unwrap();
        h.clock.advance(10 * 60_000);
        h.service.tick().unwrap();
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        let sql = "SELECT delivery_id FROM deliveries";
        let id: String = db.query_row(sql, [], |r| r.get(0)).unwrap();
        drop(db);
        let p = json!({"swarm_id": SWARM, "delivery_id": id, "action": "requeue",
            "accept_duplicate": true, "operation_id": "requeue"});
        assert_eq!(approved(&mut h, "delivery.resolve", &p), "ok");
        let leased = call(&mut h, "driver", "driver.lease", &json!({"max": 1})).unwrap();
        assert_eq!(leased["leases"].as_array().unwrap().len(), 1);
        let p = json!({"delivery_id": id, "lease_epoch": 2,
            "outcome": {"kind": "refused", "retryable": true}});
        let ready = h.prepared().unwrap();
        let ask = |h: &mut H| match call(h, "driver", "driver.report", &p) {
            Ok(r) => r["state"].as_str().unwrap().to_owned(),
            Err(code) => code,
        };
        let answers = write_beside_a_revocation(&ready, 3, ask, |h, step| {
            // One whose lease is open is looked at when that ends.
            let waits = "SELECT count(*) FROM deliveries WHERE state = 'queued'
                AND recipient NOT IN (SELECT member FROM sessions)";
            assert_eq!(count(h, waits), 0, "{step}");
        });
        // The driver that reports is the one that is revoked, and its write sees that.
        let all = ["queued", "unauthenticated"].map(String::from);
        assert_eq!(answers, BTreeSet::from(all));
    }

    /// SPEC §15.9: a lease that ends after the session of the recipient strands the delivery.
    #[test]
    fn a_lease_that_ends_beside_a_revocation_strands_its_delivery() {
        let mut h = world();
        let leased = call(&mut h, "driver", "driver.lease", &json!({"max": 1})).unwrap();
        assert_eq!(leased["leases"].as_array().unwrap().len(), 1);
        let ready = h.prepared().unwrap();
        let answers = write_beside_a_revocation(
            &ready,
            3,
            |h| {
                h.clock.advance(60 * 60_000);
                format!("{}", h.service.tick().is_ok())
            },
            |h, step| {
                h.service.tick().unwrap();
                assert_eq!(count(h, UNMARKED), 0, "{step}");
            },
        );
        assert_eq!(answers, BTreeSet::from(["true".to_owned()]));
    }

    /// The write that meets the revocation is refused, and the same pass ends the lease of the
    /// driver that is gone. The lease of another delivery ends in that pass as well.
    #[test]
    fn a_lease_that_meets_a_revocation_holds_up_no_other() {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack"]})
        };
        let member = |id: &str| json!({"member_id": id, "role_id": "boss", "pool": "p"});
        let session = |id: &str, member: &str, driver: &str| json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("lead"), member("bob")],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": driver(DRV), "other": driver(OTHER)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [session(LEAD, "lead", DRV), session(GEN, "bob", OTHER)]
        }))
        .unwrap();
        for (who, from, to) in [("driver", LEAD, "bob"), ("other", GEN, "lead")] {
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{who}")});
            call(&mut h, who, "driver.attach", &attach).unwrap();
            let send = json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": who});
            call(&mut h, who, "message.send", &send).unwrap();
        }
        for who in ["driver", "other"] {
            let leased = call(&mut h, who, "driver.lease", &json!({"max": 1})).unwrap();
            assert_eq!(leased["leases"].as_array().unwrap().len(), 1, "{who}");
        }
        h.service.store_mut().seed_switches().unwrap();
        let ready = h.prepared().unwrap();
        let of = |state: &str, to: &str| {
            format!(
                "SELECT count(*) FROM deliveries WHERE state = '{state}' AND recipient = '{to}'"
            )
        };
        let ask = |h: &mut H| {
            h.clock.advance(10 * 60_000);
            h.service.tick().unwrap();
            assert_eq!(
                count(h, &of("uncertain", "bob")),
                1,
                "the lease of the other driver"
            );
            format!("{} still leased", count(h, &of("dispatching", "lead")))
        };
        let answers = write_beside_a_revocation(&ready, 3, ask, |h, step| {
            h.service.tick().unwrap();
            assert_eq!(count(h, &of("uncertain", "lead")), 1, "{step}");
            assert_eq!(count(h, UNMARKED), 0, "{step}");
        });
        assert_eq!(answers, BTreeSet::from(["0 still leased".to_owned()]));
    }

    /// Power goes at both places at once, and neither stops the other.
    #[test]
    fn a_revocation_does_not_stop_a_stop_all() {
        let ready = world().prepared().unwrap();
        for scope in ["stop_all", "remove"] {
            let mut p = json!({"swarm_id": SWARM, "scope": scope, "operation_id": "stop"});
            if scope == "remove" {
                p["target_member_id"] = json!("gen");
            }
            let ask = |h: &mut H| match call(h, "operator", "member.terminate", &p) {
                Ok(_) => "ok".to_owned(),
                Err(code) => code,
            };
            let answers = write_beside_a_revocation(&ready, 3, ask, |h, step| {
                let left = "SELECT count(*) FROM lineage WHERE state <> 'terminated'";
                assert_eq!(count(h, left), 0, "{step}");
            });
            assert_eq!(answers, BTreeSet::from(["ok".to_owned()]), "{scope}");
        }
    }

    /// Another process takes the next number of the lineage before the write of the request, once
    /// or twice.
    fn overtaken(h: &H, times: u32) {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let faults = h.faults.clone();
        h.faults.hook(points::LIFECYCLE, move || {
            let db = Connection::open(&file).unwrap();
            let next = "UPDATE swarm_authority SET lineage_revision = lineage_revision + 1";
            assert_eq!(db.execute(next, []).unwrap(), 1);
            if times > 1 {
                faults.hook(points::LIFECYCLE, move || {
                    assert_eq!(db.execute(next, []).unwrap(), 1);
                });
            }
        });
    }

    /// A request that loses one race is run again and answers for the new state. When it loses the
    /// second one too, the caller is asked to try again, and nothing of either run is stored.
    #[test]
    fn a_request_that_loses_two_races_is_busy() {
        let ready = world().prepared().unwrap();
        let p = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "stop"});
        for (times, answer, left) in [(0, None, 0), (1, None, 0), (2, Some("busy"), 1)] {
            let mut h = ready.copy().unwrap();
            if times > 0 {
                overtaken(&h, times);
            }
            let before = h.faults.hits(points::LIFECYCLE);
            let c = h.caller("operator").unwrap().on(ConnectionId(1));
            let r = h.call(&c, "member.terminate", &p);
            assert_eq!(r.code(), answer, "{times}: {r:?}");
            let runs = h.faults.hits(points::LIFECYCLE) - before;
            assert_eq!(runs, u64::from(times.min(1)) + 1, "{times}");
            let active = "SELECT count(*) FROM lineage WHERE state = 'active'";
            assert_eq!(count(&h, active), left, "{times}");
            let stored = "SELECT count(*) FROM operations WHERE operation_id = 'stop'";
            assert_eq!(count(&h, stored), 1 - left, "{times}");
            // The same request works when nobody is in the way.
            assert!(call(&mut h, "operator", "member.terminate", &p).is_ok());
        }
    }

    /// The same for a reset.
    #[test]
    fn a_reset_that_loses_two_races_is_busy() {
        let ready = world().prepared().unwrap();
        // `gen` was bound with a launch, which a reset needs.
        let sql = "SELECT session_id FROM sessions WHERE member = 'gen'";
        let p = json!({"swarm_id": SWARM, "member_id": "gen", "replay_key": "reset",
            "expected_session": {"session_id": one(&ready.copy().unwrap(), sql), "epoch": 1},
            "operation_id": "reset"});
        for (times, answer, stored) in [(1, "ok", 1), (2, "busy", 0)] {
            let mut h = ready.copy().unwrap();
            overtaken(&h, times);
            let before = h.faults.hits(points::LIFECYCLE);
            let said = call(&mut h, "operator", "member.reset", &p);
            let said = said.map_or_else(|code| code, |_| "ok".to_owned());
            assert_eq!(said, answer, "{times}");
            assert_eq!(h.faults.hits(points::LIFECYCLE) - before, 2, "{times}");
            let resets = "SELECT count(*) FROM intents WHERE kind = 'reset'";
            assert_eq!(count(&h, resets), stored, "{times}");
        }
    }

    /// The lock that a command holds over several writes is given back too.
    #[test]
    fn a_hold_that_stops_gives_the_lock_back() {
        let ready = world().prepared().unwrap();
        let mut stopped = 0;
        for at in 1..200 {
            let mut h = ready.copy().unwrap();
            let stop = h.service.store_mut().stop_at_step().unwrap();
            stop.store(at, Ordering::Relaxed);
            let held = h.service.store_mut().hold_writes();
            stop.swap(0, Ordering::Relaxed);
            if held.is_ok() {
                break;
            }
            stopped += 1;
            let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = Connection::open(file).unwrap();
            db.busy_timeout(std::time::Duration::ZERO).unwrap();
            let free = db.execute_batch("BEGIN IMMEDIATE; ROLLBACK");
            assert!(free.is_ok(), "step {at}: {held:?}, {free:?}");
        }
        assert!(stopped > 0);
    }

    /// The caller's own number that is too old is a `conflict`, and the request is not run again.
    #[test]
    fn an_old_revision_of_the_caller_is_a_conflict() {
        let mut h = world();
        let stored = h.service.store().policy(&SWARM.parse().unwrap()).unwrap();
        let stored = stored.unwrap();
        let policy: PolicyWire = serde_json::from_slice(&stored.policy).unwrap();
        let p = json!({"swarm_id": SWARM, "expected_revision": stored.revision + 1,
            "digest": format!("sha256:{}", "d".repeat(64)), "policy": policy,
            "operation_id": "commit", "plan": []});
        let before = h.faults.hits(points::LIFECYCLE);
        assert_eq!(approved(&mut h, "policy.commit", &p), "conflict");
        assert_eq!(h.faults.hits(points::LIFECYCLE), before);
    }

    /// What a request adds to the audit and to the operations.
    fn stored(h: &H) -> (Vec<String>, i64) {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        let mut events = db.prepare("SELECT kind FROM audit ORDER BY id").unwrap();
        let events = events.query_map([], |r| r.get(0)).unwrap();
        let events = events.map(Result::unwrap).collect();
        (events, count(h, "SELECT count(*) FROM operations"))
    }

    fn a_send(from: &Value, to: &str) -> Value {
        json!({"swarm_id": SWARM, "from": from, "to": to, "thread_id": "t", "summary": "s",
            "body": "b", "idempotency_key": "one more"})
    }

    /// Lead #2355: a request that is refused leaves its event and its mark, and nothing else.
    #[test]
    fn a_refusal_leaves_what_it_always_left() {
        let ready = world().prepared().unwrap();
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        for what in ["a send", "a spawn", "damage", "a stale revision"] {
            let mut h = ready.copy().unwrap();
            let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = Connection::open(file).unwrap();
            let sql = "SELECT session_id FROM sessions WHERE member = 'gen'";
            let of_gen: String = db.query_row(sql, [], |r| r.get(0)).unwrap();
            // It may not send.
            let of_gen = json!({"session_id": of_gen, "epoch": 1});
            let (who, method, p, code, events) = match what {
                "a send" => (
                    "driver",
                    "message.send",
                    a_send(&of_gen, "lead"),
                    "forbidden",
                    vec![],
                ),
                "a spawn" => (
                    "driver",
                    "member.spawn",
                    json!({"swarm_id": SWARM, "member_id": "third",
                        "parent": {"session_id": LEAD, "epoch": 1},
                        "binding_kind": "paseo", "pool": "other", "grants": [], "replay_key": "third",
                        "request_digest": digest("a"), "launch_digest": digest("b"),
                        "prompt_digest": digest("c"), "operation_id": "third"}),
                    "forbidden",
                    vec!["member.spawn"],
                ),
                "damage" => {
                    let broken = "UPDATE sessions SET binding = x'00ff' WHERE member = 'lead'";
                    assert_eq!(db.execute(broken, []).unwrap(), 1);
                    let lead = json!({"session_id": LEAD, "epoch": 1});
                    let p = a_send(&lead, "gen");
                    ("driver", "message.send", p, "corrupt_store", vec![])
                }
                _ => {
                    let stored = h.service.store().policy(&SWARM.parse().unwrap()).unwrap();
                    let stored = stored.unwrap();
                    let policy: PolicyWire = serde_json::from_slice(&stored.policy).unwrap();
                    let p = json!({"swarm_id": SWARM, "expected_revision": stored.revision + 1,
                        "digest": digest("d"), "policy": policy, "operation_id": "commit",
                        "plan": []});
                    h.approve("operator", "policy.commit", &p).unwrap();
                    let used = vec!["operator.grant.consumed"];
                    ("operator", "policy.commit", p, "conflict", used)
                }
            };
            let before = stored(&h);
            let answer = call(&mut h, who, method, &p);
            assert_eq!(answer, Err(code.to_owned()), "{what}");
            let after = stored(&h);
            assert_eq!(after.0[before.0.len()..], events, "{what}");
            assert_eq!(after.1, before.1, "{what}");
            let served = h.service.is_served(&SWARM.parse().unwrap());
            assert_eq!(served, what != "damage", "{what}");
        }
    }

    /// Lead #2355: while somebody else has the lock, a request is told to try again, and nothing
    /// of it is stored.
    #[test]
    fn a_request_that_gets_no_lock_wrote_nothing() {
        let ready = world().prepared().unwrap();
        let lead = json!({"session_id": LEAD, "epoch": 1});
        for (who, method, p) in [
            ("driver", "message.send", a_send(&lead, "gen")),
            ("driver", "driver.lease", json!({"max": 1})),
            (
                "operator",
                "member.terminate",
                json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "stop"}),
            ),
        ] {
            let mut h = ready.copy().unwrap();
            h.service.store().set_busy_timeout_ms(1).unwrap();
            let before = stored(&h);
            let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
            let other = Connection::open(file).unwrap();
            other.execute_batch("BEGIN IMMEDIATE").unwrap();
            let answer = call(&mut h, who, method, &p);
            assert_eq!(answer, Err("busy".to_owned()), "{method}");
            assert_eq!(stored(&h), before, "{method}");
            other.execute_batch("ROLLBACK").unwrap();
            let again = call(&mut h, who, method, &p);
            assert!(again.is_ok(), "{method}: {again:?}");
        }
    }

    /// A write that is interrupted anywhere, also while its transaction begins, gives the lock
    /// back, and the same request works afterwards.
    #[test]
    fn a_write_that_stops_gives_the_lock_back() {
        let ready = world().prepared().unwrap();
        let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1}, "to": "gen",
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "stopped"});
        let answers = at_steps(&ready, 1, |mut h, at| {
            let stop = h.service.store_mut().stop_at_step().unwrap();
            stop.store(at, Ordering::Relaxed);
            let answer = call(&mut h, "driver", "message.send", &p);
            let reached = stop.swap(0, Ordering::Relaxed) == 0;
            let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = Connection::open(file).unwrap();
            db.busy_timeout(std::time::Duration::ZERO).unwrap();
            let free = db.execute_batch("BEGIN IMMEDIATE; ROLLBACK");
            assert!(free.is_ok(), "step {at}: {answer:?}, {free:?}");
            let again = call(&mut h, "driver", "message.send", &p);
            assert!(again.is_ok(), "step {at}: {answer:?}, then {again:?}");
            let sent = "SELECT count(*) FROM messages";
            assert_eq!(count(&h, sent), 2, "step {at}");
            (reached, answer.map_or_else(|e| e, |_| "ok".to_owned()))
        });
        println!("{answers:?}");
        assert!(answers.contains("ok"));
        // Nobody else wrote, so nobody is asked to try again.
        assert!(!answers.contains("busy"), "{answers:?}");
    }
}
