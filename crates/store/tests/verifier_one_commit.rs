//! H1-GROWTH-2 (verifier): what one commit for a start, a request and a pass over the sessions
//! promises, beside what `one_commit.rs` and `growth.rs` have.
//!
//! - `principal rotate --leaked` in another process ends what a driver asked for while a kernel
//!   starts. A sound ledger opens, and nothing in it is damage.
//! - One pass over the sessions answers and marks as one lookup for each member does, whatever
//!   is broken in a row, also when the damage comes while the ledger is open.
//! - A request that fails at any step leaves no read open: the ledger file can be shortened, and
//!   the next request meets a revocation that another process commits.
//!
//! Everything is placed by steps of SQLite's virtual machine, and nothing by time.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::{MemberId, SwarmId};
    use swarm_kernel_core::traits::{
        ControlStore as _, DamageStore as _, Lookups, NoFaults, PrincipalRef, PrincipalStore as _,
        WallMs,
    };
    use swarm_kernel_server::auth::commit_leaked;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MEMBERS: [&str; 3] = ["lead", "alice", "bob"];

    /// Two Swarms, in which every member has a session of the driver. The
    /// driver also asked for a new member, which has no session yet, and sent a message.
    fn world() -> Prepared {
        let both = [SWARM, OTHER];
        let member = |m: &&str| json!({"member_id": m, "role_id": "r", "pool": "p"});
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut sessions = Vec::new();
        for (s, swarm) in both.iter().enumerate() {
            for (n, m) in MEMBERS.iter().enumerate() {
                sessions.push(json!({"swarm_id": swarm, "member_id": m, "driver_id": DRV,
                    "session_id": format!("sess_{s}{n}23456789ABCDEFGHJKMNPQRS"), "epoch": 1}));
            }
        }
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "r", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": MEMBERS.iter().map(member).collect::<Vec<_>>(),
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["p"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": both},
                "driver": {"kind": "driver", "id": DRV, "scopes": both, "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: kernel, OTHER: kernel},
            "sessions": sessions
        }))
        .unwrap();
        // What the driver asked for with its token: a new member and a message.
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let driver = h.caller("driver").unwrap().on(ConnectionId(1));
        let mut done = |method: &str, p: Value| {
            let r = h.call(&driver, method, &p);
            let ok = r.ok().cloned();
            Value::Object(ok.unwrap_or_else(|| panic!("{method}: {:?}", r.code())))
        };
        done(
            "driver.attach",
            json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "attach"}),
        );
        let lead = json!({"session_id": "sess_0023456789ABCDEFGHJKMNPQRS", "epoch": 1});
        done(
            "member.spawn",
            json!({"swarm_id": SWARM, "parent": lead, "member_id": "helper",
                "binding_kind": "paseo", "pool": "p", "grants": [], "replay_key": "helper",
                "request_digest": digest("a"), "launch_digest": digest("b"),
                "prompt_digest": digest("c"), "operation_id": "spawn"}),
        );
        done(
            "message.send",
            json!({"swarm_id": SWARM, "from": lead, "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "m"}),
        );
        h.service.store_mut().seed_switches().unwrap();
        h.prepared().unwrap()
    }

    fn driver() -> PrincipalRef {
        PrincipalRef::Driver(DRV.parse().unwrap())
    }

    fn sql(dir: &Path) -> Connection {
        let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
        db.busy_timeout(std::time::Duration::ZERO).unwrap();
        db
    }

    /// `principal rotate --leaked` for the driver on a connection of its own, or `false` while
    /// somebody writes.
    fn rotate_leaked(dir: &Path) -> bool {
        if sql(dir).execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
            return false;
        }
        let mut store = SqliteStore::open_to_revoke(dir, Arc::new(NoFaults), false).unwrap();
        let random = SeededRandom::new(9);
        commit_leaked(&mut store, &random, &driver(), &[5; 32], WallMs(NOW)).unwrap();
        true
    }

    /// Rotates once, as soon as `left` more steps are done and nobody writes.
    fn at_step(left: &Arc<AtomicU64>, dir: PathBuf) -> impl FnMut() -> bool + Send + 'static {
        let left = Arc::clone(left);
        move || {
            match left.load(Ordering::Relaxed) {
                0 => {}
                1 => left.store(u64::from(!rotate_leaked(&dir)), Ordering::Relaxed),
                n => left.store(n.wrapping_sub(1), Ordering::Relaxed),
            }
            false
        }
    }

    #[test]
    fn a_start_beside_a_rotation_with_leaked_finds_no_damage() {
        let ready = world();
        let mut ended = BTreeSet::new();
        for at in (1..).step_by(7) {
            let h = ready.copy().unwrap();
            let dir: PathBuf = h.service.store().dir().unwrap().to_owned();
            let left = Arc::new(AtomicU64::new(at));
            let handler = at_step(&left, dir.clone());
            let store = SqliteStore::open_to_serve_with(&dir, Arc::new(NoFaults), handler);
            let store = store.unwrap_or_else(|e| panic!("step {at}: {e:?}"));
            assert_eq!(store.take_damage(), BTreeSet::new(), "step {at}");
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            drop(store);
            // The rotation did end that, or this test would show nothing.
            let count = "SELECT (SELECT count(*) FROM lineage WHERE state = 'terminated')
                 + (SELECT count(*) FROM intents WHERE state = 'cancelled')
                 + (SELECT count(*) FROM deliveries WHERE state = 'expired')";
            let over: i64 = sql(&dir).query_row(count, [], |r| r.get(0)).unwrap();
            ended.insert((reached, over));
            if !reached {
                break;
            }
        }
        assert_eq!(ended, BTreeSet::from([(true, 3), (false, 0)]));
    }

    /// What the store says and marks when it looks for `asked` in one pass, or one by one.
    fn found(store: &mut SqliteStore, how: Lookups, asked: &[&MemberId], pass: bool) -> String {
        let swarm: SwarmId = SWARM.parse().unwrap();
        store.look_up(how);
        let found: Result<Vec<_>, _> = if pass {
            store.current_sessions(&swarm, asked)
        } else {
            (asked.iter())
                .map(|m| store.current_session(&swarm, m))
                .collect()
        };
        format!("{found:?}, {:?}", store.take_damage())
    }

    #[test]
    fn one_pass_over_the_sessions_says_what_each_lookup_says() {
        const TABLE: &str = "name = 'sessions' AND type = 'table'";
        let ready = world();
        let asked: Vec<MemberId> = (["bob", "lead", "nobody", "lead"].iter())
            .map(|m| m.parse().unwrap())
            .collect();
        let asked: Vec<&MemberId> = asked.iter().collect();
        let mut changes = vec![String::new()];
        let columns = "session_id swarm_id member epoch driver binding suspended";
        for column in columns.split(' ') {
            for value in ["NULL", "x'00ff'", "'x'", "-1", "1.5", "'alice'"] {
                // One of the first member asked for, one of nobody asked for, one of the other
                // Swarm.
                for (swarm, member) in [(SWARM, "bob"), (SWARM, "alice"), (OTHER, "bob")] {
                    changes.push(format!(
                        "UPDATE sessions SET {column} = {value}
                         WHERE swarm_id = '{swarm}' AND member = '{member}'"
                    ));
                }
            }
        }
        // Two sessions of one member, the first, the second or none of them broken.
        for broken in ["0", "1", "(SELECT max(rowid) FROM sessions)"] {
            changes.push(format!(
                "INSERT INTO sessions SELECT 'sess_9923456789ABCDEFGHJKMNPQRS', swarm_id, 'lead',
                     epoch, driver, binding, suspended
                 FROM sessions WHERE swarm_id = '{SWARM}' AND member = 'bob';
                 UPDATE sessions SET epoch = 'x' WHERE rowid = {broken}"
            ));
        }
        let mut seen = BTreeSet::new();
        for change in &changes {
            for how in [Lookups::Indexed, Lookups::Tables] {
                let h = ready.copy().unwrap();
                let dir = h.service.store().dir().unwrap().to_owned();
                let open = || SqliteStore::open_to_revoke(&dir, Arc::new(NoFaults), false);
                let [mut single, mut pass] = [open().unwrap(), open().unwrap()];
                // The table takes every value while this has no constraint.
                let was: String = {
                    let db = sql(&dir);
                    let select = format!("SELECT sql FROM sqlite_schema WHERE {TABLE}");
                    let was: String = db.query_row(&select, [], |r| r.get(0)).unwrap();
                    let lax = was.replace(" NOT NULL", "").replace("STRICT", "");
                    write_schema(&db, TABLE, &lax);
                    was
                };
                let db = sql(&dir);
                db.execute_batch("PRAGMA ignore_check_constraints=ON; PRAGMA foreign_keys=OFF")
                    .unwrap();
                db.execute_batch(change).unwrap();
                write_schema(&sql(&dir), TABLE, &was);
                let one = found(&mut single, how, &asked, false);
                assert_eq!(
                    found(&mut pass, how, &asked, true),
                    one,
                    "{how:?}: {change}"
                );
                seen.insert(one);
            }
        }
        // Without damage, damage of a member that was asked for, and of one that was not.
        let is = |start: &str, end: &str| {
            let fits = |s: &&String| s.starts_with(start) && s.ends_with(end);
            seen.iter().any(|s| fits(&s))
        };
        assert!(is("Ok", "{}") && is("Err", "}"), "{seen:?}");
    }

    fn write_schema(db: &Connection, table: &str, to: &str) {
        db.execute_batch("PRAGMA writable_schema=ON").unwrap();
        let update = format!("UPDATE sqlite_schema SET sql = ?1 WHERE {table}");
        assert_eq!(db.execute(&update, [to]).unwrap(), 1);
    }

    type H = Harness<SqliteStore>;

    /// The caller as the transport makes it: it knows the epoch of its credential.
    fn caller(h: &H, who: &str) -> Caller {
        let mut c = h.caller(who).unwrap().on(ConnectionId(1));
        let of = h.service.store().live_principal(&c.principal).unwrap();
        c.credential_epoch = Some(of.unwrap().epoch);
        c
    }

    fn ask(h: &mut H, c: &Caller, method: &str, p: &Value) -> String {
        let r = h.call(c, method, p);
        r.ok()
            .map_or_else(|| r.code().unwrap().to_owned(), |_| "ok".to_owned())
    }

    /// A request that reads several tables shows the ledger before the rotation or after it, and
    /// not some of each.
    #[test]
    fn an_answer_beside_a_rotation_with_leaked_is_of_one_commit() {
        let ready = world();
        let p = json!({"swarm_id": SWARM});
        let status = |h: &mut H, c: &Caller| {
            let r = h.call(c, "swarm.status", &p);
            Value::Object(r.ok().unwrap().clone()).to_string()
        };
        let mut h = ready.copy().unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        let operator = caller(&h, "operator");
        let before = status(&mut h, &operator);
        assert!(rotate_leaked(&dir));
        let after = status(&mut h, &operator);
        assert_ne!(before, after);
        let mut answers = BTreeSet::new();
        for at in (1..).step_by(5) {
            let mut h = ready.copy().unwrap();
            let dir = h.service.store().dir().unwrap().to_owned();
            // The events of the command do not name the caller of the request.
            h.faults.hook("never", || {});
            let left = Arc::new(AtomicU64::new(0));
            let handler = at_step(&left, dir);
            h.service.store_mut().at_each_step(handler).unwrap();
            left.store(at, Ordering::Relaxed);
            let answer = status(&mut h, &operator);
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            assert!(
                [&before, &after].contains(&&answer),
                "step {at}: {answer}\nbefore: {before}\nafter: {after}"
            );
            answers.insert(answer);
            if !reached {
                break;
            }
        }
        // The rotation came before the first read as well as after it.
        assert_eq!(answers, BTreeSet::from([before, after]));
    }

    #[test]
    fn a_request_that_fails_at_any_step_leaves_no_read_open() {
        let ready = world();
        let p = json!({"swarm_id": SWARM});
        for method in ["message.list", "swarm.status", "intent.list"] {
            let mut answers = BTreeSet::new();
            for at in (1..).step_by(3) {
                let mut h = ready.copy().unwrap();
                let dir = h.service.store().dir().unwrap().to_owned();
                let [operator, driver] = ["operator", "driver"].map(|w| caller(&h, w));
                let stop = h.service.store_mut().stop_at_step().unwrap();
                stop.store(at, Ordering::Relaxed);
                let answer = ask(&mut h, &operator, method, &p);
                let reached = stop.swap(0, Ordering::Relaxed) == 0;
                assert!(rotate_leaked(&dir), "{method}, step {at}: {answer}");
                let truncate = "PRAGMA wal_checkpoint(TRUNCATE)";
                let busy: i64 = sql(&dir).query_row(truncate, [], |r| r.get(0)).unwrap();
                assert_eq!(
                    busy, 0,
                    "{method}, step {at}: a read is open after {answer}"
                );
                let next = ask(&mut h, &driver, "driver.intents", &p);
                assert_eq!(next, "unauthenticated", "{method}, step {at}: {answer}");
                let served = [SWARM, OTHER].map(|s| h.service.is_served(&s.parse().unwrap()));
                assert_eq!(served, [true; 2], "{method}, step {at}: {answer}");
                answers.insert(answer);
                if !reached {
                    break;
                }
            }
            assert_eq!(
                answers,
                BTreeSet::from(["busy", "internal", "ok"].map(String::from))
            );
        }
    }
}
