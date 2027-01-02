//! K-WRITE-COMPARE (verifier): a request that runs once more after a lost race still rests on
//! the approval that it used (SPEC §12.4 "Bound facts", §14.13). Two changes come from other
//! processes: one before the first write, one at any step of what follows.
//!
//! The second change is placed by a hook at a step of SQLite's virtual machine, not by time.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{
        ControlStore as _, NoFaults, PrincipalRef, PrincipalStore as _, WallMs,
    };
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::forms;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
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
        world_to_depth(2)
    }

    /// Below `max_depth` a spawn needs an approval.
    fn world_to_depth(max_depth: u64) -> H {
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "p"}],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": max_depth, "allowed_pools": ["p"],
                    "out_of_policy": "propose"}},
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
                    "binding_kind": "paseo", "pool": "p",
                    "grants": [{"capability": "swarm.spawn"}], "replay_key": "gen",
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

    /// The world with one more generated member, `kid`, that has no session yet, and the policy
    /// that takes it over.
    fn world_with_kid() -> (H, Value) {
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
        (h, policy)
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

    /// The first write of the request loses to a change that touches nobody. Then, at any step
    /// of what follows, `principal rotate --leaked` ends the member that the operator has
    /// approved to take over. Nothing brings it back, and nothing of the request is stored.
    #[test]
    fn the_second_run_rests_on_the_same_approval() {
        std::thread::scope(|s| {
            for authority in ["kernel", "native"] {
                s.spawn(move || second_run(authority));
            }
        });
    }

    fn second_run(authority: &str) {
        let (mut h, policy) = world_with_kid();
        let mut p = json!({"swarm_id": SWARM, "expected_revision": 1,
            "digest": format!("sha256:{}", "d".repeat(64)),
            "policy": policy, "operation_id": "commit"});
        if authority == "kernel" {
            p["plan"] = json!([]);
        }
        // As after a switch, as far as the commit reads it.
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        let sql = "UPDATE swarm_authority SET authority = ?1";
        assert_eq!(db.execute(sql, [authority]).unwrap(), 1);
        drop(db);
        h.approve("operator", "policy.commit", &p).unwrap();
        let ready = h.prepared().unwrap();
        let ends = AtomicU64::new(0);
        let stride = std::env::var("STRIDE").map_or(13, |s| s.parse().unwrap());
        let answers = at_steps(&ready, stride, |mut h, at| {
            let dir = h.service.store().dir().unwrap().to_owned();
            let left = Arc::new(AtomicU64::new(0));
            let (start, other) = (Arc::clone(&left), dir.clone());
            h.faults.hook(points::LIFECYCLE, move || {
                let db = Connection::open(other.join("ledger.sqlite3")).unwrap();
                let sql = "UPDATE swarm_authority SET lineage_revision = lineage_revision + 1";
                assert_eq!(db.execute(sql, []).unwrap(), 1);
                start.store(at, Ordering::Relaxed);
            });
            // 1 when the command ended `kid` and no commit had named it before.
            let ended = Arc::new(AtomicU64::new(0));
            let (counter, seen) = (Arc::clone(&left), Arc::clone(&ended));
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
                let n = done.unwrap().unwrap().total.members_terminated;
                seen.store(u64::from(revision == 1 && n == 1), Ordering::Relaxed);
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
            let answer = call(&mut h, "operator", "policy.commit", &p);
            assert!(
                !h.faults.hooked(),
                "{authority} step {at}: no write was tried"
            );
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            let answer = answer.map_or_else(|e| e, |_| "ok".to_owned());
            let ended = ended.load(Ordering::Relaxed) == 1;
            assert_eq!(answer != "ok", ended, "{authority} step {at}: {answer}");
            let revision = one(&h, "SELECT CAST(revision AS TEXT) FROM policies");
            assert_eq!(
                revision,
                if ended { "1" } else { "2" },
                "{authority} step {at}"
            );
            ends.fetch_add(u64::from(ended), Ordering::Relaxed);
            (reached, answer)
        });
        // Before the reads of the second run the approval is over, after them its write loses.
        let expected = ["busy", "forbidden", "ok"].map(str::to_owned);
        assert_eq!(answers, BTreeSet::from(expected), "{authority}");
        assert!(ends.load(Ordering::Relaxed) > 20, "{authority}: {ends:?}");
    }

    /// An approval counts for its own request only: to cancel a waiting message needs none
    /// (SPEC §12.4), so the next request is not measured against the facts of the one before.
    #[test]
    fn the_next_request_does_not_meet_an_earlier_approval() {
        let (mut h, policy) = world_with_kid();
        let p = json!({"swarm_id": SWARM, "expected_revision": 1, "plan": [], "policy": policy,
            "digest": format!("sha256:{}", "d".repeat(64)), "operation_id": "commit"});
        h.approve("operator", "policy.commit", &p).unwrap();
        call(&mut h, "operator", "policy.commit", &p).unwrap();
        let waiting = one(
            &h,
            "SELECT delivery_id FROM deliveries WHERE state = 'queued'",
        );
        let p = json!({"swarm_id": SWARM, "delivery_id": waiting, "action": "cancel",
            "operation_id": "cancel"});
        call(&mut h, "operator", "delivery.resolve", &p).unwrap();
    }

    /// The same two changes beside a decision about a member. `gen` has asked for `kid`, or asks
    /// now, and `rotate --leaked` suspends `gen`, ends `kid` and rejects its proposal. Whatever
    /// the operator or the driver hears, a decision is stored once or not at all, and `kid` never
    /// stays below somebody whose session is over.
    #[test]
    fn the_second_run_of_a_decision_stores_it_once_or_not_at_all() {
        std::thread::scope(|s| {
            for method in ["member.approve", "member.reject", "member.spawn"] {
                s.spawn(move || decision(method));
            }
        });
    }

    fn decision(method: &'static str) {
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let direct = method == "member.spawn";
        let mut h = world_to_depth(if direct { 2 } else { 1 });
        let session = one(&h, "SELECT session_id FROM sessions WHERE member = 'gen'");
        let spawn = json!({"swarm_id": SWARM, "parent": {"session_id": session, "epoch": 1},
            "member_id": "kid", "binding_kind": "paseo", "pool": "p", "grants": [],
            "replay_key": "kid", "request_digest": digest("a"), "launch_digest": digest("b"),
            "prompt_digest": digest("c"), "operation_id": "kid"});
        let (who, p) = if direct {
            ("driver", spawn)
        } else {
            let asked = call(&mut h, "driver", "member.spawn", &spawn).unwrap();
            let mut p = json!({"swarm_id": SWARM, "operation_id": "decide",
                "proposal_id": asked["proposal"]["proposal_id"]});
            if method == "member.approve" {
                p["proposal_digest"] = asked["proposal"]["proposal_digest"].clone();
                h.approve("operator", method, &p).unwrap();
            }
            ("operator", p)
        };
        let ready = h.prepared().unwrap();
        let (stored, refused) = (AtomicU64::new(0), AtomicU64::new(0));
        let stride = std::env::var("STRIDE").map_or(13, |s| s.parse().unwrap());
        let answers = at_steps(&ready, stride, |mut h, at| {
            let dir = h.service.store().dir().unwrap().to_owned();
            let left = Arc::new(AtomicU64::new(0));
            let (start, other) = (Arc::clone(&left), dir.clone());
            h.faults.hook(points::LIFECYCLE, move || {
                let db = Connection::open(other.join("ledger.sqlite3")).unwrap();
                let sql = "UPDATE swarm_authority SET lineage_revision = lineage_revision + 1";
                assert_eq!(db.execute(sql, []).unwrap(), 1);
                start.store(at, Ordering::Relaxed);
            });
            let counter = Arc::clone(&left);
            let command = move || {
                let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
                db.busy_timeout(std::time::Duration::ZERO).unwrap();
                if db.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
                    return false;
                }
                let faults = Arc::new(NoFaults);
                let mut store = SqliteStore::open_beside_damage(&dir, faults, false).unwrap();
                let who = PrincipalRef::Driver(DRV.parse().unwrap());
                let done = store.rotate_leaked(&who, [9; 32], WallMs(NOW + 1), &forms());
                assert!(done.unwrap().unwrap().total.sessions_suspended >= 1);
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
            let answer = call(&mut h, who, method, &p);
            assert!(!h.faults.hooked(), "{method} step {at}: {answer:?}");
            let reached = left.swap(0, Ordering::Relaxed) == 0;
            let count = |sql: &str| one(&h, sql).parse::<u64>().unwrap();
            // One line and one answer to repeat for a decision that was stored, else none.
            let lines = count(&format!(
                "SELECT CAST(count(*) AS TEXT) FROM audit
                 WHERE kind = '{method}' AND detail LIKE '%member kid%'
                    AND actor != 'local:cli'
                    AND (kind != 'member.spawn' OR detail LIKE '%admitted%')"
            ));
            let kept = count(&format!(
                "SELECT CAST(count(*) AS TEXT) FROM operations
                 WHERE method = '{method}' AND operation_id = '{}'",
                p["operation_id"].as_str().unwrap()
            ));
            let ok = u64::from(answer.is_ok());
            assert_eq!((lines, kept), (ok, ok), "{method} step {at}: {answer:?}");
            stored.fetch_add(ok, Ordering::Relaxed);
            refused.fetch_add(u64::from(answer.is_err()), Ordering::Relaxed);
            let answer = answer.map_or_else(|e| e, |_| "ok".to_owned());
            h.tick().unwrap();
            if reached {
                let sql = "SELECT CAST(count(*) AS TEXT) FROM lineage
                    WHERE member_id = 'kid' AND state != 'terminated'";
                assert_eq!(one(&h, sql), "0", "{method} step {at}: {answer}");
                let sql = "SELECT CAST(count(*) AS TEXT) FROM proposals WHERE state = 'pending'";
                assert_eq!(one(&h, sql), "0", "{method} step {at}: {answer}");
            }
            (reached, answer)
        });
        println!("{method}: {answers:?}, {stored:?} stored, {refused:?} refused");
        assert!(!answers.contains("internal"), "{method}: {answers:?}");
        for n in [&stored, &refused] {
            assert!(n.load(Ordering::Relaxed) > 5, "{method}: {answers:?}");
        }
    }
}
