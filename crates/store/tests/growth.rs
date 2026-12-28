//! H1-GROWTH-2: what is over makes no request slower. A ledger with many ended sessions and
//! used IDs answers with the same work as one without them. The work is counted in steps of
//! SQLite's virtual machine, which are the same on every machine, and not in time.
//!
//! `scripts/measure-growth.sh` runs the same requests with a clock.

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// What a ledger has besides the two members that work.
    #[derive(Clone, Copy, Debug)]
    struct Size {
        /// Members that are gone, each with the one session that it had.
        gone: u32,
        /// Earlier sessions of `lead`.
        earlier: u32,
        /// Current sessions of the Swarm of members that its policy does not have.
        open: u32,
        /// Further members of the policy, each with a current session.
        members: u32,
        /// Current sessions of another Swarm of the same driver.
        elsewhere: u32,
    }

    const EMPTY: Size = Size {
        gone: 0,
        earlier: 0,
        open: 0,
        members: 0,
        elsewhere: 0,
    };

    fn world(size: Size) -> H {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let session = |id: &str, member: &str| json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1});
        let member = |id: &str| json!({"member_id": id, "role_id": "boss", "pool": "p"});
        let mut members = vec![member("lead"), member("alice")];
        let mut sessions = vec![session(LEAD, "lead"), session(ALICE, "alice")];
        for i in 0..size.members {
            let name = format!("more-{i}");
            members.push(member(&name));
            sessions.push(session(&format!("sess_7{i:025}"), &name));
        }
        let scopes = [SWARM, OTHER];
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["p"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": scopes},
                "driver": {"kind": "driver", "id": DRV, "scopes": scopes, "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: kernel, OTHER: kernel},
            "sessions": sessions
        }))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "att"});
        call(&mut h, "driver", "driver.attach", &p);
        grow(&h, size);
        h
    }

    /// Plain SQL: the kernel would need a request for each row.
    fn grow(h: &H, size: Size) {
        const TO: &str = "WITH RECURSIVE n (i) AS
            (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ";
        let of = "driver, CAST(replace(CAST(binding AS TEXT), 'lead', i) AS BLOB), 0";
        let from = "FROM n JOIN sessions WHERE member = 'lead'";
        let mut sql = String::from("BEGIN;");
        if size.gone > 0 {
            sql.push_str(&format!(
                "{TO}{gone}) INSERT INTO used_members SELECT '{SWARM}', 'gone-' || i, '[]', NULL, 1 FROM n;
                 {TO}{gone}) INSERT INTO past_sessions
                     SELECT printf('sess_4%025d', i), swarm_id, 'gone-' || i, 1, {of}, {NOW}, 'exited',
                         NULL {from};",
                gone = size.gone
            ));
        }
        if size.open > 0 {
            sql.push_str(&format!(
                "{TO}{open}) INSERT INTO used_members SELECT '{SWARM}', 'open-' || i, '[]', NULL, 1 FROM n;
                 {TO}{open}) INSERT INTO sessions
                     SELECT printf('sess_5%025d', i), swarm_id, 'open-' || i, 1, {of} {from};",
                open = size.open
            ));
        }
        if size.elsewhere > 0 {
            sql.push_str(&format!(
                "{TO}{elsewhere}) INSERT INTO used_members SELECT '{OTHER}', 'other-' || i, '[]', NULL, 1 FROM n;
                 {TO}{elsewhere}) INSERT INTO sessions
                     SELECT printf('sess_8%025d', i), '{OTHER}', 'other-' || i, 1, {of} {from};",
                elsewhere = size.elsewhere
            ));
        }
        if size.earlier > 0 {
            sql.push_str(&format!(
                "{TO}{earlier}) INSERT INTO past_sessions
                     SELECT printf('sess_6%025d', i), swarm_id, member, i, {of}, NULL, NULL, {NOW}
                     {from};
                 UPDATE sessions SET epoch = {earlier} + 1 WHERE member = 'lead';
                 UPDATE used_members SET last_epoch = {earlier} + 1 WHERE member_id = 'lead';",
                earlier = size.earlier
            ));
        }
        sql.push_str("COMMIT");
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        db.execute_batch(&sql).unwrap();
    }

    #[track_caller]
    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        match r.ok() {
            Some(result) => Value::Object(result.clone()),
            None => panic!("{method}: {r:?}"),
        }
    }

    /// The operator's approval of one request (SPEC §12.4).
    fn approve(h: &mut H, method: &str, p: &Value) {
        let at = h.clock.wall();
        let grant = Grant {
            grant_id: GrantId::from_bytes([7; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: Some(SWARM.parse().unwrap()),
            operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
            request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: at,
            expires_at: WallMs(at.0.wrapping_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
    }

    /// Every kind of request that asks for a session or a used ID, with `around` about each.
    /// The first request of a kind also prepares its statements, so each runs twice.
    fn requests(h: &mut H, size: Size, mut around: impl FnMut(&'static str, &mut dyn FnMut())) {
        let lead = json!({"session_id": LEAD, "epoch": size.earlier.wrapping_add(1)});
        for round in 0..2 {
            let name = format!("new{round}");
            let step = |around: &mut dyn FnMut(&'static str, &mut dyn FnMut()),
                        h: &mut H,
                        method: &'static str,
                        who: &str,
                        p: Value| {
                let mut out = Value::Null;
                around(method, &mut || out = call(h, who, method, &p));
                out
            };
            let send = json!({"swarm_id": SWARM, "from": lead, "to": "alice", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": name});
            step(&mut around, h, "message.send", "driver", send);
            let leased = step(&mut around, h, "driver.lease", "driver", json!({"max": 8}));
            let lease = &leased["leases"][0];
            let report = json!({"delivery_id": lease["delivery_id"],
                "lease_epoch": lease["lease_epoch"], "outcome": {"kind": "handed_off"}});
            step(&mut around, h, "driver.report", "driver", report);
            let issue = json!({"swarm_id": SWARM, "ceiling": [],
                "session": {"session_id": ALICE, "epoch": 1}});
            let issued = step(&mut around, h, "session.credential.issue", "driver", issue);
            let alice = issued["credential_id"].as_str().unwrap().parse().unwrap();
            let mut alice = Caller::session(alice, SWARM.parse().unwrap()).on(ConnectionId(9));
            alice.credential_epoch = Some(1);
            let ack = json!({"message_ids": [lease["message"]["message_id"]]});
            around("message.ack", &mut || {
                assert!(h.call(&alice, "message.ack", &ack).ok().is_some());
            });
            let digest = |c: &str| format!("sha256:{}", c.repeat(64));
            let spawn = json!({"swarm_id": SWARM, "parent": lead, "member_id": name,
                "binding_kind": "paseo", "pool": "p", "grants": [], "replay_key": name,
                "request_digest": digest("a"), "launch_digest": digest("b"),
                "prompt_digest": digest("c"), "operation_id": format!("spawn-{name}")});
            step(&mut around, h, "member.spawn", "driver", spawn);
            let work = json!({"swarm_id": SWARM});
            let work = step(&mut around, h, "driver.intents", "driver", work);
            let create = work["intents"][0]["intent_id"].clone();
            let bind = json!({"swarm_id": SWARM, "member_id": name, "intent_id": create,
                "operation_id": format!("bind-{name}"),
                "binding": {"kind": "paseo", "handle": name}});
            let session = step(&mut around, h, "session.bind", "driver", bind)["session"].clone();
            let end = json!({"swarm_id": SWARM, "session": session, "reason": "exited",
                "operation_id": format!("end-{name}")});
            step(&mut around, h, "session.end", "driver", end);
            let end = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": name,
                "operation_id": format!("remove-{name}")});
            step(&mut around, h, "member.terminate", "operator", end);
            around("timer", &mut || drop(h.tick().unwrap()));
        }
    }

    /// The steps of each kind of request, the second time that it runs.
    fn steps(size: Size) -> Vec<(&'static str, u64)> {
        let mut h = world(size);
        let count = h.service.store_mut().count_steps().unwrap();
        let mut out: Vec<(&'static str, u64)> = Vec::new();
        requests(&mut h, size, |what, run| {
            count.store(0, Ordering::Relaxed);
            run();
            let n = AtomicU64::load(&count, Ordering::Relaxed);
            match out.iter_mut().find(|(w, _)| *w == what) {
                Some((_, last)) => *last = n,
                None => out.push((what, n)),
            }
        });
        assert!(out.iter().all(|(_, n)| *n > 0), "{out:?}");
        out
    }

    /// Nothing that is over costs a request a step for each row. Only a new name does, because
    /// one read of all used IDs has to show that nobody had it.
    #[test]
    fn what_is_over_makes_no_request_slower() {
        const ROWS: u32 = 2000;
        let none = steps(EMPTY);
        for size in [
            Size {
                gone: ROWS,
                ..EMPTY
            },
            Size {
                earlier: ROWS,
                ..EMPTY
            },
        ] {
            let many = steps(size);
            println!("{size:?}\n  {none:?}\n  {many:?}");
            for ((what, none), (_, many)) in none.iter().zip(&many) {
                let more = many.saturating_sub(*none);
                // One read of the names takes four steps for each, and two reads take eight.
                let each = more / u64::from(ROWS);
                if *what == "member.spawn" && size.gone > 0 {
                    assert!((1..6).contains(&each), "{size:?} {what}: {none} to {many}");
                } else {
                    assert_eq!(more, 0, "{size:?} {what}: {none} to {many}");
                }
            }
        }
    }

    /// With twice the current sessions a request does at most twice the work: none compares each
    /// of them with each other one.
    #[test]
    fn many_current_sessions_cost_each_request_one_read() {
        let [some, twice] = [300, 600].map(|open| steps(Size { open, ..EMPTY }));
        println!("{some:?}\n{twice:?}");
        for ((what, some), (_, twice)) in some.iter().zip(&twice) {
            assert!(*twice <= some * 5 / 2, "{what}: {some} to {twice}");
        }
    }

    /// Each request reads the current sessions a fixed number of times, however many members the
    /// Swarm has: the sessions of other Swarms cost it the same with 2 members as with 250. And
    /// each further member costs a fixed number of steps.
    #[test]
    fn members_and_current_sessions_do_not_multiply() {
        const ELSEWHERE: u32 = 500;
        let [few, few_beside, many, many_beside] =
            [(0, 0), (0, ELSEWHERE), (248, 0), (248, ELSEWHERE)].map(|(members, elsewhere)| {
                steps(Size {
                    members,
                    elsewhere,
                    ..EMPTY
                })
            });
        for (i, (what, few)) in few.iter().enumerate() {
            let [few_beside, many, many_beside] =
                [&few_beside, &many, &many_beside].map(|all| all[i].1);
            println!("{what}: {few} {few_beside} {many} {many_beside}");
            let [each_few, each_many] = [(*few, few_beside), (many, many_beside)]
                .map(|(alone, beside)| beside.saturating_sub(alone) / u64::from(ELSEWHERE));
            assert!(
                each_many <= each_few + 2,
                "{what}: {each_few} to {each_many}"
            );
            let each = many.saturating_sub(*few) / 248;
            assert!(each <= 1000, "{what}: {each} steps for each member");
        }
    }

    /// For `scripts/measure-growth.sh`: the time of each kind of request, and of a start.
    #[test]
    #[ignore = "measures; it decides nothing"]
    fn measure() {
        let sizes = [
            EMPTY,
            Size {
                gone: 10_000,
                ..EMPTY
            },
            Size {
                gone: 100_000,
                ..EMPTY
            },
            Size {
                earlier: 100_000,
                ..EMPTY
            },
            Size { open: 100, ..EMPTY },
            Size {
                open: 1000,
                ..EMPTY
            },
        ];
        for size in sizes {
            let mut h = world(size);
            let mut line = format!("{size:?}\n ");
            for _ in 0..3 {
                let start = Instant::now();
                h = h.restart().unwrap();
                line.push_str(&format!(
                    " start {:.0} ms",
                    start.elapsed().as_secs_f64() * 1e3
                ));
            }
            assert!(h.service.is_served(&SWARM.parse().unwrap()), "{size:?}");
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "again"});
            call(&mut h, "driver", "driver.attach", &p);
            let mut second: Vec<(&str, f64)> = Vec::new();
            requests(&mut h, size, |what, run| {
                let start = Instant::now();
                run();
                let ms = start.elapsed().as_secs_f64() * 1e3;
                second.retain(|(w, _)| *w != what);
                second.push((what, ms));
            });
            if size.gone > 0 {
                // An operator gives a used ID again: rare, and it looks at everything.
                let mut p = call(
                    &mut h,
                    "operator",
                    "policy.get",
                    &json!({"swarm_id": SWARM}),
                );
                let again = json!({"member_id": "gone-1", "role_id": "boss", "pool": "p"});
                p["policy"]["members"].as_array_mut().unwrap().push(again);
                let p = json!({"swarm_id": SWARM, "expected_revision": p["revision"],
                    "digest": format!("sha256:{}", "d".repeat(64)), "policy": p["policy"],
                    "operation_id": "again-1", "plan": []});
                approve(&mut h, "policy.commit", &p);
                let start = Instant::now();
                call(&mut h, "operator", "policy.commit", &p);
                second.push(("a used ID again", start.elapsed().as_secs_f64() * 1e3));
            }
            for (what, ms) in second {
                line.push_str(&format!("; {what} {ms:.2}"));
            }
            println!("{line}");
        }
    }
}
