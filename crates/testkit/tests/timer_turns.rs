//! H1-GROWTH-3: a timer pass looks one by one only at the Swarms with work, at those where
//! something was written that can have ended a member, and at some of the others in turn. What
//! was due in the next pass is done in the next pass, whoever has the turn.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::lineage::{
        IntentState, LifecycleStore as _, LineageState, ProposalState,
    };
    use swarm_kernel_core::traits::ControlStore as _;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM, merge};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    /// The timer of the kernel.
    const PASS_MS: u64 = 100;
    /// With `SWARM`, whose ID is the last.
    const OTHERS: usize = 12;
    /// Damage: `down` stands below a member without a row.
    const LOST: &str = "DELETE FROM lineage WHERE member_id = 'up'";
    /// What a command of an operator leaves to the pass, as `principal rotate --leaked`.
    const ENDED: &str = "UPDATE lineage SET state = 'terminated', terminated_at = 1700000000000,
        terminated_reason = 'terminated', terminated_by = 'operator' WHERE member_id = 'up'";

    fn swarm() -> SwarmId {
        SWARM.parse().expect("id")
    }

    fn session(n: u32, member: &str) -> Value {
        json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"), "member_id": member,
            "driver_id": DRV, "epoch": 1})
    }

    /// In `SWARM`, `top` stands below lead, `up` below `top` and `down` below `up`, all active.
    /// The others have the same policy and nobody generated.
    fn world(others: usize, more: &Value) -> H {
        let ids: Vec<String> = (0..others)
            .map(|i| format!("swarm_00{i:024}"))
            .chain([SWARM.to_owned()])
            .collect();
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let authority: serde_json::Map<_, _> =
            ids.iter().map(|id| (id.clone(), kernel.clone())).collect();
        let fixture = json!({
                   "clock": {"now_utc_ms": NOW},
                   "policy": {"format": 2, "orchestrator_member_id": "lead",
                       "roles": [{"role_id": "w", "grants": [{"capability": "swarm.spawn"},
                           {"capability": "team.message", "scope": "*"}]}],
                       "members": [{"member_id": "lead", "role_id": "w", "pool": "p"},
                           {"member_id": "bob", "role_id": "w", "pool": "p"}],
                       "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                       "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                           "max_depth": 3, "allowed_pools": ["p"]}},
                   "principals": {
                       "operator": {"kind": "operator", "id": OP, "scopes": ids},
                       "driver": {"kind": "driver", "id": DRV, "scopes": ids, "operator": OP,
                           "capabilities": ["ack", "lifecycle"]}},
                   "authority": authority,
                   "sessions": [session(0, "lead"), session(1, "bob"), session(2, "top"),
        session(3, "up"), session(4, "down")],
                   "lineage": [
                       {"member_id": "top", "parent_member_id": "lead", "pool": "p", "state": "active"},
                       {"member_id": "up", "parent_member_id": "top", "pool": "p", "depth": 2,
                           "state": "active"},
                       {"member_id": "down", "parent_member_id": "up", "pool": "p", "depth": 3,
                           "state": "active"}]
               });
        let mut h =
            authority_harness::<SqliteStore>(&merge(&fixture, Some(more))).expect("harness");
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "att"});
        call(&mut h, "driver", "driver.attach", &p);
        let copied = commit(
            &h,
            &format!(
                "INSERT INTO policies SELECT s.swarm_id, p.revision, p.digest, p.policy_digest,
                     p.policy, p.committed_at, p.committed_by
                 FROM swarms s JOIN policies p ON p.swarm_id = '{SWARM}'
                 WHERE s.swarm_id != '{SWARM}'"
            ),
        );
        assert_eq!(copied, others);
        rest(&mut h);
        h
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        let mut caller = h.caller(who).expect("caller");
        caller.connection = Some(ConnectionId(1));
        let r = h.call(&caller, method, p);
        Value::Object(
            r.ok()
                .unwrap_or_else(|| panic!("{method}: {}", String::from_utf8_lossy(&r.raw)))
                .clone(),
        )
    }

    /// The two passes after which it is not the turn of `SWARM`, nor in the next pass: the clock
    /// stands still, so four of the others have it each time.
    fn rest(h: &mut H) {
        for _ in 0..3 {
            pass(h);
        }
        assert!(served(h));
    }

    fn pass(h: &mut H) {
        h.tick().expect("pass");
    }

    fn served(h: &H) -> bool {
        h.service.is_served(&swarm())
    }

    /// A commit of another process.
    fn commit(h: &H, sql: &str) -> usize {
        change(
            &h.service.store().dir().expect("dir").join("ledger.sqlite3"),
            sql,
        )
    }

    fn change(file: &std::path::Path, sql: &str) -> usize {
        let db = Connection::open(file).expect("open");
        db.execute_batch("PRAGMA ignore_check_constraints = 1; PRAGMA foreign_keys = 0")
            .expect("sql");
        db.execute(sql, []).expect("sql")
    }

    fn silently(h: &mut H, sql: &str) {
        assert_eq!(h.service.store_mut().change_silently(sql), Ok(1), "{sql}");
    }

    /// Nothing when the row is damaged.
    fn state(h: &H, member: &str) -> Option<LineageState> {
        let member = member.parse().expect("id");
        let m = h.service.store().latest_lineage(&swarm(), &member);
        m.ok().map(|m| m.expect("row").state)
    }

    /// `down` has ended, or its Swarm is not served.
    fn noticed(h: &H) -> bool {
        !served(h) || state(h, "down") == Some(LineageState::Terminated)
    }

    fn damages() -> [String; 4] {
        [
            format!("UPDATE swarm_authority SET authority = 'x' WHERE swarm_id = '{SWARM}'"),
            format!("UPDATE policies SET revision = -1 WHERE swarm_id = '{SWARM}'"),
            "UPDATE lineage SET depth = -1 WHERE member_id = 'down'".to_owned(),
            LOST.to_owned(),
        ]
    }

    fn proposal() -> Value {
        let d = |b: &str| format!("sha256:{}", b.repeat(32));
        json!({"proposals": [{"proposal_id": "prop_0123456789ABCDEFGHJKMNPQRS",
            "parent_member_id": "lead", "member_id": "asked", "pool": "p",
            "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "replay_key": "asked", "reasons": ["depth"], "binding_kind": "paseo",
            "grants": [], "expires_at_ms": NOW + 30 * MINUTE}]})
    }

    /// Damage that no commit announces waits for the turn of its Swarm, and no longer than 10 s.
    #[test]
    fn damage_in_an_unused_swarm_is_found_in_its_turn() {
        for sql in damages() {
            let mut h = world(OTHERS, &json!({}));
            silently(&mut h, &sql);
            pass(&mut h);
            assert!(!noticed(&h), "it is not its turn: {sql}");
            let mut waited = 0;
            while !noticed(&h) {
                h.clock.advance(PASS_MS);
                waited += PASS_MS;
                assert!(waited <= 10_000, "{sql}");
                pass(&mut h);
            }
        }
    }

    #[test]
    fn damage_beside_work_is_found_in_the_next_pass() {
        for sql in damages() {
            let mut h = world(OTHERS, &proposal());
            silently(&mut h, &sql);
            pass(&mut h);
            assert!(noticed(&h), "{sql}");
        }
    }

    /// Whatever another process commits, the next pass looks at every Swarm.
    #[test]
    fn a_commit_of_another_process_is_seen_by_the_next_pass() {
        for sql in damages().into_iter().chain([ENDED.to_owned()]) {
            let mut h = world(OTHERS, &json!({}));
            assert_eq!(commit(&h, &sql), 1);
            pass(&mut h);
            assert!(noticed(&h), "{sql}");
        }
    }

    /// Also when the commit falls between any two steps of a pass.
    #[test]
    fn a_commit_during_a_pass_is_seen_by_the_next_one() {
        let steps = {
            let mut h = world(OTHERS, &json!({}));
            let count = h.service.store_mut().count_steps().expect("steps");
            h.service.tick().expect("pass");
            count.load(Ordering::Relaxed)
        };
        let mut late = 0;
        const PARTS: u64 = 24;
        for part in 0..PARTS {
            let at = steps * part / PARTS;
            let mut h = world(OTHERS, &json!({}));
            let file = h.service.store().dir().expect("dir").join("ledger.sqlite3");
            let mut step = 0;
            let handler = move || {
                if step == at {
                    assert_eq!(change(&file, ENDED), 1);
                }
                step += 1;
                false
            };
            h.service
                .store_mut()
                .at_each_step(handler)
                .expect("handler");
            h.service.tick().expect("pass");
            late += u32::from(!noticed(&h));
            h.service.tick().expect("pass");
            assert!(noticed(&h), "step {at} of {steps}");
        }
        assert!(late > 0, "no commit fell behind the look at its Swarm");
    }

    /// The kernel ends a member below which a row was lost. Nothing is under way after it, so only
    /// the commit says where to look.
    #[test]
    fn an_end_by_the_kernel_reaches_past_a_lost_row_in_the_next_pass() {
        // `top` has not started, so nothing has to be closed after it.
        let member = |name: &str, parent: &str, depth: u32, state: &str| {
            json!({"member_id": name, "parent_member_id": parent, "pool": "p", "depth": depth,
                "state": state})
        };
        let mut more = json!({"sessions": []});
        for (n, name) in [(0, "lead"), (3, "up"), (4, "down")] {
            more["sessions"]
                .as_array_mut()
                .expect("list")
                .push(session(n, name));
        }
        more["lineage"] = json!([
            member("top", "lead", 1, "admitted"),
            member("up", "top", 2, "active"),
            member("down", "up", 3, "active")
        ]);
        let mut h = world(OTHERS, &more);
        silently(&mut h, LOST);
        end_top(&mut h);
        assert_eq!(h.service.store().swarms_with_work(), Ok(BTreeSet::new()));
        assert!(!noticed(&h));
        pass(&mut h);
        assert!(noticed(&h));
    }

    /// A pass leaves out a Swarm that the kernel has not settled after its driver went away. Its
    /// turn is not used up by that (SPEC §14.2).
    #[test]
    fn a_swarm_that_was_left_out_keeps_its_turn() {
        let mut h = world(OTHERS, &json!({}));
        assert_eq!(commit(&h, ENDED), 1);
        h.service.connection_ended(ConnectionId(1));
        assert!(h.service.is_unsettled(&swarm()));
        let whole = |h: &mut H| while h.service.slice().1 == Next::GoOn {};
        whole(&mut h);
        assert!(!noticed(&h));
        while h.service.is_settling() {
            h.service.settle_some();
        }
        assert!(!noticed(&h));
        whole(&mut h);
        assert!(noticed(&h));
    }

    fn end_top(h: &mut H) {
        let p = json!({"swarm_id": SWARM, "scope": "one", "target_member_id": "top",
            "actor": {"session_id": LEAD, "epoch": 1}, "operation_id": "end"});
        call(h, "driver", "member.terminate", &p);
    }

    /// The next pass takes the Swarm again when it could not write, whoever announced it.
    #[test]
    fn a_pass_that_cannot_write_is_repeated() {
        for own in [false, true] {
            let mut h = world(OTHERS, &json!({}));
            if own {
                silently(&mut h, LOST);
                end_top(&mut h);
            } else {
                assert_eq!(commit(&h, ENDED), 1);
            }
            h.faults.arm(points::LIFECYCLE, 5);
            for _ in 0..5 {
                pass(&mut h);
                assert!(!noticed(&h), "{own}");
            }
            pass(&mut h);
            assert!(noticed(&h), "{own}");
        }
    }

    /// Each kind of work has its deadline in the same pass as ever.
    #[test]
    fn a_deadline_does_not_wait_for_the_turn() {
        let admitted = json!({"member_id": "new", "parent_member_id": "lead", "pool": "p",
            "state": "admitted", "admitted_at_ms": NOW});
        let intent = json!({"intents": [{"intent_id": "int_0123456789ABCDEFGHJKMNPQRS",
            "kind": "archive", "member_id": "bob", "state": "pending", "origin": "terminate",
            "replay_key": "old-bob", "expires_at_ms": NOW + 30 * MINUTE,
            "expected_session": {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1}}]});
        let mut lineage = json!({});
        lineage["lineage"] = json!([admitted]);
        type Over = fn(&H) -> bool;
        let member: Over = |h| state(h, "new") == Some(LineageState::Terminated);
        let asked: Over = |h| {
            let id = "prop_0123456789ABCDEFGHJKMNPQRS".parse().expect("id");
            let p = h.service.store().proposal(&id).expect("read");
            p.expect("row").state == ProposalState::Expired
        };
        let archive: Over = |h| {
            let id = "int_0123456789ABCDEFGHJKMNPQRS".parse().expect("id");
            let i = h.service.store().intent(&id).expect("read").expect("row");
            i.state == IntentState::Failed
        };
        let cases = [
            (
                lineage,
                swarm_kernel_core::lineage::ADMISSION_DEADLINE_MS,
                member,
            ),
            (proposal(), 30 * MINUTE, asked),
            (intent, 30 * MINUTE, archive),
        ];
        for (more, deadline, over) in cases {
            let mut h = world(OTHERS, &more);
            h.clock.advance(deadline - 1);
            rest(&mut h);
            assert!(!over(&h), "{more}");
            h.clock.advance(1);
            pass(&mut h);
            assert!(over(&h), "{more}");
        }
    }

    /// Work whose state nobody can read is found by the next pass.
    #[test]
    fn work_in_an_unreadable_state_does_not_wait_for_the_turn() {
        let intent = json!({"intents": [{"intent_id": "int_0123456789ABCDEFGHJKMNPQRS",
            "kind": "archive", "member_id": "bob", "state": "pending", "origin": "terminate",
            "replay_key": "old-bob", "expires_at_ms": NOW + 30 * MINUTE,
            "expected_session": {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1}}]});
        for (more, sql) in [
            (
                json!({}),
                "UPDATE lineage SET state = 'x' WHERE member_id = 'down'",
            ),
            (intent, "UPDATE intents SET state = 'x'"),
        ] {
            let mut h = world(OTHERS, &more);
            silently(&mut h, sql);
            pass(&mut h);
            assert!(!served(&h), "{sql}");
        }
        let mut h = world(OTHERS, &json!({}));
        send(&mut h, 0);
        silently(&mut h, "UPDATE deliveries SET state = 'x'");
        pass(&mut h);
        assert!(!served(&h));
    }

    fn send(h: &mut H, n: u64) {
        let p = json!({"swarm_id": SWARM,
            "from": {"session_id": LEAD, "epoch": 1},
            "to": "bob", "thread_id": "t", "summary": "s", "body": "x",
            "idempotency_key": format!("m{n}")});
        call(h, "driver", "message.send", &p);
    }

    /// The lease of a driver that somebody revoked ends in the next pass, although the
    /// revocation itself was not announced.
    #[test]
    fn a_lease_of_a_revoked_driver_does_not_wait_for_the_turn() {
        let mut h = world(OTHERS, &json!({}));
        send(&mut h, 0);
        let p = json!({"max": 1});
        let leased = call(&mut h, "driver", "driver.lease", &p);
        assert_eq!(leased["leases"].as_array().map(Vec::len), Some(1));
        rest(&mut h);
        silently(
            &mut h,
            &format!(
                "UPDATE principals SET revoked = 1, token_hash = NULL WHERE principal_id = '{DRV}'"
            ),
        );
        pass(&mut h);
        let open = "SELECT 1 FROM deliveries WHERE state = 'dispatching'";
        let db = Connection::open(h.service.store().dir().expect("dir").join("ledger.sqlite3"));
        assert!(
            !db.expect("open")
                .prepare(open)
                .expect("sql")
                .exists([])
                .expect("read")
        );
    }

    fn steps(h: &mut H, count: &AtomicU64) -> u64 {
        count.store(0, Ordering::Relaxed);
        h.service.tick().expect("pass");
        count.load(Ordering::Relaxed)
    }

    /// The steps of a pass that has nothing to do.
    fn idle(others: usize) -> u64 {
        let mut h = world(others, &json!({}));
        let count = h.service.store_mut().count_steps().expect("steps");
        steps(&mut h, &count)
    }

    /// A further Swarm that nobody uses costs a pass one row of a list and no look.
    #[test]
    fn a_swarm_without_work_costs_a_pass_one_row() {
        let [three, some, many] = [3, 20, 120].map(idle);
        println!("{three} {some} {many}");
        let look = three / 4;
        let row = (many - some) / 100;
        assert!(
            row * 10 < look,
            "{row} for each further Swarm, {look} for a look"
        );
    }

    /// A Swarm at work does not make the pass look at the others: the commits of the kernel are
    /// not those of another process.
    #[test]
    fn messages_do_not_make_a_pass_look_at_every_swarm() {
        let mut h = world(120, &json!({}));
        let count = h.service.store_mut().count_steps().expect("steps");
        let before = steps(&mut h, &count);
        for n in 0..10 {
            send(&mut h, n);
            let got = call(&mut h, "driver", "driver.lease", &json!({"max": 1}));
            let l = &got["leases"][0];
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "handed_off"}});
            call(&mut h, "driver", "driver.report", &p);
            let busy = steps(&mut h, &count);
            println!("{before} {busy}");
            assert!(busy < before * 3 / 2, "{before} to {busy}");
        }
        assert_eq!(
            commit(
                &h,
                "INSERT INTO meta (key, value) VALUES ('other', 'process')"
            ),
            1
        );
        let all = steps(&mut h, &count);
        println!("{before} {all}");
        assert!(all > before * 2, "the control: {before} to {all}");
    }

    /// The time of a pass. `OTHERS` names the sizes and `PASSES` how many. `WITH` says what there
    /// is for a pass: `idle` is nothing, `work` a proposal that waits, and `commit` one commit of
    /// another process before each pass.
    #[test]
    #[ignore = "a measurement"]
    fn measure() {
        let list = |name: &str, or: &str| -> Vec<String> {
            let text = std::env::var(name).unwrap_or_else(|_| or.to_owned());
            text.split(',').map(str::to_owned).collect()
        };
        let number = |text: &String| text.parse::<usize>().expect("a number");
        for (others, with) in list("OTHERS", "0,19,99,999").iter().flat_map(|n| {
            list("WITH", "idle")
                .into_iter()
                .map(move |w| (number(n), w))
        }) {
            let more = if with == "work" {
                proposal()
            } else {
                json!({})
            };
            let mut h = world(others, &more);
            let mut times: Vec<u128> = (0..number(&list("PASSES", "100")[0]))
                .map(|_| {
                    h.clock.advance(PASS_MS);
                    if with == "commit" {
                        let next =
                            "UPDATE principals SET epoch = epoch + 1 WHERE kind = 'operator'";
                        assert_eq!(commit(&h, next), 1);
                    }
                    let start = Instant::now();
                    h.service.tick().expect("pass");
                    start.elapsed().as_micros()
                })
                .collect();
            times.sort_unstable();
            let at = |tenth: usize| times[times.len() * tenth / 10];
            println!(
                "{} Swarms: {} us (median), {} us (lowest tenth), {with}",
                others + 1,
                at(5),
                at(1)
            );
        }
    }
}
