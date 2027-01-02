//! By the verifier (H1-LIMITS part 2a, #2727): a Swarm with very much to end must not make the
//! lease, the message or the wait of another Swarm wait until all of it has ended.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_00000000000000000000000001";
    const NOW: u64 = 1_700_000_000_000;

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 1_000 + member)
    }

    /// Two Swarms of `members` with one driver. No pool has a limit.
    fn world(members: usize) -> H {
        let ids = [SWARM, OTHER];
        let mut sessions = Vec::new();
        for (n, swarm) in ids.iter().enumerate() {
            for m in 0..members {
                sessions.push(
                    json!({"session_id": session(n, m), "member_id": format!("m{m}"),
                    "swarm_id": swarm, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{m}-{n}")}}),
                );
            }
        }
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": (0..members).map(|m| json!({"member_id": format!("m{m}"),
                    "role_id": "w"})).collect::<Vec<_>>(),
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": ids},
                "driver": {"kind": "driver", "id": DRV, "scopes": ids, "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: kernel.clone(), OTHER: kernel},
            "sessions": sessions
        }))
        .expect("harness");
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

    fn send(h: &mut H, n: usize, from: usize, to: usize) {
        let swarm = [SWARM, OTHER][n];
        let p = json!({"swarm_id": swarm, "to": format!("m{to}"), "thread_id": "t",
            "from": {"session_id": session(n, from), "epoch": 1}, "summary": "s", "body": "x",
            "idempotency_key": format!("k{from}-{to}")});
        call(h, "message.send", &p);
    }

    /// Leases everything that can be leased. A pair has at most one lease at a time.
    fn lease(h: &mut H) -> usize {
        let mut all = 0;
        loop {
            let r = call(h, "driver.lease", &json!({"max": 64}));
            let n = r["leases"].as_array().expect("leases").len();
            if n == 0 {
                return all;
            }
            all += n;
        }
    }

    fn count(h: &H, n: usize, state: &str) -> usize {
        let sql = "SELECT count(*) FROM deliveries WHERE swarm = ?1 AND state = ?2";
        let n: i64 = ledger(h)
            .query_row(sql, [[SWARM, OTHER][n], state], |r| r.get(0))
            .expect("count");
        usize::try_from(n).expect("count")
    }

    /// What two passes settle (SPEC §7.1), in slices of 64 items: the one that is under way and
    /// the next one, and a slice for the end of each.
    const AT_MOST: usize = 2 * 512 / 64 + 2;
    /// All of them write to each other: 1,560 messages, more than three passes settle.
    const MEMBERS: usize = 40;

    /// Slices until the one message of the other Swarm has left `state`, and how many of the
    /// first Swarm are still in it.
    fn slices_until_over(h: &mut H, state: &str) -> (usize, usize) {
        for n in 1..1_000 {
            h.service.slice();
            if count(h, 1, state) == 0 {
                return (n, count(h, 0, state));
            }
        }
        panic!("it never ends");
    }

    fn all_write(h: &mut H) {
        for from in 0..MEMBERS {
            for to in (0..MEMBERS).filter(|to| *to != from) {
                send(h, 0, from, to);
            }
        }
    }

    /// The lease in the second Swarm runs out `later` ms after all those of the first one, and
    /// the pass over them has begun by then.
    fn lease_behind(later: u64) -> (usize, usize) {
        let mut h = world(MEMBERS);
        all_write(&mut h);
        assert_eq!(lease(&mut h), MEMBERS * (MEMBERS - 1));
        h.clock.advance(later);
        send(&mut h, 1, 0, 1);
        assert_eq!(lease(&mut h), 1);
        let ttl = h.service.config().lease_ttl_ms;
        h.clock.advance(ttl - later);
        assert_eq!(h.service.slice().1, Next::GoOn);
        // Of what is over at the same instant, the first slice may already have had this one.
        assert!(later == 0 || count(&h, 1, "dispatching") == 1);
        h.clock.advance(later);
        slices_until_over(&mut h, "dispatching")
    }

    #[test]
    fn a_lease_that_runs_out_during_a_pass_does_not_wait_for_all_leases_of_another_swarm() {
        let (slices, left) = lease_behind(1);
        assert!(slices <= AT_MOST, "{slices} slices, {left} leases left");
    }

    #[test]
    fn a_lease_that_runs_out_together_with_them_does_not_wait_for_all_of_them() {
        let (slices, left) = lease_behind(0);
        assert!(slices <= AT_MOST, "{slices} slices, {left} leases left");
    }

    /// The control: the same with messages that nobody has leased, whose deadline comes.
    #[test]
    fn a_deadline_that_comes_during_a_pass_does_not_wait_for_all_of_another_swarm() {
        for later in [0, 1] {
            let mut h = world(MEMBERS);
            all_write(&mut h);
            h.clock.advance(later);
            send(&mut h, 1, 0, 1);
            h.clock.advance(30 * 60_000 - later);
            assert_eq!(h.service.slice().1, Next::GoOn);
            assert!(later == 0 || count(&h, 1, "queued") == 1);
            h.clock.advance(later);
            let (slices, left) = slices_until_over(&mut h, "queued");
            println!("deadline +{later}: {slices} slices, {left} left");
            assert!(slices <= AT_MOST, "{slices} slices, {left} left");
            assert!(left > 0, "the first Swarm has more");
        }
    }
}
