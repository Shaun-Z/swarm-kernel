//! By the verifier (H1-LIMITS part 2a, #2776): each kind of timer has its own turn. With one turn
//! for all kinds, the waits would always begin behind the Swarm where the intent leases stopped,
//! and half of the Swarms would be passed over until the others have nothing left.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use rusqlite::Connection;
    use serde_json::{Map, Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    /// A pass takes 256 of a kind, at most 64 of a Swarm in one turn: four of these Swarms.
    const SWARMS: usize = 8;
    const TURN: usize = 64;
    const MEMBERS: usize = 2 * TURN;

    fn ids() -> Vec<String> {
        let of = |n| format!("swarm_7{n}23456789ABCDEFGHJKMNPQRS");
        let mut ids = vec![SWARM.to_owned()];
        ids.extend((1..SWARMS).map(of));
        ids.sort();
        ids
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

    /// Every member of every Swarm has a wait and a leased intent.
    fn world() -> H {
        let digest = &format!("sha256:{}", "b".repeat(64));
        let (mut sessions, mut intents) = (Vec::new(), Vec::new());
        let (mut waits, mut authority) = (Map::new(), Map::new());
        for (n, swarm) in ids().iter().enumerate() {
            for m in 0..MEMBERS {
                sessions.push(
                    json!({"session_id": format!("sess_00{:024}", n * 1_000 + m),
                    "member_id": format!("m{m}"), "swarm_id": swarm, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{m}-{n}")}}),
                );
                intents.push(
                    json!({"intent_id": format!("int_0{n}{m:024}"), "kind": "create",
                    "swarm_id": swarm, "member_id": format!("m{m}"), "state": "pending",
                    "origin": "apply", "replay_key": format!("new-{m}"),
                    "expires_at_ms": NOW + 60 * MINUTE,
                    "launch_digest": digest, "prompt_digest": digest}),
                );
                waits.insert(
                    format!("{swarm}/m{m}"),
                    json!({"state": "unavailable", "reason": "overloaded", "since_ms": NOW,
                        "reported_at_ms": NOW, "retry_after_ms": MINUTE,
                        "wait_end_ms": NOW + MINUTE}),
                );
            }
            authority.insert(
                swarm.clone(),
                json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1}),
            );
        }
        let members: Vec<Value> = (0..MEMBERS)
            .map(|m| json!({"member_id": format!("m{m}"), "role_id": "w"}))
            .collect();
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": []}], "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": ids()},
                "driver": {"kind": "driver", "id": DRV, "scopes": ids(), "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability", "idempotent_deliver",
                        "idempotent_lifecycle"]}},
            "authority": authority, "sessions": sessions, "intents": intents,
            "availability": waits
        }))
        .expect("harness");
        for (n, swarm) in ids().iter().enumerate() {
            if swarm != SWARM {
                let sql = format!(
                    "INSERT INTO policies SELECT '{swarm}', revision, digest, policy_digest, policy,
                         committed_at, committed_by FROM policies WHERE swarm_id = '{SWARM}'"
                );
                assert_eq!(ledger(&h).execute(&sql, []), Ok(1));
            }
            let p = json!({"swarm_id": swarm, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": format!("att{n}")});
            call(&mut h, "driver.attach", &p);
            let p = json!({"swarm_id": swarm, "max": 64});
            while !(call(&mut h, "driver.intents", &p)["intents"].as_array())
                .expect("intents")
                .is_empty()
            {}
        }
        h.clock.advance(5 * MINUTE);
        h
    }

    /// The waits and the leased intents of each Swarm that have not ended.
    fn left(h: &H) -> Vec<[usize; 2]> {
        let of = |sql: String| -> usize {
            let n: i64 = ledger(h).query_row(&sql, [], |r| r.get(0)).expect("count");
            usize::try_from(n).expect("count")
        };
        let all = "SELECT count(*) FROM";
        let one = |s: &String| {
            [
                of(format!(
                    "{all} availability WHERE wait_end IS NOT NULL AND swarm_id = '{s}'"
                )),
                of(format!(
                    "{all} intents WHERE state = 'dispatching' AND swarm_id = '{s}'"
                )),
            ]
        };
        ids().iter().map(one).collect()
    }

    fn pass(h: &mut H) -> Next {
        for _ in 0..200 {
            let next = h.service.slice().1;
            if next != Next::GoOn {
                return next;
            }
        }
        panic!("the pass never ends");
    }

    #[test]
    fn two_kinds_that_are_full_do_not_take_each_others_turn() {
        let mut h = world();
        assert_eq!(left(&h), [[MEMBERS; 2]; SWARMS]);
        assert_eq!(pass(&mut h), Next::Again);
        for kind in [0, 1] {
            let served = left(&h).iter().filter(|l| l[kind] == TURN).count();
            assert_eq!(served, SWARMS / 2, "{:?}", left(&h));
        }
        // The second pass goes on with the other four, for both kinds.
        assert_eq!(pass(&mut h), Next::Again);
        assert_eq!(left(&h), [[TURN; 2]; SWARMS]);
    }
}
