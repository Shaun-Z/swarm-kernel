//! Words that a kernel once knew and none writes: a row that has one is damage, not a state
//! in which nothing happens (SPEC §15.11). SQLite only, without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// One queued message and one intent.
    fn world() -> H {
        let digest = format!("sha256:{}", "bb".repeat(32));
        let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "p"});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("lead"), member("bob")],
                "concurrency": {"pools": {"p": 1}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP}},
            "messages": [{"message_id": id, "from_member_id": "lead", "to_member_id": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW}],
            "deliveries": [{"message_id": id, "delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                "state": "queued", "lease_epoch": 0, "expires_at_utc_ms": NOW + 3_600_000}],
        }))
        .unwrap();
        h.seed_intents(&json!({"intents": [
            {"intent_id": "int_0123456789ABCDEFGHJKMNPQRS", "kind": "create",
                "member_id": "lead", "origin": "apply", "replay_key": "k",
                "launch_digest": digest, "prompt_digest": digest, "binding_kind": "paseo"}]}))
            .unwrap();
        h
    }

    fn code(h: &mut H, method: &str) -> Option<String> {
        let c = h.caller("operator").unwrap().on(ConnectionId(4));
        let p: Value = json!({"swarm_id": SWARM});
        h.call(&c, method, &p).code().map(str::to_owned)
    }

    /// Whether a running kernel and one that starts call the row that `sql` leaves sound.
    fn sound(sql: &str, method: &str) -> [bool; 2] {
        [false, true].map(|restart| {
            let mut h = world();
            let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = Connection::open(file).unwrap();
            assert_eq!(db.execute(sql, []), Ok(1), "{sql}");
            drop(db);
            if restart {
                h = h.restart().unwrap();
                return h.service.is_served(&SWARM.parse().unwrap());
            }
            let got = code(&mut h, method);
            let served = h.service.is_served(&SWARM.parse().unwrap());
            assert_eq!(
                got.as_deref(),
                (!served).then_some("corrupt_store"),
                "{sql}"
            );
            served
        })
    }

    #[test]
    fn a_delivery_that_was_admitted_and_not_queued_is_damage() {
        for (state, is) in [("queued", true), ("admitted", false)] {
            let sql = format!("UPDATE deliveries SET state = '{state}'");
            assert_eq!(sound(&sql, "message.list"), [is; 2], "{state}");
        }
    }

    #[test]
    fn an_intent_that_ended_for_a_reason_no_kernel_gives_is_damage() {
        for (reason, is) in [
            ("abandoned", true),
            ("member_terminated", false),
            ("never_bound", false),
            ("owner_changed", false),
        ] {
            let sql = format!(
                "UPDATE intents SET state = 'cancelled', settled_at = {NOW}, reason = '{reason}'"
            );
            assert_eq!(sound(&sql, "intent.list"), [is; 2], "{reason}");
        }
    }
}
