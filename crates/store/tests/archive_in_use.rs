//! An `archive` does not go out while another session of the driver uses its object, also
//! one of another Swarm (SPEC §14.7). Damage in the row of that session is damage of the
//! other Swarm, so it stops no `driver.intents` of this one (§15.11). Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::session_rows::{ended, old_page};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const ZOE: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const USED: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const FREE: &str = "int_1123456789ABCDEFGHJKMNPQRS";

    /// `zoe` of the second Swarm uses the object of `alice`, which an `archive` is to end.
    /// The object of `bob` is used by nobody else.
    fn harness() -> H {
        let bound = |id: &str, swarm: &str, member: &str, handle: &str| {
            json!({"session_id": id, "swarm_id": swarm, "member_id": member, "driver_id": DRV,
                "epoch": 1, "binding": {"kind": "paseo", "handle": handle}})
        };
        let archive = |id: &str, member: &str, session: &str| {
            json!({"intent_id": id, "kind": "archive", "member_id": member, "origin": "apply",
                "replay_key": id, "expected_session": {"session_id": session, "epoch": 1}})
        };
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "codex"});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": []}],
                "members": [member("lead"), member("alice"), member("bob")],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, SWARM2]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM, SWARM2],
                    "operator": OP, "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: kernel, SWARM2: kernel},
            "sessions": [bound(LEAD, SWARM, "lead", "lead"), bound(ALICE, SWARM, "alice", "alice"),
                bound(BOB, SWARM, "bob", "bob"), bound(ZOE, SWARM2, "zoe", "alice")],
            "intents": [archive(USED, "alice", ALICE), archive(FREE, "bob", BOB)],
            "grants": []
        }))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "a"});
        call(&mut h, "driver.attach", &p);
        h
    }

    #[track_caller]
    fn call(h: &mut H, method: &str, p: &Value) -> Value {
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        match r.ok() {
            Some(result) => Value::Object(result.clone()),
            None => panic!("{method}: {r:?}"),
        }
    }

    /// What `driver.intents` hands out, and what it writes of the `archive` that is in use.
    fn asked(h: &mut H) -> (Vec<String>, Vec<String>) {
        let mark = h.service.store().audit_mark().unwrap();
        let r = call(h, "driver.intents", &json!({"swarm_id": SWARM}));
        let ids = r["intents"].as_array().unwrap().iter();
        let ids = ids.map(|i| i["intent_id"].as_str().unwrap().to_owned());
        let rows = h.service.store().audit_after(mark).unwrap().into_iter();
        let found =
            rows.filter(|(kind, actor, _)| kind == "intent.superseded" && actor == "kernel");
        (ids.collect(), found.map(|(.., detail)| detail).collect())
    }

    /// `row` is a value for the row of `zoe`, or whole statements.
    fn damage(h: &H, row: &str) {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        if row.ends_with(';') {
            c.execute_batch(row).unwrap();
            return;
        }
        let sql = format!("UPDATE sessions SET {row} WHERE member = 'zoe'");
        assert_eq!(c.execute(&sql, []).unwrap(), 1, "{sql}");
    }

    /// The session of `zoe` is over, and `past_sessions` says it with `set`.
    fn over(set: &str) -> String {
        format!(
            "{} UPDATE past_sessions SET ended_at = NULL, end_reason = NULL, {set};",
            ended("member = 'zoe'", 1, "exited")
        )
    }

    /// The same, and the page of `sessions` from before is back.
    fn both(set: &str) -> String {
        format!("{} {}", over(set), old_page("member = 'zoe'"))
    }

    fn detail(by: &str) -> Vec<String> {
        vec![format!(
            "intent {USED} kind archive reason binding_in_use {by}"
        )]
    }

    /// The row still says who owns the session and what it is bound to.
    #[test]
    fn damage_in_another_swarm_does_not_stop_the_intents_of_this_one() {
        for (set, by) in [
            ("epoch = epoch", "in another swarm"),
            ("member = '?'", "in another swarm"),
            ("epoch = 0", "in another swarm"),
            ("epoch = 9007199254740993", "in another swarm"),
            (
                &both("ended_at = 1, end_reason = 'exited'"),
                "in another swarm",
            ),
            (&both("replaced_at = 1"), "in another swarm"),
            (&both("end_reason = 'x'"), "in another swarm"),
            (&both("end_reason = 'archived'"), "in another swarm"),
            ("suspended = -1", "in another swarm"),
            // Nobody knows whose session it is.
            ("swarm_id = 'x'", "another session"),
        ] {
            let mut h = harness();
            damage(&h, set);
            assert_eq!(asked(&mut h), (vec![FREE.to_owned()], detail(by)), "{set}");
            assert_eq!(asked(&mut h), (vec![], vec![]), "{set}: again");
        }
    }

    /// The row does not say any more that a current session uses the object, so it holds
    /// nothing back. It stops nothing either.
    #[test]
    fn a_session_that_says_nothing_holds_no_archive_back() {
        for set in [
            "session_id = 'x'",
            "driver = 'x'",
            "binding = x'7b'",
            "binding = x''",
            &over("ended_at = 1"),
            &over("ended_at = -1"),
            &over("replaced_at = 1"),
            &over("replaced_at = -1"),
        ] {
            let mut h = harness();
            damage(&h, set);
            let both = vec![USED.to_owned(), FREE.to_owned()];
            assert_eq!(asked(&mut h), (both, vec![]), "{set}");
        }
    }

    /// A session of the same Swarm is named.
    #[test]
    fn a_session_of_the_same_swarm_is_named() {
        let mut h = harness();
        damage(&h, &format!("swarm_id = '{SWARM}'"));
        let by = format!("session {ZOE}");
        assert_eq!(asked(&mut h), (vec![FREE.to_owned()], detail(&by)));
    }
}
