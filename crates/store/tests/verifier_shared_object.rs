//! SPEC §14.7 and §15.11: a native object can be bound in several Swarms, and `driver.intents`
//! of one Swarm looks at the sessions of all. Damage in the row of a session of another Swarm
//! stops that Swarm and not this one. `SQLite` only, without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const ZOE: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// `kid` here and `zoe` of the other Swarm work with the native object `shared`.
    fn sharing() -> H {
        let agent = |id: &str| json!({"kind": "paseo", "handle": id});
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "claude"}],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["codex"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, SWARM2]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM, SWARM2],
                    "operator": OP, "capabilities": ["lifecycle"]}},
            "authority": {SWARM: kernel, SWARM2: kernel},
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "pool": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1, "grants": []}],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1,
                    "binding": agent("lead")},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1,
                    "binding": agent("shared")},
                {"session_id": ZOE, "member_id": "zoe", "driver_id": DRV, "epoch": 1,
                    "swarm_id": SWARM2, "binding": agent("shared")}]
        }))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        call(&mut h, "driver", "driver.attach", &p).unwrap();
        h
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, String> {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        r.ok()
            .map(|ok| Value::Object(ok.clone()))
            .ok_or_else(|| String::from_utf8_lossy(&r.raw).into_owned())
    }

    /// What `driver.intents` answers with the damage `sql`: the work it gives out, and the
    /// state of the `archive` of `kid`.
    fn with(sql: &str) -> Result<(Vec<String>, String), String> {
        let mut h = sharing();
        let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
            "operation_id": "stop"});
        call(&mut h, "operator", "member.terminate", &p).unwrap();
        // Other work of this Swarm, which must not wait for the repair of the other one.
        let d = |c: &str| format!("sha256:{}", c.repeat(64));
        let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
            "member_id": "new", "binding_kind": "paseo", "pool": "codex", "grants": [],
            "request_digest": d("a"), "launch_digest": d("b"), "prompt_digest": d("c"),
            "replay_key": "rk", "operation_id": "spawn"});
        call(&mut h, "driver", "member.spawn", &p).unwrap();
        if !sql.is_empty() {
            assert_eq!(raw(&h).execute(sql, []).unwrap(), 1, "{sql}");
        }
        let r = call(
            &mut h,
            "driver",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        )?;
        let of = |i: &Value| format!("{} {}", i["kind"], i["member_id"]).replace('"', "");
        let work = r["intents"].as_array().unwrap().iter().map(of).collect();
        let state = "SELECT state FROM intents WHERE kind = 'archive' AND member_id = 'kid'";
        let state = raw(&h).query_row(state, [], |r| r.get(0)).unwrap();
        Ok((work, state))
    }

    #[test]
    fn damage_of_a_session_of_another_swarm_does_not_stop_this_one() {
        let sound = (vec!["create new".to_owned()], "cancelled".to_owned());
        assert_eq!(with(""), Ok(sound.clone()));
        let row = format!("WHERE session_id = '{ZOE}'");
        let mut wrong = Vec::new();
        for set in [
            "epoch = 0",
            "epoch = -1",
            "member = '!'",
            "suspended = -1",
            // Also a session that is over, with this reason.
            "+ 'x'",
            "+ 'terminated'",
            "swarm_id = 'x'",
        ] {
            let sql = match set.strip_prefix("+ ") {
                None => format!("UPDATE sessions SET {set} {row}"),
                Some(reason) => format!(
                    "INSERT INTO past_sessions SELECT session_id, swarm_id, member, epoch, driver,
                         binding, suspended, NULL, {reason}, NULL FROM sessions {row}"
                ),
            };
            let got = with(&sql);
            if got.as_ref() != Ok(&sound) {
                wrong.push(format!("{set}: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }
}
