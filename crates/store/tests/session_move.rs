//! H1-GROWTH-2: a session that ends or is replaced moves from one table to another (SPEC
//! §15.4), together with everything else that belongs to its end. Wherever that is stopped, the
//! ledger is as before, and the same request does it whole the next time.

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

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

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, Value> {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        let raw: Value = serde_json::from_slice(&r.raw).unwrap();
        match r.ok() {
            Some(result) => Ok(Value::Object(result.clone())),
            None => Err(raw["error"].clone()),
        }
    }

    fn digest(c: &str) -> String {
        format!("sha256:{}", c.repeat(64))
    }

    /// `lead` and the generated member `gen` have a session each.
    fn world() -> (H, Value) {
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "p"}],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["p"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}]
        }))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "att"});
        call(&mut h, "driver", "driver.attach", &p).unwrap();
        let lead = json!({"session_id": LEAD, "epoch": 1});
        let spawn = json!({"swarm_id": SWARM, "parent": lead, "member_id": "gen",
            "binding_kind": "paseo", "pool": "p", "grants": [], "replay_key": "gen",
            "request_digest": digest("a"), "launch_digest": digest("b"),
            "prompt_digest": digest("c"), "operation_id": "spawn"});
        call(&mut h, "driver", "member.spawn", &spawn).unwrap();
        let session = bind(&mut h, "first").1["session"].clone();
        let send = json!({"swarm_id": SWARM, "from": lead, "to": "gen", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": "m"});
        call(&mut h, "driver", "message.send", &send).unwrap();
        let issue = json!({"swarm_id": SWARM, "ceiling": [], "session": session});
        call(&mut h, "driver", "session.credential.issue", &issue).unwrap();
        (h, session)
    }

    fn to_bind(h: &mut H, name: &str) -> Value {
        let work = call(h, "driver", "driver.intents", &json!({"swarm_id": SWARM})).unwrap();
        json!({"swarm_id": SWARM, "member_id": "gen", "operation_id": name,
            "intent_id": work["intents"][0]["intent_id"],
            "binding": {"kind": "paseo", "handle": name}})
    }

    fn bind(h: &mut H, name: &str) -> (Value, Value) {
        let p = to_bind(h, name);
        let done = call(h, "driver", "session.bind", &p).unwrap();
        (p, done)
    }

    fn raw(h: &H) -> Connection {
        Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap()
    }

    /// Every row of every table.
    fn whole(h: &H) -> Vec<String> {
        let db = raw(h);
        let mut stmt = db
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        let names: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let mut out = Vec::new();
        for name in names {
            let mut stmt = db.prepare(&format!("SELECT * FROM {name}")).unwrap();
            let n = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                let row: Vec<_> = (0..n).map(|i| r.get_ref(i).unwrap()).collect();
                out.push(format!("{name} {row:?}"));
            }
        }
        out
    }

    fn rows(h: &H, sql: &str) -> Vec<String> {
        let db = raw(h);
        let mut stmt = db.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    /// Stops `method` at every step of SQLite in turn, each time in a new copy of the ledger.
    fn stopped_everywhere(who: &str, method: &str, past: &str, p: impl Fn(&mut H, Value) -> Value) {
        let (mut h, session) = world();
        let p = p(&mut h, session);
        let before = whole(&h);
        let ready = h.prepared().unwrap();
        // The change is there as a whole, and the same request says so.
        let moved = |mut h: H, at: u64| {
            let r = call(&mut h, who, method, &p);
            assert!(r.is_ok(), "{method}, step {at}: {r:?}");
            let sql = "SELECT epoch || ' ' || coalesce(end_reason, 'replaced') FROM past_sessions";
            assert_eq!(rows(&h, sql), [past], "{method}, step {at}");
            let live = rows(&h, "SELECT epoch || '' FROM sessions WHERE member = 'gen'");
            let now: &[&str] = if past == "1 replaced" { &["2"] } else { &[] };
            assert_eq!(live, now, "{method}, step {at}");
            let h = h.restart().unwrap();
            assert!(
                h.service.is_served(&SWARM.parse().unwrap()),
                "{method}, step {at}"
            );
        };
        let mut unchanged = 0_u64;
        for at in 1.. {
            let mut h = ready.copy().unwrap();
            let stop = h.service.store_mut().stop_at_step().unwrap();
            stop.store(at, Ordering::Relaxed);
            let r = call(&mut h, who, method, &p);
            let reached = stop.swap(0, Ordering::Relaxed) == 0;
            if whole(&h) == before {
                let e = r.expect_err("an answer without its change");
                assert_eq!(e["code"], "internal", "{method}, step {at}: {e}");
                unchanged = unchanged.wrapping_add(1);
            } else {
                // The step can also be the last one of the commit: then the answer is an error,
                // and the driver has to ask again.
                moved(h, at);
            }
            if !reached {
                break;
            }
        }
        println!("{method}: unchanged after {unchanged} of the stops");
        assert!(unchanged > 500, "{method}: {unchanged}");
    }

    #[test]
    fn a_stopped_end_moves_no_half_session() {
        stopped_everywhere("driver", "session.end", "1 exited", |_, session| {
            json!({"swarm_id": SWARM, "session": session, "reason": "exited",
                "operation_id": "end"})
        });
    }

    #[test]
    fn a_stopped_bind_moves_no_half_session() {
        stopped_everywhere("driver", "session.bind", "1 replaced", |h, session| {
            let ask = json!({"swarm_id": SWARM, "member_id": "gen", "expected_session": session,
                "replay_key": "again", "operation_id": "reset"});
            call(h, "operator", "member.reset", &ask).unwrap();
            to_bind(h, "second")
        });
    }

    #[test]
    fn a_stopped_termination_moves_no_half_session() {
        stopped_everywhere("operator", "member.terminate", "1 terminated", |_, _| {
            json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "gen",
                "operation_id": "remove"})
        });
    }
}
