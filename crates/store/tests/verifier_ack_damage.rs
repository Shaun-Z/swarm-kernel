//! `message.ack` that names a damaged message of another Swarm (SPEC §15.9, §15.11):
//! the caller learns nothing, and its request does not mark that Swarm as damaged.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;

    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const SESSION: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn id(swarm: &str, n: u64) -> Value {
        json!({"swarm_id": swarm, "origin_node": NODE, "origin_seq": n})
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
        let on = ConnectionId(u64::from(who == "driver"));
        let c = h.caller(who).unwrap().on(on);
        h.call_at(&c, "0.4".parse().unwrap(), method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    /// Message 1 waits for bob of `SWARM`, message 2 for bob of `OTHER`.
    fn harness() -> (H, Caller) {
        let member = |m| json!({"member_id": m, "role_id": "w", "provider": "codex"});
        let message = |swarm, n| {
            json!({"message_id": id(swarm, n), "from_member_id": "alice",
                "to_member_id": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "admitted_at_utc_ms": NOW})
        };
        let delivery = |swarm, n: u64| {
            json!({"message_id": id(swarm, n), "state": "queued",
                "delivery_id": format!("dlv_0{n}23456789ABCDEFGHJKMNPQRS"),
                "expires_at_utc_ms": NOW + 3_600_000})
        };
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("alice"), member("bob")],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: kernel, OTHER: kernel},
            "sessions": [{"session_id": SESSION, "member_id": "bob", "driver_id": DRV,
                "epoch": 1}],
            "messages": [message(SWARM, 1), message(OTHER, 2)],
            "deliveries": [delivery(SWARM, 1), delivery(OTHER, 2)], "grants": []
        });
        let mut h: H = authority_harness(&f).unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        let p = json!({"swarm_id": SWARM, "session": {"session_id": SESSION, "epoch": 1}});
        let issued = ok(&call(&mut h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut bob = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        bob.credential_epoch = Some(1);
        (h, bob)
    }

    /// Every column of the other Swarm's message and delivery in turn.
    #[test]
    fn a_damaged_message_elsewhere_is_only_not_found() {
        let mut met = 0;
        for (table, column, value) in damages() {
            let what = format!("{table}.{column} = {value}");
            let (mut h, bob) = harness();
            let sql = format!("UPDATE {table} SET {column} = {value} WHERE swarm = '{OTHER}'");
            assert_eq!(open(&h).execute(&sql, []), Ok(1), "{what}");
            let p = json!({"message_ids": [id(OTHER, 2), id(SWARM, 1)]});
            let r = h.call_at(&bob, "0.4".parse().unwrap(), "message.ack", &p);
            let want = json!({"results": [
                {"message_id": id(OTHER, 2), "result": "not_found"},
                {"message_id": id(SWARM, 1), "result": "consumed"}]});
            assert_eq!(ok(&r), want, "{what}");
            let other = json!({"swarm_id": OTHER});
            let mode = |h: &mut H| call(h, "operator", "paseo.swarm.mode.get", &other);
            ok(&mode(&mut h));
            // The same damage counts when its own operator reads the row.
            let list = call(&mut h, "operator", "message.list", &other);
            if list.code() == Some("corrupt_store") {
                met += 1;
                // `message.list` refuses unreadable content without a mark (open question).
                if column != "content" {
                    assert_eq!(mode(&mut h).code(), Some("corrupt_store"), "{what}");
                }
            }
        }
        assert!(met >= 10, "{met}");
    }

    /// Values of the column's own type that no kernel writes.
    fn damages() -> Vec<(&'static str, String, &'static str)> {
        let (h, _) = harness();
        let db = open(&h);
        let mut out = Vec::new();
        for table in ["messages", "deliveries"] {
            let sql = format!("SELECT name, type FROM pragma_table_info('{table}')");
            let mut q = db.prepare(&sql).unwrap();
            let columns = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            for column in columns {
                let (name, kind): (String, String) = column.unwrap();
                // What makes the row the one that the request names.
                if ["swarm", "node", "seq"].contains(&name.as_str()) {
                    continue;
                }
                let values: &[&str] = match kind.as_str() {
                    "TEXT" => &["''", "'x'"],
                    "INTEGER" => &["-1", "9223372036854775807"],
                    _ => &["x'7b'"],
                };
                out.extend(values.iter().map(|v| (table, name.clone(), *v)));
            }
        }
        out
    }

    fn open(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }
}
