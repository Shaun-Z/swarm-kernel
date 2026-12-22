//! H1-4, verifier (Lead #402): a driver whose stored `operator` cannot be read is not
//! revoked with its operator. While the row is damaged, neither the driver nor a session
//! credential it issued gets anything through a connection that is already open. After
//! a repair they work again, until the operator is revoked once more. Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::PrincipalRef;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";

    fn harness() -> H {
        authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2,
                "roles": [{"role_id": "r",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "alice", "role_id": "r"},
                    {"member_id": "bob", "role_id": "r"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [{"session_id": ALICE, "member_id": "alice", "driver_id": DRV,
                "epoch": 1}]
        }))
        .unwrap()
    }

    fn call(h: &mut H, c: &Caller, method: &str, p: &Value) -> Result<Value, String> {
        let r = h.call_at(c, "0.3".parse().unwrap(), method, p);
        r.ok()
            .map(|m| Value::Object(m.clone()))
            .ok_or_else(|| r.code().unwrap_or("none").to_owned())
    }

    /// The outcome of a `message.send` by the driver and by alice's own credential.
    fn send(h: &mut H, [driver, alice]: &[Caller; 2], key: &str) -> [Result<(), String>; 2] {
        let own = json!({"to": "bob", "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": format!("own-{key}")});
        let mut attested = own.clone();
        attested["swarm_id"] = json!(SWARM);
        attested["from"] = json!({"session_id": ALICE, "epoch": 1});
        attested["idempotency_key"] = json!(format!("driver-{key}"));
        [
            call(h, driver, "message.send", &attested).map(drop),
            call(h, alice, "message.send", &own).map(drop),
        ]
    }

    fn revoke_operator(h: &mut H) -> bool {
        let id = PrincipalRef::Operator(OP.parse().unwrap());
        h.service.revoke_principal(&id).unwrap().0.incomplete
    }

    #[test]
    fn a_driver_of_an_unreadable_operator_is_refused_until_it_is_repaired() {
        let mut h = harness();
        let mut driver = h.caller("driver").unwrap().on(ConnectionId(1));
        driver.credential_epoch = Some(1);
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "a"});
        call(&mut h, &driver, "driver.attach", &attach).unwrap();
        let issue = json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1}});
        let issued = call(&mut h, &driver, "session.credential.issue", &issue).unwrap();
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut alice = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(2));
        alice.credential_epoch = Some(1);
        let open = [driver, alice];
        let db = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        let set = |operator: &str| {
            let sql = "UPDATE principals SET operator = ?2 WHERE principal_id = ?1";
            assert_eq!(db.execute(sql, [DRV, operator]).unwrap(), 1);
        };
        assert_eq!(send(&mut h, &open, "1"), [Ok(()), Ok(())]);

        set("garbage");
        assert!(revoke_operator(&mut h), "the command says so");
        let refused = ["corrupt_store", "unauthenticated"].map(|e| Err(e.to_owned()));
        assert_eq!(send(&mut h, &open, "2"), refused);

        set(OP);
        assert_eq!(send(&mut h, &open, "3"), [Ok(()), Ok(())]);
        assert!(!revoke_operator(&mut h));
        let refused = ["unauthenticated"; 2].map(|e| Err(e.to_owned()));
        assert_eq!(send(&mut h, &open, "4"), refused);
    }
}
