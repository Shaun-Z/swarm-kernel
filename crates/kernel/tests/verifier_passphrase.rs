//! A passphrase whose owner cannot be read is not the same as no passphrase (SPEC §12.4, §15.11).
//! Without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU8, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel::operator;
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::traits::{Clock as _, RandomError, RandomSource};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore as _;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";

    struct Seq(AtomicU8);
    impl RandomSource for Seq {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            buf.fill(self.0.fetch_add(1, Ordering::Relaxed));
            Ok(())
        }
    }

    struct Typed;
    impl Terminal for Typed {
        fn show(&mut self, _: &str) -> Result<(), TerminalError> {
            Ok(())
        }
        fn secret(&mut self, _: &str) -> Result<Secret, TerminalError> {
            let mut it = b"correct horse battery staple\n".iter().copied();
            read_line(|| Ok(it.next()))
        }
    }

    type Kernel = Harness<SqliteStore>;

    /// `operator passphrase set`.
    fn set(h: &mut Kernel, random: &Seq) -> Result<Value, String> {
        let at = h.clock.wall();
        operator::set(
            h.service.store_mut(),
            &mut Typed,
            random,
            &OP.parse().unwrap(),
            at,
        )
    }

    /// A `policy.commit` with the token of the operator and without an approval.
    fn commit(h: &mut Kernel) -> Option<String> {
        let p = json!({"swarm_id": SWARM, "expected_revision": 1, "operation_id": "op-1",
            "digest": format!("sha256:{}", "dd".repeat(32)), "policy": policy()});
        let c = h.caller("operator").unwrap().on(ConnectionId(1));
        let r = h.call_at(&c, "0.3".parse().unwrap(), "policy.commit", &p);
        let raw: Value = serde_json::from_slice(&r.raw).unwrap();
        Some(raw.get("error")?["code"].as_str().unwrap().to_owned())
    }

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": []}],
            "members": [{"member_id": "lead", "role_id": "boss", "provider": "p"}],
            "concurrency": {"per_provider": {"p": 1}, "expiry_minutes": 30}})
    }

    #[test]
    fn a_passphrase_that_cannot_be_read_is_not_none() {
        let mut wrong = Vec::new();
        for authority in ["native", "kernel"] {
            for value in [
                "principal_id",
                "''",
                "'x y'",
                "CAST(x'61FF' AS TEXT)",
                // An operator that the ledger does not have.
                "'op_7123456789ABCDEFGHJKMNPQRS'",
                // Principals that it has, and that can have no passphrase.
                "(SELECT principal_id FROM principals WHERE kind = 'driver')",
                "(SELECT principal_id FROM principals WHERE kind = 'observer')",
            ] {
                let case = format!("{authority} {value}");
                let mut fixture = json!({
                    "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                    "policy": policy(),
                    "principals": {
                        "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                        "driver": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS",
                            "scopes": [SWARM], "operator": OP, "capabilities": ["ack"]},
                        "observer": {"kind": "observer", "id": "obs_0123456789ABCDEFGHJKMNPQRS",
                            "scopes": [SWARM], "operator": OP, "capabilities": ["ext.paseo"]}},
                    "grants": []});
                if authority == "kernel" {
                    fixture["authority"] = json!({SWARM: {"authority": "kernel",
                        "native_mode": "off", "mode_revision": 1}});
                }
                let mut h = authority_harness::<SqliteStore>(&fixture).unwrap();
                let random = Seq(AtomicU8::new(1));
                set(&mut h, &random).unwrap();
                assert_eq!(commit(&mut h).as_deref(), Some("forbidden"), "{case}");
                let dir = h.service.store().temp_dir().unwrap();
                let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
                db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                let sql = format!("UPDATE operator_passphrase SET principal_id = {value}");
                assert_eq!(db.execute(&sql, []).unwrap(), 1);
                drop(db);
                // A kernel that does not start gives nobody anything.
                let Ok(mut h) = h.restart() else {
                    assert_ne!(value, "principal_id", "{case}: a sound ledger starts");
                    continue;
                };
                if commit(&mut h).is_none() {
                    wrong.push(format!("{case}: committed without an approval"));
                }
                if set(&mut h, &random).is_ok() {
                    wrong.push(format!("{case}: a new passphrase without the old one"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
