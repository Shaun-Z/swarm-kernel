//! A repeated `operation_id` with other params (SPEC §7.1, H1-4 step f): every method
//! names the reason from 0.3 on, and answers a bare `conflict` below it. Without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    fn policy(expiry: u64) -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead", "roles": [{"role_id": "r"}],
            "members": [{"member_id": "lead", "role_id": "r", "provider": "codex"}],
            "concurrency": {"per_provider": {}, "expiry_minutes": expiry}})
    }

    fn check<S: FixtureStore>(version: Version, reason: Option<&str>) {
        let mut h: Harness<S> = authority_harness(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": policy(30),
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS",
                    "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS",
                    "scopes": [SWARM]}}
        }))
        .expect("harness");
        let commit = |expiry: u64| {
            json!({"swarm_id": SWARM, "operation_id": "same", "expected_revision": 1,
                "digest": format!("sha256:{}", "aa".repeat(32)), "policy": policy(expiry)})
        };
        let register =
            |team: &str| json!({"operation_id": "same", "locator": "/a", "team_id": team});
        let bind = |agent: &str| {
            json!({"swarm_id": SWARM, "operation_id": "same", "member_id": "lead",
                "binding": {"kind": "paseo", "agent_id": agent}})
        };
        for (who, method, first, other) in [
            (
                "operator",
                "paseo.swarm.register",
                register("a"),
                register("b"),
            ),
            ("operator", "policy.commit", commit(31), commit(32)),
            ("driver", "session.bind", bind("a"), bind("b")),
        ] {
            // Only a 0.3 session has the methods of the extension.
            if version < Version::V0_3 && method.starts_with("paseo.") {
                continue;
            }
            let caller = h.caller(who).expect("caller");
            let done = h.call_at(&caller, version, method, &first);
            let result = done
                .ok()
                .unwrap_or_else(|| panic!("{method}: {done:?}"))
                .clone();
            let r = h.call_at(&caller, version, method, &other);
            let error = &serde_json::from_slice::<Value>(&r.raw).expect("json")["error"];
            assert_eq!(error["code"], "conflict", "{method}: {error}");
            assert_eq!(
                error["data"]["reason"].as_str(),
                reason,
                "{method}: {error}"
            );
            // The stored result is still the first call's.
            let again = h.call_at(&caller, version, method, &first);
            assert_eq!(again.ok(), Some(&result), "{method}");
        }
    }

    #[test]
    fn a_reused_operation_id_names_the_reason_from_0_3_on() {
        for (version, reason) in [
            (Version::V0_1, None),
            (Version::V0_2, None),
            (Version::V0_3, Some("operation_conflict")),
        ] {
            check::<MemoryStore>(version, reason);
            check::<SqliteStore>(version, reason);
        }
    }
}
