//! A repeated `operation_id` with other params (SPEC §7.1, H1-4 step f): every method
//! names the reason. Without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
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

    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";

    /// The kernel gets the Swarm, and the driver the work to bind `lead`.
    fn to_bind<S: FixtureStore>(h: &mut Harness<S>) {
        let _host = h.to_kernel().expect("kernel");
        h.attach().expect("attach");
        let digest = format!("sha256:{}", "aa".repeat(32));
        let intent = json!({"intent_id": INTENT, "kind": "create", "member_id": "lead",
            "origin": "apply", "replay_key": "rk", "launch_digest": digest,
            "prompt_digest": digest});
        h.seed_intents(&json!({"intents": [intent]}))
            .expect("intent");
        let driver = h.caller("driver").expect("caller");
        let work = h.call(&driver, "driver.intents", &json!({"swarm_id": SWARM}));
        assert_eq!(work.code(), None);
    }

    fn check<S: FixtureStore>() {
        let mut h: Harness<S> = authority_harness(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": policy(30),
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS",
                    "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS",
                    "scopes": [SWARM], "capabilities": ["lifecycle"]}}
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
                "intent_id": INTENT,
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
            if method == "session.bind" {
                to_bind(&mut h);
            }
            let caller = h.caller(who).expect("caller");
            let done = h.call(&caller, method, &first);
            let result = done
                .ok()
                .unwrap_or_else(|| panic!("{method}: {done:?}"))
                .clone();
            let r = h.call(&caller, method, &other);
            let error = &serde_json::from_slice::<Value>(&r.raw).expect("json")["error"];
            assert_eq!(error["code"], "conflict", "{method}: {error}");
            assert_eq!(
                error["data"]["reason"].as_str(),
                Some("operation_conflict"),
                "{method}: {error}"
            );
            // The stored result is still the first call's.
            let again = h.call(&caller, method, &first);
            assert_eq!(again.ok(), Some(&result), "{method}");
        }
    }

    #[test]
    fn a_reused_operation_id_names_the_reason() {
        check::<MemoryStore>();
        check::<SqliteStore>();
    }
}
