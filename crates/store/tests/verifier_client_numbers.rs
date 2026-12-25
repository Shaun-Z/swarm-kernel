//! No client can cause a damage mark (SPEC §15.11, Lead #420): the largest numbers that the
//! protocol lets a client send are stored and read back like any other. SQLite only, and
//! without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// The largest number of the protocol (SPEC §4).
    const MAX: u64 = (1 << 53) - 1;

    type H = Harness<SqliteStore>;

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap();
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        assert_eq!(r.code(), None, "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(r.ok().unwrap().clone())
    }

    /// An observer names the deadline of the next stage. The kernel stores it with the late
    /// threshold added to it and reads it when the next stage of the attempt arrives.
    #[test]
    fn an_observers_largest_deadline_is_no_damage() {
        let policy = json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "worker"}],
            "members": [{"member_id": "lead", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30}});
        for deadline in [NOW + 60_000, MAX] {
            let mut h = H::from_fixture(&json!({
                "policy": policy, "policy_revision": 1,
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                    "observer": {"kind": "observer", "id": OBS, "operator": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]}},
                "clock": {"now_utc_ms": NOW, "monotonic_ms": 0}}))
            .unwrap();
            let p = json!({"swarm_id": SWARM, "observer": OBS, "operation_id": "w",
                "policy_revision": 1, "control_revision": 1, "mode_revision": 1,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true}});
            let window = ok(&call(&mut h, "operator", "paseo.shadow.window.open", &p));
            let stage = |ordinal: u64, stage: &str, outcome: &str, data: Value| {
                json!({"window_id": window["window_id"], "observations": [{
                    "observation_id": format!("o-{ordinal}"), "observed_at": NOW,
                    "capture": {"run_id": "r", "ordinal": ordinal}, "kind": "stage",
                    "attempt_id": "a", "operation": "expiry", "stage": stage,
                    "policy_revision": 1, "native": {"outcome": outcome}, "data": data}]})
            };
            let expiry = json!({"delivery_ref": "d", "deadline_ms": deadline, "now_ms": NOW,
                "was_handed_off": "passed", "trigger": "deadline"});
            let outcome = json!({"delivery_ref": "d", "persisted": "written"});
            for p in [
                stage(1, "expiry", "uncertain", expiry),
                stage(2, "outcome", "uncertain", outcome),
            ] {
                let r = call(&mut h, "observer", "paseo.shadow.submit", &p);
                assert_eq!(r.code(), None, "deadline {deadline}: {p}");
                let r = ok(&r);
                assert_eq!(r["results"][0]["status"], "recorded", "{deadline}: {r}");
            }
            h.clock.advance(60_000);
            h.tick().unwrap();
            assert!(h.service.is_served(&SWARM.parse().unwrap()), "{deadline}");
            ok(&call(
                &mut h,
                "operator",
                "policy.get",
                &json!({"swarm_id": SWARM}),
            ));
        }
    }
}
