//! The policy frame rule (SPEC §7.1, Lead ruling #1441), a pre-existing gap closed in
//! P3-10b: `policy.commit` refuses a policy whose `policy.get` result would not fit
//! `max_frame`, and a stored policy that no longer fits after `max_frame` was lowered
//! answers `internal` while the connection and other reads are unaffected.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_proto::text::{Digest, Positive, Uint53};
    use swarm_kernel_proto::wire::{PolicyGetResult, PolicyWire};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const FRAME: usize = 16_384;
    /// `RESPONSE_OVERHEAD`: the bytes reserved for the response envelope.
    const RESERVE: usize = 512;

    fn run(input: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "authority".into(),
            input,
            expected,
        };
        for (store, verdict) in [
            ("memory", run_with::<MemoryStore>(&v)),
            ("sqlite", run_with::<SqliteStore>(&v)),
        ] {
            assert_eq!(verdict, Verdict::Passed, "{store}");
        }
    }

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A valid policy whose `wide` Role carries 15 scope entries of 1,000 bytes and
    /// one of `tail` bytes, so its size moves byte by byte with `tail`.
    fn policy(tail: usize) -> Value {
        let mut scope: Vec<String> = (0..15).map(|_| "a".repeat(1_000)).collect();
        scope.push("b".repeat(tail));
        json!({
            "format": 1,
            "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "orchestrator", "grants": [{"capability": "team.message", "scope": "*"}]},
                {"role_id": "wide", "grants": [{"capability": "files.read", "scope": scope}]}
            ],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "wide", "provider": "codex"}
            ],
            "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}
        })
    }

    /// The encoded length of the `policy.get` result revision 1 of `policy` gets.
    fn get_size(policy: &Value) -> usize {
        let wire: PolicyWire = serde_json::from_value(policy.clone()).unwrap();
        let result = PolicyGetResult {
            revision: Positive::try_from(1_u64).unwrap(),
            digest: Digest::try_from(d("dd")).unwrap(),
            policy_digest: wire.digest().unwrap(),
            policy: wire,
            committed_at_ms: Uint53::try_from(NOW).unwrap(),
        };
        serde_json::to_vec(&serde_json::to_value(&result).unwrap())
            .unwrap()
            .len()
    }

    fn commit(name: &str, policy: &Value) -> Value {
        json!({"name": name, "caller": "operator", "method": "policy.commit",
            "params": {"swarm_id": SWARM, "expected_revision": 0, "digest": d("dd"),
                "policy": policy, "operation_id": format!("op-{name}")}})
    }

    fn get(name: &str) -> Value {
        json!({"name": name, "caller": "operator", "method": "policy.get",
            "params": {"swarm_id": SWARM}})
    }

    /// At `max_frame` 16,384 a policy whose `policy.get` result is exactly 16,384 −
    /// 512 bytes commits; one byte more is `invalid_params` and commits nothing. After
    /// a restart one byte lower, the stored policy answers `internal` and the
    /// connection keeps serving other reads.
    #[test]
    fn policy_commit_refuses_a_policy_get_result_over_max_frame() {
        let probe = 100;
        let tail = probe + (FRAME - RESERVE) - get_size(&policy(probe));
        let fits = policy(tail);
        let over = policy(tail + 1);
        assert_eq!(get_size(&fits), FRAME - RESERVE);
        assert_eq!(get_size(&over), FRAME - RESERVE + 1);
        let f = json!({
            "config": {"max_frame": FRAME},
            "principals": {"operator": {"kind": "operator",
                "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]}}
        });
        run(
            json!({"fixture": f, "steps": [
                commit("over", &over),
                commit("fits", &fits),
                get("get"),
                {"name": "lower", "restart": true, "max_frame": FRAME - 1},
                {"name": "get_lowered", "connection": "c", "caller": "operator",
                    "method": "policy.get", "params": {"swarm_id": SWARM}},
                {"name": "status", "connection": "c", "caller": "operator",
                    "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "over", "error_code": "invalid_params"},
                    {"name": "fits", "result_fields": {"revision": 1}},
                    {"name": "get", "result_fields": {"revision": 1}},
                    {"name": "get_lowered", "error_code": "internal", "closed": false},
                    {"name": "status", "result_has": ["record"]}
                ]
            }),
        );
    }
}
