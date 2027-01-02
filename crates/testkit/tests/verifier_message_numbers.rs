//! Independent security verification tests for P3-36 (message numbers across a switch;
//! SPEC §14.9, §14.10; plan `P3-36-plan.md`):
//! 1. Idempotent `paseo.swarm.mode.commit` replay after messages advanced the counter.
//! 2. Exact `2^40` hand-off -> message `2^40 + 1` -> hand-back -> refusal above `2^40`.
//! 3. Non-zero `last_origin_seq` in `offline_downgrade`, replay, and pre-P3-36 conflict.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_proto::ext_paseo::switch::{MAX_LAST_NATIVE_SEQ, manifest_digest};
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{NODE, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN: u64 = 60_000;

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "worker", "pool": "claude"},
                {"member_id": "alice", "role_id": "worker", "pool": "codex"}],
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
    }

    fn expected(mut p: Value, [mode, policy, placement, epoch]: [u64; 4]) -> Value {
        p["expected_mode_revision"] = json!(mode);
        p["expected_policy_revision"] = json!(policy);
        // Members and drivers change them, so a switch to `native` does not name them.
        if p["to"] != "native" {
            p["expected_placement_revision"] = json!(placement);
            p["expected_lineage_revision"] = json!(0);
            p["expected_driver_epoch"] = json!(epoch);
        }
        p
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "worker-1",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    fn to_kernel(op: &str, last_native_seq: u64, now: [u64; 4]) -> Value {
        let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
        let p = json!({"swarm_id": SWARM, "operation_id": op, "to": "kernel",
            "drain_timeout_ms": DRAIN, "host": host(),
            "manifest_digest": manifest_digest(std::iter::empty()).unwrap().as_str(),
            "manifest_count": 0,
            "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
            "import": [], "parentless_generated": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [DRV],
            "last_native_seq": last_native_seq});
        expected(p, now)
    }

    fn to_native(op: &str, now: [u64; 4]) -> Value {
        let p = json!({"swarm_id": SWARM, "operation_id": op, "to": "native",
            "native_mode": "off", "drain_timeout_ms": DRAIN, "host": host()});
        expected(p, now)
    }

    fn make_grants(begins: &[Value]) -> Value {
        json!(
            begins
                .iter()
                .map(|p| {
                    json!({"operator": "operator", "kind": "operation", "method": "paseo.swarm.mode.begin",
                        "operation_id": p["operation_id"].clone(), "swarm_id": SWARM,
                        "request": {"method": "paseo.swarm.mode.begin", "params": p}})
                })
                .collect::<Vec<_>>()
        )
    }

    fn fixture_with(begins: &[Value], seq: Option<u64>) -> Value {
        let mut f = json!({
            "policy": policy(),
            // Only a Swarm that was under the kernel has a message.
            "authority": {SWARM: {"authority": "native", "native_mode": "off",
                "mode_revision": if seq.is_some() { 2 } else { 0 }}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "grants": make_grants(begins)
        });
        if let Some(s) = seq {
            f["messages"] = json!([{"message_id":
                {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": s},
                "thread_id": "t1", "summary": "s", "body": "b", "from_member_id": "lead",
                "to_member_id": "alice", "admitted_at_utc_ms": NOW}]);
        }
        f
    }

    fn step(name: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "caller": "operator", "method": method, "params": params})
    }

    fn commit(name: &str, op: &str, of: &str, bind: bool) -> Value {
        let mut p = json!({"operation_id": op,
            "use_results": {"transition_id": format!("{of}.transition_id")}});
        if bind {
            let bound = |m: &str| json!({"member_id": m, "driver_id": DRV, "binding": {"kind": "paseo", "handle": m}});
            p["bindings"] = json!([bound("lead"), bound("alice")]);
        }
        step(name, "paseo.swarm.mode.commit", p)
    }

    fn attach(mode: u64) -> Value {
        json!({"name": format!("attach-{mode}"), "caller": "driver", "connection": "w",
            "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": mode,
                "binding_kinds": ["paseo"], "operation_id": format!("op-attach-{mode}")}})
    }

    fn send(name: &str, of: &str) -> Value {
        json!({"name": name, "caller": "driver", "connection": "w", "method": "message.send",
            "params": {"swarm_id": SWARM, "to": "alice", "thread_id": "t1", "summary": "s",
                "body": "b", "idempotency_key": name,
                "use_results": {"from": format!("{of}.sessions.1.session")}}})
    }

    fn run(fixture: Value, steps: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "authority".into(),
            input: json!({"fixture": fixture, "steps": steps}),
            expected,
        };
        for (store, verdict) in [
            ("memory", run_with::<MemoryStore>(&v)),
            ("sqlite", run_with::<SqliteStore>(&v)),
        ] {
            assert_eq!(verdict, Verdict::Passed, "{store}");
        }
    }

    #[test]
    fn an_idempotent_commit_replay_after_messages_keeps_the_counter() {
        let f = fixture_with(&[to_kernel("op-b", 41, [2, 1, 0, 0])], Some(7));
        run(
            f,
            json!([
                step(
                    "b",
                    "paseo.swarm.mode.begin",
                    to_kernel("op-b", 41, [2, 1, 0, 0])
                ),
                commit("c1", "op-c", "b", true),
                attach(3),
                send("m1", "c1"),
                send("m2", "c1"),
                commit("replay", "op-c", "b", true),
                send("m3", "c1")
            ]),
            json!({
                "step_expectations": [
                    {"name": "m1", "result_fields": {"message_id.origin_seq": 42}},
                    {"name": "m2", "result_fields": {"message_id.origin_seq": 43}},
                    {"name": "replay", "result_fields": {"mode_revision": 3}},
                    {"name": "m3", "result_fields": {"message_id.origin_seq": 44}}
                ],
                "audit_counts": {"swarm.mode.commit": 1}
            }),
        );
    }

    #[test]
    fn upper_limit_handback_passes_above_2_to_40_and_blocks_reentry_with_that_number() {
        let max = MAX_LAST_NATIVE_SEQ;
        let f = fixture_with(
            &[
                to_kernel("op-b1", max, [0, 1, 0, 0]),
                to_native("op-n1", [1, 2, 1, 2]),
                to_kernel("op-b2", 0, [2, 2, 1, 3]),
            ],
            None,
        );
        run(
            f,
            json!([
                step("b1", "paseo.swarm.mode.begin", to_kernel("op-b1", max, [0, 1, 0, 0])),
                commit("c1", "op-c1", "b1", true),
                attach(1),
                send("m1", "c1"),
                step("n1", "paseo.swarm.mode.begin", to_native("op-n1", [1, 2, 1, 2])),
                {"name": "tick", "tick": true, "advance_ms": DRAIN},
                commit("o1", "op-o1", "n1", false),
                step(
                    "hdr",
                    "paseo.swarm.handback.get",
                    json!({"swarm_id": SWARM, "part": "header",
                        "use_results": {"handback_id": "o1.handback_id"}})
                ),
                step(
                    "too_high",
                    "paseo.swarm.mode.begin",
                    to_kernel("op-b_high", max + 1, [2, 2, 1, 3])
                ),
                step("b2", "paseo.swarm.mode.begin", to_kernel("op-b2", 0, [2, 2, 1, 3])),
                commit("c2", "op-c2", "b2", true),
                attach(3),
                send("m2", "c2")
            ]),
            json!({
                "step_expectations": [
                    {"name": "m1", "result_fields": {"message_id.origin_seq": max + 1}},
                    {"name": "hdr", "result_fields": {"header.last_origin_seq": max + 1}},
                    {"name": "too_high", "error_code": "invalid_params"},
                    {"name": "m2", "result_fields": {"message_id.origin_seq": max + 2}}
                ]
            }),
        );
    }

    #[test]
    fn offline_downgrade_reports_nonzero_seq_replays_and_refuses_pre_p336_record() {
        let f = fixture_with(&[to_kernel("op-b", 12, [2, 1, 0, 0])], Some(5));
        let off_params = expected(
            json!({"swarm_id": SWARM, "operation_id": "op-off", "native_mode": "off"}),
            [3, 2, 1, 2],
        );
        run(
            f,
            json!([
                step("b", "paseo.swarm.mode.begin", to_kernel("op-b", 12, [2, 1, 0, 0])),
                commit("c", "op-c", "b", true),
                attach(3),
                send("m1", "c"),
                send("m2", "c"),
                {"name": "off1", "offline_downgrade": {"operator": "operator", "params": off_params}},
                {"name": "off2", "offline_downgrade": {"operator": "operator", "params": off_params}},
                {"name": "old", "forget_message_numbers": true},
                step("mode", "paseo.swarm.mode.get", json!({"swarm_id": SWARM})),
                {"name": "off_old", "offline_downgrade": {"operator": "operator", "params": off_params}}
            ]),
            json!({
                "step_expectations": [
                    {"name": "m1", "result_fields": {"message_id.origin_seq": 13}},
                    {"name": "m2", "result_fields": {"message_id.origin_seq": 14}},
                    {"name": "off1", "result_fields": {"handback.header.last_origin_seq": 14}},
                    {"name": "off2", "result_fields": {"handback.header.last_origin_seq": 14}},
                    {"name": "mode", "result_fields": {"handback_damaged": true, "last_origin_seq": 14}},
                    {"name": "off_old", "error_code": "corrupt_store"}
                ]
            }),
        );
    }
}
