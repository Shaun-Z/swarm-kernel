//! Authority separation and the fail-closed rules for `kernel` Swarms (SPEC §14.12,
//! §14.14 item 11; P3-11a), through the phase-3 step runner on both store
//! backends: one test per row of the fail-closed table. Each shadow `incomplete`
//! cause has an authoritative counterpart that refuses, never allows.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const GHOST: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN: &str = "sess_5123456789ABCDEFGHJKMNPQRS";
    const PROP: &str = "prop_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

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

    /// A `kernel` Swarm with `lead`, `alice` and `bob` bound by `driver_a` at epoch
    /// 1 and one queued message alice → bob. `carol` is a policy member without a
    /// session; `ghost` (session GHOST) is bound but in neither the policy nor the
    /// lineage.
    fn fixture() -> Value {
        json!({
            "policy": {
                "format": 1,
                "orchestrator_member_id": "lead",
                "roles": [
                    {"role_id": "orchestrator", "grants": [
                        {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
                    {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}
                ],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"},
                    {"member_id": "carol", "role_id": "worker", "provider": "codex"}
                ],
                "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                    "allowed_providers": ["codex"]}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM],
                    "capabilities": ["ack", "lifecycle"]}
            },
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "member_id": "bob",
                    "driver_id": DRV, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": GHOST, "member_id": "ghost", "driver_id": DRV, "epoch": 1}
            ],
            "messages": [{
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": "alice", "to_member_id": "bob",
                "admitted_at_utc_ms": NOW
            }],
            "deliveries": [{
                "delivery_id": DLV,
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
                "expires_at_utc_ms": NOW + 1_800_000
            }]
        })
    }

    fn attach() -> Value {
        json!({"name": "attach", "connection": "w", "caller": "driver_a", "method": "driver.attach",
            "params": {"swarm_id": SWARM, "worker_generation": 1, "expected_mode_revision": 1,
                "operation_id": "op-attach"}})
    }

    fn driver(name: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": method,
            "params": params})
    }

    fn send(name: &str, from: &str, epoch: u64, to: &str) -> Value {
        driver(
            name,
            "message.send",
            json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": epoch}, "to": to,
                "thread_id": "t1", "summary": "s", "body": "b",
                "idempotency_key": format!("k-{name}")}),
        )
    }

    fn spawn(name: &str, parent: &str, member: &str) -> Value {
        driver(
            name,
            "member.spawn",
            json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
                "member_id": member, "provider": "codex",
                "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": format!("rk-{name}"), "operation_id": format!("op-{name}")}),
        )
    }

    fn terminate(name: &str, actor: &str, target: &str) -> Value {
        driver(
            name,
            "member.terminate",
            json!({"swarm_id": SWARM, "scope": "one", "actor": {"session_id": actor, "epoch": 1},
                "target_member_id": target, "operation_id": format!("op-{name}")}),
        )
    }

    fn refused(name: &str, code: &str, reason: &str) -> Value {
        json!({"name": name, "error_code": code, "error_reason": reason})
    }

    /// `facts_missing` → no current session (Lead ruling #1661, option A): a known
    /// session that is not current gets `forbidden` / `not_live` as a parent or
    /// actor and `conflict` as a stale sender epoch (§7.1); a session reference that
    /// was never bound keeps §7.1's `not_found` (the driver supplied it). A
    /// recipient without a session is queued and never leased.
    #[test]
    fn facts_missing_refuses_or_queues() {
        let mut f = fixture();
        // alice's current session is at epoch 2: epoch 1 is stale.
        f["sessions"][0]["epoch"] = json!(2);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                send("stale_sender", ALICE, 1, "bob"),
                spawn("stale_parent", ALICE, "kid"),
                terminate("stale_actor", ALICE, "bob"),
                send("unknown_sender", UNKNOWN, 1, "bob"),
                spawn("unknown_parent", UNKNOWN, "kid"),
                terminate("unknown_actor", UNKNOWN, "bob"),
                send("to_unbound", LEAD, 1, "carol"),
                driver("lease", "driver.lease", json!({}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "stale_sender", "error_code": "conflict"},
                    refused("stale_parent", "forbidden", "not_live"),
                    refused("stale_actor", "forbidden", "not_live"),
                    {"name": "unknown_sender", "error_code": "not_found"},
                    {"name": "unknown_parent", "error_code": "not_found"},
                    {"name": "unknown_actor", "error_code": "not_found"},
                    {"name": "to_unbound", "result_has": ["message_id"]},
                    {"name": "lease", "leases": [DLV]}
                ],
                "audit_counts": {"member.spawn": 0, "member.terminate": 0}
            }),
        );
    }

    /// `lineage_unknown` → a member in neither the policy nor the lineage:
    /// `not_found` as recipient, target or bind; `forbidden` / `not_live` as sender,
    /// parent or actor.
    #[test]
    fn lineage_unknown_is_not_found_or_not_live() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                send("to_ghost", LEAD, 1, "ghost"),
                terminate("target_ghost", LEAD, "ghost"),
                driver("bind_ghost", "session.bind", json!({"swarm_id": SWARM,
                    "member_id": "ghost", "binding": {"kind": "paseo", "agent_id": "agent-g"},
                    "operation_id": "op-bind-ghost",
                    "intent_id": "int_1123456789ABCDEFGHJKMNPQRS"})),
                send("from_ghost", GHOST, 1, "bob"),
                spawn("ghost_parent", GHOST, "kid"),
                terminate("ghost_actor", GHOST, "bob")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "to_ghost", "error_code": "not_found"},
                    {"name": "target_ghost", "error_code": "not_found"},
                    {"name": "bind_ghost", "error_code": "not_found"},
                    refused("from_ghost", "forbidden", "not_live"),
                    refused("ghost_parent", "forbidden", "not_live"),
                    refused("ghost_actor", "forbidden", "not_live")
                ],
                "audit_counts": {"member.spawn": 0, "member.terminate": 0}
            }),
        );
    }

    /// `proposal_missing` → `member.approve` of an unknown proposal: the §12.4 gate
    /// runs first, so an operator with a passphrase and no grant gets `forbidden` /
    /// `approval_required` whether or not the proposal exists; with a grant for
    /// exactly this request the unknown proposal gets `not_found` (Lead ruling
    /// #1661).
    #[test]
    fn proposal_missing_is_not_found_behind_the_gate() {
        let approve = json!({"swarm_id": SWARM, "proposal_id": PROP,
            "proposal_digest": d("dd"), "operation_id": "op-a"});
        let mut f = fixture();
        f["passphrases"] = json!(["operator"]);
        run(
            json!({"fixture": f.clone(), "steps": [
                {"name": "ungated", "caller": "operator", "method": "member.approve",
                    "params": approve}
            ]}),
            json!({"step_expectations": [refused("ungated", "forbidden", "approval_required")]}),
        );
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "member.approve", "operation_id": "op-a", "swarm_id": SWARM,
            "request": {"method": "member.approve", "params": approve}}]);
        run(
            json!({"fixture": f, "steps": [
                {"name": "granted", "caller": "operator", "method": "member.approve",
                    "params": approve}
            ]}),
            json!({"step_expectations": [{"name": "granted", "error_code": "not_found"}]}),
        );
    }

    /// `baseline_missing` → no committed policy: every method that needs one gets
    /// `not_found`, and nothing is admitted or leased.
    #[test]
    fn baseline_missing_is_not_found() {
        let mut f = fixture();
        f["policy"] = Value::Null;
        f["messages"] = json!([]);
        f["deliveries"] = json!([]);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                send("send", LEAD, 1, "bob"),
                spawn("spawn", LEAD, "kid"),
                terminate("terminate", LEAD, "bob"),
                {"name": "policy_get", "caller": "operator", "method": "policy.get",
                    "params": {"swarm_id": SWARM}},
                driver("lease", "driver.lease", json!({}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "send", "error_code": "not_found"},
                    {"name": "spawn", "error_code": "not_found"},
                    {"name": "terminate", "error_code": "not_found"},
                    {"name": "policy_get", "error_code": "not_found"},
                    {"name": "lease", "leases": []}
                ],
                "audit_counts": {"member.spawn": 0, "member.terminate": 0}
            }),
        );
    }

    /// `evaluator_unavailable` → `internal`, nothing committed: a store failure while
    /// a decision is written leaves no message, delivery or audit row, and the
    /// retry commits once.
    #[test]
    fn evaluator_unavailable_is_internal_and_commits_nothing() {
        let mut faulty = send("faulty", LEAD, 1, "bob");
        faulty["fail_point"] = json!("store.admit.after_delivery");
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                faulty,
                send("retry", LEAD, 1, "bob")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "faulty", "error_code": "internal"},
                    {"name": "retry", "result_has": ["message_id"]}
                ],
                "audit_counts": {"message.admitted": 1}
            }),
        );
    }

    /// No contrary Observer facts can enter for a `kernel` Swarm (§14.12, Lead
    /// ruling #1661): `paseo.shadow.window.open`, `paseo.shadow.submit` and `paseo.shadow.gap` get
    /// `conflict` / `not_native` in a 0.3 session and `forbidden` without data in a
    /// lower one (§14.1), even for a window left open (a state the switch commit
    /// never leaves: it closes the window; reached here by rewriting the record).
    /// Closing the old window adds nothing and stays allowed.
    #[test]
    fn shadow_writes_on_a_kernel_swarm_are_refused() {
        let mut f = fixture();
        f["authority"] = json!({SWARM: {"authority": "native", "native_mode": "shadow",
            "mode_revision": 2}});
        f["principals"]["observer"] = json!({"kind": "observer", "id": OBS,
            "operator": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]});
        let window = json!({"window_id": "open.window_id"});
        let submit = |name: &str, version: &str| {
            json!({"name": name, "version": version, "caller": "observer",
                "method": "paseo.shadow.submit", "params": {"use_results": window,
                "observations": [{"observation_id": format!("obs-{name}"),
                    "observed_at": NOW, "capture": {"run_id": "run-1", "ordinal": 1},
                    "kind": "stage", "attempt_id": "attempt-1", "operation": "direct_send",
                    "stage": "submit", "policy_revision": 1, "native": {"outcome": "allow"},
                    "data": {"from_member_id": "ghost", "to_member_id": "bob",
                        "target_count": "one", "thread_id": "t1", "body_bytes": 1,
                        "summary_bytes": 1, "checks": {"live_sender": "passed",
                            "grants": "passed", "ancestry": "passed", "project": "passed",
                            "workspace": "passed"},
                        "label_routing": true, "sender_binding": "matched",
                        "recipient_binding": "matched", "recipient_occupancy": "idle",
                        "recipient_reserved": false}}]}})
        };
        let gap = |name: &str, version: &str| {
            json!({"name": name, "version": version, "caller": "observer",
                "method": "paseo.shadow.gap", "params": {"use_results": window,
                "gap_id": format!("gap-{name}"), "reason": "other", "count": 1,
                "from": NOW - 1_000, "to": NOW}})
        };
        let open = |name: &str| {
            json!({"name": name, "caller": "operator", "method": "paseo.shadow.window.open",
                "params": {"swarm_id": SWARM, "observer": OBS, "operation_id": format!("w-{name}"),
                    "policy_revision": 1, "control_revision": 0, "mode_revision": 2,
                    "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                        "members_sandboxed": true}}})
        };
        run(
            json!({"fixture": f, "steps": [
                open("open"),
                {"name": "flip", "seed_authority": {SWARM: {"authority": "kernel",
                    "native_mode": "off", "mode_revision": 3}}},
                submit("submit_03", "0.3"),
                submit("submit_02", "0.2"),
                gap("gap_03", "0.3"),
                gap("gap_02", "0.2"),
                open("reopen"),
                {"name": "close", "caller": "operator", "method": "paseo.shadow.window.close",
                    "params": {"use_results": window, "operation_id": "w-close",
                    "reason": "switched"}}
            ]}),
            json!({"step_expectations": [
                {"name": "open", "result_has": ["window_id"]},
                refused("submit_03", "conflict", "not_native"),
                {"name": "submit_02", "error_code": "protocol_error", "error_data_absent": true},
                refused("gap_03", "conflict", "not_native"),
                {"name": "gap_02", "error_code": "protocol_error", "error_data_absent": true},
                refused("reopen", "conflict", "not_native"),
                {"name": "close", "result_has": ["closed_at"]}
            ]}),
        );
    }
}
