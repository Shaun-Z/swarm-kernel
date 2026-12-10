//! Kernel-owned member lifecycle (SPEC §14.3–§14.7, P3-9a) through the phase-3 step
//! runner, on both store backends. The verifier's language-neutral vectors live in
//! `protocol/vectors/{member,intent}/`; these are the implementation's own.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::lineage::{LaunchDigests, Proposal, ProposalState, SpawnReason};
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::text::Digest;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const PROP: &str = "prop_0123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const G1: &str = "grt_0101010101010101010101010101010101010101010101010101010101010101";

    fn run(input: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "member".into(),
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

    /// A `kernel` Swarm (mode revision 1) whose Orchestrator `lead` may spawn, with
    /// `alice` and `bob` as workers, all bound by `driver_a` (which declares
    /// `lifecycle`), automatic approval for `codex` up to depth 2, and one queued
    /// message alice → bob.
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
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"}
                ],
                "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                    "allowed_providers": ["codex"]}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM],
                    "capabilities": ["ack", "lifecycle"]},
                "driver_plain": {"kind": "driver", "id": "drv_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM],
                    "capabilities": ["ack"]}
            },
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
                {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "member_id": "bob", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}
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

    fn with(mut base: Value, key: &str, value: Value) -> Value {
        if let Some(o) = base.as_object_mut() {
            o.insert(key.into(), value);
        }
        base
    }

    fn auto_approve(base: Value, on: bool) -> Value {
        let mut f = base;
        f["policy"]["spawn_policy"]["auto_approve"] = json!(on);
        f
    }

    fn attach() -> Value {
        json!({"name": "attach", "connection": "w", "caller": "driver_a", "method": "driver.attach",
            "params": {"swarm_id": SWARM, "worker_generation": 1, "expected_mode_revision": 1,
                "operation_id": "op-attach"}})
    }

    fn spawn_params(parent: &str, member: &str, replay: &str, op: &str) -> Value {
        json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1}, "member_id": member,
            "provider": "codex", "grants": [{"capability": "team.message", "scope": "*"}],
            "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "replay_key": replay, "operation_id": op})
    }

    fn spawn(name: &str, parent: &str, member: &str) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "member.spawn",
            "params": spawn_params(parent, member, &format!("rk-{member}"), &format!("op-{name}"))})
    }

    fn lease(name: &str) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "driver.intents",
            "params": {"swarm_id": SWARM}})
    }

    fn bind_from(name: &str, member: &str, spawn_step: &str) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "session.bind",
            "params": {"swarm_id": SWARM, "member_id": member,
                "binding": {"kind": "paseo", "agent_id": format!("agent-{member}")},
                "operation_id": format!("op-{name}"),
                "use_results": {"intent_id": format!("{spawn_step}.intent_id")}}})
    }

    /// An `active` lineage member `kid` (parent `lead`, bound at epoch 1 by
    /// `driver_a`) with a child `grandkid`, and a pending proposal by `kid`.
    fn with_lineage(base: Value) -> Value {
        let mut f = base;
        f["sessions"]
            .as_array_mut()
            .expect("sessions")
            .push(json!({"session_id": KID, "member_id": "kid",
                "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}));
        f["lineage"] = json!([
            {"member_id": "kid", "parent_member_id": "lead", "provider": "codex", "depth": 1,
                "state": "active", "activated_epoch": 1,
                "grants": [{"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
            {"member_id": "grandkid", "parent_member_id": "kid", "provider": "codex", "depth": 2,
                "state": "admitted", "grants": [{"capability": "team.message", "scope": "*"}]}
        ]);
        f["intents"] = json!([
            {"intent_id": INTENT, "kind": "create", "member_id": "grandkid", "generation": 1,
                "origin": "spawn", "replay_key": "rk-grandkid", "state": "pending",
                "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "expires_at_ms": NOW + 900_000}
        ]);
        f["proposals"] = json!([proposal_json("pending")]);
        f
    }

    fn proposal_json(state: &str) -> Value {
        json!({"proposal_id": PROP, "parent_member_id": "kid", "member_id": "p1",
            "provider": "claude", "grants": [], "depth": 2,
            "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "replay_key": "rk-p1", "reasons": ["provider"], "state": state, "created_at_ms": NOW})
    }

    /// The digest the kernel computes for `proposal_json`.
    fn proposal_digest() -> String {
        digest_of("kid", 2)
    }

    /// The digest of `proposal_json` with another parent and depth.
    fn digest_of(parent: &str, depth: u32) -> String {
        let bytes = |b: u8| [b; 32];
        let p = Proposal {
            proposal_id: PROP.parse().unwrap(),
            swarm: SWARM.parse().unwrap(),
            parent: parent.parse().unwrap(),
            member_id: "p1".parse().unwrap(),
            provider: "claude".parse().unwrap(),
            grants_json: b"[]".to_vec(),
            depth,
            request_digest: bytes(0xaa),
            launch: LaunchDigests {
                launch: bytes(0xbb),
                prompt: bytes(0xcc),
            },
            replay_key: "rk-p1".parse().unwrap(),
            reasons: vec![SpawnReason::Provider],
            proposal_digest: [0; 32],
            state: ProposalState::Pending,
            created_at: WallMs(NOW),
            expires_at: WallMs(NOW + 86_400_000),
            decided_at: None,
            decided_by: None,
            decision_auth: None,
            decision_grant: None,
        };
        let digest =
            swarm_kernel_proto::lifecycle::proposal_digest(SWARM.parse().unwrap(), &p).unwrap();
        Digest::sha256(&digest).as_str().to_owned()
    }

    #[test]
    fn an_automatic_spawn_is_admitted_leased_bound_and_then_reachable() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                spawn("s", LEAD, "kid"),
                // Admitted but not active: neither a recipient nor bindable without
                // its intent.
                {"name": "early_send", "connection": "w", "caller": "driver_a", "method": "message.send",
                    "params": {"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1}, "to": "kid",
                        "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k0"}},
                {"name": "plain_bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "kid",
                        "binding": {"kind": "paseo", "agent_id": "agent-kid"}, "operation_id": "op-plain"}},
                {"name": "unleased_bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "kid",
                        "binding": {"kind": "paseo", "agent_id": "agent-kid"}, "operation_id": "op-unleased",
                        "use_results": {"intent_id": "s.intent_id"}}},
                {"name": "no_capability", "caller": "driver_plain", "method": "driver.intents",
                    "params": {"swarm_id": SWARM}},
                lease("l"),
                lease("l_again"),
                bind_from("b", "kid", "s"),
                // The intent is done: a second bind naming it is stale.
                bind_from("b_again", "kid", "s"),
                {"name": "get", "caller": "driver_a", "method": "lineage.get", "params": {"swarm_id": SWARM}},
                {"name": "send", "connection": "w", "caller": "driver_a", "method": "message.send",
                    "params": {"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1}, "to": "kid",
                        "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k1"}},
                {"name": "retry", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(LEAD, "kid", "rk-kid", "op-s")},
                {"name": "taken", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(LEAD, "kid", "rk-kid2", "op-taken")},
                {"name": "configured", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(LEAD, "bob", "rk-bob", "op-configured")},
                {"name": "not_granted", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(ALICE, "kid2", "rk-kid2", "op-ng")}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "s", "result_fields": {"outcome": "admitted", "lineage_revision": 1}},
                    {"name": "early_send", "error_code": "not_found"},
                    {"name": "plain_bind", "error_code": "conflict", "error_reason": "intent_required"},
                    {"name": "unleased_bind", "error_code": "conflict", "error_reason": "intent_stale"},
                    {"name": "no_capability", "error_code": "forbidden"},
                    {"name": "l", "result_has": ["intents"]},
                    {"name": "l_again", "result": {"intents": []}},
                    {"name": "b", "result_has": ["session"], "result_absent": ["revoked"]},
                    {"name": "b_again", "error_code": "conflict", "error_reason": "intent_stale"},
                    {"name": "get", "result_fields": {"policy_revision": 1, "lineage_revision": 2}},
                    {"name": "send", "result_fields": {"state": "admitted", "duplicate": false}},
                    {"name": "retry", "same_result_as": "s"},
                    {"name": "taken", "error_code": "conflict", "error_reason": "member_exists"},
                    {"name": "configured", "error_code": "conflict", "error_reason": "member_exists"},
                    {"name": "not_granted", "error_code": "forbidden", "error_reason": "not_granted"}
                ],
                "lineage": {"kid": {"state": "active", "generation": 1, "depth": 1, "parent_member_id": "lead"}},
                "approved_launch": {"kid": {"generation": 1, "launch_digest": d("bb"), "prompt_digest": d("cc")}},
                "intents_of": {"kid": [{"kind": "create", "state": "done", "origin": "spawn", "lease_epoch": 1}]},
                "spawn_history": 1,
                "authority": {SWARM: {"lineage_revision": 2}},
                "audit_counts": {"member.spawn": 1, "intent.leased": 1, "intent.done": 1}
            }),
        );
    }

    #[test]
    fn reasons_route_to_proposals_which_repeat_conflict_and_close() {
        let f = auto_approve(fixture(), false);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                spawn("p", LEAD, "kid"),
                {"name": "repeat", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(LEAD, "kid", "rk-kid", "op-repeat")},
                {"name": "differs", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(LEAD, "kid", "rk-other", "op-differs")},
                {"name": "list", "caller": "operator", "method": "member.proposals",
                    "params": {"swarm_id": SWARM, "state": "pending"}},
                {"name": "reject", "caller": "operator", "method": "member.reject",
                    "params": {"swarm_id": SWARM, "operation_id": "op-reject",
                        "use_results": {"proposal_id": "p.proposal.proposal_id"}}},
                {"name": "reject_again", "caller": "operator", "method": "member.reject",
                    "params": {"swarm_id": SWARM, "operation_id": "op-reject-2",
                        "use_results": {"proposal_id": "p.proposal.proposal_id"}}},
                // Approval is gated on every call for every operator (SPEC §12.4).
                {"name": "approve", "caller": "operator", "method": "member.approve",
                    "params": {"swarm_id": SWARM, "operation_id": "op-approve",
                        "use_results": {"proposal_id": "p.proposal.proposal_id",
                            "proposal_digest": "p.proposal.proposal_digest"}}}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "p", "result_has": ["proposal"]},
                    {"name": "repeat", "result_fields": {"outcome": "pending"}},
                    {"name": "differs", "error_code": "conflict", "error_reason": "proposal_exists"},
                    {"name": "list", "result_has": ["proposals"], "result_absent": ["next_cursor"]},
                    {"name": "reject", "result_has": ["proposal"]},
                    {"name": "reject_again", "error_code": "conflict", "error_reason": "proposal_closed"},
                    {"name": "approve", "error_code": "forbidden", "error_reason": "approval_required"}
                ],
                "proposals_by_member": {"kid": ["rejected"]},
                "lineage": {"kid": {"absent": true}},
                "spawn_history": 0,
                "authority": {SWARM: {"lineage_revision": 0}},
                "audit_counts": {"member.spawn": 2, "member.reject": 1}
            }),
        );
    }

    #[test]
    fn a_granted_approval_admits_the_proposal_without_a_spawn_history_row() {
        let digest = proposal_digest();
        let params = |op: &str, digest: &str| json!({"swarm_id": SWARM, "proposal_id": PROP, "proposal_digest": digest, "operation_id": op});
        let grant = |op: &str, digest: &str| {
            json!({"operator": "operator", "kind": "operation", "method": "member.approve",
                "swarm_id": SWARM, "operation_id": op,
                "request": {"method": "member.approve", "params": params(op, digest)}})
        };
        let f = with(
            with_lineage(fixture()),
            "grants",
            json!([grant("op-a", &digest), grant("op-wrong", &d("00"))]),
        );
        let f = with(f, "passphrases", json!(["operator"]));
        run(
            json!({"fixture": f, "steps": [
                {"name": "wrong_digest", "caller": "operator", "method": "member.approve",
                    "params": params("op-wrong", &d("00"))},
                {"name": "approve", "caller": "operator", "method": "member.approve",
                    "params": params("op-a", &digest)},
                {"name": "retry", "caller": "operator", "method": "member.approve",
                    "params": params("op-a", &digest)}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "wrong_digest", "error_code": "conflict", "error_reason": "digest_differs"},
                    {"name": "approve", "result_fields": {"lineage_revision": 2}, "result_has": ["member", "intent_id"]},
                    {"name": "retry", "same_result_as": "approve"}
                ],
                "proposals_by_member": {"p1": ["approved"]},
                "lineage": {"p1": {"state": "admitted", "depth": 2, "parent_member_id": "kid"}},
                "intents_of": {"p1": [{"kind": "create", "state": "pending", "origin": "approve"}]},
                "spawn_history": 0,
                "operation_auth": [{"caller": "operator", "method": "member.approve",
                    "operation_id": "op-a", "auth_method": "token+passphrase", "grant_id": G1}]
            }),
        );
    }

    #[test]
    fn terminate_cascades_settles_and_supersedes() {
        let f = with_lineage(fixture());
        // A queued message kid → alice, which the termination settles.
        let mut f = f;
        f["messages"].as_array_mut().unwrap().push(json!({
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
            "thread_id": "t1", "summary": "s", "body": "b",
            "from_member_id": "kid", "to_member_id": "alice", "admitted_at_utc_ms": NOW}));
        f["deliveries"].as_array_mut().unwrap().push(json!({
            "delivery_id": "dlv_1123456789ABCDEFGHJKMNPQRS",
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
            "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
            "expires_at_utc_ms": NOW + 1_800_000}));
        let terminate = |name: &str, actor: &str, target: &str| {
            json!({"name": name, "connection": "w", "caller": "driver_a", "method": "member.terminate",
                "params": {"swarm_id": SWARM, "scope": "one", "actor": {"session_id": actor, "epoch": 1},
                    "target_member_id": target, "operation_id": format!("op-{name}")}})
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                terminate("configured", LEAD, "alice"),
                terminate("self", KID, "kid"),
                terminate("worker_actor", ALICE, "grandkid"),
                {"name": "operator_one", "caller": "operator", "method": "member.terminate",
                    "params": {"swarm_id": SWARM, "scope": "one", "actor": {"session_id": LEAD, "epoch": 1},
                        "target_member_id": "kid", "operation_id": "op-x"}},
                terminate("t", LEAD, "kid"),
                terminate("again", LEAD, "kid"),
                // The revoked epoch no longer sends.
                {"name": "revoked_send", "connection": "w", "caller": "driver_a", "method": "message.send",
                    "params": {"swarm_id": SWARM, "from": {"session_id": KID, "epoch": 1}, "to": "alice",
                        "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k9"}},
                // A later spawn reuses the ID as generation 2.
                spawn("reuse", LEAD, "kid")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "configured", "error_code": "forbidden", "error_reason": "configured_target"},
                    {"name": "self", "error_code": "invalid_params", "error_reason": "self_target"},
                    {"name": "worker_actor", "error_code": "forbidden", "error_reason": "not_granted"},
                    {"name": "operator_one", "error_code": "forbidden"},
                    {"name": "t", "result_fields": {"lineage_revision": 2, "policy_revision": 1,
                        "terminated": [
                            {"member_id": "grandkid", "generation": 1, "reason": "ancestor_terminated"},
                            {"member_id": "kid", "generation": 1, "reason": "terminated"}]}},
                    {"name": "again", "error_code": "not_found"},
                    {"name": "revoked_send", "error_code": "conflict"},
                    {"name": "reuse", "result_fields": {"outcome": "admitted"}}
                ],
                "lineage": {
                    "kid": {"state": "admitted", "generation": 2},
                    "grandkid": {"state": "terminated", "terminated_reason": "ancestor_terminated"}
                },
                "intents_of": {
                    "grandkid": [{"kind": "create", "state": "cancelled", "reason": "superseded"}],
                    "kid": [
                        {"kind": "archive", "state": "pending", "origin": "terminate"},
                        {"kind": "create", "state": "pending", "origin": "spawn"}
                    ]
                },
                "proposals_by_member": {"p1": ["superseded"]},
                "delivery_states": {"dlv_1123456789ABCDEFGHJKMNPQRS": {"state": "expired"},
                    DLV: {"state": "queued"}},
                "audit_counts": {"member.terminated": 2, "member.terminate": 1,
                    "delivery.member_terminated": 1, "member.proposal_superseded": 1}
            }),
        );
    }

    #[test]
    fn stop_all_terminates_everything_and_turns_auto_approval_off() {
        let mut f = with_lineage(fixture());
        f["passphrases"] = json!(["operator"]);
        let params = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"});
        f["grants"] = json!([{"operator": "operator", "kind": "operation", "method": "member.terminate",
            "swarm_id": SWARM, "operation_id": "op-stop",
            "request": {"method": "member.terminate", "params": params}}]);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "driver_stop", "connection": "w", "caller": "driver_a", "method": "member.terminate",
                    "params": params},
                {"name": "stop", "caller": "operator", "method": "member.terminate", "params": params},
                {"name": "policy", "caller": "operator", "method": "policy.get", "params": {"swarm_id": SWARM}},
                spawn("after", LEAD, "kid3")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "driver_stop", "error_code": "forbidden"},
                    {"name": "stop", "result_fields": {"policy_revision": 2, "lineage_revision": 2}},
                    {"name": "policy", "result_fields": {"revision": 2}},
                    {"name": "after", "result_fields": {"outcome": "pending"}}
                ],
                "lineage": {
                    "kid": {"state": "terminated", "terminated_reason": "stop_all"},
                    "grandkid": {"state": "terminated", "terminated_reason": "stop_all"}
                },
                "proposals_by_member": {"p1": ["superseded"], "kid3": ["pending"]},
                "operation_auth": [{"caller": "operator", "method": "member.terminate",
                    "operation_id": "op-stop", "auth_method": "token+passphrase", "grant_id": G1}]
            }),
        );
    }

    #[test]
    fn the_tick_expires_unbound_members_proposals_and_intents() {
        run(
            json!({"fixture": with_lineage(fixture()), "steps": [
                {"name": "early", "tick": true, "advance_ms": 899_999},
                {"name": "late", "tick": true, "advance_ms": 1},
                {"name": "day", "tick": true, "advance_ms": 86_400_000}
            ]}),
            json!({
                "lineage": {
                    "grandkid": {"state": "terminated", "terminated_reason": "never_bound"},
                    "kid": {"state": "active"}
                },
                "intents_of": {"grandkid": [{"kind": "create", "state": "failed", "reason": "expired"}]},
                "proposals_by_member": {"p1": ["expired"]},
                "authority": {SWARM: {"lineage_revision": 2}},
                "audit_counts": {"member.terminated": 1, "member.proposal_expired": 1}
            }),
        );
    }

    #[test]
    fn member_methods_are_refused_on_native_swarms() {
        let mut f = fixture();
        f.as_object_mut().unwrap().remove("authority");
        run(
            json!({"fixture": f, "steps": [
                {"name": "spawn", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(LEAD, "kid", "rk", "op-1")},
                {"name": "get", "caller": "operator", "method": "lineage.get", "params": {"swarm_id": SWARM}},
                {"name": "reject", "caller": "operator", "method": "member.reject",
                    "params": {"swarm_id": SWARM, "proposal_id": PROP, "operation_id": "op-r"}},
                {"name": "intents", "caller": "driver_a", "method": "driver.intents", "params": {"swarm_id": SWARM}}
            ]}),
            json!({"step_expectations": [
                {"name": "spawn", "error_code": "conflict", "error_reason": "not_kernel_primary"},
                {"name": "get", "error_code": "conflict", "error_reason": "not_kernel_primary"},
                {"name": "reject", "error_code": "conflict", "error_reason": "not_kernel_primary"},
                {"name": "intents", "error_code": "conflict", "error_reason": "not_kernel_primary"}
            ]}),
        );
    }

    #[test]
    fn policy_commit_refuses_generated_members_and_cascades_removed_parents() {
        let mut f = with_lineage(fixture());
        f["passphrases"] = json!(["operator"]);
        let mut generated = f["policy"].clone();
        generated["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": "gen", "role_id": "worker", "provider": "codex", "parent_member_id": "lead"}));
        // `ak` descends from the configured member `alice`, which the new policy
        // removes; the lineage under `lead` stays.
        f["lineage"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": "ak",
            "parent_member_id": "alice", "provider": "codex", "depth": 1, "state": "active",
            "grants": [{"capability": "team.message", "scope": "*"}]}));
        let mut removed = f["policy"].clone();
        removed["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["member_id"] != "alice");
        let commit = |op: &str, policy: &Value, rev: u64| {
            json!({"swarm_id": SWARM, "expected_revision": rev, "digest": d("dd"), "policy": policy,
                "operation_id": op})
        };
        f["grants"] = json!([
            {"operator": "operator", "kind": "operation", "method": "policy.commit", "swarm_id": SWARM,
                "operation_id": "op-gen", "request": {"method": "policy.commit", "params": commit("op-gen", &generated, 1)}},
            {"operator": "operator", "kind": "operation", "method": "policy.commit", "swarm_id": SWARM,
                "operation_id": "op-rm", "request": {"method": "policy.commit", "params": commit("op-rm", &removed, 1)}}
        ]);
        run(
            json!({"fixture": f, "steps": [
                {"name": "gen", "caller": "operator", "method": "policy.commit", "params": commit("op-gen", &generated, 1)},
                {"name": "rm", "caller": "operator", "method": "policy.commit", "params": commit("op-rm", &removed, 1)}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "gen", "error_code": "invalid_params", "error_reason": "generated_member_in_policy"},
                    {"name": "rm", "result_fields": {"revision": 2}}
                ],
                "lineage": {"kid": {"state": "active"}, "grandkid": {"state": "admitted"},
                    "ak": {"state": "terminated", "terminated_reason": "parent_removed"}},
                "authority": {SWARM: {"lineage_revision": 2}},
                "audit_counts": {"member.terminated": 1}
            }),
        );
    }

    /// A fault at every lifecycle write point fails the request with nothing
    /// written (ATK-016); the retry under the same `operation_id` commits once.
    #[test]
    fn lifecycle_write_faults_leave_no_trace() {
        for point in [
            "store.lifecycle",
            "store.lifecycle.after_cas",
            "store.lifecycle.after_rows",
            "store.lifecycle.after_deliveries",
            "store.lifecycle.commit",
        ] {
            let terminate = json!({"swarm_id": SWARM, "scope": "one",
                "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                "operation_id": "op-t"});
            run(
                json!({"fixture": with_lineage(fixture()), "steps": [
                    attach(),
                    {"name": "s", "fail_point": point, "connection": "w", "caller": "driver_a",
                        "method": "member.spawn", "params": spawn_params(LEAD, "kid2", "rk-kid2", "op-s")},
                    {"name": "t", "fail_point": point, "connection": "w", "caller": "driver_a",
                        "method": "member.terminate", "params": terminate},
                    {"name": "s_retry", "connection": "w", "caller": "driver_a",
                        "method": "member.spawn", "params": spawn_params(LEAD, "kid2", "rk-kid2", "op-s")},
                    {"name": "t_retry", "connection": "w", "caller": "driver_a",
                        "method": "member.terminate", "params": terminate}
                ]}),
                json!({
                    "step_expectations": [
                        {"name": "s", "error_code": "internal"},
                        {"name": "t", "error_code": "internal"},
                        {"name": "s_retry", "result_fields": {"outcome": "admitted", "lineage_revision": 2}},
                        {"name": "t_retry", "result_fields": {"lineage_revision": 3}}
                    ],
                    "lineage": {"kid2": {"state": "admitted", "generation": 1},
                        "kid": {"state": "terminated"}},
                    "intents_of": {"kid2": [{"kind": "create", "state": "pending"}]},
                    "spawn_history": 1,
                    "authority": {SWARM: {"lineage_revision": 3}},
                    "audit_counts": {"member.spawn": 1, "member.terminate": 1, "member.terminated": 2}
                }),
            );
        }
    }

    /// Lineage depth is capped at 16 for approvals too; deeper gets
    /// `conflict` / `depth_exceeded`, never `busy` (Lead ruling #1189).
    #[test]
    fn spawning_below_depth_sixteen_is_refused_as_depth_exceeded() {
        let deep = "sess_4123456789ABCDEFGHJKMNPQRS";
        let mut f = fixture();
        f["sessions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"session_id": deep,
            "member_id": "deep", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}));
        f["lineage"] = json!([{"member_id": "deep", "parent_member_id": "lead", "provider": "codex",
            "depth": 16, "state": "active",
            "grants": [{"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]}]);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                spawn("too_deep", deep, "deeper")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "too_deep", "error_code": "conflict", "error_reason": "depth_exceeded"}
                ],
                "lineage": {"deeper": {"absent": true}},
                "proposals_by_member": {"deeper": []}
            }),
        );
    }

    /// A configured member's `create` completed by `session.bind` records its
    /// approved launch as generation 0 (§14.8; verifier #1222).
    #[test]
    fn a_configured_members_bind_records_its_approved_launch_as_generation_zero() {
        let mut f = fixture();
        f["intents"] = json!([{"intent_id": INTENT, "kind": "create", "member_id": "alice",
            "origin": "apply", "replay_key": "rk-alice", "state": "dispatching", "lease_epoch": 1,
            "driver_epoch": 1, "launch_digest": d("bb"), "prompt_digest": d("cc")}]);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "binding": {"kind": "paseo", "agent_id": "agent-alice"},
                        "operation_id": "op-bind", "intent_id": INTENT}}
            ]}),
            json!({
                "step_expectations": [{"name": "bind", "result_has": ["session", "revoked"]}],
                "approved_launch": {"alice": {"generation": 0, "launch_digest": d("bb"), "prompt_digest": d("cc")}},
                "intents_of": {"alice": [{"kind": "create", "state": "done"}]},
                "authority": {SWARM: {"lineage_revision": 0}}
            }),
        );
    }

    /// The approval boundary of the depth cap: a child at depth 16 is admitted, one
    /// at depth 17 gets `conflict` / `depth_exceeded` and its proposal stays pending
    /// (verifier #1221, #1225).
    #[test]
    fn approvals_reach_depth_sixteen_and_never_beyond() {
        let deep = "sess_4123456789ABCDEFGHJKMNPQRS";
        for (parent_depth, admitted) in [(15_u32, true), (16, false)] {
            let child = parent_depth + 1;
            let digest = digest_of("deep", child);
            let params = json!({"swarm_id": SWARM, "proposal_id": PROP, "proposal_digest": digest,
                "operation_id": "op-a"});
            let mut f = fixture();
            f["sessions"]
                .as_array_mut()
                .unwrap()
                .push(json!({"session_id": deep,
                "member_id": "deep", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}));
            f["lineage"] = json!([{"member_id": "deep", "parent_member_id": "lead", "provider": "codex",
                "depth": parent_depth, "state": "active",
                "grants": [{"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]}]);
            let mut proposal = proposal_json("pending");
            proposal["parent_member_id"] = json!("deep");
            proposal["depth"] = json!(child);
            f["proposals"] = json!([proposal]);
            f["passphrases"] = json!(["operator"]);
            f["grants"] = json!([{"operator": "operator", "kind": "operation", "method": "member.approve",
                "swarm_id": SWARM, "operation_id": "op-a",
                "request": {"method": "member.approve", "params": params}}]);
            let expected = if admitted {
                json!({
                    "step_expectations": [{"name": "approve", "result_has": ["member", "intent_id"]}],
                    "lineage": {"p1": {"state": "admitted", "depth": 16}},
                    "proposals_by_member": {"p1": ["approved"]}
                })
            } else {
                json!({
                    "step_expectations": [
                        {"name": "approve", "error_code": "conflict", "error_reason": "depth_exceeded"}
                    ],
                    "lineage": {"p1": {"absent": true}},
                    "proposals_by_member": {"p1": ["pending"]}
                })
            };
            run(
                json!({"fixture": f, "steps": [
                    {"name": "approve", "caller": "operator", "method": "member.approve", "params": params}
                ]}),
                expected,
            );
        }
    }
}
