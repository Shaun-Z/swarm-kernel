//! Kernel-owned member lifecycle (SPEC §14.3–§14.8, P3-9a/9b) through the phase-3 step
//! runner, on both store backends. The verifier's language-neutral vectors live in
//! `protocol/vectors/{member,intent}/`; these are the implementation's own.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::lineage::{
        IntentState, IntentUpsert, LaunchDigests, LifecycleWrite, LineageMember, LineageState,
        Proposal, ProposalState, SettlementReason, SpawnHistoryRow, SpawnReason, TerminationReason,
    };
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::text::Digest;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, authority_harness, run_with};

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
    /// `f` without `member`'s fixture session: a `create` binds only into absence
    /// (SPEC §15.8), so a create intent's member must have no current session.
    fn without_session(mut f: Value, member: &str) -> Value {
        if let Some(sessions) = f.get_mut("sessions").and_then(Value::as_array_mut) {
            sessions.retain(|s| s.get("member_id").and_then(Value::as_str) != Some(member));
        }
        f
    }

    fn fixture() -> Value {
        json!({
            "policy": {
                "format": 2,
                "orchestrator_member_id": "lead",
                "roles": [
                    {"role_id": "orchestrator", "grants": [
                        {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
                    {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}
                ],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                    {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                    {"member_id": "bob", "role_id": "worker", "pool": "codex"}
                ],
                "concurrency": {"pools": {"claude": 1, "codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                    "allowed_pools": ["codex"]}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver_a": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM],
                    "capabilities": ["ack", "lifecycle", "ext.paseo"]},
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

    /// Spawns outside the policy become proposals instead of being refused.
    fn proposing(base: Value) -> Value {
        let mut f = base;
        f["policy"]["spawn_policy"]["out_of_policy"] = json!("propose");
        f
    }

    /// `expected` for a refused spawn.
    fn refused(name: &str, reasons: &[&str]) -> Value {
        json!({"name": name, "error_code": "forbidden", "error_reason": "spawn_refused",
            "error_data": {"reason": "spawn_refused", "reasons": reasons}})
    }

    fn attach() -> Value {
        json!({"name": "attach", "connection": "w", "caller": "driver_a", "method": "driver.attach",
            "params": {"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "op-attach"}})
    }

    fn spawn_params(parent: &str, member: &str, replay: &str, op: &str) -> Value {
        json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1}, "member_id": member,
            "binding_kind": "paseo", "pool": "codex", "grants": [{"capability": "team.message", "scope": "*"}],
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
                "binding": {"kind": "paseo", "handle": format!("agent-{member}")},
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
            {"member_id": "kid", "parent_member_id": "lead", "pool": "codex", "depth": 1,
                "state": "active", "activated_epoch": 1,
                "grants": [{"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
            {"member_id": "grandkid", "parent_member_id": "kid", "pool": "codex", "depth": 2,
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
            "binding_kind": "paseo", "pool": "claude", "grants": [], "depth": 2,
            "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "replay_key": "rk-p1", "reasons": ["pool"], "state": state, "created_at_ms": NOW})
    }

    /// The digest the kernel computes for `proposal_json`.
    fn proposal_digest() -> String {
        digest_of("kid", 2)
    }

    /// The digest of `proposal_json` with another parent and depth.
    fn digest_of(parent: &str, depth: u32) -> String {
        shown_digest(&proposal(parent, depth))
    }

    fn shown_digest(p: &Proposal) -> String {
        let digest =
            swarm_kernel_proto::lifecycle::proposal_digest(SWARM.parse().unwrap(), p).unwrap();
        Digest::sha256(&digest).as_str().to_owned()
    }

    fn proposal(parent: &str, depth: u32) -> Proposal {
        let bytes = |b: u8| [b; 32];
        Proposal {
            proposal_id: PROP.parse().unwrap(),
            swarm: SWARM.parse().unwrap(),
            parent: parent.parse().unwrap(),
            member_id: "p1".parse().unwrap(),
            pool: Some("claude".parse().unwrap()),
            binding_kind: "paseo".parse().unwrap(),
            grants_json: b"[]".to_vec(),
            depth,
            request_digest: bytes(0xaa),
            launch: LaunchDigests {
                launch: bytes(0xbb),
                prompt: bytes(0xcc),
            },
            replay_key: "rk-p1".parse().unwrap(),
            reasons: vec![SpawnReason::Pool],
            proposal_digest: [0; 32],
            state: ProposalState::Pending,
            created_at: WallMs(NOW),
            expires_at: WallMs(NOW + 86_400_000),
            decided_at: None,
            decided_by: None,
            decision_auth: None,
            decision_grant: None,
            asked_by: None,
        }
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
                        "binding": {"kind": "paseo", "handle": "agent-kid"}, "operation_id": "op-plain"}},
                {"name": "unleased_bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "kid",
                        "binding": {"kind": "paseo", "handle": "agent-kid"}, "operation_id": "op-unleased",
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

    /// SPEC §14.7: the key of a proposal is for an operator. No driver reads it there, also not
    /// the one that chose it; the answers to its own spawn have it.
    #[test]
    fn a_driver_reads_proposals_without_their_key() {
        let list = |name: &str, conn: &str, who: &str| {
            json!({"name": name, "connection": conn, "caller": who, "method": "member.proposals",
                "params": {"swarm_id": SWARM}})
        };
        let with_key =
            |name: &str, at: &str| json!({"name": name, "result_fields": {at: "rk-kid"}});
        let without = |name: &str| {
            json!({"name": name, "result_fields": {"proposals.0.member_id": "kid"},
                "result_absent": ["proposals.0.replay_key"]})
        };
        run(
            json!({"fixture": proposing(auto_approve(fixture(), false)), "steps": [
                attach(),
                spawn("p", LEAD, "kid"),
                {"name": "repeat", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "params": spawn_params(LEAD, "kid", "rk-kid", "op-repeat")},
                list("operator", "o", "operator"),
                list("who_asked", "w", "driver_a"),
                list("another", "x", "driver_plain")
            ]}),
            json!({"step_expectations": [
                with_key("p", "proposal.replay_key"),
                with_key("repeat", "proposal.replay_key"),
                with_key("operator", "proposals.0.replay_key"),
                without("who_asked"),
                without("another")
            ]}),
        );
    }

    #[test]
    fn reasons_route_to_proposals_which_repeat_conflict_and_close() {
        let f = proposing(auto_approve(fixture(), false));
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

    /// `spawn_params` with other values; `null` leaves a field out.
    fn spawn_with(name: &str, member: &str, other: &Value) -> Value {
        let mut step = spawn(name, LEAD, member);
        let params = step["params"].as_object_mut().unwrap();
        for (k, v) in other.as_object().unwrap() {
            if v.is_null() {
                params.remove(k);
            } else {
                params.insert(k.clone(), v.clone());
            }
        }
        step
    }

    fn proposal_exists(name: &str) -> Value {
        json!({"name": name, "error_code": "conflict", "error_reason": "proposal_exists"})
    }

    /// SPEC §15.6: a spawn that names no pool is outside `allowed_pools`, whatever the list
    /// holds. The operator can approve it, and its member then has no limit.
    #[test]
    fn a_member_without_a_pool_needs_an_approval_and_has_no_limit() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                spawn_with("s", "kid", &json!({"pool": null})),
            ]}),
            json!({"step_expectations": [refused("s", &["pool"])],
                "lineage": {"kid": {"absent": true}}}),
        );

        // Two messages for two new members: one at a time in a pool with one place, both
        // when they have none.
        let mut f = proposing(auto_approve(fixture(), false));
        f["messages"] = json!([]);
        f["deliveries"] = json!([]);
        f["policy"]["concurrency"]["pools"]["codex"] = json!(1);
        for (pool, leases) in [(json!("codex"), 1), (Value::Null, 2)] {
            let mut steps = vec![attach()];
            for who in ["k1", "k2"] {
                steps.push(spawn_with(who, who, &json!({"pool": pool})));
                steps.push(json!({"name": format!("a-{who}"), "caller": "operator",
                    "approve": "operator", "method": "member.approve",
                    "params": {"swarm_id": SWARM, "operation_id": format!("op-a-{who}"),
                        "use_results": {"proposal_id": format!("{who}.proposal.proposal_id"),
                            "proposal_digest": format!("{who}.proposal.proposal_digest")}}}));
            }
            steps.push(lease("open"));
            for who in ["k1", "k2"] {
                steps.push(bind_from(&format!("b-{who}"), who, &format!("a-{who}")));
                steps.push(json!({"name": format!("idle-{who}"), "connection": "w",
                    "caller": "driver_a", "method": "driver.occupancy",
                    "params": {"sessions": [{"state": "idle",
                        "use_results": {"session": format!("b-{who}.session")}}]}}));
                steps.push(json!({"name": format!("send-{who}"), "connection": "w",
                    "caller": "driver_a", "method": "message.send",
                    "params": {"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                        "to": who, "thread_id": "t2", "summary": "s", "body": "b",
                        "idempotency_key": format!("k-{who}")}}));
            }
            steps.push(
                json!({"name": "lease", "connection": "w", "caller": "driver_a",
                "method": "driver.lease", "params": {}}),
            );
            let shown = if pool.is_null() {
                json!({"name": "a-k1", "result_absent": ["member.pool"]})
            } else {
                json!({"name": "a-k1", "result_fields": {"member.pool": "codex"}})
            };
            let last = format!("leases.{}", leases - 1);
            run(
                json!({"fixture": f, "steps": steps}),
                json!({"step_expectations": [
                    shown,
                    {"name": "send-k1", "result_has": ["message_id"]},
                    {"name": "send-k2", "result_has": ["message_id"]},
                    {"name": "lease", "result_has": [last],
                        "result_absent": [format!("leases.{leases}")]},
                ]}),
            );
        }
    }

    /// A child names its own pool: that its parent has none allows it nothing (SPEC §15.6).
    #[test]
    fn a_child_does_not_go_without_a_pool_because_its_parent_does() {
        for propose in [false, true] {
            let mut f = with_lineage(fixture());
            f["lineage"][0].as_object_mut().unwrap().remove("pool");
            f["proposals"] = json!([]);
            if propose {
                f = proposing(f);
            }
            let s = spawn_with(
                "s",
                "child",
                &json!({"pool": null, "parent": {"session_id": KID, "epoch": 1}}),
            );
            let want = if propose {
                json!({"name": "s", "result_absent": ["proposal.pool"], "result_fields":
                    {"outcome": "pending", "proposal.reasons.0": "pool"}})
            } else {
                refused("s", &["pool"])
            };
            run(
                json!({"fixture": f, "steps": [attach(), s]}),
                json!({"step_expectations": [want], "lineage": {"child": {"absent": true}}}),
            );
        }
    }

    /// SPEC §15.8 "Identity": the kind and the pool are part of what a pending proposal is,
    /// the pool also in its absence.
    #[test]
    fn a_proposal_is_the_same_only_with_its_kind_and_its_pool() {
        let f = proposing(auto_approve(fixture(), false));
        let again = |name: &str, other: &Value| spawn_with(name, "kid", other);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                again("p", &json!({"pool": null})),
                again("same", &json!({"pool": null})),
                again("pool", &json!({})),
                again("kind", &json!({"pool": null, "binding_kind": "acme.chat"})),
            ]}),
            json!({"step_expectations": [
                {"name": "p", "result_absent": ["proposal.pool"],
                    "result_fields": {"outcome": "pending", "proposal.binding_kind": "paseo"}},
                {"name": "same", "result_fields": {"outcome": "pending"}},
                proposal_exists("pool"),
                proposal_exists("kind"),
            ], "proposals_by_member": {"kid": ["pending"]}}),
        );
        run(
            json!({"fixture": f, "steps": [
                attach(),
                again("p", &json!({})),
                again("none", &json!({"pool": null})),
            ]}),
            json!({"step_expectations": [
                {"name": "p", "result_fields": {"proposal.pool": "codex"}},
                proposal_exists("none"),
            ]}),
        );
    }

    /// SPEC §15.8 "Approval": an approval holds for the kind and the pool it was given for.
    #[test]
    fn an_approval_for_another_kind_or_pool_does_not_hold() {
        let stated = proposal_digest();
        for (kind, pool) in [
            ("acme.chat", json!("claude")),
            ("paseo", json!("codex")),
            ("paseo", Value::Null),
        ] {
            let mut f = with_lineage(fixture());
            f["proposals"][0]["binding_kind"] = json!(kind);
            if pool.is_null() {
                let p = f["proposals"][0].as_object_mut().unwrap();
                p.remove("pool");
            } else {
                f["proposals"][0]["pool"] = pool;
            }
            let params = json!({"swarm_id": SWARM, "proposal_id": PROP,
                "proposal_digest": stated, "operation_id": "op-a"});
            f["passphrases"] = json!(["operator"]);
            f["grants"] = json!([{"operator": "operator", "kind": "operation",
                "method": "member.approve", "swarm_id": SWARM, "operation_id": "op-a",
                "request": {"method": "member.approve", "params": params}}]);
            run(
                json!({"fixture": f, "steps": [{"name": "approve", "caller": "operator",
                    "method": "member.approve", "params": params}]}),
                json!({"step_expectations": [{"name": "approve", "error_code": "conflict",
                    "error_reason": "digest_differs"}],
                    "proposals_by_member": {"p1": ["pending"]},
                    "lineage": {"p1": {"absent": true}}}),
            );
        }
    }

    /// SPEC §15.8: the new session gets the kind that the spawn or its proposal names, so its
    /// `create` goes to the driver that declared this kind, whoever made the request.
    #[test]
    fn a_spawn_and_an_approval_reach_the_driver_of_their_kind() {
        const OTHER: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
        let mut f = with_lineage(fixture());
        f["principals"]["driver_b"] = json!({"kind": "driver", "id": OTHER, "scopes": [SWARM],
            "capabilities": ["ack", "lifecycle"]});
        f["intents"] = json!([]);
        f["lineage"].as_array_mut().unwrap().truncate(1);
        f["proposals"][0]["binding_kind"] = json!("acme.chat");
        // The digest of this proposal, as `member.proposals` shows it.
        let digest = {
            let mut p = proposal("kid", 2);
            p.binding_kind = "acme.chat".parse().unwrap();
            shown_digest(&p)
        };
        let params = json!({"swarm_id": SWARM, "proposal_id": PROP, "proposal_digest": digest,
            "operation_id": "op-a"});
        f["passphrases"] = json!(["operator"]);
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "member.approve", "swarm_id": SWARM, "operation_id": "op-a",
            "request": {"method": "member.approve", "params": params}}]);
        let attach_b = json!({"name": "attach_b", "connection": "x", "caller": "driver_b",
            "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["acme.chat"], "operation_id": "op-attach-b"}});
        let intents = |name: &str, conn: &str, who: &str| {
            json!({"name": name, "connection": conn, "caller": who, "method": "driver.intents",
                "params": {"swarm_id": SWARM}})
        };
        let bind = |name: &str, conn: &str, who: &str, kind: &str| {
            json!({"name": name, "connection": conn, "caller": who, "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "new", "operation_id": format!("op-{name}"),
                    "binding": {"kind": kind, "handle": "h-1"},
                    "use_results": {"intent_id": "s.intent_id"}}})
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                attach_b,
                spawn_with("s", "new", &json!({"binding_kind": "acme.chat"})),
                {"name": "approve", "caller": "operator", "method": "member.approve",
                    "params": params},
                intents("a", "w", "driver_a"),
                intents("b", "x", "driver_b"),
                bind("wrong_driver", "w", "driver_a", "paseo"),
                bind("wrong_kind", "x", "driver_b", "paseo"),
                bind("bound", "x", "driver_b", "acme.chat"),
            ]}),
            json!({"step_expectations": [
                {"name": "s", "result_fields": {"outcome": "admitted"}},
                {"name": "approve", "result_has": ["intent_id"]},
                {"name": "a", "result_absent": ["intents.0"]},
                {"name": "b", "result_has": ["intents.0", "intents.1"], "result_absent": ["intents.2"]},
                {"name": "wrong_driver", "error_code": "conflict", "error_reason": "intent_stale"},
                {"name": "wrong_kind", "error_code": "forbidden",
                    "error_reason": "binding_kind_undeclared"},
                {"name": "bound", "result_has": ["session"]},
            ], "lineage": {"new": {"state": "active"}, "p1": {"state": "admitted"}},
            "intents_of": {"p1": [{"kind": "create", "state": "dispatching", "origin": "approve",
                "binding_kind": "acme.chat"}]}}),
        );
    }

    /// SPEC §15.4 and §15.8: nothing guesses a kind. A spawn names it and never `none`, and a
    /// binding is `{kind, handle}`.
    #[test]
    fn a_kind_is_always_named() {
        let bind = |name: &str, binding: &Value| {
            json!({"name": name, "connection": "w", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "kid", "operation_id": format!("op-{name}"),
                    "binding": binding, "use_results": {"intent_id": "s.intent_id"}}})
        };
        let bad = |name: &str| json!({"name": name, "error_code": "invalid_params"});
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                spawn_with("absent", "kid", &json!({"binding_kind": null})),
                spawn_with("none", "kid", &json!({"binding_kind": "none"})),
                spawn_with("provider", "kid", &json!({"pool": null, "provider": "codex"})),
                spawn("s", LEAD, "kid"),
                lease("open"),
                bind("no_kind", &json!({"handle": "h"})),
                bind("no_handle", &json!({"kind": "paseo"})),
                bind("old", &json!({"kind": "paseo", "agent_id": "h"})),
                bind("both", &json!({"kind": "paseo", "handle": "h", "agent_id": "h"})),
                bind("right", &json!({"kind": "paseo", "handle": "h"})),
            ]}),
            json!({"step_expectations": [
                bad("absent"), bad("none"), bad("provider"),
                {"name": "s", "result_fields": {"outcome": "admitted"}},
                bad("no_kind"), bad("no_handle"), bad("old"), bad("both"),
                {"name": "right", "result_has": ["session"]},
            ]}),
        );
    }

    /// Without `out_of_policy` a spawn outside the policy is refused with every reason
    /// in order, and only its audit event is stored (SPEC §14.6, P3-21).
    #[test]
    fn an_out_of_policy_spawn_is_refused_with_every_reason_and_stores_nothing() {
        let mut limited = with_lineage(fixture());
        limited["policy"]["spawn_policy"] = json!({"auto_approve": false, "max_generated_members": 2,
            "max_depth": 1, "allowed_pools": [],
            "rate": {"window_minutes": 10, "max_spawns": 0}});
        let mut absent = fixture();
        absent["policy"]
            .as_object_mut()
            .unwrap()
            .remove("spawn_policy");
        let mut explicit = fixture();
        explicit["policy"]["spawn_policy"]["allowed_pools"] = json!([]);
        explicit["policy"]["spawn_policy"]["out_of_policy"] = json!("refuse");
        for (f, parent, reasons, revision) in [
            (
                limited,
                KID,
                &["disabled", "count", "depth", "pool", "rate"][..],
                1,
            ),
            (absent, LEAD, &["disabled", "pool"][..], 0),
            (explicit, LEAD, &["pool"][..], 0),
        ] {
            run(
                json!({"fixture": f, "steps": [
                    attach(),
                    spawn("s", parent, "x1"),
                    // The same operation again: evaluated afresh, no stored result.
                    {"name": "again", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                        "params": spawn_params(parent, "x1", "rk-x1", "op-s")},
                    {"name": "lookup", "caller": "driver_a", "method": "operation.lookup",
                        "params": {"method": "member.spawn", "operation_id": "op-s"}}
                ]}),
                json!({
                    "step_expectations": [
                        refused("s", reasons),
                        refused("again", reasons),
                        {"name": "lookup", "result": {"status": "absent"}}
                    ],
                    "lineage": {"x1": {"absent": true}},
                    "proposals_by_member": {"x1": []},
                    "spawn_history": 0,
                    "authority": {SWARM: {"lineage_revision": revision}},
                    "audit_counts": {"member.spawn": 2},
                    "audit_details": {"member.spawn": {"count": 2, "includes": [
                        "outcome refused", &reasons.join(","), "policy_revision 1"]}}
                }),
            );
        }
    }

    /// Authorization and the taken `member_id` are decided before the policy.
    #[test]
    fn an_unauthorized_spawn_never_learns_the_policy_reasons() {
        run(
            json!({"fixture": auto_approve(fixture(), false), "steps": [
                attach(),
                spawn("not_granted", ALICE, "kid"),
                spawn("taken", LEAD, "bob")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "not_granted", "error_code": "forbidden",
                        "error_data": {"reason": "not_granted"}},
                    {"name": "taken", "error_code": "conflict",
                        "error_data": {"reason": "member_exists"}}
                ],
                "audit_counts": {"member.spawn": 0}
            }),
        );
    }

    /// `rate`: the refusal names when the window has room, a refused spawn does not
    /// count, and the same operation is admitted once there is room.
    #[test]
    fn a_rate_refusal_names_the_next_slot_and_the_same_operation_then_succeeds() {
        let mut f = fixture();
        f["policy"]["spawn_policy"]["rate"] = json!({"window_minutes": 10, "max_spawns": 2});
        let retry = |name: &str, advance: u64| {
            json!({"name": name, "connection": "w", "caller": "driver_a", "method": "member.spawn",
                "advance_ms": advance, "params": spawn_params(LEAD, "c", "rk-c", "op-c")})
        };
        let rate = |name: &str| {
            json!({"name": name, "error_code": "forbidden", "error_data": {
                "reason": "spawn_refused", "reasons": ["rate"],
                "next_available_at_ms": NOW + 600_000}})
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                spawn("a", LEAD, "a"),
                {"name": "b", "connection": "w", "caller": "driver_a", "method": "member.spawn",
                    "advance_ms": 1_000, "params": spawn_params(LEAD, "b", "rk-b", "op-b")},
                retry("full", 1_000),
                // One millisecond before the first admission leaves the window.
                retry("still_full", 597_999),
                retry("room", 1),
                retry("replayed", 0)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "a", "result_fields": {"outcome": "admitted"}},
                    {"name": "b", "result_fields": {"outcome": "admitted"}},
                    rate("full"),
                    rate("still_full"),
                    {"name": "room", "result_fields": {"outcome": "admitted"}},
                    {"name": "replayed", "same_result_as": "room"}
                ],
                "spawn_history": 3
            }),
        );
    }

    /// A policy that refuses closes the pending proposals in its own commit; `propose`
    /// keeps them (SPEC §14.6, §14.8).
    #[test]
    fn a_policy_commit_to_refuse_supersedes_pending_proposals() {
        for (choice, state) in [
            (json!("propose"), "pending"),
            (json!("refuse"), "superseded"),
            (Value::Null, "superseded"),
        ] {
            let mut f = proposing(with_lineage(fixture()));
            let mut policy = f["policy"].clone();
            let spawn_policy = policy["spawn_policy"].as_object_mut().unwrap();
            if choice.is_null() {
                spawn_policy.remove("out_of_policy");
            } else {
                spawn_policy.insert("out_of_policy".into(), choice.clone());
            }
            let params = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
                "policy": policy, "plan": [], "operation_id": "op-commit"});
            f["passphrases"] = json!(["operator"]);
            f["grants"] = json!([{"operator": "operator", "kind": "operation", "method": "policy.commit",
                "swarm_id": SWARM, "operation_id": "op-commit",
                "request": {"method": "policy.commit", "params": params}}]);
            run(
                json!({"fixture": f, "steps": [
                    {"name": "commit", "caller": "operator", "method": "policy.commit", "params": params}
                ]}),
                json!({
                    "step_expectations": [{"name": "commit", "result_fields": {"revision": 2}}],
                    "proposals_by_member": {"p1": [state]},
                    "audit_counts": {"member.proposal_superseded": u64::from(state == "superseded")}
                }),
            );
        }
    }

    /// A proposal whose parent the same commit removes is closed once, not twice.
    #[test]
    fn a_proposal_closed_with_its_parent_is_not_closed_again_by_the_policy() {
        let mut f = proposing(with_lineage(fixture()));
        f["lineage"][0]["parent_member_id"] = json!("alice");
        let mut policy = f["policy"].clone();
        policy["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["member_id"] != "alice");
        policy["spawn_policy"]["out_of_policy"] = json!("refuse");
        let params = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
            "policy": policy, "operation_id": "op-commit",
            "plan": [{"action": "archive", "member_id": "alice",
                "expected_session": {"session_id": ALICE, "epoch": 1}, "replay_key": "rk-arch-alice"}]});
        f["passphrases"] = json!(["operator"]);
        f["grants"] = json!([{"operator": "operator", "kind": "operation", "method": "policy.commit",
            "swarm_id": SWARM, "operation_id": "op-commit",
            "request": {"method": "policy.commit", "params": params}}]);
        run(
            json!({"fixture": f, "steps": [
                {"name": "commit", "caller": "operator", "method": "policy.commit", "params": params}
            ]}),
            json!({
                "step_expectations": [{"name": "commit", "result_fields": {"revision": 2}}],
                "lineage": {"kid": {"state": "terminated", "terminated_reason": "parent_removed"}},
                "proposals_by_member": {"p1": ["superseded"]},
                "audit_counts": {"member.proposal_superseded": 1}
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
                // No spawn gets the ID again (SPEC §14.3).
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
                    {"name": "reuse", "error_code": "conflict", "error_reason": "member_exists"}
                ],
                "lineage": {
                    "kid": {"state": "terminated", "generation": 1},
                    "grandkid": {"state": "terminated", "terminated_reason": "ancestor_terminated"}
                },
                "intents_of": {
                    "grandkid": [{"kind": "create", "state": "cancelled", "reason": "superseded"}],
                    "kid": [{"kind": "archive", "state": "pending", "origin": "terminate"}]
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
                    // `out_of_policy` is absent: refused, as main does after Stop All.
                    refused("after", &["disabled"])
                ],
                "lineage": {
                    "kid": {"state": "terminated", "terminated_reason": "stop_all"},
                    "grandkid": {"state": "terminated", "terminated_reason": "stop_all"}
                },
                "proposals_by_member": {"p1": ["superseded"], "kid3": []},
                // The token is enough: the grant for this request is not used (P3-29).
                "operation_auth": [{"caller": "operator", "method": "member.terminate",
                    "operation_id": "op-stop", "auth_method": "token", "grant_id": null}],
                "grants": {G1: {"exists": true, "consumed": false}},
                "audit_counts": {"operator.grant.consumed": 0},
                "audit_details": {"member.terminate": {"count": 1,
                    "includes": [" auth_method token "]}}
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

    /// `kid` was imported without a session and never got one; `grandkid` below it has one. An
    /// end leaves nobody below it: `grandkid` ends in the same tick, before `kid`, with its
    /// session, its mail and its proposal. `alice` stays, because the policy names it, and so
    /// does `under`, which stands below `alice`.
    #[test]
    fn whoever_stands_below_a_member_that_never_bound_ends_with_it() {
        let mut f = without_session(with_lineage(fixture()), "kid");
        let row = |name: &str, parent: &str, depth: u32, bound: bool| {
            let mut m = json!({"member_id": name, "parent_member_id": parent, "pool": "codex",
                "depth": depth, "state": if bound { "active" } else { "admitted" },
                "grants": [{"capability": "team.message", "scope": "*"}]});
            if bound {
                m["activated_epoch"] = json!(1);
            }
            m
        };
        f["lineage"] = json!([
            row("kid", "lead", 1, false),
            row("grandkid", "kid", 2, true),
            row("alice", "kid", 2, true),
            row("under", "alice", 1, true)
        ]);
        f["intents"] = json!([]);
        f["proposals"][0]["parent_member_id"] = json!("grandkid");
        for (session, name) in [
            ("sess_7123456789ABCDEFGHJKMNPQRS", "grandkid"),
            ("sess_7223456789ABCDEFGHJKMNPQRS", "under"),
        ] {
            f["sessions"]
                .as_array_mut()
                .unwrap()
                .push(json!({"session_id": session,
                "member_id": name, "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}));
        }
        f["messages"].as_array_mut().unwrap().push(json!({
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
            "thread_id": "t1", "summary": "s", "body": "b",
            "from_member_id": "grandkid", "to_member_id": "alice", "admitted_at_utc_ms": NOW}));
        f["deliveries"].as_array_mut().unwrap().push(json!({
            "delivery_id": "dlv_1123456789ABCDEFGHJKMNPQRS",
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
            "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
            "expires_at_utc_ms": NOW + 1_800_000}));
        run(
            json!({"fixture": f, "steps": [
                {"name": "early", "tick": true, "advance_ms": 899_999},
                {"name": "late", "tick": true, "advance_ms": 1},
                {"name": "again", "tick": true, "advance_ms": 1}
            ]}),
            json!({
                "lineage": {
                    "kid": {"state": "terminated", "terminated_reason": "never_bound"},
                    "grandkid": {"state": "terminated",
                        "terminated_reason": "ancestor_terminated"},
                    "under": {"state": "active"}
                },
                "intents_of": {"grandkid": [{"kind": "archive", "state": "pending"}]},
                "proposals_by_member": {"p1": ["superseded"]},
                "delivery_states": {"dlv_1123456789ABCDEFGHJKMNPQRS": {"state": "expired"}},
                "authority": {SWARM: {"lineage_revision": 2}},
                "audit_counts": {"member.terminated": 2}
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
                {"name": "spawn", "error_code": "conflict", "error_reason": "not_kernel_authority"},
                {"name": "get", "error_code": "conflict", "error_reason": "not_kernel_authority"},
                {"name": "reject", "error_code": "conflict", "error_reason": "not_kernel_authority"},
                {"name": "intents", "error_code": "conflict", "error_reason": "not_kernel_authority"}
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
            .push(json!({"member_id": "gen", "role_id": "worker", "pool": "codex", "parent_member_id": "lead"}));
        // `ak` descends from the configured member `alice`, which the new policy
        // removes; the lineage under `lead` stays.
        f["lineage"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": "ak",
            "parent_member_id": "alice", "pool": "codex", "depth": 1, "state": "active",
            "grants": [{"capability": "team.message", "scope": "*"}]}));
        // An `active` member has bound a session.
        f["sessions"].as_array_mut().unwrap().push(
            json!({"session_id": "sess_5123456789ABCDEFGHJKMNPQRS", "member_id": "ak",
                "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}),
        );
        let mut removed = f["policy"].clone();
        removed["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["member_id"] != "alice");
        // The removed `alice` has a current session: the plan archives it (§14.8).
        let commit = |op: &str, policy: &Value, rev: u64| {
            json!({"swarm_id": SWARM, "expected_revision": rev, "digest": d("dd"), "policy": policy,
                "operation_id": op, "plan": [{"action": "archive", "member_id": "alice",
                    "expected_session": {"session_id": ALICE, "epoch": 1}, "replay_key": "rk-arch-alice"}]})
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
                    {"name": "rm", "result_fields": {"revision": 2, "lineage_revision": 2}}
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
        // The hard cap shows only with `propose`: otherwise `depth` refuses first.
        let mut f = proposing(fixture());
        f["sessions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"session_id": deep,
            "member_id": "deep", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}));
        f["lineage"] = json!([{"member_id": "deep", "parent_member_id": "lead", "pool": "codex",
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
        let mut f = without_session(fixture(), "alice");
        f["intents"] = json!([{"intent_id": INTENT, "kind": "create", "member_id": "alice",
            "origin": "apply", "replay_key": "rk-alice", "state": "dispatching", "lease_epoch": 1,
            "driver_epoch": 1, "launch_digest": d("bb"), "prompt_digest": d("cc")}]);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "binding": {"kind": "paseo", "handle": "agent-alice"},
                        "operation_id": "op-bind", "intent_id": INTENT}}
            ]}),
            json!({
                // A create binds only into absence (SPEC §15.8): nothing to revoke.
                "step_expectations": [{"name": "bind", "result_has": ["session"],
                    "result_absent": ["revoked"]}],
                "approved_launch": {"alice": {"generation": 0, "launch_digest": d("bb"), "prompt_digest": d("cc")}},
                "intents_of": {"alice": [{"kind": "create", "state": "done"}]},
                "authority": {SWARM: {"lineage_revision": 0}}
            }),
        );
    }

    /// Retention never removes the newest launch of a member before an older one, also
    /// when the clock went back between the two: the rest would name an old launch as the
    /// last one (SPEC §15.11).
    #[test]
    fn retention_removes_the_older_bound_launch_first() {
        fn check<S: FixtureStore>() {
            let second = "int_1123456789ABCDEFGHJKMNPQRS";
            let intent = |id: &str, key: &str| {
                json!({"intent_id": id, "kind": "reset", "member_id": "alice", "origin": "apply",
                    "replay_key": key, "state": "done", "launch_digest": d("bb"),
                    "prompt_digest": d("cc"), "expected_session": {"session_id": ALICE, "epoch": 1}})
            };
            let mut f = fixture();
            f["intents"] = json!([intent(INTENT, "rk-1"), intent(second, "rk-2")]);
            // When each was settled, what the pass removes, how many at most, and what stays.
            for (first, last, before, max, stays) in [
                (0, 0, 1, 9, vec![]),
                (0, 0, 1, 1, vec![second]),
                (0, 5, 1, 9, vec![second]),
                (5, 0, 1, 9, vec![INTENT, second]),
                (5, 0, 6, 9, vec![]),
            ] {
                let mut h = authority_harness::<S>(&f).unwrap();
                let swarm = SWARM.parse().unwrap();
                let store = h.service.store_mut();
                let revision = store.authority(&swarm).unwrap().unwrap().lineage_revision;
                let mut w = LifecycleWrite::new(swarm, WallMs(NOW), revision);
                for (id, at) in [(INTENT, first), (second, last)] {
                    let stored = store.intent(&id.parse().unwrap()).unwrap().unwrap();
                    let mut i = stored.clone();
                    i.settled_at = Some(WallMs(NOW + at));
                    w.intents.push(IntentUpsert {
                        intent: i,
                        expected: Some((stored.state, stored.lease_epoch)),
                    });
                }
                store.commit_lifecycle(w).unwrap();
                store
                    .prune_lifecycle(WallMs(NOW + before), WallMs(0), max)
                    .unwrap();
                let left: Vec<&str> = [INTENT, second]
                    .into_iter()
                    .filter(|id| store.intent(&id.parse().unwrap()).unwrap().is_some())
                    .collect();
                assert_eq!(left, stays, "{first} {last} {before} {max}");
            }
        }
        check::<MemoryStore>();
        check::<SqliteStore>();
    }

    /// A member that ended stays as long as its admission counts for the rate and its
    /// `create` is stored: each is checked against the member (SPEC §15.11), and a member
    /// with the same name that comes later must not be taken for it.
    #[test]
    fn retention_removes_an_admission_before_its_member() {
        fn check<S: FixtureStore>() {
            let mut f = fixture();
            f["intents"] = json!([{"intent_id": INTENT, "kind": "create", "member_id": "gone",
                "origin": "spawn", "replay_key": "rk", "state": "done", "generation": 1,
                "launch_digest": d("bb"), "prompt_digest": d("cc")}]);
            let mut h = authority_harness::<S>(&f).unwrap();
            let swarm = SWARM.parse().unwrap();
            let store = h.service.store_mut();
            let revision = store.authority(&swarm).unwrap().unwrap().lineage_revision;
            let mut w = LifecycleWrite::new(swarm, WallMs(NOW), revision);
            w.raise_lineage().unwrap();
            w.lineage.push(LineageMember {
                swarm,
                member_id: "gone".parse().unwrap(),
                generation: 1,
                parent: "lead".parse().unwrap(),
                pool: Some("codex".parse().unwrap()),
                grants_json: Some(b"[]".to_vec()),
                depth: 1,
                state: LineageState::Terminated,
                origin_node: NODE.parse().unwrap(),
                admitted_at: WallMs(NOW),
                activated_at: None,
                activated_epoch: None,
                terminated_at: Some(WallMs(NOW)),
                terminated_reason: Some(TerminationReason::StopAll),
                terminated_by: None,
            });
            w.spawn_history.push(SpawnHistoryRow {
                swarm,
                member_id: "gone".parse().unwrap(),
                at: WallMs(NOW),
            });
            // The clock was ahead when its `create` was settled.
            let id = INTENT.parse().unwrap();
            let stored = store.intent(&id).unwrap().unwrap();
            let mut create = stored.clone();
            create.settled_at = Some(WallMs(NOW + 5));
            w.intents.push(IntentUpsert {
                intent: create,
                expected: Some((stored.state, stored.lease_epoch)),
            });
            store.commit_lifecycle(w).unwrap();
            // What retention removes, and whether the `create` and the member stay.
            for (before, history_before, create, member) in [
                (NOW + 1, NOW, true, true),
                (NOW + 1, NOW + 1, true, true),
                (NOW + 6, NOW + 1, false, false),
            ] {
                for _ in 0..2 {
                    let history = WallMs(history_before);
                    store.prune_lifecycle(WallMs(before), history, 9).unwrap();
                }
                let left = store
                    .latest_lineage(&swarm, &"gone".parse().unwrap())
                    .unwrap();
                let left = (store.intent(&id).unwrap().is_some(), left.is_some());
                assert_eq!(left, (create, member), "{before} {history_before}");
            }
        }
        check::<MemoryStore>();
        check::<SqliteStore>();
    }

    /// An ended member stays stored while a live one names it as its parent, however old it is:
    /// a start ends that one, and would not know the parent without the row.
    #[test]
    fn retention_keeps_the_parent_of_a_live_member() {
        fn check<S: FixtureStore>() {
            let mut h = authority_harness::<S>(&with_lineage(fixture())).unwrap();
            let swarm = SWARM.parse().unwrap();
            let store = h.service.store_mut();
            let (kid, grandkid) = ("kid".parse().unwrap(), "grandkid".parse().unwrap());
            for (ends, left) in [(&kid, [true, true]), (&grandkid, [false, false])] {
                let revision = store.authority(&swarm).unwrap().unwrap().lineage_revision;
                let mut w = LifecycleWrite::new(swarm, WallMs(NOW), revision);
                w.raise_lineage().unwrap();
                let mut m = store.latest_lineage(&swarm, ends).unwrap().unwrap();
                m.state = LineageState::Terminated;
                m.terminated_at = Some(WallMs(NOW));
                m.terminated_reason = Some(TerminationReason::NeverBound);
                w.lineage.push(m);
                for i in store.open_intents(&swarm).unwrap() {
                    let expected = Some((i.state, i.lease_epoch));
                    let mut intent = i;
                    intent.state = IntentState::Cancelled;
                    intent.reason = Some(SettlementReason::Superseded);
                    intent.settled_at = Some(WallMs(NOW));
                    w.intents.push(IntentUpsert { intent, expected });
                }
                store.commit_lifecycle(w).unwrap();
                for _ in 0..3 {
                    let before = WallMs(NOW + 1);
                    store.prune_lifecycle(before, before, 9).unwrap();
                }
                let there =
                    [&kid, &grandkid].map(|m| store.latest_lineage(&swarm, m).unwrap().is_some());
                assert_eq!(there, left, "{ends} ended");
            }
        }
        check::<MemoryStore>();
        check::<SqliteStore>();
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
            f["lineage"] = json!([{"member_id": "deep", "parent_member_id": "lead", "pool": "codex",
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

    // ---------------------------------------------------------------- P3-9b

    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const I1: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const I2: &str = "int_2123456789ABCDEFGHJKMNPQRS";
    const I3: &str = "int_3123456789ABCDEFGHJKMNPQRS";
    const I4: &str = "int_4123456789ABCDEFGHJKMNPQRS";

    /// Adds `passphrases` and a single-use grant for `params` (§12.4: every
    /// operator needs one for a gated method on a `kernel` Swarm). `intent.resolve`
    /// names no Swarm, so its grant has none.
    fn grant(f: &mut Value, method: &str, params: &Value) {
        f["passphrases"] = json!(["operator"]);
        let mut g = json!({"operator": "operator", "kind": "operation", "method": method,
            "operation_id": params["operation_id"].clone(),
            "request": {"method": method, "params": params}});
        if params.get("swarm_id").is_some() {
            g["swarm_id"] = json!(SWARM);
        }
        match f.get_mut("grants").and_then(Value::as_array_mut) {
            Some(list) => list.push(g),
            None => f["grants"] = json!([g]),
        }
    }

    fn report(name: &str, intent: Value, lease_epoch: u64, outcome: Value) -> Value {
        let mut params = json!({"lease_epoch": lease_epoch, "outcome": outcome});
        match intent {
            Value::String(id) if id.starts_with("int_") => params["intent_id"] = json!(id),
            path => params["use_results"] = json!({"intent_id": path}),
        }
        json!({"name": name, "connection": "w", "caller": "driver_a",
            "method": "driver.intent_report", "params": params})
    }

    /// The Apply plan (§14.8): `plan_invalid` (absent plan, create over a session,
    /// a stale pin), `plan_incomplete`, then one commit issuing the publication and
    /// every member intent; creates and resets wait for the publication, `done`
    /// reports and bind complete them, and `lifecycle.available` is paced.
    #[test]
    fn the_apply_plan_checks_everything_then_issues_it_in_one_commit() {
        let mut f = fixture();
        let mut next = f["policy"].clone();
        let members = next["members"].as_array_mut().unwrap();
        members.retain(|m| m["member_id"] != "bob");
        members.push(json!({"member_id": "carol", "role_id": "worker", "pool": "codex"}));
        let create = |m: &str| {
            json!({"action": "create", "binding_kind": "paseo", "member_id": m,
            "launch_digest": d("bb"), "prompt_digest": d("cc"), "replay_key": format!("rk-c-{m}")})
        };
        let archive_bob = |epoch: u64| {
            json!({"action": "archive", "member_id": "bob",
            "expected_session": {"session_id": BOB, "epoch": epoch}, "replay_key": "rk-a-bob"})
        };
        let reset_alice_again = || {
            json!({"action": "reset", "binding_kind": "paseo", "member_id": "alice",
            "expected_session": {"session_id": ALICE, "epoch": 1},
            "launch_digest": d("bb"), "prompt_digest": d("cc"), "replay_key": "rk-r-alice"})
        };
        let reset_alice = reset_alice_again();
        let commit = |op: &str, plan: Option<Value>| {
            let mut c = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
                "policy": next, "operation_id": op});
            if let Some(plan) = plan {
                c["plan"] = plan;
                c["publication"] = json!({"publication_digest": d("ee"), "binding_kind": "paseo", "replay_key": "rk-pub"});
            }
            c
        };
        let steps_params = [
            ("no_plan", commit("op-1", None)),
            ("incomplete", commit("op-2", Some(json!([create("carol")])))),
            (
                "over_session",
                commit(
                    "op-3",
                    Some(json!([create("carol"), archive_bob(1), create("alice")])),
                ),
            ),
            (
                "stale_pin",
                commit("op-4", Some(json!([create("carol"), archive_bob(2)]))),
            ),
            (
                "twice",
                commit("op-5", Some(json!([create("carol"), create("carol")]))),
            ),
            (
                "ok",
                commit(
                    "op-6",
                    Some(json!([create("carol"), archive_bob(1), reset_alice])),
                ),
            ),
        ];
        let ok = commit(
            "op-6",
            Some(json!([
                create("carol"),
                archive_bob(1),
                reset_alice_again()
            ])),
        );
        let mut steps = Vec::new();
        for (name, params) in &steps_params {
            grant(&mut f, "policy.commit", params);
            steps.push(json!({"name": name, "caller": "operator", "method": "policy.commit", "params": params}));
        }
        steps.extend([
            json!({"name": "retry", "caller": "operator", "method": "policy.commit", "params": ok}),
            attach(),
            // Issue order: publish, create carol, archive bob, reset alice; the create
            // and the reset depend on the publication.
            lease("l1"),
            report("pub_done", json!("l1.intents.0.intent_id"), 1, json!({"kind": "done"})),
            report("archive_placement", json!("l1.intents.1.intent_id"), 1,
                json!({"kind": "done", "placement": {"project_ref": "p", "workspace_ref": "w"}})),
            report("archive_done", json!("l1.intents.1.intent_id"), 1, json!({"kind": "done"})),
            report("archive_repeat", json!("l1.intents.1.intent_id"), 1, json!({"kind": "done"})),
            lease("l2"),
            report("create_done", json!("l2.intents.0.intent_id"), 1, json!({"kind": "done"})),
            json!({"name": "carol_bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "carol",
                    "binding": {"kind": "paseo", "handle": "agent-carol"}, "operation_id": "op-bind-carol",
                    "use_results": {"intent_id": "l2.intents.0.intent_id"}}}),
            report("reset_refused", json!("l2.intents.1.intent_id"), 1,
                json!({"kind": "refused", "retryable": false, "reason": "launch failed"})),
        ]);
        run(
            json!({"fixture": f, "steps": steps}),
            json!({
                "step_expectations": [
                    {"name": "no_plan", "error_code": "invalid_params", "error_reason": "plan_invalid"},
                    {"name": "incomplete", "error_code": "invalid_params", "error_reason": "plan_incomplete"},
                    {"name": "over_session", "error_code": "invalid_params", "error_reason": "plan_invalid"},
                    {"name": "stale_pin", "error_code": "invalid_params", "error_reason": "plan_invalid"},
                    {"name": "twice", "error_code": "invalid_params", "error_reason": "plan_invalid"},
                    {"name": "ok", "result_fields": {"revision": 2, "lineage_revision": 0},
                        "result_has": ["intents"]},
                    {"name": "retry", "same_result_as": "ok"},
                    {"name": "pub_done", "result": {"state": "done"}, "events": ["lifecycle.available"]},
                    {"name": "archive_placement", "error_code": "invalid_params"},
                    // Paced: at most one `lifecycle.available` per 100 ms.
                    {"name": "archive_done", "result": {"state": "done"}, "events": []},
                    {"name": "archive_repeat", "result": {"state": "done"}},
                    {"name": "create_done", "error_code": "conflict", "error_reason": "bind_required"},
                    {"name": "carol_bind", "result_has": ["session"], "result_absent": ["revoked"]},
                    {"name": "reset_refused", "result": {"state": "failed"}}
                ],
                "intents_of": {
                    "carol": [{"kind": "create", "state": "done", "origin": "apply"}],
                    "bob": [{"kind": "archive", "state": "done", "origin": "apply"}],
                    "alice": [{"kind": "reset", "state": "failed", "origin": "apply"}]
                },
                "intent_counts": {"done": 3, "failed": 1, "pending": 0},
                "approved_launch": {"carol": {"generation": 0, "launch_digest": d("bb"), "prompt_digest": d("cc")}},
                "audit_counts": {"policy.plan": 1, "intent.done": 3, "intent.refused": 1}
            }),
        );
    }

    /// `member.reset` (token-only, §14.8) pins the approved launch and the current
    /// session; its bind revokes the old epoch. `paseo.placement.change` (gated) commits
    /// the placement and one `rebind` per entry.
    #[test]
    fn reset_reuses_the_approved_launch_and_placement_change_issues_rebinds() {
        let mut f = fixture();
        // A reset of alice's session, not a create: a create binds only into
        // absence (SPEC §15.8).
        f["intents"] = json!([{"intent_id": INTENT, "kind": "reset", "member_id": "alice",
            "origin": "apply", "replay_key": "rk-alice", "state": "dispatching", "lease_epoch": 1,
            "driver_epoch": 1, "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "expected_session": {"session_id": ALICE, "epoch": 1}}]);
        let reset = |op: &str, member: &str, replay: &str, session: Option<Value>| {
            let mut p = json!({"swarm_id": SWARM, "member_id": member, "replay_key": replay, "operation_id": op});
            match session {
                Some(s) => p["expected_session"] = s,
                None => p["use_results"] = json!({"expected_session": "bind.session"}),
            }
            json!({"name": op, "caller": "operator", "method": "member.reset", "params": p})
        };
        let placement = |op: &str, revision: u64| {
            json!({"swarm_id": SWARM,
            "expected_placement_revision": revision,
            "placement": {"project_ref": "proj-2", "workspace_ref": "ws-2"},
            "rebind": [{"member_id": "bob", "expected_session": {"session_id": BOB, "epoch": 1},
                "replay_key": "rk-rebind-bob"}],
            "operation_id": op})
        };
        grant(
            &mut f,
            "paseo.placement.change",
            &placement("op-pc-stale", 5),
        );
        grant(&mut f, "paseo.placement.change", &placement("op-pc", 0));
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "binding": {"kind": "paseo", "handle": "agent-alice"},
                        "operation_id": "op-bind", "intent_id": INTENT}},
                reset("no_launch", "bob", "rk-x", Some(json!({"session_id": BOB, "epoch": 1}))),
                reset("old_epoch", "alice", "rk-y", Some(json!({"session_id": ALICE, "epoch": 1}))),
                reset("ghost", "nobody", "rk-z", Some(json!({"session_id": ALICE, "epoch": 1}))),
                reset("reset", "alice", "rk-reset", None),
                reset("reset", "alice", "rk-reset", None),
                reset("key_in_use", "alice", "rk-reset", None),
                lease("l"),
                {"name": "rebound", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "binding": {"kind": "paseo", "handle": "agent-alice-2"},
                        "operation_id": "op-rebound", "use_results": {"intent_id": "reset.intent_id"}}},
                {"name": "pc_stale", "caller": "operator", "method": "paseo.placement.change",
                    "params": placement("op-pc-stale", 5)},
                {"name": "pc", "caller": "operator", "method": "paseo.placement.change", "params": placement("op-pc", 0)}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "bind", "result_has": ["session", "revoked"]},
                    {"name": "no_launch", "error_code": "conflict", "error_reason": "launch_unknown"},
                    {"name": "old_epoch", "error_code": "conflict", "error_reason": "revision_mismatch"},
                    {"name": "ghost", "error_code": "not_found"},
                    {"name": "reset", "result_has": ["intent_id"]},
                    {"name": "key_in_use", "error_code": "conflict", "error_reason": "replay_key_in_use"},
                    {"name": "rebound", "result_has": ["session", "revoked"]},
                    {"name": "pc_stale", "error_code": "conflict", "error_reason": "revision_mismatch"},
                    {"name": "pc", "result_fields": {"placement_revision": 1}, "result_has": ["intents"]}
                ],
                "intents_of": {
                    "alice": [{"kind": "reset", "state": "done", "origin": "apply"},
                        {"kind": "reset", "state": "done", "origin": "reset", "lease_epoch": 1}],
                    "bob": [{"kind": "rebind", "state": "pending", "origin": "placement"}]
                },
                "approved_launch": {"alice": {"generation": 0, "launch_digest": d("bb"), "prompt_digest": d("cc")}},
                "authority": {SWARM: {"placement_revision": 1,
                    "paseo_placement": {"project_ref": "proj-2", "workspace_ref": "ws-2"}}},
                "audit_counts": {"member.reset": 1, "placement.change": 1}
            }),
        );
    }

    /// `driver.intent_report` rules and dependencies (§14.7): a non-retryable
    /// refusal fails the intent and cancels its dependents; the terminal rule; a
    /// stale lease; a closed connection lapses the rest by their lease capability.
    #[test]
    fn reports_settle_cascade_and_lapse_by_the_lease_capability() {
        let mut f = fixture();
        f["intents"] = json!([
            {"intent_id": I1, "kind": "publish", "origin": "apply", "replay_key": "rk-pub",
                "publication_digest": d("ee"), "state": "dispatching", "lease_epoch": 1, "driver_epoch": 1},
            {"intent_id": I2, "kind": "create", "member_id": "carol", "origin": "apply",
                "replay_key": "rk-carol", "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "depends_on": [I1]},
            {"intent_id": I3, "kind": "archive", "member_id": "bob", "origin": "apply",
                "replay_key": "rk-bob", "expected_session": {"session_id": BOB, "epoch": 1},
                "state": "dispatching", "lease_epoch": 1, "driver_epoch": 1, "idempotent": true},
            {"intent_id": I4, "kind": "archive", "member_id": "alice", "origin": "apply",
                "replay_key": "rk-alice", "expected_session": {"session_id": ALICE, "epoch": 1},
                "state": "dispatching", "lease_epoch": 1, "driver_epoch": 1}
        ]);
        run(
            json!({"fixture": f, "steps": [
                // Lead #256 option B: unattached, the pinned (dispatching) intent
                // answers as an unknown ID; the unpinned pending one keeps
                // `not_attached`.
                report("unknown_unattached", json!("int_7123456789ABCDEFGHJKMNPQRS"), 1,
                    json!({"kind": "done"})),
                report("pinned_unattached", json!(I1), 1, json!({"kind": "done"})),
                report("not_attached", json!(I2), 1, json!({"kind": "done"})),
                attach(),
                report("refused", json!(I1), 1,
                    json!({"kind": "refused", "retryable": false, "reason": "write failed"})),
                report("repeat", json!(I1), 1,
                    json!({"kind": "refused", "retryable": false, "reason": "write failed"})),
                report("contradicts", json!(I1), 1, json!({"kind": "done"})),
                report("stale", json!(I3), 2, json!({"kind": "done"})),
                report("unknown", json!("int_7123456789ABCDEFGHJKMNPQRS"), 1, json!({"kind": "done"})),
                {"name": "close", "close": "w"}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "unknown_unattached", "error_code": "not_found", "writes_nothing": true},
                    {"name": "pinned_unattached", "error_code": "not_found", "writes_nothing": true,
                        "same_error_as": "unknown_unattached"},
                    {"name": "not_attached", "error_code": "conflict", "error_reason": "not_attached"},
                    {"name": "refused", "result": {"state": "failed"}},
                    {"name": "repeat", "result": {"state": "failed"}},
                    {"name": "contradicts", "error_code": "conflict"},
                    {"name": "stale", "error_code": "stale_lease"},
                    {"name": "unknown", "error_code": "not_found"}
                ],
                "intents_of": {
                    "carol": [{"kind": "create", "state": "cancelled", "reason": "dependency_failed"}],
                    "bob": [{"kind": "archive", "state": "pending", "outcome_unknown": true}],
                    "alice": [{"kind": "archive", "state": "uncertain", "outcome_unknown": true}]
                },
                "audit_counts": {"intent.refused": 1, "intent.dependency_failed": 1, "intent.lapsed": 2}
            }),
        );
    }

    /// A lease that ends without a report lapses after the lease TTL; reconcile
    /// evidence settles open leases; `intent.resolve` (gated) and `intent.list`.
    #[test]
    fn lease_ttl_reconcile_resolve_and_list() {
        let mut f = fixture();
        f["intents"] = json!([
            {"intent_id": I1, "kind": "archive", "member_id": "bob", "origin": "apply",
                "replay_key": "rk-bob", "expected_session": {"session_id": BOB, "epoch": 1}},
            {"intent_id": I2, "kind": "archive", "member_id": "alice", "origin": "apply",
                "replay_key": "rk-alice", "expected_session": {"session_id": ALICE, "epoch": 1}},
            {"intent_id": I3, "kind": "publish", "origin": "apply", "replay_key": "rk-pub",
                "publication_digest": d("ee")}
        ]);
        let resolve = |op: &str, id: &str, action: &str, accept: Option<bool>| {
            let mut p = json!({"intent_id": id, "action": action, "operation_id": op});
            if let Some(a) = accept {
                p["accept_duplicate"] = json!(a);
            }
            p
        };
        let calls = [
            ("pending_closed", resolve("op-r1", I3, "retry", None)),
            ("needs_accept", resolve("op-r2", I1, "retry", None)),
            ("retry", resolve("op-r3", I1, "retry", Some(true))),
            ("abandon", resolve("op-r4", I2, "abandon", None)),
        ];
        let mut steps = vec![
            attach(),
            lease("l"),
            // The publication's lease reconciles as `done`; the archives lapse after
            // the lease TTL (not idempotent: `uncertain`).
            json!({"name": "reconcile", "connection": "w", "caller": "driver_a", "method": "driver.reconcile",
                "params": {"sessions": [], "deliveries": [],
                    "intents": [{"intent_id": I3, "lease_epoch": 1, "evidence": "done"},
                        {"intent_id": I3, "lease_epoch": 1, "evidence": "refused"}]}}),
            json!({"name": "early", "tick": true, "advance_ms": 119_999}),
            json!({"name": "ttl", "tick": true, "advance_ms": 1}),
        ];
        for (name, params) in &calls {
            steps.push(json!({"name": name, "caller": "operator", "approve": "operator", "method": "intent.resolve", "params": params}));
        }
        steps.extend([
            json!({"name": "list", "caller": "operator", "method": "intent.list",
                "params": {"swarm_id": SWARM, "limit": 1}}),
            json!({"name": "list_2", "caller": "operator", "method": "intent.list",
                "params": {"swarm_id": SWARM, "limit": 1, "use_cursor_from": "list"}}),
            json!({"name": "list_member", "caller": "driver_a", "method": "intent.list",
                "params": {"swarm_id": SWARM, "member_id": "alice", "state": "failed"}}),
        ]);
        run(
            json!({"fixture": f, "steps": steps}),
            json!({
                "step_expectations": [
                    {"name": "reconcile", "result": {"resolved": [], "stale_sessions": []}},
                    {"name": "pending_closed", "error_code": "conflict", "error_reason": "intent_closed"},
                    {"name": "needs_accept", "error_code": "conflict", "error_reason": "accept_duplicate_required"},
                    {"name": "retry", "result": {"state": "pending"}},
                    {"name": "abandon", "result": {"state": "failed"}},
                    {"name": "list", "result_has": ["intents", "next_cursor", "as_of"]},
                    {"name": "list_2", "result_has": ["intents", "as_of"]},
                    {"name": "list_member", "result_has": ["intents", "as_of"], "result_absent": ["next_cursor"]}
                ],
                "intents_of": {
                    "bob": [{"kind": "archive", "state": "pending", "outcome_unknown": true, "lease_epoch": 1}],
                    "alice": [{"kind": "archive", "state": "failed", "outcome_unknown": true}]
                },
                "intent_counts": {"done": 1, "pending": 1, "failed": 1, "uncertain": 0},
                "audit_counts": {"intent.reconcile": 1, "intent.lapsed": 2, "intent.resolve": 2}
            }),
        );
    }

    /// A plan or `paseo.placement.change` on a native Swarm is refused; `intent.*`,
    /// `member.reset` and `paseo.placement.change` are kernel-only.
    #[test]
    fn plans_and_intent_methods_are_refused_on_native_swarms() {
        let mut f = fixture();
        f.as_object_mut().unwrap().remove("authority");
        let commit = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
            "policy": f["policy"].clone(), "operation_id": "op-native", "plan": []});
        run(
            json!({"fixture": f, "steps": [
                {"name": "plan", "caller": "operator", "method": "policy.commit", "params": commit},
                {"name": "list", "caller": "operator", "method": "intent.list", "params": {"swarm_id": SWARM}},
                {"name": "reset", "caller": "operator", "method": "member.reset",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "expected_session": {"session_id": ALICE, "epoch": 1}, "replay_key": "rk", "operation_id": "op"}},
                {"name": "report", "caller": "driver_a", "method": "driver.intent_report",
                    "params": {"intent_id": INTENT, "lease_epoch": 1, "outcome": {"kind": "done"}}}
            ]}),
            json!({"step_expectations": [
                {"name": "plan", "error_code": "invalid_params"},
                {"name": "list", "error_code": "conflict", "error_reason": "not_kernel_authority"},
                {"name": "reset", "error_code": "conflict", "error_reason": "not_kernel_authority"},
                {"name": "report", "error_code": "not_found"}
            ]}),
        );
    }

    // ------------------------------------------------ the exempt-intent gate (P3-10b2)

    /// `n` open cap-exempt `cleanup` intents of terminated generations of `gone`, left
    /// `uncertain` by a lost Driver: the state that accumulates without the gate.
    fn exempt_intents(n: usize) -> Vec<Value> {
        (0..n)
            .map(|i| {
                json!({"intent_id": swarm_kernel_core::ids::IntentId::from_u128((0x7000_0000_u128).saturating_add(i as u128)).to_string(),
                    "kind": "cleanup", "member_id": "gone", "generation": i.saturating_add(1),
                    "origin": "terminate", "replay_key": format!("rk-ex-{i}"), "state": "uncertain",
                    "lease_epoch": 1, "outcome_unknown": true, "exempt": true})
            })
            .collect()
    }

    fn terminate(name: &str, target: &str) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "member.terminate",
            "params": {"swarm_id": SWARM, "scope": "one", "actor": {"session_id": LEAD, "epoch": 1},
                "target_member_id": target, "operation_id": format!("op-{name}")}})
    }

    /// At 512 open exempt intents every operation that adds a member or issues a
    /// counted intent answers `busy` (spawn, approve, reset, placement.change), while a
    /// bind and a termination still succeed; resolving exempt intents below 512 reopens
    /// the gate (Lead rulings #1510, #1516).
    #[test]
    fn the_exempt_gate_closes_additions_and_counted_intents_at_512() {
        let mut f = with_lineage(without_session(fixture(), "alice"));
        let intents = f["intents"].as_array_mut().unwrap();
        intents.push(
            json!({"intent_id": I1, "kind": "create", "member_id": "alice",
            "origin": "apply", "replay_key": "rk-alice", "state": "dispatching", "lease_epoch": 1,
            "driver_epoch": 1, "launch_digest": d("bb"), "prompt_digest": d("cc")}),
        );
        intents.extend(exempt_intents(512));
        let approve = json!({"swarm_id": SWARM, "proposal_id": PROP,
            "proposal_digest": proposal_digest(), "operation_id": "op-approve"});
        let placement = json!({"swarm_id": SWARM, "expected_placement_revision": 0,
            "placement": {"project_ref": "proj-2", "workspace_ref": "ws-2"},
            "rebind": [{"member_id": "bob", "expected_session": {"session_id": BOB, "epoch": 1},
                "replay_key": "rk-rebind-bob"}],
            "operation_id": "op-pc"});
        let resolve = |op: &str, i: u128| {
            json!({"intent_id": swarm_kernel_core::ids::IntentId::from_u128((0x7000_0000_u128).saturating_add(i)).to_string(),
                "action": "abandon", "operation_id": op})
        };
        grant(&mut f, "member.approve", &approve);
        grant(&mut f, "paseo.placement.change", &placement);
        grant(&mut f, "intent.resolve", &resolve("op-r1", 0));
        grant(&mut f, "intent.resolve", &resolve("op-r2", 1));
        run(
            json!({"fixture": f, "steps": [
                attach(),
                spawn("spawn_busy", LEAD, "k9"),
                {"name": "approve", "caller": "operator", "method": "member.approve", "params": approve},
                {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "binding": {"kind": "paseo", "handle": "agent-alice"},
                        "operation_id": "op-bind", "intent_id": I1}},
                {"name": "reset", "caller": "operator", "method": "member.reset",
                    "params": {"swarm_id": SWARM, "member_id": "alice", "replay_key": "rk-reset",
                        "operation_id": "op-reset", "use_results": {"expected_session": "bind.session"}}},
                {"name": "pc", "caller": "operator", "method": "paseo.placement.change", "params": placement},
                terminate("t", "kid"),
                {"name": "r1", "caller": "operator", "method": "intent.resolve", "params": resolve("op-r1", 0)},
                spawn("still_busy", LEAD, "k8"),
                {"name": "r2", "caller": "operator", "method": "intent.resolve", "params": resolve("op-r2", 1)},
                spawn("spawn_ok", LEAD, "k9")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "spawn_busy", "error_code": "busy"},
                    {"name": "approve", "error_code": "busy"},
                    {"name": "bind", "result_has": ["session"]},
                    {"name": "reset", "error_code": "busy"},
                    {"name": "pc", "error_code": "busy"},
                    // 512 + kid's archive = 513 open exempt intents.
                    {"name": "t", "result_has": ["terminated"]},
                    {"name": "r1", "result_fields": {"state": "failed"}},
                    // 512 open: still closed.
                    {"name": "still_busy", "error_code": "busy"},
                    {"name": "r2", "result_fields": {"state": "failed"}},
                    // 511 open: the gate reopens.
                    {"name": "spawn_ok", "result_fields": {"outcome": "admitted"}}
                ],
                "intents_of": {
                    "alice": [{"kind": "create", "state": "done"}],
                    "kid": [{"kind": "archive", "state": "pending", "origin": "terminate"}],
                    "k9": [{"kind": "create", "state": "pending", "origin": "spawn"}]
                },
                "proposals_by_member": {"p1": ["superseded"]},
                "authority": {SWARM: {"placement_revision": 0}}
            }),
        );
    }

    /// The accumulation the gate bounds (Lead ruling #1516): spawn, bind, terminate,
    /// Driver lost (the archive's lease lapses to `uncertain`), repeat. Spawn is
    /// admitted at 511 open exempt intents and `busy` at 512, while a further
    /// termination still succeeds above it.
    #[test]
    fn accumulated_exempt_intents_close_spawn_but_never_termination() {
        let mut f = with_lineage(fixture());
        f["intents"]
            .as_array_mut()
            .unwrap()
            .extend(exempt_intents(510));
        run(
            json!({"fixture": f, "steps": [
                attach(),
                // kid's archive: 511.
                terminate("t_kid", "kid"),
                lease("l0"),
                // The Driver is lost: the archive's lease lapses (not idempotent).
                {"name": "lost", "tick": true, "advance_ms": 120_000},
                spawn("s1", LEAD, "k1"),
                spawn("s2", LEAD, "k2"),
                lease("l1"),
                bind_from("b1", "k1", "s1"),
                bind_from("b2", "k2", "s2"),
                // k1's archive: 512.
                terminate("t1", "k1"),
                spawn("s3", LEAD, "k3"),
                // Termination is never refused: 513.
                terminate("t2", "k2")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "t_kid", "result_has": ["terminated"]},
                    {"name": "s1", "result_fields": {"outcome": "admitted"}},
                    {"name": "s2", "result_fields": {"outcome": "admitted"}},
                    {"name": "b1", "result_has": ["session"]},
                    {"name": "b2", "result_has": ["session"]},
                    {"name": "t1", "result_has": ["terminated"]},
                    {"name": "s3", "error_code": "busy"},
                    {"name": "t2", "result_has": ["terminated"]}
                ],
                "intents_of": {
                    "kid": [{"kind": "archive", "state": "uncertain", "outcome_unknown": true}],
                    "k1": [{"kind": "create", "state": "done"},
                        {"kind": "archive", "state": "pending", "origin": "terminate"}],
                    "k2": [{"kind": "create", "state": "done"},
                        {"kind": "archive", "state": "pending", "origin": "terminate"}]
                },
                "lineage": {"k1": {"state": "terminated"}, "k2": {"state": "terminated"}}
            }),
        );
    }

    const D_Q: &str = "dlv_2123456789ABCDEFGHJKMNPQRS";
    const D_D: &str = "dlv_3123456789ABCDEFGHJKMNPQRS";
    const D_U: &str = "dlv_4123456789ABCDEFGHJKMNPQRS";
    const STRANDED_DEADLINE: u64 = 1_800_000;

    /// `with_lineage` plus three deliveries lead → kid leased by `driver_a` to kid's
    /// session: queued with an unknown outcome, dispatching, and `uncertain`.
    fn bound_to_kid() -> Value {
        let mut f = with_lineage(fixture());
        for (seq, id, state, unknown, open) in [
            (2, D_Q, "queued", true, false),
            (3, D_D, "dispatching", false, true),
            (4, D_U, "uncertain", true, false),
        ] {
            let message_id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq});
            f["messages"].as_array_mut().unwrap().push(json!({
                "message_id": message_id, "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": "lead", "to_member_id": "kid", "admitted_at_utc_ms": NOW}));
            f["deliveries"].as_array_mut().unwrap().push(json!({
                "delivery_id": id, "message_id": message_id, "state": state,
                "outcome_unknown": unknown, "lease_epoch": 1, "lease_open": open,
                "lease_holder": "driver_a", "driver_epoch": 1,
                "expires_at_utc_ms": NOW + STRANDED_DEADLINE}));
        }
        f
    }

    fn terminate_kid() -> Value {
        json!({"name": "t", "connection": "w", "caller": "driver_a", "method": "member.terminate",
            "params": {"swarm_id": SWARM, "scope": "one", "actor": {"session_id": LEAD, "epoch": 1},
                "target_member_id": "kid", "operation_id": "op-t"}})
    }

    fn list(name: &str) -> Value {
        json!({"name": name, "caller": "operator", "method": "message.list",
            "params": {"swarm_id": SWARM}})
    }

    /// The deliveries' states as `message.list` shows them (index 0 is alice → bob).
    fn listed(state: &str) -> Value {
        let mut fields = serde_json::Map::new();
        for i in 1..=3 {
            fields.insert(format!("messages.{i}.delivery.state"), json!(state));
            fields.insert(
                format!("messages.{i}.delivery.outcome_unknown"),
                json!(true),
            );
        }
        Value::Object(fields)
    }

    fn all_three(state: &str) -> Value {
        let one = json!({"state": state, "outcome_unknown": true, "stranded": true});
        json!({D_Q: one, D_D: one, D_U: one})
    }

    /// Lead #224 B2: termination ends the member's current session in its own write
    /// (end reason `terminated`), so its bound deliveries strand there: a queued one
    /// with an unknown outcome and a dispatching one (both settled by the
    /// termination in the same write) and an already `uncertain` one. They keep
    /// `outcome_unknown` and carry the mark; the archive still routes to the old
    /// owner.
    #[test]
    fn termination_strands_the_recipients_bound_deliveries_in_its_write() {
        run(
            json!({"fixture": bound_to_kid(), "steps": [
                attach(),
                {"name": "before", "caller": "operator", "method": "message.list",
                    "params": {"swarm_id": SWARM}},
                terminate_kid(),
                list("after")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "before", "result_fields": {
                        "messages.1.delivery.state": "queued",
                        "messages.2.delivery.state": "dispatching",
                        "messages.3.delivery.state": "uncertain"}},
                    {"name": "t", "result_has": ["terminated"]},
                    {"name": "after", "result_fields": listed("uncertain")}
                ],
                // Lead #275 N1: the dispatching one lapses straight to `uncertain`
                // (not idempotent), so its lease stays open for late evidence from
                // its domain; the other two had no open lease.
                "delivery_states": {
                    D_Q: {"state": "uncertain", "outcome_unknown": true, "stranded": true,
                        "lease_open": false},
                    D_D: {"state": "uncertain", "outcome_unknown": true, "stranded": true,
                        "lease_open": true},
                    D_U: {"state": "uncertain", "outcome_unknown": true, "stranded": true,
                        "lease_open": false}
                },
                "intents_of": {"kid": [{"kind": "archive", "state": "pending", "origin": "terminate"}]},
                "audit_counts": {"delivery.stranded": 3},
                // Lead #243: a strand merged into the termination's own write keeps
                // its delivery link.
                "audit_deliveries": {"delivery.stranded": [D_Q, D_D, D_U]},
                "audit_details": {"session.ended": {"count": 1,
                    "includes": [" member kid epoch 1 ", " reason terminated"]}}
            }),
        );
    }

    /// Lead #224 B2: the stranded deadline settles them as `expired`, with
    /// `outcome_unknown` and the mark kept, while the archive is still pending; one
    /// millisecond earlier they are still `uncertain`.
    #[test]
    fn deliveries_stranded_by_termination_expire_on_the_stranded_deadline() {
        run(
            json!({"fixture": bound_to_kid(), "steps": [
                attach(),
                terminate_kid(),
                {"name": "early", "tick": true, "advance_ms": STRANDED_DEADLINE - 1},
                list("before_deadline"),
                {"name": "deadline", "tick": true, "advance_ms": 1},
                list("after_deadline")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "before_deadline", "result_fields": listed("uncertain")},
                    {"name": "after_deadline", "result_fields": listed("expired")}
                ],
                "delivery_states": all_three("expired"),
                "intents_of": {"kid": [{"kind": "archive", "state": "pending", "origin": "terminate"}]},
                // The fourth deadline is the queued alice → bob delivery's own.
                "audit_counts": {"delivery.stranded": 3, "delivery.deadline": 4}
            }),
        );
    }

    /// Lead #243 B2 gap: after termination the pending `archive` is leased by the
    /// old owner through the session's historical binding, and its `done` settles it.
    #[test]
    fn the_termination_archive_is_leased_through_the_historical_binding() {
        run(
            json!({"fixture": bound_to_kid(), "steps": [
                attach(),
                terminate_kid(),
                lease("l"),
                report("done", json!("l.intents.0.intent_id"), 1, json!({"kind": "done"})),
                report("again", json!("l.intents.0.intent_id"), 1, json!({"kind": "done"}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "t", "result_has": ["terminated"]},
                    {"name": "l", "result_fields": {"intents.0.kind": "archive",
                        "intents.0.member_id": "kid",
                        "intents.0.expected_session.session_id": KID,
                        "intents.0.expected_session.epoch": 1}},
                    {"name": "done", "result": {"state": "done"}},
                    {"name": "again", "result": {"state": "done"}}
                ],
                "intents_of": {"kid": [{"kind": "archive", "state": "done", "origin": "terminate"}]},
                "lineage": {"kid": {"state": "terminated"}}
            }),
        );
    }

    /// Lead #243 B2 gap: after removal and re-add, the reused member ID binds a new
    /// session at the next epoch through the re-add's `create`, which the plan
    /// refuses as `member_busy` until the removal's archive is done; the old epoch
    /// stays refused.
    #[test]
    fn a_member_id_reused_after_removal_binds_a_new_epoch() {
        let f = fixture();
        let full = f["policy"].clone();
        let mut without = full.clone();
        without["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["member_id"] != "alice");
        let remove = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
            "policy": without, "operation_id": "op-remove",
            "plan": [{"action": "archive", "member_id": "alice",
                "expected_session": {"session_id": ALICE, "epoch": 1}, "replay_key": "rk-a-alice"}]});
        let readd = json!({"swarm_id": SWARM, "expected_revision": 2, "digest": d("de"),
            "policy": full, "operation_id": "op-readd",
            "plan": [{"action": "create", "binding_kind": "paseo", "member_id": "alice", "launch_digest": d("bb"),
                "prompt_digest": d("cc"), "replay_key": "rk-c-alice"}],
            "publication": {"publication_digest": d("ee"), "binding_kind": "paseo", "replay_key": "rk-pub"}});
        let mut readd_busy = readd.clone();
        readd_busy["operation_id"] = json!("op-readd-busy");
        let old_send = json!({"name": "old_epoch", "connection": "w", "caller": "driver_a",
            "method": "message.send",
            "params": {"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1}, "to": "lead",
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k-old"}});
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "remove", "caller": "operator", "approve": "operator", "method": "policy.commit", "params": remove},
                // While the archive is open the member is busy for a create.
                {"name": "readd_busy", "caller": "operator", "approve": "operator", "method": "policy.commit", "params": readd_busy},
                lease("l1"),
                report("archive_done", json!("l1.intents.0.intent_id"), 1, json!({"kind": "done"})),
                {"name": "readd", "caller": "operator", "approve": "operator", "method": "policy.commit", "params": readd},
                lease("l2"),
                report("pub_done", json!("l2.intents.0.intent_id"), 1, json!({"kind": "done"})),
                lease("l3"),
                {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "binding": {"kind": "paseo", "handle": "agent-alice-2"},
                        "operation_id": "op-bind-alice",
                        "use_results": {"intent_id": "l3.intents.0.intent_id"}}},
                {"name": "new_epoch", "connection": "w", "caller": "driver_a", "method": "message.send",
                    "params": {"swarm_id": SWARM, "to": "lead", "thread_id": "t", "summary": "s",
                        "body": "b", "idempotency_key": "k-new",
                        "use_results": {"from": "bind.session"}}},
                old_send
            ]}),
            json!({
                "step_expectations": [
                    {"name": "remove", "result_fields": {"revision": 2}},
                    {"name": "readd_busy", "error_code": "conflict", "error_reason": "member_busy"},
                    {"name": "l1", "result_fields": {"intents.0.kind": "archive",
                        "intents.0.member_id": "alice"}},
                    {"name": "archive_done", "result": {"state": "done"}},
                    {"name": "readd", "result_fields": {"revision": 3}},
                    {"name": "pub_done", "result": {"state": "done"}},
                    {"name": "l3", "result_fields": {"intents.0.kind": "create",
                        "intents.0.member_id": "alice"}},
                    {"name": "bind", "result_fields": {"session.epoch": 2}, "result_absent": ["revoked"]},
                    {"name": "new_epoch", "result_has": ["message_id"]},
                    {"name": "old_epoch", "error_code": "conflict"}
                ],
                "intents_of": {"alice": [{"kind": "archive", "state": "done", "origin": "apply"},
                    {"kind": "create", "state": "done", "origin": "apply"}]},
                "audit_details": {"session.ended": {"count": 1,
                    "includes": [" member alice epoch 1 ", " reason terminated"]}}
            }),
        );
    }

    /// Lead #224 B2: removing a configured member ends its session in the commit's
    /// write, so a later policy that adds the same member ID back does not inherit
    /// the old epoch: the old session can no longer send, while the plan's archive
    /// stays open for the owner. Bob, kept, still sends.
    #[test]
    fn a_member_id_reused_after_removal_does_not_inherit_the_old_session() {
        let f = fixture();
        let full = f["policy"].clone();
        let mut without = full.clone();
        without["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["member_id"] != "alice");
        let remove = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
            "policy": without, "operation_id": "op-remove",
            "plan": [{"action": "archive", "member_id": "alice",
                "expected_session": {"session_id": ALICE, "epoch": 1}, "replay_key": "rk-a-alice"}]});
        let readd = json!({"swarm_id": SWARM, "expected_revision": 2, "digest": d("de"),
            "policy": full, "operation_id": "op-readd", "plan": []});
        let send = |name: &str, from: &str, to: &str| {
            json!({"name": name, "connection": "w", "caller": "driver_a", "method": "message.send",
                "params": {"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1}, "to": to,
                    "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": format!("k-{name}")}})
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "remove", "caller": "operator", "approve": "operator", "method": "policy.commit", "params": remove},
                {"name": "readd", "caller": "operator", "approve": "operator", "method": "policy.commit", "params": readd},
                send("old_epoch", ALICE, "lead"),
                send("kept", BOB, "lead")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "remove", "result_fields": {"revision": 2}},
                    {"name": "readd", "result_fields": {"revision": 3}},
                    {"name": "old_epoch", "error_code": "conflict"},
                    {"name": "kept", "result_has": ["message_id"]}
                ],
                "intents_of": {"alice": [{"kind": "archive", "state": "pending", "origin": "apply"}]},
                "audit_details": {"session.ended": {"count": 1,
                    "includes": [" member alice epoch 1 ", " reason terminated"]}}
            }),
        );
    }

    /// SPEC §15.8: a bind uses the kind of its intent. A driver that serves two kinds does not
    /// turn a member that was admitted for one into a session of the other.
    #[test]
    fn a_driver_of_two_kinds_binds_the_kind_of_the_intent() {
        let attach = json!({"name": "attach", "connection": "w", "caller": "driver_a",
            "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo", "acme.chat"], "operation_id": "op-attach"}});
        let bind = |name: &str, kind: &str| {
            json!({"name": name, "connection": "w", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "kid", "operation_id": format!("op-{name}"),
                    "binding": {"kind": kind, "handle": "h-1"},
                    "use_results": {"intent_id": "s.intent_id"}}})
        };
        run(
            json!({"fixture": fixture(), "steps": [
                attach,
                spawn("s", LEAD, "kid"),
                lease("open"),
                bind("other", "acme.chat"),
                bind("bound", "paseo"),
            ]}),
            json!({"step_expectations": [
                {"name": "s", "result_fields": {"outcome": "admitted"}},
                {"name": "other", "error_code": "conflict", "error_reason": "intent_stale"},
                {"name": "bound", "result_has": ["session"]},
            ], "lineage": {"kid": {"state": "active"}}}),
        );
    }
}
