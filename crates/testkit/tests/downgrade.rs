//! The online downgrade toward `native` (SPEC §14.9–§14.10, P3-10b) through the
//! phase-3 step runner, on both store backends: begin freezes the manifest (kind
//! `message` and `intent`) and opens `draining_out`; the attached Driver drains
//! manifest items only; commit waits for the drain until the deadline, then settles
//! what remains (`switch_abandoned`) and writes the hand-back record;
//! `paseo.swarm.handback.get` reads it and `paseo.swarm.handback.consume` consumes it once.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::switch::SwitchStore;
    use swarm_kernel_core::ext_paseo::switch::{HandbackPart, SettlementKind};
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::canonical;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, authority_harness, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER_SWARM: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const OP3: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const DLV2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const PROP: &str = "prop_0123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const HBK_UNKNOWN: &str = "hbk_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN_MS: u64 = 60_000;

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

    fn message(seq: u64, from: &str, to: &str) -> Value {
        json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "thread_id": "t1", "summary": "s", "body": "b",
            "from_member_id": from, "to_member_id": to, "admitted_at_utc_ms": NOW})
    }

    fn delivery(id: &str, seq: u64) -> Value {
        json!({"delivery_id": id,
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
            "expires_at_utc_ms": NOW + 1_800_000})
    }

    /// A `kernel` Swarm (mode revision 1, policy revision 1) with `lead`, `alice` and
    /// `bob` bound by `driver_a`, one queued message alice → bob, a gated `operator`
    /// and a second in-scope operator `other`; `stranger` has no scope here.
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
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "other": {"kind": "operator", "id": OP2, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "stranger": {"kind": "operator", "id": OP3, "scopes": [OTHER_SWARM], "capabilities": ["ext.paseo"]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "member_id": "bob",
                    "driver_id": DRV, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}
            ],
            "messages": [message(1, "alice", "bob")],
            "deliveries": [delivery(DLV, 1)]
        })
    }

    /// Adds an `active` generated `kid` (bound at epoch 1) with an `admitted` child
    /// `grandkid` whose `create` intent is pending, and a pending proposal by `kid`.
    /// The lineage revision becomes 1.
    fn with_lineage(base: Value) -> Value {
        let mut f = base;
        f["sessions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1}));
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
        f["proposals"] = json!([
            {"proposal_id": PROP, "parent_member_id": "kid", "member_id": "p1",
                "binding_kind": "paseo", "pool": "claude", "grants": [], "depth": 2,
                "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": "rk-p1", "reasons": ["pool"], "state": "pending",
                "created_at_ms": NOW}
        ]);
        f
    }

    fn manifest_of(items: &[(&str, SettlementKind)]) -> String {
        manifest_digest(items.iter().copied())
            .unwrap()
            .as_str()
            .to_owned()
    }

    /// `paseo.swarm.mode.begin` toward `native`.
    fn begin_params(op: &str) -> Value {
        json!({"swarm_id": SWARM, "operation_id": op, "to": "native", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": DRAIN_MS,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}})
    }

    /// Adds a single-use `paseo.swarm.mode.begin` grant for `params` to `f`.
    fn grant(f: &mut Value, params: &Value) {
        let g = json!({"operator": "operator", "kind": "operation", "method": "paseo.swarm.mode.begin",
            "operation_id": params["operation_id"].clone(), "swarm_id": SWARM,
            "request": {"method": "paseo.swarm.mode.begin", "params": params}});
        match f.get_mut("grants").and_then(Value::as_array_mut) {
            Some(list) => list.push(g),
            None => f["grants"] = json!([g]),
        }
    }

    fn step(name: &str, caller: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "caller": caller, "method": method, "params": params})
    }

    fn attach() -> Value {
        json!({"name": "attach", "connection": "w", "caller": "driver_a", "method": "driver.attach",
            "params": {"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "op-attach"}})
    }

    fn driver(name: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": method,
            "params": params})
    }

    fn commit(name: &str, op: &str) -> Value {
        json!({"name": name, "caller": "operator", "method": "paseo.swarm.mode.commit",
            "params": {"operation_id": op, "use_results": {"transition_id": "b.transition_id"}}})
    }

    fn tick_past_deadline() -> Value {
        json!({"name": "deadline", "tick": true, "advance_ms": DRAIN_MS + 1})
    }

    fn get(name: &str, caller: &str, part: &str) -> Value {
        json!({"name": name, "caller": caller, "method": "paseo.swarm.handback.get",
            "params": {"swarm_id": SWARM, "part": part,
                "use_results": {"handback_id": "c.handback_id"}}})
    }

    fn consume(name: &str, caller: &str, consumer_op: &str) -> Value {
        json!({"name": name, "caller": caller, "method": "paseo.swarm.handback.consume",
            "params": {"swarm_id": SWARM, "consumer_operation_id": consumer_op,
                "use_results": {"handback_id": "c.handback_id",
                    "handback_digest": "c.handback_digest"}}})
    }

    /// Begin freezes every non-terminal delivery and intent (kinds `message` and
    /// `intent`), supersedes pending proposals and closes admission; a commit before
    /// the deadline is `drain_pending` while a frozen item is still queued or pending.
    /// After the deadline the commit settles both without replay: the queued delivery
    /// expires, the pending intent fails, each with reason `switch_abandoned`; the
    /// Swarm is `native`, the epoch advances and lineage stays recorded (ruling
    /// #1424 Q6).
    #[test]
    fn begin_freezes_and_commit_after_deadline_settles() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        grant(&mut f, &b);
        let digest = manifest_of(&[
            (DLV, SettlementKind::Message),
            (INTENT, SettlementKind::Intent),
        ]);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b.clone()),
                step("b_again", "operator", "paseo.swarm.mode.begin", b),
                commit("early", "op-c0"),
                driver("spawn", "member.spawn", json!({"swarm_id": SWARM,
                    "parent": {"session_id": LEAD, "epoch": 1}, "member_id": "late",
                    "binding_kind": "paseo", "pool": "codex", "grants": [], "request_digest": d("aa"),
                    "launch_digest": d("bb"), "prompt_digest": d("cc"),
                    "replay_key": "rk-late", "operation_id": "op-spawn"})),
                tick_past_deadline(),
                commit("c", "op-c"),
                commit("c_retry", "op-c"),
                step("get", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "attach", "result_fields": {"driver_epoch": 1}},
                    {"name": "b", "result_fields": {"phase": "draining_out", "manifest_count": 2,
                        "manifest_digest": digest, "driver_epoch": 1,
                        "drain_deadline_ms": NOW + DRAIN_MS}},
                    {"name": "b_again", "same_result_as": "b"},
                    {"name": "early", "error_code": "conflict", "error_reason": "drain_pending"},
                    {"name": "spawn", "error_code": "conflict", "error_reason": "transition_in_progress"},
                    {"name": "c", "result_fields": {"mode_revision": 2, "driver_epoch": 2,
                        "policy_revision": 1, "lineage_revision": 1, "sessions": [],
                        "settled": [
                            {"kind": "delivery", "state": "expired", "reason": "switch_abandoned", "count": 1},
                            {"kind": "intent", "state": "failed", "reason": "switch_abandoned", "count": 1}]},
                        "result_has": ["handback_id", "handback_digest"]},
                    {"name": "c_retry", "same_result_as": "c"},
                    {"name": "get", "result_has": ["last_transition"]}
                ],
                "authority": {SWARM: {"authority": "native", "native_mode": "off",
                    "mode_revision": 2, "driver_epoch": 2, "lineage_revision": 1}},
                "delivery_states": {DLV: {"state": "expired"}},
                "intents_of": {"grandkid": [{"kind": "create", "state": "failed",
                    "reason": "switch_abandoned"}]},
                "proposals_by_member": {"p1": ["superseded"]},
                "lineage": {"kid": {"state": "active", "generation": 1},
                    "grandkid": {"state": "admitted", "generation": 1}},
                "audit_counts": {"swarm.mode.begin": 1, "swarm.mode.commit": 1,
                    "member.proposal_superseded": 1, "delivery.switch_abandoned": 1}
            }),
        );
    }

    /// The attached Driver keeps draining the manifest during `draining_out`: it
    /// leases and reports the frozen delivery, after which a commit before the
    /// deadline succeeds without settling anything, and the hand-back keeps the
    /// frozen state as `before`.
    #[test]
    fn drained_manifest_commits_before_the_deadline() {
        let b = begin_params("op-b");
        let mut f = fixture();
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                driver("lease", "driver.lease", json!({})),
                driver("report", "driver.report", json!({"delivery_id": DLV, "lease_epoch": 1,
                    "outcome": {"kind": "handed_off"}})),
                commit("c", "op-c"),
                get("deliveries", "operator", "deliveries")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 1}},
                    {"name": "lease", "leases": [DLV]},
                    {"name": "c", "result_fields": {"mode_revision": 2, "settled": []}},
                    {"name": "deliveries", "result_has": ["deliveries", "handback_digest"],
                        "result_absent": ["next_cursor"]}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "delivery_states": {DLV: {"state": "handed_off"}},
                "audit_counts": {"swarm.mode.commit": 1, "delivery.switch_abandoned": 0}
            }),
        );
    }

    /// Terminate is never refused during the drain (ruling #1424 Q4): it supersedes
    /// the frozen `create` intent and issues a post-begin `archive` intent that is
    /// never leased; the commit fails it with `switch_abandoned`. A `session.bind`
    /// for a non-manifest intent is `transition_in_progress`.
    #[test]
    fn terminate_during_the_drain_is_settled_at_commit() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                driver("t", "member.terminate", json!({"swarm_id": SWARM, "scope": "one",
                    "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                    "operation_id": "op-t"})),
                driver("intents", "driver.intents", json!({"swarm_id": SWARM})),
                tick_past_deadline(),
                commit("c", "op-c")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "t", "result_has": ["terminated"]},
                    {"name": "intents", "result_fields": {"intents": []}},
                    {"name": "c", "result_fields": {"mode_revision": 2,
                        "settled": [
                            {"kind": "delivery", "state": "expired", "reason": "switch_abandoned", "count": 1},
                            {"kind": "intent", "state": "failed", "reason": "switch_abandoned", "count": 1}]}}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "intents_of": {
                    "grandkid": [{"kind": "create", "state": "cancelled", "reason": "superseded"}],
                    "kid": [{"kind": "archive", "state": "failed", "reason": "switch_abandoned"}]
                },
                "lineage": {"kid": {"state": "terminated"}},
                "audit_counts": {"swarm.mode.commit": 1}
            }),
        );
    }

    /// `stop_all` during the drain is never refused (ruling #1424 Q4): it turns
    /// automatic approval off as the next policy revision under the same plugin
    /// digest, so the commit succeeds with policy and lineage revisions advanced
    /// (ruling #1434).
    #[test]
    fn stop_all_during_the_drain_then_commit() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        grant(&mut f, &b);
        let stop = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"});
        f["grants"]
            .as_array_mut()
            .unwrap()
            .push(json!({"operator": "operator",
            "kind": "operation", "method": "member.terminate", "swarm_id": SWARM,
            "operation_id": "op-stop",
            "request": {"method": "member.terminate", "params": stop.clone()}}));
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                step("stop", "operator", "member.terminate", stop),
                tick_past_deadline(),
                commit("c", "op-c")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "stop", "result_has": ["terminated"]},
                    {"name": "c", "result_fields": {"mode_revision": 2, "policy_revision": 2,
                        "lineage_revision": 2}}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "lineage": {"kid": {"state": "terminated"}, "grandkid": {"state": "terminated"}},
                "audit_counts": {"swarm.mode.commit": 1}
            }),
        );
    }

    /// A policy change with another plugin digest that slipped past the admission
    /// gate is a defect: the commit is `revision_mismatch` and the transition stays
    /// open (ruling #1434).
    #[test]
    fn a_changed_policy_digest_refuses_the_commit() {
        let b = begin_params("op-b");
        let mut f = fixture();
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                {"name": "tamper", "policy_tamper": true},
                commit("c", "op-c"),
                step("get", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "c", "error_code": "conflict", "error_reason": "revision_mismatch"},
                    {"name": "get", "result_absent": ["last_transition"]}
                ],
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                "delivery_states": {DLV: {"state": "queued"}},
                "audit_counts": {"swarm.mode.commit": 0}
            }),
        );
    }

    /// The hand-back record: every part reads under the same digest for any
    /// in-scope operator; header and policy are single-page; out of scope or unknown
    /// is `not_found`. Consume is single-use: the first consumer wins, its
    /// `consumer_operation_id` replays the stored result, another is
    /// `already_consumed`, and a wrong digest is `digest_differs`.
    #[test]
    fn handback_reads_and_single_use_consume() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        f["messages"]
            .as_array_mut()
            .unwrap()
            .push(message(2, "kid", "alice"));
        f["deliveries"]
            .as_array_mut()
            .unwrap()
            .push(delivery(DLV2, 2));
        grant(&mut f, &b);
        let mut header_cursor = get("header_cursor", "operator", "header");
        header_cursor["params"]["cursor"] = json!("AAAAAAAAAAAAAAAA");
        let mut unknown = get("unknown", "operator", "header");
        unknown["params"] =
            json!({"swarm_id": SWARM, "part": "header", "handback_id": HBK_UNKNOWN});
        let mut wrong_digest = consume("wrong_digest", "operator", "op-consume-x");
        wrong_digest["params"]["use_results"] = json!({"handback_id": "c.handback_id"});
        wrong_digest["params"]["handback_digest"] = json!(d("ab"));
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c"),
                get("header", "operator", "header"),
                get("policy", "other", "policy"),
                get("lineage", "operator", "lineage"),
                get("intents", "operator", "intents"),
                get("deliveries", "operator", "deliveries"),
                header_cursor,
                get("stranger", "stranger", "header"),
                unknown,
                wrong_digest,
                consume("consume", "other", "op-consume-1"),
                consume("consume_replay", "other", "op-consume-1"),
                consume("consume_other", "operator", "op-consume-2"),
                get("header_after", "operator", "header")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "c", "result_fields": {"mode_revision": 2}},
                    {"name": "header", "result_has": ["header", "handback_digest"]},
                    {"name": "policy", "result_has": ["policy", "handback_digest"]},
                    {"name": "lineage", "result_has": ["lineage"], "result_absent": ["next_cursor"]},
                    {"name": "intents", "result_has": ["intents"], "result_absent": ["next_cursor"]},
                    {"name": "deliveries", "result_has": ["deliveries"],
                        "result_absent": ["next_cursor"]},
                    {"name": "header_cursor", "error_code": "invalid_params"},
                    {"name": "stranger", "error_code": "not_found"},
                    {"name": "unknown", "error_code": "not_found"},
                    {"name": "wrong_digest", "error_code": "conflict", "error_reason": "digest_differs"},
                    {"name": "consume", "result_fields": {"consumer_operation_id": "op-consume-1"},
                        "result_has": ["consumed_at_ms", "handback_digest"]},
                    {"name": "consume_replay", "same_result_as": "consume"},
                    {"name": "consume_other", "error_code": "conflict", "error_reason": "already_consumed"},
                    {"name": "header_after", "result_has": ["header"]}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "audit_counts": {"swarm.handback.consumed": 1}
            }),
        );
    }

    /// Abort during the drain reopens admission and keeps `kernel` authority; the
    /// frozen items are untouched.
    #[test]
    fn abort_reopens_admission() {
        let b = begin_params("op-b");
        let mut f = fixture();
        grant(&mut f, &b);
        let send = |name: &str, key: &str| {
            driver(
                name,
                "message.send",
                json!({"swarm_id": SWARM,
                "from": {"session_id": ALICE, "epoch": 1}, "to": "bob", "thread_id": "t1",
                "summary": "s", "body": "b", "idempotency_key": key}),
            )
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                send("closed", "k1"),
                {"name": "abort", "caller": "operator", "method": "paseo.swarm.mode.abort",
                    "params": {"operation_id": "op-a", "reason": "human cancelled",
                        "use_results": {"transition_id": "b.transition_id"}}},
                send("open", "k2"),
                step("get", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "closed", "error_code": "conflict", "error_reason": "transition_in_progress"},
                    {"name": "abort", "result_fields": {"mode_revision": 1}},
                    {"name": "open", "result_has": ["delivery_id"]},
                    {"name": "get", "result_absent": ["last_transition"]}
                ],
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                "delivery_states": {DLV: {"state": "queued"}},
                "audit_counts": {"swarm.mode.abort": 1}
            }),
        );
    }

    /// A fault inside the to:native commit transaction leaves no trace (still
    /// `kernel`, nothing settled, no hand-back); the retry commits once.
    #[test]
    fn native_commit_faults_leave_no_trace() {
        for point in [
            "store.switch",
            "store.switch.after_cas",
            "store.switch.after_rows",
            "store.switch.commit",
        ] {
            let b = begin_params("op-b");
            let mut f = fixture();
            grant(&mut f, &b);
            let mut faulty = commit("c_fault", "op-c");
            faulty["fail_point"] = json!(point);
            run(
                json!({"fixture": f, "steps": [
                    attach(),
                    step("b", "operator", "paseo.swarm.mode.begin", b),
                    tick_past_deadline(),
                    faulty,
                    step("mid", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM})),
                    commit("c", "op-c")
                ]}),
                json!({
                    "step_expectations": [
                        {"name": "c_fault", "error_code": "internal"},
                        {"name": "mid", "result_absent": ["last_transition"]},
                        {"name": "c", "result_fields": {"mode_revision": 2}}
                    ],
                    "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                    "delivery_states": {DLV: {"state": "expired"}},
                    "audit_counts": {"swarm.mode.commit": 1, "delivery.switch_abandoned": 1}
                }),
            );
        }
    }

    /// A grant list whose canonical JSON is about 40 + 103 × `entries` bytes: 80
    /// entries are over the 8,192-byte cap, 77 just under it.
    fn grants(entries: usize) -> Value {
        let scope: Vec<String> = (0..entries).map(|i| format!("{i:0>100}")).collect();
        json!([{"capability": "files.read", "scope": scope}])
    }

    /// The 8 KiB lineage grants cap (Lead ruling #1438): `member.spawn` and
    /// `member.approve` above it are `invalid_params`; so is a begin toward `kernel`
    /// importing a member whose Role grants exceed it.
    #[test]
    fn lineage_grants_above_8_kib_are_refused() {
        let mut f = with_lineage(fixture());
        f["proposals"][0]["grants"] = grants(80);
        let approve = json!({"swarm_id": SWARM, "proposal_id": PROP,
            "proposal_digest": d("00"), "operation_id": "op-approve"});
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "member.approve", "swarm_id": SWARM, "operation_id": "op-approve",
            "request": {"method": "member.approve", "params": approve.clone()}}]);
        let spawn = |member: &str, entries: usize| {
            driver(
                &format!("spawn_{member}"),
                "member.spawn",
                json!({"swarm_id": SWARM,
                "parent": {"session_id": LEAD, "epoch": 1}, "member_id": member,
                "binding_kind": "paseo", "pool": "codex", "grants": grants(entries), "request_digest": d("aa"),
                "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": format!("rk-{member}"), "operation_id": format!("op-{member}")}),
            )
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                spawn("big", 80),
                spawn("fits", 77),
                step("approve", "operator", "member.approve", approve)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "spawn_big", "error_code": "invalid_params"},
                    // Control: just under the cap the spawn reaches authorization.
                    {"name": "spawn_fits", "error_code": "forbidden", "error_reason": "delegation_exceeds"},
                    {"name": "approve", "error_code": "invalid_params"}
                ],
                "lineage": {"big": {"absent": true}},
                "proposals_by_member": {"p1": ["pending"]}
            }),
        );
        // The import of a generated member whose Role grants exceed the cap; just
        // under it the begin succeeds (control).
        for (entries, refused) in [(80, true), (77, false)] {
            let mut f = fixture();
            for of_the_kernel in ["sessions", "messages", "deliveries"] {
                f[of_the_kernel] = json!([]);
            }
            f["authority"] = json!({SWARM: {"authority": "native", "native_mode": "shadow",
            "mode_revision": 0}});
            f["policy"]["roles"]
                .as_array_mut()
                .unwrap()
                .push(json!({"role_id": "wide",
            "grants": [{"capability": "files.read",
                "scope": grants(entries)[0]["scope"].clone()}]}));
            f["policy"]["members"]
                .as_array_mut()
                .unwrap()
                .push(json!({"member_id": "kid",
            "role_id": "wide", "pool": "codex", "parent_member_id": "lead"}));
            let mut resulting = f["policy"].clone();
            resulting["members"]
                .as_array_mut()
                .unwrap()
                .retain(|m| m.get("parent_member_id").is_none());
            let wire: swarm_kernel_proto::wire::PolicyWire =
                serde_json::from_value(resulting).unwrap();
            let none: [(&str, SettlementKind); 0] = [];
            let b = json!({"swarm_id": SWARM, "operation_id": "op-import", "to": "kernel",
            "expected_mode_revision": 0, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 0, "drain_timeout_ms": DRAIN_MS,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
            "manifest_digest": manifest_of(&none), "manifest_count": 0,
            "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
            "import": ["kid"], "parentless_generated": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0});
            grant(&mut f, &b);
            run(
                json!({"fixture": f, "steps": [step("b", "operator", "paseo.swarm.mode.begin", b)]}),
                json!({
                    "step_expectations": [if refused {
                        json!({"name": "b", "error_code": "invalid_params"})
                    } else {
                        json!({"name": "b", "result_fields": {"phase": "fencing_in"}})
                    }],
                    "authority": {SWARM: {"authority": "native", "mode_revision": 0}},
                    "audit_counts": {"swarm.mode.begin": u64::from(!refused)}
                }),
            );
        }
    }

    /// A lineage row above the cap (only in unreleased stores) refuses a begin
    /// toward `native` with `invalid_params`; nothing is frozen (Lead ruling #1438).
    #[test]
    fn begin_to_native_refuses_an_over_cap_lineage_row() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        f["lineage"][1]["grants"] = grants(80);
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                step("get", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "error_code": "invalid_params"},
                    {"name": "get", "result_absent": ["last_transition"]}
                ],
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                "proposals_by_member": {"p1": ["pending"]},
                "audit_counts": {"swarm.mode.begin": 0}
            }),
        );
    }

    /// The begin grants check covers exactly the rows a hand-back can carry (P3-10b3,
    /// Lead ruling #1550; SPEC §14.10): a terminated over-cap generation that no open
    /// intent names no longer refuses a begin toward `native`, including one that
    /// only a `done`, `failed` or `cancelled` intent names (P3-11a item 1); one that
    /// a `pending` intent names still refuses with `invalid_params` and freezes
    /// nothing. (A live over-cap row:
    /// `begin_to_native_refuses_an_over_cap_lineage_row`.)
    #[test]
    fn begin_grants_check_covers_only_handback_rows() {
        for reference in [
            None,
            Some("pending"),
            Some("done"),
            Some("failed"),
            Some("cancelled"),
        ] {
            let refused = reference == Some("pending");
            let b = begin_params("op-b");
            let mut f = with_lineage(fixture());
            f["lineage"]
                .as_array_mut()
                .unwrap()
                .push(json!({"member_id": "gone",
                "parent_member_id": "lead", "pool": "codex", "state": "terminated",
                "grants": grants(80)}));
            if let Some(state) = reference {
                f["intents"].as_array_mut().unwrap().push(json!({
                    "intent_id": rid("int_", 9), "kind": "cleanup", "member_id": "gone",
                    "generation": 1, "origin": "terminate", "replay_key": "rk-gone",
                    "state": state, "expires_at_ms": NOW + 900_000}));
            }
            grant(&mut f, &b);
            let begin = if refused {
                json!({"name": "b", "error_code": "invalid_params"})
            } else {
                json!({"name": "b", "result_fields": {"phase": "draining_out",
                    "manifest_count": 2}})
            };
            let audits = if refused { 0 } else { 1 };
            run(
                json!({"fixture": f, "steps": [
                    attach(),
                    step("b", "operator", "paseo.swarm.mode.begin", b)
                ]}),
                json!({
                    "step_expectations": [begin],
                    "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                    "audit_counts": {"swarm.mode.begin": audits}
                }),
            );
        }
    }

    /// At the minimum `max_frame` (16 KiB) lineage items near the grants cap page one
    /// at a time; the cursor walks them in order and the last page has none; a cursor
    /// from another part is `invalid_params`.
    #[test]
    fn handback_lineage_pages_within_the_minimum_frame() {
        let b = begin_params("op-b");
        let mut f = fixture();
        f["config"] = json!({"max_frame": 16_384});
        let member = |id: &str| {
            json!({"member_id": id, "parent_member_id": "lead", "pool": "codex",
                "depth": 1, "state": "admitted", "grants": grants(77)})
        };
        f["lineage"] = json!([member("k1"), member("k2"), member("k3")]);
        // P3-11b (Lead ruling #1693 D1): a second operator with the same scope.
        f["principals"]["operator2"] = json!({"kind": "operator",
            "id": "op_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]});
        grant(&mut f, &b);
        let page_as = |name: &str, caller: &str, part: &str, from: Option<&str>| {
            let mut s = get(name, caller, part);
            if let Some(from) = from {
                s["params"]["use_cursor_from"] = json!(from);
            }
            s
        };
        let page = |name: &str, part: &str, from: Option<&str>| {
            let mut s = get(name, "operator", part);
            if let Some(from) = from {
                s["params"]["use_cursor_from"] = json!(from);
            }
            s
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c"),
                page("p1", "lineage", None),
                page("p2", "lineage", Some("p1")),
                page("p3", "lineage", Some("p2")),
                page("wrong_part", "intents", Some("p1")),
                page_as("foreign_first", "operator2", "lineage", None),
                page_as("foreign_cursor", "operator2", "lineage", Some("p1"))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "c", "result_fields": {"mode_revision": 2}},
                    {"name": "p1", "result_has": ["lineage", "next_cursor"]},
                    {"name": "p2", "result_has": ["lineage", "next_cursor"]},
                    {"name": "p3", "result_has": ["lineage"], "result_absent": ["next_cursor"]},
                    {"name": "wrong_part", "error_code": "invalid_params"},
                    // The cursor belongs to `operator`: another principal with the
                    // same scope reads the first page but cannot continue p1's.
                    {"name": "foreign_first", "result_has": ["lineage", "next_cursor"]},
                    {"name": "foreign_cursor", "error_code": "invalid_params"}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}}
            }),
        );
    }

    /// A hand-back policy that no longer fits after `max_frame` was lowered by
    /// configuration answers `internal` (as `message.get`, SPEC §7.1); the header and
    /// the other parts stay readable.
    #[test]
    fn a_policy_above_a_lowered_frame_answers_internal() {
        let b = begin_params("op-b");
        let mut f = fixture();
        f["policy"]["roles"]
            .as_array_mut()
            .unwrap()
            .push(json!({"role_id": "wide",
            "grants": [{"capability": "files.read", "scope": grants(200)[0]["scope"].clone()}]}));
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c"),
                get("policy_before", "operator", "policy"),
                {"name": "lower", "restart": true, "max_frame": 16_384},
                get("policy", "operator", "policy"),
                get("header", "operator", "header"),
                get("deliveries", "operator", "deliveries")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "policy_before", "result_has": ["policy"]},
                    {"name": "policy", "error_code": "internal"},
                    {"name": "header", "result_has": ["header"]},
                    {"name": "deliveries", "result_has": ["deliveries"]}
                ]
            }),
        );
    }

    /// A stored `uncertain` delivery is frozen at begin and stays as it is at the
    /// commit: no settlement, no audit, the commit succeeds (SPEC §14.9; verifier
    /// BUG_REPORT #1463). A queued one beside it is still abandoned.
    #[test]
    fn an_uncertain_delivery_stays_uncertain_at_commit() {
        let b = begin_params("op-b");
        let mut f = fixture();
        f["deliveries"][0]["state"] = json!("uncertain");
        f["deliveries"][0]["outcome_unknown"] = json!(true);
        f["deliveries"][0]["lease_epoch"] = json!(1);
        f["deliveries"][0]["lease_open"] = json!(true);
        f["deliveries"][0]["driver_epoch"] = json!(1);
        f["messages"]
            .as_array_mut()
            .unwrap()
            .push(message(2, "bob", "alice"));
        f["deliveries"]
            .as_array_mut()
            .unwrap()
            .push(delivery(DLV2, 2));
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c"),
                commit("c_retry", "op-c"),
                get("deliveries", "operator", "deliveries")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 2}},
                    {"name": "c", "result_fields": {"mode_revision": 2, "settled": [
                        {"kind": "delivery", "state": "expired", "reason": "switch_abandoned", "count": 1}]}},
                    {"name": "c_retry", "same_result_as": "c"},
                    {"name": "deliveries", "result_has": ["deliveries"]}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "delivery_states": {DLV: {"state": "uncertain", "outcome_unknown": true},
                    DLV2: {"state": "expired"}},
                "audit_counts": {"swarm.mode.commit": 1, "delivery.switch_abandoned": 1}
            }),
        );
    }

    /// During the drain `session.bind` of an intent outside the frozen manifest (here
    /// the archive intent a termination issued after begin, bound for the live policy
    /// member `lead` so the member check passes) is `transition_in_progress`
    /// (SPEC §14.9; verifier REPORT #1465 coverage gap).
    #[test]
    fn session_bind_of_a_non_manifest_intent_is_refused_during_the_drain() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                driver("t", "member.terminate", json!({"swarm_id": SWARM, "scope": "one",
                    "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                    "operation_id": "op-t"})),
                driver("intents", "driver.intents", json!({"swarm_id": SWARM})),
                step("list", "operator", "intent.list",
                    json!({"swarm_id": SWARM, "member_id": "kid", "state": "pending"})),
                driver("bind", "session.bind", json!({"swarm_id": SWARM, "member_id": "lead",
                    "binding": {"kind": "paseo", "handle": "agent-lead"},
                    "operation_id": "op-bind",
                    "use_results": {"intent_id": "list.intents.0.intent_id"}}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "t", "result_has": ["terminated"]},
                    // The post-begin archive intent is never leased.
                    {"name": "intents", "result_fields": {"intents": []}},
                    {"name": "list", "result_has": ["intents"]},
                    {"name": "bind", "error_code": "conflict", "error_reason": "transition_in_progress"}
                ],
                "intents_of": {"kid": [{"kind": "archive", "state": "pending", "origin": "terminate",
                    "lease_epoch": 0}]}
            }),
        );
    }

    /// A stored `uncertain` intent is frozen at begin and stays as it is at the
    /// commit (no settlement; reported with `before` = `after`), beside a pending one
    /// that fails (Lead audit request #1474).
    #[test]
    fn an_uncertain_intent_stays_uncertain_at_commit() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        f["intents"][0]["state"] = json!("uncertain");
        f["intents"][0]["outcome_unknown"] = json!(true);
        f["intents"][0]["lease_epoch"] = json!(1);
        f["intents"].as_array_mut().unwrap().push(json!({
            "intent_id": "int_1123456789ABCDEFGHJKMNPQRS", "kind": "archive",
            "member_id": "kid", "generation": 1, "origin": "terminate",
            "replay_key": "rk-arch-kid", "state": "pending",
            "expected_session": {"session_id": KID, "epoch": 1},
            "expires_at_ms": NOW + 900_000}));
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c"),
                commit("c_retry", "op-c")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 3}},
                    {"name": "c", "result_fields": {"mode_revision": 2, "settled": [
                        {"kind": "delivery", "state": "expired", "reason": "switch_abandoned", "count": 1},
                        {"kind": "intent", "state": "failed", "reason": "switch_abandoned", "count": 1}]}},
                    {"name": "c_retry", "same_result_as": "c"}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "intents_of": {
                    "grandkid": [{"kind": "create", "state": "uncertain", "outcome_unknown": true}],
                    "kid": [{"kind": "archive", "state": "failed", "reason": "switch_abandoned"}]
                }
            }),
        );
    }

    // ------------------------------------------------ hand-back bounds (P3-10b2)

    fn iid(i: usize) -> String {
        swarm_kernel_core::ids::IntentId::from_u128((0x6000_0000_u128).saturating_add(i as u128))
            .to_string()
    }

    fn sid(i: usize) -> String {
        swarm_kernel_core::ids::SessionId::from_u128((0x5000_0000_u128).saturating_add(i as u128))
            .to_string()
    }

    /// An open cap-exempt `cleanup` of generation `generation` of `member`, left
    /// `uncertain` by a lost Driver.
    fn exempt(i: usize, member: &str, generation: usize) -> Value {
        json!({"intent_id": iid(i), "kind": "cleanup", "member_id": member,
            "generation": generation, "origin": "terminate", "replay_key": format!("rk-ex-{i}"),
            "state": "uncertain", "lease_epoch": 1, "outcome_unknown": true, "exempt": true})
    }

    fn stop_all_grant(f: &mut Value) -> Value {
        let stop = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"});
        f["grants"]
            .as_array_mut()
            .unwrap()
            .push(json!({"operator": "operator",
            "kind": "operation", "method": "member.terminate", "swarm_id": SWARM,
            "operation_id": "op-stop",
            "request": {"method": "member.terminate", "params": stop.clone()}}));
        stop
    }

    /// A store seeded at the hand-back `intents` cap (the derivation next to
    /// `MAX_HANDBACK_INTENTS`): 256 live lineage members with sessions, each with four
    /// resets/rebinds that may have run (1,024 counted; one `dispatching`, two
    /// `uncertain`, one `pending` with `outcome_unknown`), and 511 open exempt
    /// intents, so T + L = 1,791 at begin. `stop_all` during the drain converts each of
    /// the 1,024 into a `cleanup` and archives every session: 1,535 frozen +
    /// 1,024 + 256 = 2,815 entries. `beyond` turns one exempt intent into a
    /// dispatching exempt `rebind` of a live member, which the termination converts
    /// too: 2,816.
    fn seeded_at_the_intents_cap(beyond: bool) -> (Value, Value) {
        let b = begin_params("op-b");
        let mut f = fixture();
        let mut lineage = Vec::new();
        let mut intents = Vec::new();
        for i in 0..256 {
            let member = format!("g{i:03}");
            lineage.push(json!({"member_id": member, "parent_member_id": "lead",
                "pool": "codex", "depth": 1, "state": "active", "activated_epoch": 1}));
            f["sessions"]
                .as_array_mut()
                .unwrap()
                .push(json!({"session_id": sid(i),
                "member_id": member, "driver_id": DRV, "epoch": 1}));
            let four = [
                ("reset", "dispatching"),
                ("rebind", "uncertain"),
                ("reset", "uncertain"),
                ("rebind", "pending"),
            ];
            for (j, (kind, state)) in four.iter().enumerate() {
                let n = i.saturating_mul(4).saturating_add(j);
                intents.push(
                    json!({"intent_id": iid(n), "kind": kind, "member_id": member,
                    "generation": 1, "origin": "reset", "replay_key": format!("rk-d-{n}"),
                    "state": state, "outcome_unknown": j > 0, "lease_epoch": 1, "driver_epoch": 1,
                    "expected_session": {"session_id": sid(i), "epoch": 1},
                    "launch_digest": d("bb"), "prompt_digest": d("cc")}),
                );
            }
        }
        let exempt_count: usize = if beyond { 510 } else { 511 };
        for k in 0..exempt_count {
            intents.push(exempt(k.saturating_add(3_000), "gone", k.saturating_add(1)));
        }
        if beyond {
            intents.push(
                json!({"intent_id": iid(5_000), "kind": "rebind", "member_id": "g000",
                "generation": 1, "origin": "placement", "replay_key": "rk-rebind-g000",
                "state": "dispatching", "lease_epoch": 1, "driver_epoch": 1,
                "expected_session": {"session_id": sid(0), "epoch": 1}, "exempt": true}),
            );
        }
        f["lineage"] = json!(lineage);
        f["intents"] = json!(intents);
        grant(&mut f, &b);
        (f, b)
    }

    /// At the cap the commit writes a record with exactly 2,815 intents.
    #[test]
    fn handback_intents_reach_their_cap() {
        let (mut f, b) = seeded_at_the_intents_cap(false);
        let stop = stop_all_grant(&mut f);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                step("stop", "operator", "member.terminate", stop),
                tick_past_deadline(),
                commit("c", "op-c")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 1_536}},
                    {"name": "stop", "result_has": ["terminated"]},
                    // Pending at the commit: 1,024 cleanups and 256 archives.
                    {"name": "c", "result_fields": {"mode_revision": 2, "settled": [
                        {"kind": "delivery", "state": "expired", "reason": "switch_abandoned", "count": 1},
                        {"kind": "intent", "state": "failed", "reason": "switch_abandoned", "count": 1_280}]}}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "handback_counts": {"c": {"intents": 2_815, "lineage": 256, "deliveries": 1}}
            }),
        );
    }

    /// One entry beyond the cap: the commit refuses with `invalid_params` and writes
    /// nothing; the transition stays open.
    #[test]
    fn handback_intents_beyond_their_cap_are_refused() {
        let (mut f, b) = seeded_at_the_intents_cap(true);
        let stop = stop_all_grant(&mut f);
        // In two calls, because one answer names at most 1,280 intents.
        let first = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "g000",
            "operation_id": "op-remove"});
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                step("first", "operator", "member.terminate", first),
                step("stop", "operator", "member.terminate", stop),
                tick_past_deadline(),
                commit("c", "op-c"),
                {"name": "abort", "caller": "operator", "method": "paseo.swarm.mode.abort",
                    "params": {"operation_id": "op-a", "reason": "over the cap",
                        "use_results": {"transition_id": "b.transition_id"}}}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 1_536}},
                    {"name": "c", "error_code": "invalid_params"},
                    // The transition stayed open.
                    {"name": "abort", "result_fields": {"mode_revision": 1}}
                ],
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                "audit_counts": {"swarm.mode.commit": 0}
            }),
        );
    }

    /// The most entries with one intent that may have run per member, built through real
    /// operations (the cap itself needs four per member, see `seeded_at_the_intents_cap`):
    /// 511 open exempt and 768 counted `uncertain` intents are seeded; 256 members
    /// are spawned, leased, bound, reset (operator) and their resets leased, so every
    /// member holds its one dispatching intent; begin freezes T + L = 1,791;
    /// `stop_all` during the drain converts the 256 resets and archives the 256
    /// sessions: exactly 2,047 entries.
    #[test]
    fn one_dispatching_intent_per_member_hands_back_2047_intents() {
        let mut f = fixture();
        f["policy"]["spawn_policy"]["max_generated_members"] = json!(256);
        let mut intents: Vec<Value> = (0..511)
            .map(|k: usize| exempt(k.saturating_add(3_000), "gone", k.saturating_add(1)))
            .collect();
        for j in 0_usize..768 {
            intents.push(
                json!({"intent_id": iid(j.saturating_add(1_000)), "kind": "archive",
                "member_id": "alice", "origin": "apply", "replay_key": format!("rk-a-{j}"),
                "state": "uncertain", "lease_epoch": 1, "outcome_unknown": true,
                "expected_session": {"session_id": ALICE, "epoch": 1}}),
            );
        }
        f["intents"] = json!(intents);
        let mut steps = vec![attach()];
        let mut expect = Vec::new();
        for i in 0..256 {
            let m = format!("g{i:03}");
            steps.push(driver(
                &format!("s{i}"),
                "member.spawn",
                json!({"swarm_id": SWARM,
                "parent": {"session_id": LEAD, "epoch": 1}, "member_id": m,
                "binding_kind": "paseo", "pool": "codex", "grants": [{"capability": "team.message", "scope": "*"}],
                "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": format!("rk-{m}"), "operation_id": format!("op-s{i}")}),
            ));
            expect.push(json!({"name": format!("s{i}"), "result_fields": {"outcome": "admitted"}}));
        }
        for l in 0..4 {
            steps.push(driver(
                &format!("lc{l}"),
                "driver.intents",
                json!({"swarm_id": SWARM, "max": 64}),
            ));
        }
        for i in 0..256 {
            let m = format!("g{i:03}");
            steps.push(driver(
                &format!("bind{i}"),
                "session.bind",
                json!({"swarm_id": SWARM,
                "member_id": m, "binding": {"kind": "paseo", "handle": format!("agent-{m}")},
                "operation_id": format!("op-bind{i}"),
                "use_results": {"intent_id": format!("s{i}.intent_id")}}),
            ));
            steps.push(step(
                &format!("reset{i}"),
                "operator",
                "member.reset",
                json!({
                "swarm_id": SWARM, "member_id": m, "replay_key": format!("rk-reset-{m}"),
                "operation_id": format!("op-reset{i}"),
                "use_results": {"expected_session": format!("bind{i}.session")}}),
            ));
            expect.push(json!({"name": format!("reset{i}"), "result_has": ["intent_id"]}));
        }
        for l in 0..4 {
            steps.push(driver(
                &format!("lr{l}"),
                "driver.intents",
                json!({"swarm_id": SWARM, "max": 64}),
            ));
        }
        // 256 spawns and 256 binds each raise the lineage revision.
        let b = begin_params("op-b");
        grant(&mut f, &b);
        let stop = stop_all_grant(&mut f);
        steps.extend([
            step("b", "operator", "paseo.swarm.mode.begin", b),
            step("stop", "operator", "member.terminate", stop),
            tick_past_deadline(),
            commit("c", "op-c"),
        ]);
        expect.extend([
            json!({"name": "b", "result_fields": {"manifest_count": 1_536}}),
            json!({"name": "stop", "result_has": ["terminated"]}),
            json!({"name": "c", "result_fields": {"mode_revision": 2, "settled": [
                {"kind": "delivery", "state": "expired", "reason": "switch_abandoned", "count": 1},
                {"kind": "intent", "state": "failed", "reason": "switch_abandoned", "count": 512}]}}),
        ]);
        run(
            json!({"fixture": f, "steps": steps}),
            json!({
                "step_expectations": expect,
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "handback_counts": {"c": {"intents": 2_047, "lineage": 256, "deliveries": 1}}
            }),
        );
    }

    /// The `lineage` bound: 256 live members plus 1,535 open intents (1,024 counted,
    /// 511 exempt), each referencing its own terminated generation, give exactly
    /// 1,791 lineage entries. One more open intent puts T + L at 1,792, and begin
    /// refuses with `invalid_params` and freezes nothing.
    #[test]
    fn handback_lineage_reaches_its_bound_and_begin_refuses_beyond() {
        let fixture_with = |open: usize| {
            let b = begin_params("op-b");
            let mut f = fixture();
            let mut lineage = Vec::new();
            let mut intents = Vec::new();
            for i in 0..256 {
                lineage.push(
                    json!({"member_id": format!("l{i:03}"), "parent_member_id": "lead",
                    "pool": "codex", "depth": 1, "state": "active", "activated_epoch": 1}),
                );
            }
            for g in 1..=open {
                lineage.push(json!({"member_id": "old", "generation": g,
                    "parent_member_id": "lead", "pool": "codex", "depth": 1,
                    "state": "terminated", "terminated_reason": "terminated"}));
                intents.push(if g <= 1_024 {
                    json!({"intent_id": iid(g), "kind": "cleanup", "member_id": "old",
                        "generation": g, "origin": "terminate",
                        "replay_key": format!("rk-c-{g}")})
                } else {
                    exempt(g, "old", g)
                });
            }
            f["lineage"] = json!(lineage);
            f["intents"] = json!(intents);
            grant(&mut f, &b);
            (f, b)
        };
        let (f, b) = fixture_with(1_535);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 1_536}},
                    {"name": "c", "result_fields": {"mode_revision": 2}}
                ],
                "handback_counts": {"c": {"intents": 1_535, "lineage": 1_791, "deliveries": 1}}
            }),
        );
        let (f, b) = fixture_with(1_536);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                step("get", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "error_code": "invalid_params"},
                    {"name": "get", "result_absent": ["last_transition"]}
                ],
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                "audit_counts": {"swarm.mode.begin": 0}
            }),
        );
    }

    /// The manifest bound: 4,096 open deliveries and 1,791 open intents (no live
    /// lineage) freeze 5,887 items; one more delivery is refused with
    /// `invalid_params` and freezes nothing.
    #[test]
    fn the_native_manifest_reaches_its_bound_and_begin_refuses_beyond() {
        let fixture_with = |deliveries: u64| {
            let b = begin_params("op-b");
            let mut f = fixture();
            let mut messages = Vec::new();
            let mut list = Vec::new();
            for seq in 1..=deliveries {
                messages.push(message(seq, "alice", "bob"));
                list.push(delivery(
                    &swarm_kernel_core::ids::DeliveryId::from_u128(
                        (0x4000_0000_u128).saturating_add(u128::from(seq)),
                    )
                    .to_string(),
                    seq,
                ));
            }
            f["messages"] = json!(messages);
            f["deliveries"] = json!(list);
            f["intents"] = json!(
                (0..1_791)
                    .map(|i| exempt(i, "gone", i.saturating_add(1)))
                    .collect::<Vec<_>>()
            );
            grant(&mut f, &b);
            (f, b)
        };
        let (f, b) = fixture_with(4_096);
        run(
            json!({"fixture": f, "steps": [attach(), step("b", "operator", "paseo.swarm.mode.begin", b)]}),
            json!({"step_expectations": [{"name": "b", "result_fields": {"manifest_count": 5_887}}]}),
        );
        let (f, b) = fixture_with(4_097);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                step("get", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "error_code": "invalid_params"},
                    {"name": "get", "result_absent": ["last_transition"]}
                ],
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}}
            }),
        );
    }

    /// The schema's `maxItems` for the hand-back parts equal the kernel's caps, so
    /// the two cannot drift (verifier plan `handback-bound-schema`).
    #[test]
    fn handback_schema_caps_match_the_constants() {
        use swarm_kernel_proto::ext_paseo::handback::{
            MAX_HANDBACK_DELIVERIES, MAX_HANDBACK_INTENTS, MAX_HANDBACK_LINEAGE,
        };
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/schema/ext-paseo.json"
        );
        let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut found = std::collections::BTreeMap::new();
        fn walk(v: &Value, found: &mut std::collections::BTreeMap<String, u64>) {
            match v {
                Value::Object(map) => {
                    if let Some(props) = map.get("properties").and_then(Value::as_object) {
                        for part in ["lineage", "intents", "deliveries"] {
                            if let (Some(p), Some(_)) =
                                (props.get(part), props.get("handback_digest"))
                            {
                                let max = p["maxItems"].as_u64().unwrap();
                                assert!(found.insert(part.to_owned(), max).is_none(), "{part}");
                            }
                        }
                    }
                    map.values().for_each(|v| walk(v, found));
                }
                Value::Array(list) => list.iter().for_each(|v| walk(v, found)),
                _ => {}
            }
        }
        walk(&schema, &mut found);
        assert_eq!(
            found.get("lineage").copied(),
            Some(MAX_HANDBACK_LINEAGE as u64)
        );
        assert_eq!(
            found.get("intents").copied(),
            Some(MAX_HANDBACK_INTENTS as u64)
        );
        assert_eq!(
            found.get("deliveries").copied(),
            Some(MAX_HANDBACK_DELIVERIES as u64)
        );
    }

    /// A valid random ID `prefix` + 26 Crockford base32 characters for `n`, starting
    /// with `7` so it never equals a fixed test ID.
    fn rid(prefix: &str, n: u32) -> String {
        const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let mut body = String::new();
        let mut v = n;
        for _ in 0..6 {
            let digit = usize::try_from(v.checked_rem(32).unwrap_or(0)).unwrap();
            body.insert(0, char::from(*ALPHABET.get(digit).unwrap()));
            v = v.checked_div(32).unwrap_or(0);
        }
        format!("{prefix}7{}{body}", "0".repeat(19))
    }

    /// Bounded reads (P3-10b3, Lead tasks #1543 and #1546). The store retains
    /// 50,000 terminated generations (49,000 members and 1,000 generations of
    /// `ghost`), 1,000 old sessions of terminated members, 300 decided proposals
    /// and 300 done intents. Each step reads a bounded number of lineage, proposal,
    /// intent and session rows (a row counter, not timing): a spawn (also a
    /// refused one of a used ID), both history
    /// pages, `driver.intents`, delivery scheduling (`driver.lease`), the begin
    /// toward `native` and its commit. The hand-back carries the live rows only.
    #[test]
    fn reads_stay_bounded_with_retained_history() {
        reads_stay_bounded(false);
    }

    /// The same where the 1,000 sessions are still open. The kernel ends a session with its
    /// member, so only an old ledger looks like this. The commit reads each one that it ends
    /// (SPEC §14.9), once.
    #[test]
    fn a_commit_reads_the_sessions_it_ends_once() {
        reads_stay_bounded(true);
    }

    fn reads_stay_bounded(open: bool) {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        grant(&mut f, &b);
        let lineage = f["lineage"].as_array_mut().unwrap();
        for i in 0..49_000u32 {
            lineage.push(
                json!({"member_id": format!("x{i}"), "parent_member_id": "lead",
                "pool": "codex", "state": "terminated"}),
            );
        }
        for g in 1..=1_000u32 {
            lineage.push(json!({"member_id": "ghost", "generation": g,
                "parent_member_id": "lead", "pool": "codex", "state": "terminated"}));
        }
        let sessions = f["sessions"].as_array_mut().unwrap();
        for i in 0..1_000u32 {
            sessions.push(
                json!({"session_id": rid("sess_", i), "member_id": format!("x{i}"),
                "driver_id": DRV, "epoch": 1,
                "end_reason": if open { Value::Null } else { json!("terminated") }}),
            );
        }
        let proposals = f["proposals"].as_array_mut().unwrap();
        for i in 0..300u32 {
            proposals.push(
                json!({"proposal_id": rid("prop_", i), "parent_member_id": "kid",
                "member_id": format!("p{i}"), "binding_kind": "paseo", "pool": "claude", "grants": [], "depth": 2,
                "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": format!("rk-old-p{i}"), "reasons": ["pool"],
                "state": "rejected", "created_at_ms": NOW - 1_000}),
            );
        }
        let spawn = |name: &str, member: &str| {
            let p = json!({"swarm_id": SWARM,
                "parent": {"session_id": LEAD, "epoch": 1}, "member_id": member,
                "binding_kind": "paseo", "pool": "codex", "grants": [], "request_digest": d("aa"),
                "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": format!("rk-{member}"), "operation_id": format!("op-{name}")});
            driver(name, "member.spawn", p)
        };
        let intents = f["intents"].as_array_mut().unwrap();
        for i in 0..300u32 {
            intents.push(json!({"intent_id": rid("int_", i), "kind": "create",
                "member_id": format!("x{i}"), "generation": 1, "origin": "spawn",
                "replay_key": format!("rk-old-x{i}"), "state": "done",
                "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "expires_at_ms": NOW + 900_000}));
        }
        run(
            json!({"fixture": f, "steps": [
                attach(),
                // While they are open, two retired members' sessions still occupy codex (2 of
                // 4 slots). An ended one occupies nothing, whatever is reported.
                driver("occ", "driver.occupancy", json!({"sessions": [
                    {"session": {"session_id": rid("sess_", 0), "epoch": 1}, "state": "running"},
                    {"session": {"session_id": rid("sess_", 1), "epoch": 1}, "state": "running"}]})),
                spawn("used", "ghost"),
                spawn("spawn", "fresh"),
                step("intent_page", "operator", "intent.list",
                    json!({"swarm_id": SWARM, "limit": 5})),
                step("proposal_page", "operator", "member.proposals",
                    json!({"swarm_id": SWARM, "limit": 5})),
                driver("intents", "driver.intents", json!({"swarm_id": SWARM})),
                driver("lease", "driver.lease", json!({})),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "occ", "rows_read_at_most": 8},
                    {"name": "used", "rows_read_at_most": 32,
                        "error_code": "conflict", "error_reason": "member_exists"},
                    {"name": "spawn", "rows_read_at_most": 32,
                        "result_fields": {"lineage_revision": 2},
                        "result_has": ["member", "intent_id"]},
                    {"name": "intent_page", "rows_read_at_most": 8,
                        "result_has": ["intents", "next_cursor"]},
                    {"name": "proposal_page", "rows_read_at_most": 8,
                        "result_has": ["proposals", "next_cursor"]},
                    {"name": "intents", "rows_read_at_most": 32, "result_has": ["intents"]},
                    {"name": "lease", "rows_read_at_most": 32, "leases": [DLV]},
                    {"name": "b", "rows_read_at_most": 32,
                        "result_fields": {"phase": "draining_out", "manifest_count": 3}},
                    {"name": "c", "rows_read_at_most": if open { 1_040 } else { 32 },
                        "result_fields": {"mode_revision": 2}}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "lineage": {"ghost": {"state": "terminated", "generation": 1_000},
                    "fresh": {"state": "admitted", "generation": 1},
                    "kid": {"state": "active", "generation": 1},
                    "x48999": {"state": "terminated", "generation": 1}},
                "handback_counts": {"c": {"lineage": 3, "intents": 2, "deliveries": 1}}
            }),
        );
    }

    /// Occupancy parity (P3-10b3, ruling #1546): a terminated member's current
    /// session that its driver reports running still counts against its provider.
    /// Four such codex sessions fill codex's four slots, so the queued delivery to
    /// `bob` (codex, idle) is not leased; with three it is.
    #[test]
    fn retired_sessions_still_occupy_their_provider() {
        for (busy, leases) in [(4u32, json!([])), (3u32, json!([DLV]))] {
            let mut f = with_lineage(fixture());
            let mut occupancy = Vec::new();
            for i in 0..4u32 {
                f["lineage"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"member_id": format!("old{i}"),
                    "parent_member_id": "lead", "pool": "codex", "state": "terminated"}));
                f["sessions"].as_array_mut().unwrap().push(json!({
                    "session_id": rid("sess_", i), "member_id": format!("old{i}"),
                    "driver_id": DRV, "epoch": 1}));
                if i < busy {
                    occupancy.push(
                        json!({"session": {"session_id": rid("sess_", i), "epoch": 1},
                        "state": "running"}),
                    );
                }
            }
            run(
                json!({"fixture": f, "steps": [
                    attach(),
                    driver("occ", "driver.occupancy", json!({"sessions": occupancy})),
                    driver("lease", "driver.lease", json!({}))
                ]}),
                json!({"step_expectations": [{"name": "lease", "leases": leases}]}),
            );
        }
    }

    // ------------------------------------------------ hand-back paging (P3-23)

    /// The parts read in pages, as `paseo.swarm.handback.get` names them.
    const PAGED: [(&str, HandbackPart); 3] = [
        ("lineage", HandbackPart::Lineage),
        ("intents", HandbackPart::Intents),
        ("deliveries", HandbackPart::Deliveries),
    ];
    /// The bytes of a result the kernel leaves free for the response envelope.
    const ENVELOPE: usize = 512;
    /// At least the bytes of a page around its items: `handback_digest`, the part's
    /// key and `next_cursor`.
    const WRAPPER: usize = 150;

    /// Sends one request as `label` on connection `connection` in a 0.3 session and
    /// returns the response payload as written.
    fn request<S: FixtureStore>(
        h: &mut Harness<S>,
        label: &str,
        connection: u64,
        name: &str,
        params: &Value,
    ) -> Vec<u8> {
        let caller = h.caller(label).unwrap().on(ConnectionId(connection));
        let payload = json!({"id": 1, "method": name, "params": params}).to_string();
        let mut conn = Connection::authenticated(caller.clone());
        match conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens) {
            Step::Execute { id, method, params } => {
                let digest = conn.request_digest(id);
                let reply = h.service.handle_request(&caller, method, params, digest);
                conn.complete(id, &reply).unwrap()
            }
            _ => panic!("{name} was not executed"),
        }
    }

    /// [`request`] for a call that must succeed: its result.
    fn result_of<S: FixtureStore>(
        h: &mut Harness<S>,
        label: &str,
        connection: u64,
        name: &str,
        params: &Value,
    ) -> Value {
        let raw = request(h, label, connection, name, params);
        let reply: Value = serde_json::from_slice(&raw).unwrap();
        assert!(reply.get("result").is_some(), "{name}: {reply}");
        reply["result"].clone()
    }

    /// Commits a downgrade of `f` (lineage revision 1) and returns the harness, the
    /// `paseo.swarm.handback.get` params without `part`, and `handback_digest`.
    fn committed<S: FixtureStore>(mut f: Value) -> (Harness<S>, Value, String) {
        let b = begin_params("op-b");
        grant(&mut f, &b);
        let mut h = authority_harness::<S>(&f).unwrap();
        let attach = attach();
        result_of(&mut h, "driver_a", 1, "driver.attach", &attach["params"]);
        let begun = result_of(&mut h, "operator", 2, "paseo.swarm.mode.begin", &b);
        h.clock.advance(DRAIN_MS + 1);
        h.tick().unwrap();
        let commit = json!({"operation_id": "op-c", "transition_id": begun["transition_id"]});
        let done = result_of(&mut h, "operator", 3, "paseo.swarm.mode.commit", &commit);
        (
            h,
            json!({"swarm_id": SWARM, "handback_id": done["handback_id"]}),
            done["handback_digest"].as_str().unwrap().to_owned(),
        )
    }

    /// The stored canonical items of every paged part.
    fn stored_items<S: FixtureStore>(h: &Harness<S>, record: &Value) -> Vec<Vec<Vec<u8>>> {
        let id = record["handback_id"].as_str().unwrap().parse().unwrap();
        PAGED
            .iter()
            .map(|(_, part)| {
                SwitchStore::handback_items(h.service.store(), &id, *part, 0, 10_000).unwrap()
            })
            .collect()
    }

    /// The number of items on the first page as it was filled before P3-23 (the fields
    /// around the items not counted), or `None` when their bytes did not fit in what
    /// was left, so the page was refused.
    fn old_page_end(stored: &[Vec<u8>], max_frame: usize) -> Option<usize> {
        let (mut used, mut items) = (ENVELOPE, 0usize);
        for item in stored {
            let after = used.saturating_add(item.len()).saturating_add(1);
            if after > max_frame {
                break;
            }
            used = after;
            items = items.saturating_add(1);
        }
        (max_frame.saturating_sub(used) >= WRAPPER).then_some(items)
    }

    /// A cursor for `part` after its first `position` items: the tag of one issued now
    /// and the 8-byte position, the layout of every version.
    fn cursor_at<S: FixtureStore>(
        h: &mut Harness<S>,
        record: &Value,
        part: &str,
        position: usize,
    ) -> Value {
        let mut params = record.clone();
        params["part"] = json!(part);
        let page = result_of(h, "operator", 4, "paseo.swarm.handback.get", &params);
        let issued = b64::decode(page["next_cursor"].as_str().unwrap()).unwrap();
        assert_eq!(issued.len(), 16);
        let mut bytes = issued[..8].to_vec();
        bytes.extend_from_slice(&u64::try_from(position).unwrap().to_be_bytes());
        json!(b64::encode(&bytes))
    }

    /// Reads `part` page by page at the configured `max_frame`, from the start or from
    /// a (position, cursor), and returns the number of pages, or the error code of the
    /// page that was refused. Every page fits, is not cut short of an item that would
    /// still have fit, and the joined pages are `stored` from that position.
    fn walk<S: FixtureStore>(
        h: &mut Harness<S>,
        record: &Value,
        part: &str,
        stored: &[Vec<u8>],
        from: Option<(usize, Value)>,
    ) -> Result<usize, String> {
        let max_frame = h.service.config().max_frame;
        let mut params = record.clone();
        params["part"] = json!(part);
        let mut served: Vec<Vec<u8>> = Vec::new();
        if let Some((position, cursor)) = from {
            served.extend_from_slice(&stored[..position]);
            params["cursor"] = cursor;
        }
        let mut pages = 0usize;
        loop {
            let raw = request(h, "operator", 4, "paseo.swarm.handback.get", &params);
            assert!(
                raw.len() <= max_frame,
                "{part} at {max_frame}: {}",
                raw.len()
            );
            let reply: Value = serde_json::from_slice(&raw).unwrap();
            let Some(result) = reply.get("result") else {
                return Err(reply["error"]["code"].to_string());
            };
            pages = pages.saturating_add(1);
            let items = result[part].as_array().unwrap();
            assert!(!items.is_empty(), "{part} at {max_frame}: an empty page");
            served.extend(items.iter().map(|i| canonical::to_vec(i).unwrap()));
            let Some(cursor) = result.get("next_cursor") else {
                break;
            };
            let size = serde_json::to_vec(result).unwrap().len();
            let next = stored[served.len()].len();
            // Each item is counted with one separator, one more than the page needs.
            assert!(
                [size, ENVELOPE, next, 2].iter().sum::<usize>() > max_frame,
                "{part} at {max_frame}: {next} more bytes would have fit after {size}"
            );
            params["cursor"] = cursor.clone();
        }
        assert!(served == stored, "{part} at {max_frame}: other items");
        Ok(pages)
    }

    /// `handback_digest` recomputed from the header and policy as served and the items
    /// of the paged parts ([`walk`] shows that the pages carry exactly these).
    fn digest_of<S: FixtureStore>(
        h: &mut Harness<S>,
        record: &Value,
        items: &[Vec<Vec<u8>>],
    ) -> String {
        let mut single = |part: &str| {
            let mut params = record.clone();
            params["part"] = json!(part);
            let mut v =
                result_of(h, "operator", 4, "paseo.swarm.handback.get", &params)[part].clone();
            v.as_object_mut().unwrap().remove("handback_digest");
            canonical::to_vec(&v).unwrap()
        };
        let (header, policy) = (single("header"), single("policy"));
        let [lineage, intents, deliveries] = items else {
            panic!("three paged parts");
        };
        swarm_kernel_proto::ext_paseo::handback::handback_digest(
            &header,
            &policy,
            lineage.iter().map(Vec::as_slice),
            intents.iter().map(Vec::as_slice),
            deliveries.iter().map(Vec::as_slice),
        )
        .as_str()
        .to_owned()
    }

    /// Every page of every paged part is served at every `max_frame` from the minimum
    /// upwards, across the width of one item and the fields around the items: a page
    /// filled to within those fields of the frame was refused with `internal`
    /// (BUG_REPORT #2370). The frames are a restart apart, as a changed configuration is.
    /// Near-cap lineage items follow the small ones, so later pages mix both. A cursor
    /// the earlier code issued for a page it could serve continues without a gap.
    fn sweep_frames<S: FixtureStore>() {
        const ITEMS: u64 = 120;
        let mut f = fixture();
        let mut lineage = Vec::new();
        let mut intents = Vec::new();
        let mut messages = Vec::new();
        let mut deliveries = Vec::new();
        for seq in 1..=ITEMS {
            let i = usize::try_from(seq).unwrap();
            // Item widths vary, so pages end at different offsets.
            let pad = "x".repeat(i % 7);
            lineage.push(
                json!({"member_id": format!("k{i}{pad}"), "parent_member_id": "lead",
                "pool": "codex", "depth": 1, "state": "admitted"}),
            );
            let mut intent = exempt(i, "gone", i);
            intent["replay_key"] = json!(format!("rk-ex-{i}{pad}"));
            intents.push(intent);
            messages.push(message(seq, "alice", "bob"));
            let id = DeliveryId::from_u128(0x4000_0000_u128 + u128::from(seq));
            deliveries.push(delivery(&id.to_string(), seq));
        }
        for i in 0..3 {
            lineage.push(
                json!({"member_id": format!("z{i}"), "parent_member_id": "lead",
                "pool": "codex", "depth": 1, "state": "admitted", "grants": grants(77)}),
            );
        }
        f["lineage"] = json!(lineage);
        f["intents"] = json!(intents);
        f["messages"] = json!(messages);
        f["deliveries"] = json!(deliveries);
        let (mut h, record, digest) = committed::<S>(f);
        let stored = stored_items(&h, &record);
        assert_eq!(digest_of(&mut h, &record, &stored), digest);

        // The widest of the small items, which end every first page.
        let widths = stored.iter().flatten().map(Vec::len);
        let longest = widths.filter(|n| *n < 1_000).max().unwrap();
        let last = [16_384, longest, 1, WRAPPER].iter().sum::<usize>();
        println!("max_frame 16384 to {last}; widest small item {longest} bytes");
        let mut refused: BTreeMap<&str, Vec<(usize, String)>> = BTreeMap::new();
        let mut continued: BTreeMap<&str, usize> = BTreeMap::new();
        for max_frame in 16_384..=last {
            h = h.restart_with(|c| c.max_frame = max_frame).unwrap();
            for (&(part, _), items) in PAGED.iter().zip(&stored) {
                match walk(&mut h, &record, part, items, None) {
                    Ok(pages) => assert!(pages > 1, "{part} at {max_frame}: one page"),
                    Err(code) => refused.entry(part).or_default().push((max_frame, code)),
                }
                if !continued.contains_key(&part)
                    && let Some(end) = old_page_end(items, max_frame)
                {
                    let cursor = cursor_at(&mut h, &record, part, end);
                    match walk(&mut h, &record, part, items, Some((end, cursor))) {
                        Ok(_) => drop(continued.insert(part, max_frame)),
                        Err(code) => refused.entry(part).or_default().push((max_frame, code)),
                    }
                }
            }
        }
        let refused: Vec<_> = refused
            .iter()
            .map(|(part, at)| (part, at.len(), at.first()))
            .collect();
        assert!(
            refused.is_empty(),
            "refused (part, reads, first): {refused:?}"
        );
        assert_eq!(continued.len(), PAGED.len(), "{continued:?}");
    }

    #[test]
    fn handback_pages_fit_at_every_frame_size_memory() {
        sweep_frames::<MemoryStore>();
    }

    #[test]
    fn handback_pages_fit_at_every_frame_size_sqlite() {
        sweep_frames::<SqliteStore>();
    }

    /// The same at the default `max_frame` (1 MiB): a lineage part longer than one
    /// page, with items sized so that a first page filled without counting the fields
    /// around the items leaves less room than they need.
    fn default_frame<S: FixtureStore>() {
        const FRAME: usize = 1_048_576;
        let mut wide = grants(76);
        wide[0]["scope"][0] = json!("0".repeat(162));
        let mut f = fixture();
        f["lineage"] = json!(
            (0..150)
                .map(
                    |i| json!({"member_id": format!("k{i:03}"), "parent_member_id": "lead",
                    "pool": "codex", "depth": 1, "state": "admitted", "grants": wide})
                )
                .collect::<Vec<_>>()
        );
        let (mut h, record, digest) = committed::<S>(f);
        assert_eq!(h.service.config().max_frame, FRAME);
        let stored = stored_items(&h, &record);
        assert_eq!(digest_of(&mut h, &record, &stored), digest);

        assert_eq!(old_page_end(&stored[0], FRAME), None);
        assert_eq!(walk(&mut h, &record, "lineage", &stored[0], None), Ok(2));
    }

    #[test]
    fn handback_pages_fit_at_the_default_frame_size_memory() {
        default_frame::<MemoryStore>();
    }

    #[test]
    fn handback_pages_fit_at_the_default_frame_size_sqlite() {
        default_frame::<SqliteStore>();
    }

    // ------------------------------------------------ offline downgrade (P3-10c)

    /// `swarm downgrade` request params for `fixture()` (mode and policy revision 1,
    /// placement 0).
    fn dparams(op: &str, lineage_revision: u64, driver_epoch: u64) -> Value {
        json!({"swarm_id": SWARM, "operation_id": op, "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": lineage_revision, "expected_placement_revision": 0,
            "expected_driver_epoch": driver_epoch})
    }

    fn offline(name: &str, params: Value) -> Value {
        json!({"name": name, "offline_downgrade": {"operator": "operator", "params": params}})
    }

    /// `swarm receipt consume` of the record printed by step `from` (an offline
    /// step) for downgrade `op`.
    fn receipt_consume(name: &str, from: &str, op: &str, consumer: &str) -> Value {
        json!({"name": name, "receipt_consume": {"params": {"swarm_id": SWARM,
            "operation_id": op, "consumer_operation_id": consumer,
            "use_results": {"handback_id": format!("{from}.handback.header.handback_id"),
                "handback_digest": format!("{from}.handback_digest")}}}})
    }

    /// `fixture()` with lineage, an `uncertain` delivery (DLV, leased at epoch 1) and
    /// a queued one (DLV2).
    fn offline_fixture() -> Value {
        let mut f = with_lineage(fixture());
        f["deliveries"][0]["state"] = json!("uncertain");
        f["deliveries"][0]["outcome_unknown"] = json!(true);
        f["deliveries"][0]["lease_epoch"] = json!(1);
        f["deliveries"][0]["lease_open"] = json!(true);
        f["deliveries"][0]["driver_epoch"] = json!(1);
        f["messages"]
            .as_array_mut()
            .unwrap()
            .push(message(2, "bob", "alice"));
        f["deliveries"]
            .as_array_mut()
            .unwrap()
            .push(delivery(DLV2, 2));
        f
    }

    /// The offline downgrade (SPEC §12.5) settles every open item as the online
    /// commit does, with reason `downgraded`: the queued delivery expires, the
    /// `uncertain` one stays, the pending intent fails, the pending proposal is
    /// attachment is revoked (the old driver leases nothing), and the record is `offline` with the operation ID and
    /// attachment is revoked, and the record is `offline` with the operation ID and
    /// no transition. A re-run of the same request prints the same record and
    /// changes nothing; after a restart kernel-primary methods are refused and
    /// nothing is replayed.
    #[test]
    fn offline_downgrade_settles_every_open_item() {
        offline_downgrade_settles(false);
    }

    /// What may have been handed over is stranded for good by the change of authority (SPEC
    /// §15.9, Lead #850), and the deadline ends a stranded delivery: `expired`, still with
    /// `outcome_unknown`. One that is not stranded would wait for evidence.
    #[test]
    fn a_delivery_that_a_downgrade_stranded_ends_at_its_deadline() {
        offline_downgrade_settles(true);
    }

    fn offline_downgrade_settles(past_deadline: bool) {
        let wait = if past_deadline { 3_600_000 } else { 0 };
        let state = if past_deadline {
            "expired"
        } else {
            "uncertain"
        };
        run(
            json!({"fixture": offline_fixture(), "steps": [
                attach(),
                offline("d", dparams("op-d", 1, 1)),
                offline("d_retry", dparams("op-d", 1, 1)),
                {"name": "show", "receipt_show": {"params": {
                    "use_results": {"handback_id": "d.handback.header.handback_id"}}}},
                driver("lease_old", "driver.lease", json!({})),
                {"name": "restart", "restart": true},
                {"name": "deadline", "tick": true, "advance_ms": wait},
                step("reattach", "driver_a", "driver.attach",
                    json!({"swarm_id": SWARM, "worker_generation": 2,
                        "binding_kinds": ["paseo"], "operation_id": "op-attach-2"}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "d", "result_fields": {
                        "format": 1, "consumed": null,
                        "handback.header.offline": true,
                        "handback.header.operation_id": "op-d",
                        "handback.header.revisions.mode_revision": {"before": 1, "after": 2},
                        "handback.header.revisions.driver_epoch": {"before": 1, "after": 2},
                        "handback.header.settled": [
                            {"kind": "delivery", "state": "expired", "reason": "downgraded", "count": 1},
                            {"kind": "intent", "state": "failed", "reason": "downgraded", "count": 1}],
                        "handback.intents.0.state": {"before": "pending", "after": "failed"},
                        "handback.intents.0.reason": "downgraded"}},
                    {"name": "d_retry", "same_result_as": "d"},
                    {"name": "show", "same_result_as": "d"},
                    {"name": "lease_old", "result_fields": {"leases": []}},
                    {"name": "reattach", "error_code": "conflict", "error_reason": "not_kernel_authority"}
                ],
                "authority": {SWARM: {"authority": "native", "native_mode": "off",
                    "mode_revision": 2}},
                "delivery_states": {DLV: {"state": state, "outcome_unknown": true},
                    DLV2: {"state": "expired"}},
                "intents_of": {"grandkid": [{"kind": "create", "state": "failed",
                    "reason": "downgraded"}]},
                "proposals_by_member": {"p1": ["superseded"]},
                "audit_counts": {"swarm.mode.commit": 1, "swarm.mode.abort": 0,
                    "delivery.downgraded": 1, "member.proposal_superseded": 1},
                "operation_auth": [{"caller": "operator", "method": "swarm.downgrade",
                    "operation_id": "op-d", "auth_method": "token+passphrase", "grant_id": null}],
                "handback_counts": {"d": {"lineage": 2, "intents": 1, "deliveries": 2}}
            }),
        );
    }

    /// The delivery ID of message `n` of [`exposure_fixture`].
    fn dlv(n: u64) -> String {
        format!("dlv_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// Open deliveries: 1 waits and nobody saw it, 2 waits in the thread that bob is going to
    /// read, 3 may have been handed over, 4 waits and was shown before, and 5 waits again after
    /// it may have been handed over: it ends `uncertain`, which says enough.
    fn exposure_fixture() -> Value {
        let mut f = fixture();
        let mut messages: Vec<Value> = (1..=5).map(|n| message(n, "alice", "bob")).collect();
        messages[1]["thread_id"] = json!("read");
        messages[2]["to_member_id"] = json!("lead");
        let mut deliveries: Vec<Value> = (1..=5).map(|n| delivery(&dlv(n), n)).collect();
        deliveries[2]["state"] = json!("uncertain");
        deliveries[2]["outcome_unknown"] = json!(true);
        deliveries[2]["lease_epoch"] = json!(1);
        for n in [3, 4] {
            deliveries[n]["exposed"] = json!(true);
        }
        deliveries[4]["outcome_unknown"] = json!(true);
        deliveries[4]["lease_epoch"] = json!(1);
        f["messages"] = json!(messages);
        f["deliveries"] = json!(deliveries);
        f
    }

    /// bob logs in and lists the messages of one thread. He acknowledges none.
    fn bob_reads() -> [Value; 2] {
        let issue = json!({"swarm_id": SWARM, "ceiling": [],
            "session": {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1}});
        [
            driver("issue", "session.credential.issue", issue),
            json!({"name": "inbox", "session_of": "issue", "method": "message.inbox",
                "params": {"thread_id": "read"}}),
        ]
    }

    /// One item of `deliveries` in a hand-back record. `fields` are its last ones.
    fn handed_back(n: u64, before: &str, after: &str, fields: &Value) -> Value {
        let to = if n == 3 { "lead" } else { "bob" };
        let mut item = json!({"delivery_id": dlv(n),
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n},
            "from_member_id": "alice", "to_member_id": to,
            "state": {"before": before, "after": after}, "outcome_unknown": false});
        merge_into(&mut item, fields);
        item
    }

    fn merge_into(item: &mut Value, fields: &Value) {
        for (name, value) in fields.as_object().unwrap() {
            item[name] = value.clone();
        }
    }

    /// The record of a hand-back says which of the ended messages the recipient may have read
    /// (SPEC §15.16): the state alone does not. Here the driver drains one of them, which is
    /// refused, and bob reads another while the switch waits.
    #[test]
    fn a_handback_names_every_message_that_may_have_been_read() {
        let b = begin_params("op-b");
        let mut f = exposure_fixture();
        grant(&mut f, &b);
        let [issue, inbox] = bob_reads();
        let refused = json!({"delivery_id": dlv(1), "lease_epoch": 1,
            "outcome": {"kind": "refused", "retryable": false, "reason": "no"}});
        let settled = |n, more: Value| {
            let mut fields = json!({"reason": "switch_abandoned"});
            merge_into(&mut fields, &more);
            handed_back(n, "queued", "expired", &fields)
        };
        f["messages"]
            .as_array_mut()
            .unwrap()
            .push(message(6, "lead", "alice"));
        f["deliveries"]
            .as_array_mut()
            .unwrap()
            .push(delivery(&dlv(6), 6));
        let mut unseen = settled(6, json!({}));
        unseen["from_member_id"] = json!("lead");
        unseen["to_member_id"] = json!("alice");
        run(
            json!({"fixture": f, "steps": [
                attach(),
                issue,
                step("b", "operator", "paseo.swarm.mode.begin", b),
                inbox,
                driver("lease", "driver.lease", json!({"max": 1})),
                driver("report", "driver.report", refused),
                tick_past_deadline(),
                commit("c", "op-c"),
                get("deliveries", "operator", "deliveries"),
                {"name": "show", "receipt_show": {"params": {
                    "use_results": {"handback_id": "c.handback_id"}}}}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "lease", "leases": [dlv(1)]},
                    {"name": "deliveries", "result_fields": {"deliveries": [
                        handed_back(1, "queued", "failed", &json!({"exposed": true})),
                        settled(2, json!({"exposed": true})),
                        handed_back(3, "uncertain", "uncertain", &json!({"outcome_unknown": true})),
                        settled(4, json!({"exposed": true})),
                        handed_back(5, "queued", "uncertain", &json!({"outcome_unknown": true,
                            "reason": "switch_abandoned"})),
                        unseen
                    ]}},
                    {"name": "show", "result_fields": {
                        "handback.deliveries.1.exposed": true}}
                ]
            }),
        );
    }

    /// The same after an offline downgrade, which leaves nothing but the record. What
    /// `swarm receipt show` prints is the same record, and its digest still fits.
    #[test]
    fn an_offline_handback_names_every_message_that_may_have_been_read() {
        let [issue, inbox] = bob_reads();
        let settled = |n, more: Value| {
            let mut fields = json!({"reason": "downgraded"});
            merge_into(&mut fields, &more);
            handed_back(n, "queued", "expired", &fields)
        };
        run(
            json!({"fixture": exposure_fixture(), "steps": [
                attach(),
                issue,
                inbox,
                offline("d", dparams("op-d", 0, 1)),
                {"name": "show", "receipt_show": {"params": {
                    "use_results": {"handback_id": "d.handback.header.handback_id"}}}},
                receipt_consume("consume", "d", "op-d", "op-consume")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "d", "result_fields": {"handback.deliveries": [
                        settled(1, json!({})),
                        settled(2, json!({"exposed": true})),
                        handed_back(3, "uncertain", "uncertain", &json!({"outcome_unknown": true})),
                        settled(4, json!({"exposed": true})),
                        handed_back(5, "queued", "uncertain", &json!({"outcome_unknown": true,
                            "reason": "downgraded"}))
                    ]}},
                    {"name": "show", "same_result_as": "d"},
                    {"name": "consume", "result_has": ["consumed"]}
                ]
            }),
        );
    }

    /// Every compare-and-set field refuses with `revision_mismatch`; an
    /// already-`native` Swarm (also one with an open `fencing_in` transition) with
    /// `already_in_mode` (Lead ruling #1506 item 2); the same `operation_id` with
    /// other params with `operation_conflict`; an operator without the Swarm in scope
    /// with `not_found`, a revoked one with `forbidden`. Nothing changes.
    #[test]
    fn offline_downgrade_refusals_change_nothing() {
        let mut stale = Vec::new();
        for (i, field) in [
            "expected_mode_revision",
            "expected_policy_revision",
            "expected_lineage_revision",
            "expected_placement_revision",
            "expected_driver_epoch",
        ]
        .into_iter()
        .enumerate()
        {
            let mut p = dparams(&format!("op-stale-{i}"), 1, 1);
            p[field] = json!(p[field].as_u64().unwrap().saturating_add(1));
            stale.push(offline(&format!("stale_{i}"), p));
        }
        let mut steps = vec![attach()];
        steps.extend(stale);
        let mut stranger = offline("stranger", dparams("op-s", 1, 1));
        stranger["offline_downgrade"]["operator"] = json!("stranger");
        steps.push(stranger);
        steps.push(json!({"name": "revoke", "revoke": "other"}));
        let mut revoked = offline("revoked", dparams("op-r", 1, 1));
        revoked["offline_downgrade"]["operator"] = json!("other");
        steps.push(revoked);
        let mut expectations: Vec<Value> = (0..5)
            .map(|i| {
                json!({"name": format!("stale_{i}"), "error_code": "conflict",
                "error_reason": "revision_mismatch"})
            })
            .collect();
        expectations.push(json!({"name": "stranger", "error_code": "not_found"}));
        expectations.push(json!({"name": "revoked", "error_code": "forbidden"}));
        let mut f = offline_fixture();
        // Stored operators: `stranger` holds only the other Swarm.
        f["passphrases"] = json!(["operator", "other", "stranger"]);
        run(
            json!({"fixture": f, "steps": steps}),
            json!({
                "step_expectations": expectations,
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                "delivery_states": {DLV2: {"state": "queued"}},
                "proposals_by_member": {"p1": ["pending"]},
                "audit_counts": {"swarm.mode.commit": 0}
            }),
        );
        // The same operation ID with other params after a commit.
        let mut other = dparams("op-d", 1, 1);
        other["native_mode"] = json!("shadow");
        run(
            json!({"fixture": offline_fixture(), "steps": [
                attach(),
                offline("d", dparams("op-d", 1, 1)),
                offline("reused", other)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "d", "result_fields": {"format": 1}},
                    {"name": "reused", "error_code": "conflict", "error_reason": "operation_conflict"}
                ],
                "authority": {SWARM: {"authority": "native", "native_mode": "off",
                    "mode_revision": 2}},
                "audit_counts": {"swarm.mode.commit": 1}
            }),
        );
        // Already native, with and without an open `fencing_in` transition.
        for fencing in [false, true] {
            let mut f = fixture();
            f["authority"] = json!({SWARM: {"authority": "native", "native_mode": "shadow",
                "mode_revision": 1}});
            if fencing {
                f["authority"][SWARM]["transition"] = json!({
                    "transition_id": "trn_0123456789ABCDEFGHJKMNPQRS",
                    "operation_id": "op-in", "from": "native", "to": "kernel",
                    "phase": "fencing_in", "started_at_ms": NOW,
                    "drain_deadline_ms": NOW + DRAIN_MS});
            }
            run(
                json!({"fixture": f, "steps": [offline("d", dparams("op-d", 0, 0))]}),
                json!({
                    "step_expectations": [{"name": "d", "error_code": "conflict",
                        "error_reason": "already_in_mode"}],
                    "authority": {SWARM: {"authority": "native", "mode_revision": 1}},
                    "audit_counts": {"swarm.mode.commit": 0}
                }),
            );
        }
    }

    /// An open `draining_out` transition (an online downgrade that could not finish)
    /// closes as `aborted` with reason `offline_downgrade`, and the offline
    /// downgrade settles every open item, not only the manifest (Lead ruling #1504
    /// item 5).
    #[test]
    fn offline_downgrade_aborts_an_open_drain() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                offline("d", dparams("op-d", 1, 1))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"phase": "draining_out"}},
                    {"name": "d", "result_fields": {"handback.header.offline": true,
                        "handback.header.settled": [
                            {"kind": "delivery", "state": "expired", "reason": "downgraded", "count": 1},
                            {"kind": "intent", "state": "failed", "reason": "downgraded", "count": 1}]}}
                ],
                "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                "delivery_states": {DLV: {"state": "expired"}},
                "audit_counts": {"swarm.mode.abort": 1, "swarm.mode.commit": 1,
                    "delivery.downgraded": 1}
            }),
        );
    }

    /// A fault anywhere in the offline transaction leaves no trace; the retry
    /// commits once.
    #[test]
    fn offline_downgrade_faults_leave_no_trace() {
        for point in [
            "store.switch",
            "store.switch.after_cas",
            "store.switch.after_rows",
            "store.switch.commit",
        ] {
            let mut faulty = offline("d_fault", dparams("op-d", 1, 1));
            faulty["fail_point"] = json!(point);
            run(
                json!({"fixture": offline_fixture(), "steps": [
                    attach(),
                    faulty,
                    offline("d", dparams("op-d", 1, 1))
                ]}),
                json!({
                    "step_expectations": [
                        {"name": "d_fault", "error_code": "internal"},
                        {"name": "d", "result_fields": {"format": 1}}
                    ],
                    "authority": {SWARM: {"authority": "native", "mode_revision": 2}},
                    "delivery_states": {DLV2: {"state": "expired"}},
                    "audit_counts": {"swarm.mode.commit": 1, "delivery.downgraded": 1}
                }),
            );
        }
    }

    /// `swarm receipt consume` (consumer `local:cli`): single use keyed on
    /// `consumer_operation_id` alone, across the CLI and the wire; another consumer
    /// is `already_consumed`, another operation `operation_conflict`, another digest
    /// `digest_differs`, another Swarm `not_found`; a replay writes no second row.
    #[test]
    fn offline_record_consumed_once_across_cli_and_wire() {
        let mut wrong_op = receipt_consume("wrong_op", "d", "op-x", "c-9");
        let mut wrong_digest = receipt_consume("wrong_digest", "d", "op-d", "c-9");
        wrong_digest["receipt_consume"]["params"]["use_results"]
            .as_object_mut()
            .unwrap()
            .remove("handback_digest");
        wrong_digest["receipt_consume"]["params"]["handback_digest"] = json!(d("ab"));
        let mut wrong_swarm = receipt_consume("wrong_swarm", "d", "op-d", "c-9");
        wrong_swarm["receipt_consume"]["params"]["swarm_id"] = json!(OTHER_SWARM);
        wrong_op["receipt_consume"]["params"]["operation_id"] = json!("op-x");
        run(
            json!({"fixture": offline_fixture(), "steps": [
                attach(),
                offline("d", dparams("op-d", 1, 1)),
                wrong_op,
                wrong_digest,
                wrong_swarm,
                receipt_consume("c1", "d", "op-d", "c-1"),
                receipt_consume("c1_retry", "d", "op-d", "c-1"),
                receipt_consume("c2", "d", "op-d", "c-2"),
                {"name": "wire", "caller": "other", "method": "paseo.swarm.handback.consume",
                    "params": {"swarm_id": SWARM, "consumer_operation_id": "c-1",
                        "use_results": {"handback_id": "d.handback.header.handback_id",
                            "handback_digest": "d.handback_digest"}}},
                {"name": "wire_other", "caller": "operator", "method": "paseo.swarm.handback.consume",
                    "params": {"swarm_id": SWARM, "consumer_operation_id": "c-3",
                        "use_results": {"handback_id": "d.handback.header.handback_id",
                            "handback_digest": "d.handback_digest"}}}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "wrong_op", "error_code": "conflict", "error_reason": "operation_conflict"},
                    {"name": "wrong_digest", "error_code": "conflict", "error_reason": "digest_differs"},
                    {"name": "wrong_swarm", "error_code": "not_found"},
                    {"name": "c1", "result_fields": {"consumed.consumer_operation_id": "c-1",
                        "handback.header.consumed.consumer_operation_id": "c-1"}},
                    {"name": "c1_retry", "same_result_as": "c1"},
                    {"name": "c2", "error_code": "conflict", "error_reason": "already_consumed"},
                    {"name": "wire", "result_fields": {"consumer_operation_id": "c-1"}},
                    {"name": "wire_other", "error_code": "conflict", "error_reason": "already_consumed"}
                ],
                "audit_counts": {"swarm.handback.consumed": 1}
            }),
        );
    }

    /// The receipt commands accept an online record: `--operation-id` is the begin's
    /// operation ID (Lead ruling #1504 item 9); the commit's is
    /// `operation_conflict`. A wire consume first, then the same consumer on the CLI,
    /// returns that consumption.
    #[test]
    fn online_record_through_the_receipt_commands() {
        let b = begin_params("op-b");
        let mut f = with_lineage(fixture());
        grant(&mut f, &b);
        let cli = |name: &str, op: &str, consumer: &str| {
            json!({"name": name, "receipt_consume": {"params": {"swarm_id": SWARM,
                "operation_id": op, "consumer_operation_id": consumer,
                "use_results": {"handback_id": "c.handback_id",
                    "handback_digest": "c.handback_digest"}}}})
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                tick_past_deadline(),
                commit("c", "op-c"),
                {"name": "show", "receipt_show": {"params": {
                    "use_results": {"handback_id": "c.handback_id"}}}},
                consume("wire", "operator", "c-1"),
                cli("commit_op", "op-c", "c-1"),
                cli("cli", "op-b", "c-1"),
                cli("cli_other", "op-b", "c-2")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "show", "result_fields": {"handback.header.offline": false,
                        "consumed": null}},
                    {"name": "commit_op", "error_code": "conflict", "error_reason": "operation_conflict"},
                    {"name": "cli", "result_fields": {"consumed.consumer_operation_id": "c-1"}},
                    {"name": "cli_other", "error_code": "conflict", "error_reason": "already_consumed"}
                ],
                "audit_counts": {"swarm.handback.consumed": 1}
            }),
        );
    }

    /// The offline caps hold by construction (Lead ruling #1504 item 8); a damaged
    /// store beyond them refuses with `invalid_params` and changes nothing: 4,097
    /// open deliveries, or 1,792 open intents. At 4,096 and 1,791 the downgrade
    /// commits (control). A live lineage row above the grants cap refuses too.
    #[test]
    fn offline_downgrade_refuses_a_damaged_store_beyond_the_caps() {
        let fixture_with = |deliveries: u64, intents: usize| {
            let mut f = fixture();
            let mut messages = Vec::new();
            let mut list = Vec::new();
            for seq in 1..=deliveries {
                messages.push(message(seq, "alice", "bob"));
                list.push(delivery(
                    &swarm_kernel_core::ids::DeliveryId::from_u128(
                        (0x4000_0000_u128).saturating_add(u128::from(seq)),
                    )
                    .to_string(),
                    seq,
                ));
            }
            f["messages"] = json!(messages);
            f["deliveries"] = json!(list);
            f["intents"] = json!(
                (0..intents)
                    .map(|i| exempt(i, "gone", i.saturating_add(1)))
                    .collect::<Vec<_>>()
            );
            f
        };
        run(
            json!({"fixture": fixture_with(4_096, 1_791), "steps": [
                offline("d", dparams("op-d", 0, 0))
            ]}),
            json!({
                "step_expectations": [{"name": "d", "result_fields": {"format": 1}}],
                "handback_counts": {"d": {"deliveries": 4_096, "intents": 1_791}}
            }),
        );
        for (deliveries, intents) in [(4_097, 0), (1, 1_792)] {
            run(
                json!({"fixture": fixture_with(deliveries, intents), "steps": [
                    offline("d", dparams("op-d", 0, 0))
                ]}),
                json!({
                    "step_expectations": [{"name": "d", "error_code": "invalid_params"}],
                    "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                    "audit_counts": {"swarm.mode.commit": 0}
                }),
            );
        }
        let mut f = with_lineage(fixture());
        f["lineage"][1]["grants"] = grants(80);
        run(
            json!({"fixture": f, "steps": [offline("d", dparams("op-d", 1, 0))]}),
            json!({
                "step_expectations": [{"name": "d", "error_code": "invalid_params"}],
                "authority": {SWARM: {"authority": "kernel", "mode_revision": 1}},
                "proposals_by_member": {"p1": ["pending"]}
            }),
        );
    }

    /// The offline record's `maxItems` equal the kernel's caps too.
    #[test]
    fn handback_record_schema_caps_match_the_constants() {
        use swarm_kernel_proto::ext_paseo::handback::{
            MAX_HANDBACK_DELIVERIES, MAX_HANDBACK_INTENTS, MAX_HANDBACK_LINEAGE,
        };
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/schema/ext-paseo.json"
        );
        let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let parts = &schema["$defs"]["handback_record"]["properties"]["handback"]["properties"];
        for (part, cap) in [
            ("lineage", MAX_HANDBACK_LINEAGE),
            ("intents", MAX_HANDBACK_INTENTS),
            ("deliveries", MAX_HANDBACK_DELIVERIES),
        ] {
            assert_eq!(parts[part]["maxItems"].as_u64(), Some(cap as u64), "{part}");
        }
    }
}
