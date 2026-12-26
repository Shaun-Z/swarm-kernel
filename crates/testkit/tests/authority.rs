//! Protocol 0.3 authority and attachment (SPEC §14.1, §14.2) through the phase-3
//! step runner, on both store backends. The verifier's language-neutral vectors live
//! in `protocol/vectors/{version,authority}/`; these are the implementation's own.

use serde_json::{Value, json};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
const THIRD: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";

/// A `create` intent for `alice`, leased at `driver_epoch` (SPEC §14.7).
fn create_intent(driver_epoch: u64) -> Value {
    json!([{"intent_id": INTENT, "kind": "create", "member_id": "alice", "origin": "apply",
        "replay_key": "rk-alice", "state": "dispatching", "lease_epoch": 1,
        "driver_epoch": driver_epoch,
        "launch_digest": format!("sha256:{}", "11".repeat(32)),
        "prompt_digest": format!("sha256:{}", "22".repeat(32))}])
}

/// `f` without `member`'s fixture session: a `create` binds only into absence
/// (SPEC §15.8), so a create intent's member must have no current session.
fn without_session(mut f: Value, member: &str) -> Value {
    if let Some(sessions) = f.get_mut("sessions").and_then(Value::as_array_mut) {
        sessions.retain(|s| s.get("member_id").and_then(Value::as_str) != Some(member));
    }
    f
}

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

/// Operator, an idempotent-less driver `driver_a`, a second driver `driver_b`, a
/// policy with `alice` and `bob` bound by `driver_a`, and one queued message
/// alice → bob.
fn fixture() -> Value {
    json!({
        "policy": {
            "format": 1,
            "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "orchestrator"},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}
            ],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"}
            ],
            "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}
        },
        "principals": {
            "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]},
            "driver_a": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ack", "ext.paseo"]},
            "driver_b": {"kind": "driver", "id": "drv_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ack", "ext.paseo"]}
        },
        "sessions": [
            {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "member_id": "alice", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
            {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "member_id": "bob", "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}
        ],
        "messages": [{
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
            "thread_id": "t1", "summary": "s", "body": "b",
            "from_member_id": "alice", "to_member_id": "bob",
            "admitted_at_utc_ms": 1_700_000_000_000_u64
        }],
        "deliveries": [{
            "delivery_id": DLV,
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
            "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
            "expires_at_utc_ms": 1_700_001_800_000_u64
        }]
    })
}

fn with(mut base: Value, key: &str, value: Value) -> Value {
    if let Some(o) = base.as_object_mut() {
        o.insert(key.into(), value);
    }
    base
}

fn kernel(revision: u64) -> Value {
    json!({SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": revision}})
}

fn attach(name: &str, conn: &str, generation: u64, revision: u64) -> Value {
    json!({"name": name, "connection": conn, "caller": "driver_a", "method": "driver.attach",
        "params": {"swarm_id": SWARM, "worker_generation": generation,
                   "expected_mode_revision": revision, "operation_id": format!("op-{name}")}})
}

fn transition(phase: &str, from: &str, to: &str) -> Value {
    json!({"transition_id": "trn_0123456789ABCDEFGHJKMNPQRS", "operation_id": "switch-1",
        "from": from, "to": to, "phase": phase, "started_at_ms": 1, "drain_deadline_ms": 2})
}

#[test]
fn existing_swarms_read_native_off_revision_zero() {
    run(
        json!({"fixture": fixture(), "steps": [
            {"name": "get", "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}},
            {"name": "get_driver", "caller": "driver_a", "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}},
            {"name": "unknown", "method": "paseo.swarm.mode.get", "params": {"swarm_id": OTHER}}
        ]}),
        json!({"step_expectations": [
            {"name": "get", "result": {
                "record": {"authority": "native", "native_mode": "off", "mode_revision": 0,
                    "driver_epoch": 0, "worker_generation": 0, "placement_revision": 0},
                "policy_revision": 1, "lineage_revision": 0}},
            {"name": "get_driver", "result_fields": {"policy_revision": 1}},
            {"name": "unknown", "error_code": "not_found"}
        ]}),
    );
}

#[test]
fn lower_sessions_get_bare_forbidden_on_kernel_swarms_and_no_0_3_methods() {
    let f = with(fixture(), "authority", kernel(1));
    run(
        json!({"fixture": f, "steps": [
            {"name": "policy_get", "version": "0.2", "method": "policy.get", "params": {"swarm_id": SWARM}},
            {"name": "list", "version": "0.1", "method": "message.list", "params": {"swarm_id": SWARM}},
            {"name": "send", "version": "0.2", "caller": "driver_a", "method": "message.send", "params": {
                "swarm_id": SWARM, "from": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
                "to": "bob", "thread_id": "t1", "summary": "s", "body": "b", "idempotency_key": "k1"}},
            {"name": "lease", "version": "0.2", "caller": "driver_a", "method": "driver.lease", "params": {}},
            {"name": "mode_get_0_2", "connection": "c", "version": "0.2", "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}},
            {"name": "policy_get_0_3", "method": "policy.get", "params": {"swarm_id": SWARM}}
        ]}),
        json!({"step_expectations": [
            {"name": "policy_get", "error_code": "forbidden", "error_data_absent": true},
            {"name": "list", "error_code": "forbidden", "error_data_absent": true},
            {"name": "send", "error_code": "forbidden", "error_data_absent": true},
            {"name": "lease", "result": {"leases": []}},
            {"name": "mode_get_0_2", "error_code": "protocol_error", "closed": true},
            {"name": "policy_get_0_3", "result_fields": {"revision": 1}}
        ]}),
    );
}

#[test]
fn registration_refs_are_0_3_only_and_a_natural_key_hit_keeps_them() {
    let refs = json!({"project_ref": "proj-a", "workspace_ref": "ws-1", "team_title": "Team"});
    let other = json!({"project_ref": "proj-b", "workspace_ref": "ws-2", "team_title": "Other"});
    run(
        json!({"fixture": fixture(), "steps": [
            {"name": "low", "version": "0.2", "method": "paseo.swarm.register", "params": {
                "locator": "/p", "team_id": "team-x", "operation_id": "r0", "registration": refs}},
            {"name": "reg", "method": "paseo.swarm.register", "params": {
                "locator": "/p", "team_id": "team-x", "operation_id": "r1", "registration": refs}},
            {"name": "hit", "method": "paseo.swarm.register", "params": {
                "locator": "/p", "team_id": "team-x", "operation_id": "r2", "registration": other}},
            {"name": "plain", "method": "paseo.swarm.register", "params": {
                "locator": "/p", "team_id": "team-y", "operation_id": "r3"}},
            {"name": "list", "method": "swarm.list", "params": {"team_id": "team-x"}}
        ]}),
        json!({"step_expectations": [
            {"name": "low", "error_code": "protocol_error"},
            {"name": "reg", "result_fields": {"created": true}},
            {"name": "hit", "result_fields": {"created": false}},
            {"name": "plain", "result_fields": {"created": true}}
        ]}),
    );
    // The listed refs: one Swarm of team-x, with the first refs.
    let v = Vector {
        path: "inline.json".into(),
        id: "inline".into(),
        applies_to: "kernel".into(),
        area: "authority".into(),
        input: json!({"fixture": fixture(), "steps": [
            {"name": "reg", "method": "paseo.swarm.register", "params": {
                "locator": "/p", "team_id": "team-x", "operation_id": "r1", "registration": refs}},
            {"name": "hit", "method": "paseo.swarm.register", "params": {
                "locator": "/p", "team_id": "team-x", "operation_id": "r2", "registration": other}},
            {"name": "list", "method": "swarm.list", "params": {"team_id": "team-x"}}
        ]}),
        expected: json!({"step_expectations": [
            {"name": "list", "result_fields": {}, "result_absent": ["next_cursor"]}
        ]}),
    };
    assert_eq!(run_with::<MemoryStore>(&v), Verdict::Passed);
}

#[test]
fn swarm_list_pages_oldest_first_and_filters_by_team() {
    let mut f = fixture();
    f["principals"]["operator"]["scopes"] = json!([SWARM, OTHER, THIRD]);
    let f = with(
        f,
        "authority",
        json!({
            SWARM: {"registered_at_ms": 30},
            OTHER: {"registered_at_ms": 10, "registration": {"project_ref": "p", "workspace_ref": "w", "team_title": "T"}},
            THIRD: {"registered_at_ms": 20, "authority": "kernel", "mode_revision": 1}
        }),
    );
    run(
        json!({"fixture": f, "steps": [
            {"name": "p1", "method": "swarm.list", "params": {"limit": 2}},
            {"name": "p2", "method": "swarm.list", "params": {"limit": 2, "use_cursor_from": "p1"}},
            {"name": "team", "method": "swarm.list", "params": {"team_id": "no-such-team"}},
            {"name": "bad_limit", "method": "swarm.list", "params": {"limit": 201}},
            {"name": "bad_cursor", "method": "swarm.list", "params": {"limit": 1, "use_cursor_from": "p1"}},
            {"name": "driver", "caller": "driver_a", "method": "swarm.list", "params": {}}
        ]}),
        json!({"step_expectations": [
            {"name": "p1", "swarm_ids": [OTHER, THIRD], "result_has": ["next_cursor"]},
            {"name": "p2", "swarm_ids": [SWARM], "result_absent": ["next_cursor"]},
            {"name": "team", "result": {"swarms": []}},
            {"name": "bad_limit", "error_code": "invalid_params"},
            {"name": "bad_cursor", "error_code": "invalid_params"},
            {"name": "driver", "error_code": "forbidden"}
        ]}),
    );
}

#[test]
fn operation_lookup_committed_absent_and_pre_v6() {
    let mut f = fixture();
    f["operations"] = json!([{"method": "paseo.swarm.register", "operation_id": "old",
        "params": {"locator": "/q", "team_id": "t", "operation_id": "old"},
        "result": {"project_id": "proj_0123456789ABCDEFGHJKMNPQRS", "swarm_id": SWARM, "created": true},
        "pre_v6": true}]);
    // `params_digest` is sha256 over C({"method","params"}) of the request as sent,
    // cross-checked with an independent RFC 8785 implementation.
    run(
        json!({"fixture": f, "steps": [
            {"name": "reg", "method": "paseo.swarm.register", "params": {"locator": "/p", "team_id": "team-x", "operation_id": "r1"}},
            {"name": "found", "method": "operation.lookup", "params": {"method": "paseo.swarm.register", "operation_id": "r1"}},
            {"name": "absent", "method": "operation.lookup", "params": {"method": "paseo.swarm.register", "operation_id": "r9"}},
            {"name": "not_a_method", "method": "operation.lookup", "params": {"method": "no.such", "operation_id": "r1"}},
            {"name": "other_principal", "caller": "driver_a", "method": "operation.lookup", "params": {"method": "paseo.swarm.register", "operation_id": "r1"}},
            {"name": "old", "method": "operation.lookup", "params": {"method": "paseo.swarm.register", "operation_id": "old"}}
        ]}),
        json!({"step_expectations": [
            {"name": "found", "result_fields": {"status": "committed",
                "params_digest": "sha256:d1552f5bac72d80501632970d924fec6361e723984dbb3a1a7799db88c5db406"}},
            {"name": "absent", "result": {"status": "absent"}},
            {"name": "not_a_method", "result": {"status": "absent"}},
            {"name": "other_principal", "result": {"status": "absent"}},
            {"name": "old", "error_code": "conflict", "error_reason": "operation_conflict"}
        ]}),
    );
}

#[test]
fn attach_worker_generations_epochs_and_audit() {
    let f = with(without_session(fixture(), "alice"), "authority", kernel(1));
    // A kernel Swarm binds only by completing a leased create intent (SPEC §14.3).
    // It is leased under the final attachment: a lease of another `driver_epoch`
    // lapses when the attachment changes (§14.7 revocation).
    let mut f = with(f, "intents", create_intent(5));
    f["intents"][0]["state"] = json!("pending");
    f["intents"][0]["lease_epoch"] = json!(0);
    f["intents"][0]
        .as_object_mut()
        .unwrap()
        .remove("driver_epoch");
    f["principals"]["driver_a"]["capabilities"] = json!(["ack", "lifecycle", "ext.paseo"]);
    run(
        json!({"fixture": f, "steps": [
            attach("a5", "w1", 5, 1),
            attach("a4", "w2", 4, 1),
            attach("again", "w1", 5, 1),
            attach("a7", "w2", 7, 1),
            attach("rev", "w3", 9, 2),
            // Same operation_id, same params: evaluated afresh, never replayed
            // (SPEC §14.2): w2 reattaches, then w1 takes the attachment over.
            {"name": "again_w2", "connection": "w2", "caller": "driver_a", "method": "driver.attach",
                "params": {"swarm_id": SWARM, "worker_generation": 7, "expected_mode_revision": 1, "operation_id": "op-a7"}},
            {"name": "same_op_w1", "connection": "w1", "caller": "driver_a", "method": "driver.attach",
                "params": {"swarm_id": SWARM, "worker_generation": 7, "expected_mode_revision": 1, "operation_id": "op-a7"}},
            {"name": "lease_w1", "connection": "w1", "caller": "driver_a", "method": "driver.intents",
                "params": {"swarm_id": SWARM}},
            {"name": "w2_revoked", "connection": "w2", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "alice",
                    "binding": {"kind": "paseo", "agent_id": "agent-1"}, "operation_id": "b-w2",
                    "intent_id": INTENT}},
            {"name": "w1_bound", "connection": "w1", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "alice",
                    "binding": {"kind": "paseo", "agent_id": "agent-1"}, "operation_id": "b-w1",
                    "intent_id": INTENT}},
            {"name": "other_params", "connection": "w1", "caller": "driver_a", "method": "driver.attach",
                "params": {"swarm_id": SWARM, "worker_generation": 8, "expected_mode_revision": 1, "operation_id": "op-a7"}},
            {"name": "lookup", "caller": "driver_a", "method": "operation.lookup",
                "params": {"method": "driver.attach", "operation_id": "op-a7"}}
        ]}),
        json!({
            "step_expectations": [
                {"name": "a5", "result": {"driver_epoch": 1, "mode_revision": 1}},
                {"name": "a4", "error_code": "conflict", "error_reason": "stale_worker"},
                {"name": "again", "result": {"driver_epoch": 2, "mode_revision": 1}},
                {"name": "a7", "result": {"driver_epoch": 3, "mode_revision": 1}},
                {"name": "rev", "error_code": "conflict", "error_reason": "revision_mismatch"},
                {"name": "again_w2", "result": {"driver_epoch": 4, "mode_revision": 1}},
                {"name": "same_op_w1", "result": {"driver_epoch": 5, "mode_revision": 1}},
                {"name": "w2_revoked", "error_code": "conflict", "error_reason": "attachment_revoked"},
                {"name": "w1_bound", "result_has": ["session"]},
                {"name": "other_params", "error_code": "conflict", "error_reason": "operation_conflict"},
                {"name": "lookup", "result_fields": {"status": "committed",
                    "result": {"driver_epoch": 5, "mode_revision": 1}}}
            ],
            "authority": {SWARM: {"driver_epoch": 5, "worker_generation": 7, "mode_revision": 1}},
            "audit_counts": {"driver.attach.stale_worker": 1, "driver.attached": 5}
        }),
    );
}

#[test]
fn attach_gates_native_managed_and_transitions() {
    let cases = json!([
        {"name": "native", "fixture": {}, "steps": [attach("a", "w", 1, 0)],
         "expected": {"step_expectations": [{"name": "a", "error_code": "conflict", "error_reason": "not_kernel_primary"}]}},
        {"name": "fencing_in", "fixture": {"authority": {SWARM: {"mode_revision": 1, "authority": "native",
            "transition": transition("fencing_in", "native", "kernel")}}},
         "steps": [attach("a", "w", 1, 1)],
         "expected": {"step_expectations": [{"name": "a", "error_code": "conflict", "error_reason": "transition_in_progress"}]}},
        {"name": "draining_out", "fixture": {"authority": {SWARM: {"mode_revision": 1, "authority": "kernel",
            "transition": transition("draining_out", "kernel", "native")}}},
         "steps": [attach("a", "w", 1, 1),
                   {"name": "commit", "connection": "w", "caller": "driver_a", "method": "message.send", "params": {
                        "swarm_id": SWARM, "from": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
                        "to": "bob", "thread_id": "t1", "summary": "s", "body": "b", "idempotency_key": "k1"}},
                   {"name": "lease", "connection": "w", "caller": "driver_a", "method": "driver.lease", "params": {}}],
         "expected": {"step_expectations": [
            {"name": "a", "result": {"driver_epoch": 1, "mode_revision": 1}},
            {"name": "commit", "error_code": "conflict", "error_reason": "transition_in_progress"},
            {"name": "lease", "result": {"leases": []}}
         ]}}
    ]);
    run(
        json!({"fixture": fixture(), "cases": cases}),
        json!({"all_cases_match": true}),
    );
}

#[test]
fn attached_only_methods_and_supersede() {
    let f = with(without_session(fixture(), "alice"), "authority", kernel(1));
    let f = with(f, "intents", create_intent(1));
    let bind = |name: &str, conn: &str| {
        json!({"name": name, "connection": conn, "caller": "driver_a", "method": "session.bind",
            "params": {"swarm_id": SWARM, "member_id": "alice",
                "binding": {"kind": "paseo", "agent_id": "agent-1"}, "operation_id": format!("b-{name}"),
                "intent_id": INTENT}})
    };
    run(
        json!({"fixture": f, "steps": [
            bind("unattached", "w1"),
            attach("a1", "w1", 1, 1),
            bind("bound", "w1"),
            attach("a2", "w2", 2, 1),
            bind("revoked", "w1"),
            {"name": "list_viewer", "connection": "w1", "caller": "driver_a", "method": "message.list",
                "params": {"swarm_id": SWARM, "viewer": {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1}}},
            {"name": "operator_list", "method": "message.list", "params": {"swarm_id": SWARM}}
        ]}),
        json!({"step_expectations": [
            {"name": "unattached", "error_code": "conflict", "error_reason": "not_attached"},
            {"name": "bound", "result_has": ["session"]},
            {"name": "revoked", "error_code": "conflict", "error_reason": "attachment_revoked"},
            {"name": "list_viewer", "error_code": "conflict", "error_reason": "attachment_revoked"},
            {"name": "operator_list", "result_has": ["messages"]}
        ]}),
    );
}

#[test]
fn close_and_supersede_lapse_leases_without_revival() {
    let f = with(fixture(), "authority", kernel(1));
    let lease = |name: &str, conn: &str| json!({"name": name, "connection": conn, "caller": "driver_a", "method": "driver.lease", "params": {}});
    // Close: the lease lapses at once (no `idempotent_deliver`: uncertain).
    run(
        json!({"fixture": f.clone(), "steps": [
            lease("unattached", "w1"),
            attach("a1", "w1", 1, 1),
            lease("leased", "w1"),
            {"name": "close", "close": "w1"},
            attach("a2", "w1", 1, 1),
            lease("after", "w1")
        ]}),
        json!({
            "step_expectations": [
                {"name": "unattached", "result": {"leases": []}},
                {"name": "leased", "leases": [DLV]},
                {"name": "after", "result": {"leases": []}}
            ],
            "delivery_states": {DLV: {"state": "uncertain", "outcome_unknown": true, "lease_epoch": 1}}
        }),
    );
    // Supersede: a report under the old epoch is `epoch_advanced`.
    run(
        json!({"fixture": f, "steps": [
            attach("a1", "w1", 1, 1),
            lease("leased", "w1"),
            attach("a2", "w2", 2, 1),
            {"name": "old_report", "connection": "w1", "caller": "driver_a", "method": "driver.report",
                "params": {"delivery_id": DLV, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}},
            {"name": "new_report", "connection": "w2", "caller": "driver_a", "method": "driver.report",
                "params": {"delivery_id": DLV, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}},
            {"name": "reconcile", "connection": "w2", "caller": "driver_a", "method": "driver.reconcile",
                "params": {"sessions": [], "deliveries": [{"delivery_id": DLV, "lease_epoch": 1, "evidence": "handed_off"}]}}
        ]}),
        json!({
            "step_expectations": [
                {"name": "leased", "leases": [DLV]},
                {"name": "old_report", "error_code": "conflict", "error_reason": "attachment_revoked"},
                {"name": "new_report", "error_code": "conflict", "error_reason": "epoch_advanced"},
                {"name": "reconcile", "result_fields": {"resolved": [{"delivery_id": DLV, "state": "handed_off"}]}}
            ],
            "delivery_states": {DLV: {"state": "handed_off", "outcome_unknown": true}}
        }),
    );
}

#[test]
fn restart_drops_attachments_and_lapses_their_leases() {
    let f = with(fixture(), "authority", kernel(1));
    run(
        json!({"fixture": f, "steps": [
            attach("a1", "w1", 3, 1),
            {"name": "leased", "connection": "w1", "caller": "driver_a", "method": "driver.lease", "params": {}},
            {"name": "restart", "restart": true},
            {"name": "tick", "tick": true},
            {"name": "bind", "connection": "w1", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "alice",
                    "binding": {"kind": "paseo", "agent_id": "agent-1"}, "operation_id": "b1"}},
            attach("a2", "w1", 3, 1)
        ]}),
        json!({
            "step_expectations": [
                {"name": "leased", "leases": [DLV]},
                {"name": "bind", "error_code": "conflict", "error_reason": "not_attached"},
                {"name": "a2", "result": {"driver_epoch": 2, "mode_revision": 1}}
            ],
            "delivery_states": {DLV: {"state": "uncertain", "outcome_unknown": true}}
        }),
    );
}

const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

fn attach_as(name: &str, conn: &str, caller: &str, generation: u64) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "driver.attach",
        "params": {"swarm_id": SWARM, "worker_generation": generation,
                   "expected_mode_revision": 1, "operation_id": format!("op-{name}")}})
}

/// H1-2 (SPEC §15.4): each driver principal's attachment is stored. Its
/// `attach_epoch` only rises, per principal and across restarts; another
/// principal's attach leaves it alone; a refused attach does not move it.
#[test]
fn attach_epochs_are_stored_per_principal_and_only_rise() {
    let f = with(fixture(), "authority", kernel(1));
    run(
        json!({"fixture": f, "steps": [
            attach_as("a1", "w1", "driver_a", 3),
            // The worker generation is the principal's own (§15.4): below A's is fine.
            attach_as("b1", "x1", "driver_b", 1),
            attach_as("a2", "w2", "driver_a", 3),
            attach_as("a_stale", "w3", "driver_a", 2),
            {"name": "restart", "restart": true},
            attach_as("a3", "w1", "driver_a", 3)
        ]}),
        json!({
            "step_expectations": [
                {"name": "a1", "result": {"driver_epoch": 1, "mode_revision": 1}},
                {"name": "b1", "result": {"driver_epoch": 2, "mode_revision": 1}},
                {"name": "a2", "result": {"driver_epoch": 3, "mode_revision": 1}},
                {"name": "a_stale", "error_code": "conflict", "error_reason": "stale_worker"},
                {"name": "a3", "result": {"driver_epoch": 4, "mode_revision": 1}}
            ],
            "attachments": {SWARM: {
                DRV_A: {"attach_epoch": 4, "worker_generation": 3, "kinds": ["paseo"]},
                DRV_B: {"attach_epoch": 2, "worker_generation": 1, "kinds": ["paseo"]}
            }}
        }),
    );
}

/// H1-2: a crash after the attach committed and before its reply. The epoch that
/// was written stays, and the next attach gets a higher one; a crash before the
/// commit stores nothing, so no epoch was ever handed out.
#[test]
fn attach_epoch_rises_across_a_crash_between_the_write_and_the_reply() {
    let f = with(fixture(), "authority", kernel(1));
    let faulted = |name: &str, point: &str| {
        let mut s = attach_as(name, "w1", "driver_a", 1);
        s["fail_point"] = json!(point);
        s
    };
    run(
        json!({"fixture": f.clone(), "steps": [
            attach_as("a1", "w1", "driver_a", 1),
            faulted("lost_reply", "service.after_commit"),
            {"name": "restart", "restart": true},
            attach_as("a3", "w1", "driver_a", 1)
        ]}),
        json!({
            "step_expectations": [
                {"name": "a1", "result": {"driver_epoch": 1, "mode_revision": 1}},
                {"name": "lost_reply", "error_code": "internal"},
                {"name": "a3", "result": {"driver_epoch": 3, "mode_revision": 1}}
            ],
            "attachments": {SWARM: {
                DRV_A: {"attach_epoch": 3, "worker_generation": 1, "kinds": ["paseo"]}
            }},
            "audit_counts": {"driver.attached": 3}
        }),
    );
    for point in [
        "store.attach.after_cas",
        "store.attach.after_audit",
        "store.attach.commit",
    ] {
        run(
            json!({"fixture": f.clone(), "steps": [
                attach_as("a1", "w1", "driver_a", 1),
                faulted("crash", point),
                {"name": "restart", "restart": true},
                attach_as("a2", "w1", "driver_a", 1)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "crash", "error_code": "internal"},
                    {"name": "a2", "result": {"driver_epoch": 2, "mode_revision": 1}}
                ],
                "attachments": {SWARM: {
                    DRV_A: {"attach_epoch": 2, "worker_generation": 1, "kinds": ["paseo"]},
                    DRV_B: null
                }}
            }),
        );
    }
}

/// H1-2: a lease taken by an attachment that was superseded before a restart is
/// refused after the restart, when the same principal has attached again: the
/// stored epochs never restart from the beginning, so the old lease cannot look
/// current.
#[test]
fn a_superseded_attachments_lease_is_refused_after_a_restart() {
    let f = with(fixture(), "authority", kernel(1));
    let report = |name: &str, conn: &str| {
        json!({"name": name, "connection": conn, "caller": "driver_a", "method": "driver.report",
            "params": {"delivery_id": DLV, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}})
    };
    run(
        json!({"fixture": f, "steps": [
            attach_as("a1", "w1", "driver_a", 1),
            {"name": "leased", "connection": "w1", "caller": "driver_a", "method": "driver.lease", "params": {}},
            attach_as("a2", "w2", "driver_a", 1),
            {"name": "restart", "restart": true},
            attach_as("a3", "w1", "driver_a", 1),
            report("old_lease_w1", "w1"),
            report("old_lease_other", "w2")
        ]}),
        json!({
            "step_expectations": [
                {"name": "leased", "leases": [DLV]},
                {"name": "a3", "result": {"driver_epoch": 3, "mode_revision": 1}},
                {"name": "old_lease_w1", "error_code": "conflict", "error_reason": "epoch_advanced"},
                {"name": "old_lease_other", "error_code": "conflict", "error_reason": "not_attached"}
            ],
            "attachments": {SWARM: {
                DRV_A: {"attach_epoch": 3, "worker_generation": 1, "kinds": ["paseo"]}
            }},
            "delivery_states": {DLV: {"lease_epoch": 1}}
        }),
    );
}

#[test]
fn managed_native_refuses_driver_work_at_every_version() {
    let f = with(
        fixture(),
        "authority",
        json!({SWARM: {"authority": "native", "native_mode": "shadow", "mode_revision": 2}}),
    );
    let send = |name: &str, version: &str| {
        json!({"name": name, "version": version, "caller": "driver_a", "method": "message.send", "params": {
            "swarm_id": SWARM, "from": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
            "to": "bob", "thread_id": "t1", "summary": "s", "body": "b", "idempotency_key": format!("k-{name}")}})
    };
    run(
        json!({"fixture": f, "steps": [
            send("low", "0.2"),
            send("high", "0.3"),
            {"name": "lease", "caller": "driver_a", "method": "driver.lease", "params": {}},
            {"name": "op_read", "version": "0.2", "method": "message.list", "params": {"swarm_id": SWARM}},
            {"name": "op_policy", "method": "policy.get", "params": {"swarm_id": SWARM}},
            attach("attach", "w", 1, 2)
        ]}),
        json!({"step_expectations": [
            {"name": "low", "error_code": "forbidden", "error_data_absent": true},
            {"name": "high", "error_code": "conflict", "error_reason": "not_kernel_primary"},
            {"name": "lease", "result": {"leases": []}},
            {"name": "op_read", "result_has": ["messages"]},
            {"name": "op_policy", "result_fields": {"revision": 1}},
            {"name": "attach", "error_code": "conflict", "error_reason": "not_kernel_primary"}
        ]}),
    );
}

#[test]
fn missing_or_unreadable_authority_fails_closed() {
    for bad in [json!({"missing": true}), json!({"unreadable": true})] {
        let f = with(fixture(), "authority", json!({SWARM: bad}));
        run(
            json!({"fixture": f, "steps": [
                {"name": "get", "method": "policy.get", "params": {"swarm_id": SWARM}},
                {"name": "low", "version": "0.2", "method": "policy.get", "params": {"swarm_id": SWARM}},
                {"name": "mode", "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}},
                {"name": "list", "method": "swarm.list", "params": {}},
                {"name": "lease", "caller": "driver_a", "method": "driver.lease", "params": {}}
            ]}),
            json!({"step_expectations": [
                {"name": "get", "error_code": "corrupt_store"},
                {"name": "low", "error_code": "corrupt_store"},
                {"name": "mode", "error_code": "corrupt_store"},
                {"name": "list", "error_code": "corrupt_store"},
                {"name": "lease", "result": {"leases": []}}
            ]}),
        );
    }
}

#[test]
fn attach_write_faults_leave_no_trace() {
    let f = with(fixture(), "authority", kernel(1));
    for point in [
        "store.attach",
        "store.attach.after_cas",
        "store.attach.after_audit",
        "store.attach.commit",
    ] {
        run(
            json!({"fixture": f.clone(), "steps": [
                {"name": "a", "fail_point": point, "connection": "w", "caller": "driver_a",
                    "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
                    "expected_mode_revision": 1, "operation_id": "op-a"}},
                {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "binding": {"kind": "paseo", "agent_id": "agent-1"}, "operation_id": "b1"}},
                attach("retry", "w", 1, 1)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "a", "error_code": "internal"},
                    {"name": "bind", "error_code": "conflict", "error_reason": "not_attached"},
                    {"name": "retry", "result": {"driver_epoch": 1, "mode_revision": 1}}
                ],
                "authority": {SWARM: {"driver_epoch": 1, "worker_generation": 1}},
                "audit_counts": {"driver.attached": 1}
            }),
        );
    }
}

#[test]
fn shadow_window_open_on_a_kernel_swarm_is_not_native() {
    let f = with(fixture(), "authority", kernel(1));
    run(
        json!({"fixture": f, "steps": [
            {"name": "open", "method": "paseo.shadow.window.open", "params": {"swarm_id": SWARM,
                "observer": "obs_0123456789ABCDEFGHJKMNPQRS", "operation_id": "w1", "policy_revision": 1,
                "control_revision": 0, "mode_revision": 1,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true, "members_sandboxed": true}}}
        ]}),
        json!({"step_expectations": [
            {"name": "open", "error_code": "conflict", "error_reason": "not_native"}
        ]}),
    );
}

// ------------------------------------------------ event routing tags (P3-11a)

fn send_on(name: &str, conn: Option<&str>) -> Value {
    let s = json!({"name": name, "caller": "driver_a", "method": "message.send", "params": {
        "swarm_id": SWARM, "from": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
        "to": "bob", "thread_id": "t1", "summary": "s", "body": "b",
        "idempotency_key": format!("k-{name}")}});
    match conn {
        Some(conn) => with(s, "connection", json!(conn)),
        None => s,
    }
}

/// SPEC §14.1 (Lead ruling #1647 R2): the service tags each event with the lowest
/// negotiated version that may receive it, from the authority of the Swarm it is
/// about: 0.1 for a `native` Swarm, 0.3 for a `kernel` Swarm. (The transport
/// filters on the tag alone; see `swarm-kernel-transport` `receives`.)
#[test]
fn events_are_tagged_by_the_swarms_authority() {
    run(
        json!({"fixture": fixture(), "steps": [send_on("native", None)]}),
        json!({"step_expectations": [{"name": "native",
            "event_versions": ["message.state 0.1", "delivery.available 0.1", "inbox.available"]}]}),
    );
    run(
        json!({"fixture": with(fixture(), "authority", kernel(1)), "steps": [
            attach("a", "w", 1, 1),
            send_on("kernel", Some("w"))
        ]}),
        json!({"step_expectations": [{"name": "kernel",
            "event_versions": ["message.state 0.3", "delivery.available 0.3", "inbox.available"]}]}),
    );
}

/// `delivery.available` stays paced per driver (one per interval); a hint that
/// covers work in a `native` Swarm reaches every version (tag 0.1), one that covers
/// only `kernel` work reaches 0.3 connections only. Here `driver_a` serves the
/// `kernel` Swarm and a `native` one (OTHER), where binding a session raises a
/// native hint. `inbox.available` has its own pace, one per interval and member: the
/// message of `k2` is announced with that of `k3`.
#[test]
fn delivery_available_tags_follow_the_pending_work() {
    let mut f = with(fixture(), "authority", kernel(1));
    f["principals"]["operator"]["scopes"] = json!([SWARM, OTHER]);
    f["principals"]["driver_a"]["scopes"] = json!([SWARM, OTHER]);
    let policy = f["policy"].clone();
    run(
        json!({"fixture": f, "steps": [
            attach("a", "w", 1, 1),
            send_on("k1", Some("w")),
            send_on("k2", Some("w")),
            {"name": "k3", "advance_ms": 100, "connection": "w", "caller": "driver_a",
                "method": "message.send", "params": send_on("k3", None)["params"]},
            {"name": "policy", "caller": "operator", "method": "policy.commit", "params": {
                "swarm_id": OTHER, "expected_revision": 0,
                "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy,
                "operation_id": "pc-other"}},
            {"name": "bind", "caller": "driver_a", "method": "session.bind", "params": {
                "swarm_id": OTHER, "member_id": "alice",
                "binding": {"kind": "paseo", "agent_id": "agent-o"}, "operation_id": "b-other"}},
            {"name": "k4", "advance_ms": 100, "connection": "w", "caller": "driver_a",
                "method": "message.send", "params": send_on("k4", None)["params"]}
        ]}),
        json!({"step_expectations": [
            {"name": "k1", "event_versions":
                ["message.state 0.3", "delivery.available 0.3", "inbox.available"]},
            {"name": "k2", "event_versions": ["message.state 0.3"]},
            {"name": "k3", "event_versions":
                ["message.state 0.3", "delivery.available 0.3", "inbox.available"]},
            {"name": "bind", "event_versions": []},
            {"name": "k4", "event_versions":
                ["message.state 0.3", "delivery.available 0.1", "inbox.available"]}
        ]}),
    );
}

/// P3-11b item 1 (pins the 11a change; Lead #1686): `driver.occupancy` raises a
/// delivery hint only for the Swarms of current idle sessions. A stale entry (bob's
/// session at an epoch that is not current) raises none; the current idle entry
/// does; the queued delivery is leased either way (`driver.lease` is authoritative).
#[test]
fn only_a_current_idle_occupancy_entry_raises_a_delivery_hint() {
    let f = with(fixture(), "authority", kernel(1));
    let occupancy = |name: &str, epoch: u64| {
        json!({"name": name, "advance_ms": 100, "connection": "w", "caller": "driver_a",
            "method": "driver.occupancy", "params": {"sessions": [{"session":
                {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": epoch},
                "state": "idle"}]}})
    };
    let lease = json!({"name": "lease", "connection": "w", "caller": "driver_a",
        "method": "driver.lease", "params": {}});
    run(
        json!({"fixture": f.clone(), "steps": [
            attach("a", "w", 1, 1),
            occupancy("stale", 2),
            occupancy("current", 1),
            lease.clone()
        ]}),
        json!({"step_expectations": [
            {"name": "stale", "event_versions": []},
            {"name": "current", "event_versions": ["delivery.available 0.3"]},
            {"name": "lease", "leases": [DLV]}
        ]}),
    );
    // Only stale entries: still no hint, and the delivery is leased all the same.
    run(
        json!({"fixture": f, "steps": [
            attach("a", "w", 1, 1),
            occupancy("stale", 2),
            occupancy("stale_again", 7),
            lease
        ]}),
        json!({"step_expectations": [
            {"name": "stale", "event_versions": []},
            {"name": "stale_again", "event_versions": []},
            {"name": "lease", "leases": [DLV]}
        ]}),
    );
}
