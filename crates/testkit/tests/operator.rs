//! The operator grant gate (SPEC §12.4) through the phase-3 step runner, on both
//! store backends: which requests need a grant, the uniform refusal, consumption
//! before execution, read grants, restart purge and the recorded `auth_method`.

use serde_json::{Value, json};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
const G1: &str = "grt_0101010101010101010101010101010101010101010101010101010101010101";
const G2: &str = "grt_0202020202020202020202020202020202020202020202020202020202020202";
const NOW: u64 = 1_700_000_000_000;

fn run(input: Value, expected: Value) {
    let v = Vector {
        path: "inline.json".into(),
        id: "inline".into(),
        applies_to: "kernel".into(),
        area: "operator".into(),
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

/// An operator scoped to two Swarms, a driver, and one `uncertain` delivery that
/// `delivery.resolve` (a gated operation) can abandon.
fn fixture() -> Value {
    json!({
        "clock": {"now_utc_ms": NOW},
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
            "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER], "capabilities": ["ext.paseo"]},
            "operator_b": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]},
            "driver": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM]}
        },
        "messages": [{
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
            "thread_id": "t1", "summary": "s", "body": "b",
            "from_member_id": "alice", "to_member_id": "bob",
            "admitted_at_utc_ms": NOW
        }],
        "deliveries": [{
            "delivery_id": DLV,
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
            "state": "uncertain", "outcome_unknown": false, "lease_epoch": 1, "lease_open": false,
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

fn resolve_params(op: &str) -> Value {
    json!({"swarm_id": SWARM, "delivery_id": DLV, "action": "abandon", "operation_id": op})
}

fn resolve(name: &str, op: &str) -> Value {
    json!({"name": name, "caller": "operator", "method": "delivery.resolve", "params": resolve_params(op)})
}

/// A usable operation grant for exactly `resolve(_, op)`.
fn grant_for(op: &str) -> Value {
    json!({"operator": "operator", "kind": "operation", "method": "delivery.resolve",
        "swarm_id": SWARM, "operation_id": op,
        "request": {"method": "delivery.resolve", "params": resolve_params(op)}})
}

fn passphrase() -> Value {
    with(fixture(), "passphrases", json!(["operator"]))
}

#[test]
fn an_operator_without_a_passphrase_on_a_native_swarm_needs_no_grant() {
    run(
        json!({"fixture": fixture(), "steps": [resolve("r", "res-1")]}),
        json!({
            "step_expectations": [{"name": "r", "result_fields": {"state": "failed"}}],
            "operation_auth": [{"caller": "operator", "method": "delivery.resolve",
                "operation_id": "res-1", "auth_method": "token", "grant_id": null}]
        }),
    );
}

#[test]
fn a_passphrase_operator_needs_a_grant_and_consumes_it_once() {
    let f = with(passphrase(), "grants", json!([grant_for("res-1")]));
    run(
        json!({"fixture": f, "steps": [
            resolve("without", "res-0"),
            {"name": "low", "version": "0.2", "caller": "operator", "method": "delivery.resolve",
                "params": resolve_params("res-0")},
            resolve("with", "res-1"),
            // A retry of the committed operation replays it and needs no grant.
            resolve("retry", "res-1"),
            // Other operators are unaffected: they have no passphrase.
            {"name": "other_operator", "caller": "operator_b", "method": "policy.get",
                "params": {"swarm_id": SWARM}}
        ]}),
        json!({
            "step_expectations": [
                {"name": "without", "error_code": "forbidden", "error_reason": "approval_required"},
                {"name": "low", "error_code": "forbidden", "error_data_absent": true},
                {"name": "with", "result_fields": {"state": "failed"}},
                {"name": "retry", "same_result_as": "with"},
                {"name": "other_operator", "result_fields": {"revision": 1}}
            ],
            "grants": {G1: {"consumed": true}},
            "operation_auth": [{"caller": "operator", "method": "delivery.resolve",
                "operation_id": "res-1", "auth_method": "token+passphrase", "grant_id": G1}],
            "audit_counts": {"operator.grant.consumed": 1}
        }),
    );
}

#[test]
fn every_unusable_grant_gets_the_same_refusal_and_stays_unconsumed() {
    let base = grant_for("res-1");
    let variant = |patch: Value| {
        let mut g = base.clone();
        for (k, v) in patch.as_object().into_iter().flatten() {
            g[k.as_str()] = v.clone();
        }
        g
    };
    let cases: Vec<Value> = [
        ("expired", json!({"issued_at_ms": NOW - 400_000, "expires_at_ms": NOW - 100_000})),
        ("future_issued", json!({"issued_at_ms": NOW + 1_000, "expires_at_ms": NOW + 2_000})),
        ("over_long", json!({"issued_at_ms": NOW - 1_000, "expires_at_ms": NOW - 1_000 + 900_001})),
        ("consumed", json!({"consumed_at_ms": NOW - 1})),
        ("foreign_instance", json!({"kernel_instance_id": "inst_1123456789ABCDEFGHJKMNPQRS"})),
        ("foreign_node", json!({"node_id": "node_1123456789ABCDEFGHJKMNPQRS"})),
        ("other_request", json!({"request": {"method": "delivery.resolve",
            "params": {"swarm_id": SWARM, "delivery_id": DLV, "action": "requeue", "operation_id": "res-1"}}})),
        ("other_operator", json!({"operator": "operator_b"})),
        ("read_kind", json!({"kind": "read", "request": null, "operation_id": null})),
    ]
    .into_iter()
    .map(|(name, patch)| {
        let mut g = variant(patch);
        if g["request"].is_null() {
            g.as_object_mut().map(|o| o.remove("request"));
            g.as_object_mut().map(|o| o.remove("operation_id"));
        }
        let mut f = passphrase();
        f["passphrases"] = json!(["operator", "operator_b"]);
        json!({
            "name": name,
            "fixture": {"passphrases": f["passphrases"], "grants": [g]},
            "steps": [resolve("r", "res-1")],
            "expected": {
                "step_expectations": [{"name": "r", "error_code": "forbidden", "error_reason": "approval_required"}],
                "delivery_states": {DLV: {"state": "uncertain"}}
            }
        })
    })
    .collect();
    run(
        json!({"fixture": fixture(), "cases": cases}),
        json!({"all_cases_match": true}),
    );
}

#[test]
fn a_grant_is_consumed_before_execution_and_stays_consumed_on_failure() {
    // A requeue without accept_duplicate is refused after the grant is consumed;
    // the same request then needs a new approval.
    let params = json!({"swarm_id": SWARM, "delivery_id": DLV, "action": "requeue", "operation_id": "res-q"});
    let f = with(
        passphrase(),
        "grants",
        json!([{"operator": "operator", "kind": "operation", "method": "delivery.resolve",
            "swarm_id": SWARM, "operation_id": "res-q",
            "request": {"method": "delivery.resolve", "params": params}}]),
    );
    run(
        json!({"fixture": f, "steps": [
            {"name": "fails", "caller": "operator", "method": "delivery.resolve", "params": params},
            {"name": "again", "caller": "operator", "method": "delivery.resolve", "params": params}
        ]}),
        json!({
            "step_expectations": [
                {"name": "fails", "error_code": "conflict"},
                {"name": "again", "error_code": "forbidden", "error_reason": "approval_required"}
            ],
            "grants": {G1: {"consumed": true}},
            "delivery_states": {DLV: {"state": "uncertain"}}
        }),
    );
}

#[test]
fn switched_swarms_gate_every_operator() {
    for authority in [
        json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1}),
        json!({"authority": "native", "native_mode": "shadow", "mode_revision": 2}),
    ] {
        let f = with(fixture(), "authority", json!({SWARM: authority}));
        let f = with(f, "grants", json!([grant_for("res-1")]));
        run(
            json!({"fixture": f, "steps": [resolve("without", "res-0"), resolve("with", "res-1")]}),
            json!({
                "step_expectations": [
                    {"name": "without", "error_code": "forbidden", "error_reason": "approval_required"},
                    {"name": "with", "result_fields": {"state": "failed"}}
                ],
                "operation_auth": [{"caller": "operator", "method": "delivery.resolve",
                    "operation_id": "res-1", "auth_method": "token+passphrase", "grant_id": G1}]
            }),
        );
    }
}

#[test]
fn read_grants_cover_the_read_set_of_one_swarm_and_are_multi_use() {
    let read = |swarm: &str| json!({"operator": "operator", "kind": "read", "method": "paseo.shadow.windows", "swarm_id": swarm});
    let windows = |name: &str, swarm: &str| json!({"name": name, "caller": "operator", "method": "paseo.shadow.windows", "params": {"swarm_id": swarm}});
    let f = with(passphrase(), "grants", json!([read(SWARM)]));
    run(
        json!({"fixture": f, "steps": [
            windows("first", SWARM),
            windows("second", SWARM),
            {"name": "stages", "caller": "operator", "method": "paseo.shadow.stages", "params": {"swarm_id": SWARM}},
            windows("other_swarm", OTHER),
            // A read grant never authorizes an operation.
            resolve("write", "res-1"),
            {"name": "unknown_swarm", "caller": "operator", "method": "paseo.shadow.windows",
                "params": {"swarm_id": "swarm_7123456789ABCDEFGHJKMNPQRS"}}
        ]}),
        json!({
            "step_expectations": [
                {"name": "first", "result_has": ["windows"]},
                {"name": "second", "result_has": ["windows"]},
                {"name": "stages", "result_has": ["stages"]},
                {"name": "other_swarm", "error_code": "forbidden", "error_reason": "approval_required"},
                {"name": "write", "error_code": "forbidden", "error_reason": "approval_required"},
                {"name": "unknown_swarm", "error_code": "forbidden", "error_reason": "approval_required"}
            ],
            "grants": {G1: {"consumed": false}}
        }),
    );
}

#[test]
fn a_restart_purges_grants_of_the_previous_instance() {
    let f = with(passphrase(), "grants", json!([grant_for("res-1")]));
    run(
        json!({"fixture": f, "steps": [
            {"name": "restart", "restart": true},
            resolve("r", "res-1")
        ]}),
        json!({
            "step_expectations": [
                {"name": "r", "error_code": "forbidden", "error_reason": "approval_required"}
            ],
            "grants": {G1: {"exists": false}},
            "audit_counts": {"operator.grant.purged": 1}
        }),
    );
}

#[test]
fn register_by_a_passphrase_operator_needs_a_grant() {
    let params = json!({"locator": "/p", "team_id": "team-x", "operation_id": "reg-1"});
    let f = with(
        passphrase(),
        "grants",
        json!([{"operator": "operator", "kind": "operation", "method": "paseo.swarm.register",
            "operation_id": "reg-1", "request": {"method": "paseo.swarm.register", "params": params}}]),
    );
    run(
        json!({"fixture": f, "steps": [
            {"name": "without", "caller": "operator", "method": "paseo.swarm.register",
                "params": {"locator": "/p", "team_id": "team-x", "operation_id": "reg-0"}},
            {"name": "with", "caller": "operator", "method": "paseo.swarm.register", "params": params},
            {"name": "no_passphrase", "caller": "operator_b", "method": "paseo.swarm.register",
                "params": {"locator": "/q", "team_id": "team-y", "operation_id": "reg-2"}}
        ]}),
        json!({
            "step_expectations": [
                {"name": "without", "error_code": "forbidden", "error_reason": "approval_required"},
                {"name": "with", "result_fields": {"created": true}},
                {"name": "no_passphrase", "result_fields": {"created": true}}
            ],
            "operation_auth": [
                {"caller": "operator", "method": "paseo.swarm.register", "operation_id": "reg-1",
                    "auth_method": "token+passphrase", "grant_id": G1},
                {"caller": "operator_b", "method": "paseo.swarm.register", "operation_id": "reg-2",
                    "auth_method": "token"}
            ]
        }),
    );
}

/// A grant authorizes only the method, Swarm and operation it was issued for, even
/// when its stored digest matches the request: a `paseo.swarm.register` grant (no Swarm)
/// never authorizes `delivery.resolve`, and a grant for another Swarm or another
/// operation_id never matches.
#[test]
fn a_grant_never_authorizes_another_method_swarm_or_operation() {
    let request = json!({"method": "delivery.resolve", "params": resolve_params("res-1")});
    let f = with(
        passphrase(),
        "grants",
        json!([
            {"operator": "operator", "kind": "operation", "method": "paseo.swarm.register",
                "operation_id": "res-1", "request": request},
            {"operator": "operator", "kind": "operation", "method": "delivery.resolve",
                "swarm_id": "swarm_7123456789ABCDEFGHJKMNPQRS", "operation_id": "res-1",
                "request": request},
            {"operator": "operator", "kind": "operation", "method": "delivery.resolve",
                "swarm_id": SWARM, "operation_id": "res-2", "request": request}
        ]),
    );
    run(
        json!({"fixture": f, "steps": [resolve("r", "res-1")]}),
        json!({
            "step_expectations": [
                {"name": "r", "error_code": "forbidden", "error_reason": "approval_required"}
            ],
            "grants": {G1: {"consumed": false}, G2: {"consumed": false},
                "grt_0303030303030303030303030303030303030303030303030303030303030303": {"consumed": false}},
            "audit_counts": {"operator.grant.consumed": 0}
        }),
    );
}

#[test]
fn a_fault_while_consuming_leaves_the_grant_usable_and_runs_nothing() {
    let f = with(
        passphrase(),
        "grants",
        json!([grant_for("res-1"), grant_for("res-1")]),
    );
    for point in [
        "store.grant_consume",
        "store.grant_consume.after_cas",
        "store.grant_consume.commit",
    ] {
        run(
            json!({"fixture": f.clone(), "steps": [
                {"name": "fault", "fail_point": point, "caller": "operator",
                    "method": "delivery.resolve", "params": resolve_params("res-1")},
                resolve("retry", "res-1")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "fault", "error_code": "internal"},
                    {"name": "retry", "result_fields": {"state": "failed"}}
                ],
                "grants": {G1: {"consumed": true}, G2: {"consumed": false}},
                "audit_counts": {"operator.grant.consumed": 1}
            }),
        );
    }
}
