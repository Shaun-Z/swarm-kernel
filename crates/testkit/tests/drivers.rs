//! H1-2c: several driver principals attached to one `kernel` Swarm (SPEC §15.4),
//! through the step runner on both store backends, without Paseo: per-principal
//! attachments and fencing, declared binding kinds, ownership, both binding shapes,
//! `binding_in_use`, the attachment limit and availability on attach.

use serde_json::{Value, json};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
const D_TO_BOB: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
const D_TO_ALICE: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
const S_LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
const S_ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
const S_BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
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

fn message(seq: u64, from: &str, to: &str) -> Value {
    json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
        "thread_id": "t1", "summary": "s", "body": "b",
        "from_member_id": from, "to_member_id": to, "admitted_at_utc_ms": NOW})
}

fn queued(id: &str, seq: u64) -> Value {
    json!({"delivery_id": id,
        "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
        "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
        "expires_at_utc_ms": NOW + 1_800_000})
}

/// A `kernel` Swarm at mode revision 1 with `lead` and `alice` bound by `driver_a`
/// and `bob` bound by `driver_b`; one queued message alice → bob and one bob → alice.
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
            "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM]},
            "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM],
                "capabilities": ["ack", "lifecycle"]},
            "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "capabilities": ["ack"]}
        },
        "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
        "sessions": [
            {"session_id": S_LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
            {"session_id": S_ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
            {"session_id": S_BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}
        ],
        "messages": [message(1, "alice", "bob"), message(2, "bob", "alice")],
        "deliveries": [queued(D_TO_BOB, 1), queued(D_TO_ALICE, 2)]
    })
}

/// A 0.3 attach (`expected_mode_revision`, kind `paseo`).
fn attach(name: &str, conn: &str, caller: &str, generation: u64) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "driver.attach",
        "params": {"swarm_id": SWARM, "worker_generation": generation,
                   "expected_mode_revision": 1, "operation_id": format!("op-{name}")}})
}

/// A 0.4 attach (`binding_kinds`, no mode revision).
fn attach_kinds(name: &str, conn: &str, caller: &str, generation: u64, kinds: Value) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "driver.attach",
        "params": {"swarm_id": SWARM, "worker_generation": generation,
                   "binding_kinds": kinds, "operation_id": format!("op-{name}")}})
}

fn lease(name: &str, conn: &str, caller: &str) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "driver.lease",
        "params": {}})
}

fn report(name: &str, conn: &str, caller: &str, delivery: &str) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "driver.report",
        "params": {"delivery_id": delivery, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}})
}

/// Each principal holds its own attachment; neither supersedes the other, and each
/// leases only the deliveries of sessions it owns. A lower worker generation of
/// another principal is no `stale_worker` (the rule is per principal).
#[test]
fn two_drivers_attach_side_by_side_and_lease_only_their_own_sessions() {
    run(
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a", 5),
            lease("lease_a", "w", "driver_a"),
            attach("b1", "x", "driver_b", 1),
            lease("lease_b", "x", "driver_b"),
            // Driver B's attach left A's lease alone: A reports on it.
            report("report_a", "w", "driver_a", D_TO_ALICE),
            // Nobody reports on the other's lease.
            report("report_cross", "w", "driver_a", D_TO_BOB),
            report("report_b", "x", "driver_b", D_TO_BOB)
        ]}),
        json!({
            "step_expectations": [
                {"name": "a1", "result": {"driver_epoch": 1, "mode_revision": 1}},
                {"name": "lease_a", "leases": [D_TO_ALICE]},
                {"name": "b1", "result": {"driver_epoch": 2, "mode_revision": 1}},
                {"name": "lease_b", "leases": [D_TO_BOB]},
                {"name": "report_a", "result_fields": {"state": "handed_off"}},
                {"name": "report_cross", "error_code": "not_found"},
                {"name": "report_b", "result_fields": {"state": "handed_off"}}
            ],
            "authority": {SWARM: {"driver_epoch": 2, "worker_generation": 5}},
            "attachments": {SWARM: {
                DRV_A: {"attach_epoch": 1, "worker_generation": 5, "kinds": ["paseo"]},
                DRV_B: {"attach_epoch": 1, "worker_generation": 1, "kinds": ["paseo"]}
            }},
            "audit_counts": {"driver.attached": 2, "driver.attach.stale_worker": 0,
                "delivery.lapsed": 0}
        }),
    );
}

/// The end of one principal's connection lapses its leases only (SPEC §15.4
/// "Fencing per driver"); a reattach of the same principal on another connection
/// revokes its earlier attachment, and that one's reports get `epoch_advanced`.
#[test]
fn closing_or_reattaching_fences_one_principal_only() {
    run(
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a", 1),
            attach("b1", "x", "driver_b", 1),
            lease("lease_a", "w", "driver_a"),
            lease("lease_b", "x", "driver_b"),
            {"name": "close_a", "close": "w"},
            report("report_b", "x", "driver_b", D_TO_BOB),
            attach("a2", "w2", "driver_a", 1),
            report("old_a", "w2", "driver_a", D_TO_ALICE),
            attach("b2", "x2", "driver_b", 1),
            report("revoked_b", "x", "driver_b", D_TO_BOB)
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_a", "leases": [D_TO_ALICE]},
                {"name": "lease_b", "leases": [D_TO_BOB]},
                {"name": "report_b", "result_fields": {"state": "handed_off"}},
                {"name": "old_a", "error_code": "conflict", "error_reason": "epoch_advanced"},
                {"name": "revoked_b", "error_code": "conflict",
                    "error_reason": "attachment_revoked"}
            ],
            "delivery_states": {
                D_TO_ALICE: {"state": "uncertain", "outcome_unknown": true},
                D_TO_BOB: {"state": "handed_off"}
            },
            "attachments": {SWARM: {
                DRV_A: {"attach_epoch": 2, "worker_generation": 1, "kinds": ["paseo"]},
                DRV_B: {"attach_epoch": 2, "worker_generation": 1, "kinds": ["paseo"]}
            }},
            "audit_counts": {"delivery.lapsed": 1}
        }),
    );
}

/// The 0.4 attach shape and its kinds (SPEC §15.4): sessions of a kind the current
/// attachment did not declare wait, and their owner cannot attest them; a reattach
/// that declares the kind again continues. An existing session keeps its owner.
#[test]
fn sessions_of_an_undeclared_kind_wait_for_their_owner() {
    let send_as_bob = |name: &str| {
        json!({"name": name, "connection": "x", "caller": "driver_b", "method": "message.send",
            "params": {"swarm_id": SWARM, "from": {"session_id": S_BOB, "epoch": 1},
                "to": "alice", "thread_id": "t1", "summary": "s", "body": "b",
                "idempotency_key": format!("k-{name}")}})
    };
    run(
        json!({"fixture": fixture(), "steps": [
            attach_kinds("b1", "x", "driver_b", 1, json!(["acme.chat"])),
            lease("nothing", "x", "driver_b"),
            send_as_bob("hidden"),
            attach_kinds("b2", "x", "driver_b", 1, json!(["acme.chat", "paseo"])),
            lease("leased", "x", "driver_b"),
            send_as_bob("visible")
        ]}),
        json!({
            "step_expectations": [
                {"name": "b1", "result": {"driver_epoch": 1, "mode_revision": 1}},
                {"name": "nothing", "result": {"leases": []}},
                {"name": "hidden", "error_code": "not_found"},
                {"name": "leased", "leases": [D_TO_BOB]},
                {"name": "visible", "result_has": ["message_id"]}
            ],
            "attachments": {SWARM: {
                DRV_B: {"attach_epoch": 2, "worker_generation": 1,
                    "kinds": ["acme.chat", "paseo"]}
            }}
        }),
    );
}

/// `binding_kinds` holds 1–8 distinct kinds, never `none`; an attach names either
/// the 0.4 kinds or the 0.3 mode revision. A refused attach stores nothing.
#[test]
fn attach_kinds_are_checked_before_anything_is_written() {
    let nine: Vec<String> = (0..9).map(|i| format!("k{i}")).collect();
    let mut steps = Vec::new();
    for (name, kinds) in [
        ("empty", json!([])),
        ("none", json!(["none"])),
        ("twice", json!(["paseo", "paseo"])),
        ("nine", json!(nine)),
        ("pattern", json!(["Not-A-Kind"])),
    ] {
        steps.push(attach_kinds(name, "x", "driver_b", 1, kinds));
    }
    steps.push(
        json!({"name": "neither", "connection": "x", "caller": "driver_b",
        "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
            "operation_id": "op-neither"}}),
    );
    let refused: Vec<Value> = ["empty", "none", "twice", "nine", "pattern", "neither"]
        .iter()
        .map(|n| json!({"name": n, "error_code": "invalid_params"}))
        .collect();
    run(
        json!({"fixture": fixture(), "steps": steps}),
        json!({
            "step_expectations": refused,
            "authority": {SWARM: {"driver_epoch": 0}},
            "attachments": {SWARM: {DRV_B: null}},
            "audit_counts": {"driver.attached": 0}
        }),
    );
}

/// `session.bind` (SPEC §15.4): both binding shapes are accepted; a kind the
/// attachment did not declare is `forbidden` / `binding_kind_undeclared`; a
/// `(kind, handle)` that is another current session's binding of the same owner is
/// `conflict` / `binding_in_use`, while another owner's equal handle is its own
/// namespace.
#[test]
fn bind_checks_the_declared_kind_and_the_owners_handles() {
    let mut f = fixture();
    f["intents"] = json!([{"intent_id": INTENT, "kind": "create", "member_id": "alice",
        "origin": "apply", "replay_key": "rk-alice", "state": "pending",
        "launch_digest": format!("sha256:{}", "11".repeat(32)),
        "prompt_digest": format!("sha256:{}", "22".repeat(32))}]);
    let bind = |name: &str, binding: Value| {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "session.bind",
            "params": {"swarm_id": SWARM, "member_id": "alice", "binding": binding,
                "operation_id": format!("b-{name}"), "intent_id": INTENT}})
    };
    run(
        json!({"fixture": f, "steps": [
            attach("a1", "w", "driver_a", 1),
            {"name": "intents", "connection": "w", "caller": "driver_a",
                "method": "driver.intents", "params": {"swarm_id": SWARM}},
            bind("undeclared", json!({"kind": "acme.chat", "handle": "h-1"})),
            bind("lead_handle", json!({"kind": "paseo", "agent_id": "fixture-agent-lead"})),
            // Bob's handle belongs to driver B's namespace.
            bind("bobs_handle", json!({"kind": "paseo", "handle": "fixture-agent-bob"}))
        ]}),
        json!({
            "step_expectations": [
                {"name": "intents", "result_fields": {"intents.0.intent_id": INTENT}},
                {"name": "undeclared", "error_code": "forbidden",
                    "error_reason": "binding_kind_undeclared"},
                {"name": "lead_handle", "error_code": "conflict",
                    "error_reason": "binding_in_use"},
                {"name": "bobs_handle", "result_has": ["session"]}
            ]
        }),
    );
}

/// At most 16 principals are attached to a Swarm at once (`busy` beyond, SPEC
/// §15.4); a closed attachment frees its place.
#[test]
fn a_swarm_holds_at_most_sixteen_attachments() {
    let mut f = fixture();
    let label = |i: usize| format!("d{i:02}");
    for i in 0..17 {
        f["principals"][label(i)] = json!({"kind": "driver",
            "id": format!("drv_{i:02}23456789ABCDEFGHJKMNPQRS"), "scopes": [SWARM],
            "capabilities": ["ack"]});
    }
    let mut steps: Vec<Value> = (0..17)
        .map(|i| attach(&format!("a{i}"), &format!("c{i}"), &label(i), 1))
        .collect();
    steps.push(json!({"name": "close", "close": "c0"}));
    steps.push(attach("again", "c16", &label(16), 1));
    run(
        json!({"fixture": f, "steps": steps}),
        json!({"step_expectations": [
            {"name": "a15", "result_has": ["driver_epoch"]},
            {"name": "a16", "error_code": "busy"},
            {"name": "again", "result_has": ["driver_epoch"]}
        ]}),
    );
}

/// An attach without the `availability` capability ends only the records of members
/// whose current session that principal owns (SPEC §15.4 "Availability on attach").
#[test]
fn availability_on_attach_ends_only_the_owners_members() {
    let records = json!({"alice": {"state": "unavailable"}, "bob": {"state": "unavailable"}});
    let mut f = fixture();
    f["availability"] = records;
    run(
        json!({"fixture": f, "steps": [attach("b1", "x", "driver_b", 1)]}),
        json!({
            "availability": {"alice": {"state": "unavailable"}, "bob": null},
            "audit_counts": {"member.available": 1}
        }),
    );
}
