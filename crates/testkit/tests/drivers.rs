//! H1-2c: several driver principals attached to one `kernel` Swarm (SPEC §15.4),
//! through the step runner on both store backends, without Paseo: per-principal
//! attachments and fencing, declared binding kinds, ownership, both binding shapes,
//! `binding_in_use`, the attachment limit and availability on attach. H1-2d:
//! `session.end` and `driver.detach`.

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
                "capabilities": ["ack", "lifecycle", "ext.paseo"]},
            "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM],
                "capabilities": ["ack", "ext.paseo"]}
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
                DRV_B: {"attach_epoch": 2, "worker_generation": 1, "kinds": ["paseo"]}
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
                DRV_A: {"attach_epoch": 3, "worker_generation": 1, "kinds": ["paseo"]},
                DRV_B: {"attach_epoch": 4, "worker_generation": 1, "kinds": ["paseo"]}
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

/// `binding_kinds` holds 1–8 distinct kinds, never `none`; an attach names exactly
/// one of the 0.4 kinds and the 0.3 mode revision (Lead #160 item 4). A refused
/// attach stores nothing.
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
        json!({"name": "both", "connection": "x", "caller": "driver_b",
        "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "expected_mode_revision": 1, "operation_id": "op-both"}}),
    );
    steps.push(
        json!({"name": "neither", "connection": "x", "caller": "driver_b",
        "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
            "operation_id": "op-neither"}}),
    );
    let refused: Vec<Value> = [
        "empty", "none", "twice", "nine", "pattern", "both", "neither",
    ]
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
    // A reset of alice's session, not a create: a create binds only into absence
    // (SPEC §15.8).
    f["intents"] = json!([{"intent_id": INTENT, "kind": "reset", "member_id": "alice",
        "origin": "apply", "replay_key": "rk-alice", "state": "pending",
        "launch_digest": format!("sha256:{}", "11".repeat(32)),
        "prompt_digest": format!("sha256:{}", "22".repeat(32)),
        "expected_session": {"session_id": S_ALICE, "epoch": 1}}]);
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

/// At most 16 attachment records per Swarm (`busy` beyond, SPEC §15.4, Lead #160):
/// a closed attachment's record still counts, and a principal with a record may
/// always reattach. (The restart case is vector `authority/attach-limit`.)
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
    steps.push(attach("reattach", "c0b", &label(0), 1));
    run(
        json!({"fixture": f, "steps": steps}),
        json!({"step_expectations": [
            {"name": "a15", "result_has": ["driver_epoch"]},
            {"name": "a16", "error_code": "busy"},
            {"name": "again", "error_code": "busy"},
            {"name": "reattach", "result_has": ["driver_epoch"]}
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

fn end(name: &str, conn: &str, caller: &str, session: &str, epoch: u64, op: &str) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "session.end",
        "params": {"swarm_id": SWARM, "session": {"session_id": session, "epoch": epoch},
            "reason": "exited", "operation_id": op}})
}

fn detach(name: &str, conn: &str, caller: &str, end_sessions: bool, op: &str) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "driver.detach",
        "params": {"swarm_id": SWARM, "end_sessions": end_sessions, "operation_id": op}})
}

fn send_as(name: &str, conn: &str, caller: &str, session: &str) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": "message.send",
        "params": {"swarm_id": SWARM, "from": {"session_id": session, "epoch": 1},
            "to": "bob", "thread_id": "t1", "summary": "s", "body": "b",
            "idempotency_key": format!("k-{name}")}})
}

fn intent_list(name: &str) -> Value {
    json!({"name": name, "connection": "o", "caller": "operator", "method": "intent.list",
        "params": {"swarm_id": SWARM}})
}

/// `session.end` (SPEC §15.4): only the owner ends a session, named with its exact
/// epoch (`not_found` otherwise). The end is an ordinary operation, a later end of an
/// ended session reports `ended: false`, and the ended session's deliveries wait. A
/// pending `reset` that expects it is `cancelled` / `superseded` in the same
/// transaction ("A session ends").
#[test]
fn only_the_owner_ends_a_session_and_its_pinned_reset_ends_with_it() {
    let mut f = fixture();
    f["intents"] = json!([{"intent_id": INTENT, "kind": "reset", "member_id": "alice",
        "origin": "apply", "replay_key": "rk-alice", "state": "pending",
        "expected_session": {"session_id": S_ALICE, "epoch": 1},
        "launch_digest": format!("sha256:{}", "11".repeat(32)),
        "prompt_digest": format!("sha256:{}", "22".repeat(32))}]);
    let mut changed = end("changed", "w", "driver_a", S_ALICE, 1, "e-1");
    changed["params"]["reason"] = json!("lost");
    run(
        json!({"fixture": f, "steps": [
            attach("a1", "w", "driver_a", 1),
            attach("b1", "x", "driver_b", 1),
            end("not_owner", "x", "driver_b", S_ALICE, 1, "e-b"),
            end("wrong_epoch", "w", "driver_a", S_ALICE, 2, "e-0"),
            end("ended", "w", "driver_a", S_ALICE, 1, "e-1"),
            end("repeat", "w", "driver_a", S_ALICE, 1, "e-1"),
            changed,
            end("again", "w", "driver_a", S_ALICE, 1, "e-2"),
            lease("lease_a", "w", "driver_a"),
            send_as("from_ended", "w", "driver_a", S_ALICE),
            intent_list("intents")
        ]}),
        json!({
            "step_expectations": [
                {"name": "not_owner", "error_code": "not_found"},
                {"name": "wrong_epoch", "error_code": "not_found"},
                {"name": "ended", "result": {"ended": true}},
                {"name": "repeat", "result": {"ended": true}},
                {"name": "changed", "error_code": "conflict"},
                {"name": "again", "result": {"ended": false}},
                {"name": "lease_a", "result": {"leases": []}},
                {"name": "from_ended", "error_code": "conflict"},
                {"name": "intents", "result_fields": {
                    "intents.0.intent_id": INTENT, "intents.0.state": "cancelled"}}
            ],
            "delivery_states": {D_TO_ALICE: {"state": "queued"}},
            "audit_counts": {"session.ended": 1, "intent.superseded": 1},
            "audit_details": {"session.ended": {"includes": [S_ALICE, "reason exited"]}}
        }),
    );
}

/// The next bind after an end continues the member's epochs (SPEC §15.4): a
/// `create` intent is the way back, and the new session is epoch 2.
#[test]
fn a_bind_after_an_end_continues_the_epochs() {
    let mut f = fixture();
    f["intents"] = json!([{"intent_id": INTENT, "kind": "create", "member_id": "alice",
        "origin": "apply", "replay_key": "rk-alice", "state": "pending",
        "launch_digest": format!("sha256:{}", "11".repeat(32)),
        "prompt_digest": format!("sha256:{}", "22".repeat(32))}]);
    run(
        json!({"fixture": f, "steps": [
            attach("a1", "w", "driver_a", 1),
            end("ended", "w", "driver_a", S_ALICE, 1, "e-1"),
            {"name": "intents", "connection": "w", "caller": "driver_a",
                "method": "driver.intents", "params": {"swarm_id": SWARM}},
            {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "alice",
                    "binding": {"kind": "acme.chat", "handle": "h-2"},
                    "operation_id": "b-1", "intent_id": INTENT}}
        ]}),
        json!({
            "step_expectations": [
                {"name": "ended", "result": {"ended": true}},
                {"name": "intents", "result_fields": {"intents.0.intent_id": INTENT}},
                // `acme.chat` is undeclared by this 0.3 attach.
                {"name": "bind", "error_code": "forbidden",
                    "error_reason": "binding_kind_undeclared"}
            ]
        }),
    );
    let mut f = fixture();
    // The intent is routed by its binding kind (SPEC §15.8): this one binds
    // `acme.chat`.
    f["intents"] = json!([{"intent_id": INTENT, "kind": "create", "member_id": "alice",
        "origin": "apply", "replay_key": "rk-alice", "state": "pending",
        "binding_kind": "acme.chat",
        "launch_digest": format!("sha256:{}", "11".repeat(32)),
        "prompt_digest": format!("sha256:{}", "22".repeat(32))}]);
    run(
        json!({"fixture": f, "steps": [
            attach_kinds("a1", "w", "driver_a", 1, json!(["acme.chat", "paseo"])),
            end("ended", "w", "driver_a", S_ALICE, 1, "e-1"),
            {"name": "intents", "connection": "w", "caller": "driver_a",
                "method": "driver.intents", "params": {"swarm_id": SWARM}},
            {"name": "bind", "connection": "w", "caller": "driver_a", "method": "session.bind",
                "params": {"swarm_id": SWARM, "member_id": "alice",
                    "binding": {"kind": "acme.chat", "handle": "h-2"},
                    "operation_id": "b-1", "intent_id": INTENT}},
            lease("lease_a", "w", "driver_a")
        ]}),
        json!({
            "step_expectations": [
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                {"name": "lease_a", "leases": [D_TO_ALICE]}
            ]
        }),
    );
}

/// `driver.detach` (SPEC §15.4) with `end_sessions`: every session the principal owns
/// ends in one transaction, its leases lapse, and the other principal's attachment
/// and leases stay. A repeat returns the stored result after the attachment ended; a
/// new detach on that connection is `not_attached`.
#[test]
fn detach_with_end_sessions_ends_the_owners_sessions_only() {
    let ended = json!({"ended_sessions": [
        {"member_id": "alice", "session": {"session_id": S_ALICE, "epoch": 1}},
        {"member_id": "lead", "session": {"session_id": S_LEAD, "epoch": 1}}
    ]});
    run(
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a", 1),
            attach("b1", "x", "driver_b", 1),
            lease("lease_a", "w", "driver_a"),
            detach("detach", "w", "driver_a", true, "d-1"),
            detach("repeat", "w", "driver_a", true, "d-1"),
            detach("new", "w", "driver_a", true, "d-2"),
            lease("lease_b", "x", "driver_b"),
            report("report_b", "x", "driver_b", D_TO_BOB),
            send_as("from_alice", "w2", "driver_a", S_ALICE)
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_a", "leases": [D_TO_ALICE]},
                {"name": "detach", "result": ended},
                {"name": "repeat", "result": ended},
                {"name": "new", "error_code": "conflict", "error_reason": "not_attached"},
                {"name": "lease_b", "leases": [D_TO_BOB]},
                {"name": "report_b", "result_fields": {"state": "handed_off"}},
                {"name": "from_alice", "error_code": "conflict",
                    "error_reason": "not_attached"}
            ],
            "delivery_states": {
                D_TO_ALICE: {"state": "uncertain", "outcome_unknown": true},
                D_TO_BOB: {"state": "handed_off"}
            },
            "audit_counts": {"session.ended": 2, "driver.detached": 1, "delivery.lapsed": 1}
        }),
    );
}

/// `driver.detach` without `end_sessions` keeps the sessions current and the
/// principal's own: a reattach continues and leases them again.
#[test]
fn detach_without_end_sessions_keeps_the_sessions() {
    run(
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a", 1),
            detach("detach", "w", "driver_a", false, "d-1"),
            lease("detached", "w", "driver_a"),
            attach("a2", "w2", "driver_a", 1),
            lease("lease_a", "w2", "driver_a")
        ]}),
        json!({
            "step_expectations": [
                {"name": "detach", "result": {"ended_sessions": []}},
                {"name": "lease_a", "leases": [D_TO_ALICE]}
            ],
            "audit_counts": {"session.ended": 0, "driver.detached": 1}
        }),
    );
}

/// Acts that only remove power stay open whatever the attachment declares (SPEC
/// §15.4): `session.end` and `driver.detach` of a session of a dropped kind.
#[test]
fn ending_works_for_a_kind_the_attachment_dropped() {
    run(
        json!({"fixture": fixture(), "steps": [
            attach_kinds("a1", "w", "driver_a", 1, json!(["acme.chat"])),
            end("ended", "w", "driver_a", S_ALICE, 1, "e-1"),
            detach("detach", "w", "driver_a", true, "d-1")
        ]}),
        json!({
            "step_expectations": [
                {"name": "ended", "result": {"ended": true}},
                {"name": "detach", "result": {"ended_sessions": [
                    {"member_id": "lead", "session": {"session_id": S_LEAD, "epoch": 1}}
                ]}}
            ],
            "audit_counts": {"session.ended": 2}
        }),
    );
}

fn owner(driver: &str, attached: bool) -> Value {
    json!({"owner": driver, "owner_attached": attached})
}

fn driver_row(id: &str, attached: bool, epoch: u64, kinds: Value) -> Value {
    json!({"driver_id": id, "attached": attached, "attach_epoch": epoch,
        "worker_generation": 1, "binding_kinds": kinds})
}

/// The 0.4 `swarm.status` ownership fields (SPEC §15.4 "A detached driver", §15.11),
/// through the internal accessor until H1-7 puts them on the wire (Lead #154): each
/// member's owner, whether that owner is attached and declares the session's kind,
/// and one row per stored attachment record, which stays after its connection closes.
#[test]
fn ownership_shows_each_sessions_owner_and_every_attachment_record() {
    run(
        json!({"fixture": fixture(), "steps": [
            attach_kinds("a1", "w", "driver_a", 1, json!(["paseo"])),
            // Bob's `paseo` session counts as detached: B does not declare the kind.
            attach_kinds("b1", "x", "driver_b", 1, json!(["acme.chat"])),
            {"name": "close_a", "close": "w"}
        ]}),
        json!({
            "ownership": {SWARM: {
                "members": {
                    "alice": owner(DRV_A, false),
                    "bob": owner(DRV_B, false),
                    "lead": owner(DRV_A, false)
                },
                "drivers": [
                    driver_row(DRV_A, false, 1, json!(["paseo"])),
                    driver_row(DRV_B, true, 2, json!(["acme.chat"]))
                ]
            }}
        }),
    );
    run(
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a", 1),
            attach("b1", "x", "driver_b", 1),
            end("ended", "w", "driver_a", S_ALICE, 1, "e-1")
        ]}),
        json!({
            "ownership": {SWARM: {
                "members": {"bob": owner(DRV_B, true), "lead": owner(DRV_A, true)},
                "drivers": [
                    driver_row(DRV_A, true, 1, json!(["paseo"])),
                    driver_row(DRV_B, true, 2, json!(["paseo"]))
                ]
            }}
        }),
    );
}

/// Revoking a stored driver principal ends its attachment, its leases and every
/// session it owns in the revocation's transaction (SPEC §12.2, §15.4 "Revoking a
/// driver principal"; Lead #154, #160, #174). Its attachment record goes. The
/// delivery its lease held lapses to `uncertain` and strands, since its recipient's
/// session ended (§15.9). The other principal keeps its attachment, session and
/// leases.
#[test]
fn a_revoked_driver_loses_its_attachment_leases_and_sessions() {
    // A stored driver principal under the operator, so that it can be revoked.
    let mut f = fixture();
    f["principals"]["driver_a"]["operator"] = json!("op_0123456789ABCDEFGHJKMNPQRS");
    run(
        json!({"fixture": f, "steps": [
            attach("a1", "w", "driver_a", 1),
            attach("b1", "x", "driver_b", 1),
            lease("lease_a", "w", "driver_a"),
            lease("lease_b", "x", "driver_b"),
            {"name": "revoke_a", "revoke": "driver_a"},
            {"name": "tick", "tick": true},
            report("report_b", "x", "driver_b", D_TO_BOB)
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_a", "leases": [D_TO_ALICE]},
                {"name": "lease_b", "leases": [D_TO_BOB]},
                {"name": "report_b", "result_fields": {"state": "handed_off"}}
            ],
            "delivery_states": {
                D_TO_ALICE: {"state": "uncertain", "outcome_unknown": true, "stranded": true},
                D_TO_BOB: {"state": "handed_off"}
            },
            "ownership": {SWARM: {
                "members": {"bob": owner(DRV_B, true)},
                "drivers": [driver_row(DRV_B, true, 2, json!(["paseo"]))]
            }},
            "audit_counts": {"delivery.lapsed": 1, "session.ended": 2},
            "audit_details": {"session.ended": {"count": 2,
                "includes": [DRV_A, "reason revoked"]}}
        }),
    );
}

const S_ALICE_2: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
const RESET: &str = "int_1123456789ABCDEFGHJKMNPQRS";

/// The fixture with an `archive` intent for alice's epoch-1 session and a pending
/// `reset` that expects the same session; `rebound` gives alice a later epoch.
fn archive_fixture(rebound: bool) -> Value {
    let mut f = fixture();
    let pin = json!({"session_id": S_ALICE, "epoch": 1});
    let intents = json!([
        {"intent_id": INTENT, "kind": "archive", "member_id": "alice", "origin": "apply",
            "replay_key": "rk-archive", "state": "pending", "expected_session": pin},
        {"intent_id": RESET, "kind": "reset", "member_id": "alice", "origin": "apply",
            "replay_key": "rk-reset", "state": "pending", "expected_session": pin,
            "launch_digest": format!("sha256:{}", "11".repeat(32)),
            "prompt_digest": format!("sha256:{}", "22".repeat(32))}
    ]);
    if let Some(map) = f.as_object_mut() {
        map.insert("intents".into(), intents);
    }
    if rebound && let Some(sessions) = f.get_mut("sessions").and_then(Value::as_array_mut) {
        sessions.push(json!({"session_id": S_ALICE_2, "member_id": "alice",
            "driver_id": DRV_A, "epoch": 2,
            "binding": {"kind": "paseo", "agent_id": "alice-2"}}));
    }
    f
}

fn archive_done(path: &str) -> Value {
    match path {
        "report" => json!({"name": "done", "connection": "w", "caller": "driver_a",
            "method": "driver.intent_report",
            "params": {"intent_id": INTENT, "lease_epoch": 1, "outcome": {"kind": "done"}}}),
        _ => json!({"name": "done", "connection": "w", "caller": "driver_a",
            "method": "driver.reconcile",
            "params": {"sessions": [], "deliveries": [],
                "intents": [{"intent_id": INTENT, "lease_epoch": 1, "evidence": "done"}]}}),
    }
}

/// An `archive` intent's `done`, by report and by reconcile evidence, ends the exact
/// session it names while that session is current, in the same transaction (SPEC
/// §15.4 `session.end`, R3 #104 item 4; Lead #160): `session.end` then finds it
/// ended, and the `reset` that expected it ends as "A session ends" says.
#[test]
fn an_archive_done_ends_the_session_it_names() {
    for path in ["report", "reconcile"] {
        run(
            json!({"fixture": archive_fixture(false), "steps": [
                attach("a1", "w", "driver_a", 1),
                {"name": "intents", "connection": "w", "caller": "driver_a",
                    "method": "driver.intents", "params": {"swarm_id": SWARM}},
                archive_done(path),
                end("after", "w", "driver_a", S_ALICE, 1, "e-1"),
                intent_list("list")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "intents", "result_fields": {"intents.0.intent_id": INTENT}},
                    {"name": "after", "result": {"ended": false}},
                    {"name": "list", "result_fields": {
                        "intents.0.intent_id": RESET, "intents.0.state": "cancelled",
                        "intents.1.intent_id": INTENT, "intents.1.state": "done"}}
                ],
                "audit_counts": {"session.ended": 1, "intent.superseded": 1},
                "audit_details": {"session.ended": {"count": 1,
                    "includes": [S_ALICE, "reason archived"]}}
            }),
        );
    }
}

/// When the member has been bound again, the `done` settles the intent and ends
/// nothing: the later session stays current.
#[test]
fn an_archive_done_after_a_rebind_ends_nothing() {
    for path in ["report", "reconcile"] {
        run(
            json!({"fixture": archive_fixture(true), "steps": [
                attach("a1", "w", "driver_a", 1),
                {"name": "intents", "connection": "w", "caller": "driver_a",
                    "method": "driver.intents", "params": {"swarm_id": SWARM}},
                archive_done(path),
                intent_list("list"),
                end("later", "w", "driver_a", S_ALICE_2, 2, "e-2")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "list", "result_fields": {"intents.1.intent_id": INTENT,
                        "intents.1.state": "done"}},
                    {"name": "later", "result": {"ended": true}}
                ],
                "audit_details": {"session.ended": {"count": 1, "includes": [S_ALICE_2]}}
            }),
        );
    }
}

/// The state invariant every run checks (Lead #168) catches two current sessions of
/// one owner that share `(kind, handle)`, whatever the binding shape, on both stores.
#[test]
fn the_binding_invariant_catches_a_shared_current_handle() {
    let mut f = fixture();
    f["sessions"][0]["binding"] = json!({"kind": "paseo", "agent_id": "shared"});
    f["sessions"][1]["binding"] = json!({"kind": "paseo", "handle": "shared"});
    let v = Vector {
        path: "inline.json".into(),
        id: "inline".into(),
        applies_to: "kernel".into(),
        area: "authority".into(),
        input: json!({"fixture": f, "steps": []}),
        expected: json!({}),
    };
    for verdict in [run_with::<MemoryStore>(&v), run_with::<SqliteStore>(&v)] {
        match verdict {
            Verdict::Failed(why) => assert!(why.contains("binding invariant"), "{why}"),
            other => panic!("{other:?}"),
        }
    }
}
