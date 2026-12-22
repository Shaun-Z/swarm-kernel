//! H1-2e: SPEC §15.9 deduplication domains through the step runner on both store
//! backends, without Paseo. A lease records `(principal, kind, handle)`; a delivery
//! that may have been handed off is never leased into another domain; a change of
//! the recipient's session strands it, at once or when its open lease ends; a
//! stranded delivery no longer holds its pair's FIFO, a requeue is refused with
//! `owner_changed`, and evidence counts only from the domain's principal through an
//! attachment that declares the domain's kind. The deadline cases are vector
//! `authority/stranded-deadline-expired`.

use serde_json::{Value, json};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
const D1: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
const D2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
const RESET: &str = "int_0123456789ABCDEFGHJKMNPQRS";
const NOW: u64 = 1_700_000_000_000;

fn run(name: &str, input: Value, expected: Value) {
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
        assert_eq!(verdict, Verdict::Passed, "{name} on {store}");
    }
}

fn d(byte: &str) -> String {
    format!("sha256:{}", byte.repeat(32))
}

fn message(seq: u64) -> Value {
    json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
        "thread_id": "t1", "summary": "s", "body": "b",
        "from_member_id": "lead", "to_member_id": "alice", "admitted_at_utc_ms": NOW})
}

fn queued(id: &str, seq: u64) -> Value {
    json!({"delivery_id": id,
        "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
        "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
        "expires_at_utc_ms": NOW + 1_800_000})
}

/// A `kernel` Swarm: `lead` and `alice` are bound by `driver_a`; two queued
/// messages lead → alice (one pair, so the second waits behind the first); a
/// pending reset of alice's session that `driver_a` leases. `idempotent` gives
/// `driver_a` `idempotent_deliver`.
fn fixture(idempotent: bool) -> Value {
    let mut caps = vec!["ack", "lifecycle"];
    if idempotent {
        caps.push("idempotent_deliver");
    }
    json!({
        "clock": {"now_utc_ms": NOW},
        "policy": {"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}},
        "principals": {
            "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
            "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                "capabilities": caps},
            "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]}},
        "passphrases": ["operator"],
        "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
        "sessions": [
            {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
            {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1}],
        "messages": [message(1), message(2)],
        "deliveries": [queued(D1, 1), queued(D2, 2)],
        "intents": [{"intent_id": RESET, "kind": "reset", "member_id": "alice",
            "origin": "apply", "replay_key": "rk-reset", "launch_digest": d("bb"),
            "prompt_digest": d("cc"),
            "expected_session": {"session_id": ALICE, "epoch": 1}}],
        "grants": []
    })
}

fn step(name: &str, conn: &str, who: &str, method: &str, params: Value) -> Value {
    json!({"name": name, "connection": conn, "caller": who, "method": method, "params": params})
}

fn attach(name: &str, conn: &str, who: &str, generation: u64, kinds: &[&str]) -> Value {
    let params = json!({"swarm_id": SWARM, "worker_generation": generation,
        "binding_kinds": kinds, "operation_id": format!("op-{name}")});
    step(name, conn, who, "driver.attach", params)
}

fn lease(name: &str, conn: &str) -> Value {
    step(name, conn, "driver_a", "driver.lease", json!({}))
}

fn report(name: &str, conn: &str, id: &str, epoch: u64, outcome: Value) -> Value {
    let params = json!({"delivery_id": id, "lease_epoch": epoch, "outcome": outcome});
    step(name, conn, "driver_a", "driver.report", params)
}

fn evidence(name: &str, conn: &str, who: &str, id: &str) -> Value {
    let params = json!({"sessions": [], "deliveries": [
        {"delivery_id": id, "lease_epoch": 1, "evidence": "handed_off"}]});
    step(name, conn, who, "driver.reconcile", params)
}

/// The reset intent leased and bound on `conn` with `handle`: alice's new session.
fn rebind(conn: &str, handle: &str) -> [Value; 2] {
    [
        step(
            "intents",
            conn,
            "driver_a",
            "driver.intents",
            json!({"swarm_id": SWARM}),
        ),
        step(
            "bind",
            conn,
            "driver_a",
            "session.bind",
            json!({"swarm_id": SWARM, "member_id": "alice",
                "binding": {"kind": "paseo", "handle": handle},
                "operation_id": "op-bind", "intent_id": RESET}),
        ),
    ]
}

fn requeue_params(op: &str, id: &str) -> Value {
    json!({"swarm_id": SWARM, "delivery_id": id, "operation_id": op, "action": "requeue",
        "accept_duplicate": true})
}

/// The fixture with the operator's grant for `params`.
fn granted(mut f: Value, params: &Value) -> Value {
    let grant = json!([{"operator": "operator", "kind": "operation",
        "method": "delivery.resolve", "swarm_id": SWARM,
        "operation_id": params.get("operation_id").cloned(),
        "request": {"method": "delivery.resolve", "params": params}}]);
    if let Some(map) = f.as_object_mut() {
        map.insert("grants".to_owned(), grant);
    }
    f
}

fn domain(handle: &str) -> Value {
    json!({"driver_id": DRV_A, "kind": "paseo", "handle": handle})
}

const OLD: &str = "fixture-agent-alice";

/// A lease records its domain. A `queued` delivery with `outcome_unknown` holds its
/// pair's FIFO and is leased again only in its domain; a new handle for the
/// recipient strands it in the bind's transaction, it no longer holds the FIFO, and
/// the next message is leased into the new domain.
#[test]
fn a_new_handle_strands_and_frees_the_fifo() {
    let mut steps = vec![
        attach("a", "w", "driver_a", 1, &["paseo"]),
        lease("lease", "w"),
        lease("lease_2", "w"),
        json!({"name": "lost", "close": "w"}),
        attach("a2", "w2", "driver_a", 2, &["paseo"]),
        lease("held", "w2"),
        json!({"name": "lost_2", "close": "w2"}),
        attach("a3", "w3", "driver_a", 3, &["paseo"]),
    ];
    steps.extend(rebind("w3", "h-2"));
    steps.push(lease("next", "w3"));
    run(
        "new handle",
        json!({"fixture": fixture(true), "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "lease", "leases": [D1]},
                // The idempotent lapse left D1 `queued` with `outcome_unknown`: it
                // holds the pair, and is leased again only in its domain.
                {"name": "lease_2", "leases": []},
                {"name": "held", "leases": [D1]},
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                {"name": "next", "leases": [D2]}
            ],
            "delivery_states": {
                D1: {"state": "uncertain", "outcome_unknown": true, "stranded": true,
                    "domain": domain(OLD), "lease_epoch": 2},
                D2: {"state": "dispatching", "stranded": false, "domain": domain("h-2")}
            },
            "audit_counts": {"delivery.stranded": 1},
            "audit_details": {"delivery.stranded": {
                "includes": [format!("{D1} member alice after session_change reason owner_changed")]}}
        }),
    );
}

/// A reset by the same principal onto the same handle stays in the domain
/// (SPEC §15.9: the domain is not a session): nothing strands, and a requeue is
/// allowed and leases into the same domain again.
#[test]
fn the_same_handle_keeps_the_domain() {
    let params = requeue_params("op-requeue", D1);
    let mut steps = vec![
        attach("a", "w", "driver_a", 1, &["paseo"]),
        lease("lease", "w"),
        report("uncertain", "w", D1, 1, json!({"kind": "uncertain"})),
    ];
    steps.extend(rebind("w", OLD));
    steps.extend([
        json!({"name": "requeue", "caller": "operator", "method": "delivery.resolve",
            "params": params}),
        lease("again", "w"),
    ]);
    run(
        "same handle",
        json!({"fixture": granted(fixture(false), &params), "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                {"name": "requeue", "result": {"state": "queued"}},
                {"name": "again", "leases": [D1]}
            ],
            "delivery_states": {D1: {"state": "dispatching", "outcome_unknown": true,
                "stranded": false, "lease_epoch": 2, "domain": domain(OLD)}},
            "audit_counts": {"delivery.stranded": 0}
        }),
    );
}

/// A requeue is refused with `owner_changed` when the recipient's session is
/// outside the delivery's domain, also with `accept_duplicate`, and nothing
/// changes (SPEC §15.9 "No cross-domain requeue").
#[test]
fn a_requeue_outside_the_domain_is_owner_changed() {
    let params = requeue_params("op-requeue", D1);
    let mut steps = vec![
        attach("a", "w", "driver_a", 1, &["paseo"]),
        lease("lease", "w"),
        report("uncertain", "w", D1, 1, json!({"kind": "uncertain"})),
    ];
    steps.extend(rebind("w", "h-2"));
    steps.push(json!({"name": "requeue", "caller": "operator",
        "method": "delivery.resolve", "params": params}));
    run(
        "requeue refused",
        json!({"fixture": granted(fixture(false), &params), "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "requeue", "error_code": "conflict", "error_reason": "owner_changed"}
            ],
            "delivery_states": {D1: {"state": "uncertain", "stranded": true}},
            "audit_counts": {"delivery.resolved": 0}
        }),
    );
}

/// A lease still open when the session changes is not stranded then; the check
/// runs when the lease ends (SPEC §15.9). A retryable refusal by an idempotent
/// driver proves no handoff, and by another driver after a first lease leaves
/// `outcome_unknown` unset (§7.1): either way the delivery is unbound and its next
/// lease records the new domain. After an earlier lease that may have handed it
/// off, the refusal leaves it bound, and it strands.
#[test]
fn an_open_lease_is_checked_when_it_ends() {
    let params = requeue_params("op-requeue", D1);
    for (case, idempotent, earlier) in [
        ("idempotent", true, false),
        ("first lease", false, false),
        ("earlier attempt", false, true),
    ] {
        let mut steps = vec![
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease", "w"),
        ];
        let mut epoch = 1;
        if earlier {
            steps.extend([
                report("uncertain", "w", D1, 1, json!({"kind": "uncertain"})),
                json!({"name": "requeue", "caller": "operator",
                    "method": "delivery.resolve", "params": params}),
                lease("lease_2", "w"),
            ]);
            epoch = 2;
        }
        steps.extend(rebind("w", "h-2"));
        steps.extend([
            json!({"name": "open", "caller": "operator", "method": "intent.list",
                "params": {"swarm_id": SWARM}}),
            report(
                "refused",
                "w",
                D1,
                epoch,
                json!({"kind": "refused", "retryable": true, "reason": "busy"}),
            ),
            lease("again", "w"),
        ]);
        let (d1, again) = if earlier {
            (
                json!({"state": "uncertain", "outcome_unknown": true, "stranded": true,
                    "domain": domain(OLD)}),
                json!([D2]),
            )
        } else {
            (
                json!({"state": "dispatching", "outcome_unknown": false, "stranded": false,
                    "lease_epoch": 2, "domain": domain("h-2")}),
                json!([D1]),
            )
        };
        run(
            case,
            json!({"fixture": granted(fixture(idempotent), &params), "steps": steps}),
            json!({
                "step_expectations": [
                    {"name": "lease", "leases": [D1]},
                    {"name": "bind", "result_fields": {"session.epoch": 2}},
                    {"name": "refused", "result_has": ["state"]},
                    {"name": "again", "leases": again}
                ],
                "delivery_states": {D1: d1},
                // A strand at the end of a lease is recorded with that change's own
                // audit event, not as a session change.
                "audit_counts": {"delivery.stranded": 0},
                "audit_details": {"driver.report": {"count": 1 + u64::from(earlier)}}
            }),
        );
    }
}

/// Evidence counts only from the domain's principal, through an attachment that
/// declares the domain's kind, for the open lease (SPEC §15.4 "Who may give
/// evidence", Lead #141 item 1): another principal's is ignored, and so is the
/// domain principal's through an attachment that declares only another kind.
#[test]
fn evidence_needs_the_domain_principal_and_its_kind() {
    let steps = json!([
        attach("a", "w", "driver_a", 1, &["paseo"]),
        lease("lease", "w"),
        {"name": "lost", "close": "w"},
        attach("b", "x", "driver_b", 1, &["paseo"]),
        evidence("other_principal", "x", "driver_b", D1),
        attach("a2", "w2", "driver_a", 2, &["acme.chat"]),
        evidence("other_kind", "w2", "driver_a", D1),
        attach("a3", "w3", "driver_a", 3, &["paseo", "acme.chat"]),
        evidence("domain", "w3", "driver_a", D1)
    ]);
    let none = json!({"resolved": [], "stale_sessions": []});
    run(
        "evidence",
        json!({"fixture": fixture(false), "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "lease", "leases": [D1]},
                {"name": "other_principal", "result": none},
                {"name": "other_kind", "result": none},
                {"name": "domain", "result": {"resolved": [
                    {"delivery_id": D1, "state": "handed_off"}], "stale_sessions": []}}
            ],
            "delivery_states": {D1: {"state": "handed_off", "stranded": false}}
        }),
    );
}

/// Evidence on a lease that closed when the delivery returned to `queued` never
/// counts, also after the delivery became `uncertain` again (SPEC §15.4): the
/// idempotent lapse closes the lease; a strand then makes it `uncertain` without
/// an open lease.
#[test]
fn evidence_on_a_closed_lease_never_counts() {
    let mut steps = vec![
        attach("a", "w", "driver_a", 1, &["paseo"]),
        lease("lease", "w"),
        json!({"name": "lost", "close": "w"}),
        attach("a2", "w2", "driver_a", 2, &["paseo"]),
    ];
    steps.extend(rebind("w2", "h-2"));
    steps.push(evidence("evidence", "w2", "driver_a", D1));
    run(
        "closed lease",
        json!({"fixture": fixture(true), "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "lease", "leases": [D1]},
                {"name": "evidence", "result": {"resolved": [], "stale_sessions": []}}
            ],
            "delivery_states": {D1: {"state": "uncertain", "outcome_unknown": true,
                "stranded": true}},
            "audit_counts": {"delivery.stranded": 1, "driver.reconcile": 0}
        }),
    );
}

/// A session end strands the member's bound deliveries in its transaction; an
/// unbound `queued` one is left alone (SPEC §15.9, §15.4 "A session ends").
#[test]
fn a_session_end_strands_only_bound_deliveries() {
    run(
        "session end",
        json!({"fixture": fixture(false), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease", "w"),
            report("uncertain", "w", D1, 1, json!({"kind": "uncertain"})),
            step("end", "w", "driver_a", "session.end", json!({"swarm_id": SWARM,
                "session": {"session_id": ALICE, "epoch": 1}, "reason": "exited",
                "operation_id": "op-end"}))
        ]}),
        json!({
            "step_expectations": [{"name": "end", "result_has": ["ended"]}],
            "delivery_states": {
                D1: {"state": "uncertain", "stranded": true},
                D2: {"state": "queued", "stranded": false, "domain": null}
            },
            "audit_counts": {"delivery.stranded": 1}
        }),
    );
}

/// A bound delivery without a recorded domain (a store from before version 14) is
/// never leased into a guessed domain: the lease strands it.
#[test]
fn a_bound_delivery_without_a_domain_is_stranded_at_its_lease() {
    let mut f = fixture(false);
    f["deliveries"][0]["outcome_unknown"] = json!(true);
    f["deliveries"][0]["lease_epoch"] = json!(1);
    f["deliveries"][0]["domain"] = Value::Null;
    run(
        "legacy",
        json!({"fixture": f, "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease", "w")
        ]}),
        json!({
            "step_expectations": [{"name": "lease", "leases": [D2]}],
            "delivery_states": {
                D1: {"state": "uncertain", "outcome_unknown": true, "stranded": true,
                    "domain": null},
                D2: {"state": "dispatching", "domain": domain(OLD)}
            },
            "audit_details": {"delivery.stranded": {"count": 1, "includes": ["after lease"]}}
        }),
    );
}

fn status(name: &str) -> Value {
    json!({"name": name, "caller": "operator", "method": "swarm.status",
        "params": {"swarm_id": SWARM}})
}

/// The `codex` pool's occupied count (alice's pool) after the step `name`.
fn codex_occupied(name: &str, n: u64) -> Value {
    json!({"name": name, "result_fields": {"providers.1.provider": "codex",
        "providers.1.occupied": n}})
}

/// Lead #224 B1: a lease records the exact recipient session it was issued for. While
/// D1 is dispatching on alice's first session it holds that session; once a reset to
/// another owner (driver_b, kind `acme.chat`) replaced it, the old dispatch counts
/// against nothing current, and driver_a's late `handed_off` on its still-valid lease
/// settles D1 without writing occupancy onto driver_b's session.
#[test]
fn a_late_handoff_after_a_reset_to_another_owner_leaves_the_replacement_alone() {
    let mut f = fixture(false);
    f["intents"][0]["binding_kind"] = json!("acme.chat");
    run(
        "late handoff, other owner",
        json!({"fixture": f, "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease", "w"),
            status("before"),
            attach("b", "x", "driver_b", 1, &["acme.chat"]),
            step("intents", "x", "driver_b", "driver.intents", json!({"swarm_id": SWARM})),
            step("bind", "x", "driver_b", "session.bind",
                json!({"swarm_id": SWARM, "member_id": "alice",
                    "binding": {"kind": "acme.chat", "handle": "h-b"},
                    "operation_id": "op-bind", "intent_id": RESET})),
            status("during"),
            report("late", "w", D1, 1, json!({"kind": "handed_off"})),
            status("after")
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease", "leases": [D1]},
                codex_occupied("before", 1),
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                codex_occupied("during", 0),
                {"name": "late", "result": {"state": "handed_off"}},
                codex_occupied("after", 0)
            ],
            "delivery_states": {D1: {"state": "handed_off"}}
        }),
    );
}

/// Lead #224 B1, the same with a same-owner reset to a new epoch (a new handle):
/// the late handoff of the first epoch's lease writes no occupancy for the second.
/// Without a reset the same handoff holds the session (control).
#[test]
fn a_late_handoff_after_a_same_owner_reset_leaves_the_new_epoch_alone() {
    let mut steps = vec![
        attach("a", "w", "driver_a", 1, &["paseo"]),
        lease("lease", "w"),
    ];
    steps.extend(rebind("w", "h-2"));
    steps.extend([
        status("during"),
        report("late", "w", D1, 1, json!({"kind": "handed_off"})),
        status("after"),
    ]);
    run(
        "late handoff, same owner",
        json!({"fixture": fixture(false), "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "lease", "leases": [D1]},
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                codex_occupied("during", 0),
                {"name": "late", "result": {"state": "handed_off"}},
                codex_occupied("after", 0)
            ],
            "delivery_states": {D1: {"state": "handed_off"}}
        }),
    );
    run(
        "handoff without a reset",
        json!({"fixture": fixture(false), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease", "w"),
            report("handoff", "w", D1, 1, json!({"kind": "handed_off"})),
            status("after")
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease", "leases": [D1]},
                {"name": "handoff", "result": {"state": "handed_off"}},
                codex_occupied("after", 1)
            ]
        }),
    );
}

const ARCHIVE: &str = "int_1123456789ABCDEFGHJKMNPQRS";

/// The fixture with alice's pending intent a `rebind` (which any driver with its
/// kind may lease, SPEC §15.8) instead of the reset.
fn rebinding() -> Value {
    let mut f = fixture(false);
    if let Some(i) = f
        .get_mut("intents")
        .and_then(|v| v.get_mut(0))
        .and_then(Value::as_object_mut)
    {
        i.insert("kind".into(), json!("rebind"));
        i.insert("origin".into(), json!("placement"));
        i.remove("launch_digest");
        i.remove("prompt_digest");
    }
    f
}

/// Lead #224 N2: the same `(kind, handle)` under another owner is another native
/// object. `driver_b` completes alice's rebind with the handle `driver_a`'s session
/// uses: the pending archive of the old session stays open for `driver_a`, and no
/// second archive is issued. Without a pending archive the bind issues one
/// (control).
#[test]
fn the_same_handle_under_another_owner_keeps_the_old_sessions_archive() {
    let steps = json!([
        attach("b", "x", "driver_b", 1, &["paseo"]),
        step(
            "intents",
            "x",
            "driver_b",
            "driver.intents",
            json!({"swarm_id": SWARM})
        ),
        step(
            "bind",
            "x",
            "driver_b",
            "session.bind",
            json!({"swarm_id": SWARM, "member_id": "alice",
                "binding": {"kind": "paseo", "handle": OLD},
                "operation_id": "op-bind", "intent_id": RESET})
        )
    ]);
    let mut f = rebinding();
    f["intents"]
        .as_array_mut()
        .unwrap()
        .push(json!({"intent_id": ARCHIVE, "kind": "archive",
        "member_id": "alice", "origin": "apply", "replay_key": "rk-archive",
        "expected_session": {"session_id": ALICE, "epoch": 1}}));
    run(
        "pending archive",
        json!({"fixture": f, "steps": steps}),
        json!({
            "step_expectations": [{"name": "bind", "result_fields": {"session.epoch": 2}}],
            "intents_of": {"alice": [
                {"kind": "rebind", "state": "done"},
                {"kind": "archive", "state": "pending", "origin": "apply"}
            ]},
            "audit_counts": {"intent.superseded": 0}
        }),
    );
    run(
        "no archive yet",
        json!({"fixture": rebinding(), "steps": steps}),
        json!({
            "step_expectations": [{"name": "bind", "result_fields": {"session.epoch": 2}}],
            "intents_of": {"alice": [
                {"kind": "rebind", "state": "done"},
                {"kind": "archive", "state": "pending", "origin": "superseded"}
            ]}
        }),
    );
}

fn evidence_at(name: &str, conn: &str, who: &str, epoch: u64, kind: &str) -> Value {
    let params = json!({"sessions": [], "deliveries": [
        {"delivery_id": D1, "lease_epoch": epoch, "evidence": kind}]});
    step(name, conn, who, "driver.reconcile", params)
}

/// Lead #224 N1: the lease's disposition when a delivery strands straight from
/// `dispatching`. D1 may have been handed off by an earlier lease, its second lease
/// (epoch 2) is open when alice is bound again, and that lease then ends:
///
/// - a retryable refusal or `not_attempted` closes it, as their return to `queued`
///   would have: a late `handed_off` report gets `stale_lease`, and evidence for
///   it is ignored;
/// - a direct (non-idempotent) lapse to `uncertain` leaves it open: a late report
///   settles the stranded delivery, and evidence counts from the domain's principal
///   only.
#[test]
fn a_strand_at_the_end_of_a_lease_keeps_its_disposition() {
    let params = requeue_params("op-requeue", D1);
    let refused = report(
        "exit",
        "w",
        D1,
        2,
        json!({"kind": "refused", "retryable": true, "reason": "busy"}),
    );
    let lapse = report("exit", "w", D1, 2, json!({"kind": "uncertain"}));
    let not_attempted = evidence_at("exit", "w", "driver_a", 2, "not_attempted");
    for (case, exit, open) in [
        ("retryable refusal", refused, false),
        ("not_attempted", not_attempted, false),
        ("direct lapse", lapse, true),
    ] {
        let mut steps = vec![
            attach("a", "w", "driver_a", 1, &["paseo"]),
            attach("b", "x", "driver_b", 1, &["paseo"]),
            lease("lease", "w"),
            report("uncertain", "w", D1, 1, json!({"kind": "uncertain"})),
            json!({"name": "requeue", "caller": "operator",
                "method": "delivery.resolve", "params": params}),
            lease("lease_2", "w"),
        ];
        steps.extend(rebind("w", "h-2"));
        steps.push(exit);
        let stranded = json!({"state": "uncertain", "outcome_unknown": true, "stranded": true,
            "lease_epoch": 2, "lease_open": open, "domain": domain(OLD)});
        let base = json!([
            {"name": "lease_2", "leases": [D1]},
            {"name": "bind", "result_fields": {"session.epoch": 2}}
        ]);
        let with = |extra: Value| {
            let mut all = base.as_array().cloned().unwrap_or_default();
            all.extend(extra.as_array().cloned().unwrap_or_default());
            Value::Array(all)
        };
        // A late report for the lease.
        let mut by_report = steps.clone();
        by_report.extend([
            json!({"name": "check", "caller": "operator", "method": "message.list",
                "params": {"swarm_id": SWARM}}),
            report("late", "w", D1, 2, json!({"kind": "handed_off"})),
        ]);
        let (late, after) = if open {
            (
                json!({"name": "late", "result": {"state": "handed_off"}}),
                json!({"state": "handed_off", "outcome_unknown": true, "stranded": true}),
            )
        } else {
            (
                json!({"name": "late", "error_code": "stale_lease"}),
                stranded.clone(),
            )
        };
        run(
            &format!("{case}, then a report"),
            json!({"fixture": granted(fixture(false), &params), "steps": by_report}),
            json!({
                "step_expectations": with(json!([
                    {"name": "check", "result_fields": {"messages.0.delivery.state": "uncertain"}},
                    late
                ])),
                "delivery_states": {D1: after}
            }),
        );
        // Evidence for the lease: from another principal, then from the domain's.
        let mut by_evidence = steps.clone();
        by_evidence.extend([
            json!({"name": "stranded", "caller": "operator", "method": "message.list",
                "params": {"swarm_id": SWARM}}),
            evidence_at("other", "x", "driver_b", 2, "handed_off"),
            evidence_at("owner", "w", "driver_a", 2, "handed_off"),
        ]);
        let none = json!({"resolved": [], "stale_sessions": []});
        let owner = if open {
            json!({"resolved": [{"delivery_id": D1, "state": "handed_off"}], "stale_sessions": []})
        } else {
            none.clone()
        };
        run(
            &format!("{case}, then evidence"),
            json!({"fixture": granted(fixture(false), &params), "steps": by_evidence}),
            json!({
                "step_expectations": with(json!([
                    {"name": "other", "result": none},
                    {"name": "owner", "result": owner}
                ])),
                "delivery_states": {D1: after}
            }),
        );
        // The disposition itself, right after the exit.
        run(
            &format!("{case}, disposition"),
            json!({"fixture": granted(fixture(false), &params), "steps": steps}),
            json!({"step_expectations": base, "delivery_states": {D1: stranded}}),
        );
    }
}

const LIVE: &str = "int_2123456789ABCDEFGHJKMNPQRS";
const SETTLED: &str = "int_3123456789ABCDEFGHJKMNPQRS";
const UNKNOWN: &str = "int_4123456789ABCDEFGHJKMNPQRS";

fn intent_report(name: &str, conn: &str, who: &str, id: &str, epoch: u64) -> Value {
    step(
        name,
        conn,
        who,
        "driver.intent_report",
        json!({"intent_id": id, "lease_epoch": epoch, "outcome": {"kind": "done"}}),
    )
}

/// Lead #228 N4 (SPEC §15.8 "Unknown outcomes never cross domains"): a report on a
/// pinned intent, live or settled, from another principal, or from the pinned
/// principal through an attachment without the pinned kind, gets the same
/// `not_found` as an unknown intent ID, before any state or epoch answer. The
/// pinned principal through an attachment with the kind keeps the fencing: a stale
/// epoch is `stale_lease` (control).
#[test]
fn a_pinned_intent_report_from_another_domain_is_not_found() {
    let pin = json!({"driver_id": DRV_A, "kind": "paseo"});
    let mut f = fixture(false);
    f["intents"] = json!([
        {"intent_id": LIVE, "kind": "reset", "member_id": "alice", "origin": "apply",
            "replay_key": "rk-live", "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "expected_session": {"session_id": ALICE, "epoch": 1},
            "state": "dispatching", "lease_epoch": 1, "driver_epoch": 1,
            "leased_by": "driver_a", "pin": pin},
        {"intent_id": SETTLED, "kind": "archive", "member_id": "lead", "origin": "apply",
            "replay_key": "rk-settled", "expected_session": {"session_id": LEAD, "epoch": 1},
            "state": "done", "lease_epoch": 1, "driver_epoch": 1,
            "leased_by": "driver_a", "pin": pin}
    ]);
    // Lead #238 N4: field for field the unknown ID's answer, with no state change and
    // no audit.
    let not_found = |name: &str| {
        if name == "unknown" {
            json!({"name": name, "error_code": "not_found", "writes_nothing": true})
        } else {
            json!({"name": name, "error_code": "not_found", "writes_nothing": true,
                "same_error_as": "unknown"})
        }
    };
    run(
        "another principal",
        json!({"fixture": f.clone(), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            attach("b", "x", "driver_b", 1, &["paseo"]),
            intent_report("unknown", "x", "driver_b", UNKNOWN, 1),
            intent_report("live", "x", "driver_b", LIVE, 1),
            intent_report("settled", "x", "driver_b", SETTLED, 1),
            intent_report("live_stale", "x", "driver_b", LIVE, 2),
            intent_report("settled_stale", "x", "driver_b", SETTLED, 2),
            intent_report("own_live_stale", "w", "driver_a", LIVE, 2),
            intent_report("own_settled_stale", "w", "driver_a", SETTLED, 2)
        ]}),
        json!({
            "step_expectations": [
                not_found("unknown"), not_found("live"), not_found("settled"),
                not_found("live_stale"), not_found("settled_stale"),
                {"name": "own_live_stale", "error_code": "stale_lease"},
                {"name": "own_settled_stale", "error_code": "stale_lease"}
            ],
            "intents_of": {"alice": [{"kind": "reset", "state": "dispatching"}],
                "lead": [{"kind": "archive", "state": "done"}]}
        }),
    );
    run(
        "the pinned principal without the pinned kind",
        json!({"fixture": f, "steps": [
            attach("a", "w", "driver_a", 1, &["acme.chat"]),
            intent_report("unknown", "w", "driver_a", UNKNOWN, 1),
            intent_report("live", "w", "driver_a", LIVE, 1),
            intent_report("settled", "w", "driver_a", SETTLED, 1)
        ]}),
        json!({
            "step_expectations": [
                not_found("unknown"), not_found("live"), not_found("settled")
            ]
        }),
    );
}

/// Lead #275 D2: a lease recorded before the kernel kept its session (schema 14 and
/// earlier; `lease_session` NULL) holds no session anywhere (SPEC §15.9). It is not
/// guessed onto alice's current session, also not after a same-owner reset to a new
/// epoch with the same kind and handle (the same domain), and not after a restart.
/// The same lease with its session recorded holds it (control).
#[test]
fn a_legacy_lease_without_a_session_holds_no_session() {
    let legacy = |session: Option<Value>| {
        let mut f = fixture(false);
        let d = &mut f["deliveries"][0];
        d["state"] = json!("dispatching");
        d["lease_epoch"] = json!(1);
        d["lease_open"] = json!(true);
        d["lease_holder"] = json!("driver_a");
        d["driver_epoch"] = json!(1);
        d["domain"] = domain(OLD);
        d["lease_session"] = session.unwrap_or(Value::Null);
        f
    };
    let mut steps = vec![
        attach("a", "w", "driver_a", 1, &["paseo"]),
        status("before"),
    ];
    steps.extend(rebind("w", OLD));
    steps.extend([
        status("during"),
        json!({"name": "restart", "restart": true}),
        status("after"),
    ]);
    run(
        "legacy lease, same-domain reset",
        json!({"fixture": legacy(None), "steps": steps}),
        json!({
            "step_expectations": [
                codex_occupied("before", 0),
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                codex_occupied("during", 0),
                codex_occupied("after", 0)
            ],
            "delivery_states": {D1: {"state": "dispatching", "domain": domain(OLD)}}
        }),
    );
    run(
        "recorded lease session",
        json!({"fixture": legacy(Some(json!({"session_id": ALICE, "epoch": 1}))), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            status("before")
        ]}),
        json!({"step_expectations": [codex_occupied("before", 1)]}),
    );
}

/// Lead #275 D3: only a caller that can act in the pin's domain now gets past the
/// pin check: the pinned principal on the connection that holds its current
/// attachment to a `kernel` Swarm. The pinned principal on a superseded connection
/// (it reattached elsewhere), on a second connection without an attachment, and any
/// caller once the Swarm is `native` again get, field for field, the unknown ID's
/// `not_found`, writing nothing. The current connection keeps the terminal rule and
/// the fencing (control).
#[test]
fn a_pinned_intent_report_off_the_current_attachment_is_not_found() {
    let pin = json!({"driver_id": DRV_A, "kind": "paseo"});
    let mut f = fixture(false);
    f["intents"] = json!([
        {"intent_id": LIVE, "kind": "reset", "member_id": "alice", "origin": "apply",
            "replay_key": "rk-live", "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "expected_session": {"session_id": ALICE, "epoch": 1},
            "state": "dispatching", "lease_epoch": 1, "driver_epoch": 1,
            "leased_by": "driver_a", "pin": pin},
        {"intent_id": SETTLED, "kind": "archive", "member_id": "lead", "origin": "apply",
            "replay_key": "rk-settled", "expected_session": {"session_id": LEAD, "epoch": 1},
            "state": "done", "lease_epoch": 1, "driver_epoch": 1,
            "leased_by": "driver_a", "pin": pin}
    ]);
    let not_found = |name: &str, like: &str| {
        json!({"name": name, "error_code": "not_found", "writes_nothing": true,
            "same_error_as": like})
    };
    run(
        "superseded and second connection",
        json!({"fixture": f.clone(), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            intent_report("unknown_second", "x", "driver_a", UNKNOWN, 1),
            intent_report("second_live", "x", "driver_a", LIVE, 1),
            intent_report("second_settled", "x", "driver_a", SETTLED, 1),
            attach("a2", "w2", "driver_a", 2, &["paseo"]),
            intent_report("unknown_stale", "w", "driver_a", UNKNOWN, 1),
            intent_report("stale_live", "w", "driver_a", LIVE, 1),
            intent_report("stale_settled", "w", "driver_a", SETTLED, 1),
            intent_report("current_settled", "w2", "driver_a", SETTLED, 1),
            intent_report("current_stale", "w2", "driver_a", LIVE, 2)
        ]}),
        json!({
            "step_expectations": [
                {"name": "unknown_second", "error_code": "not_found", "writes_nothing": true},
                not_found("second_live", "unknown_second"),
                not_found("second_settled", "unknown_second"),
                {"name": "unknown_stale", "error_code": "not_found", "writes_nothing": true},
                not_found("stale_live", "unknown_stale"),
                not_found("stale_settled", "unknown_stale"),
                {"name": "current_settled", "result": {"state": "done"}},
                {"name": "current_stale", "error_code": "stale_lease"}
            ],
            "intents_of": {"lead": [{"kind": "archive", "state": "done"}]}
        }),
    );
    let mut native = f;
    native["authority"] = json!({SWARM: {"authority": "native", "native_mode": "off",
        "mode_revision": 2}});
    run(
        "a Swarm that is native again",
        json!({"fixture": native, "steps": [
            intent_report("unknown", "w", "driver_a", UNKNOWN, 1),
            intent_report("live", "w", "driver_a", LIVE, 1),
            intent_report("settled", "w", "driver_a", SETTLED, 1)
        ]}),
        json!({
            "step_expectations": [
                {"name": "unknown", "error_code": "not_found", "writes_nothing": true},
                not_found("live", "unknown"),
                not_found("settled", "unknown")
            ]
        }),
    );
}

/// Lead #275 N1: an idempotent lapse stranded in the same write closes the lease. D1
/// is leased by `driver_a` with `idempotent_deliver`; alice is bound again (a new
/// handle) while the lease is open, so the strand waits for the lease to end; the
/// connection then closes, which lapses the lease idempotently (back toward
/// `queued`, SPEC §7.1), and the lapse and the strand land in one write: D1 is
/// stranded with an unknown outcome and its lease closed, so the domain's evidence
/// for that lease is ignored.
#[test]
fn an_idempotent_lapse_stranded_in_the_same_write_closes_the_lease() {
    let mut steps = vec![
        attach("a", "w", "driver_a", 1, &["paseo"]),
        lease("lease", "w"),
    ];
    steps.extend(rebind("w", "h-2"));
    steps.extend([
        json!({"name": "lost", "close": "w"}),
        attach("a2", "w2", "driver_a", 2, &["paseo"]),
        evidence_at("evidence", "w2", "driver_a", 1, "handed_off"),
    ]);
    run(
        "idempotent lapse and strand",
        json!({"fixture": fixture(true), "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "lease", "leases": [D1]},
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                {"name": "evidence", "result": {"resolved": [], "stale_sessions": []}}
            ],
            "delivery_states": {D1: {"state": "uncertain", "outcome_unknown": true,
                "stranded": true, "lease_epoch": 1, "lease_open": false, "domain": domain(OLD)}},
            // The strand is part of the lapse's own transition and audit event.
            "audit_counts": {"delivery.stranded": 0},
            "audit_details": {"delivery.lapsed": {"count": 1,
                "includes": ["stranded reason owner_changed"]}}
        }),
    );
}
