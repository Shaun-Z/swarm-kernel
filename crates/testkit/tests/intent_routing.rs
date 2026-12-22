//! H1-2e: SPEC §15.8 core intents through the step runner on both store backends,
//! without Paseo. Two stored driver principals own sessions side by side: intents
//! are routed by kind and owner, an intent that may have run is pinned to the
//! effect domain (principal, binding kind) of the lease that may have run it, a
//! `create` binds only into absence, an owner change issues an `archive` to the old
//! owner, and `intent.resolve abandon` ends every open intent without a `cleanup`.

use serde_json::{Value, json};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
const I1: &str = "int_1123456789ABCDEFGHJKMNPQRS";
const I2: &str = "int_2123456789ABCDEFGHJKMNPQRS";
const I3: &str = "int_3123456789ABCDEFGHJKMNPQRS";
const I4: &str = "int_4123456789ABCDEFGHJKMNPQRS";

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

/// A `kernel` Swarm: `lead` and `alice` are bound by `driver_a`, `bob` by
/// `driver_b`, and `carol` has no session. Both drivers are stored principals
/// under the operator, with `lifecycle`.
fn fixture(intents: Value) -> Value {
    let driver = |id: &str| {
        json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
            "capabilities": ["ack", "lifecycle"]})
    };
    json!({
        "policy": {"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "worker", "grants": [
                {"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "worker", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"},
                {"member_id": "carol", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}},
        "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
        "principals": {
            "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
            "driver_a": driver(DRV_A),
            "driver_b": driver(DRV_B)},
        "passphrases": ["operator"],
        "sessions": [
            {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
            {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1},
            {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1}],
        "intents": intents,
        "grants": []
    })
}

/// A `pending` intent of `kind` for `member`; a reset or archive names the member's
/// fixture session.
fn intent(id: &str, kind: &str, member: &str) -> Value {
    let session = match member {
        "alice" => Some(ALICE),
        "bob" => Some(BOB),
        _ => None,
    };
    let expected = match (kind, session) {
        ("archive" | "reset", Some(s)) => json!({"session_id": s, "epoch": 1}),
        _ => Value::Null,
    };
    let digests = matches!(kind, "create" | "reset");
    let mut fields = vec![
        ("intent_id", json!(id)),
        ("kind", json!(kind)),
        ("member_id", json!(member)),
        ("origin", json!("apply")),
        ("replay_key", json!(format!("rk-{id}"))),
    ];
    if !expected.is_null() {
        fields.push(("expected_session", expected));
    }
    if digests {
        fields.push(("launch_digest", json!(d("bb"))));
        fields.push(("prompt_digest", json!(d("cc"))));
    }
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// `base` with `extra`'s fields set.
fn with(base: Value, extra: Value) -> Value {
    match (base, extra) {
        (Value::Object(mut b), Value::Object(e)) => {
            b.extend(e);
            Value::Object(b)
        }
        (b, _) => b,
    }
}

fn step(name: &str, conn: &str, who: &str, method: &str, params: Value) -> Value {
    json!({"name": name, "connection": conn, "caller": who, "method": method, "params": params})
}

/// A 0.4 attach declaring `kinds`.
fn attach(name: &str, conn: &str, who: &str, generation: u64, kinds: &[&str]) -> Value {
    let params = json!({"swarm_id": SWARM, "worker_generation": generation,
        "binding_kinds": kinds, "operation_id": format!("op-{name}")});
    step(name, conn, who, "driver.attach", params)
}

fn lease(name: &str, conn: &str, who: &str) -> Value {
    step(
        name,
        conn,
        who,
        "driver.intents",
        json!({"swarm_id": SWARM}),
    )
}

fn bind(name: &str, conn: &str, who: &str, member: &str, binding: Value, id: &str) -> Value {
    let params = json!({"swarm_id": SWARM, "member_id": member, "binding": binding,
        "operation_id": format!("b-{name}"), "intent_id": id});
    step(name, conn, who, "session.bind", params)
}

fn report(name: &str, conn: &str, who: &str, id: &str, outcome: Value) -> Value {
    let params = json!({"intent_id": id, "lease_epoch": 1, "outcome": outcome});
    step(name, conn, who, "driver.intent_report", params)
}

fn evidence(name: &str, conn: &str, who: &str, id: &str, lease_epoch: u64) -> Value {
    let params = json!({"sessions": [], "deliveries": [],
        "intents": [{"intent_id": id, "lease_epoch": lease_epoch, "evidence": "done"}]});
    step(name, conn, who, "driver.reconcile", params)
}

fn resolve_params(op: &str, id: &str, action: &str) -> Value {
    json!({"intent_id": id, "action": action, "operation_id": op})
}

/// The operator's grant for one `intent.resolve` call.
fn grant(params: &Value) -> Value {
    json!({"operator": "operator", "kind": "operation", "method": "intent.resolve",
        "operation_id": params.get("operation_id").cloned(),
        "request": {"method": "intent.resolve", "params": params}})
}

fn resolve(name: &str, params: &Value) -> Value {
    json!({"name": name, "caller": "operator", "method": "intent.resolve", "params": params})
}

fn pin(driver: &str, kind: &str) -> Value {
    json!({"driver_id": driver, "kind": kind})
}

fn nothing(name: &str) -> Value {
    json!({"name": name, "result": {"intents": []}})
}

/// Routing (SPEC §15.8): an `archive` goes only to the owner of the session it
/// names; a `reset` of the session's kind only to the expected session's owner; a
/// `create` to the first attachment that declared its kind; a `reset` that names
/// another kind to any attachment that declared that kind. Each lease pins the
/// intent to the lessee's domain. (A member has one leased intent at a time.)
#[test]
fn intents_are_routed_by_kind_and_owner() {
    let intents = json!([
        intent(I1, "reset", "alice"),
        intent(I2, "archive", "bob"),
        intent(I3, "create", "carol"),
        with(
            intent(I4, "reset", "lead"),
            json!({"binding_kind": "acme.chat",
            "expected_session": {"session_id": LEAD, "epoch": 1}})
        )
    ]);
    run(
        "routing",
        json!({"fixture": fixture(intents), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            attach("b", "x", "driver_b", 1, &["paseo", "acme.chat"]),
            // B leases first: its own archive, the create and the reset onto
            // another kind, never A's reset of A's kind.
            lease("lease_b", "x", "driver_b"),
            lease("lease_a", "w", "driver_a"),
            lease("again_b", "x", "driver_b")
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_b", "result_fields": {"intents.0.intent_id": I2,
                    "intents.1.intent_id": I3, "intents.2.intent_id": I4}},
                {"name": "lease_a", "result_fields": {"intents.0.intent_id": I1}},
                nothing("again_b")
            ],
            "intents_of": {
                "alice": [{"kind": "reset", "state": "dispatching", "pin": pin(DRV_A, "paseo")}],
                "bob": [{"kind": "archive", "state": "dispatching", "pin": pin(DRV_B, "paseo")}],
                "carol": [{"kind": "create", "state": "dispatching", "pin": pin(DRV_B, "paseo")}],
                "lead": [{"kind": "reset", "state": "dispatching", "binding_kind": "acme.chat",
                    "pin": pin(DRV_B, "acme.chat")}]
            }
        }),
    );
}

/// A reset of the owner's kind waits while the owner is detached: another
/// attachment of that kind never leases it. An intent of a kind that no attachment
/// declared is leased by none (SPEC §15.8).
#[test]
fn a_reset_waits_for_its_owner() {
    let other_kind = with(
        intent(I2, "reset", "bob"),
        json!({"binding_kind": "acme.chat"}),
    );
    run(
        "owner detached",
        json!({"fixture": fixture(json!([intent(I1, "reset", "alice"), other_kind])), "steps": [
            attach("b", "x", "driver_b", 1, &["paseo"]),
            lease("lease_b", "x", "driver_b"),
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease_a", "w", "driver_a")
        ]}),
        json!({
            "step_expectations": [
                nothing("lease_b"),
                {"name": "lease_a", "result_fields": {"intents.0.intent_id": I1}}
            ],
            "intents_of": {
                "alice": [{"kind": "reset", "pin": pin(DRV_A, "paseo")}],
                "bob": [{"kind": "reset", "state": "pending", "lease_epoch": 0, "pin": null}]
            }
        }),
    );
}

/// A `create` for a member that has a current session binds nothing (SPEC §15.8
/// "binds only into absence"): the bind gets `conflict` / `intent_stale`, the
/// create that may have run ends with a `cleanup` pinned to its domain, and only
/// that domain leases the cleanup.
#[test]
fn a_create_binds_only_into_absence() {
    run(
        "create into a session",
        json!({"fixture": fixture(json!([intent(I1, "create", "alice")])), "steps": [
            attach("b", "x", "driver_b", 1, &["paseo"]),
            lease("lease_b", "x", "driver_b"),
            bind("bind", "x", "driver_b", "alice",
                json!({"kind": "paseo", "handle": "h-new"}), I1),
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease_a", "w", "driver_a"),
            lease("cleanup_b", "x", "driver_b")
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_b", "result_fields": {"intents.0.intent_id": I1}},
                {"name": "bind", "error_code": "conflict", "error_reason": "intent_stale"},
                nothing("lease_a"),
                {"name": "cleanup_b", "result_fields": {"intents.0.kind": "cleanup"}}
            ],
            "intents_of": {"alice": [
                {"kind": "create", "state": "failed", "pin": pin(DRV_B, "paseo")},
                {"kind": "cleanup", "state": "dispatching", "origin": "superseded",
                    "pin": pin(DRV_B, "paseo")}]},
            "audit_details": {"intent.superseded": {"count": 1,
                "includes": ["kind create member alice reason member_has_session"]}}
        }),
    );
}

/// A retryable refusal proves no effect: the pin ends and another attachment of the
/// kind may lease the `create` (SPEC §15.8 "Proven no effect").
#[test]
fn a_proven_no_effect_unpins_the_intent() {
    run(
        "unpinned",
        json!({"fixture": fixture(json!([intent(I1, "create", "carol")])), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease_a", "w", "driver_a"),
            report("refused", "w", "driver_a", I1,
                json!({"kind": "refused", "retryable": true, "reason": "busy"})),
            attach("b", "x", "driver_b", 1, &["paseo"]),
            lease("lease_b", "x", "driver_b")
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_a", "result_fields": {"intents.0.intent_id": I1}},
                {"name": "lease_b", "result_fields": {"intents.0.intent_id": I1}}
            ],
            "intents_of": {"carol": [{"kind": "create", "state": "dispatching",
                "lease_epoch": 2, "pin": pin(DRV_B, "paseo")}]}
        }),
    );
}

/// A reset onto another kind moves the member to another owner: the bind issues an
/// `archive` of the old session in its transaction, and only the old owner leases
/// it (SPEC §15.8).
#[test]
fn an_owner_change_issues_an_archive_to_the_old_owner() {
    let reset = with(
        intent(I1, "reset", "alice"),
        json!({"binding_kind": "acme.chat"}),
    );
    run(
        "owner change",
        json!({"fixture": fixture(json!([reset])), "steps": [
            attach("b", "x", "driver_b", 1, &["acme.chat"]),
            lease("lease_b", "x", "driver_b"),
            bind("bind", "x", "driver_b", "alice",
                json!({"kind": "acme.chat", "handle": "h-1"}), I1),
            attach("b2", "x2", "driver_b", 2, &["acme.chat", "paseo"]),
            lease("archive_b", "x2", "driver_b"),
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("archive_a", "w", "driver_a")
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_b", "result_fields": {"intents.0.intent_id": I1}},
                {"name": "bind", "result_fields": {"session.epoch": 2}},
                nothing("archive_b"),
                {"name": "archive_a", "result_fields": {"intents.0.kind": "archive"}}
            ],
            "intents_of": {"alice": [
                {"kind": "reset", "state": "done", "pin": pin(DRV_B, "acme.chat")},
                {"kind": "archive", "state": "dispatching", "origin": "superseded",
                    "binding_kind": "paseo", "pin": pin(DRV_A, "paseo")}]},
            "audit_details": {"intent.issued": {"count": 1,
                "includes": ["kind archive member alice", "reason owner_changed"]}},
            // The bind records the reset's kind as the approved launch's (#193).
            "approved_launch": {"alice": {"generation": 0, "launch_digest": d("bb"),
                "prompt_digest": d("cc"), "binding_kind": "acme.chat"}}
        }),
    );
}

/// A reset by the same owner issues no archive.
#[test]
fn a_reset_by_the_same_owner_issues_no_archive() {
    run(
        "same owner",
        json!({"fixture": fixture(json!([intent(I1, "reset", "alice")])), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease_a", "w", "driver_a"),
            bind("bind", "w", "driver_a", "alice",
                json!({"kind": "paseo", "handle": "h-1"}), I1)
        ]}),
        json!({
            "step_expectations": [{"name": "bind", "result_fields": {"session.epoch": 2}}],
            "intents_of": {"alice": [{"kind": "reset", "state": "done"}]},
            "audit_counts": {"intent.issued": 0}
        }),
    );
}

/// Evidence for a pinned intent counts only from an attachment of the pinned
/// principal that declares the pinned kind; another principal's is ignored
/// (SPEC §15.4 "Who may give evidence", §15.8).
#[test]
fn evidence_counts_only_from_the_pinned_domain() {
    let leased = with(
        intent(I1, "archive", "alice"),
        json!({"state": "uncertain", "lease_epoch": 1, "driver_epoch": 1,
            "outcome_unknown": true}),
    );
    run(
        "pinned evidence",
        json!({"fixture": fixture(json!([leased])), "steps": [
            attach("b", "x", "driver_b", 1, &["paseo"]),
            evidence("other_principal", "x", "driver_b", I1, 1),
            attach("a", "w", "driver_a", 1, &["acme.chat"]),
            evidence("other_kind", "w", "driver_a", I1, 1),
            attach("a2", "w2", "driver_a", 2, &["paseo"]),
            evidence("domain", "w2", "driver_a", I1, 1)
        ]}),
        json!({
            "step_expectations": [
                {"name": "other_principal", "result": {"resolved": [], "stale_sessions": []}},
                {"name": "other_kind", "result": {"resolved": [], "stale_sessions": []}}
            ],
            "intents_of": {"alice": [{"kind": "archive", "state": "done",
                "pin": pin(DRV_A, "paseo")}]},
            "audit_counts": {"intent.reconcile": 1}
        }),
    );
}

/// `retry` keeps the domain (SPEC §15.8 "No transfer"): the intent returns to
/// `pending` pinned, and another attachment of the kind never leases it.
#[test]
fn a_retry_keeps_the_pin() {
    let uncertain = with(
        intent(I1, "create", "carol"),
        json!({"state": "uncertain", "lease_epoch": 1, "driver_epoch": 1,
            "outcome_unknown": true}),
    );
    let mut f = fixture(json!([uncertain]));
    let retry = with(
        resolve_params("op-retry", I1, "retry"),
        json!({"accept_duplicate": true}),
    );
    f["grants"] = json!([grant(&retry)]);
    run(
        "retry",
        json!({"fixture": f, "steps": [
            resolve("retry", &retry),
            attach("b", "x", "driver_b", 1, &["paseo"]),
            lease("lease_b", "x", "driver_b"),
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease_a", "w", "driver_a")
        ]}),
        json!({
            "step_expectations": [
                {"name": "retry", "result": {"state": "pending"}},
                nothing("lease_b"),
                {"name": "lease_a", "result_fields": {"intents.0.intent_id": I1}}
            ],
            "intents_of": {"carol": [{"kind": "create", "state": "dispatching",
                "lease_epoch": 2, "outcome_unknown": true, "pin": pin(DRV_A, "paseo")}]}
        }),
    );
}

/// `abandon` (SPEC §15.8) ends a `pending`, a `dispatching` and an `uncertain`
/// intent as `failed` / `abandoned` without a `cleanup`; its audit event names the
/// domain and, for one that may have run, the risk the operator accepts.
#[test]
fn abandon_ends_every_open_intent_without_cleanup() {
    let dispatching = with(
        intent(I2, "reset", "alice"),
        json!({"state": "dispatching", "lease_epoch": 1, "driver_epoch": 1}),
    );
    let uncertain = with(
        intent(I3, "archive", "bob"),
        json!({"state": "uncertain", "lease_epoch": 1, "driver_epoch": 1,
            "outcome_unknown": true, "leased_by": "driver_b"}),
    );
    let calls = [
        ("pending", resolve_params("op-1", I1, "abandon")),
        ("dispatching", resolve_params("op-2", I2, "abandon")),
        ("uncertain", resolve_params("op-3", I3, "abandon")),
        ("again", resolve_params("op-4", I3, "abandon")),
    ];
    let mut f = fixture(json!([
        intent(I1, "create", "carol"),
        dispatching,
        uncertain
    ]));
    f["grants"] = json!(calls.iter().map(|(_, p)| grant(p)).collect::<Vec<_>>());
    let steps: Vec<Value> = calls.iter().map(|(n, p)| resolve(n, p)).collect();
    let abandoned = |kind: &str| json!({"kind": kind, "state": "failed", "reason": "abandoned"});
    run(
        "abandon",
        json!({"fixture": f, "steps": steps}),
        json!({
            "step_expectations": [
                {"name": "pending", "result": {"state": "failed"}},
                {"name": "dispatching", "result": {"state": "failed"}},
                {"name": "uncertain", "result": {"state": "failed"}},
                {"name": "again", "error_code": "conflict", "error_reason": "intent_closed"}
            ],
            "intents_of": {
                "carol": [abandoned("create")],
                "alice": [abandoned("reset")],
                "bob": [abandoned("archive")]
            },
            "intent_counts": {"failed": 3, "pending": 0},
            "audit_counts": {"intent.abandoned": 3}
        }),
    );
    // The audit detail: the domain and the accepted risk only where it may have run.
    for (id, member, ran, domain) in [
        (I1, "carol", false, "domain none".to_owned()),
        (I3, "bob", true, format!("domain {DRV_B} paseo")),
    ] {
        let mut open = intent(id, if ran { "archive" } else { "create" }, member);
        if ran {
            open = with(
                open,
                json!({"state": "uncertain", "lease_epoch": 1, "driver_epoch": 1,
                    "outcome_unknown": true, "leased_by": "driver_b"}),
            );
        }
        let params = resolve_params("op-x", id, "abandon");
        let mut f = fixture(json!([open]));
        f["grants"] = json!([grant(&params)]);
        let risk = "operator accepts a possible native leftover or duplicate";
        let detail = if ran {
            json!({"includes": [domain, "may_have_run true", risk]})
        } else {
            json!({"includes": [domain, "may_have_run false"], "excludes": [risk]})
        };
        run(
            member,
            json!({"fixture": f, "steps": [resolve("abandon", &params)]}),
            json!({"audit_details": {"intent.abandoned": detail}}),
        );
    }
}

/// After `abandon` the last lessee's report on its last lease meets the terminal
/// rule whatever its outcome, a matching non-retryable refusal included: `conflict`,
/// audited as possible evidence (SPEC §15.8 precedence). Its evidence is ignored.
#[test]
fn a_report_after_abandon_is_conflict_and_audited() {
    let dispatching = with(
        intent(I1, "reset", "alice"),
        json!({"state": "dispatching", "lease_epoch": 1, "driver_epoch": 1}),
    );
    let params = resolve_params("op-1", I1, "abandon");
    let mut f = fixture(json!([dispatching]));
    f["grants"] = json!([grant(&params)]);
    run(
        "report after abandon",
        json!({"fixture": f, "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            resolve("abandon", &params),
            report("final", "w", "driver_a", I1,
                json!({"kind": "refused", "retryable": false, "reason": "gone"})),
            report("done", "w", "driver_a", I1, json!({"kind": "done"})),
            evidence("evidence", "w", "driver_a", I1, 1),
            bind("bind", "w", "driver_a", "alice",
                json!({"kind": "paseo", "handle": "h-1"}), I1)
        ]}),
        json!({
            "step_expectations": [
                {"name": "abandon", "result": {"state": "failed"}},
                {"name": "final", "error_code": "conflict"},
                {"name": "done", "error_code": "conflict"},
                {"name": "evidence", "result": {"resolved": [], "stale_sessions": []}},
                {"name": "bind", "error_code": "conflict"}
            ],
            "intents_of": {"alice": [{"kind": "reset", "state": "failed", "reason": "abandoned"}]},
            "audit_counts": {"intent.report_after_abandon": 2, "intent.reconcile": 0},
            "audit_details": {"intent.report_after_abandon": {
                "includes": [format!("intent {I1} kind reset lease_epoch 1")]}}
        }),
    );
}

/// A settled pinned intent answers only its effect domain (Lead #195 item 3): after
/// `abandon` and after `done`, a report from another principal that declares the
/// kind, or from the pinned principal attached without the kind, is `not_found`, as
/// for an unknown intent, and is not audited; the pinned principal with the kind
/// gets the abandoned answer (`conflict`, audited) and the terminal repeat.
#[test]
fn a_settled_pinned_intent_answers_only_its_domain() {
    let dispatching = |id: &str, kind: &str, member: &str| {
        with(
            intent(id, kind, member),
            json!({"state": "dispatching", "lease_epoch": 1, "driver_epoch": 1}),
        )
    };
    let params = resolve_params("op-1", I1, "abandon");
    let mut f = fixture(json!([
        dispatching(I1, "reset", "alice"),
        dispatching(I2, "archive", "bob")
    ]));
    f["grants"] = json!([grant(&params)]);
    let done = || json!({"kind": "done"});
    run(
        "settled pin",
        json!({"fixture": f, "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            report("archived", "w", "driver_a", I2, done()),
            resolve("abandon", &params),
            attach("b", "x", "driver_b", 1, &["paseo"]),
            report("b_abandoned", "x", "driver_b", I1, done()),
            report("b_done", "x", "driver_b", I2, done()),
            attach("a2", "w2", "driver_a", 2, &["acme.chat"]),
            report("a_kindless_abandoned", "w2", "driver_a", I1, done()),
            report("a_kindless_done", "w2", "driver_a", I2, done()),
            attach("a3", "w3", "driver_a", 3, &["paseo"]),
            report("a_abandoned", "w3", "driver_a", I1, done()),
            report("a_done", "w3", "driver_a", I2, done())
        ]}),
        json!({
            "step_expectations": [
                {"name": "archived", "result": {"state": "done"}},
                {"name": "abandon", "result": {"state": "failed"}},
                {"name": "b_abandoned", "error_code": "not_found"},
                {"name": "b_done", "error_code": "not_found"},
                {"name": "a_kindless_abandoned", "error_code": "not_found"},
                {"name": "a_kindless_done", "error_code": "not_found"},
                {"name": "a_abandoned", "error_code": "conflict"},
                {"name": "a_done", "result": {"state": "done"}}
            ],
            "intents_of": {
                "alice": [{"kind": "reset", "state": "failed", "reason": "abandoned",
                    "pin": pin(DRV_A, "paseo")}],
                "bob": [{"kind": "archive", "state": "done", "pin": pin(DRV_A, "paseo")}]},
            "audit_counts": {"intent.report_after_abandon": 1}
        }),
    );
}

/// The pin is stored with the intent: after a restart the lapsed intent stays in
/// its domain, and only its principal leases it again.
#[test]
fn the_pin_survives_a_restart() {
    run(
        "restart",
        json!({"fixture": fixture(json!([intent(I1, "create", "carol")])), "steps": [
            attach("a", "w", "driver_a", 1, &["paseo"]),
            lease("lease_a", "w", "driver_a"),
            {"name": "restart", "restart": true},
            attach("b", "x", "driver_b", 1, &["paseo"]),
            lease("lease_b", "x", "driver_b")
        ]}),
        json!({
            "step_expectations": [
                {"name": "lease_a", "result_fields": {"intents.0.intent_id": I1}},
                nothing("lease_b")
            ],
            "intents_of": {"carol": [{"kind": "create", "outcome_unknown": true,
                "pin": pin(DRV_A, "paseo")}]}
        }),
    );
}
