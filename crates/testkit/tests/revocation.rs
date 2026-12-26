//! H1-2g: revoking a driver principal (SPEC §12.2, §15.4 "Revoking a driver
//! principal"; Lead #154, #160, #174) through the step runner on both store
//! backends, without Paseo. Every revoked principal here is stored (a fixture
//! principal with an `operator`), as `principal revoke` finds it.
//!
//! In the revocation's transaction every session the principal owns ends, in every
//! Swarm, with reason `revoked`; the resets that expect an ended session end by the
//! §14.7 rule (a `cleanup` pinned to the principal when one may have run); its
//! `archive` intents stay open; the bound deliveries of the ended members strand
//! (§15.9); and its attachment records go, which frees their slots. The other
//! principal keeps its sessions, attachment and deliveries. Crash atomicity is in
//! `store/tests/durability.rs`.

use serde_json::{Value, json};
use swarm_kernel_core::traits::{PrincipalRef, StoreError, WallMs};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::backend::FixtureStore;
use swarm_kernel_testkit::harness::Harness;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
const CAROL: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
const DAVE: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
const CAROL_OLD: &str = "sess_5123456789ABCDEFGHJKMNPQRS";
const D1: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
const D2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
const NEVER_RAN: &str = "int_0123456789ABCDEFGHJKMNPQRS";
const MAY_HAVE_RUN: &str = "int_1123456789ABCDEFGHJKMNPQRS";
const ARCHIVE: &str = "int_2123456789ABCDEFGHJKMNPQRS";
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

/// Queued again after a lease whose outcome is unknown: bound to the domain of its
/// recipient's session (SPEC §15.9).
fn bound(id: &str, seq: u64) -> Value {
    let mut d = queued(id, seq);
    if let Some(o) = d.as_object_mut() {
        o.insert("outcome_unknown".into(), json!(true));
        o.insert("lease_epoch".into(), json!(1));
    }
    d
}

fn pin(session: &str) -> Value {
    json!({"session_id": session, "epoch": 1})
}

/// Two `kernel` Swarms. In `SWARM`, `driver_a` owns lead's and alice's sessions and
/// `driver_b` owns bob's; in `SWARM2`, `driver_a` owns carol's and `driver_b` owns
/// dave's. Both drivers are stored under the operator. D1 (lead → alice, bound)
/// and D2 (alice → bob) are queued. Alice has a reset that never ran and an `archive` of
/// her session; lead has a reset that may have run (leased by `driver_a`, outcome
/// unknown).
fn fixture() -> Value {
    let reset = |id: &str, member: &str, session: &str| {
        json!({"intent_id": id, "kind": "reset", "member_id": member, "origin": "apply",
            "replay_key": format!("rk-{id}"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
            "expected_session": pin(session)})
    };
    let mut ran = reset(MAY_HAVE_RUN, "lead", LEAD);
    if let Some(o) = ran.as_object_mut() {
        o.insert("lease_epoch".into(), json!(1));
        o.insert("driver_epoch".into(), json!(1));
        o.insert("outcome_unknown".into(), json!(true));
        o.insert("leased_by".into(), json!("driver_a"));
    }
    let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
    let scopes = json!([SWARM, SWARM2]);
    json!({
        "clock": {"now_utc_ms": NOW},
        "policy": {"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}},
        "principals": {
            "operator": {"kind": "operator", "id": OP, "scopes": scopes},
            "driver_a": {"kind": "driver", "id": DRV_A, "scopes": scopes, "operator": OP,
                "capabilities": ["ack", "lifecycle"]},
            "driver_b": {"kind": "driver", "id": DRV_B, "scopes": scopes, "operator": OP,
                "capabilities": ["ack", "lifecycle"]}},
        "authority": {SWARM: kernel, SWARM2: kernel},
        "sessions": [
            {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
            {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
            {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1},
            // Carol's epoch 1 was replaced by epoch 2, not ended: only the latest is
            // open, so the history row neither ends nor blocks the revocation.
            {"session_id": CAROL_OLD, "member_id": "carol", "driver_id": DRV_A, "epoch": 1,
                "swarm_id": SWARM2},
            {"session_id": CAROL, "member_id": "carol", "driver_id": DRV_A, "epoch": 2,
                "swarm_id": SWARM2},
            {"session_id": DAVE, "member_id": "dave", "driver_id": DRV_B, "epoch": 1,
                "swarm_id": SWARM2}],
        "messages": [message(1, "lead", "alice"), message(2, "alice", "bob")],
        // D1 is bound: an earlier lease to alice's session may have handed it off.
        "deliveries": [bound(D1, 1), queued(D2, 2)],
        "intents": [
            reset(NEVER_RAN, "alice", ALICE),
            {"intent_id": ARCHIVE, "kind": "archive", "member_id": "alice", "origin": "apply",
                "replay_key": "rk-archive", "expected_session": pin(ALICE)},
            ran],
        "grants": []
    })
}

fn step(name: &str, conn: &str, who: &str, method: &str, params: Value) -> Value {
    json!({"name": name, "connection": conn, "caller": who, "method": method, "params": params})
}

fn attach(name: &str, conn: &str, who: &str, swarm: &str) -> Value {
    let params = json!({"swarm_id": swarm, "worker_generation": 1,
        "binding_kinds": ["paseo"], "operation_id": format!("op-{name}")});
    step(name, conn, who, "driver.attach", params)
}

fn owner(driver: &str, attached: bool) -> Value {
    json!({"owner": driver, "owner_attached": attached})
}

fn driver_row(driver: &str, attached: bool) -> Value {
    json!({"driver_id": driver, "attached": attached, "attach_epoch": 2,
        "worker_generation": 1, "binding_kinds": ["paseo"]})
}

/// Every session `driver_a` owns ends, in both Swarms, with its stale resets, its
/// strands and its attachment records; `driver_b` is untouched and leases on.
#[test]
fn revoking_a_driver_ends_its_sessions_in_every_swarm() {
    run(
        "revocation",
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a", SWARM),
            attach("a2", "w", "driver_a", SWARM2),
            attach("b1", "x", "driver_b", SWARM),
            {"name": "revoke_a", "revoke": "driver_a"},
            step("b_lease", "x", "driver_b", "driver.lease", json!({}))
        ]}),
        json!({
            "step_expectations": [
                {"name": "b_lease", "leases": [D2]}
            ],
            "delivery_states": {
                D1: {"state": "uncertain", "outcome_unknown": true, "stranded": true},
                D2: {"state": "dispatching"}
            },
            "intents_of": {
                "alice": [
                    {"kind": "reset", "state": "cancelled", "reason": "superseded"},
                    {"kind": "archive", "state": "pending"}],
                "lead": [
                    {"kind": "reset", "state": "failed", "reason": "superseded"},
                    {"kind": "cleanup", "state": "pending", "origin": "superseded",
                        "pin": {"driver_id": DRV_A, "kind": "paseo"}}]
            },
            "ownership": {SWARM: {"members": {"bob": owner(DRV_B, true)},
                "drivers": [driver_row(DRV_B, true)]}},
            "audit_counts": {"session.ended": 3, "intent.superseded": 2},
            // Lead's, alice's and carol's (the other Swarm, which has no policy, so
            // only its audit shows it); not bob's or dave's.
            "audit_details": {"session.ended": {"count": 3,
                "includes": [DRV_A, "reason revoked"], "excludes": [BOB, DAVE, CAROL_OLD]}}
        }),
    );
}

/// Revoking the operator revokes the drivers under it, and so ends their sessions.
#[test]
fn revoking_an_operator_ends_the_sessions_of_its_drivers() {
    run(
        "operator revocation",
        json!({"fixture": fixture(), "steps": [
            {"name": "revoke_op", "revoke": "operator"}
        ]}),
        json!({
            "ownership": {SWARM: {"members": {}, "drivers": []}},
            "audit_counts": {"session.ended": 5},
            "audit_details": {"session.ended": {"count": 5, "includes": ["reason revoked"]}}
        }),
    );
}

/// A revoked principal's attachment record goes, so its slot is free: with 16
/// records a new principal is `busy`, and after one of them is revoked it attaches
/// (SPEC §15.4 attachment limit; Lead #160).
#[test]
fn revocation_frees_an_attachment_slot() {
    let mut f = fixture();
    let label = |i: usize| format!("d{i:02}");
    for i in 0..17 {
        f["principals"][label(i)] = json!({"kind": "driver",
            "id": format!("drv_{i:02}X3456789ABCDEFGHJKMNPQRS"), "scopes": [SWARM],
            "operator": OP, "capabilities": ["ack"]});
    }
    let mut steps: Vec<Value> = (0..17)
        .map(|i| attach(&format!("a{i}"), &format!("c{i}"), &label(i), SWARM))
        .collect();
    steps.push(json!({"name": "revoke", "revoke": label(3)}));
    steps.push(attach("after", "c16b", &label(16), SWARM));
    run(
        "attach limit",
        json!({"fixture": f, "steps": steps}),
        json!({"step_expectations": [
            {"name": "a15", "result_has": ["driver_epoch"]},
            {"name": "a16", "error_code": "busy"},
            {"name": "after", "result_has": ["driver_epoch"]}
        ]}),
    );
}

/// A second revocation of the same principal changes nothing and ends nothing more.
#[test]
fn a_repeated_revocation_ends_nothing_more() {
    run(
        "repeat",
        json!({"fixture": fixture(), "steps": [
            {"name": "revoke_1", "revoke": "driver_a"},
            {"name": "revoke_2", "revoke": "driver_a"}
        ]}),
        json!({
            "audit_counts": {"session.ended": 3, "principal.revoked": 1},
            "intent_counts": {"pending": 2, "cancelled": 1, "failed": 1}
        }),
    );
}

/// The store refuses a revocation that would leave a revoked driver with an open
/// session (no lifecycle writes end it), and nothing changes, on both backends.
#[test]
fn the_store_refuses_a_revocation_that_leaves_an_open_session() {
    fn check<S: FixtureStore>(store: &str) {
        let mut h = Harness::<S>::from_fixture(&fixture()).unwrap();
        let before = h.service.store().snapshot_text();
        let id = PrincipalRef::Driver(DRV_A.parse().unwrap());
        let refused = h
            .service
            .store_mut()
            .revoke_principal(&id, WallMs(NOW), &[]);
        assert_eq!(refused, Err(StoreError::Conflict), "{store}");
        assert_eq!(h.service.store().snapshot_text(), before, "{store}");
    }
    check::<MemoryStore>("memory");
    check::<SqliteStore>("sqlite");
}
