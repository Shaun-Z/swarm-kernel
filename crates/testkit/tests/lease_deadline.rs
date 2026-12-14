//! SPEC §7.1 `driver.lease`: a message whose deadline has been reached goes to nobody,
//! also before the timer pass has settled it. Through the step runner, on both store
//! backends.

use serde_json::{Value, json};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
/// alice → bob, at its deadline after [`MINUTE`].
const FIRST: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
/// alice → bob, behind [`FIRST`].
const SECOND: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
/// lead → bob.
const OTHER_SENDER: &str = "dlv_2123456789ABCDEFGHJKMNPQRS";
/// lead → alice, leased before, with the same deadline as [`FIRST`].
const RUNNING: &str = "dlv_3123456789ABCDEFGHJKMNPQRS";
const NOW: u64 = 1_700_000_000_000;
const MINUTE: u64 = 60_000;

fn run(input: Value, expected: Value, what: &str) {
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
        assert_eq!(verdict, Verdict::Passed, "{store}: {what}");
    }
}

/// `alice` may message `bob` unless `denied`; the `lead` may message everybody.
fn fixture(authority: &str, denied: bool) -> Value {
    let rows = [
        (FIRST, "alice", "bob", "queued", MINUTE),
        (SECOND, "alice", "bob", "queued", 30 * MINUTE),
        (OTHER_SENDER, "lead", "bob", "queued", 30 * MINUTE),
        (RUNNING, "lead", "alice", "dispatching", MINUTE),
    ];
    let mut messages = Vec::new();
    let mut deliveries = Vec::new();
    for (seq, (id, from, to, state, lifetime)) in (1_u64..).zip(rows) {
        let message = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq});
        let leased = state == "dispatching";
        messages.push(
            json!({"message_id": message, "thread_id": "t1", "summary": "s",
            "body": "b", "from_member_id": from, "to_member_id": to,
            "admitted_at_utc_ms": NOW}),
        );
        deliveries.push(
            json!({"delivery_id": id, "message_id": message, "state": state,
            "outcome_unknown": false, "lease_epoch": u64::from(leased), "lease_open": leased,
            "expires_at_utc_ms": NOW.saturating_add(lifetime)}),
        );
    }
    let scope = if denied { json!(["lead"]) } else { json!("*") };
    // A `native` Swarm leases only while no switch was ever started (SPEC §14.2).
    let revision = u64::from(authority == "kernel");
    json!({
        "clock": {"now_utc_ms": NOW},
        "policy": {
            "format": 1,
            "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "orchestrator",
                    "grants": [{"capability": "team.message", "scope": "*"}]},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": scope}]}
            ],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"}
            ],
            "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}
        },
        "authority": {SWARM: {"authority": authority, "native_mode": "off", "mode_revision": revision}},
        "principals": {"driver": {"kind": "driver", "id": DRV, "scopes": [SWARM],
            "capabilities": ["ack"]}},
        "sessions": [
            {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "member_id": "alice",
                "driver_id": DRV, "epoch": 1},
            {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "member_id": "bob",
                "driver_id": DRV, "epoch": 1}
        ],
        "messages": messages,
        "deliveries": deliveries
    })
}

/// The lease of every kind of session: a `native` Swarm in each version, and a
/// `kernel` Swarm, whose Driver must be attached.
fn sessions() -> Vec<(&'static str, &'static str, Vec<Value>)> {
    let attach = json!({"name": "attach", "connection": "w", "caller": "driver",
        "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
            "expected_mode_revision": 1, "operation_id": "op-attach"}});
    vec![
        ("native", "0.1", Vec::new()),
        ("native", "0.2", Vec::new()),
        ("native", "0.3", Vec::new()),
        ("kernel", "0.3", vec![attach]),
    ]
}

fn lease(version: &str, advance_ms: u64) -> Value {
    json!({"name": "lease", "connection": "w", "version": version, "caller": "driver",
        "method": "driver.lease", "params": {}, "advance_ms": advance_ms})
}

/// One millisecond before its deadline a message is leased. At the deadline it is not,
/// its pair waits behind it, and the next timer pass settles it and frees the pair.
#[test]
fn a_message_whose_time_is_over_goes_to_nobody() {
    for (authority, version, first) in sessions() {
        let what = format!("{authority} {version}");
        let steps = |rest: Vec<Value>| [first.clone(), rest].concat();

        run(
            json!({"fixture": fixture(authority, false), "steps": steps(
                vec![lease(version, MINUTE - 1)])}),
            json!({"step_expectations": [
                    {"name": "lease", "leases": [FIRST, OTHER_SENDER]}]}),
            &format!("{what}, before"),
        );
        // No timer pass ran: the lease changed neither the message nor the one that
        // was already handed to the Driver.
        run(
            json!({"fixture": fixture(authority, false), "steps": steps(
                vec![lease(version, MINUTE)])}),
            json!({"step_expectations": [{"name": "lease", "leases": [OTHER_SENDER]}],
                "delivery_states": {
                    FIRST: {"state": "queued", "lease_epoch": 0},
                    SECOND: {"state": "queued", "lease_epoch": 0},
                    RUNNING: {"state": "dispatching", "lease_epoch": 1}},
                "audit_counts": {"delivery.deadline": 0}}),
            &format!("{what}, at the deadline"),
        );
        let mut again = lease(version, 0);
        again["name"] = json!("again");
        run(
            json!({"fixture": fixture(authority, false), "steps": steps(
                vec![lease(version, MINUTE), json!({"name": "pass", "tick": true}), again])}),
            json!({"step_expectations": [
                    {"name": "lease", "leases": [OTHER_SENDER]},
                    {"name": "again", "leases": [SECOND]}],
                "delivery_states": {
                    FIRST: {"state": "expired", "lease_epoch": 0},
                    RUNNING: {"state": "uncertain", "lease_epoch": 1}},
                "audit_counts": {"delivery.deadline": 2}}),
            &format!("{what}, after the pass"),
        );
    }
}

/// The deadline comes before the authorization: a lease does not settle the message as
/// one whose sender lost the permission.
#[test]
fn the_deadline_is_checked_before_the_authorization() {
    for (authority, version, first) in sessions() {
        let steps = |advance: u64| [first.clone(), vec![lease(version, advance)]].concat();
        for (advance, state, lost) in [(MINUTE - 1, "expired", 2), (MINUTE, "queued", 0)] {
            run(
                json!({"fixture": fixture(authority, true), "steps": steps(advance)}),
                json!({"step_expectations": [{"name": "lease", "leases": [OTHER_SENDER]}],
                    "delivery_states": {FIRST: {"state": state, "lease_epoch": 0}},
                    "audit_counts": {"delivery.authorization_lost": lost}}),
                &format!("{authority} {version}, {advance} ms"),
            );
        }
    }
}
