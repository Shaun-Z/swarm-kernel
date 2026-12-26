//! H1-7 part 5 (kernel-dev): what the answers of 0.4 say beside what 0.3 said, on both
//! stores: the attachment of a lease and of a read, who gets the `replay_key` of an intent,
//! where a Swarm comes from, and who sent a message.

use serde_json::{Value, json};
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
const S_ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
const S_BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
const D_TO_ALICE: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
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

/// `alice` is bound by `driver_a`, `bob` by `driver_b`, `carol` by nobody. One message
/// waits for `alice`, and one `create` for `carol`.
fn fixture() -> Value {
    let message = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
    let digest = |c: &str| format!("sha256:{}", c.repeat(64));
    let driver = |id: &str| {
        json!({"kind": "driver", "id": id, "scopes": [SWARM],
            "capabilities": ["ack", "lifecycle"]})
    };
    json!({
        "clock": {"now_utc_ms": NOW},
        "policy": {
            "format": 2,
            "roles": [{"role_id": "worker"}],
            "members": [
                {"member_id": "alice", "role_id": "worker"},
                {"member_id": "bob", "role_id": "worker"},
                {"member_id": "carol", "role_id": "worker"}
            ],
            "concurrency": {"pools": {}, "expiry_minutes": 30}
        },
        "principals": {
            "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
            "driver_a": driver(DRV_A),
            "driver_b": driver(DRV_B)
        },
        "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
        "sessions": [
            {"session_id": S_ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
            {"session_id": S_BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}
        ],
        "messages": [{"message_id": message, "thread_id": "t1", "summary": "s", "body": "b",
            "from_member_id": "bob", "to_member_id": "alice", "admitted_at_utc_ms": NOW}],
        "deliveries": [{"delivery_id": D_TO_ALICE, "message_id": message, "state": "queued",
            "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
            "expires_at_utc_ms": NOW + 1_800_000}],
        "intents": [{"intent_id": INTENT, "kind": "create", "member_id": "carol",
            "origin": "apply", "replay_key": "rk-carol", "state": "pending", "lease_epoch": 0,
            "launch_digest": digest("b"), "prompt_digest": digest("c")}]
    })
}

fn step(name: &str, conn: &str, caller: &str, method: &str, params: Value) -> Value {
    json!({"name": name, "connection": conn, "caller": caller, "method": method,
        "params": params})
}

fn attach(name: &str, conn: &str, caller: &str) -> Value {
    let params = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
        "operation_id": format!("op-{name}")});
    step(name, conn, caller, "driver.attach", params)
}

fn read(name: &str, conn: &str, caller: &str, method: &str) -> Value {
    step(name, conn, caller, method, json!({"swarm_id": SWARM}))
}

/// A lease names the attachment that has it, and a read of an attached driver its own
/// attachment, whatever another driver does meanwhile.
#[test]
fn a_lease_and_a_read_name_the_attachment() {
    run(
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a"),
            attach("b1", "x", "driver_b"),
            step("lease", "w", "driver_a", "driver.lease", json!({})),
            read("by_a", "w", "driver_a", "swarm.status"),
            read("by_b", "x", "driver_b", "intent.list"),
            read("detached", "y", "driver_a", "swarm.status"),
            read("operator", "o", "operator", "swarm.status"),
            attach("a2", "y", "driver_a"),
            read("again", "y", "driver_a", "swarm.status"),
            read("over", "w", "driver_a", "swarm.status")
        ]}),
        json!({"step_expectations": [
            {"name": "a1", "result": {"driver_epoch": 1, "attach_epoch": 1}},
            {"name": "b1", "result": {"driver_epoch": 2, "attach_epoch": 2}},
            {"name": "lease", "result_fields": {"leases.0.delivery_id": D_TO_ALICE,
                "leases.0.attach_epoch": 1, "leases.0.message.sender_auth": "driver"}},
            {"name": "by_a", "result_fields": {"as_of.driver_epoch": 2, "as_of.attach_epoch": 1}},
            {"name": "by_b", "result_fields": {"as_of.driver_epoch": 2, "as_of.attach_epoch": 2}},
            // Another connection of the same driver, and an operator, have no attachment.
            {"name": "detached", "result_absent": ["as_of.attach_epoch"]},
            {"name": "operator", "result_absent": ["as_of.attach_epoch"]},
            {"name": "a2", "result": {"driver_epoch": 3, "attach_epoch": 3}},
            {"name": "again", "result_fields": {"as_of.attach_epoch": 3}},
            {"name": "over", "result_absent": ["as_of.attach_epoch"]}
        ]}),
    );
}

/// `intent.list` names the attachment while the intent is `dispatching`. The key under
/// which the native object stands is for the operator, and for the driver that has or last
/// had the lease; `driver.intents` always gives it.
#[test]
fn the_replay_key_is_for_whoever_can_use_it() {
    let list = |name, conn, who| read(name, conn, who, "intent.list");
    run(
        json!({"fixture": fixture(), "steps": [
            attach("a1", "w", "driver_a"),
            attach("b1", "x", "driver_b"),
            list("waits_operator", "o", "operator"),
            list("waits_a", "w", "driver_a"),
            read("leased", "w", "driver_a", "driver.intents"),
            list("runs_operator", "o", "operator"),
            list("runs_a", "w", "driver_a"),
            list("runs_b", "x", "driver_b"),
            {"name": "gone", "close": "w"},
            list("lapsed_operator", "o", "operator"),
            list("lapsed_a", "z", "driver_a"),
            list("lapsed_b", "x", "driver_b")
        ]}),
        json!({"step_expectations": [
            {"name": "waits_operator", "result_fields": {"intents.0.replay_key": "rk-carol",
                "intents.0.binding_kind": "paseo", "intents.0.lease_epoch": 0},
                "result_absent": ["intents.0.attach_epoch"]},
            {"name": "waits_a", "result_fields": {"intents.0.intent_id": INTENT},
                "result_absent": ["intents.0.replay_key", "intents.0.attach_epoch"]},
            {"name": "leased", "result_fields": {"intents.0.replay_key": "rk-carol",
                "intents.0.attach_epoch": 1, "intents.0.lease_epoch": 1}},
            {"name": "runs_operator", "result_fields": {"intents.0.replay_key": "rk-carol",
                "intents.0.attach_epoch": 1}},
            {"name": "runs_a", "result_fields": {"intents.0.replay_key": "rk-carol",
                "intents.0.attach_epoch": 1}},
            {"name": "runs_b", "result_fields": {"intents.0.attach_epoch": 1},
                "result_absent": ["intents.0.replay_key"]},
            {"name": "lapsed_operator", "result_fields": {"intents.0.state": "uncertain",
                "intents.0.replay_key": "rk-carol"}, "result_absent": ["intents.0.attach_epoch"]},
            {"name": "lapsed_a", "result_fields": {"intents.0.replay_key": "rk-carol"},
                "result_absent": ["intents.0.attach_epoch"]},
            {"name": "lapsed_b", "result_fields": {"intents.0.state": "uncertain"},
                "result_absent": ["intents.0.replay_key"]}
        ]}),
    );
}

/// `swarm.status` and `swarm.list` say where the Swarm comes from. The status names every
/// driver that attached with what it declared, also when it is gone, and the owner of each
/// session.
#[test]
fn the_status_names_origin_drivers_and_owners() {
    run(
        json!({"fixture": fixture(), "steps": [
            read("before", "o", "operator", "swarm.status"),
            attach("a1", "w", "driver_a"),
            attach("b1", "x", "driver_b"),
            {"name": "gone", "close": "w"},
            read("after", "o", "operator", "swarm.status"),
            step("list", "o", "operator", "swarm.list", json!({}))
        ]}),
        json!({"step_expectations": [
            {"name": "before", "result_fields": {"origin": "registered", "drivers": [],
                "members.0.owner": DRV_A, "members.0.owner_attached": false},
                "result_absent": ["members.0.pull_only", "members.0.suspended",
                    "members.2.owner", "members.2.owner_attached"]},
            {"name": "after", "result_fields": {
                "drivers": [
                    {"driver_id": DRV_A, "attached": false, "attach_epoch": 1,
                        "worker_generation": 1, "binding_kinds": ["paseo"]},
                    {"driver_id": DRV_B, "attached": true, "attach_epoch": 2,
                        "worker_generation": 1, "binding_kinds": ["paseo"]}],
                "members.0.owner_attached": false,
                "members.1.owner": DRV_B, "members.1.owner_attached": true}},
            {"name": "list", "result_fields": {"swarms.0.origin": "registered"}}
        ]}),
    );
}

#[cfg(test)]
mod attachment {
    use swarm_kernel_core::authority::AttachmentRecord;
    use swarm_kernel_core::traits::{
        AttachWrite, AuditEvent, OperationKey, OperationRecord, PrincipalRef, StoreError, WallMs,
    };
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    use super::*;

    /// Only a Swarm of the kernel takes an attachment, also when the numbers fit.
    fn attach_needs_the_kernel<S: FixtureStore>() {
        for (authority, fits) in [("native", false), ("kernel", true)] {
            let mut f = fixture();
            f["authority"][SWARM]["authority"] = json!(authority);
            f["sessions"] = json!([]);
            f["messages"] = json!([]);
            f["deliveries"] = json!([]);
            f["intents"] = json!([]);
            let mut h = authority_harness::<S>(&f).unwrap();
            let at = WallMs(NOW);
            let r = h.service.store_mut().attach(AttachWrite {
                swarm: SWARM.parse().unwrap(),
                expected_driver_epoch: 0,
                expected_worker_generation: 0,
                driver_epoch: 1,
                worker_generation: 1,
                driver: DRV_A.parse().unwrap(),
                expected_attach_epoch: None,
                attachment: AttachmentRecord {
                    attach_epoch: 1,
                    worker_generation: 1,
                    kinds: vec!["paseo".parse().unwrap()],
                },
                availability: Vec::new(),
                audit: AuditEvent {
                    kind: "driver.attached",
                    detail: String::new(),
                },
                operation: OperationRecord {
                    key: OperationKey {
                        principal: PrincipalRef::Driver(DRV_A.parse().unwrap()),
                        method: "driver.attach",
                        operation_id: "op".parse().unwrap(),
                    },
                    params_digest: [0; 32],
                    request_digest: None,
                    result: b"{}".to_vec(),
                    at,
                    auth: None,
                },
            });
            assert_eq!(r.is_ok(), fits, "{authority} {r:?}");
            assert!(fits || matches!(r, Err(StoreError::Conflict)), "{r:?}");
        }
    }

    #[test]
    fn a_native_swarm_takes_no_attachment() {
        attach_needs_the_kernel::<MemoryStore>();
        attach_needs_the_kernel::<SqliteStore>();
    }
}
