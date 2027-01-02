//! H1-7 part 5 (verifier): the comparison of answers with the schemas sees the params, the
//! error and the unknown field of a call, and a driver row of `swarm.status` has the
//! `worker_generation` of that driver, not the highest one of the Swarm. Each of these could
//! be taken out before without a failing test.

use serde_json::{Value, json};
use swarm_kernel_server::Caller;
use swarm_kernel_store::SqliteStore;
use swarm_kernel_testkit::schema::answer_faults;
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

/// What is wrong with `answer` to a `swarm.list` of `caller`.
fn faults(caller: &Caller, params: &Value, answer: &Value) -> Vec<String> {
    let request = json!({"id": 1, "method": "swarm.list", "params": params}).to_string();
    let answer = answer.to_string();
    answer_faults(caller, request.as_bytes(), answer.as_bytes(), &[])
}

#[test]
fn the_comparison_sees_params_errors_and_unknown_fields() {
    let caller = Caller::operator(OP.parse().unwrap(), []);
    let sound = json!({"id": 1, "result": {"swarms": []}});
    let none: Vec<String> = Vec::new();
    assert_eq!(faults(&caller, &json!({}), &sound), none);

    // A call that succeeded with params that the schemas do not have.
    let found = faults(&caller, &json!({"no_such_param": 1}), &sound);
    assert!(
        !found.is_empty() && found.iter().all(|f| f.starts_with("swarm.list.params")),
        "{found:?}"
    );

    // A result with one field more than the schemas have.
    let more = json!({"id": 1, "result": {"swarms": [], "no_such_field": 1}});
    let found = faults(&caller, &json!({}), &more);
    assert!(
        !found.is_empty() && found.iter().all(|f| f.starts_with("swarm.list.result")),
        "{found:?}"
    );

    // An error: a sound one, an unknown code, and an unknown field.
    let error = |code: &str| json!({"code": code, "message": "m"});
    let answer = |error: Value| json!({"id": 1, "error": error});
    assert_eq!(
        faults(&caller, &json!({}), &answer(error("forbidden"))),
        none
    );
    let mut field = error("forbidden");
    field["no_such_field"] = json!(1);
    for bad in [error("no_such_code"), field] {
        let found = faults(&caller, &json!({}), &answer(bad));
        assert!(
            !found.is_empty() && found.iter().all(|f| f.starts_with("swarm.list error")),
            "{found:?}"
        );
    }
}

/// `driver_a` attaches with generation 5, then `driver_b` with 2: each row has its own.
#[test]
fn a_driver_row_has_the_generation_of_that_driver() {
    let driver = |id: &str| {
        json!({"kind": "driver", "id": id, "scopes": [SWARM],
            "capabilities": ["ack", "lifecycle"]})
    };
    let attach = |name: &str, caller: &str, generation: u64| {
        json!({"name": name, "connection": caller, "caller": caller, "method": "driver.attach",
            "params": {"swarm_id": SWARM, "worker_generation": generation,
                "binding_kinds": ["paseo"], "operation_id": format!("op-{name}")}})
    };
    let row = |id: &str, epoch: u64, generation: u64| {
        json!({"driver_id": id, "attached": true, "attach_epoch": epoch,
            "worker_generation": generation, "binding_kinds": ["paseo"]})
    };
    let v = Vector {
        path: "inline.json".into(),
        id: "inline".into(),
        applies_to: "kernel".into(),
        area: "authority".into(),
        input: json!({"fixture": {
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2, "roles": [{"role_id": "worker"}],
                "members": [{"member_id": "alice", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A),
                "driver_b": driver(DRV_B)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}}
        }, "steps": [
            attach("a", "driver_a", 5),
            attach("b", "driver_b", 2),
            {"name": "status", "connection": "o", "caller": "operator",
                "method": "swarm.status", "params": {"swarm_id": SWARM}}
        ]}),
        expected: json!({"step_expectations": [{"name": "status", "result_fields": {
            "drivers": [row(DRV_A, 1, 5), row(DRV_B, 2, 2)]}}]}),
    };
    assert_eq!(run_with::<MemoryStore>(&v), Verdict::Passed, "memory");
    assert_eq!(run_with::<SqliteStore>(&v), Verdict::Passed, "sqlite");
}
