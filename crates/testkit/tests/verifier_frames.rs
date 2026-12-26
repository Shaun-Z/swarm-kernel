//! H1-7 part 5 (verifier): the comparison of answers with the schemas sees the whole
//! frame of an answer and of a request, and a shape of the extension on a connection without
//! it. And what a digest covers is closed (SPEC §15.15). Each of these could be taken
//! out before without a failing test.

use serde_json::{Value, json};
use swarm_kernel_server::Caller;
use swarm_kernel_testkit::schema::{Registry, answer_faults};

const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";

fn faults(caller: &Caller, request: &Value, answer: &Value) -> Vec<String> {
    let (request, answer) = (request.to_string(), answer.to_string());
    answer_faults(caller, request.as_bytes(), answer.as_bytes(), &[])
}

#[test]
fn the_comparison_sees_whole_frames_and_the_extension() {
    let caller = Caller::operator(OP.parse().unwrap(), []);
    let request = json!({"id": 1, "method": "swarm.list", "params": {}});
    let sound = json!({"id": 1, "result": {"swarms": []}});
    let none: Vec<String> = Vec::new();
    assert_eq!(faults(&caller, &request, &sound), none);
    let (mut long_answer, mut long_request) = (sound.clone(), request.clone());
    long_answer["no_such_field"] = json!(1);
    long_request["no_such_field"] = json!(1);
    assert_eq!(faults(&caller, &request, &long_answer).len(), 1);
    assert_eq!(faults(&caller, &long_request, &sound).len(), 1);

    // A sound answer of the extension, which this connection must never get.
    let request = json!({"id": 1, "method": "paseo.swarm.mode.settle", "params": {}});
    let answer = json!({"id": 1, "result": {"recorded": 1, "duplicates": 0, "total": 1}});
    let found = faults(&caller, &request, &answer);
    assert!(
        found.iter().any(|f| f.contains("settle.result")),
        "{found:?}"
    );
}

/// The digests of a policy, of the manifest of a switch and of a hand-back cover these
/// objects: with a new field in one, a client of today would compute another digest.
#[test]
fn what_a_digest_covers_is_closed() {
    for name in [
        "policy",
        "manifest_entry",
        "handback_header",
        "handback_intent",
        "handback_delivery",
        "lineage_record",
    ] {
        let (_, schema) = Registry::get().named(name).unwrap();
        assert_eq!(schema["x-closed"], json!(true), "{name}");
    }
}
