//! H1-7 part 5 (kernel-dev): every value of every enum in an answer (SPEC §15.15) comes from
//! a kernel. The vectors and the scenarios below make most of them. The rest is named in
//! [`ELSEWHERE`] with the test that makes it, or in [`NEVER`] with the reason.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_testkit::schema::{Registry, values_seen};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_all_with, run_with, vectors_dir};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const S_LEAD: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const S_BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// Values that a test of another program makes: its file and its name, then the values.
    const ELSEWHERE: &str = "
../server/tests/shadow.rs a_model_guide_action_is_compared_with_its_own_capability
    paseo.shadow.stages.result/stages/operation=model_guide
../transport/tests/limits.rs a_full_shadow_share_answers_at_once_and_never_busy_for_submissions
    result_reason=queue_share
../transport/tests/limits.rs all_roles_outlive_handshake_deadline_and_unauthenticated_closes
    auth.result/principal/kind=driver
    auth.result/principal/kind=operator
tests/ack.rs an_operator_cancels_a_message_that_waits
    delivery.resolve.result/state=expired
tests/availability.rs a_clock_that_went_back_never_stretches_a_wait
    outage_reason=unknown
tests/availability.rs a_longer_deadline_of_the_policy_is_kept
    availability_state=available
tests/availability.rs a_message_is_held_when_it_enters_the_queue_of_a_member_that_is_out
    availability_state=probing
tests/availability.rs the_longest_status_row_fits_the_smallest_frame
    outage_reason=content_refused
tests/chain_fence.rs an_acknowledgement_rests_on_the_senders_ancestors
    message.ack.result/results/result=closed
tests/intent_evidence.rs evidence_settles_during_a_drain_and_the_hand_back_follows
    paseo.swarm.mode.manifest.result/phase=draining_out
tests/lifecycle.rs reset_reuses_the_approved_launch_and_placement_change_issues_rebinds
    paseo_intent/origin=reset
tests/manifest.rs a_terminal_intent_shows_its_reason
    intent_state=cancelled
    manifest_entry/kind=intent
    settlement_reason=superseded
tests/manifest.rs cursors_of_other_transitions_methods_and_principals_are_refused
    manifest_entry/kind=message
tests/member_id.rs an_adopted_member_keeps_its_launch
    settlement_reason=expired
tests/suspended.rs every_method_treats_a_suspended_session_as_its_group_says
    message.inbox.result/items/delivery_state=queued
tests/verifier_hint.rs the_ledger_and_the_hints_agree_memory
    message.ack.result/results/result=already_consumed
    message.inbox.result/items/delivery_state=dispatching
    message.inbox.result/items/delivery_state=uncertain
tests/verifier_interleaved.rs away_and_back
    proposal/state=approved
tests/verifier_leaked_walk.rs requests_between_a_leak_and_the_next_pass_memory
    intent/origin=never_bound
    paseo_intent/origin=never_bound
    proposal/reasons=depth
tests/verifier_open_deliveries.rs the_end_of_a_session_notices_damage_of_a_settled_delivery
    message.ack.result/results/result=not_found
tests/visibility.rs cleanup_in_other_ways
    driver.intent_report.result/state=uncertain
    intent/origin=remove
    intent/origin=stop_all
    paseo_intent/origin=placement
    paseo_intent/origin=remove
    paseo_intent/origin=spawn
    paseo_intent/origin=stop_all
    paseo_intent_kind=rebind
tests/visibility.rs cleanup_of_the_hidden
    paseo_intent_kind=cleanup
tests/visibility.rs committed
    intent/origin=parent_removed
    paseo_intent/origin=parent_removed
    paseo_intent/origin=superseded
tests/visibility.rs no_answer_names_the_hidden
    intent/origin=approve
    paseo_intent/origin=approve
tests/visibility.rs stored_results
    delivery_state=consumed
    message.ack.result/results/result=consumed
    message.inbox.result/items/delivery_state=handed_off
    outage_reason=usage_limit
    proposal/state=rejected
    swarm.status.result/members/origin=generated
    swarm.status.result/members/state=active
    swarm.status.result/members/state=admitted
tests/visibility.rs twins
    driver.intent_report.result/state=pending
    proposal/state=superseded
    settlement_reason=dependency_failed
    settlement_reason=downgraded
";

    /// Values that no test gets in an answer, with the reason.
    const NEVER: &[(&str, &str, &str)] = &[
        (
            "delivery_state",
            "admitted",
            "A message is queued in the same transaction.",
        ),
        (
            "handback_header/settled/kind",
            "proposal",
            "The commit counts messages and intents.",
        ),
        (
            "kernel_outcome",
            "error",
            "A comparison window can say it, and no test makes it.",
        ),
        (
            "kernel_outcome",
            "handed_off",
            "A comparison window can say it, and no test makes it.",
        ),
        (
            "paseo.shadow.stages.result/stages/operation",
            "agent_archive",
            "A comparison window can say it, and no test makes it.",
        ),
        (
            "paseo.shadow.stages.result/stages/operation",
            "agent_turn",
            "A comparison window can say it, and no test makes it.",
        ),
        (
            "paseo.shadow.stages.result/stages/operation",
            "reset",
            "A comparison window can say it, and no test makes it.",
        ),
        (
            "paseo.shadow.stages.result/stages/operation",
            "restore",
            "A comparison window can say it, and no test makes it.",
        ),
        (
            "paseo.swarm.mode.commit.result/settled/kind",
            "proposal",
            "The commit counts messages and intents.",
        ),
        (
            "settlement_reason",
            "member_terminated",
            "No intent ends for it: it is a reason of a lost message or of an ended member.",
        ),
        (
            "settlement_reason",
            "never_bound",
            "No intent ends for it: it is a reason of a lost message or of an ended member.",
        ),
        (
            "settlement_reason",
            "owner_changed",
            "No intent ends for it: it is a reason of a lost message or of an ended member.",
        ),
        (
            "swarm.status.result/members/state",
            "terminated",
            "The status lists the members of today.",
        ),
        (
            "transition_view/phase",
            "aborted",
            "The view shows an open switch or the last committed one.",
        ),
    ];

    #[test]
    fn every_value_comes_from_a_kernel() {
        run_all_with::<MemoryStore>(&vectors_dir()).unwrap();
        what_the_reads_of_a_live_swarm_say();
        what_ended_and_why();
        what_the_host_settled();
        what_a_comparison_window_records();
        what_nobody_decided();
        let seen = values_seen();
        let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (_, name, schema) in Registry::get().definitions() {
            enums(name, schema, &mut all);
        }
        let made = |place: &str, v: &str| seen.get(place).is_some_and(|s| s.contains(v));
        let elsewhere: BTreeSet<(&str, &str)> = ELSEWHERE
            .lines()
            .filter_map(|l| l.strip_prefix(' ')?.trim().split_once('='))
            .collect();
        let never = |place: &str, v: &str| NEVER.iter().any(|e| (e.0, e.1) == (place, v));
        let missing: Vec<_> = all
            .iter()
            .flat_map(|(place, values)| values.iter().map(move |v| (place.as_str(), v.as_str())))
            .filter(|(place, v)| {
                !made(place, v) && !elsewhere.contains(&(*place, *v)) && !never(place, v)
            })
            .collect();
        assert!(missing.is_empty(), "{missing:#?}");
        for (place, value, why) in NEVER {
            assert!(!made(place, value), "{place} {value}: {why}");
        }
        let known = |place: &str, v: &str| all.get(place).is_some_and(|s| s.contains(v));
        for (place, value) in &elsewhere {
            assert!(known(place, value), "{place} {value}");
        }
        for line in ELSEWHERE.lines().filter(|l| !l.starts_with(' ')).skip(1) {
            let (file, test) = line.split_once(' ').unwrap();
            let path = format!("{}/{file}", env!("CARGO_MANIFEST_DIR"));
            assert!(
                std::fs::read_to_string(&path).unwrap().contains(test),
                "{line}"
            );
        }
    }

    fn vector(input: Value, expected: Value) -> Vector {
        Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "authority".into(),
            input,
            expected,
        }
    }

    fn run(input: Value, expected: Value) {
        assert_eq!(
            run_with::<MemoryStore>(&vector(input, expected)),
            Verdict::Passed
        );
    }

    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {
                "format": 2,
                "roles": [{"role_id": "lead", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}, {"role_id": "worker"}],
                "members": [{"member_id": "lead", "role_id": "lead"},
                    {"member_id": "bob", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 9, "max_depth": 3,
                    "allowed_pools": ["fast"], "out_of_policy": "propose",
                    "rate": {"window_minutes": 10, "max_spawns": 1}}
            },
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo", "availability"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM],
                    "capabilities": ["ack", "lifecycle", "availability"]}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [
                {"session_id": S_LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": S_BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1}
            ]
        })
    }

    fn step(name: &str, caller: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "connection": caller, "caller": caller, "method": method,
        "params": params})
    }

    fn status(name: &str) -> Value {
        step(name, "operator", "swarm.status", json!({"swarm_id": SWARM}))
    }

    /// Tags, occupancy, outages, and a spawn above the rate.
    fn what_the_reads_of_a_live_swarm_say() {
        let lead = json!({"session_id": S_LEAD, "epoch": 1});
        let bob = json!({"session_id": S_BOB, "epoch": 1});
        let mut steps = vec![step(
            "attach",
            "driver",
            "driver.attach",
            json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"}),
        )];
        for tag in ["question", "update", "blocker", "decision", "task"] {
            steps.push(step(
                tag,
                "driver",
                "message.send",
                json!({"swarm_id": SWARM, "from": lead, "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "tag": tag, "idempotency_key": tag}),
            ));
        }
        let list = json!({"swarm_id": SWARM});
        steps.push(step("list", "operator", "message.list", list));
        for state in ["awaiting_permission", "initializing"] {
            let report = json!({"sessions": [{"session": bob, "state": state}]});
            steps.push(step(state, "driver", "driver.occupancy", report));
            steps.push(status(&format!("status-{state}")));
        }
        for reason in ["overloaded", "signed_out"] {
            steps.push(step(
                reason,
                "driver",
                "driver.availability",
                json!({"swarm_id": SWARM, "session": bob, "report_id": reason,
                "state": "unavailable", "reason": reason}),
            ));
            steps.push(status(&format!("status-{reason}")));
        }
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        for member in ["one", "two"] {
            steps.push(step(
                member,
                "driver",
                "member.spawn",
                json!({"swarm_id": SWARM, "parent": lead, "member_id": member, "pool": "fast",
                "binding_kind": "paseo", "grants": [], "request_digest": digest("a"),
                "launch_digest": digest("b"), "prompt_digest": digest("c"),
                "replay_key": member, "operation_id": member}),
            ));
        }
        run(
            json!({"fixture": fixture(), "steps": steps}),
            json!({"step_expectations": [
                {"name": "list", "result_fields": {"messages.0.tag": "question",
                    "messages.3.tag": "decision"}},
                {"name": "status-signed_out", "result_has": ["members"]},
                {"name": "two", "result_fields": {"outcome": "pending",
                    "proposal.reasons": ["rate"]}},
            ]}),
        );
    }

    /// The grant of an operator for one call.
    fn approved(f: &mut Value, method: &str, params: &Value) {
        f["passphrases"] = json!(["operator"]);
        f["grants"] = json!([{"operator": "operator", "kind": "operation", "method": method,
        "operation_id": params["operation_id"], "swarm_id": SWARM,
        "request": {"method": method, "params": params}}]);
    }

    fn begin(to: &str) -> Value {
        json!({"swarm_id": SWARM, "operation_id": "begin", "to": to,
        "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
        "drain_timeout_ms": 60_000,
        "host": {"control_revision": 7, "worker_ref": "w",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}})
    }

    /// Members of every end whose session still has to be archived, and intents of every end.
    fn what_ended_and_why() {
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let mut f = fixture();
        let ends = [
            "terminated",
            "removed",
            "stop_all",
            "ancestor_terminated",
            "parent_removed",
            "never_bound",
            "switch_retired",
        ];
        let mut lineage = Vec::new();
        let mut intents = Vec::new();
        for (n, end) in ends.iter().enumerate() {
            let member = format!("m{n}");
            lineage.push(
                json!({"member_id": member, "parent_member_id": "lead", "pool": "fast",
            "depth": 1, "state": "terminated", "terminated_reason": end, "grants": []}),
            );
            intents.push(
                json!({"intent_id": format!("int_{n}123456789ABCDEFGHJKMNPQRS"),
            "kind": "archive", "member_id": member, "generation": 1, "origin": "terminate",
            "replay_key": member, "state": "pending", "expires_at_ms": NOW + 900_000}),
            );
        }
        f["lineage"] = json!(lineage);
        f["intents"] = json!(intents);
        f["proposals"] = json!([{"proposal_id": "prop_0123456789ABCDEFGHJKMNPQRS",
        "parent_member_id": "lead", "member_id": "p1", "binding_kind": "paseo", "pool": "slow",
        "grants": [], "depth": 1, "request_digest": digest("a"), "launch_digest": digest("b"),
        "prompt_digest": digest("c"), "replay_key": "p1", "reasons": ["pool"],
        "state": "pending", "created_at_ms": NOW}]);
        let b = begin("native");
        approved(&mut f, "paseo.swarm.mode.begin", &b);
        let get = |part: &str| {
            step(
                part,
                "operator",
                "paseo.swarm.handback.get",
                json!({"swarm_id": SWARM, "part": part, "use_results": {"handback_id": "c.handback_id"}}),
            )
        };
        let of = json!({"swarm_id": SWARM});
        run(
            json!({"fixture": f, "steps": [
                step("list", "operator", "intent.list", of.clone()),
                step("b", "operator", "paseo.swarm.mode.begin", b),
                {"name": "deadline", "tick": true, "advance_ms": 60_001},
                step("c", "operator", "paseo.swarm.mode.commit", json!({"operation_id": "commit",
                    "use_results": {"transition_id": "b.transition_id"}})),
                get("header"), get("lineage"), get("intents"), get("deliveries"),
            ]}),
            json!({"step_expectations": [
                {"name": "lineage", "result_has": ["lineage.6"]},
            ]}),
        );
    }

    /// What the host reports of the items that were open on its own path.
    fn what_the_host_settled() {
        let mut f = fixture();
        f["authority"][SWARM]["authority"] = json!("native");
        f["sessions"] = json!([]);
        let policy: PolicyWire = serde_json::from_value(f["policy"].clone()).unwrap();
        let mut b = begin("kernel");
        b.as_object_mut().unwrap().remove("native_mode");
        for (field, value) in [
            ("expected_lineage_revision", json!(0)),
            ("expected_placement_revision", json!(0)),
            ("expected_driver_epoch", json!(0)),
            ("last_native_seq", json!(0)),
            ("manifest_count", json!(0)),
            (
                "manifest_digest",
                json!(manifest_digest([]).unwrap().as_str()),
            ),
            (
                "placement",
                json!({"project_ref": "proj-1", "workspace_ref": "ws-1"}),
            ),
            ("import", json!([])),
            ("parentless_generated", json!([])),
            ("confirmed_differences", json!([])),
            (
                "resulting_policy_digest",
                json!(policy.digest().unwrap().as_str()),
            ),
            ("drivers", json!([DRV])),
        ] {
            b[field] = value;
        }
        approved(&mut f, "paseo.swarm.mode.begin", &b);
        let kinds = [
            "message",
            "spawn_proposal",
            "spawn_reservation",
            "archive_batch",
            "session_reservation",
            "other",
            "intent",
        ];
        let ends = [
            "delivered",
            "abandoned",
            "left_native",
            "uncertain",
            "superseded",
            "cleaned",
            "cleaned",
        ];
        let items: Vec<Value> = kinds
        .iter()
        .zip(ends)
        .enumerate()
        .map(|(n, (kind, end))| json!({"item_ref": format!("i{n}"), "kind": kind, "disposition": end}))
        .collect();
        let id = json!({"transition_id": "b.transition_id"});
        run(
            json!({"fixture": f, "steps": [
                step("b", "operator", "paseo.swarm.mode.begin", b),
                step("s", "operator", "paseo.swarm.mode.settle",
                    json!({"operation_id": "settle", "items": items, "use_results": id})),
                step("m", "operator", "paseo.swarm.mode.manifest",
                    json!({"swarm_id": SWARM, "use_results": id})),
                step("abort", "operator", "paseo.swarm.mode.abort",
                    json!({"operation_id": "abort", "reason": "r", "use_results": id})),
                step("after", "operator", "paseo.swarm.mode.get", json!({"swarm_id": SWARM})),
            ]}),
            json!({"step_expectations": [{"name": "m", "result_has": ["items.6"]}]}),
        );
    }

    /// The vectors of the comparison windows with one word changed: what a window records it
    /// shows, whatever the comparison makes of it.
    fn what_a_comparison_window_records() {
        let words = [
            ("sandboxed", "isolated"),
            ("sandboxed", "mixed"),
            ("sandboxed", "unknown"),
            ("direct_send", "agent_archive"),
            ("direct_send", "agent_turn"),
            ("direct_send", "reset"),
            ("direct_send", "restore"),
            ("allow", "error"),
            ("allow", "handed_off"),
        ];
        let dir = vectors_dir().join("shadow");
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            let text = std::fs::read_to_string(path).unwrap();
            for (from, to) in words {
                let text = text.replace(&format!("\"{from}\""), &format!("\"{to}\""));
                let v: Value = serde_json::from_str(&text).unwrap();
                let mut changed = vector(v["input"].clone(), v["expected"].clone());
                changed.area = "shadow".into();
                changed.id = v["id"].as_str().unwrap().to_owned();
                // Not every vector holds with the other word.
                let _ = run_with::<MemoryStore>(&changed);
            }
        }
    }

    /// A proposal that nobody decided.
    fn what_nobody_decided() {
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let mut f = fixture();
        f["proposals"] = json!([{"proposal_id": "prop_0123456789ABCDEFGHJKMNPQRS",
        "parent_member_id": "lead", "member_id": "p1", "binding_kind": "paseo", "pool": "slow",
        "grants": [], "depth": 1, "request_digest": digest("a"), "launch_digest": digest("b"),
        "prompt_digest": digest("c"), "replay_key": "p1", "reasons": ["pool"],
        "state": "pending", "created_at_ms": NOW, "expires_at_ms": NOW + 1000}]);
        run(
            json!({"fixture": f, "steps": [
                {"name": "over", "tick": true, "advance_ms": 2000},
                step("list", "operator", "member.proposals", json!({"swarm_id": SWARM})),
            ]}),
            json!({"step_expectations": [
            {"name": "list", "result_fields": {"proposals.0.state": "expired"}}]}),
        );
    }

    /// The enums with a meaning for an unknown value, by the place that the walk of an answer
    /// gives them.
    fn enums(place: &str, schema: &Value, out: &mut BTreeMap<String, BTreeSet<String>>) {
        match schema {
            Value::Array(all) => all.iter().for_each(|s| enums(place, s, out)),
            Value::Object(fields) => {
                if fields.contains_key("x-unknown") {
                    let values = fields.get("enum").and_then(Value::as_array);
                    let values = values.into_iter().flatten().filter_map(Value::as_str);
                    out.entry(place.to_owned())
                        .or_default()
                        .extend(values.map(str::to_owned));
                }
                for (key, s) in fields {
                    if key == "properties" {
                        for (name, s) in s.as_object().into_iter().flatten() {
                            enums(&format!("{place}/{name}"), s, out);
                        }
                    } else {
                        enums(place, s, out);
                    }
                }
            }
            _ => {}
        }
    }
}
