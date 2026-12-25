//! Member availability (SPEC §14.15): the record and every event that changes it, the
//! effect on leases and deadlines, and what others see. Through the step runner on both
//! store backends. The verifier's language-neutral vectors live in
//! `protocol/vectors/availability/`; these are the implementation's own.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_server::service::AFTER_COMMIT;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const FOREIGN: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const ALICE_2: &str = "sess_5123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN: &str = "sess_7123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;

    fn run(input: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "availability".into(),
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

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn message(seq: u64, to: &str, state: &str) -> (Value, Value) {
        let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq});
        (
            json!({"message_id": id, "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": "lead", "to_member_id": to, "admitted_at_utc_ms": NOW}),
            json!({"delivery_id": format!("dlv_{seq}123456789ABCDEFGHJKMNPQRS"),
                "message_id": id, "state": state, "outcome_unknown": false, "lease_epoch": 0,
                "lease_open": false, "expires_at_utc_ms": NOW + 30 * MINUTE}),
        )
    }

    /// A `kernel` Swarm: Orchestrator `lead`, workers `alice`, `bob` and `carol`, and
    /// the generated `kid` under `lead`. `carol` is bound by another driver. Two
    /// messages wait for `alice`, one for `bob`. `driver_old` is the driver `driver_a`
    /// with an older program: it declares no `availability`. The same driver also has
    /// a member `alice` in the Swarm `OTHER`.
    fn fixture() -> Value {
        let (messages, deliveries): (Vec<_>, Vec<_>) = [
            message(1, "alice", "queued"),
            message(2, "alice", "queued"),
            message(3, "bob", "queued"),
        ]
        .into_iter()
        .unzip();
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let grants = json!([{"capability": "team.message", "scope": "*"}]);
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {
                "format": 1,
                "orchestrator_member_id": "lead",
                "roles": [
                    {"role_id": "orchestrator", "grants": [
                        {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
                    {"role_id": "worker", "grants": grants}
                ],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"},
                    {"member_id": "carol", "role_id": "worker", "provider": "codex"}
                ],
                "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                    "allowed_providers": ["codex"]}
            },
            "authority": {SWARM: kernel, OTHER: kernel},
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "provider": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1, "grants": grants}],
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER],
                    "capabilities": ["availability", "ext.paseo"]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM, OTHER],
                    "capabilities": ["ack", "lifecycle", "availability"]},
                "driver_old": {"kind": "driver", "id": DRV, "scopes": [SWARM, OTHER],
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM, FOREIGN],
                    "capabilities": ["ack", "lifecycle", "availability"]}
            },
            "passphrases": ["operator"],
            "grants": [],
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1},
                {"session_id": CAROL, "member_id": "carol", "driver_id": DRV_B, "epoch": 1},
                {"session_id": ALICE_2, "member_id": "alice", "driver_id": DRV, "epoch": 1,
                    "swarm_id": OTHER}
            ],
            "messages": messages,
            "deliveries": deliveries
        })
    }

    fn with(mut f: Value, key: &str, value: Value) -> Value {
        f[key] = value;
        f
    }

    /// Adds the operator's grant for `method` with `params`.
    fn granted(mut f: Value, method: &str, params: &Value) -> Value {
        f["grants"].as_array_mut().unwrap().push(
            json!({"operator": "operator", "kind": "operation", "method": method,
                "swarm_id": SWARM, "operation_id": params["operation_id"],
                "request": {"method": method, "params": params}}),
        );
        f
    }

    fn attach_on(conn: &str, caller: &str, swarm: &str) -> Value {
        json!({"name": format!("attach_{conn}"), "connection": conn, "caller": caller,
            "method": "driver.attach", "params": {"swarm_id": swarm, "worker_generation": 1,
                "expected_mode_revision": 1, "operation_id": format!("op-attach-{conn}")}})
    }

    fn attach() -> Value {
        attach_on("w", "driver_a", SWARM)
    }

    fn params(swarm: &str, session: &str, epoch: u64, id: &str, rest: Value) -> Value {
        let mut p = json!({"swarm_id": swarm, "session": {"session_id": session, "epoch": epoch},
            "report_id": id});
        for (k, v) in rest.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    }

    fn call(name: &str, conn: &str, caller: &str, params: Value) -> Value {
        json!({"name": name, "connection": conn, "caller": caller,
            "method": "driver.availability", "params": params})
    }

    /// An `unavailable` report for `session` at epoch 1 by the attached driver.
    fn out(name: &str, session: &str, id: &str, retry_after_ms: Option<u64>) -> Value {
        let mut rest = json!({"state": "unavailable", "reason": "usage_limit"});
        if let Some(ms) = retry_after_ms {
            rest["retry_after_ms"] = json!(ms);
        }
        call(name, "w", "driver_a", params(SWARM, session, 1, id, rest))
    }

    fn back(name: &str, session: &str) -> Value {
        let p = params(SWARM, session, 1, "turn-ok", json!({"state": "available"}));
        call(name, "w", "driver_a", p)
    }

    fn answered(name: &str, state: &str, duplicate: bool) -> Value {
        json!({"name": name, "result": {"state": state, "duplicate": duplicate}})
    }

    fn refused(name: &str, code: &str, reason: &str) -> Value {
        json!({"name": name, "error_code": code, "error_reason": reason})
    }

    fn failed(name: &str, code: &str) -> Value {
        json!({"name": name, "error_code": code})
    }

    /// `expected` of a step with the stored record of `alice` after it.
    fn leaves(mut expected: Value, record: Value) -> Value {
        expected["availability"] = json!({"alice": record});
        expected
    }

    /// A record of `alice` that waits for one hour.
    fn waiting() -> Value {
        json!({"alice": {"state": "unavailable", "reason": "usage_limit", "report_id": "turn-1",
            "retry_after_ms": 60 * MINUTE, "wait_end_ms": NOW + 60 * MINUTE}})
    }

    // ------------------------------------------------------------ driver.availability

    /// Each check in its order: a request that fails several gets the first one.
    #[test]
    fn the_first_failing_check_decides() {
        let unavailable = json!({"state": "unavailable", "reason": "network"});
        let too_long = json!({"state": "unavailable", "reason": "network",
            "retry_after_ms": 604_800_001u64});
        let a = |name: &str, swarm: &str, session: &str, epoch: u64, rest: &Value| {
            call(
                name,
                "w",
                "driver_a",
                params(swarm, session, epoch, "r", rest.clone()),
            )
        };
        let free_text = json!({"state": "unavailable", "reason": "network",
            "message": "provider text"});
        run(
            json!({"fixture": fixture(), "steps": [
                // Not attached yet: the session is not looked at.
                a("no_attachment", SWARM, UNKNOWN, 1, &unavailable),
                attach(),
                // The params come before the Swarm, the Swarm before all others.
                a("params", FOREIGN, UNKNOWN, 1, &too_long),
                a("free_text", SWARM, ALICE, 1, &free_text),
                a("swarm", FOREIGN, UNKNOWN, 1, &unavailable),
                a("session", SWARM, UNKNOWN, 1, &unavailable),
                a("session_of_another_swarm", SWARM, ALICE_2, 1, &unavailable),
                a("session_of_another_driver", SWARM, CAROL, 1, &unavailable),
                a("epoch", SWARM, ALICE, 2, &unavailable),
                // A role that may not call it.
                json!({"name": "role", "caller": "operator", "method": "driver.availability",
                    "params": params(SWARM, ALICE, 1, "r", unavailable.clone())}),
                // The capability comes before the session.
                attach_on("old", "driver_old", SWARM),
                call("capability", "old", "driver_old",
                    params(SWARM, UNKNOWN, 1, "r", unavailable.clone())),
                // The attachment comes before the session.
                a("superseded", SWARM, UNKNOWN, 1, &unavailable),
            ]}),
            json!({
                "step_expectations": [
                    refused("no_attachment", "conflict", "not_attached"),
                    failed("params", "invalid_params"),
                    failed("free_text", "invalid_params"),
                    failed("swarm", "not_found"),
                    failed("session", "not_found"),
                    failed("session_of_another_swarm", "not_found"),
                    failed("session_of_another_driver", "not_found"),
                    failed("epoch", "conflict"),
                    failed("role", "forbidden"),
                    json!({"name": "capability", "error_code": "forbidden",
                        "error_data_absent": true}),
                    refused("superseded", "conflict", "attachment_revoked")
                ],
                "availability": {"alice": null, "carol": null},
                "audit_counts": {"member.unavailable": 0, "member.probing": 0}
            }),
        );
    }

    /// Protocol 0.2 does not know the method: the connection ends.
    #[test]
    fn a_lower_version_does_not_know_the_method() {
        let mut step = call(
            "r",
            "w",
            "driver_a",
            params(SWARM, ALICE, 1, "r", json!({"state": "available"})),
        );
        step["version"] = json!("0.2");
        run(
            json!({"fixture": fixture(), "steps": [step]}),
            json!({"step_expectations": [
                {"name": "r", "error_code": "protocol_error", "closed": true}]}),
        );
    }

    /// A `native` Swarm refuses the method, also without the capability, and a
    /// never-switched one too.
    #[test]
    fn a_native_swarm_refuses_the_method() {
        for revision in [0, 2] {
            let f = with(
                fixture(),
                "authority",
                json!({SWARM: {"authority": "native", "native_mode": "off",
                    "mode_revision": revision}}),
            );
            let p = params(SWARM, ALICE, 1, "r", json!({"state": "available"}));
            run(
                json!({"fixture": f, "steps": [
                    call("r", "w", "driver_a", p.clone()),
                    call("old", "o", "driver_old", p)
                ]}),
                json!({"step_expectations": [
                    refused("r", "conflict", "not_kernel_primary"),
                    refused("old", "conflict", "not_kernel_primary")
                ]}),
            );
        }
    }

    /// The states a report leads to, with the audit events. `since` stays over further
    /// reports; `0` is `probing` at once with two events; a good turn without a record
    /// writes nothing.
    #[test]
    fn reports_set_replace_and_end_the_record() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                back("nothing", ALICE),
                out("first", ALICE, "turn-1", Some(5 * MINUTE)),
                {"name": "later", "tick": true, "advance_ms": MINUTE},
                call("second", "w", "driver_a", params(SWARM, ALICE, 1, "turn-2",
                    json!({"state": "unavailable", "reason": "signed_out"}))),
                out("at_once", ALICE, "turn-3", Some(0)),
                back("good", ALICE),
                back("good_again", ALICE)
            ]}),
            json!({
                "step_expectations": [
                    leaves(answered("nothing", "available", false), Value::Null),
                    leaves(answered("first", "unavailable", false), json!({
                        "state": "unavailable", "reason": "usage_limit", "epoch": 1,
                        "report_id": "turn-1", "since_ms": NOW, "reported_at_ms": NOW,
                        "retry_after_ms": 5 * MINUTE, "wait_end_ms": NOW + 5 * MINUTE,
                        "probe": null})),
                    leaves(answered("second", "unavailable", false), json!({
                        "state": "unavailable", "reason": "signed_out", "report_id": "turn-2",
                        "since_ms": NOW, "reported_at_ms": NOW + MINUTE,
                        "retry_after_ms": null, "wait_end_ms": null})),
                    leaves(answered("at_once", "probing", false), json!({
                        "state": "probing", "report_id": "turn-3", "since_ms": NOW,
                        "retry_after_ms": 0, "wait_end_ms": null, "probe": null})),
                    leaves(answered("good", "available", false), Value::Null),
                    leaves(answered("good_again", "available", false), Value::Null)
                ],
                "availability": {"bob": null, "kid": null},
                "audit_counts": {"member.unavailable": 3, "member.probing": 1,
                    "member.available": 1},
                "audit_details": {
                    "member.unavailable": {"includes": ["member alice epoch 1 reason ", "held 2"]},
                    "member.probing": {"includes": ["member alice epoch 1 cause time"]},
                    "member.available": {"includes": ["member alice epoch 1 cause turn"]}
                }
            }),
        );
    }

    /// A repeat answers with the current state and changes nothing; another report
    /// under the same ID is a conflict. The ledger keeps the ID over a restart and a
    /// new attachment; only the last ID of an existing record counts.
    #[test]
    fn a_repeated_report_changes_nothing() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                out("first", ALICE, "turn-1", Some(5 * MINUTE)),
                {"name": "later", "tick": true, "advance_ms": MINUTE},
                out("repeat", ALICE, "turn-1", Some(5 * MINUTE)),
                out("other_wait", ALICE, "turn-1", Some(6 * MINUTE)),
                call("other_state", "w", "driver_a", params(SWARM, ALICE, 1, "turn-1",
                    json!({"state": "available"}))),
                {"name": "over", "tick": true, "advance_ms": 4 * MINUTE},
                out("repeat_while_probing", ALICE, "turn-1", Some(5 * MINUTE)),
                {"name": "restart", "restart": true},
                json!({"name": "again", "connection": "w", "caller": "driver_a",
                    "method": "driver.attach", "params": {"swarm_id": SWARM,
                        "worker_generation": 1, "expected_mode_revision": 1,
                        "operation_id": "op-attach-2"}}),
                out("repeat_after_restart", ALICE, "turn-1", Some(5 * MINUTE)),
                out("newer", ALICE, "turn-2", None),
                out("older", ALICE, "turn-1", Some(5 * MINUTE))
            ]}),
            json!({
                "step_expectations": [
                    answered("first", "unavailable", false),
                    leaves(answered("repeat", "unavailable", true),
                        json!({"reported_at_ms": NOW, "wait_end_ms": NOW + 5 * MINUTE})),
                    refused("other_wait", "conflict", "operation_conflict"),
                    leaves(refused("other_state", "conflict", "operation_conflict"),
                        json!({"state": "unavailable"})),
                    {"name": "over", "availability": {"alice": {"state": "probing"}}},
                    leaves(answered("repeat_while_probing", "probing", true),
                        json!({"state": "probing", "reported_at_ms": NOW})),
                    answered("repeat_after_restart", "probing", true),
                    leaves(answered("newer", "unavailable", false), json!({"report_id": "turn-2"})),
                    // Only the last ID is remembered: this is an ordinary report.
                    leaves(answered("older", "unavailable", false), json!({"report_id": "turn-1"}))
                ],
                "audit_counts": {"member.unavailable": 3, "member.probing": 1}
            }),
        );
    }

    /// 20 reports, then 1 per minute, for the member and not for the connection, the
    /// session or the Driver. A repeat and a good turn pass with an empty bucket.
    #[test]
    fn the_budget_belongs_to_the_member() {
        let f = resetting(fixture());
        let mut steps = vec![attach()];
        let mut expected = Vec::new();
        for i in 1..=20 {
            let name = format!("r{i}");
            steps.push(out(&name, ALICE, &format!("turn-{i}"), Some(MINUTE)));
            expected.push(answered(&name, "unavailable", false));
        }
        let busy = |name: &str| {
            json!({"name": name, "error_code": "busy",
                "error_data": {"retry_after_ms": MINUTE}})
        };
        let in_other = |name: &str, conn: &str| {
            let rest = json!({"state": "unavailable", "reason": "network"});
            call(
                name,
                conn,
                "driver_a",
                params(OTHER, ALICE_2, 1, "turn-x", rest),
            )
        };
        steps.extend([
            out("empty", ALICE, "turn-21", Some(MINUTE)),
            // Refusals do not use it up either.
            out("repeat", ALICE, "turn-20", Some(MINUTE)),
            back("good", ALICE),
            out("still_empty", ALICE, "turn-21", Some(MINUTE)),
            out("other_member", BOB, "turn-1", Some(MINUTE)),
            attach_on("x", "driver_a", OTHER),
            in_other("other_swarm", "x"),
            json!({"name": "bind", "connection": "w", "caller": "driver_a",
                "method": "session.bind", "params": {"swarm_id": SWARM, "member_id": "alice",
                    "binding": {"kind": "paseo", "agent_id": "agent-2"},
                    "operation_id": "op-bind", "intent_id": INTENT}}),
            json!({"name": "new_session", "connection": "w", "caller": "driver_a",
                "method": "driver.availability", "params": {"swarm_id": SWARM,
                    "report_id": "turn-21", "state": "unavailable", "reason": "network",
                    "use_results": {"session": "bind.session"}}}),
            json!({"name": "lost", "close": "w"}),
            json!({"name": "attach_again", "connection": "w", "caller": "driver_a",
                "method": "driver.attach", "params": {"swarm_id": SWARM,
                    "worker_generation": 1, "expected_mode_revision": 1,
                    "operation_id": "op-attach-2"}}),
            json!({"name": "new_connection", "connection": "w", "caller": "driver_a",
                "method": "driver.availability", "params": {"swarm_id": SWARM,
                    "report_id": "turn-21", "state": "unavailable", "reason": "network",
                    "use_results": {"session": "bind.session"}}}),
            json!({"name": "minute", "tick": true, "advance_ms": MINUTE}),
            json!({"name": "refilled", "connection": "w", "caller": "driver_a",
                "method": "driver.availability", "params": {"swarm_id": SWARM,
                    "report_id": "turn-21", "state": "unavailable", "reason": "network",
                    "use_results": {"session": "bind.session"}}}),
            json!({"name": "only_one", "connection": "w", "caller": "driver_a",
                "method": "driver.availability", "params": {"swarm_id": SWARM,
                    "report_id": "turn-22", "state": "unavailable", "reason": "network",
                    "use_results": {"session": "bind.session"}}}),
            json!({"name": "restart", "restart": true}),
            json!({"name": "attach_third", "connection": "w", "caller": "driver_a",
                "method": "driver.attach", "params": {"swarm_id": SWARM,
                    "worker_generation": 1, "expected_mode_revision": 1,
                    "operation_id": "op-attach-3"}}),
            json!({"name": "full_after_restart", "connection": "w", "caller": "driver_a",
                "method": "driver.availability", "params": {"swarm_id": SWARM,
                    "report_id": "turn-22", "state": "unavailable", "reason": "network",
                    "use_results": {"session": "bind.session"}}}),
        ]);
        expected.extend([
            leaves(busy("empty"), json!({"report_id": "turn-20"})),
            answered("repeat", "unavailable", true),
            answered("good", "available", false),
            leaves(busy("still_empty"), Value::Null),
            answered("other_member", "unavailable", false),
            answered("other_swarm", "unavailable", false),
            busy("new_session"),
            busy("new_connection"),
            answered("refilled", "unavailable", false),
            busy("only_one"),
            answered("full_after_restart", "unavailable", false),
        ]);
        run(
            json!({"fixture": f, "steps": steps}),
            json!({"step_expectations": expected,
                "availability": {format!("{OTHER}/alice"): {"report_id": "turn-x"}}}),
        );
    }

    /// Only a stored change costs a call: with one call left, a report that fails before
    /// its commit leaves it for the retry. When only the answer is lost, the call is
    /// spent and the retry is a repeat.
    #[test]
    fn a_report_that_is_not_stored_costs_nothing() {
        let before = points::AVAILABILITY_WRITE_POINTS.map(|p| (p, false));
        for (point, stored) in before.into_iter().chain([(AFTER_COMMIT, true)]) {
            let mut steps = vec![attach()];
            let mut expected = Vec::new();
            for i in 1..20 {
                let name = format!("r{i}");
                steps.push(out(&name, ALICE, &format!("turn-{i}"), Some(MINUTE)));
                expected.push(answered(&name, "unavailable", false));
            }
            let mut faulty = out("fault", ALICE, "turn-20", Some(MINUTE));
            faulty["fail_point"] = json!(point);
            steps.extend([
                faulty,
                out("retry", ALICE, "turn-20", Some(MINUTE)),
                out("empty", ALICE, "turn-21", Some(MINUTE)),
            ]);
            let left = if stored { "turn-20" } else { "turn-19" };
            expected.extend([
                leaves(failed("fault", "internal"), json!({"report_id": left})),
                answered("retry", "unavailable", stored),
                json!({"name": "empty", "error_code": "busy",
                    "error_data": {"retry_after_ms": MINUTE}}),
            ]);
            run(
                json!({"fixture": fixture(), "steps": steps}),
                json!({"step_expectations": expected,
                    "audit_counts": {"member.unavailable": 20}}),
            );
        }
    }

    /// Other members keep their records, and the same member ID in another Swarm is
    /// another member.
    #[test]
    fn a_report_changes_one_member_of_one_swarm() {
        let mut f = fixture();
        f["availability"] = json!({"bob": {"state": "unavailable"},
            format!("{OTHER}/alice"): {"state": "probing"}});
        run(
            json!({"fixture": f, "steps": [
                attach(), out("r", ALICE, "turn-1", None), back("good", ALICE)]}),
            json!({"step_expectations": [answered("r", "unavailable", false)],
                "availability": {"alice": null, "bob": {"state": "unavailable"},
                    format!("{OTHER}/alice"): {"state": "probing"}}}),
        );
    }

    // ------------------------------------------------------------ time

    /// The timer pass ends a wait at the first instant that is not before its end, and
    /// only once. Without a time nothing but another event ends it.
    #[test]
    fn the_timer_ends_a_wait() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                out("timed", ALICE, "turn-1", Some(MINUTE)),
                out("open", BOB, "turn-1", None),
                {"name": "early", "tick": true, "advance_ms": MINUTE - 1},
                {"name": "due", "tick": true, "advance_ms": 1},
                {"name": "after", "tick": true, "advance_ms": 8 * 24 * 60 * MINUTE}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "early", "availability": {"alice": {"state": "unavailable"}}},
                    {"name": "due", "availability": {"alice": {"state": "probing",
                        "wait_end_ms": null, "report_id": "turn-1", "since_ms": NOW}}}
                ],
                "availability": {"alice": {"state": "probing"}, "bob": {"state": "unavailable"}},
                "audit_counts": {"member.probing": 1}
            }),
        );
    }

    /// The wall clock went back by an hour while the kernel was stopped: the end moves
    /// to now plus the duration, and no further at the next start. A wait that the
    /// clock did not stretch keeps its end. The correction comes before the first
    /// request, also when no timer pass ran yet.
    #[test]
    fn a_clock_that_went_back_never_stretches_a_wait() {
        let mut f = fixture();
        f["availability"] = json!({
            "alice": {"state": "unavailable", "retry_after_ms": 10 * MINUTE,
                "reported_at_ms": NOW, "wait_end_ms": NOW + 10 * MINUTE},
            "bob": {"state": "unavailable", "retry_after_ms": 120 * MINUTE,
                "reported_at_ms": NOW - 90 * MINUTE, "wait_end_ms": NOW + 30 * MINUTE}});
        let start = NOW - 60 * MINUTE;
        run(
            json!({"fixture": f, "steps": [
                {"name": "back", "restart": true, "wall_back_ms": 60 * MINUTE},
                {"name": "read", "caller": "driver_a", "method": "swarm.status",
                    "params": {"swarm_id": SWARM}}
            ]}),
            json!({
                "step_expectations": [{"name": "read", "availability": {
                    "alice": {"wait_end_ms": start + 10 * MINUTE},
                    "bob": {"wait_end_ms": NOW + 30 * MINUTE}}}],
                "audit_counts": {"member.probing": 0, "member.unavailable": 0}
            }),
        );
        run(
            json!({"fixture": f, "steps": [
                {"name": "back", "restart": true, "wall_back_ms": 60 * MINUTE},
                {"name": "first", "tick": true},
                {"name": "again", "restart": true},
                {"name": "second", "tick": true, "advance_ms": MINUTE},
                {"name": "due", "tick": true, "advance_ms": 9 * MINUTE}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "first", "availability": {
                        "alice": {"wait_end_ms": start + 10 * MINUTE, "reported_at_ms": NOW},
                        "bob": {"wait_end_ms": NOW + 30 * MINUTE}}},
                    {"name": "second", "availability": {
                        "alice": {"wait_end_ms": start + 10 * MINUTE}}},
                    {"name": "due", "availability": {"alice": {"state": "probing"},
                        "bob": {"state": "unavailable"}}}
                ],
                // The correction itself is no change of state.
                "audit_counts": {"member.probing": 1, "member.unavailable": 0}
            }),
        );
    }

    // ------------------------------------------------------------ other causes

    /// An approved launch of `alice` whose reset intent the driver holds. A reset,
    /// not a create: `alice` has a session, and a create binds only into absence
    /// (SPEC §15.8).
    fn resetting(mut f: Value) -> Value {
        f["intents"] = json!([{"intent_id": INTENT, "kind": "reset", "member_id": "alice",
            "origin": "apply", "replay_key": "rk-alice", "state": "dispatching",
            "lease_epoch": 1, "driver_epoch": 1, "launch_digest": d("bb"),
            "prompt_digest": d("cc"),
            "expected_session": {"session_id": ALICE, "epoch": 1}}]);
        f
    }

    /// A new session of a member that is out starts in
    /// `probing` without a report, and a report for the old session is refused.
    #[test]
    fn a_new_session_starts_by_probing() {
        for state in ["unavailable", "probing"] {
            let mut f = resetting(fixture());
            f["availability"] = json!({"alice": {"state": state, "reason": "signed_out",
                "report_id": "turn-1", "since_ms": NOW - MINUTE}});
            run(
                json!({"fixture": f, "steps": [
                    attach(),
                    {"name": "bind", "connection": "w", "caller": "driver_a",
                        "method": "session.bind", "params": {"swarm_id": SWARM,
                            "member_id": "alice",
                            "binding": {"kind": "paseo", "agent_id": "agent-2"},
                            "operation_id": "op-bind", "intent_id": INTENT}},
                    out("late", ALICE, "turn-9", None),
                    back("late_good", ALICE)
                ]}),
                json!({
                    "step_expectations": [
                        leaves(json!({"name": "bind", "result_has": ["session"]}), json!({
                            "state": "probing", "epoch": 2, "reason": "signed_out",
                            "report_id": null, "since_ms": NOW - MINUTE, "probe": null})),
                        failed("late", "conflict"),
                        leaves(failed("late_good", "conflict"), json!({"state": "probing"}))
                    ],
                    "audit_counts": {"member.probing": 1, "member.unavailable": 0},
                    "audit_details": {"member.probing": {
                        "includes": ["member alice epoch 2 cause new_session"]}}
                }),
            );
        }
    }

    /// A reset requested by the Operator: nothing changes before the new session is
    /// bound.
    #[test]
    fn a_reset_changes_the_record_only_with_its_bind() {
        let f = resetting(fixture());
        let bind = |name: &str, extra: Value| {
            let mut p = json!({"swarm_id": SWARM, "member_id": "alice",
                "binding": {"kind": "paseo", "agent_id": format!("agent-{name}")},
                "operation_id": format!("op-{name}")});
            for (k, v) in extra.as_object().unwrap() {
                p[k] = v.clone();
            }
            json!({"name": name, "connection": "w", "caller": "driver_a",
                "method": "session.bind", "params": p})
        };
        run(
            json!({"fixture": f, "steps": [
                attach(),
                bind("bind", json!({"intent_id": INTENT})),
                {"name": "out", "connection": "w", "caller": "driver_a",
                    "method": "driver.availability", "params": {"swarm_id": SWARM,
                        "report_id": "turn-1", "state": "unavailable", "reason": "runtime_lost",
                        "use_results": {"session": "bind.session"}}},
                {"name": "reset", "caller": "operator", "method": "member.reset",
                    "params": {"swarm_id": SWARM, "member_id": "alice",
                        "replay_key": "rk-reset", "operation_id": "op-reset",
                        "use_results": {"expected_session": "bind.session"}}},
                {"name": "lease", "connection": "w", "caller": "driver_a",
                    "method": "driver.intents", "params": {"swarm_id": SWARM}},
                bind("again", json!({"use_results": {"intent_id": "reset.intent_id"}}))
            ]}),
            json!({
                "step_expectations": [
                    // Without a record a new session needs none.
                    leaves(json!({"name": "bind"}), Value::Null),
                    leaves(json!({"name": "out"}), json!({"state": "unavailable", "epoch": 2})),
                    leaves(json!({"name": "reset"}), json!({"state": "unavailable", "epoch": 2})),
                    leaves(json!({"name": "again"}), json!({"state": "probing", "epoch": 3}))
                ],
                "audit_counts": {"member.probing": 1}
            }),
        );
    }

    /// A terminated member loses its record, and only that member.
    #[test]
    fn termination_ends_the_record() {
        let mut f = fixture();
        f["availability"] = json!({"kid": {"state": "unavailable"}, "bob": {"state": "probing"}});
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "end", "connection": "w", "caller": "driver_a",
                    "method": "member.terminate", "params": {"swarm_id": SWARM, "scope": "one",
                        "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                        "operation_id": "op-end"}},
                out("gone", KID, "turn-1", None)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "end", "result_has": ["lineage_revision"]},
                    failed("gone", "conflict")
                ],
                "availability": {"kid": null, "bob": {"state": "probing"}},
                "audit_counts": {"member.available": 1},
                "audit_details": {"member.available": {
                    "includes": ["member kid epoch 1 cause terminated"]}}
            }),
        );
    }

    /// `stop_all` ends the records of the generated members.
    #[test]
    fn stop_all_ends_the_records_of_generated_members() {
        let stop = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"});
        let mut f = granted(fixture(), "member.terminate", &stop);
        f["availability"] = json!({"kid": {"state": "probing"}, "bob": {"state": "unavailable"}});
        run(
            json!({"fixture": f, "steps": [attach(),
                {"name": "stop", "caller": "operator", "method": "member.terminate",
                    "params": stop}]}),
            json!({
                "step_expectations": [{"name": "stop", "result_has": ["lineage_revision"]}],
                "availability": {"kid": null, "bob": {"state": "unavailable"}},
                "audit_counts": {"member.available": 1}
            }),
        );
    }

    /// A `policy.commit` that removes a member ends its record and the record of the
    /// generated member below it; a commit that keeps the member changes nothing.
    #[test]
    fn a_member_removed_from_the_policy_loses_its_record() {
        for removes in [true, false] {
            let mut f = fixture();
            f["lineage"][0]["parent_member_id"] = json!("alice");
            f["availability"] = json!({"alice": {"state": "unavailable"},
                "kid": {"state": "probing"}, "bob": {"state": "probing"}});
            let mut policy = f["policy"].clone();
            let plan = if removes {
                policy["members"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|m| m["member_id"] != "alice");
                json!([{"action": "archive", "member_id": "alice", "replay_key": "rk-alice",
                    "expected_session": {"session_id": ALICE, "epoch": 1}}])
            } else {
                policy["concurrency"]["expiry_minutes"] = json!(31);
                json!([])
            };
            let commit = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
                "policy": policy, "plan": plan, "operation_id": "op-commit"});
            let f = granted(f, "policy.commit", &commit);
            let record = |state: &str| {
                if removes {
                    Value::Null
                } else {
                    json!({"state": state})
                }
            };
            let mut expected = json!({
                "step_expectations": [{"name": "commit", "result_fields": {"revision": 2}}],
                "availability": {"alice": record("unavailable"), "kid": record("probing"),
                    "bob": {"state": "probing"}},
                "audit_counts": {"member.available": if removes { 2 } else { 0 }}
            });
            if removes {
                expected["audit_details"] =
                    json!({"member.available": {"includes": ["epoch 1 cause "]}});
            }
            run(
                json!({"fixture": f, "steps": [
                    {"name": "commit", "caller": "operator", "method": "policy.commit",
                        "params": commit}]}),
                expected,
            );
        }
    }

    /// An attached Driver that cannot report a good turn ends every record of the
    /// Swarm, once; one with the capability changes nothing, and neither does the end
    /// of a connection.
    #[test]
    fn an_attachment_without_the_capability_ends_every_record() {
        let records = json!({"alice": {"state": "unavailable"}, "bob": {"state": "probing"},
            format!("{OTHER}/alice"): {"state": "unavailable"}});
        let f = with(fixture(), "availability", records.clone());
        run(
            json!({"fixture": f, "steps": [
                attach(),
                {"name": "lost", "close": "w"},
                attach_on("w2", "driver_a", SWARM),
                attach_on("old", "driver_old", SWARM),
                attach_on("old", "driver_old", SWARM)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "attach_w2", "availability": records},
                    {"name": "attach_old", "result_has": ["driver_epoch"]}
                ],
                "availability": {"alice": null, "bob": null,
                    format!("{OTHER}/alice"): {"state": "unavailable"}},
                "audit_counts": {"member.available": 2},
                "audit_details": {"member.available": {
                    "includes": ["cause driver_without_availability"]}}
            }),
        );
    }

    fn begin() -> Value {
        json!({"swarm_id": SWARM, "operation_id": "op-b", "to": "native", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": 1, "expected_placement_revision": 0,
            "expected_driver_epoch": 1, "drain_timeout_ms": 600_000,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}})
    }

    /// Reports stay allowed while the Swarm drains, an aborted switch keeps the
    /// records, and the commit to `native` ends them.
    #[test]
    fn a_switch_to_native_ends_every_record() {
        for commits in [true, false] {
            let mut f = granted(fixture(), "paseo.swarm.mode.begin", &begin());
            f["principals"]["driver_a"]["operator"] = json!(OP);
            let end = if commits {
                "paseo.swarm.mode.commit"
            } else {
                "paseo.swarm.mode.abort"
            };
            let mut steps = vec![
                attach(),
                json!({"name": "b", "caller": "operator", "method": "paseo.swarm.mode.begin",
                    "params": begin()}),
                out("draining", ALICE, "turn-1", None),
                out("second", BOB, "turn-1", Some(0)),
            ];
            if commits {
                steps.push(json!({"name": "deadline", "tick": true, "advance_ms": 600_000}));
            }
            let mut params = json!({"operation_id": "op-end",
                "use_results": {"transition_id": "b.transition_id"}});
            if !commits {
                params["reason"] = json!("changed my mind");
            }
            steps.push(json!({"name": "end", "caller": "operator", "method": end,
                "params": params}));
            let record = |state: &str| {
                if commits {
                    Value::Null
                } else {
                    json!({"state": state})
                }
            };
            run(
                json!({"fixture": f, "steps": steps}),
                json!({
                    "step_expectations": [
                        {"name": "b", "result_has": ["transition_id"]},
                        answered("draining", "unavailable", false),
                        answered("second", "probing", false),
                        {"name": "end", "result_has": ["mode_revision"]}
                    ],
                    "availability": {"alice": record("unavailable"), "bob": record("probing")},
                    "audit_counts": {"member.available": if commits { 2 } else { 0 }},
                    "audit_details": {"member.available": {"includes": ["cause switched"]}}
                }),
            );
        }
    }

    /// The offline downgrade ends the records too.
    #[test]
    fn an_offline_downgrade_ends_every_record() {
        let f = with(fixture(), "availability", waiting());
        run(
            json!({"fixture": f, "steps": [{"name": "down", "offline_downgrade": {
                "operator": "operator", "params": {"swarm_id": SWARM,
                    "operation_id": "op-down", "native_mode": "off",
                    "expected_mode_revision": 1, "expected_policy_revision": 1,
                    "expected_lineage_revision": 1, "expected_placement_revision": 0,
                    "expected_driver_epoch": 0}}}]}),
            json!({
                "step_expectations": [{"name": "down", "result_has": ["handback"]}],
                "authority": {SWARM: {"authority": "native"}},
                "availability": {"alice": null},
                "audit_counts": {"member.available": 1},
                "audit_details": {"member.available": {
                    "includes": ["member alice epoch 1 cause downgraded"]}}
            }),
        );
    }

    // ------------------------------------------------------------ atomicity

    /// A report that fails at any write point changes nothing; the same report then
    /// succeeds and is no repeat.
    #[test]
    fn a_failed_report_changes_nothing() {
        for point in points::AVAILABILITY_WRITE_POINTS {
            let mut faulty = out("fault", ALICE, "turn-2", None);
            faulty["fail_point"] = json!(point);
            let mut good = back("good_fault", ALICE);
            good["fail_point"] = json!(point);
            run(
                json!({"fixture": with(fixture(), "availability", waiting()), "steps": [
                    attach(), faulty, good,
                    out("retry", ALICE, "turn-2", None)]}),
                json!({
                    "step_expectations": [
                        leaves(failed("fault", "internal"), json!({"report_id": "turn-1"})),
                        leaves(failed("good_fault", "internal"), json!({"report_id": "turn-1"})),
                        leaves(answered("retry", "unavailable", false),
                            json!({"report_id": "turn-2"}))
                    ],
                    "audit_counts": {"member.unavailable": 1, "member.available": 0}
                }),
            );
        }
    }

    /// The record changes in the transaction of its cause: when that fails after the
    /// record was written, both are as before.
    #[test]
    fn a_failed_cause_keeps_the_record() {
        for point in [points::ATTACH_AFTER_AUDIT, points::ATTACH_COMMIT] {
            let mut old = attach_on("old", "driver_old", SWARM);
            old["fail_point"] = json!(point);
            run(
                json!({"fixture": with(fixture(), "availability", waiting()),
                    "steps": [old]}),
                json!({"step_expectations": [failed("attach_old", "internal")],
                    "availability": waiting(), "audit_counts": {"member.available": 0}}),
            );
        }
        let mut f = fixture();
        f["availability"] = json!({"kid": {"state": "unavailable"}});
        run(
            json!({"fixture": f, "steps": [attach(),
                {"name": "end", "fail_point": points::LIFECYCLE_COMMIT, "connection": "w",
                    "caller": "driver_a", "method": "member.terminate",
                    "params": {"swarm_id": SWARM, "scope": "one",
                        "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                        "operation_id": "op-end"}}]}),
            json!({"step_expectations": [failed("end", "internal")],
                "availability": {"kid": {"state": "unavailable"}},
                "audit_counts": {"member.available": 0, "member.terminate": 0}}),
        );
    }

    // ------------------------------------------------------------ leases and the probe

    const D1: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const D2: &str = "dlv_2123456789ABCDEFGHJKMNPQRS";
    const D3: &str = "dlv_3123456789ABCDEFGHJKMNPQRS";
    const D4: &str = "dlv_4123456789ABCDEFGHJKMNPQRS";
    const TTL: u64 = 2 * MINUTE;
    const DAY: u64 = 24 * 60 * MINUTE;

    fn driver(name: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": method,
            "params": params})
    }

    fn lease(name: &str) -> Value {
        driver(name, "driver.lease", json!({"max": 8}))
    }

    fn leased(name: &str, ids: &[&str]) -> Value {
        json!({"name": name, "leases": ids})
    }

    fn report(name: &str, id: &str, epoch: u64, outcome: Value) -> Value {
        let p = json!({"delivery_id": id, "lease_epoch": epoch, "outcome": outcome});
        driver(name, "driver.report", p)
    }

    fn handed_off(name: &str, id: &str) -> Value {
        report(name, id, 1, json!({"kind": "handed_off"}))
    }

    fn occupancy(name: &str, session: &str, state: &str) -> Value {
        driver(
            name,
            "driver.occupancy",
            json!({"sessions": [{"session": {"session_id": session, "epoch": 1}, "state": state}]}),
        )
    }

    fn tick(name: &str, ms: u64) -> Value {
        json!({"name": name, "tick": true, "advance_ms": ms})
    }

    fn at(name: &str, records: Value) -> Value {
        json!({"name": name, "availability": records})
    }

    /// `alice` is `probing`; a third message for it comes from another sender, `bob`.
    fn probing() -> Value {
        let mut f = fixture();
        let (mut m, dl) = message(4, "alice", "queued");
        m["from_member_id"] = json!("bob");
        f["messages"].as_array_mut().unwrap().push(m);
        f["deliveries"].as_array_mut().unwrap().push(dl);
        with(f, "availability", json!({"alice": {"state": "probing"}}))
    }

    fn states(pairs: &[(&str, &str)]) -> Value {
        pairs
            .iter()
            .map(|(id, s)| ((*id).to_owned(), json!({"state": s})))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    /// Nothing is leased to a member that is out; `bob`, with the same provider, gets
    /// its message. After a good turn the queue goes on in its order.
    #[test]
    fn an_unavailable_member_gets_nothing_and_keeps_its_queue() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                out("out", ALICE, "turn-1", None),
                lease("while_out"),
                lease("still_out"),
                back("good", ALICE),
                lease("after")
            ]}),
            json!({
                "step_expectations": [
                    leased("while_out", &[D3]),
                    leased("still_out", &[]),
                    leased("after", &[D1])
                ],
                "delivery_states": states(&[(D1, "dispatching"), (D2, "queued")])
            }),
        );
    }

    /// The end of a probe is stored with the report of the idle session. When the
    /// ledger cannot be read after that, the call still succeeds and the hint is sent.
    #[test]
    fn an_idle_that_ended_a_probe_is_never_answered_with_an_error() {
        let mut idle = occupancy("idle", ALICE, "idle");
        idle["fail_point"] = json!("store.reads_after_commit");
        // Past the pacing interval of one second.
        idle["advance_ms"] = json!(2_000);
        run(
            json!({"fixture": probing(), "steps": [
                attach(), lease("first"), handed_off("handoff", D1), idle, lease("second")]}),
            json!({"step_expectations": [
                leased("first", &[D1, D3]),
                at("handoff", json!({"alice": {"probe": D1}})),
                {"name": "idle", "result": {}, "events": ["delivery.available"],
                    "availability": {"alice": {"state": "probing", "probe": null}}},
                // The sender that waited longest comes first.
                leased("second", &[D4])
            ]}),
        );
    }

    /// `probing` lets one delivery through, over a restart too. It closes at the first
    /// `idle` after the handoff and not at one before it.
    #[test]
    fn a_probe_closes_at_the_first_idle_after_the_handoff() {
        run(
            json!({"fixture": probing(), "steps": [
                attach(),
                lease("first"),
                lease("one_only"),
                occupancy("too_early", ALICE, "idle"),
                lease("still_open"),
                handed_off("handoff", D1),
                occupancy("running", ALICE, "running"),
                lease("after_handoff"),
                {"name": "restart", "restart": true},
                {"name": "again", "connection": "w", "caller": "driver_a",
                    "method": "driver.attach", "params": {"swarm_id": SWARM,
                        "worker_generation": 1, "expected_mode_revision": 1,
                        "operation_id": "op-attach-2"}},
                lease("after_restart"),
                occupancy("idle", ALICE, "idle"),
                lease("second"),
                lease("one_again")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "first", "leases": [D1, D3],
                        "availability": {"alice": {"state": "probing", "probe": D1}}},
                    leased("one_only", &[]),
                    at("too_early", json!({"alice": {"probe": D1}})),
                    leased("still_open", &[]),
                    at("handoff", json!({"alice": {"probe": D1}})),
                    leased("after_handoff", &[]),
                    leased("after_restart", &[]),
                    at("idle", json!({"alice": {"state": "probing", "probe": null}})),
                    // The sender that waited longest comes first, as always.
                    {"name": "second", "leases": [D4], "availability": {"alice": {"probe": D4}}},
                    leased("one_again", &[])
                ],
                "audit_counts": {"member.probing": 0, "member.available": 0}
            }),
        );
    }

    /// A probe whose delivery goes back to the queue or fails is over at once.
    #[test]
    fn a_refused_probe_closes_at_once() {
        for (retryable, state) in [(true, "queued"), (false, "failed")] {
            let outcome = json!({"kind": "refused", "retryable": retryable, "reason": "busy"});
            let mut lead_only = probing();
            lead_only["messages"].as_array_mut().unwrap().pop();
            lead_only["deliveries"].as_array_mut().unwrap().pop();
            run(
                json!({"fixture": lead_only, "steps": [
                    attach(), lease("first"), report("refused", D1, 1, outcome), lease("next")]}),
                json!({
                    "step_expectations": [
                        {"name": "refused", "result": {"state": state},
                            "availability": {"alice": {"state": "probing", "probe": null}}},
                        leased("next", &[if retryable { D1 } else { D2 }])
                    ]
                }),
            );
        }
    }

    /// A lease that lapses leaves the probe open until the session is idle. After that
    /// nothing that happens to the old delivery touches the new probe.
    #[test]
    fn only_the_open_probe_closes_it() {
        let resolve = |op: &str, action: Value| {
            let mut p = json!({"swarm_id": SWARM, "delivery_id": D1, "operation_id": op});
            for (k, v) in action.as_object().unwrap() {
                p[k] = v.clone();
            }
            p
        };
        let requeue = resolve(
            "op-r",
            json!({"action": "requeue", "accept_duplicate": true}),
        );
        let f = probing();
        run(
            json!({"fixture": f, "steps": [
                attach(),
                lease("first"),
                tick("lapse", TTL),
                lease("uncertain_blocks"),
                occupancy("idle", ALICE, "idle"),
                lease("second"),
                // Late evidence for the first one, and an Operator.
                {"name": "requeue", "caller": "operator", "approve": "operator", "method": "delivery.resolve",
                    "params": requeue},
                lease("second_still_open"),
                handed_off("handoff", D4),
                occupancy("idle_again", ALICE, "idle"),
                lease("third")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "lapse", "availability": {"alice": {"probe": D1}},
                        "delivery_states": {D1: {"state": "uncertain"}}},
                    leased("uncertain_blocks", &[]),
                    at("idle", json!({"alice": {"probe": null}})),
                    leased("second", &[D4]),
                    {"name": "requeue", "result": {"state": "queued"},
                        "availability": {"alice": {"probe": D4}}},
                    leased("second_still_open", &[]),
                    at("idle_again", json!({"alice": {"probe": null}})),
                    leased("third", &[D1])
                ]
            }),
        );
    }

    /// `driver.reconcile` applies the evidence before the session: both in one call
    /// close the probe; an `idle` with a lease that still runs does not.
    #[test]
    fn a_reconcile_applies_evidence_before_sessions() {
        let call = |name: &str, deliveries: Value| {
            driver(
                name,
                "driver.reconcile",
                json!({"sessions": [{"session": {"session_id": ALICE, "epoch": 1},
                    "state": "idle"}], "deliveries": deliveries}),
            )
        };
        run(
            json!({"fixture": probing(), "steps": [
                attach(),
                lease("first"),
                call("no_evidence", json!([])),
                call("both", json!([{"delivery_id": D1, "lease_epoch": 1,
                    "evidence": "handed_off"}]))
            ]}),
            json!({
                "step_expectations": [
                    at("no_evidence", json!({"alice": {"probe": D1}})),
                    {"name": "both", "availability": {"alice": {"state": "probing",
                        "probe": null}}, "delivery_states": {D1: {"state": "handed_off"}}}
                ]
            }),
        );
    }

    /// Reports and a new session end an open probe; its delivery keeps its own rules.
    #[test]
    fn a_report_or_a_new_session_ends_the_probe() {
        run(
            json!({"fixture": resetting(probing()), "steps": [
                attach(),
                lease("first"),
                out("failed", ALICE, "turn-1", Some(0)),
                lease("another"),
                {"name": "bind", "connection": "w", "caller": "driver_a",
                    "method": "session.bind", "params": {"swarm_id": SWARM,
                        "member_id": "alice", "binding": {"kind": "paseo", "agent_id": "a-2"},
                        "operation_id": "op-bind", "intent_id": INTENT}},
                lease("new_session")
            ]}),
            json!({
                "step_expectations": [
                    at("failed", json!({"alice": {"state": "probing", "probe": null}})),
                    leased("another", &[D4]),
                    at("bind", json!({"alice": {"state": "probing", "probe": null, "epoch": 2}})),
                    // Both pairs wait for their first delivery.
                    leased("new_session", &[])
                ],
                "delivery_states": states(&[(D1, "dispatching"), (D4, "dispatching"),
                    (D2, "queued")])
            }),
        );
    }

    /// The probe is recorded in the transaction of its lease.
    #[test]
    fn a_failed_lease_opens_no_probe() {
        for point in [
            points::APPLY,
            points::APPLY_AFTER_AUDIT,
            points::APPLY_COMMIT,
        ] {
            let mut fault = lease("fault");
            fault["fail_point"] = json!(point);
            run(
                json!({"fixture": probing(), "steps": [attach(), fault, lease("retry")]}),
                json!({"step_expectations": [
                    {"name": "fault", "error_code": "internal",
                        "availability": {"alice": {"probe": null}},
                        "delivery_states": {D1: {"state": "queued", "lease_epoch": 0}}},
                    leased("retry", &[D1, D3])
                ]}),
            );
        }
    }

    /// `delivery.available` announces work that can be leased: not for a member that is
    /// out or whose probe is open, but when the wait, the probe or the record ends.
    /// `inbox.available` is sent all the same: a member may read its inbox while pushes
    /// to it are held back.
    #[test]
    fn delivery_available_is_sent_only_for_messages_that_can_be_leased() {
        let send = |name: &str, key: &str| {
            driver(
                name,
                "message.send",
                json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                    "to": "alice", "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": key}),
            )
        };
        // Past the pacing interval of one second.
        let later = |mut step: Value| {
            step["advance_ms"] = json!(2_000);
            step
        };
        let mut f = fixture();
        f["deliveries"][2]["state"] = json!("expired");
        run(
            json!({"fixture": f, "steps": [
                attach(),
                later(lease("flush")),
                later(out("out", ALICE, "turn-1", None)),
                later(send("sent_while_out", "k1")),
                later(occupancy("idle_while_out", ALICE, "idle")),
                later(out("probing", ALICE, "turn-2", Some(0))),
                later(lease("probe")),
                later(send("sent_while_probe_open", "k2")),
                later(back("good", ALICE))
            ]}),
            json!({"step_expectations": [
                leased("flush", &[D1]),
                {"name": "out", "events": []},
                {"name": "sent_while_out", "events": ["message.state", "inbox.available"]},
                {"name": "idle_while_out", "events": []},
                // D1 still runs, so its pair has no eligible message; the hint is
                // only a hint and says that the member may be served again.
                {"name": "probing", "events": ["delivery.available"]},
                {"name": "sent_while_probe_open", "result_has": ["delivery_id"]},
                {"name": "good", "events": ["delivery.available"]}
            ]}),
        );
    }

    // ------------------------------------------------------------ deadlines

    /// The example of SPEC §14.15: only time in which a message is not held is used up.
    #[test]
    fn the_time_of_a_waiting_message_stands_still() {
        let end = |minutes: u64| NOW + minutes * MINUTE;
        let d1 = |expires: u64, hard: Value, remaining: Value| {
            json!({D1: {"state": "queued", "expires_at_ms": expires, "hard_end_ms": hard,
                "held_remaining_ms": remaining}})
        };
        let step = |name: &str, states: Value| json!({"name": name, "delivery_states": states});
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                tick("t10", 10 * MINUTE),
                out("out", ALICE, "turn-1", Some(5 * MINUTE)),
                // A further report and the end of the wait move nothing.
                tick("t20", 10 * MINUTE),
                out("out_again", ALICE, "turn-2", None),
                tick("t180", 160 * MINUTE),
                back("good", ALICE),
                tick("t185", 5 * MINUTE),
                out("out_third", ALICE, "turn-3", None),
                tick("t300", 115 * MINUTE),
                back("good_again", ALICE),
                tick("t314", 15 * MINUTE - 1),
                tick("t315", 1)
            ]}),
            json!({
                "step_expectations": [
                    step("t10", d1(end(30), Value::Null, Value::Null)),
                    step("out", d1(NOW + DAY, json!(NOW + DAY), json!(20 * MINUTE))),
                    step("t20", d1(NOW + DAY, json!(NOW + DAY), json!(20 * MINUTE))),
                    step("out_again", d1(NOW + DAY, json!(NOW + DAY), json!(20 * MINUTE))),
                    step("good", d1(end(200), json!(NOW + DAY), Value::Null)),
                    step("out_third", d1(NOW + DAY, json!(NOW + DAY), json!(15 * MINUTE))),
                    step("good_again", d1(end(315), json!(NOW + DAY), Value::Null)),
                    step("t314", states(&[(D1, "queued")])),
                    step("t315", states(&[(D1, "expired"), (D2, "expired")]))
                ],
                // `bob` was never out: its message ended after 30 minutes.
                "delivery_states": {D3: {"state": "expired", "hard_end_ms": null,
                    "expires_at_ms": end(30)}}
            }),
        );
    }

    /// Without a good turn a message ends at its hard end: `expired`, or `uncertain`
    /// when an earlier attempt may have arrived. At the same instant the deadline
    /// comes before the end of the wait.
    #[test]
    fn a_held_message_ends_at_its_hard_end() {
        let mut f = fixture();
        f["deliveries"][1]["outcome_unknown"] = json!(true);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                out("out", ALICE, "turn-1", Some(DAY)),
                tick("before", DAY - 1),
                tick("end", 1)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "before", "delivery_states": states(&[(D1, "queued"),
                        (D2, "queued")]), "availability": {"alice": {"state": "unavailable"}}},
                    {"name": "end", "delivery_states": states(&[(D1, "expired"),
                        (D2, "uncertain")]), "availability": {"alice": {"state": "probing"}}}
                ],
                "audit_counts": {"delivery.deadline": 3}
            }),
        );
    }

    /// With a policy of more than 24 hours the deadline set at admission is the hard
    /// end: holding never shortens it.
    #[test]
    fn a_longer_deadline_of_the_policy_is_kept() {
        let mut f = fixture();
        f["deliveries"][0]["expires_at_utc_ms"] = json!(NOW + 2 * DAY);
        run(
            json!({"fixture": f, "steps": [
                attach(), out("out", ALICE, "turn-1", None), back("good", ALICE)]}),
            json!({"step_expectations": [
                {"name": "out", "delivery_states": {D1: {"expires_at_ms": NOW + 2 * DAY,
                    "hard_end_ms": NOW + 2 * DAY, "held_remaining_ms": 2 * DAY}}},
                {"name": "good", "delivery_states": {D1: {"expires_at_ms": NOW + 2 * DAY}}}
            ]}),
        );
    }

    /// A message sent to a member that is out starts held; one that returns to its queue
    /// is held then; a probe stays held and keeps what it had left.
    #[test]
    fn a_message_is_held_when_it_enters_the_queue_of_a_member_that_is_out() {
        let refused = json!({"kind": "refused", "retryable": true, "reason": "busy"});
        let send = driver(
            "send",
            "message.send",
            json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1}, "to": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k1"}),
        );
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                lease("leased"),
                tick("minute", MINUTE),
                // D1 is `dispatching`: it is not held yet, D2 is.
                out("out", ALICE, "turn-1", None),
                report("back", D1, 1, refused.clone()),
                out("at_once", ALICE, "turn-2", Some(0)),
                tick("later", MINUTE),
                lease("probe"),
                report("back_again", D1, 2, refused),
                out("bob_out", BOB, "turn-1", None),
                send,
                {"name": "view", "caller": "operator", "method": "message.list",
                    "params": {"swarm_id": SWARM}}
            ]}),
            json!({
                "step_expectations": [
                    leased("leased", &[D1, D3]),
                    {"name": "out", "delivery_states": {
                        D1: {"expires_at_ms": NOW + 30 * MINUTE, "hard_end_ms": null},
                        D2: {"expires_at_ms": NOW + DAY, "held_remaining_ms": 29 * MINUTE}}},
                    {"name": "back", "delivery_states": {D1: {"state": "queued",
                        "expires_at_ms": NOW + DAY, "held_remaining_ms": 29 * MINUTE}}},
                    {"name": "probe", "leases": [D1], "delivery_states": {D1: {
                        "state": "dispatching", "held_remaining_ms": 29 * MINUTE}}},
                    {"name": "back_again", "delivery_states": {D1: {"state": "queued",
                        "expires_at_ms": NOW + DAY, "held_remaining_ms": 29 * MINUTE}}},
                    // The fourth message, with the latest end it can get.
                    {"name": "view", "result_fields": {
                        "messages.3.delivery.expires_at_ms": NOW + 2 * MINUTE + DAY}}
                ],
                // Its lease lapsed after two minutes; it was never held.
                "delivery_states": {D3: {"state": "uncertain", "hard_end_ms": null}}
            }),
        );
    }

    /// Every held delivery that is not terminal is released, whatever ends the record:
    /// here an attached Driver without the capability, and the end of the member.
    #[test]
    fn the_end_of_a_record_releases_every_open_delivery() {
        let held = json!(20 * MINUTE);
        let mut f = fixture();
        for (i, state) in ["queued", "uncertain"].iter().enumerate() {
            let d = &mut f["deliveries"][i];
            d["state"] = json!(state);
            d["expires_at_utc_ms"] = json!(NOW + DAY);
            d["hard_end_ms"] = json!(NOW + DAY);
            d["held_remaining_ms"] = held.clone();
        }
        f["deliveries"][1]["lease_epoch"] = json!(1);
        f["deliveries"][1]["outcome_unknown"] = json!(true);
        f["deliveries"][1]["lease_holder"] = json!("driver_a");
        f["availability"] = json!({"alice": {"state": "unavailable"}});
        let free = |state: &str| {
            json!({"state": state, "expires_at_ms": NOW + 20 * MINUTE,
                "hard_end_ms": NOW + DAY, "held_remaining_ms": null})
        };
        run(
            json!({"fixture": f, "steps": [attach_on("old", "driver_old", SWARM)]}),
            json!({"availability": {"alice": null},
                "delivery_states": {D1: free("queued"), D2: free("uncertain")}}),
        );
        for d in 0..2 {
            let m = &mut f["messages"][d];
            m["to_member_id"] = json!("kid");
        }
        f["availability"] = json!({"kid": {"state": "unavailable"}});
        run(
            json!({"fixture": f, "steps": [attach(), driver("end", "member.terminate",
                json!({"swarm_id": SWARM, "scope": "one",
                    "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                    "operation_id": "op-end"}))]}),
            json!({"availability": {"kid": null},
                "delivery_states": {D1: {"state": "expired", "held_remaining_ms": null},
                    D2: free("uncertain")}}),
        );
    }

    // ------------------------------------------------------------ member.release

    fn release(name: &str, caller: &str, member: &str, op: &str) -> Value {
        json!({"name": name, "caller": caller, "method": "member.release",
            "params": {"swarm_id": SWARM, "member_id": member, "operation_id": op}})
    }

    fn released(name: &str, released: bool) -> Value {
        json!({"name": name, "result": {"released": released}})
    }

    /// An Operator lets one message through and nothing more. The same call later
    /// returns its stored result and does not act on a new outage.
    #[test]
    fn a_release_lets_one_message_through() {
        run(
            json!({"fixture": with(fixture(), "availability", waiting()), "steps": [
                attach(),
                release("free", "operator", "alice", "op-1"),
                lease("one"),
                lease("no_more"),
                release("already", "operator", "alice", "op-2"),
                out("again", ALICE, "turn-2", None),
                release("repeat", "operator", "alice", "op-1"),
                release("new", "operator", "alice", "op-3"),
                back("good", ALICE),
                release("works", "operator", "alice", "op-4"),
                release("never_out", "operator", "carol", "op-5")
            ]}),
            json!({
                "step_expectations": [
                    leaves(released("free", true), json!({"state": "probing",
                        "reason": "usage_limit", "wait_end_ms": null, "probe": null})),
                    leased("one", &[D1, D3]),
                    leased("no_more", &[]),
                    leaves(released("already", false), json!({"probe": D1})),
                    answered("again", "unavailable", false),
                    leaves(released("repeat", true), json!({"state": "unavailable"})),
                    leaves(released("new", true), json!({"state": "probing"})),
                    leaves(released("works", false), Value::Null),
                    released("never_out", false)
                ],
                "audit_counts": {"member.probing": 2},
                "audit_details": {"member.probing": {
                    "includes": [format!("member alice epoch 1 cause operator by {OP}")]}}
            }),
        );
    }

    /// SPEC §14.15: scope, capability, an earlier call, authority, member.
    #[test]
    fn a_release_is_checked_in_order() {
        let mut f = with(fixture(), "availability", waiting());
        f["principals"]["viewer"] = json!({"kind": "operator",
            "id": "op_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]});
        f["authority"][FOREIGN] = json!({"authority": "kernel", "native_mode": "off",
            "mode_revision": 1});
        let elsewhere = |name: &str, caller: &str, swarm: &str, op: &str| {
            let mut step = release(name, caller, "nobody", op);
            step["params"]["swarm_id"] = json!(swarm);
            step
        };
        let mut native = f.clone();
        native["authority"][SWARM] =
            json!({"authority": "native", "native_mode": "off", "mode_revision": 2});
        native.as_object_mut().unwrap().remove("availability");
        native.as_object_mut().unwrap().remove("lineage");
        run(
            json!({"fixture": f, "steps": [
                elsewhere("scope", "viewer", FOREIGN, "op-0"),
                release("capability", "viewer", "nobody", "op-0"),
                release("role", "driver_a", "alice", "op-0"),
                release("member", "operator", "nobody", "op-0"),
                release("free", "operator", "alice", "op-1"),
                release("other_request", "operator", "bob", "op-1")
            ]}),
            json!({
                "step_expectations": [
                    failed("scope", "not_found"),
                    failed("capability", "forbidden"),
                    failed("role", "forbidden"),
                    leaves(failed("member", "not_found"), json!({"state": "unavailable"})),
                    released("free", true),
                    failed("other_request", "conflict")
                ],
                "audit_counts": {"member.probing": 1}
            }),
        );
        run(
            json!({"fixture": native, "steps": [
                release("capability", "viewer", "alice", "op-0"),
                release("authority", "operator", "nobody", "op-0")
            ]}),
            json!({"step_expectations": [
                failed("capability", "forbidden"),
                refused("authority", "conflict", "not_kernel_primary")
            ]}),
        );
    }

    /// The record and the stored result of the call commit together.
    #[test]
    fn a_failed_release_changes_nothing() {
        for (point, stored) in [(points::APPLY_COMMIT, false), (AFTER_COMMIT, true)] {
            let mut faulty = release("fault", "operator", "alice", "op-1");
            faulty["fail_point"] = json!(point);
            run(
                json!({"fixture": with(fixture(), "availability", waiting()), "steps": [
                    faulty, release("retry", "operator", "alice", "op-1")]}),
                json!({
                    "step_expectations": [
                        leaves(failed("fault", "internal"), json!({
                            "state": if stored { "probing" } else { "unavailable" }})),
                        leaves(released("retry", true), json!({"state": "probing"}))
                    ],
                    "audit_counts": {"member.probing": 1}
                }),
            );
        }
    }

    // ------------------------------------------------------------ what others see

    fn status(name: &str, conn: &str, caller: &str) -> Value {
        json!({"name": name, "connection": conn, "caller": caller, "method": "swarm.status",
            "params": {"swarm_id": SWARM}})
    }

    /// The whole row of a configured member without `availability`.
    fn row(member: &str, session: &str, queued_in: u64, queued_out: u64) -> Value {
        json!({"member_id": member, "origin": "configured", "state": "configured",
            "session": {"session_id": session, "epoch": 1}, "queued_in": queued_in,
            "queued_out": queued_out})
    }

    /// Members are listed by ID: `alice`, `bob`, `carol`, `kid`, `lead`.
    #[test]
    fn the_status_shows_who_is_out() {
        let mut f = fixture();
        f["principals"]["viewer"] = json!({"kind": "operator",
            "id": "op_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]});
        run(
            json!({"fixture": f, "steps": [
                attach(),
                out("timed", ALICE, "turn-1", Some(10 * MINUTE)),
                out("open", BOB, "turn-1", None),
                {"name": "later", "tick": true, "advance_ms": 4 * MINUTE},
                status("operator", "o", "operator"),
                status("driver", "w", "driver_a"),
                status("no_capability", "v", "viewer"),
                {"name": "not_settled_yet", "connection": "o", "caller": "operator",
                    "method": "swarm.status", "params": {"swarm_id": SWARM},
                    "advance_ms": 7 * MINUTE},
                {"name": "pass", "tick": true},
                lease("probe"),
                status("probing", "o", "operator"),
                back("good", ALICE),
                status("works", "o", "operator")
            ]}),
            json!({"step_expectations": [
                {"name": "operator", "result_fields": {
                    "members.0.availability": {"state": "unavailable", "reason": "usage_limit",
                        "for_ms": 4 * MINUTE, "retry_after_ms": 6 * MINUTE, "held": 2},
                    "members.1.availability": {"state": "unavailable", "reason": "usage_limit",
                        "for_ms": 4 * MINUTE, "held": 1},
                    "members.2": row("carol", CAROL, 0, 0)}},
                {"name": "driver", "result_fields": {
                    "members.0.availability.retry_after_ms": 6 * MINUTE}},
                {"name": "no_capability", "result_fields": {
                    "members.0": row("alice", ALICE, 2, 0),
                    "members.1": row("bob", BOB, 1, 0)}},
                {"name": "not_settled_yet", "result_fields": {
                    "members.0.availability": {"state": "unavailable", "reason": "usage_limit",
                        "for_ms": 11 * MINUTE, "retry_after_ms": 0, "held": 2}}},
                {"name": "probing", "result_fields": {
                    "members.0.queued_in": 2,
                    "members.0.availability": {"state": "probing", "reason": "usage_limit",
                        "for_ms": 11 * MINUTE, "held": 1}}},
                {"name": "works", "result_fields": {"members.0": row("alice", ALICE, 2, 0)}}
            ]}),
        );
    }

    /// The wall clock went back by an hour while the kernel was stopped. A read before
    /// the first timer pass shows at most the wait itself, and no negative time.
    #[test]
    fn the_first_read_after_a_start_shows_no_stretched_wait() {
        let mut f = fixture();
        f["availability"] = json!({"alice": {"state": "unavailable",
            "retry_after_ms": 10 * MINUTE, "reported_at_ms": NOW, "since_ms": NOW,
            "wait_end_ms": NOW + 10 * MINUTE}});
        let mut later = status("later", "o", "operator");
        later["advance_ms"] = json!(MINUTE);
        run(
            json!({"fixture": f, "steps": [
                {"name": "back", "restart": true, "wall_back_ms": 60 * MINUTE},
                status("first", "o", "operator"),
                later
            ]}),
            json!({"step_expectations": [
                {"name": "first", "result_fields": {"members.0.availability": {
                    "state": "unavailable", "reason": "unknown", "for_ms": 0,
                    "retry_after_ms": 10 * MINUTE, "held": 2}}},
                {"name": "later", "result_fields": {
                    "members.0.availability.retry_after_ms": 9 * MINUTE}}
            ]}),
        );
    }

    /// At the smallest frame, with 64 providers and the longest IDs, a page still holds
    /// a member that is out.
    #[test]
    fn the_longest_status_row_fits_the_smallest_frame() {
        let long = |prefix: &str, i: usize| format!("{prefix}{i:02}{}", "x".repeat(61));
        let mut f = fixture();
        f["config"] = json!({"max_frame": 16_384});
        let caps: serde_json::Map<String, Value> =
            (0..64).map(|i| (long("p", i), json!(1))).collect();
        f["policy"]["concurrency"]["per_provider"] = Value::Object(caps);
        for m in f["policy"]["members"].as_array_mut().unwrap() {
            m["provider"] = json!(long("p", 0));
        }
        let member = long("a", 0);
        f["policy"]["members"][1]["member_id"] = json!(member);
        f["sessions"][0]["member_id"] = json!(member);
        f["sessions"].as_array_mut().unwrap().pop();
        f["lineage"][0]["provider"] = json!(long("p", 1));
        f["messages"] = json!([]);
        f["deliveries"] = json!([]);
        f["availability"] = json!({member.clone(): {"state": "unavailable",
            "reason": "content_refused", "retry_after_ms": 604_800_000_u64,
            "since_ms": 1, "wait_end_ms": NOW + 604_800_000}});
        run(
            json!({"fixture": f, "steps": [status("page", "o", "operator")]}),
            json!({"step_expectations": [{"name": "page", "result_fields": {
                "providers.63.provider": long("p", 63),
                "members.0.member_id": member,
                "members.0.availability": {"state": "unavailable", "reason": "content_refused",
                    "for_ms": NOW - 1, "retry_after_ms": 604_800_000_u64, "held": 0}}}]}),
        );
    }

    /// The answer to a send names the state and the rest of the wait, never the reason.
    /// A repeat shows the state of now, and a Driver without the capability nothing.
    #[test]
    fn a_send_says_that_the_recipient_is_out() {
        let send = |name: &str, key: &str| {
            json!({"name": name, "connection": "w", "caller": "driver_a",
                "method": "message.send", "params": {"swarm_id": SWARM,
                    "from": {"session_id": BOB, "epoch": 1}, "to": "alice", "thread_id": "t1",
                    "summary": "s", "body": "b", "idempotency_key": key}})
        };
        let mut later = send("repeat", "k2");
        later["advance_ms"] = json!(MINUTE);
        run(
            json!({"fixture": fixture(), "steps": [
                attach(),
                send("works", "k1"),
                out("timed", ALICE, "turn-1", Some(10 * MINUTE)),
                send("out", "k2"),
                later,
                out("open", ALICE, "turn-2", None),
                send("no_time", "k3"),
                out("probe", ALICE, "turn-3", Some(0)),
                send("probing", "k4"),
                back("good", ALICE),
                send("repeat_after", "k2")
            ]}),
            json!({"step_expectations": [
                {"name": "works", "result_fields": {"duplicate": false},
                    "result_absent": ["recipient_availability"]},
                {"name": "out", "result_fields": {"duplicate": false, "recipient_availability":
                    {"state": "unavailable", "retry_after_ms": 10 * MINUTE}}},
                {"name": "repeat", "result_fields": {"duplicate": true, "recipient_availability":
                    {"state": "unavailable", "retry_after_ms": 9 * MINUTE}}},
                {"name": "no_time", "result_fields": {
                    "recipient_availability": {"state": "unavailable"}}},
                {"name": "probing", "result_fields": {
                    "recipient_availability": {"state": "probing"}}},
                {"name": "repeat_after", "result_fields": {"duplicate": true},
                    "result_absent": ["recipient_availability"]}
            ]}),
        );
    }

    // ------------------------------------------------------------ the hand-back

    /// Before its deadline a drain does not wait for a message to a member that is
    /// `unavailable`. It waits for everything that can still end by itself.
    #[test]
    fn a_drain_does_not_wait_for_a_member_that_is_out() {
        for (name, alice, bob, state, commits) in [
            ("out", "unavailable", "unavailable", "queued", true),
            ("probing", "probing", "unavailable", "queued", false),
            ("other member works", "unavailable", "", "queued", false),
            (
                "handed to the Driver",
                "unavailable",
                "unavailable",
                "dispatching",
                false,
            ),
        ] {
            let mut f = granted(fixture(), "paseo.swarm.mode.begin", &begin());
            f["principals"]["driver_a"]["operator"] = json!(OP);
            f["availability"] = json!({"alice": {"state": alice}});
            if !bob.is_empty() {
                f["availability"]["bob"] = json!({"state": bob});
            }
            if state == "dispatching" {
                f["deliveries"][0]["state"] = json!(state);
                f["deliveries"][0]["lease_epoch"] = json!(1);
                f["deliveries"][0]["lease_open"] = json!(true);
            }
            f["deliveries"][1]["outcome_unknown"] = json!(true);
            let end = if commits {
                json!({"name": "end", "result_has": ["handback_id"]})
            } else {
                refused("end", "conflict", "drain_pending")
            };
            let mut expected = json!({"step_expectations": [
                {"name": "b", "result_has": ["transition_id"]}, end]});
            if commits {
                expected["delivery_states"] =
                    states(&[(D1, "expired"), (D2, "uncertain"), (D3, "expired")]);
            } else {
                expected["delivery_states"] = states(&[(D1, state), (D3, "queued")]);
            }
            // Shown only when the case fails.
            println!("{name}");
            run(
                json!({"fixture": f, "steps": [
                    attach(),
                    {"name": "b", "caller": "operator", "method": "paseo.swarm.mode.begin",
                        "params": begin()},
                    {"name": "end", "caller": "operator", "method": "paseo.swarm.mode.commit",
                        "params": {"operation_id": "op-end",
                            "use_results": {"transition_id": "b.transition_id"}}}
                ]}),
                expected,
            );
        }
    }
}
