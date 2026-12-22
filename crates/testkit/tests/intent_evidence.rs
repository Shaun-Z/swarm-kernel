//! Intent evidence of `driver.reconcile` (SPEC §14.7; P3-34): a lost connection lapses
//! its leases before the Driver can reconnect, so its late evidence has to settle the
//! `uncertain` intent. Every row of the table from both states, the lost connection
//! itself, what stays ignored, another Driver principal, and a drain. A final refusal,
//! by evidence or report, leaves a `cleanup` when an earlier lease may have run (P3-35).
//! On both store backends.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const DRV_PLAIN: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const I1: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const I2: &str = "int_2123456789ABCDEFGHJKMNPQRS";
    const I3: &str = "int_3123456789ABCDEFGHJKMNPQRS";
    const I4: &str = "int_4123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN: &str = "int_7123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// Runs the case on both stores.
    fn run(name: &str, fixture: &Value, steps: &Value, expected: &Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "intent".into(),
            input: json!({"fixture": fixture, "steps": steps}),
            expected: expected.clone(),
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

    /// A `kernel` Swarm with `lead`, `alice` and `bob` bound by `driver_a`. `driver_b`
    /// can take over; `driver_plain` did not declare `lifecycle`.
    fn fixture(intents: Value) -> Value {
        let driver = |id: &str, capabilities: &[&str]| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": capabilities})
        };
        json!({
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "worker", "grants": [
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "worker", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A, &["ack", "lifecycle"]),
                "driver_b": driver(DRV_B, &["ack", "lifecycle"]),
                "driver_plain": driver(DRV_PLAIN, &["ack"])},
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_A, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1}],
            "intents": intents,
            "grants": []
        })
    }

    /// A `pending` intent of `kind`; `alice` is the member of every kind that has one.
    fn intent(id: &str, kind: &str) -> Value {
        let mut i = json!({"intent_id": id, "kind": kind, "origin": "apply",
            "replay_key": format!("rk-{id}")});
        if !matches!(kind, "publish" | "workspace") {
            i["member_id"] = json!("alice");
        }
        if matches!(kind, "archive" | "reset" | "rebind") {
            i["expected_session"] = json!({"session_id": ALICE, "epoch": 1});
        }
        if matches!(kind, "create" | "reset") {
            i["launch_digest"] = json!(d("bb"));
            i["prompt_digest"] = json!(d("cc"));
        }
        if kind == "publish" {
            i["publication_digest"] = json!(d("ee"));
        }
        i
    }

    fn with(mut base: Value, fields: Value) -> Value {
        for (key, value) in fields.as_object().unwrap() {
            base[key] = value.clone();
        }
        base
    }

    /// `intent`, leased once at driver epoch 1 and now in `state`.
    fn leased(id: &str, kind: &str, state: &str) -> Value {
        with(
            intent(id, kind),
            json!({"state": state, "lease_epoch": 1, "driver_epoch": 1,
                "outcome_unknown": state != "dispatching"}),
        )
    }

    fn step(name: &str, conn: &str, who: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "connection": conn, "caller": who, "method": method, "params": params})
    }

    /// The `generation`-th attach; a repeated generation is the same worker's reconnect.
    fn attach(name: &str, conn: &str, who: &str, generation: u64) -> Value {
        let params = json!({"swarm_id": SWARM, "worker_generation": generation,
            "expected_mode_revision": 1, "operation_id": format!("op-{name}")});
        step(name, conn, who, "driver.attach", params)
    }

    fn lease(name: &str, conn: &str, who: &str) -> Value {
        let params = json!({"swarm_id": SWARM});
        step(name, conn, who, "driver.intents", params)
    }

    fn evidence(name: &str, conn: &str, who: &str, entries: &[(&str, u64, &str)]) -> Value {
        let entries: Vec<Value> = entries
            .iter()
            .map(|(id, epoch, e)| json!({"intent_id": id, "lease_epoch": epoch, "evidence": e}))
            .collect();
        let params = json!({"sessions": [], "deliveries": [], "intents": entries});
        step(name, conn, who, "driver.reconcile", params)
    }

    /// `intent.list`, newest first.
    fn list(name: &str) -> Value {
        json!({"name": name, "caller": "operator", "method": "intent.list",
            "params": {"swarm_id": SWARM}})
    }

    /// The table: from `state` (leased by this attachment when `dispatching`), each kind
    /// with each evidence.
    fn table(state: &str, after: impl Fn(&str, &str) -> (String, bool)) {
        let kinds = [
            "archive",
            "cleanup",
            "publish",
            "workspace",
            "create",
            "reset",
            "rebind",
        ];
        for kind in kinds {
            for e in ["done", "refused", "not_attempted", "unknown"] {
                let name = format!("{state} {kind} {e}");
                let (want, unknown) = after(kind, e);
                let mut fields = json!({"name": "after"});
                fields["result_fields"] = json!({"intents.0.state": want,
                    "intents.0.outcome_unknown": unknown, "intents.0.lease_epoch": 1});
                let ignored =
                    u64::from(e == "done" && !matches!(kind, "archive" | "cleanup" | "publish"));
                run(
                    &name,
                    &fixture(json!([leased(I1, kind, state)])),
                    &json!([
                        attach("attach", "w", "driver_a", 1),
                        evidence("reconcile", "w", "driver_a", &[(I1, 1, e)]),
                        list("after")
                    ]),
                    &json!({
                        "step_expectations": [
                            {"name": "reconcile", "result": {"resolved": [], "stale_sessions": []}},
                            fields],
                        "audit_counts": {
                            "intent.reconcile": u64::from(want != state),
                            "intent.reconcile.ignored": ignored}
                    }),
                );
            }
        }
    }

    #[test]
    fn evidence_settles_an_uncertain_intent_by_the_table() {
        table("uncertain", |kind, e| {
            let state = match (kind, e) {
                ("archive" | "cleanup" | "publish", "done") => "done",
                (_, "refused") => "failed",
                _ => "uncertain",
            };
            (state.into(), true)
        });
    }

    #[test]
    fn evidence_from_dispatching_keeps_its_table() {
        table("dispatching", |kind, e| {
            let state = match (kind, e) {
                ("archive" | "cleanup" | "publish", "done") => "done",
                (_, "done") => "dispatching",
                (_, "refused") => "failed",
                (_, "not_attempted") => "pending",
                _ => "uncertain",
            };
            (state.into(), state == "uncertain")
        });
    }

    /// The connection is lost between the native action and its report. After the
    /// reconnect the evidence settles every lapsed lease; a dependent of the finished
    /// publication becomes leasable and the Driver is told, the dependent of a refused
    /// cleanup is cancelled.
    #[test]
    fn evidence_after_a_lost_connection_settles_and_frees_the_dependents() {
        let f = fixture(json!([
            with(
                intent(I1, "archive"),
                json!({"member_id": "bob", "expected_session": {"session_id": BOB, "epoch": 1}})
            ),
            intent(I2, "publish"),
            with(intent(I3, "create"), json!({"depends_on": [I2]})),
        ]));
        run(
            "done",
            &f,
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("lease", "w", "driver_a"),
                {"name": "lost", "close": "w"},
                list("lapsed"),
                attach("again", "w", "driver_a", 1),
                // Lets the hint of the lapse go out, so that the next one is the evidence's.
                {"name": "quiet", "tick": true, "advance_ms": 1_000},
                lease("nothing", "w", "driver_a"),
                with(evidence("reconcile", "w", "driver_a", &[(I1, 1, "done"), (I2, 1, "done")]),
                    json!({"advance_ms": 1_000})),
                lease("dependent", "w", "driver_a")
            ]),
            &json!({
                "step_expectations": [
                    {"name": "lease", "result_fields": {"intents.0.intent_id": I1,
                        "intents.1.intent_id": I2}},
                    {"name": "lapsed", "result_fields": {"intents.0.state": "pending",
                        "intents.1.state": "uncertain", "intents.2.state": "uncertain"}},
                    {"name": "again", "result_fields": {"driver_epoch": 2}},
                    {"name": "nothing", "result": {"intents": []}},
                    {"name": "reconcile", "events": ["lifecycle.available"]},
                    {"name": "dependent", "result_fields": {"intents.0.intent_id": I3}}
                ],
                "intent_counts": {"done": 2, "dispatching": 1, "uncertain": 0},
                "audit_counts": {"intent.lapsed": 2, "intent.reconcile": 2}
            }),
        );
        let f = fixture(json!([
            intent(I2, "cleanup"),
            with(
                intent(I3, "create"),
                json!({"member_id": "bob", "depends_on": [I2]})
            ),
        ]));
        run(
            "refused",
            &f,
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("lease", "w", "driver_a"),
                {"name": "lost", "close": "w"},
                attach("again", "w", "driver_a", 1),
                evidence("reconcile", "w", "driver_a", &[(I2, 1, "refused")])
            ]),
            &json!({
                "intents_of": {
                    "alice": [{"kind": "cleanup", "state": "failed", "reason": null}],
                    "bob": [{"kind": "create", "state": "cancelled", "reason": "dependency_failed"}]},
                "audit_counts": {"intent.reconcile": 1, "intent.dependency_failed": 1}
            }),
        );
    }

    /// Other leases, other states, other connections and a Driver without `lifecycle`
    /// change nothing and leave no audit row.
    #[test]
    fn other_evidence_is_ignored() {
        let ignored = |name: &str, f: &Value, steps: Value| {
            run(
                name,
                f,
                &steps,
                &json!({
                    "step_expectations": [{"name": "reconcile",
                        "result": {"resolved": [], "stale_sessions": []}}],
                    "intent_counts": {"uncertain": 1},
                    "audit_counts": {"intent.reconcile": 0, "intent.reconcile.ignored": 0}
                }),
            );
        };
        let uncertain = with(
            leased(I1, "archive", "uncertain"),
            json!({"lease_epoch": 2}),
        );
        let f = fixture(json!([
            uncertain,
            with(
                leased(I2, "archive", "pending"),
                json!({"member_id": "bob", "idempotent": true})
            ),
            leased(I3, "publish", "failed"),
            leased(I4, "cleanup", "cancelled"),
        ]));
        // The right lease is I1 at 2. The others are `pending` after an idempotent lapse,
        // final, or not an intent at all.
        let others = [
            (I1, 1, "done"),
            (I1, 3, "done"),
            (I2, 1, "done"),
            (I3, 1, "done"),
            (I4, 1, "refused"),
            (UNKNOWN, 1, "done"),
        ];
        ignored(
            "other leases and states",
            &f,
            json!([
                attach("attach", "w", "driver_a", 1),
                evidence("reconcile", "w", "driver_a", &others)
            ]),
        );
        let right = [(I1, 2, "done")];
        ignored(
            "never attached",
            &f,
            json!([evidence("reconcile", "w", "driver_a", &right)]),
        );
        ignored(
            "attached on another connection",
            &f,
            json!([
                attach("attach", "w", "driver_a", 1),
                evidence("reconcile", "x", "driver_a", &right)
            ]),
        );
        // Superseded by the same principal's attach on another connection (SPEC §15.4:
        // another principal's attach supersedes nothing).
        ignored(
            "superseded",
            &f,
            json!([
                attach("attach", "w", "driver_a", 1),
                attach("takeover", "x", "driver_a", 2),
                evidence("reconcile", "w", "driver_a", &right)
            ]),
        );
        ignored(
            "without the lifecycle capability",
            &f,
            json!([
                attach("attach", "w", "driver_plain", 1),
                evidence("reconcile", "w", "driver_plain", &right)
            ]),
        );
    }

    /// The first entry with the current `lease_epoch` decides, also when it changes
    /// nothing; an entry for another lease does not count.
    #[test]
    fn the_first_entry_for_an_intent_decides() {
        run(
            "two entries",
            &fixture(json!([leased(I1, "archive", "uncertain")])),
            &json!([
                attach("attach", "w", "driver_a", 1),
                evidence(
                    "first",
                    "w",
                    "driver_a",
                    &[(I1, 1, "not_attempted"), (I1, 1, "done")]
                ),
                list("same"),
                evidence(
                    "second",
                    "w",
                    "driver_a",
                    &[(I1, 2, "refused"), (I1, 1, "done"), (I1, 1, "refused")]
                )
            ]),
            &json!({
                "step_expectations": [
                    {"name": "same", "result_fields": {"intents.0.state": "uncertain"}}],
                "intent_counts": {"done": 1},
                "audit_counts": {"intent.reconcile": 1}
            }),
        );
    }

    /// After the operator's retry the old evidence is about a closed lease: ignored
    /// while the intent is `pending`, leased again, and `uncertain` again. Evidence for
    /// the new lease counts.
    #[test]
    fn a_retry_closes_the_old_lease() {
        let retry = json!({"intent_id": I1, "action": "retry", "accept_duplicate": true,
            "operation_id": "op-retry"});
        let mut f = fixture(json!([leased(I1, "archive", "uncertain")]));
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "intent.resolve", "operation_id": "op-retry",
            "request": {"method": "intent.resolve", "params": retry}}]);
        let old = [(I1, 1, "done")];
        run(
            "retry",
            &f,
            &json!([
                attach("attach", "w", "driver_a", 1),
                {"name": "retry", "caller": "operator", "method": "intent.resolve", "params": retry},
                evidence("e1", "w", "driver_a", &old),
                list("pending"),
                lease("lease", "w", "driver_a"),
                evidence("e2", "w", "driver_a", &old),
                list("dispatching"),
                {"name": "lost", "close": "w"},
                attach("again", "w", "driver_a", 1),
                evidence("e3", "w", "driver_a", &old),
                list("uncertain"),
                evidence("e4", "w", "driver_a", &[(I1, 2, "done")])
            ]),
            &json!({
                "step_expectations": [
                    {"name": "retry", "result": {"state": "pending"}},
                    {"name": "pending", "result_fields": {"intents.0.state": "pending"}},
                    {"name": "lease", "result_fields": {"intents.0.lease_epoch": 2}},
                    {"name": "dispatching", "result_fields": {"intents.0.state": "dispatching"}},
                    {"name": "uncertain", "result_fields": {"intents.0.state": "uncertain"}}],
                "intent_counts": {"done": 1},
                "audit_counts": {"intent.reconcile": 1}
            }),
        );
    }

    /// After a reconnect the lease is gone for every other way to end it: the report gets
    /// `stale_lease` and the bind `intent_stale`. Only the evidence is left (SPEC §14.2).
    #[test]
    fn a_report_or_bind_after_a_reconnect_is_too_late() {
        let report = json!({"intent_id": I1, "lease_epoch": 1, "outcome": {"kind": "done"}});
        let bind = json!({"swarm_id": SWARM, "member_id": "bob", "intent_id": I2,
            "binding": {"kind": "paseo", "agent_id": "agent-bob"},
            "operation_id": "op-bind"});
        run(
            "late report and bind",
            &fixture(json!([
                intent(I1, "archive"),
                with(
                    intent(I2, "reset"),
                    json!({"member_id": "bob", "expected_session": {"session_id": BOB, "epoch": 1}})
                )
            ])),
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("lease", "w", "driver_a"),
                {"name": "lost", "close": "w"},
                attach("again", "w", "driver_a", 1),
                step("report", "w", "driver_a", "driver.intent_report", report),
                step("bind", "w", "driver_a", "session.bind", bind),
                evidence("reconcile", "w", "driver_a", &[(I1, 1, "done")])
            ]),
            &json!({
                "step_expectations": [
                    {"name": "report", "error_code": "stale_lease"},
                    {"name": "bind", "error_code": "conflict", "error_reason": "intent_stale"}],
                "intents_of": {"alice": [{"kind": "archive", "state": "done"}],
                    "bob": [{"kind": "reset", "state": "uncertain"}]}
            }),
        );
    }

    /// Evidence that could not be stored leaves the lease as it was: it still lapses
    /// after its TTL, and the same evidence settles the intent then.
    #[test]
    fn a_failed_write_keeps_the_lease_timer() {
        let done = [(I1, 1, "done")];
        run(
            "failed write",
            &fixture(json!([intent(I1, "archive")])),
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("lease", "w", "driver_a"),
                with(evidence("failed", "w", "driver_a", &done),
                    json!({"fail_point": "store.lifecycle.commit"})),
                list("kept"),
                {"name": "ttl", "tick": true, "advance_ms": 120_000},
                list("lapsed"),
                evidence("again", "w", "driver_a", &done)
            ]),
            &json!({
                "step_expectations": [
                    {"name": "failed", "error_code": "internal"},
                    {"name": "kept", "result_fields": {"intents.0.state": "dispatching"}},
                    {"name": "lapsed", "result_fields": {"intents.0.state": "uncertain"}}],
                "intent_counts": {"done": 1},
                "audit_counts": {"intent.lapsed": 1, "intent.reconcile": 1}
            }),
        );
    }

    /// After a restart the intent stays pinned to the principal that leased it (SPEC
    /// §15.8 "Unknown outcomes never cross domains", which replaces §14.7's "the
    /// attached Driver settles what it inherits"): another principal that attaches
    /// has its evidence ignored, and the pinned principal settles it on its return.
    #[test]
    fn only_the_pinned_driver_settles_after_a_restart() {
        run(
            "restarted",
            &fixture(json!([intent(I1, "archive")])),
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("lease", "w", "driver_a"),
                {"name": "restart", "restart": true},
                attach("takeover", "x", "driver_b", 2),
                evidence("reconcile", "x", "driver_b", &[(I1, 1, "done")]),
                attach("back", "w2", "driver_a", 1),
                evidence("settles", "w2", "driver_a", &[(I1, 1, "done")])
            ]),
            &json!({
                "step_expectations": [
                    {"name": "lease", "result_fields": {"intents.0.intent_id": I1}},
                    {"name": "takeover", "result_fields": {"driver_epoch": 2}},
                    {"name": "reconcile", "result": {"resolved": [], "stale_sessions": []}}],
                "intent_counts": {"done": 1},
                "audit_counts": {"intent.lapsed": 1, "intent.reconcile": 1}
            }),
        );
    }

    /// Another driver's attach never touches this driver's attachment or leases (SPEC
    /// §15.4 "Fencing per driver"): the lease stays, the other driver's evidence for
    /// it is ignored, and the leasing driver's settles it.
    #[test]
    fn another_drivers_attach_leaves_the_intent_lease_alone() {
        run(
            "another driver attached",
            &fixture(json!([intent(I1, "archive")])),
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("lease", "w", "driver_a"),
                attach("other", "x", "driver_b", 2),
                evidence("ignored", "x", "driver_b", &[(I1, 1, "done")]),
                evidence("settles", "w", "driver_a", &[(I1, 1, "done")])
            ]),
            &json!({
                "step_expectations": [
                    {"name": "lease", "result_fields": {"intents.0.intent_id": I1}},
                    {"name": "other", "result_fields": {"driver_epoch": 2}},
                    {"name": "ignored", "result": {"resolved": [], "stale_sessions": []}}],
                "intent_counts": {"done": 1},
                "audit_counts": {"intent.lapsed": 0, "intent.reconcile": 1}
            }),
        );
    }

    /// During `draining_out` the evidence settles a frozen intent too: the manifest shows
    /// its new state, the commit does not abandon it, and the hand-back reports it as
    /// `done`.
    #[test]
    fn evidence_settles_during_a_drain_and_the_hand_back_follows() {
        let begin = json!({"swarm_id": SWARM, "operation_id": "op-b", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 1, "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let mut f = fixture(json!([
            intent(I1, "archive"),
            leased(I2, "publish", "uncertain")
        ]));
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "swarm.mode.begin", "operation_id": "op-b", "swarm_id": SWARM,
            "request": {"method": "swarm.mode.begin", "params": begin}}]);
        let of_transition = |name: &str, method: &str, params: Value| {
            let params = with(
                params,
                json!({"use_results": {"transition_id": "b.transition_id"}}),
            );
            json!({"name": name, "caller": "operator", "method": method, "params": params})
        };
        run(
            "drain",
            &f,
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("lease", "w", "driver_a"),
                {"name": "b", "caller": "operator", "method": "swarm.mode.begin", "params": begin},
                {"name": "lost", "close": "w"},
                attach("again", "w", "driver_a", 1),
                evidence("reconcile", "w", "driver_a", &[(I1, 1, "done"), (I2, 1, "refused")]),
                of_transition("manifest", "swarm.mode.manifest", json!({"swarm_id": SWARM})),
                of_transition("c", "swarm.mode.commit", json!({"operation_id": "op-c"})),
                {"name": "handback", "caller": "operator", "method": "swarm.handback.get",
                    "params": {"swarm_id": SWARM, "part": "intents",
                        "use_results": {"handback_id": "c.handback_id"}}}
            ]),
            &json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 2}},
                    {"name": "manifest", "result_fields": {
                        "items.0.state_at_begin": "dispatching", "items.0.state": "done",
                        "items.1.state_at_begin": "uncertain", "items.1.state": "failed"}},
                    {"name": "c", "result_fields": {"mode_revision": 2, "settled": []}},
                    {"name": "handback", "result_fields": {
                        "intents.0.state": {"before": "dispatching", "after": "done"},
                        "intents.1.state": {"before": "uncertain", "after": "failed"}}}],
                "intent_counts": {"done": 1, "failed": 1},
                "handback_counts": {"c": {"intents": 2}}
            }),
        );
    }

    // ------------------------------------------------------------ final refusals (P3-35)

    /// `kind`, leased for the second time, when `unknown` after a lease that may have run.
    fn leased_again(id: &str, kind: &str, state: &str, unknown: bool) -> Value {
        with(
            leased(id, kind, state),
            json!({"lease_epoch": 2, "outcome_unknown": unknown}),
        )
    }

    fn refusal(name: &str, id: &str, lease_epoch: u64) -> Value {
        let params = json!({"intent_id": id, "lease_epoch": lease_epoch,
            "outcome": {"kind": "refused", "retryable": false, "reason": "no such launch"}});
        step(name, "w", "driver_a", "driver.intent_report", params)
    }

    /// Runs `refuse` twice on the single `intent`, then leases what is pending. The intent
    /// is `failed` without a `reason`, and there is one `cleanup` if and only if `want`.
    fn check_refusal(name: &str, intent: Value, refuse: &[Value; 2], want: bool) {
        let key = intent["replay_key"].clone();
        let epoch = intent["lease_epoch"].clone();
        let mut lists = json!({"name": "after", "result_fields": {
            "intents.0.state": "failed", "intents.0.lease_epoch": epoch}});
        let mut lease_fields = json!({"name": "lease", "result": {"intents": []}});
        if want {
            lists["result_fields"] = json!({"intents.0.kind": "cleanup",
                "intents.0.state": "pending", "intents.0.origin": "superseded",
                "intents.0.outcome_unknown": false, "intents.0.lease_epoch": 0,
                "intents.0.replay_key": key, "intents.1.state": "failed",
                "intents.1.lease_epoch": epoch});
            lease_fields = json!({"name": "lease", "result_fields": {
                "intents.0.kind": "cleanup", "intents.0.member_id": "alice",
                "intents.0.replay_key": key, "intents.0.lease_epoch": 1}});
        }
        // The repeat answers like the first refusal and changes nothing.
        let by_report = refuse[0]["method"] == "driver.intent_report";
        let answer = if by_report {
            json!({"state": "failed"})
        } else {
            json!({"resolved": [], "stale_sessions": []})
        };
        let cleanups = u64::from(want);
        run(
            name,
            &fixture(json!([intent])),
            &json!([
                attach("attach", "w", "driver_a", 1),
                refuse[0],
                refuse[1],
                list("after"),
                lease("lease", "w", "driver_a")
            ]),
            &json!({
                "step_expectations": [{"name": "r1", "result": answer},
                    {"name": "r2", "result": answer}, lists, lease_fields],
                "intent_counts": {"failed": 1, "dispatching": cleanups, "pending": 0},
                "audit_counts": {"intent.refused.cleanup": cleanups,
                    "intent.refused": u64::from(by_report),
                    "intent.reconcile": u64::from(!by_report)}
            }),
        );
    }

    /// Every kind, refused by a report and by evidence, with and without an earlier lease
    /// that may have run. Only a kind that a bind completes can leave a session behind.
    #[test]
    fn a_final_refusal_leaves_a_cleanup_after_an_earlier_unknown_lease() {
        let reports = |epoch| [refusal("r1", I1, epoch), refusal("r2", I1, epoch)];
        let proofs = |epoch| {
            let entry = [(I1, epoch, "refused")];
            [
                evidence("r1", "w", "driver_a", &entry),
                evidence("r2", "w", "driver_a", &entry),
            ]
        };
        for (kind, binds) in [
            ("create", true),
            ("reset", true),
            ("rebind", true),
            ("archive", false),
            ("cleanup", false),
            ("publish", false),
            ("workspace", false),
        ] {
            for (state, epoch, unknown, earlier) in [
                // Leased for the first time, and again after leases that did not run.
                ("dispatching", 1, false, false),
                ("dispatching", 2, false, false),
                ("dispatching", 2, true, true),
                // The lapse set the flag: only the number of leases tells them apart.
                ("uncertain", 1, true, false),
                ("uncertain", 2, true, true),
            ] {
                let i = with(
                    leased_again(I1, kind, state, unknown),
                    json!({"lease_epoch": epoch}),
                );
                let name = format!("{kind} {state} at {epoch}, outcome_unknown {unknown}");
                let want = binds && earlier;
                check_refusal(
                    &format!("{name}, evidence"),
                    i.clone(),
                    &proofs(epoch),
                    want,
                );
                if state == "dispatching" {
                    check_refusal(&format!("{name}, report"), i, &reports(epoch), want);
                }
            }
        }
    }

    /// The way there: the Driver is lost while it resets a member, the operator retries,
    /// and the next lease is refused. The cleanup is leased and done, a bind that names
    /// the refused intent is too late, and a dependent that never ran gets no cleanup.
    #[test]
    fn a_refusal_after_an_operator_retry_cleans_up_the_first_attempt() {
        let retry = json!({"intent_id": I1, "action": "retry", "accept_duplicate": true,
            "operation_id": "op-retry"});
        let mut f = fixture(json!([
            intent(I1, "reset"),
            with(
                intent(I2, "create"),
                json!({"member_id": "bob", "depends_on": [I1]})
            )
        ]));
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "intent.resolve", "operation_id": "op-retry",
            "request": {"method": "intent.resolve", "params": retry}}]);
        let bind = json!({"swarm_id": SWARM, "member_id": "alice", "intent_id": I1,
            "binding": {"kind": "paseo", "agent_id": "agent-late"}, "operation_id": "op-late"});
        let cleaned = json!({"lease_epoch": 1, "outcome": {"kind": "done"},
            "use_results": {"intent_id": "cleanup.intents.0.intent_id"}});
        run(
            "retried and refused",
            &f,
            &json!([
                attach("attach", "w", "driver_a", 1),
                lease("first", "w", "driver_a"),
                {"name": "lost", "close": "w"},
                attach("again", "w", "driver_a", 1),
                {"name": "retry", "caller": "operator", "method": "intent.resolve", "params": retry},
                lease("second", "w", "driver_a"),
                refusal("refused", I1, 2),
                step("late", "w", "driver_a", "session.bind", bind),
                lease("cleanup", "w", "driver_a"),
                step("cleaned", "w", "driver_a", "driver.intent_report", cleaned)
            ]),
            &json!({
                "step_expectations": [
                    {"name": "second", "result_fields": {"intents.0.intent_id": I1,
                        "intents.0.lease_epoch": 2}},
                    {"name": "refused", "result": {"state": "failed"}},
                    {"name": "late", "error_code": "conflict", "error_reason": "intent_stale"},
                    {"name": "cleanup", "result_fields": {"intents.0.kind": "cleanup"}},
                    {"name": "cleaned", "result": {"state": "done"}}],
                "intents_of": {
                    "alice": [{"kind": "reset", "state": "failed", "reason": null},
                        {"kind": "cleanup", "state": "done", "origin": "superseded"}],
                    "bob": [{"kind": "create", "state": "cancelled", "reason": "dependency_failed"}]},
                "audit_counts": {"intent.refused": 1, "intent.refused.cleanup": 1}
            }),
        );
    }

    /// A Driver with `idempotent_lifecycle` gets the lapsed intent back without an
    /// operator. Its final refusal still leaves a cleanup, because nothing else looks for
    /// what the first attempt created. Its retryable refusal clears the flag, and then a
    /// final one leaves none.
    #[test]
    fn an_idempotent_lease_cleans_up_after_a_final_refusal_too() {
        let refuse = |name: &str, lease_epoch: u64, retryable: bool| {
            let outcome = json!({"kind": "refused", "retryable": retryable, "reason": "r"});
            let params = json!({"intent_id": I1, "lease_epoch": lease_epoch, "outcome": outcome});
            step(name, "w", "driver_a", "driver.intent_report", params)
        };
        let failed = json!({"kind": "reset", "state": "failed", "reason": null});
        let cleanup = json!({"kind": "cleanup", "state": "pending", "origin": "superseded"});
        for (name, refusals, want) in [
            (
                "final",
                vec![refuse("final", 2, false)],
                json!([failed, cleanup]),
            ),
            (
                "retryable, then final",
                vec![
                    refuse("retryable", 2, true),
                    lease("third", "w", "driver_a"),
                    refuse("final", 3, false),
                ],
                json!([failed]),
            ),
        ] {
            let mut f = fixture(json!([intent(I1, "reset")]));
            f["principals"]["driver_a"]["capabilities"] =
                json!(["ack", "lifecycle", "idempotent_lifecycle"]);
            let mut steps = vec![
                attach("attach", "w", "driver_a", 1),
                lease("first", "w", "driver_a"),
                json!({"name": "lost", "close": "w"}),
                attach("again", "w", "driver_a", 1),
                lease("second", "w", "driver_a"),
            ];
            steps.extend(refusals);
            run(
                name,
                &f,
                &json!(steps),
                &json!({
                    "step_expectations": [
                        {"name": "second", "result_fields": {"intents.0.intent_id": I1,
                            "intents.0.lease_epoch": 2, "intents.0.outcome_unknown": true}},
                        {"name": "final", "result": {"state": "failed"}}],
                    "intents_of": {"alice": want}
                }),
            );
        }
    }

    /// Two refusals in one call issue two cleanups. With a write that fails, nothing
    /// changes, and the lease still lapses after its TTL.
    #[test]
    fn refusals_in_one_call_and_a_failed_write() {
        let two = fixture(json!([
            leased_again(I1, "reset", "uncertain", true),
            with(
                leased_again(I2, "rebind", "uncertain", true),
                json!({"member_id": "bob", "expected_session": {"session_id": BOB, "epoch": 1}})
            )
        ]));
        let entries = [(I1, 2, "refused"), (I2, 2, "refused")];
        let pair = |kind: &str| {
            json!([{"kind": kind, "state": "failed"},
                {"kind": "cleanup", "state": "pending", "origin": "superseded"}])
        };
        run(
            "two refusals",
            &two,
            &json!([
                attach("attach", "w", "driver_a", 1),
                evidence("both", "w", "driver_a", &entries)
            ]),
            &json!({
                "intents_of": {"alice": pair("reset"), "bob": pair("rebind")},
                "audit_counts": {"intent.refused.cleanup": 2}
            }),
        );
        // `outcome_unknown` comes from a lapse and an operator retry, as in the test above.
        let retry = json!({"intent_id": I1, "action": "retry", "accept_duplicate": true,
            "operation_id": "op-retry"});
        for by_report in [true, false] {
            let mut f = fixture(json!([leased(I1, "reset", "uncertain")]));
            f["grants"] = json!([{"operator": "operator", "kind": "operation",
                "method": "intent.resolve", "operation_id": "op-retry",
                "request": {"method": "intent.resolve", "params": retry}}]);
            let refuse = |name: &str| {
                if by_report {
                    refusal(name, I1, 2)
                } else {
                    evidence(name, "w", "driver_a", &[(I1, 2, "refused")])
                }
            };
            run(
                "failed write",
                &f,
                &json!([
                    attach("attach", "w", "driver_a", 1),
                    {"name": "retry", "caller": "operator", "method": "intent.resolve",
                        "params": retry},
                    lease("lease", "w", "driver_a"),
                    with(refuse("failed"), json!({"fail_point": "store.lifecycle.commit"})),
                    list("kept"),
                    {"name": "ttl", "tick": true, "advance_ms": 120_000},
                    list("lapsed"),
                    evidence("again", "w", "driver_a", &[(I1, 2, "refused")])
                ]),
                &json!({
                    "step_expectations": [
                        {"name": "failed", "error_code": "internal"},
                        {"name": "kept", "result_fields": {"intents.0.kind": "reset",
                            "intents.0.state": "dispatching"}},
                        {"name": "lapsed", "result_fields": {"intents.0.kind": "reset",
                            "intents.0.state": "uncertain"}}],
                    "intents_of": {"alice": pair("reset")},
                    "audit_counts": {"intent.lapsed": 1, "intent.refused.cleanup": 1}
                }),
            );
        }
    }

    /// The refused `create` of a generated member: the member still ends as `never_bound`
    /// at its deadline, and the cleanup issued by the refusal stays the only one.
    #[test]
    fn a_never_bound_member_keeps_the_one_cleanup_of_its_refusal() {
        let mut f = fixture(json!([with(
            leased_again(I1, "create", "dispatching", true),
            json!({"member_id": "kid", "generation": 1, "origin": "spawn"})
        )]));
        f["lineage"] = json!([{"member_id": "kid", "parent_member_id": "lead",
            "provider": "codex", "state": "admitted"}]);
        run(
            "never bound",
            &f,
            &json!([
                attach("attach", "w", "driver_a", 1),
                refusal("refused", I1, 2),
                {"name": "deadline", "tick": true, "advance_ms": 900_000}
            ]),
            &json!({
                "lineage": {"kid": {"state": "terminated", "terminated_reason": "never_bound"}},
                "intents_of": {"kid": [{"kind": "create", "state": "failed", "reason": null},
                    {"kind": "cleanup", "state": "pending", "origin": "superseded"}]}
            }),
        );
    }

    /// A refusal during a drain: the cleanup is not in the frozen manifest, so it is not
    /// leased; the commit hands it back beside the refused intent.
    #[test]
    fn a_cleanup_issued_during_a_drain_is_handed_back() {
        let begin = json!({"swarm_id": SWARM, "operation_id": "op-b", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 1, "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let mut f = fixture(json!([leased_again(I1, "reset", "uncertain", true)]));
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "swarm.mode.begin", "operation_id": "op-b", "swarm_id": SWARM,
            "request": {"method": "swarm.mode.begin", "params": begin}}]);
        let key = format!("rk-{I1}");
        run(
            "drain",
            &f,
            &json!([
                attach("attach", "w", "driver_a", 1),
                {"name": "b", "caller": "operator", "method": "swarm.mode.begin", "params": begin},
                evidence("refused", "w", "driver_a", &[(I1, 2, "refused")]),
                lease("lease", "w", "driver_a"),
                {"name": "c", "caller": "operator", "method": "swarm.mode.commit",
                    "params": {"operation_id": "op-c",
                        "use_results": {"transition_id": "b.transition_id"}}},
                {"name": "handback", "caller": "operator", "method": "swarm.handback.get",
                    "params": {"swarm_id": SWARM, "part": "intents",
                        "use_results": {"handback_id": "c.handback_id"}}}
            ]),
            &json!({
                "step_expectations": [
                    {"name": "b", "result_fields": {"manifest_count": 1}},
                    {"name": "lease", "result": {"intents": []}},
                    {"name": "handback", "result_fields": {
                        "intents.0.kind": "reset", "intents.0.replay_key": key,
                        "intents.0.state": {"before": "uncertain", "after": "failed"},
                        "intents.1.kind": "cleanup", "intents.1.replay_key": key,
                        "intents.1.state": {"before": "pending", "after": "failed"}}}],
                "handback_counts": {"c": {"intents": 2}}
            }),
        );
    }
}
