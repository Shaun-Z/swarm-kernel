//! Message numbers across a switch (SPEC §14.9, §14.10; P3-36), where the vector
//! `authority/switch-message-numbers` does not reach: a failed commit, records an
//! earlier kernel wrote, and the store's own check of the counter. On both store
//! backends.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::authority::Authority;
    use swarm_kernel_core::ext_paseo::switch::{
        ModeChange, NativeMode, OwnCounter, Revisions, SwitchCommit, SwitchStep, SwitchStore as _,
        SwitchWrite, TransitionDetail, TransitionPhase, TransitionRecord,
    };
    use swarm_kernel_core::ids::{NodeId, SwarmId, TransitionId};
    use swarm_kernel_core::lineage::LifecycleWrite;
    use swarm_kernel_core::traits::{StoreError, WallMs};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{NODE, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, authority_harness, run_with};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN: u64 = 60_000;

    fn run(steps: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "authority".into(),
            input: json!({"fixture": fixture(), "steps": steps}),
            expected,
        };
        for (store, verdict) in [
            ("memory", run_with::<MemoryStore>(&v)),
            ("sqlite", run_with::<SqliteStore>(&v)),
        ] {
            assert_eq!(verdict, Verdict::Passed, "{store}");
        }
    }

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "worker", "grants": [
                {"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "worker", "pool": "claude"},
                {"member_id": "alice", "role_id": "worker", "pool": "codex"}],
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
    }

    /// The revisions and the epoch a begin expects, in the order of the SPEC.
    fn expected(mut p: Value, [mode, policy, placement, epoch]: [u64; 4]) -> Value {
        p["expected_mode_revision"] = json!(mode);
        p["expected_policy_revision"] = json!(policy);
        // Members and drivers change them, so a switch to `native` does not name them.
        if p["to"] != "native" {
            p["expected_placement_revision"] = json!(placement);
            p["expected_lineage_revision"] = json!(0);
            p["expected_driver_epoch"] = json!(epoch);
        }
        p
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "worker-1",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    fn to_kernel(op: &str, last_native_seq: u64, now: [u64; 4]) -> Value {
        let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
        let p = json!({"swarm_id": SWARM, "operation_id": op, "to": "kernel",
            "drain_timeout_ms": DRAIN, "host": host(),
            "manifest_digest": manifest_digest(std::iter::empty()).unwrap().as_str(),
            "manifest_count": 0,
            "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
            "import": [], "parentless_generated": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [DRV],
            "last_native_seq": last_native_seq});
        expected(p, now)
    }

    fn to_native(op: &str, now: [u64; 4]) -> Value {
        let p = json!({"swarm_id": SWARM, "operation_id": op, "to": "native",
            "native_mode": "off", "drain_timeout_ms": DRAIN, "host": host()});
        expected(p, now)
    }

    const FIRST: [u64; 4] = [2, 1, 0, 0];

    /// A Swarm that was handed back, whose own node has the number 7 already; every begin of this file
    /// is approved.
    fn fixture() -> Value {
        let grants: Vec<Value> = [
            to_kernel("op-b", 41, FIRST),
            to_kernel("op-b2", 41, FIRST),
            to_kernel("op-b3", 45, [4, 2, 1, 3]),
            to_native("op-o", [3, 2, 1, 1]),
        ]
        .into_iter()
        .map(|p| {
            json!({"operator": "operator", "kind": "operation", "method": "paseo.swarm.mode.begin",
                "operation_id": p["operation_id"].clone(), "swarm_id": SWARM,
                "request": {"method": "paseo.swarm.mode.begin", "params": p}})
        })
        .collect();
        json!({
            "policy": policy(),
            "authority": {SWARM: {"authority": "native", "native_mode": "off",
                "mode_revision": 2}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "messages": [{"message_id":
                    {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 7},
                "thread_id": "t1", "summary": "s", "body": "b", "from_member_id": "lead",
                "to_member_id": "alice", "admitted_at_utc_ms": NOW}],
            "grants": grants
        })
    }

    fn step(name: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "caller": "operator", "method": method, "params": params})
    }

    fn begin(name: &str, params: Value) -> Value {
        step(name, "paseo.swarm.mode.begin", params)
    }

    /// Commits the transition step `of` began; toward `kernel` with both sessions.
    fn commit(name: &str, op: &str, of: &str, bind: bool) -> Value {
        let mut p = json!({"operation_id": op,
            "use_results": {"transition_id": format!("{of}.transition_id")}});
        if bind {
            let bound = |m: &str| {
                json!({"member_id": m, "driver_id": DRV,
                "binding": {"kind": "paseo", "handle": m}})
            };
            p["bindings"] = json!([bound("lead"), bound("alice")]);
        }
        step(name, "paseo.swarm.mode.commit", p)
    }

    fn attach(mode: u64) -> Value {
        json!({"name": format!("attach-{mode}"), "caller": "driver", "connection": "w",
            "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": mode,
                "binding_kinds": ["paseo"], "operation_id": format!("op-attach-{mode}")}})
    }

    /// `lead` writes to `alice` from the session commit step `of` made.
    fn send(name: &str, of: &str) -> Value {
        json!({"name": name, "caller": "driver", "connection": "w", "method": "message.send",
            "params": {"swarm_id": SWARM, "to": "alice", "thread_id": "t1", "summary": "s",
                "body": "b", "idempotency_key": name,
                "use_results": {"from": format!("{of}.sessions.1.session")}}})
    }

    fn numbered(name: &str, seq: u64) -> Value {
        json!({"name": name, "result_fields": {"message_id.origin_seq": seq}})
    }

    /// A commit that fails at any write leaves the counter; the retry takes the number
    /// over once.
    #[test]
    fn a_failed_commit_takes_nothing_over() {
        for point in [
            "store.switch",
            "store.switch.after_cas",
            "store.switch.after_rows",
            "store.switch.commit",
        ] {
            let mut faulty = commit("faulty", "op-c", "b", true);
            faulty["fail_point"] = json!(point);
            let abort = step(
                "abort",
                "paseo.swarm.mode.abort",
                json!({"operation_id": "op-x", "reason": "cancelled",
                    "use_results": {"transition_id": "b.transition_id"}}),
            );
            // After the abort a begin with a lower number shows what the counter is.
            let mut low = fixture();
            low["grants"][1]["request"]["params"]["last_native_seq"] = json!(3);
            let v = |steps: Value, expected: Value| Vector {
                path: "inline.json".into(),
                id: "inline".into(),
                applies_to: "kernel".into(),
                area: "authority".into(),
                input: json!({"fixture": low, "steps": steps}),
                expected,
            };
            let gone = v(
                json!([
                    begin("b", to_kernel("op-b", 41, FIRST)),
                    faulty,
                    abort,
                    begin("b2", to_kernel("op-b2", 3, FIRST)),
                    commit("c", "op-c2", "b2", true),
                    attach(3),
                    send("m", "c")
                ]),
                json!({"step_expectations": [
                    {"name": "faulty", "error_code": "internal"}, numbered("m", 8)]}),
            );
            let retried = v(
                json!([
                    begin("b", to_kernel("op-b", 41, FIRST)),
                    faulty,
                    commit("c", "op-c", "b", true),
                    attach(3),
                    send("m", "c")
                ]),
                json!({"step_expectations": [
                    {"name": "faulty", "error_code": "internal"}, numbered("m", 42)]}),
            );
            for case in [&gone, &retried] {
                assert_eq!(run_with::<MemoryStore>(case), Verdict::Passed, "{point}");
                assert_eq!(run_with::<SqliteStore>(case), Verdict::Passed, "{point}");
            }
        }
    }

    /// The number of an open switch is lost: its commit is refused and nothing goes on in the
    /// Swarm.
    #[test]
    fn a_transition_without_the_number_cannot_commit() {
        run(
            json!([
                begin("b", to_kernel("op-b", 41, FIRST)),
                {"name": "old", "forget_message_numbers": true},
                commit("refused", "op-c", "b", true),
                step("get", "paseo.swarm.mode.get", json!({"swarm_id": SWARM})),
                commit("again", "op-c2", "b", true)
            ]),
            json!({
                "step_expectations": [
                    {"name": "refused", "error_code": "corrupt_store"},
                    {"name": "get", "error_code": "corrupt_store"},
                    {"name": "again", "error_code": "corrupt_store"}
                ],
                "audit_counts": {"swarm.mode.commit": 0}
            }),
        );
    }

    /// A hand-back record whose number is lost is damaged: it is not read as 0, and it cannot
    /// be consumed.
    #[test]
    fn a_hand_back_without_the_number_is_refused() {
        let get = |name: &str, part: &str| {
            step(
                name,
                "paseo.swarm.handback.get",
                json!({"swarm_id": SWARM, "part": part,
                    "use_results": {"handback_id": "o2.handback_id"}}),
            )
        };
        run(
            json!([
                begin("b", to_kernel("op-b", 41, FIRST)),
                commit("c", "op-c", "b", true),
                begin("o", to_native("op-o", [3, 2, 1, 1])),
                commit("o2", "op-o2", "o", false),
                {"name": "old", "forget_message_numbers": true},
                get("header", "header"),
                step("mode", "paseo.swarm.mode.get", json!({"swarm_id": SWARM})),
                step("consume", "paseo.swarm.handback.consume", json!({"swarm_id": SWARM,
                    "consumer_operation_id": "op-plugin",
                    "use_results": {"handback_id": "o2.handback_id",
                        "handback_digest": "o2.handback_digest"}})),
                {"name": "show", "receipt_show": {"params": {
                    "use_results": {"handback_id": "o2.handback_id"}}}},
                {"name": "consume_cli", "receipt_consume": {"params": {"swarm_id": SWARM,
                    "operation_id": "op-o", "consumer_operation_id": "op-cli",
                    "use_results": {"handback_id": "o2.handback_id",
                        "handback_digest": "o2.handback_digest"}}}}
            ]),
            json!({
                "step_expectations": [
                    {"name": "header", "error_code": "corrupt_store"},
                    {"name": "mode", "result_fields": {"handback_damaged": true, "last_origin_seq": 41}},
                    {"name": "consume", "error_code": "corrupt_store"},
                    {"name": "show", "error_code": "corrupt_store"},
                    {"name": "consume_cli", "error_code": "corrupt_store"}
                ],
                "audit_counts": {"swarm.handback.consumed": 0}
            }),
        );
    }

    /// `paseo.swarm.mode.get` names the number that the next message follows, before, in and after
    /// each switch. `third` is the number of the host for the last one.
    fn the_answer_names_the_counter(first: u64, third: u64) {
        let mut fixture = fixture();
        if first == 0 {
            fixture["messages"] = json!([]);
        }
        fixture["grants"][2]["request"]["params"]["last_native_seq"] = json!(third);
        let get = |name: &str| step(name, "paseo.swarm.mode.get", json!({"swarm_id": SWARM}));
        let abort = step(
            "abort",
            "paseo.swarm.mode.abort",
            json!({"operation_id": "op-x", "reason": "cancelled",
                "use_results": {"transition_id": "b.transition_id"}}),
        );
        // Nobody takes the message, so it ends with the deadline.
        let mut drained = commit("o2", "op-o2", "o", false);
        drained["advance_ms"] = json!(DRAIN);
        let steps = json!([
            get("new"),
            begin("b", to_kernel("op-b", 41, FIRST)),
            get("open"),
            abort,
            get("aborted"),
            begin("b2", to_kernel("op-b2", 41, FIRST)),
            commit("c", "op-c", "b2", true),
            get("kernel"),
            attach(3),
            send("m", "c"),
            get("sent"),
            begin("o", to_native("op-o", [3, 2, 1, 1])),
            get("draining"),
            drained,
            get("back"),
            begin("b3", to_kernel("op-b3", third, [4, 2, 1, 3])),
            commit("c3", "op-c3", "b3", true),
            get("again"),
        ]);
        let named =
            |name: &str, n: u64| json!({"name": name, "result_fields": {"message_counter": n}});
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "authority".into(),
            input: json!({"fixture": fixture, "steps": steps}),
            expected: json!({"step_expectations": [
                named("new", first), named("open", first), named("aborted", first),
                named("kernel", 41), named("sent", 42), named("draining", 42), named("back", 42),
                named("again", third.max(42))]}),
        };
        assert_eq!(run_with::<MemoryStore>(&v), Verdict::Passed, "memory");
        assert_eq!(run_with::<SqliteStore>(&v), Verdict::Passed, "sqlite");
    }

    #[test]
    fn the_answer_names_the_counter_and_takes_a_higher_number() {
        the_answer_names_the_counter(7, 45);
    }

    #[test]
    fn the_answer_names_the_counter_and_keeps_its_own() {
        the_answer_names_the_counter(0, 3);
    }

    /// A counter that is lost, or below a number that something else in the ledger names, is never
    /// shown as a number. A Swarm where nobody ever took one has 0.
    #[test]
    fn a_lost_counter_is_never_nothing() {
        let shown = |changes: &[&str], messages: bool| {
            let mut fixture = fixture();
            if !messages {
                fixture["messages"] = json!([]);
            }
            let mut h = authority_harness::<SqliteStore>(&fixture).unwrap();
            let operator = h.caller("operator").unwrap();
            for sql in changes {
                let done = h.service.store_mut().change_silently(sql);
                assert!(done.is_ok(), "{sql}");
            }
            let r = h.call(
                &operator,
                "paseo.swarm.mode.get",
                &json!({"swarm_id": SWARM}),
            );
            let answer = r.ok().unwrap();
            let damaged = answer.get("message_counter_damaged").is_some();
            assert_ne!(damaged, answer.get("message_counter").is_some());
            // It marks nothing: the Swarm is served as before.
            let r = h.call(&operator, "policy.get", &json!({"swarm_id": SWARM}));
            assert!(r.ok().is_some(), "{changes:?} {:?}", r.result);
            answer.get("message_counter").and_then(Value::as_u64)
        };
        assert_eq!(shown(&[], false), Some(0));
        assert_eq!(shown(&[], true), Some(7));
        // The highest stored message has the number 7.
        for change in ["DELETE FROM seqs", "UPDATE seqs SET last = 6"] {
            assert_eq!(shown(&[change], true), None, "{change}");
        }
        for no_number in ["UPDATE seqs SET last = 0", "UPDATE seqs SET last = -1"] {
            let changes = [no_number, "DELETE FROM deliveries", "DELETE FROM messages"];
            assert_eq!(shown(&changes, true), None, "{no_number}");
        }
        // Only the copy beside the hand-back names it, and only for its own node. The record itself
        // is lost here.
        let other = NodeId::from_u128(9).to_string();
        for (node, n, wanted) in [
            (NODE, 5, None),
            (NODE, 0, Some(0)),
            (other.as_str(), 5, Some(0)),
        ] {
            let left =
                format!("INSERT INTO paseo_handed_back VALUES ('{SWARM}', 'hb', 1, '{node}', {n})");
            assert_eq!(shown(&[&left], false), wanted, "{node} {n}");
        }
        // Only a switch names it.
        let switch = |begin: &str| {
            format!(
                "INSERT INTO paseo_swarm_transitions (transition_id, swarm_id, operation_id,
                     from_authority, to_authority, phase, started_at, drain_deadline, committed_at,
                     principal, begin_params, mode_revision, policy_revision, lineage_revision,
                     placement_revision, closed_at)
                 VALUES ('trn_0123456789ABCDEFGHJKMNPQRS', '{SWARM}', 'op', 'native', 'kernel',
                     'committed', 1, 2, 3, 'p', CAST('{begin}' AS BLOB), 0, 0, 0, 0, 3)"
            )
        };
        for (begin, wanted) in [
            (r#"{"last_native_seq": 41}"#, None),
            (r#"{"last_native_seq": 0}"#, Some(0)),
            ("{}", None),
            ("no json", None),
        ] {
            assert_eq!(shown(&[&switch(begin)], false), wanted, "{begin}");
        }
        let above = [
            switch(r#"{"last_native_seq": 41}"#),
            format!("INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 41)"),
        ];
        assert_eq!(shown(&[&above[0], &above[1]], false), Some(41));
    }

    /// How long `paseo.swarm.mode.get` takes for a Swarm without a counter: beside a large audit,
    /// and beside many switches.
    #[test]
    #[ignore = "a measurement"]
    fn the_time_of_an_answer_without_a_counter() {
        let time = |events: u32, switches: u32| {
            let mut fixture = fixture();
            fixture["messages"] = json!([]);
            let mut h = authority_harness::<SqliteStore>(&fixture).unwrap();
            let store = h.service.store_mut();
            let numbers = |n: u32| {
                format!(
                    "WITH RECURSIVE i(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM i WHERE n < {n})"
                )
            };
            if events > 0 {
                let sql = format!(
                    "INSERT INTO audit (at, swarm, kind, detail, actor) {}
                     SELECT n, '{SWARM}', 'policy.commit', 'revision ' || n, 'kernel' FROM i",
                    numbers(events)
                );
                store.change_silently(&sql).unwrap();
            }
            if switches > 0 {
                let sql = format!(
                    "INSERT INTO paseo_swarm_transitions (transition_id, swarm_id, operation_id,
                         from_authority, to_authority, phase, started_at, drain_deadline,
                         committed_at, principal, begin_params, mode_revision, policy_revision,
                         lineage_revision, placement_revision, closed_at) {}
                     SELECT 'trn_' || substr('00000000000000000000000000' || n, -26), '{SWARM}',
                         'op' || n, 'native', 'kernel', 'committed', 1, 2, 3, 'p',
                         CAST('{{\"last_native_seq\":0}}' AS BLOB), 0, 0, 0, 0, 3 FROM i",
                    numbers(switches)
                );
                store.change_silently(&sql).unwrap();
            }
            let node = NODE.parse().unwrap();
            let swarm = SWARM.parse().unwrap();
            let mut took = Vec::new();
            for _ in 0..50 {
                let began = std::time::Instant::now();
                assert_eq!(h.service.store().message_counter(&swarm, &node), Ok(0));
                took.push(began.elapsed());
            }
            took.sort();
            println!(
                "{events} events, {switches} switches: median {:?}",
                took[25]
            );
        };
        time(0, 0);
        time(500_000, 0);
        time(0, 100);
        time(0, 10_000);
    }

    /// The store's own check, in the commit's transaction: a counter that is not the one
    /// the service read, or that would go down, is a conflict and changes nothing; the
    /// other node's counter is not touched.
    fn the_store_checks_the_counter<S: FixtureStore>() {
        let mut h = authority_harness::<S>(&fixture()).unwrap();
        let swarm: SwarmId = SWARM.parse().unwrap();
        let node: NodeId = NODE.parse().unwrap();
        let other = NodeId::from_u128(9);
        let revisions = Revisions {
            mode: 2,
            policy: 1,
            lineage: 0,
            placement: 0,
        };
        let transition = TransitionId::from_u128(1);
        let store = h.service.store_mut();
        let write = |step| SwitchWrite {
            swarm,
            at: WallMs(NOW),
            step,
            audit: Vec::new(),
            operation: None,
        };
        store
            .switch(write(SwitchStep::Begin {
                detail: Box::new(TransitionDetail {
                    swarm,
                    record: TransitionRecord {
                        transition_id: transition,
                        operation_id: "op-b".parse().unwrap(),
                        from: Authority::Native,
                        to: Authority::Kernel,
                        phase: TransitionPhase::FencingIn,
                        started_at: WallMs(NOW),
                        drain_deadline: WallMs(NOW + DRAIN),
                        committed_at: None,
                        auth_method: None,
                    },
                    principal: OP.parse().unwrap(),
                    grant: None,
                    begin_params: b"{}".to_vec(),
                    revisions,
                    policy_digest: None,
                    closed_at: None,
                    abort_reason: None,
                }),
                expected_driver_epoch: 0,
                manifest: Vec::new(),
                lifecycle: None,
            }))
            .unwrap();
        let commit = |node, before, after| {
            write(SwitchStep::Commit(Box::new(SwitchCommit {
                transition,
                expected: revisions,
                change: ModeChange {
                    authority: Authority::Kernel,
                    native_mode: NativeMode::Off,
                    mode_revision: 3,
                    driver_epoch: 1,
                },
                lifecycle: LifecycleWrite::new(swarm, WallMs(NOW), 0),
                sessions: Vec::new(),
                close_window: None,
                handback: None,
                counter: OwnCounter {
                    node,
                    before,
                    after,
                },
            })))
        };
        let untouched = store.snapshot_text();
        for (node, before, after) in [(node, 6, 41), (node, 0, 41), (node, 7, 6), (other, 7, 41)] {
            let refused = store.switch(commit(node, before, after));
            assert_eq!(refused, Err(StoreError::Conflict), "{before} to {after}");
            assert_eq!(store.snapshot_text(), untouched, "{before} to {after}");
        }
        store.switch(commit(node, 7, 41)).unwrap();
        let last = |n| store.last_seq(&swarm, &n).unwrap().map(|s| s.get());
        assert_eq!((last(node), last(other)), (Some(41), None));
    }

    #[test]
    fn the_memory_store_checks_the_counter() {
        the_store_checks_the_counter::<MemoryStore>();
    }

    #[test]
    fn the_sqlite_store_checks_the_counter() {
        the_store_checks_the_counter::<SqliteStore>();
    }

    /// What a commit writes: never below the node's own number, and unchanged by a
    /// hand-back.
    #[test]
    fn the_counter_never_goes_down() {
        let node: NodeId = NODE.parse().unwrap();
        for (own, native, after) in [
            (0, 0, 0),
            (0, 41, 41),
            (7, 41, 41),
            (50, 41, 50),
            (50, 0, 50),
        ] {
            let c = OwnCounter::take_over(node, own, native);
            assert_eq!((c.before, c.after), (own, after));
        }
        let kept = OwnCounter::keep(node, 43);
        assert_eq!((kept.before, kept.after), (43, 43));
    }
}
