//! Shadow comparison (SPEC §13, P2-2): windows, submissions, reports, failure
//! atomicity at every shadow failpoint, and the separation from delivery state. The
//! same tests run on the in-memory and the SQLite store.

/// The same tests on each store backend.
macro_rules! shadow_tests {
    ($store:ty) => {
    use serde_json::{Map, Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::Caller;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens, Response, SWARM};
    use swarm_kernel_testkit::store::points;

    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const OBS2: &str = "obs_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}, {"role_id": "worker"}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30}})
    }

    fn fixture() -> Value {
        json!({
            "policy": policy(), "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM]},
                "observer": {"kind": "observer", "id": OBS, "operator": OP, "scopes": [SWARM]},
                "observer2": {"kind": "observer", "id": OBS2, "operator": OP, "scopes": [SWARM]}},
            "sessions": [
                {"member_id": "alice", "session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV}],
            "clock": {"now_utc_ms": NOW, "monotonic_ms": 0}
        })
    }

    fn harness() -> Harness<S> {
        Harness::<S>::from_fixture(&fixture()).unwrap()
    }

    fn harness_with(adjust: impl FnOnce(&mut swarm_kernel_server::Config)) -> Harness<S> {
        Harness::<S>::from_fixture_with(&fixture(), adjust).unwrap()
    }

    fn who(h: &Harness<S>, label: &str) -> Caller {
        h.caller(label).unwrap()
    }

    /// Commits revision 2 as the operator: the committer that makes a baseline trusted.
    fn commit(h: &mut Harness<S>) {
        let params = json!({"swarm_id": SWARM, "expected_revision": 1,
            "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy(), "operation_id": "c1"});
        let o = who(h, "operator");
        h.call(&o, "policy.commit", &params).ok().unwrap();
    }

    fn open_params(op: &str, revision: u64, control: u64) -> Value {
        json!({"swarm_id": SWARM, "observer": OBS, "operation_id": op,
            "policy_revision": revision, "control_revision": control, "mode_revision": 1,
            "trust": {"host": "sandboxed", "operator_approved_baseline": true, "members_sandboxed": true}})
    }

    fn open(h: &mut Harness<S>, op: &str, revision: u64) -> String {
        let o = who(h, "operator");
        let r = h.call(&o, "shadow.window.open", &open_params(op, revision, 1));
        r.ok().unwrap()["window_id"].as_str().unwrap().to_owned()
    }

    fn report(h: &mut Harness<S>, window: &str) -> Map<String, Value> {
        let o = who(h, "operator");
        h.call(&o, "shadow.report", &json!({"swarm_id": SWARM, "window_id": window}))
            .ok()
            .unwrap()
            .clone()
    }

    fn stage(id: &str, ordinal: u64, attempt: &str, op: &str, stage: &str, outcome: &str, data: Value) -> Value {
        json!({"observation_id": id, "observed_at": NOW - 1_000,
            "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "stage",
            "attempt_id": attempt, "operation": op, "stage": stage, "policy_revision": 2,
            "native": {"outcome": outcome}, "data": data})
    }

    fn send_submit(id: &str, ordinal: u64, attempt: &str) -> Value {
        stage(id, ordinal, attempt, "direct_send", "submit", "allow", json!({
            "from_member_id": "alice", "to_member_id": "bob", "target_count": "one",
            "thread_id": "thread-1", "body_bytes": 120, "summary_bytes": 5,
            "checks": {"live_sender": "passed", "grants": "passed", "ancestry": "passed",
                "project": "passed", "workspace": "passed"},
            "label_routing": true, "sender_binding": "matched", "recipient_binding": "matched",
            "recipient_occupancy": "idle", "recipient_reserved": false}))
    }

    fn send_handoff(id: &str, ordinal: u64, attempt: &str, alias: u64) -> Value {
        stage(id, ordinal, attempt, "direct_send", "handoff", "handed_off", json!({
            "native_alias": alias, "delivery_ref": format!("d-{attempt}"),
            "paseo_attempted": true, "paseo_accepted": true}))
    }

    fn send_outcome(id: &str, ordinal: u64, attempt: &str, alias: u64) -> Value {
        stage(id, ordinal, attempt, "direct_send", "outcome", "handed_off", json!({
            "native_alias": alias, "delivery_ref": format!("d-{attempt}"),
            "ledger_marker": "written"}))
    }

    fn occupancy(id: &str, ordinal: u64) -> Value {
        json!({"observation_id": id, "observed_at": NOW - 2_000,
            "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "fact",
            "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": "agent-bob",
                "state": "idle", "reserved": false}})
    }

    fn bound(id: &str, ordinal: u64, member: &str) -> Value {
        json!({"observation_id": id, "observed_at": NOW - 3_000,
            "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "fact",
            "fact": "session_bound", "data": {"member_id": member,
                "agent_ref": format!("agent-{member}"), "provider": "codex", "generation": 1}})
    }

    fn submit(h: &mut Harness<S>, caller: &str, window: &str, obs: Vec<Value>) -> Response {
        let c = who(h, caller);
        h.call(&c, "shadow.submit", &json!({"window_id": window, "observations": obs}))
    }

    fn statuses(r: &Response) -> Vec<(String, Option<String>)> {
        r.ok().unwrap()["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x["status"].as_str().unwrap().to_owned(),
                    x.get("reason").and_then(Value::as_str).map(str::to_owned),
                )
            })
            .collect()
    }

    fn counts(report: &Map<String, Value>, op: &str, stage: &str) -> Value {
        report["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operation"] == op && r["stage"] == stage)
            .map(|r| r["counts"].clone())
            .unwrap_or(Value::Null)
    }

    #[test]
    fn windows_bind_one_observer_and_trust_follows_the_committer() {
        let mut h = harness();
        let o = who(&h, "operator");
        // Revision 1 was seeded without a committer: never baseline-trusted.
        let w0 = open(&mut h, "w0", 1);
        commit(&mut h);
        // A window over a stale revision is refused.
        let stale = h.call(&o, "shadow.window.open", &open_params("w-stale", 1, 1));
        assert_eq!(stale.code(), Some("conflict"));
        let r = h.call(&o, "shadow.window.open", &open_params("w1", 2, 1));
        let w1 = r.ok().unwrap()["window_id"].as_str().unwrap().to_owned();
        assert_eq!(r.ok().unwrap()["closed_window_id"], json!(w0), "one open window per swarm");
        // Replaying the operation returns the stored result.
        let again = h.call(&o, "shadow.window.open", &open_params("w1", 2, 1));
        assert_eq!(again.ok(), r.ok());
        let w = report(&mut h, &w1);
        assert_eq!(w["window"]["baseline_trusted"], json!(true));
        assert_eq!(w["window"]["observer"], json!(OBS));
        assert_eq!(report(&mut h, &w0)["window"]["baseline_trusted"], json!(false));
        // A control revision below the previous window's is a rollback: not trusted.
        let rolled = h.call(&o, "shadow.window.open", &open_params("w2", 2, 0));
        let w2 = rolled.ok().unwrap()["window_id"].as_str().unwrap().to_owned();
        let w = report(&mut h, &w2);
        assert_eq!(
            (w["window"]["baseline_trusted"].clone(), w["window"]["control_rollback"].clone()),
            (json!(false), json!(true))
        );
        // Unknown or foreign observers are not found.
        let mut bad = open_params("w3", 2, 1);
        bad["observer"] = json!("obs_7923456789ABCDEFGHJKMNPQRS");
        assert_eq!(h.call(&o, "shadow.window.open", &bad).code(), Some("not_found"));
        // observed_from at most 600,000 ms before the open.
        let mut far = open_params("w4", 2, 1);
        far["observed_from"] = json!(NOW - 600_001);
        assert_eq!(h.call(&o, "shadow.window.open", &far).code(), Some("invalid_params"));
        // Close, then discard; listing is newest first.
        let close = json!({"window_id": w2, "operation_id": "x2", "reason": "done"});
        h.call(&o, "shadow.window.close", &close).ok().unwrap();
        let discard = json!({"window_id": w2, "operation_id": "d2"});
        h.call(&o, "shadow.window.discard", &discard).ok().unwrap();
        let list = h.call(&o, "shadow.windows", &json!({"swarm_id": SWARM}));
        let ids: Vec<&str> = list.ok().unwrap()["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["window_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), 3);
        assert!(ids.contains(&w0.as_str()) && ids.contains(&w1.as_str()));
        let states: Vec<&str> = list.ok().unwrap()["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["state"].as_str().unwrap())
            .collect();
        assert!(states.contains(&"discarded"));
    }

    #[test]
    fn submissions_are_recorded_compared_and_reported() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        // Liveness comes from facts captured earlier in the run (SPEC §13.5).
        let r = submit(&mut h, "observer", &w, vec![bound("b-0", 0, "alice")]);
        assert_eq!(statuses(&r)[0].0, "recorded");
        let r = submit(&mut h, "observer", &w, vec![
            occupancy("f-1", 1),
            send_submit("s-1", 2, "a-1"),
            send_handoff("s-2", 3, "a-1", 1),
            send_outcome("s-3", 4, "a-1", 1),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{:?}", statuses(&r));
        // The same observation again is a duplicate; different content is a conflict.
        let mut changed = send_submit("s-1", 2, "a-1");
        changed["observed_at"] = json!(NOW - 999);
        let r = submit(&mut h, "observer", &w, vec![send_submit("s-1", 2, "a-1"), changed]);
        assert_eq!(statuses(&r), vec![
            ("duplicate".into(), None),
            ("refused".into(), Some("observation_conflict".into())),
        ]);
        // A second stage of the closed attempt is refused.
        let r = submit(&mut h, "observer", &w, vec![send_outcome("s-4", 5, "a-1", 1)]);
        assert_eq!(statuses(&r)[0].0, "refused");
        let rep = report(&mut h, &w);
        // The submit is paired; the handoff and outcome only report native effects
        // and are counted as recorded_only, outside the paired classes.
        for (st, paired, recorded_only) in [("submit", 1, 0), ("handoff", 0, 1), ("outcome", 0, 1)] {
            let c = counts(&rep, "direct_send", st);
            let total: u64 = ["match", "expected_difference", "mismatch", "incomplete"]
                .iter()
                .map(|k| c[*k].as_u64().unwrap())
                .sum();
            assert_eq!(total, paired, "{st}: {c}");
            assert_eq!(c["recorded_only"].as_u64(), Some(recorded_only), "{st}: {c}");
            assert_eq!(c["no_evidence"], json!(paired == 0), "{st}: {c}");
        }
        let o = who(&h, "operator");
        let stages = h.call(&o, "shadow.stages", &json!({"swarm_id": SWARM, "window_id": w}));
        let rows = stages.ok().unwrap()["stages"].as_array().unwrap().clone();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|s| s["observer"] == OBS && s["attempt_id"] == "a-1"));
        // The allowed send takes simulated sequence 1; the stages after it take none.
        let submit_row = rows.iter().find(|s| s["stage"] == "submit").unwrap();
        assert_eq!(submit_row["kernel"]["outcome"], json!("allow"), "{submit_row}");
        assert_eq!(submit_row["simulated_seq"], json!(1));
        assert_eq!(rows.iter().filter(|s| s.get("simulated_seq").is_some()).count(), 1);
        // A native alias reused by another attempt is a mismatch.
        let r = submit(&mut h, "observer", &w, vec![
            send_submit("s-5", 6, "a-2"),
            send_handoff("s-6", 7, "a-2", 1),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"));
        let stages = h.call(&o, "shadow.stages", &json!({"swarm_id": SWARM, "window_id": w}));
        let reused = stages.ok().unwrap()["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["observation_id"] == "s-6")
            .unwrap()
            .clone();
        assert_eq!(
            reused["classification"],
            json!({"kind": "mismatch", "code": "alias_reused"}),
            "{reused}"
        );
    }

    fn stage_row(h: &mut Harness<S>, w: &str, id: &str) -> Value {
        let o = who(h, "operator");
        let r = h.call(&o, "shadow.stages", &json!({"swarm_id": SWARM, "window_id": w, "limit": 200}));
        r.ok().unwrap()["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["observation_id"] == id)
            .cloned()
            .unwrap()
    }

    #[test]
    fn a_spawn_approval_sees_a_proposal_from_an_earlier_submission() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let r = submit(&mut h, "observer", &w, vec![stage("sp-1", 1, "a-sp", "spawn", "submit",
            "queued", json!({"parent_member_id": "lead", "proposal_ref": "p-1"}))]);
        assert_eq!(statuses(&r)[0].0, "recorded");
        let approval = |id: &str, ordinal: u64, proposal: &str| {
            stage(id, ordinal, &format!("a-{id}"), "spawn_approval", "submit", "allow",
                json!({"proposal_ref": proposal, "proposal_digest": format!("sha256:{}", "0".repeat(64))}))
        };
        let r = submit(&mut h, "observer", &w, vec![approval("ap-1", 2, "p-1"), approval("ap-2", 3, "p-2")]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"));
        let known = stage_row(&mut h, &w, "ap-1");
        assert_eq!(known["kernel"]["outcome"], json!("allow"), "{known}");
        assert_eq!(known["classification"], json!({"kind": "match"}));
        let unknown = stage_row(&mut h, &w, "ap-2");
        assert_eq!(
            unknown["classification"],
            json!({"kind": "incomplete", "missing": ["proposal_missing"]})
        );
    }

    #[test]
    fn facts_of_one_run_are_ordered_by_ordinal_not_observed_at() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let fact = |id: &str, ordinal: u64, at: u64, state: &str| {
            json!({"observation_id": id, "observed_at": at,
                "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "fact",
                "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": "agent-bob",
                    "state": state, "reserved": false}})
        };
        // The later ordinal says running, with an earlier observed_at.
        let drain = stage("dr-1", 4, "a-dr", "drain", "drain", "allow", json!({
            "delivery_ref": "d-1", "from_member_id": "alice", "to_member_id": "bob",
            "running": 0, "reserved": 0, "cap": 3, "position": 0}));
        let r = submit(&mut h, "observer", &w, vec![
            bound("b-0", 0, "alice"),
            fact("f-1", 1, NOW - 1_000, "idle"),
            fact("f-2", 2, NOW - 2_000, "running"),
            drain,
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{:?}", statuses(&r));
        let row = stage_row(&mut h, &w, "dr-1");
        assert_eq!(row["kernel"]["outcome"], json!("queued"), "{row}");
        assert_eq!(row["kernel"]["cause"], json!("recipient_busy"), "{row}");
    }

    #[test]
    fn opening_reports_the_open_window_even_after_the_clock_steps_back() {
        let mut h = harness();
        commit(&mut h);
        let o = who(&h, "operator");
        let open_at = |h: &mut Harness<S>, op: &str, at: u64| {
            h.clock.set_wall(swarm_kernel_core::traits::WallMs(at));
            let r = h.call(&o, "shadow.window.open", &open_params(op, 2, 1));
            r.ok().unwrap().clone()
        };
        let _w1 = open_at(&mut h, "w1", NOW);
        let w2 = open_at(&mut h, "w2", NOW + 10_000);
        // The clock steps back: w3 is open but older by opened_at than closed w2.
        let w3 = open_at(&mut h, "w3", NOW - 50_000);
        assert_eq!(w3["closed_window_id"], w2["window_id"]);
        let w4 = open_at(&mut h, "w4", NOW - 40_000);
        assert_eq!(w4["closed_window_id"], w3["window_id"]);
    }

    #[test]
    fn capture_summaries_count_distinct_ordinals_and_duplicates() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        // Ordinals 1, 2, 2 (a reuse by a different observation) and 5.
        let r = submit(&mut h, "observer", &w, vec![
            occupancy("f-1", 1),
            occupancy("f-2", 2),
            occupancy("f-3", 2),
            occupancy("f-5", 5),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{:?}", statuses(&r));
        let rep = report(&mut h, &w);
        assert_eq!(
            rep["window"]["captures"],
            json!([{"run_id": "run-1", "count": 4, "min_ordinal": 1, "max_ordinal": 5,
                "ordinal_gaps": 2, "ordinal_duplicates": 1}])
        );
    }

    #[test]
    fn an_unknown_data_member_rejects_the_whole_call() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        for (member, value) in [("body", json!("secret text")), ("extra", json!(1))] {
            let mut bad = send_submit("s-2", 2, "a-2");
            bad["data"][member] = value;
            let r = submit(&mut h, "observer", &w, vec![send_submit("s-1", 1, "a-1"), bad]);
            assert_eq!(r.code(), Some("invalid_params"), "{member}");
        }
        let o = who(&h, "operator");
        let stages = h.call(&o, "shadow.stages", &json!({"swarm_id": SWARM, "window_id": w}));
        assert_eq!(stages.ok().unwrap()["stages"], json!([]));
    }

    #[test]
    fn submissions_refuse_and_drop_with_typed_reasons() {
        let mut h = harness_with(|c| {
            c.shadow.per_window = 3;
            c.shadow.rate_per_second = 1;
        });
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        // Outside the accepted range: before the window (less skew), or in the future.
        let mut early = occupancy("e-1", 1);
        early["observed_at"] = json!(NOW - 61_000);
        let mut future = occupancy("e-2", 2);
        future["observed_at"] = json!(NOW + 61_000);
        let r = submit(&mut h, "observer", &w, vec![early, future]);
        assert_eq!(statuses(&r), vec![
            ("refused".into(), Some("observed_at_out_of_range".into())),
            ("refused".into(), Some("observed_at_out_of_range".into())),
        ]);
        // The rate bucket holds one second: one observation passes, the next drops.
        let r = submit(&mut h, "observer", &w, vec![occupancy("r-1", 3), occupancy("r-2", 4)]);
        assert_eq!(statuses(&r), vec![
            ("recorded".into(), None),
            ("dropped".into(), Some("rate_limit".into())),
        ]);
        h.clock.advance_monotonic(10_000);
        let r = submit(&mut h, "observer", &w, vec![occupancy("r-3", 5)]);
        assert_eq!(statuses(&r)[0].0, "recorded");
        h.clock.advance_monotonic(10_000);
        let r = submit(&mut h, "observer", &w, vec![occupancy("r-4", 6)]);
        assert_eq!(statuses(&r)[0].0, "recorded");
        h.clock.advance_monotonic(10_000);
        let r = submit(&mut h, "observer", &w, vec![occupancy("r-5", 7)]);
        assert_eq!(statuses(&r), vec![("dropped".into(), Some("store_full".into()))]);
        // Drops are counted in the report's kernel gaps.
        let rep = report(&mut h, &w);
        let gaps: Vec<(String, u64)> = rep["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["source"] == "kernel")
            .map(|g| (g["reason"].as_str().unwrap().to_owned(), g["count"].as_u64().unwrap()))
            .collect();
        assert!(gaps.contains(&("rate_limit".into(), 1)), "{gaps:?}");
        assert!(gaps.contains(&("store_full".into(), 1)), "{gaps:?}");
        // Too large: a schema-valid snapshot over 16 KiB once encoded.
        let placements: Vec<Value> = (0..200)
            .map(|i| json!({"member_id": format!("m{i}"), "agent_ref": "x".repeat(100),
                "provider": "codex", "live": true}))
            .collect();
        let big = json!({"observation_id": "big", "observed_at": NOW - 1_000,
            "capture": {"run_id": "run-1", "ordinal": 8}, "kind": "fact", "fact": "snapshot",
            "data": {"placements": placements, "provenance": "window_open"}});
        let r = submit(&mut h, "observer", &w, vec![big]);
        assert_eq!(statuses(&r), vec![("refused".into(), Some("too_large".into()))]);
        // A closed window refuses every item.
        let o = who(&h, "operator");
        h.call(&o, "shadow.window.close",
            &json!({"window_id": w, "operation_id": "x1", "reason": "done"})).ok().unwrap();
        let r = submit(&mut h, "observer", &w, vec![occupancy("c-1", 9), occupancy("c-2", 10)]);
        assert_eq!(statuses(&r), vec![
            ("refused".into(), Some("window_closed".into())),
            ("refused".into(), Some("window_closed".into())),
        ]);
    }

    #[test]
    fn observers_reach_only_their_window_and_only_the_shadow_submissions() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        // Another observer of the same operator does not see the window.
        let r = submit(&mut h, "observer2", &w, vec![occupancy("f-1", 1)]);
        assert_eq!(r.code(), Some("not_found"));
        let obs = who(&h, "observer");
        assert_eq!(h.call(&obs, "policy.get", &json!({"swarm_id": SWARM})).code(), Some("forbidden"));
        assert_eq!(
            h.call(&obs, "shadow.report", &json!({"swarm_id": SWARM})).code(),
            Some("forbidden")
        );
        let o = who(&h, "operator");
        let r = h.call(&o, "shadow.submit", &json!({"window_id": w, "observations": [occupancy("f-2", 2)]}));
        assert_eq!(r.code(), Some("forbidden"));
        let d = who(&h, "driver");
        assert_eq!(
            h.call(&d, "shadow.windows", &json!({"swarm_id": SWARM})).code(),
            Some("forbidden")
        );
        // Gaps are idempotent per gap ID.
        let gap = json!({"window_id": w, "gap_id": "g-1", "reason": "restart",
            "count": 4, "from": NOW - 5_000, "to": NOW - 1_000});
        let first = h.call(&obs, "shadow.gap", &gap);
        let second = h.call(&obs, "shadow.gap", &gap);
        assert!(first.ok().is_some() && second.ok().is_some());
        assert_ne!(first.ok().unwrap()["status"], second.ok().unwrap()["status"]);
        let mut changed = gap.clone();
        changed["count"] = json!(5);
        assert_eq!(h.call(&obs, "shadow.gap", &changed).code(), Some("conflict"));
    }

    #[test]
    fn protocol_0_1_sessions_do_not_know_the_shadow_methods() {
        let h = harness();
        let r = SeededRandom::new(1);
        let mut conn = Connection::authenticated_at(who(&h, "operator"), Version::V0_1);
        let report = br#"{"id":1,"method":"shadow.report","params":{"swarm_id":"swarm_0123456789ABCDEFGHJKMNPQRS"}}"#;
        assert!(matches!(
            conn.on_payload(report, &r, &NoTokens),
            Step::Respond { reply: Some(_), close: true }
        ));
        // The same request in 0.2 is executed.
        let mut conn = Connection::authenticated_at(who(&h, "operator"), Version::V0_2);
        assert!(matches!(conn.on_payload(report, &r, &NoTokens), Step::Execute { .. }));
    }

    #[test]
    fn a_thousand_observations_leave_delivery_state_unchanged() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let before = h.service.store().delivery_snapshot_text();
        let audit = h.service.store().audit_len();
        let mut ordinal = 0u64;
        for batch in 0..4u64 {
            let mut obs = Vec::new();
            for i in 0..250u64 {
                ordinal += 1;
                let n = batch * 250 + i;
                obs.push(match n % 4 {
                    0 => occupancy(&format!("f-{n}"), ordinal),
                    1 => send_submit(&format!("s-{n}"), ordinal, &format!("a-{n}")),
                    2 => send_handoff(&format!("h-{n}"), ordinal, &format!("a-{}", n - 1), n),
                    _ => send_outcome(&format!("o-{n}"), ordinal, &format!("a-{}", n - 2), n - 1),
                });
            }
            let r = submit(&mut h, "observer", &w, obs);
            let s = statuses(&r);
            assert!(s.iter().all(|(st, _)| st == "recorded"), "{s:?}");
            h.clock.advance_monotonic(1_000);
        }
        h.clock.advance(400_000);
        h.tick().unwrap();
        assert_eq!(h.service.store().delivery_snapshot_text(), before);
        assert_eq!(h.service.store().audit_len(), audit, "observations write no audit");
        let rep = report(&mut h, &w);
        let submits = counts(&rep, "direct_send", "submit");
        let recorded: u64 = ["match", "expected_difference", "mismatch", "incomplete"]
            .iter()
            .map(|k| submits[*k].as_u64().unwrap())
            .sum();
        assert_eq!(recorded, 250);
    }

    #[test]
    fn a_missing_stage_is_counted_once_by_the_tick() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let r = submit(&mut h, "observer", &w, vec![send_submit("s-1", 1, "a-1")]);
        assert_eq!(statuses(&r)[0].0, "recorded");
        h.tick().unwrap();
        let missing = |h: &mut Harness<S>| {
            counts(&report(h, &w), "direct_send", "handoff")
                .get("missing")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        assert_eq!(missing(&mut h), 0);
        // Past the stage horizon plus the late threshold.
        h.clock.advance(300_000 + 60_000 + 1_000);
        h.tick().unwrap();
        h.tick().unwrap();
        assert_eq!(missing(&mut h), 1);
    }

    #[test]
    fn queue_share_drops_join_the_window_of_their_observer_only() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let obs = OBS.parse().unwrap();
        let other = OBS2.parse().unwrap();
        h.service.note_queue_share_drops(obs, w.parse().unwrap(), 7);
        h.service.note_queue_share_drops(other, w.parse().unwrap(), 100);
        h.service.note_queue_share_drops(obs, "win_7923456789ABCDEFGHJKMNPQRS".parse().unwrap(), 5);
        h.tick().unwrap();
        let rep = report(&mut h, &w);
        let gaps: Vec<(String, u64)> = rep["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| (g["reason"].as_str().unwrap().to_owned(), g["count"].as_u64().unwrap()))
            .collect();
        assert_eq!(gaps, vec![("queue_share".into(), 7)]);
    }

    /// Arms `point`, runs `op`, and checks the call failed with `internal` and changed
    /// nothing; then disarms and checks the same call succeeds.
    fn atomic(h: &mut Harness<S>, point: &'static str, op: impl Fn(&mut Harness<S>) -> Response) {
        let before = h.service.store().snapshot_text();
        h.faults.arm(point, 1);
        let r = op(h);
        assert_eq!(r.code(), Some("internal"), "{point}");
        assert_eq!(h.service.store().snapshot_text(), before, "{point} left partial state");
        let again = op(h);
        assert!(again.ok().is_some(), "{point}: retry refused with {:?}", again.code());
    }

    #[test]
    fn every_shadow_failpoint_leaves_no_partial_state() {
        let mut h = harness();
        commit(&mut h);
        atomic(&mut h, points::SHADOW_WINDOW, |h| {
            let o = who(h, "operator");
            h.call(&o, "shadow.window.open", &open_params("w1", 2, 1))
        });
        let o = who(&h, "operator");
        let list = h.call(&o, "shadow.windows", &json!({"swarm_id": SWARM}));
        let w = list.ok().unwrap()["windows"][0]["window_id"].as_str().unwrap().to_owned();
        let wc = w.clone();
        atomic(&mut h, points::SHADOW_RECORD, move |h| {
            submit(h, "observer", &wc, vec![occupancy("f-1", 1), send_submit("s-1", 2, "a-1")])
        });
        let wc = w.clone();
        atomic(&mut h, points::SHADOW_RECORD, move |h| {
            let obs = who(h, "observer");
            h.call(&obs, "shadow.gap", &json!({"window_id": wc, "gap_id": "g-1",
                "reason": "restart", "count": 1, "from": NOW - 5_000, "to": NOW - 1_000}))
        });
        atomic(&mut h, points::SHADOW_WINDOW, move |h| {
            let o = who(h, "operator");
            h.call(&o, "shadow.window.close",
                &json!({"window_id": w, "operation_id": "x1", "reason": "done"}))
        });
    }
    };
}

#[cfg(test)]
mod memory {
    type S = swarm_kernel_testkit::store::MemoryStore;
    shadow_tests!(S);
}

#[cfg(test)]
mod sqlite {
    type S = swarm_kernel_store::SqliteStore;
    shadow_tests!(S);
}
