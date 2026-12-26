//! Shadow comparison (SPEC §13, P2-2): windows, submissions, reports, failure
//! atomicity at every shadow failpoint, and the separation from delivery state. The
//! same tests run on the in-memory and the SQLite store.

/// The same tests on each store backend.
macro_rules! shadow_tests {
    ($store:ty) => {
    use serde_json::{Map, Value, json};
    use swarm_kernel_server::Caller;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::points;

    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const OBS2: &str = "obs_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}, {"role_id": "worker"}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                {"member_id": "bob", "role_id": "worker", "pool": "codex"}],
            "concurrency": {"pools": {"codex": 8}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_pools": ["codex"], "out_of_policy": "propose"}})
    }

    fn fixture() -> Value {
        json!({
            "policy": policy(), "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "observer": {"kind": "observer", "id": OBS, "operator": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "observer2": {"kind": "observer", "id": OBS2, "operator": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]}},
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
        let r = h.call(&o, "paseo.shadow.window.open", &open_params(op, revision, 1));
        r.ok().unwrap()["window_id"].as_str().unwrap().to_owned()
    }

    fn report(h: &mut Harness<S>, window: &str) -> Map<String, Value> {
        let o = who(h, "operator");
        h.call(&o, "paseo.shadow.report", &json!({"swarm_id": SWARM, "window_id": window}))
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
        h.call(&c, "paseo.shadow.submit", &json!({"window_id": window, "observations": obs}))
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

    /// Lead ruling #1693 D1 (P3-11b): `paseo.shadow.windows` and `paseo.shadow.stages` cursors
    /// are opaque and bound to the principal and params at 0.2 and 0.3. Another
    /// operator's cursor, other params, or a raw window ID / sequence number (the
    /// pre-11b format) get `invalid_params`; the owner continues the listing.
    #[test]
    fn shadow_cursors_are_bound_to_the_principal_and_params() {
        const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
        let mut fx = fixture();
        fx["principals"]["operator2"] = json!({"kind": "operator", "id": OP2, "scopes": [SWARM], "capabilities": ["ext.paseo"]});
        let mut h = Harness::<S>::from_fixture(&fx).unwrap();
        commit(&mut h);
        let w1 = open(&mut h, "w1", 2);
        let r = submit(&mut h, "observer", &w1, vec![
            bound("b-0", 0, "alice"),
            occupancy("f-1", 1),
            send_submit("s-1", 2, "a-1"),
            send_handoff("s-2", 3, "a-1", 1),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{:?}", statuses(&r));
        let o = who(&h, "operator");
        h.call(&o, "paseo.shadow.window.close",
            &json!({"window_id": w1, "operation_id": "x1", "reason": "done"})).ok().unwrap();
        let _w2 = open(&mut h, "w2", 2);
        let o2 = who(&h, "operator2");
        // shadow.windows
        let first = h.call(&o, "paseo.shadow.windows", &json!({"swarm_id": SWARM, "limit": 1}));
        let first = first.ok().unwrap().clone();
        let cursor = first["next_cursor"].as_str().unwrap().to_owned();
        assert_ne!(cursor, first["windows"][0]["window_id"].as_str().unwrap());
        let next = json!({"swarm_id": SWARM, "limit": 1, "cursor": cursor});
        let page = h.call(&o, "paseo.shadow.windows", &next).ok().unwrap().clone();
        assert_eq!(page["windows"].as_array().unwrap().len(), 1);
        assert_ne!(page["windows"][0]["window_id"], first["windows"][0]["window_id"]);
        assert_eq!(h.call(&o2, "paseo.shadow.windows", &next).code(), Some("invalid_params"));
        let other = json!({"swarm_id": SWARM, "limit": 2, "cursor": cursor});
        assert_eq!(h.call(&o, "paseo.shadow.windows", &other).code(), Some("invalid_params"));
        let raw = json!({"swarm_id": SWARM, "limit": 1,
            "cursor": first["windows"][0]["window_id"]});
        assert_eq!(h.call(&o, "paseo.shadow.windows", &raw).code(), Some("invalid_params"));
        // shadow.stages
        let params = json!({"swarm_id": SWARM, "window_id": w1, "limit": 1});
        let first = h.call(&o, "paseo.shadow.stages", &params).ok().unwrap().clone();
        let cursor = first["next_cursor"].as_str().unwrap().to_owned();
        let mut next = params.clone();
        next["cursor"] = json!(cursor);
        let page = h.call(&o, "paseo.shadow.stages", &next).ok().unwrap().clone();
        assert_ne!(page["stages"][0]["observation_id"], first["stages"][0]["observation_id"]);
        assert_eq!(h.call(&o2, "paseo.shadow.stages", &next).code(), Some("invalid_params"));
        let mut other = next.clone();
        other["limit"] = json!(2);
        assert_eq!(h.call(&o, "paseo.shadow.stages", &other).code(), Some("invalid_params"));
        let mut raw = params.clone();
        raw["cursor"] = json!("1");
        assert_eq!(h.call(&o, "paseo.shadow.stages", &raw).code(), Some("invalid_params"));
    }

    /// SPEC §12.4 "Recording", Lead ruling #1647 R4 (P3-11b): window records carry
    /// how the opening was authorized in 0.3 sessions only; 0.2 records keep their
    /// exact shape and `grant_id` is never on the wire.
    #[test]
    fn window_records_carry_auth_method() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let o3 = who(&h, "operator");
        let list = h.call(&o3, "paseo.shadow.windows", &json!({"swarm_id": SWARM})).ok().unwrap().clone();
        let rec = &list["windows"][0];
        // An operator without a passphrase: the plain-token method (SPEC §12.4).
        assert_eq!(rec["auth_method"], json!("token"), "{rec}");
        assert!(rec.get("grant_id").is_none());
        let rep = h.call(&o3, "paseo.shadow.report", &json!({"swarm_id": SWARM, "window_id": w}));
        assert_eq!(rep.ok().unwrap()["window"]["auth_method"], json!("token"));
    }

    #[test]
    fn windows_bind_one_observer_and_trust_follows_the_committer() {
        let mut h = harness();
        let o = who(&h, "operator");
        // Revision 1 was seeded without a committer: never baseline-trusted.
        let w0 = open(&mut h, "w0", 1);
        commit(&mut h);
        // A window over a stale revision is refused.
        let stale = h.call(&o, "paseo.shadow.window.open", &open_params("w-stale", 1, 1));
        assert_eq!(stale.code(), Some("conflict"));
        let r = h.call(&o, "paseo.shadow.window.open", &open_params("w1", 2, 1));
        let w1 = r.ok().unwrap()["window_id"].as_str().unwrap().to_owned();
        assert_eq!(r.ok().unwrap()["closed_window_id"], json!(w0), "one open window per swarm");
        // Replaying the operation returns the stored result.
        let again = h.call(&o, "paseo.shadow.window.open", &open_params("w1", 2, 1));
        assert_eq!(again.ok(), r.ok());
        let w = report(&mut h, &w1);
        assert_eq!(w["window"]["baseline_trusted"], json!(true));
        assert_eq!(w["window"]["observer"], json!(OBS));
        assert_eq!(report(&mut h, &w0)["window"]["baseline_trusted"], json!(false));
        // A control revision below the previous window's is a rollback: not trusted.
        let rolled = h.call(&o, "paseo.shadow.window.open", &open_params("w2", 2, 0));
        let w2 = rolled.ok().unwrap()["window_id"].as_str().unwrap().to_owned();
        let w = report(&mut h, &w2);
        assert_eq!(
            (w["window"]["baseline_trusted"].clone(), w["window"]["control_rollback"].clone()),
            (json!(false), json!(true))
        );
        // Unknown or foreign observers are not found.
        let mut bad = open_params("w3", 2, 1);
        bad["observer"] = json!("obs_7923456789ABCDEFGHJKMNPQRS");
        assert_eq!(h.call(&o, "paseo.shadow.window.open", &bad).code(), Some("not_found"));
        // observed_from at most 600,000 ms before the open.
        let mut far = open_params("w4", 2, 1);
        far["observed_from"] = json!(NOW - 600_001);
        assert_eq!(h.call(&o, "paseo.shadow.window.open", &far).code(), Some("invalid_params"));
        // Close, then discard; listing is newest first.
        let close = json!({"window_id": w2, "operation_id": "x2", "reason": "done"});
        h.call(&o, "paseo.shadow.window.close", &close).ok().unwrap();
        let discard = json!({"window_id": w2, "operation_id": "d2"});
        h.call(&o, "paseo.shadow.window.discard", &discard).ok().unwrap();
        let list = h.call(&o, "paseo.shadow.windows", &json!({"swarm_id": SWARM}));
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
        let stages = h.call(&o, "paseo.shadow.stages", &json!({"swarm_id": SWARM, "window_id": w}));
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
        let stages = h.call(&o, "paseo.shadow.stages", &json!({"swarm_id": SWARM, "window_id": w}));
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
        let r = h.call(&o, "paseo.shadow.stages", &json!({"swarm_id": SWARM, "window_id": w, "limit": 200}));
        r.ok().unwrap()["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["observation_id"] == id)
            .cloned()
            .unwrap()
    }

    fn open_scoped(h: &mut Harness<S>, op: &str) -> String {
        let o = who(h, "operator");
        let mut params = open_params(op, 2, 1);
        params["scope"] = json!({"project_ref": "proj-1", "workspace_ref": "ws-1"});
        let r = h.call(&o, "paseo.shadow.window.open", &params);
        r.ok().unwrap()["window_id"].as_str().unwrap().to_owned()
    }

    fn projection(id: &str, ordinal: u64, op: &str, extra: Value) -> Value {
        let mut data = json!({"source": "available", "rows": 3,
            "project_ref": "proj-1", "workspace_ref": "ws-1", "placement": "matched"});
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                data.as_object_mut().unwrap().remove(k);
            } else {
                data[k] = v.clone();
            }
        }
        stage(id, ordinal, &format!("a-{id}"), op, "outcome", "allow", data)
    }

    fn occupied(id: &str, ordinal: u64, member: &str, agent: &str, state: &str) -> Value {
        json!({"observation_id": id, "observed_at": NOW - 2_000,
            "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "fact",
            "fact": "occupancy", "data": {"member_id": member, "agent_ref": agent,
                "state": state, "reserved": false}})
    }

    fn classification(h: &mut Harness<S>, w: &str, id: &str) -> (Value, Value) {
        let row = stage_row(h, w, id);
        (row["classification"].clone(), row["kernel"].clone())
    }

    #[test]
    fn the_window_scope_is_stored_and_returned() {
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let o = who(&h, "operator");
        let r = h.call(&o, "paseo.shadow.windows", &json!({"swarm_id": SWARM}));
        let windows = r.ok().unwrap()["windows"].as_array().unwrap().clone();
        let record = windows.iter().find(|x| x["window_id"] == w.as_str()).unwrap();
        assert_eq!(record["scope"], json!({"project_ref": "proj-1", "workspace_ref": "ws-1"}));
        let w2 = open(&mut h, "w2", 2);
        let r = h.call(&o, "paseo.shadow.windows", &json!({"swarm_id": SWARM}));
        let windows = r.ok().unwrap()["windows"].as_array().unwrap().clone();
        let record = windows.iter().find(|x| x["window_id"] == w2.as_str()).unwrap();
        assert!(record.get("scope").is_none(), "{record}");
    }

    #[test]
    fn feed_pairs_the_requested_scope_with_the_window_scope() {
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let r = submit(&mut h, "observer", &w, vec![
            projection("f-ok", 1, "feed", json!({})),
            // Observed effects are never compared.
            projection("f-fx", 2, "feed", json!({"source": "partial", "rows": 0,
                "placement": "mismatch"})),
            projection("f-ws", 3, "feed", json!({"workspace_ref": "ws-2"})),
            projection("f-pr", 4, "feed", json!({"project_ref": "proj-2"})),
            projection("f-um", 5, "feed", json!({"member_id": "mallory"})),
            projection("f-km", 6, "feed", json!({"member_id": "alice"})),
            projection("f-nw", 7, "feed", json!({"workspace_ref": null})),
            projection("f-np", 8, "feed", json!({"project_ref": null, "workspace_ref": null})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        for id in ["f-ok", "f-fx", "f-km"] {
            let (c, k) = classification(&mut h, &w, id);
            assert_eq!(c, json!({"kind": "match"}), "{id}");
            assert_eq!(k["outcome"], "allow", "{id}");
        }
        for (id, cause) in [("f-ws", "scope_mismatch"), ("f-pr", "scope_mismatch"),
            ("f-um", "unknown_member")] {
            let (c, k) = classification(&mut h, &w, id);
            assert_eq!(c, json!({"kind": "mismatch", "code": cause}), "{id}");
            assert_eq!(k, json!({"outcome": "deny", "cause": cause}), "{id}");
        }
        let (c, _) = classification(&mut h, &w, "f-nw");
        assert_eq!(c, json!({"kind": "incomplete", "missing": ["workspace_ref"]}));
        let (c, _) = classification(&mut h, &w, "f-np");
        assert_eq!(c, json!({"kind": "incomplete",
            "missing": ["project_ref", "workspace_ref"]}));
    }

    #[test]
    fn a_window_without_scope_has_no_feed_baseline() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let r = submit(&mut h, "observer", &w, vec![
            projection("f-1", 1, "feed", json!({})),
            projection("s-1", 2, "status", json!({})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"));
        for id in ["f-1", "s-1"] {
            let (c, _) = classification(&mut h, &w, id);
            assert_eq!(c, json!({"kind": "incomplete", "missing": ["scope_baseline_missing"]}),
                "{id}");
        }
    }

    #[test]
    fn a_workspace_reconnect_earlier_in_capture_order_ends_the_scope_baseline() {
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let reconnect = |id: &str, ordinal: u64, at: u64, scope: &str| {
            json!({"observation_id": id, "observed_at": at,
                "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "stage",
                "attempt_id": format!("a-{id}"), "operation": "reconnect", "stage": "submit",
                "policy_revision": 2, "native": {"outcome": "allow"},
                "data": {"scope": scope, "changes": []}})
        };
        let r = submit(&mut h, "observer", &w, vec![
            projection("f-0", 1, "feed", json!({})),
            // A Member-scope reconnect keeps the baseline.
            reconnect("rc-m", 2, NOW - 1_000, "member"),
            projection("f-1", 3, "feed", json!({})),
            reconnect("rc-w", 5, NOW - 1_000, "workspace"),
            projection("f-2", 4, "feed", json!({})),
            projection("f-3", 6, "feed", json!({})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        for id in ["f-0", "f-1", "f-2"] {
            assert_eq!(classification(&mut h, &w, id).0, json!({"kind": "match"}), "{id}");
        }
        assert_eq!(classification(&mut h, &w, "f-3").0,
            json!({"kind": "incomplete", "missing": ["scope_changed"]}));
        // Another run orders by observed_at, also across submissions.
        let other = |id: &str, at: u64| {
            let mut s = projection(id, 1, "status", json!({"pool_counts": []}));
            s["capture"]["run_id"] = json!("run-2");
            s["observed_at"] = json!(at);
            s
        };
        let r = submit(&mut h, "observer", &w, vec![other("s-early", NOW - 1_500),
            other("s-late", NOW - 500)]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_ne!(classification(&mut h, &w, "s-early").0,
            json!({"kind": "incomplete", "missing": ["scope_changed"]}));
        assert_eq!(classification(&mut h, &w, "s-late").0,
            json!({"kind": "incomplete", "missing": ["scope_changed"]}));
    }

    #[test]
    fn status_pairs_pool_counts_with_the_policy_and_occupancy() {
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let counts = |codex_running: u64, codex_cap: Value, claude: bool| {
            let mut codex = json!({"provider": "codex", "running": codex_running, "queued": 4});
            if !codex_cap.is_null() {
                codex["cap"] = codex_cap;
            }
            let mut c = vec![codex];
            if claude {
                c.push(json!({"provider": "claude", "running": 0, "queued": 0}));
            }
            json!({"pool_counts": c})
        };
        // Missing occupancy for a member: incomplete, never a partial pairing.
        let r = submit(&mut h, "observer", &w, vec![
            // lead is live, so its provider (claude) is in the expected set.
            bound("b-l", 0, "lead"),
            bound("b-a", 1, "alice"),
            bound("b-b", 2, "bob"),
            occupied("o-a", 3, "alice", "agent-alice", "running"),
            projection("s-gap", 4, "status", counts(1, json!(8), true)),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_eq!(classification(&mut h, &w, "s-gap").0,
            json!({"kind": "incomplete", "missing": ["facts_missing"]}));
        // bob is busy with a stale agent, so it does not count as running.
        let r = submit(&mut h, "observer", &w, vec![
            occupied("o-b", 5, "bob", "agent-old", "running"),
            occupied("o-l", 6, "lead", "agent-lead", "idle"),
            projection("s-ok", 7, "status", counts(1, json!(8), true)),
            projection("s-nocap", 8, "status", counts(1, Value::Null, true)),
            projection("s-run", 9, "status", counts(2, json!(8), true)),
            projection("s-cap", 10, "status", counts(1, json!(3), true)),
            projection("s-set", 11, "status", counts(1, json!(8), false)),
            // A cap native reports for a provider the policy leaves uncapped.
            projection("s-claude-cap", 14, "status", json!({"pool_counts": [
                {"provider": "codex", "running": 1, "queued": 4, "cap": 8},
                {"provider": "claude", "running": 0, "queued": 0, "cap": 2}]})),
            projection("s-none", 12, "status", json!({})),
            projection("s-scope", 13, "status",
                json!({"workspace_ref": "ws-2", "pool_counts": []})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_eq!(classification(&mut h, &w, "s-ok").0, json!({"kind": "match"}));
        // A policy cap that native omits differs (and claude, uncapped, reports none).
        for (id, code) in [("s-nocap", "cap_differs"), ("s-claude-cap", "cap_differs"),
            ("s-run", "running_differs"), ("s-cap", "cap_differs"),
            ("s-set", "provider_set_differs")] {
            let (c, k) = classification(&mut h, &w, id);
            assert_eq!(c, json!({"kind": "mismatch", "code": code}), "{id}");
            assert_eq!(k["outcome"], "allow", "{id}");
        }
        assert_eq!(classification(&mut h, &w, "s-none").0,
            json!({"kind": "incomplete", "missing": ["pool_counts"]}));
        // A scope deny is decided before the counts.
        let (c, k) = classification(&mut h, &w, "s-scope");
        assert_eq!(c, json!({"kind": "mismatch", "code": "scope_mismatch"}));
        assert_eq!(k, json!({"outcome": "deny", "cause": "scope_mismatch"}));
    }

    #[test]
    fn a_drain_without_prior_state_is_invalid_params() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let r = submit(&mut h, "observer", &w, vec![stage("dr-1", 1, "a-dr", "drain", "drain",
            "allow", json!({"delivery_ref": "d-1", "from_member_id": "alice",
                "to_member_id": "bob"}))]);
        assert_eq!(r.code(), Some("invalid_params"), "{r:?}");
    }

    #[test]
    fn the_status_provider_set_follows_live_members_and_a_foreign_live_member_is_policy_stale() {
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let codex = json!({"provider": "codex", "running": 0, "queued": 0, "cap": 8});
        let claude = json!({"provider": "claude", "running": 0, "queued": 0});
        let r = submit(&mut h, "observer", &w, vec![
            // Only alice is live: lead (claude) and bob have no session.
            bound("b-a", 1, "alice"),
            occupied("o-a", 2, "alice", "agent-alice", "idle"),
            projection("s-live", 3, "status", json!({"pool_counts": [codex.clone()]})),
            projection("s-extra", 4, "status",
                json!({"pool_counts": [codex.clone(), claude]})),
            // A live session for a member outside the window's policy.
            bound("b-m", 5, "mallory"),
            projection("s-stale", 6, "status", json!({"pool_counts": [codex]})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_eq!(classification(&mut h, &w, "s-live").0, json!({"kind": "match"}));
        assert_eq!(classification(&mut h, &w, "s-extra").0,
            json!({"kind": "mismatch", "code": "provider_set_differs"}));
        assert_eq!(classification(&mut h, &w, "s-stale").0,
            json!({"kind": "incomplete", "missing": ["policy_stale"]}));
    }

    /// Facts that place `n` members outside the policy and then archive them, so
    /// none is live, starting at capture ordinal `first`.
    fn archived_members(range: std::ops::Range<u64>, first: u64) -> Vec<Value> {
        let mut obs = Vec::new();
        let mut ordinal = first;
        for i in range {
            let member = format!("x{i:04}");
            for (kind, data) in [
                ("session_bound", json!({"member_id": member,
                    "agent_ref": format!("agent-{member}"), "provider": "codex",
                    "generation": 1})),
                ("archive", json!({"member_id": member, "agent_ref": format!("agent-{member}")})),
            ] {
                obs.push(json!({"observation_id": format!("{kind}-{member}"),
                    "observed_at": NOW - 2_000, "capture": {"run_id": "run-1",
                    "ordinal": ordinal}, "kind": "fact", "fact": kind, "data": data}));
                ordinal = ordinal.saturating_add(1);
            }
        }
        obs
    }

    #[test]
    fn a_status_beyond_the_placed_member_bound_is_incomplete_not_partially_paired() {
        let mut h = harness_with(|c| c.shadow.rate_per_second = 1_000_000);
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let codex = json!([{"provider": "codex", "running": 0, "queued": 0, "cap": 8}]);
        // alice is live; 1022 archived members bring the placed set to 1023.
        let mut obs = vec![bound("b-a", 1, "alice"),
            occupied("o-a", 2, "alice", "agent-alice", "idle")];
        obs.extend(archived_members(0..1022, 3));
        for chunk in obs.chunks(256) {
            let r = submit(&mut h, "observer", &w, chunk.to_vec());
            assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        }
        let next = 3 + 2 * 1022;
        let r = submit(&mut h, "observer", &w, vec![projection("s-1023", next, "status",
            json!({"pool_counts": codex}))]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_eq!(classification(&mut h, &w, "s-1023").0, json!({"kind": "match"}));
        // One more member reaches the bound: the set cannot be listed in full.
        let mut obs = archived_members(1022..1023, next + 1);
        obs.push(projection("s-1024", next + 3, "status", json!({"pool_counts": codex})));
        let r = submit(&mut h, "observer", &w, obs);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_eq!(classification(&mut h, &w, "s-1024").0,
            json!({"kind": "incomplete", "missing": ["facts_missing"]}));
        // Later, with all 1024 stored: the store listing reaches the bound itself.
        let r = submit(&mut h, "observer", &w, vec![projection("s-stored", next + 4, "status",
            json!({"pool_counts": codex}))]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_eq!(classification(&mut h, &w, "s-stored").0,
            json!({"kind": "incomplete", "missing": ["facts_missing"]}));
    }

    #[test]
    fn an_extra_queued_only_provider_row_is_accepted_and_any_other_set_difference_is_not() {
        // SPEC 66d1814 (P2-9 #632): waiting items keep naming the provider of an
        // ended session, so native reports it with running 0 and queued > 0.
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let codex = json!({"provider": "codex", "running": 0, "queued": 0, "cap": 8});
        // Only alice (codex) is live: the expected set is {codex}.
        let with = |extra: Value| json!({"pool_counts": [codex.clone(), extra]});
        let r = submit(&mut h, "observer", &w, vec![
            bound("b-a", 1, "alice"),
            occupied("o-a", 2, "alice", "agent-alice", "idle"),
            projection("s-queued", 3, "status",
                with(json!({"provider": "claude", "running": 0, "queued": 2}))),
            projection("s-running", 4, "status",
                with(json!({"provider": "claude", "running": 1, "queued": 2}))),
            // The set check comes before the cap check: provider_set_differs.
            projection("s-capped", 5, "status",
                with(json!({"provider": "claude", "running": 0, "queued": 2, "cap": 2}))),
            projection("s-empty", 6, "status",
                with(json!({"provider": "claude", "running": 0, "queued": 0}))),
            // codex is expected (a pool of the policy) but missing; the extra row alone
            // does not stand in for it.
            projection("s-missing", 7, "status", json!({"pool_counts": [
                {"provider": "claude", "running": 0, "queued": 2}]})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        assert_eq!(classification(&mut h, &w, "s-queued").0, json!({"kind": "match"}));
        for id in ["s-running", "s-capped", "s-empty", "s-missing"] {
            assert_eq!(classification(&mut h, &w, id).0,
                json!({"kind": "mismatch", "code": "provider_set_differs"}), "{id}");
        }
    }

    #[test]
    fn an_authorization_expiry_is_recorded_only_and_a_deadline_expiry_is_evaluated() {
        // SPEC d05dfa5 (P2-9 #642): native drain expires an unauthorized item before
        // its deadline; that decision is paired at the drain stage.
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let expiry = |id: &str, ordinal: u64, native: &str, now: u64, trigger: &str| {
            stage(id, ordinal, &format!("a-{id}"), "expiry", "expiry", native, json!({
                "delivery_ref": format!("d-{id}"), "deadline_ms": 2_000, "now_ms": now,
                "was_handed_off": "failed", "trigger": trigger}))
        };
        let r = submit(&mut h, "observer", &w, vec![
            expiry("ex-auth", 1, "expired", 1_000, "authorization"),
            expiry("ex-early", 2, "expired", 1_000, "deadline"),
            expiry("ex-due", 3, "expired", 3_000, "deadline"),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        let row = stage_row(&mut h, &w, "ex-auth");
        assert_eq!(row["classification"], json!({"kind": "recorded_only"}), "{row}");
        // The deadline rule is unchanged: before it, the kernel keeps the item.
        let row = stage_row(&mut h, &w, "ex-early");
        assert_eq!(row["kernel"], json!({"outcome": "queued", "cause": "deadline_not_reached"}));
        assert_eq!(row["classification"],
            json!({"kind": "mismatch", "code": "decision_differs"}), "{row}");
        let row = stage_row(&mut h, &w, "ex-due");
        assert_eq!(row["kernel"], json!({"outcome": "expired"}), "{row}");
        assert_eq!(row["classification"], json!({"kind": "match"}), "{row}");
        // `trigger` is required.
        let mut missing = expiry("ex-none", 4, "expired", 3_000, "deadline");
        missing["data"].as_object_mut().unwrap().remove("trigger");
        let r = submit(&mut h, "observer", &w, vec![missing]);
        assert_eq!(r.code(), Some("invalid_params"), "{r:?}");
    }

    #[test]
    fn duplicate_providers_in_status_counts_are_invalid_params() {
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let c = json!({"provider": "codex", "running": 0, "queued": 0});
        let r = submit(&mut h, "observer", &w, vec![projection("s-1", 1, "status",
            json!({"pool_counts": [c.clone(), c]}))]);
        assert_eq!(r.code(), Some("invalid_params"), "{r:?}");
    }

    #[test]
    fn stages_filter_by_attempt_and_code() {
        let mut h = harness();
        commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let r = submit(&mut h, "observer", &w, vec![
            send_submit("s-1", 1, "a-1"),
            send_handoff("s-2", 2, "a-1", 1),
            send_submit("s-3", 3, "a-2"),
            projection("f-1", 4, "feed", json!({"workspace_ref": null})),
            projection("f-2", 5, "feed", json!({"workspace_ref": "ws-2"})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{r:?}");
        let o = who(&h, "operator");
        let mut ids = |filter: Value| {
            let mut params = json!({"swarm_id": SWARM, "window_id": w, "limit": 200});
            for (k, v) in filter.as_object().unwrap() {
                params[k] = v.clone();
            }
            let r = h.call(&o, "paseo.shadow.stages", &params);
            let stages = r.ok().unwrap()["stages"].as_array().unwrap().clone();
            assert!(stages.iter().all(|s| s.get("data").is_none()));
            let mut v: Vec<String> = stages.iter()
                .map(|s| s["observation_id"].as_str().unwrap().to_owned()).collect();
            v.sort();
            v
        };
        assert_eq!(ids(json!({"attempt_id": "a-1"})), ["s-1", "s-2"]);
        assert_eq!(ids(json!({"code": "workspace_ref"})), ["f-1"]);
        assert_eq!(ids(json!({"code": "scope_mismatch"})), ["f-2"]);
        assert_eq!(ids(json!({"attempt_id": "a-1", "stage": "handoff"})), ["s-2"]);
        assert!(ids(json!({"attempt_id": "a-1", "code": "workspace_ref"})).is_empty());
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
    fn a_spawn_approval_only_sees_a_spawn_that_precedes_it() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let digest = format!("sha256:{}", "0".repeat(64));
        // The approval is earlier in capture order than the spawn it names.
        let r = submit(&mut h, "observer", &w, vec![
            stage("ap-1", 1, "a-ap", "spawn_approval", "submit", "allow",
                json!({"proposal_ref": "p-1", "proposal_digest": digest})),
            stage("sp-1", 2, "a-sp", "spawn", "submit", "queued",
                json!({"parent_member_id": "lead", "proposal_ref": "p-1"})),
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"));
        // A later submission with an earlier ordinal sees it neither.
        let r = submit(&mut h, "observer", &w, vec![stage("ap-2", 0, "a-ap2",
            "spawn_approval", "submit", "allow",
            json!({"proposal_ref": "p-1", "proposal_digest": digest}))]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"));
        for id in ["ap-1", "ap-2"] {
            let row = stage_row(&mut h, &w, id);
            assert_eq!(
                row["classification"],
                json!({"kind": "incomplete", "missing": ["proposal_missing"]}),
                "{id}: {row}"
            );
        }
    }

    #[test]
    fn facts_of_one_run_are_ordered_by_ordinal_not_observed_at() {
        let mut h = harness();
        commit(&mut h);
        let w = open(&mut h, "w1", 2);
        let fact = |id: &str, ordinal: u64, at: u64, agent: &str, state: &str| {
            json!({"observation_id": id, "observed_at": at,
                "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "fact",
                "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": agent,
                    "state": state, "reserved": false}})
        };
        // Every drain finds the provider at its cap (SPEC §7.1, f5aedfd).
        let drain = |id: &str, ordinal: u64, native: &str| {
            let mut data = json!({"delivery_ref": format!("d-{id}"), "from_member_id": "alice",
                "to_member_id": "bob", "running": 3, "reserved": 0, "cap": 3, "position": 0,
                "prior_state": "queued"});
            if native == "queued" {
                data["block"] = json!("cap");
            }
            stage(id, ordinal, &format!("a-{id}"), "drain", "drain", native, data)
        };
        let r = submit(&mut h, "observer", &w, vec![
            bound("b-0", 0, "alice"),
            bound("b-1", 1, "bob"),
            // The later ordinal says running, with an earlier observed_at: the
            // running recipient joins its run without a slot.
            fact("f-1", 2, NOW - 1_000, "agent-bob", "idle"),
            fact("f-2", 3, NOW - 2_000, "agent-bob", "running"),
            drain("dr-1", 4, "allow"),
            // Initializing counts toward the cap and does not bypass it.
            fact("f-3", 5, NOW - 3_000, "agent-bob", "initializing"),
            drain("dr-2", 6, "queued"),
            // A running fact of a replaced session does not bypass either.
            fact("f-4", 7, NOW - 3_000, "agent-old", "running"),
            drain("dr-3", 8, "queued"),
            fact("f-5", 9, NOW - 3_000, "agent-bob", "awaiting_permission"),
            drain("dr-4", 10, "allow"),
            // A sending retry keeps its slot: no cap or FIFO check (bbfb317).
            fact("f-6", 11, NOW - 3_000, "agent-bob", "initializing"),
            {
                let mut s = drain("dr-5", 12, "allow");
                s["data"]["prior_state"] = json!("sending");
                s["data"]["position"] = json!(2);
                s
            },
            // In a run: neither the cap nor an earlier blocked item holds it back.
            fact("f-7", 13, NOW - 3_000, "agent-bob", "running"),
            {
                let mut s = drain("dr-6", 14, "allow");
                s["data"]["position"] = json!(2);
                s
            },
            // Idle and under the cap, behind earlier blocked items: FIFO.
            fact("f-8", 15, NOW - 3_000, "agent-bob", "idle"),
            {
                let mut s = drain("dr-7", 16, "queued");
                s["data"]["running"] = json!(1);
                s["data"]["position"] = json!(2);
                s["data"]["block"] = json!("fifo");
                s
            },
        ]);
        assert!(statuses(&r).iter().all(|(s, _)| s == "recorded"), "{:?}", statuses(&r));
        for (id, kernel) in [
            ("dr-6", json!({"outcome": "allow"})),
            ("dr-7", json!({"outcome": "queued", "cause": "fifo"})),
            ("dr-1", json!({"outcome": "allow"})),
            ("dr-2", json!({"outcome": "queued", "cause": "cap"})),
            ("dr-3", json!({"outcome": "queued", "cause": "cap"})),
            ("dr-4", json!({"outcome": "allow"})),
            ("dr-5", json!({"outcome": "allow"})),
        ] {
            let row = stage_row(&mut h, &w, id);
            assert_eq!(row["kernel"], kernel, "{id}: {row}");
            assert_eq!(row["classification"], json!({"kind": "match"}), "{id}: {row}");
        }
    }

    #[test]
    fn opening_reports_the_open_window_even_after_the_clock_steps_back() {
        let mut h = harness();
        commit(&mut h);
        let o = who(&h, "operator");
        let open_at = |h: &mut Harness<S>, op: &str, at: u64| {
            h.clock.set_wall(swarm_kernel_core::traits::WallMs(at));
            let r = h.call(&o, "paseo.shadow.window.open", &open_params(op, 2, 1));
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

    /// Each action on the model guide asks for its own capability of the extension.
    #[test]
    fn a_model_guide_action_is_compared_with_its_own_capability() {
        let mut h = harness();
        let mut policy = policy();
        policy["roles"] = json!([
            {"role_id": "orchestrator", "grants": [{"capability": "paseo:read"}]},
            {"role_id": "worker", "grants": [{"capability": "paseo:swarm.propose"}]}]);
        let params = json!({"swarm_id": SWARM, "expected_revision": 1,
            "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy,
            "operation_id": "c1"});
        let o = who(&h, "operator");
        h.call(&o, "policy.commit", &params).ok().unwrap();
        let w = open(&mut h, "w1", 2);
        // A member without a session may do nothing.
        let facts = vec![bound("f1", 1, "lead"), bound("f2", 2, "alice")];
        recorded(&submit(&mut h, "observer", &w, facts));
        let mut ordinal = 2;
        for (action, reads) in [("read", true), ("list", true), ("propose", false), ("review", false)] {
            for (member, reader) in [("lead", true), ("alice", false)] {
                ordinal += 1;
                let id = format!("g-{action}-{member}");
                let data = json!({"actor_member_id": member, "action": action});
                let seen = stage(&id, ordinal, &format!("a-{id}"), "model_guide", "submit", "allow", data);
                recorded(&submit(&mut h, "observer", &w, vec![seen]));
                let want = if reads == reader { "allow" } else { "deny" };
                let kernel = classification(&mut h, &w, &id).1; assert_eq!(kernel["outcome"], want, "{id} {kernel}");
            }
        }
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
        let stages = h.call(&o, "paseo.shadow.stages", &json!({"swarm_id": SWARM, "window_id": w}));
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
        h.call(&o, "paseo.shadow.window.close",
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
            h.call(&obs, "paseo.shadow.report", &json!({"swarm_id": SWARM})).code(),
            Some("forbidden")
        );
        let o = who(&h, "operator");
        let r = h.call(&o, "paseo.shadow.submit", &json!({"window_id": w, "observations": [occupancy("f-2", 2)]}));
        assert_eq!(r.code(), Some("forbidden"));
        let d = who(&h, "driver");
        assert_eq!(
            h.call(&d, "paseo.shadow.windows", &json!({"swarm_id": SWARM})).code(),
            Some("forbidden")
        );
        // Gaps are idempotent per gap ID.
        let gap = json!({"window_id": w, "gap_id": "g-1", "reason": "restart",
            "count": 4, "from": NOW - 5_000, "to": NOW - 1_000});
        let first = h.call(&obs, "paseo.shadow.gap", &gap);
        let second = h.call(&obs, "paseo.shadow.gap", &gap);
        assert!(first.ok().is_some() && second.ok().is_some());
        assert_ne!(first.ok().unwrap()["status"], second.ok().unwrap()["status"]);
        let mut changed = gap.clone();
        changed["count"] = json!(5);
        assert_eq!(h.call(&obs, "paseo.shadow.gap", &changed).code(), Some("conflict"));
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

    // Generated lineage (SPEC §13.5, 817f8c4; P2-14).

    /// The Orchestrator may spawn; `g0` is a baseline generated member under it.
    fn lineage_policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "orchestrator", "grants": [
                    {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
                {"role_id": "worker"},
                {"role_id": "gen-g0", "grants": [
                    {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                {"member_id": "bob", "role_id": "worker", "pool": "codex"},
                {"member_id": "g0", "role_id": "gen-g0", "pool": "codex", "parent_member_id": "lead"}],
            "concurrency": {"pools": {"codex": 8}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_pools": ["codex"], "out_of_policy": "propose"}})
    }

    fn lineage_commit(h: &mut Harness<S>) {
        let params = json!({"swarm_id": SWARM, "expected_revision": 1,
            "digest": format!("sha256:{}", "a".repeat(64)), "policy": lineage_policy(),
            "operation_id": "c1"});
        let o = who(h, "operator");
        h.call(&o, "policy.commit", &params).ok().unwrap();
    }

    fn lineage_window(h: &mut Harness<S>) -> String {
        lineage_commit(h);
        open(h, "w1", 2)
    }

    fn send(id: &str, ordinal: u64, from: &str, to: &str, outcome: &str) -> Value {
        stage(id, ordinal, &format!("a-{id}"), "direct_send", "submit", outcome,
            json!({"from_member_id": from, "to_member_id": to, "target_count": "one",
                "thread_id": "thread-1", "body_bytes": 10, "summary_bytes": 5}))
    }

    fn spawned(id: &str, ordinal: u64, outcome: &str, parent: &str, child: &str, grants: Value) -> Value {
        stage(id, ordinal, &format!("a-{id}"), "spawn", "submit", outcome,
            json!({"parent_member_id": parent, "new_member_id": child, "provider": "codex",
                "depth": 1, "requested_grants": grants, "proposal_ref": format!("p-{id}")}))
    }

    /// A terminate stage; `attempt` groups its submit and outcome.
    fn terminated(id: &str, ordinal: u64, attempt: &str, stage_name: &str, target: &str, scope: &str) -> Value {
        stage(id, ordinal, attempt, "terminate", stage_name, "allow",
            json!({"actor_member_id": "lead", "target_member_id": target, "scope": scope}))
    }

    fn archived(id: &str, ordinal: u64, member: &str) -> Value {
        json!({"observation_id": id, "observed_at": NOW - 3_000,
            "capture": {"run_id": "run-1", "ordinal": ordinal}, "kind": "fact",
            "fact": "archive", "data": {"member_id": member, "agent_ref": format!("agent-{member}")}})
    }

    fn all_grants() -> Value {
        json!([{"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}])
    }

    fn recorded(r: &Response) {
        let s = statuses(r);
        assert!(s.iter().all(|(s, _)| s == "recorded"), "{s:?}");
    }

    fn lineage_unknown() -> Value {
        json!({"kind": "incomplete", "missing": ["lineage_unknown"]})
    }

    #[test]
    fn an_allowed_spawn_and_approval_extend_the_window_lineage_across_a_restart() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            spawned("sp-1", 2, "allow", "lead", "m1", all_grants()),
            bound("b-m1", 3, "m1"),
            send("s-1", 4, "m1", "bob", "allow"),
        ]));
        assert_eq!(classification(&mut h, &w, "sp-1").0, json!({"kind": "match"}));
        assert_eq!(classification(&mut h, &w, "s-1").0, json!({"kind": "match"}));
        // The overlay is in the store: a restarted kernel still knows m1.
        let mut h = h.restart().unwrap();
        let digest = format!("sha256:{}", "0".repeat(64));
        recorded(&submit(&mut h, "observer", &w, vec![
            spawned("sp-2", 5, "queued", "m1", "m2",
                json!([{"capability": "team.message", "scope": "*"}])),
            stage("ap-2", 6, "a-ap-2", "spawn_approval", "submit", "allow",
                json!({"proposal_ref": "p-sp-2", "proposal_digest": digest,
                    "parent_member_id": "m1", "new_member_id": "m2"})),
            bound("b-m2", 7, "m2"),
            send("s-2", 8, "m2", "lead", "allow"),
        ]));
        assert_eq!(
            classification(&mut h, &w, "sp-2").0,
            json!({"kind": "expected_difference", "code": "manual_approval_pending"})
        );
        assert_eq!(classification(&mut h, &w, "ap-2").0, json!({"kind": "match"}));
        let (c, k) = classification(&mut h, &w, "s-2");
        assert_eq!(c, json!({"kind": "match"}), "{k}");
        // Cascade: terminating m1 removes m2 as well, whatever the native list says.
        recorded(&submit(&mut h, "observer", &w, vec![
            terminated("t-1", 9, "a-t-1", "submit", "m1", "one"),
            terminated("t-2", 10, "a-t-1", "outcome", "m1", "one"),
            send("s-3", 11, "m2", "bob", "allow"),
            archived("x-m2", 12, "m2"),
            send("s-4", 13, "m2", "bob", "deny"),
        ]));
        assert_eq!(classification(&mut h, &w, "t-1").0, json!({"kind": "match"}));
        // Removed but still bound: the lineage is unknown, never a deny.
        assert_eq!(classification(&mut h, &w, "s-3").0, lineage_unknown());
        // Removed and archived: an unknown member, denied by both.
        let (c, k) = classification(&mut h, &w, "s-4");
        assert_eq!(c, json!({"kind": "match"}), "{k}");
        assert_eq!(k["outcome"], json!("deny"));
    }

    #[test]
    fn a_live_member_outside_policy_and_overlay_is_lineage_unknown() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-zed", 1, "zed"),
            send("s-1", 2, "zed", "bob", "allow"),
            send("s-2", 3, "bob", "zed", "allow"),
            send("s-3", 4, "alice", "ghost", "deny"),
            terminated("t-1", 5, "a-t-1", "submit", "zed", "one"),
        ]));
        for id in ["s-1", "s-2", "t-1"] {
            assert_eq!(classification(&mut h, &w, id).0, lineage_unknown(), "{id}");
        }
        // Not live: evaluated as before.
        assert_eq!(classification(&mut h, &w, "s-3").0, json!({"kind": "match"}));
    }

    #[test]
    fn a_baseline_generated_member_messages_spawns_and_stops_with_stop_all() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            bound("b-g0", 2, "g0"),
            send("s-1", 3, "g0", "alice", "allow"),
            spawned("sp-1", 4, "allow", "g0", "g1",
                json!([{"capability": "team.message", "scope": "*"}])),
            bound("b-g1", 5, "g1"),
            send("s-2", 6, "g1", "alice", "allow"),
            terminated("t-1", 7, "a-t-1", "submit", "g0", "stop_all"),
            terminated("t-2", 8, "a-t-1", "outcome", "g0", "stop_all"),
            send("s-3", 9, "g0", "alice", "allow"),
            bound("b-alice", 10, "alice"),
            send("s-4", 11, "alice", "lead", "allow"),
        ]));
        for id in ["s-1", "sp-1", "s-2", "s-4"] {
            assert_eq!(classification(&mut h, &w, id).0, json!({"kind": "match"}), "{id}");
        }
        // Stop All removed the baseline member too; it is still bound.
        assert_eq!(classification(&mut h, &w, "s-3").0, lineage_unknown());
    }

    #[test]
    fn overlay_grants_are_the_requested_grants_narrowed_along_the_chain() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            // m1 may message alice only and may not spawn.
            spawned("sp-1", 2, "allow", "lead", "m1",
                json!([{"capability": "team.message", "scope": ["alice"]}])),
            bound("b-m1", 3, "m1"),
            send("s-1", 4, "m1", "alice", "allow"),
            send("s-2", 5, "m1", "bob", "deny"),
            spawned("sp-2", 6, "deny", "m1", "m2", json!([])),
            // A request beyond the parent's grants is denied and never joins.
            spawned("sp-3", 7, "allow", "lead", "m3", json!([{"capability": "files.write"}])),
            bound("b-m3", 8, "m3"),
            send("s-3", 9, "m3", "alice", "allow"),
        ]));
        for id in ["s-1", "s-2", "sp-2"] {
            assert_eq!(classification(&mut h, &w, id).0, json!({"kind": "match"}), "{id}");
        }
        assert_eq!(
            classification(&mut h, &w, "sp-3").0,
            json!({"kind": "mismatch", "code": "decision_differs"})
        );
        assert_eq!(classification(&mut h, &w, "s-3").0, lineage_unknown());
    }

    #[test]
    fn a_bound_fact_before_the_allowed_spawn_does_not_add_the_member() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            bound("b-m1", 2, "m1"),
            spawned("sp-1", 3, "allow", "lead", "m1", all_grants()),
            send("s-1", 4, "m1", "bob", "allow"),
        ]));
        assert_eq!(classification(&mut h, &w, "s-1").0, lineage_unknown());
    }

    fn bound_on(id: &str, ordinal: u64, member: &str, provider: &str) -> Value {
        let mut fact = bound(id, ordinal, member);
        fact["data"]["provider"] = json!(provider);
        fact
    }

    #[test]
    fn status_counts_a_live_overlay_member_with_its_bound_provider() {
        let mut h = harness();
        lineage_commit(&mut h);
        let w = open_scoped(&mut h, "w1");
        let counts = |gemini_running: u64| json!({"pool_counts": [
            {"provider": "codex", "running": 0, "queued": 0, "cap": 8},
            {"provider": "claude", "running": 0, "queued": 0},
            {"provider": "gemini", "running": gemini_running, "queued": 0}]});
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            spawned("sp-1", 2, "allow", "lead", "m1", all_grants()),
            bound_on("b-m1", 3, "m1", "gemini"),
            occupied("o-lead", 4, "lead", "agent-lead", "idle"),
            // m1 is live without an occupancy fact: never a partial pairing.
            projection("st-gap", 5, "status", counts(1)),
            occupied("o-m1", 6, "m1", "agent-m1", "running"),
            projection("st-ok", 7, "status", counts(1)),
            projection("st-run", 8, "status", counts(0)),
        ]));
        assert_eq!(classification(&mut h, &w, "st-gap").0,
            json!({"kind": "incomplete", "missing": ["facts_missing"]}));
        assert_eq!(classification(&mut h, &w, "st-ok").0, json!({"kind": "match"}));
        assert_eq!(classification(&mut h, &w, "st-run").0,
            json!({"kind": "mismatch", "code": "running_differs"}));
    }

    #[test]
    fn a_denied_approval_or_an_allow_without_new_member_id_binds_nothing() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        let digest = format!("sha256:{}", "0".repeat(64));
        let anonymous = |id: &str, ordinal: u64, outcome: &str| {
            stage(id, ordinal, &format!("a-{id}"), "spawn", "submit", outcome,
                json!({"parent_member_id": "lead", "provider": "codex",
                    "requested_grants": [], "proposal_ref": format!("p-{id}")}))
        };
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            // The kernel allows the approval, native denies it: nothing spawned.
            spawned("sp-1", 2, "queued", "lead", "m1", all_grants()),
            stage("ap-1", 3, "a-ap-1", "spawn_approval", "submit", "deny",
                json!({"proposal_ref": "p-sp-1", "proposal_digest": digest,
                    "parent_member_id": "lead", "new_member_id": "m1"})),
            bound("b-m1", 4, "m1"),
            send("s-1", 5, "m1", "bob", "allow"),
            // Allowed and denied spawns without new_member_id.
            anonymous("sp-2", 6, "allow"),
            anonymous("sp-3", 7, "deny"),
            bound("b-m2", 8, "m2"),
            send("s-2", 9, "m2", "bob", "allow"),
            bound("b-alice", 10, "alice"),
            send("s-3", 11, "alice", "m9", "deny"),
        ]));
        assert_eq!(
            classification(&mut h, &w, "ap-1").0,
            json!({"kind": "mismatch", "code": "decision_differs"})
        );
        assert_eq!(classification(&mut h, &w, "s-1").0, lineage_unknown());
        // The spawn decisions themselves are unchanged by the missing ID.
        assert_eq!(classification(&mut h, &w, "sp-2").0, json!({"kind": "match"}));
        assert_eq!(
            classification(&mut h, &w, "sp-3").0,
            json!({"kind": "mismatch", "code": "decision_differs"})
        );
        // Never bound by timing: a live member is lineage_unknown, a dead one denied.
        assert_eq!(classification(&mut h, &w, "s-2").0, lineage_unknown());
        assert_eq!(classification(&mut h, &w, "s-3").0, json!({"kind": "match"}));
    }

    #[test]
    fn a_terminate_outcome_without_its_submit_makes_the_overlay_incomplete() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            bound("b-bob", 2, "bob"),
            spawned("sp-1", 3, "allow", "lead", "m1", all_grants()),
            bound("b-m1", 4, "m1"),
            // The submit was dropped before it reached the kernel.
            terminated("t-2", 5, "a-t-1", "outcome", "m1", "one"),
            send("s-1", 6, "m1", "bob", "allow"),
            send("s-2", 7, "bob", "lead", "allow"),
        ]));
        assert_eq!(classification(&mut h, &w, "s-1").0, lineage_unknown());
        // Configured endpoints are still paired.
        assert_eq!(classification(&mut h, &w, "s-2").0, json!({"kind": "match"}));
        // The marker is stored: the overlay stays incomplete after a restart.
        let mut h = h.restart().unwrap();
        recorded(&submit(&mut h, "observer", &w, vec![
            send("s-3", 8, "g0", "bob", "allow"),
        ]));
        assert_eq!(classification(&mut h, &w, "s-3").0, lineage_unknown());
    }

    #[test]
    fn a_terminate_the_kernel_did_not_allow_removes_nothing_and_stays_visible() {
        let mut h = harness();
        let w = lineage_window(&mut h);
        recorded(&submit(&mut h, "observer", &w, vec![
            bound("b-lead", 1, "lead"),
            bound("b-bob", 2, "bob"),
            spawned("sp-1", 3, "allow", "lead", "m1", all_grants()),
            bound("b-m1", 4, "m1"),
            // bob may not terminate: the kernel denies what native allowed.
            stage("t-1", 5, "a-t-1", "terminate", "submit", "allow",
                json!({"actor_member_id": "bob", "target_member_id": "m1", "scope": "one"})),
            stage("t-2", 6, "a-t-1", "terminate", "outcome", "allow",
                json!({"actor_member_id": "bob", "target_member_id": "m1", "scope": "one"})),
            archived("x-m1", 7, "m1"),
            send("s-1", 8, "m1", "bob", "deny"),
            send("s-2", 9, "bob", "lead", "allow"),
        ]));
        assert_eq!(
            classification(&mut h, &w, "t-1").0,
            json!({"kind": "mismatch", "code": "decision_differs"})
        );
        // m1 stays in the overlay, but its archived session denies it.
        let (c, k) = classification(&mut h, &w, "s-1");
        assert_eq!(c, json!({"kind": "match"}), "{k}");
        assert_eq!(k, json!({"outcome": "deny", "cause": "not_live"}));
        // No incomplete marker: the overlay is still complete.
        assert_eq!(classification(&mut h, &w, "s-2").0, json!({"kind": "match"}));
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
            h.call(&o, "paseo.shadow.window.open", &open_params("w1", 2, 1))
        });
        let o = who(&h, "operator");
        let list = h.call(&o, "paseo.shadow.windows", &json!({"swarm_id": SWARM}));
        let w = list.ok().unwrap()["windows"][0]["window_id"].as_str().unwrap().to_owned();
        let wc = w.clone();
        atomic(&mut h, points::SHADOW_RECORD, move |h| {
            submit(h, "observer", &wc, vec![occupancy("f-1", 1), send_submit("s-1", 2, "a-1")])
        });
        let wc = w.clone();
        atomic(&mut h, points::SHADOW_RECORD, move |h| {
            let obs = who(h, "observer");
            h.call(&obs, "paseo.shadow.gap", &json!({"window_id": wc, "gap_id": "g-1",
                "reason": "restart", "count": 1, "from": NOW - 5_000, "to": NOW - 1_000}))
        });
        atomic(&mut h, points::SHADOW_WINDOW, move |h| {
            let o = who(h, "operator");
            h.call(&o, "paseo.shadow.window.close",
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
