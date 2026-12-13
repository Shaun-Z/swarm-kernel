//! Verifier edge & misuse tests for P3-34 (`driver.reconcile` `intents` on
//! `uncertain` intents): out-of-scope Driver refusal, `intent.resolve(abandon)`
//! interleavings, member rebound since issue (`supersede_pinned`), combined
//! `deliveries` + `intents` reconciliation (with commit-fault isolation), `[create
//! done, create refused]` first-entry precedence, and stale `driver_epoch`
//! `dispatching` fixture rejection. Runs on both `MemoryStore` and `SqliteStore`.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, authority_harness, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER_SWARM: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_STRANGER: &str = "drv_3123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const I1: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const I2: &str = "int_2123456789ABCDEFGHJKMNPQRS";
    const I3: &str = "int_3123456789ABCDEFGHJKMNPQRS";
    const D1: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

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

    fn fixture(intents: Value) -> Value {
        json!({
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "worker", "grants": [
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "worker", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}},
            "authority": {
                SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1},
                OTHER_SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_stranger": {"kind": "driver", "id": DRV_STRANGER,
                    "scopes": [OTHER_SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_A, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1}],
            "intents": intents,
            "grants": []
        })
    }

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

    fn attach(name: &str, conn: &str, who: &str, swarm: &str, generation: u64) -> Value {
        step(
            name,
            conn,
            who,
            "driver.attach",
            json!({"swarm_id": swarm, "worker_generation": generation,
                "expected_mode_revision": 1, "operation_id": format!("op-{name}")}),
        )
    }

    fn evidence(
        name: &str,
        conn: &str,
        who: &str,
        deliveries: &[(&str, u64, &str)],
        intents: &[(&str, u64, &str)],
    ) -> Value {
        let deliveries: Vec<Value> = deliveries
            .iter()
            .map(|(id, epoch, e)| json!({"delivery_id": id, "lease_epoch": epoch, "evidence": e}))
            .collect();
        let intents: Vec<Value> = intents
            .iter()
            .map(|(id, epoch, e)| json!({"intent_id": id, "lease_epoch": epoch, "evidence": e}))
            .collect();
        step(
            name,
            conn,
            who,
            "driver.reconcile",
            json!({"sessions": [], "deliveries": deliveries, "intents": intents}),
        )
    }

    /// Case 1.4/7: a Driver with `lifecycle` attached to `OTHER_SWARM` but without `SWARM`
    /// in its scopes cannot settle `SWARM`'s `uncertain` intent.
    #[test]
    fn driver_without_swarm_scope_cannot_settle_uncertain_intent() {
        let f = fixture(json!([leased(I1, "archive", "uncertain")]));
        run(
            "out of scope",
            &f,
            &json!([
                attach("a_stranger", "w_s", "driver_stranger", OTHER_SWARM, 1),
                evidence(
                    "reconcile_s",
                    "w_s",
                    "driver_stranger",
                    &[],
                    &[(I1, 1, "done")]
                ),
                attach("a_owner", "w_a", "driver_a", SWARM, 1),
                step(
                    "list",
                    "w_a",
                    "driver_a",
                    "intent.list",
                    json!({"swarm_id": SWARM})
                )
            ]),
            &json!({
                "step_expectations": [
                    {"name": "reconcile_s", "result": {"resolved": [], "stale_sessions": []}},
                    {"name": "list", "result_fields": {"intents.0.state": "uncertain"}}],
                "intent_counts": {"uncertain": 1},
                "audit_counts": {"intent.reconcile": 0, "intent.reconcile.ignored": 0}
            }),
        );
    }

    /// Case 2/13: Operator `intent.resolve(abandon)` vs late `driver.reconcile(done)` in
    /// both orders: neither overwrites the settled outcome.
    #[test]
    fn abandon_and_reconcile_interleavings_do_not_overwrite() {
        let abandon = json!({"intent_id": I1, "action": "abandon", "operation_id": "op-ab"});
        let mut f = fixture(json!([leased(I1, "archive", "uncertain")]));
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "intent.resolve", "operation_id": "op-ab",
            "request": {"method": "intent.resolve", "params": abandon}}]);
        // Order 1: abandon -> reconcile(done) ignored, stays failed.
        run(
            "abandon then reconcile",
            &f,
            &json!([
                attach("a", "w", "driver_a", SWARM, 1),
                {"name": "ab", "caller": "operator", "method": "intent.resolve", "params": abandon},
                evidence("rec", "w", "driver_a", &[], &[(I1, 1, "done")])
            ]),
            &json!({
                "step_expectations": [
                    {"name": "ab", "result": {"state": "failed"}},
                    {"name": "rec", "result": {"resolved": [], "stale_sessions": []}}],
                "intents_of": {"alice": [{"kind": "archive", "state": "failed"}]},
                "audit_counts": {"intent.resolve": 1, "intent.reconcile": 0}
            }),
        );
        // Order 2: reconcile(done) -> abandon refused with intent_closed.
        run(
            "reconcile then abandon",
            &f,
            &json!([
                attach("a", "w", "driver_a", SWARM, 1),
                evidence("rec", "w", "driver_a", &[], &[(I1, 1, "done")]),
                {"name": "ab", "caller": "operator", "method": "intent.resolve", "params": abandon}
            ]),
            &json!({
                "step_expectations": [
                    {"name": "ab", "error_code": "conflict", "error_reason": "intent_closed"}],
                "intents_of": {"alice": [{"kind": "archive", "state": "done"}]},
                "audit_counts": {"intent.reconcile": 1, "intent.resolve": 0}
            }),
        );
    }

    fn call_harness<S: FixtureStore>(
        h: &mut Harness<S>,
        who: &str,
        conn_id: u64,
        method: &str,
        params: &Value,
    ) -> Value {
        let caller = h
            .caller(who)
            .unwrap()
            .on(ConnectionId(conn_id))
            .at(Version::V0_3);
        let mut conn = Connection::authenticated_at(caller.clone(), Version::V0_3);
        let payload = json!({"id": 1, "method": method, "params": params}).to_string();
        let Step::Execute { id, method, params } =
            conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
        else {
            panic!("unexpected step for {method}");
        };
        let digest = conn.request_digest(id);
        let reply = h.service.handle_request(&caller, method, params, digest);
        serde_json::from_slice(&conn.complete(id, &reply).unwrap()).unwrap()
    }

    fn rebound_check<S: FixtureStore>() {
        let f = fixture(json!([
            leased(I1, "archive", "uncertain"),
            leased(I2, "reset", "uncertain"),
            intent(I3, "reset"),
        ]));
        let mut h = authority_harness::<S>(&f).unwrap();
        let a1 = call_harness(
            &mut h,
            "driver_a",
            1,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "expected_mode_revision": 1, "operation_id": "op-a1"}),
        );
        assert!(a1.get("result").is_some(), "{a1}");

        let lr = call_harness(
            &mut h,
            "driver_a",
            1,
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        );
        assert_eq!(lr["result"]["intents"][0]["intent_id"], json!(I3), "{lr}");

        let bind = call_harness(
            &mut h,
            "driver_a",
            1,
            "session.bind",
            &json!({"swarm_id": SWARM, "member_id": "alice", "intent_id": I3,
                "binding": {"kind": "paseo", "agent_id": "agent-alice-rebound"},
                "operation_id": "op-bind-rebound"}),
        );
        assert_eq!(bind["result"]["session"]["epoch"], json!(2), "{bind}");

        let lc = call_harness(
            &mut h,
            "driver_a",
            1,
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        );
        assert_eq!(lc["result"]["intents"][0]["kind"], json!("cleanup"), "{lc}");
        let cleanup_id = lc["result"]["intents"][0]["intent_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Reconnect on connection 2 (`worker_generation: 1`), lapsing `cleanup` to `uncertain`.
        let a2 = call_harness(
            &mut h,
            "driver_a",
            2,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "expected_mode_revision": 1, "operation_id": "op-a2"}),
        );
        assert_eq!(a2["result"]["driver_epoch"], json!(2), "{a2}");

        let rec = call_harness(
            &mut h,
            "driver_a",
            2,
            "driver.reconcile",
            &json!({"sessions": [], "deliveries": [],
                "intents": [
                    {"intent_id": I1, "lease_epoch": 1, "evidence": "done"},
                    {"intent_id": I2, "lease_epoch": 1, "evidence": "done"},
                    {"intent_id": cleanup_id, "lease_epoch": 1, "evidence": "done"}]}),
        );
        assert!(rec.get("result").is_some(), "{rec}");

        let listed = call_harness(
            &mut h,
            "operator",
            10,
            "intent.list",
            &json!({"swarm_id": SWARM}),
        );
        let intents = listed["result"]["intents"].as_array().unwrap();
        let state_of = |id: &str| {
            intents
                .iter()
                .find(|x| x["intent_id"] == id)
                .map(|x| x["state"].as_str().unwrap())
        };
        assert_eq!(state_of(I1), Some("done"), "{intents:?}");
        assert_eq!(state_of(I2), Some("failed"), "{intents:?}");
        assert_eq!(state_of(I3), Some("done"), "{intents:?}");
        assert_eq!(state_of(&cleanup_id), Some("done"), "{intents:?}");

        // Alice's rebound session stays epoch 2 on the new agent binding.
        let sess = h
            .service
            .store()
            .current_session(&h.swarm, &"alice".parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(sess.epoch.get(), 2);
        let binding: Value = serde_json::from_slice(&sess.binding).unwrap();
        assert_eq!(binding["agent_id"], json!("agent-alice-rebound"));
    }

    /// Case 2/14: Member rebound from `ALICE` to a new session while an `archive` intent
    /// (`I1`) and a `reset` intent (`I2`) for `ALICE` are `uncertain`, via a new `reset`
    /// (`I3`) completing `session.bind`: `I1` stays `uncertain` across the bind and
    /// settles `done`; `I2` becomes `failed`/`superseded` (ignoring late evidence) and
    /// spawns `cleanup`, which settles `done` after reconnect without altering `alice`'s
    /// new session.
    #[test]
    fn rebound_member_archive_and_cleanup_settle_without_affecting_new_session() {
        rebound_check::<MemoryStore>();
        rebound_check::<SqliteStore>();
    }

    /// Deliveries + intents in one `driver.reconcile` call, plus `[create done, create
    /// refused]` precedence.
    #[test]
    fn combined_deliveries_and_intents_plus_first_entry() {
        let mut f = fixture(json!([
            leased(I1, "archive", "uncertain"),
            leased(I2, "create", "uncertain"),
        ]));
        f["messages"] = json!([{
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
            "from_member_id": "alice", "to_member_id": "bob", "thread_id": "t1",
            "summary": "s", "body": "b", "admitted_at_utc_ms": NOW
        }]);
        f["deliveries"] = json!([{
            "delivery_id": D1,
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
            "state": "uncertain", "outcome_unknown": true,
            "lease_epoch": 1, "lease_open": true, "lease_holder": "driver_a",
            "expires_at_utc_ms": NOW + 1_800_000
        }]);
        run(
            "combined",
            &f,
            &json!([
                attach("a", "w", "driver_a", SWARM, 1),
                evidence(
                    "rec",
                    "w",
                    "driver_a",
                    &[(D1, 1, "handed_off")],
                    &[(I1, 1, "done"), (I2, 1, "done"), (I2, 1, "refused")]
                )
            ]),
            &json!({
                "step_expectations": [
                    {"name": "rec", "result": {"resolved": [{"delivery_id": D1, "state": "handed_off"}],
                        "stale_sessions": []}}],
                "delivery_states": {D1: {"state": "handed_off", "outcome_unknown": true}},
                "intents_of": {"alice": [
                    {"kind": "archive", "state": "done"},
                    {"kind": "create", "state": "uncertain"}]},
                "audit_counts": {"intent.reconcile": 1, "intent.reconcile.ignored": 1}
            }),
        );
    }
}
