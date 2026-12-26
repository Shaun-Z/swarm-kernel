//! H1-2 (#193, Lead #201): a member's kind changes only through a gated plan, never
//! through a token-only `member.reset` (SPEC §15.8). Plan `create` and `reset`
//! entries take an optional `binding_kind`: absent on a reset it is the expected
//! session's kind, absent on a create it is 0.3 input (`kind_from_0_3_input`). All
//! through the wire on both store backends, without Paseo.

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
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";

    fn run(name: &str, input: Value, expected: Value) {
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
            assert_eq!(verdict, Verdict::Passed, "{name} on {store}");
        }
    }

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A `kernel` Swarm. `alice` is bound by `driver_a` with kind `acme.chat`, though
    /// her approved launch is the older `paseo` one; `bob` is bound by `driver_b` and
    /// `lead` by `driver_a` (`paseo`); `carol` and `dave` have no session. The commit
    /// `params` are granted.
    fn fixture(grants: &[&Value]) -> Value {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let grants: Vec<Value> = grants
            .iter()
            .map(|p| {
                json!({"operator": "operator", "kind": "operation", "method": "policy.commit",
                    "swarm_id": SWARM, "operation_id": p["operation_id"].clone(),
                    "request": {"method": "policy.commit", "params": p}})
            })
            .collect();
        json!({
            "policy": policy(),
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A),
                "driver_b": driver(DRV_B)},
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1,
                    "binding": {"kind": "acme.chat", "handle": "h-alice"}},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1}],
            "launches": [{"member_id": "alice", "launch_digest": d("bb"),
                "prompt_digest": d("cc"), "binding_kind": "paseo"}],
            "grants": grants
        })
    }

    fn policy() -> Value {
        let member = |id: &str| json!({"member_id": id, "role_id": "worker", "pool": "codex"});
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "worker", "grants": [
                {"capability": "team.message", "scope": "*"}]}],
            "members": [member("lead"), member("alice"), member("bob"), member("carol"),
                member("dave")],
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
    }

    /// `policy.commit` of the unchanged policy with `plan`.
    fn commit(op: &str, plan: Value) -> Value {
        json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"), "policy": policy(),
            "operation_id": op, "plan": plan})
    }

    /// A plan entry; `kind` is its `binding_kind`, if any.
    fn entry(action: &str, member: &str, kind: Option<&str>) -> Value {
        let mut e = json!({"action": action, "member_id": member,
            "replay_key": format!("rk-plan-{member}")});
        if action != "archive" {
            e["launch_digest"] = json!(d("bb"));
            e["prompt_digest"] = json!(d("cc"));
        }
        if action != "create" {
            e["expected_session"] = json!({"session_id": ALICE, "epoch": 1});
        }
        if let Some(k) = kind {
            e["binding_kind"] = json!(k);
        }
        e
    }

    fn step(name: &str, conn: &str, who: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "connection": conn, "caller": who, "method": method, "params": params})
    }

    fn operator(name: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "caller": "operator", "method": method, "params": params})
    }

    fn attach(name: &str, conn: &str, who: &str, generation: u64, kinds: &[&str]) -> Value {
        let params = json!({"swarm_id": SWARM, "worker_generation": generation,
            "binding_kinds": kinds, "operation_id": format!("op-{name}")});
        step(name, conn, who, "driver.attach", params)
    }

    fn lease(name: &str, conn: &str, who: &str) -> Value {
        step(
            name,
            conn,
            who,
            "driver.intents",
            json!({"swarm_id": SWARM}),
        )
    }

    /// A token-only `member.reset` of alice; `expected` is her session, or the session
    /// an earlier step's result names.
    fn token_reset(name: &str, expected: Result<&str, &str>) -> Value {
        let mut p = json!({"swarm_id": SWARM, "member_id": "alice", "replay_key": format!("rk-{name}"),
            "operation_id": format!("op-{name}")});
        match expected {
            Ok(s) => p["expected_session"] = json!({"session_id": s, "epoch": 1}),
            Err(step) => p["use_results"] = json!({"expected_session": format!("{step}.session")}),
        }
        operator(name, "member.reset", p)
    }

    fn nothing(name: &str) -> Value {
        json!({"name": name, "result": {"intents": []}})
    }

    fn pin(driver: &str, kind: &str) -> Value {
        json!({"driver_id": driver, "kind": kind})
    }

    /// SPEC §15.8: alice's approved launch is `paseo` and her session `acme.chat`, so a
    /// token-only reset would move her to another kind and gets `kind_change_gated`.
    /// The same change through a gated plan reset naming `paseo` is issued with that
    /// kind, and the routing's "otherwise" branch gives it to the driver that declared
    /// `paseo` (driver_b), never to the owner, which declared only `acme.chat`. The bind
    /// archives the old session through its owner and records the new launch kind, after
    /// which a token-only reset is issued again.
    #[test]
    fn a_kind_change_is_gated_and_a_plan_reset_naming_the_kind_goes_to_its_driver() {
        let plan = commit("op-plan", json!([entry("reset", "alice", Some("paseo"))]));
        let mut bind = step(
            "bind",
            "x",
            "driver_b",
            "session.bind",
            json!({"swarm_id": SWARM, "member_id": "alice",
                "binding": {"kind": "paseo", "handle": "h-2"}, "operation_id": "b-bind"}),
        );
        bind["params"]["use_results"] = json!({"intent_id": "lease_b.intents.0.intent_id"});
        run(
            "gated kind change",
            json!({"fixture": fixture(&[&plan]), "steps": [
                attach("a", "w", "driver_a", 1, &["acme.chat"]),
                attach("b", "x", "driver_b", 1, &["paseo"]),
                token_reset("token", Ok(ALICE)),
                operator("plan", "policy.commit", plan.clone()),
                lease("lease_a", "w", "driver_a"),
                lease("lease_b", "x", "driver_b"),
                bind,
                lease("archive_a", "w", "driver_a"),
                token_reset("token_after", Err("bind"))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "token", "error_code": "conflict", "error_reason": "kind_change_gated"},
                    {"name": "plan", "result_fields": {"revision": 2}},
                    nothing("lease_a"),
                    {"name": "lease_b", "result_fields": {"intents.0.kind": "reset",
                        "intents.0.member_id": "alice"}},
                    {"name": "bind", "result_fields": {"session.epoch": 2}},
                    {"name": "archive_a", "result_fields": {"intents.0.kind": "archive"}},
                    {"name": "token_after", "result_has": ["intent_id"]}
                ],
                "intents_of": {"alice": [
                    {"kind": "reset", "state": "done", "origin": "apply", "binding_kind": "paseo",
                        "pin": pin(DRV_B, "paseo")},
                    {"kind": "archive", "state": "dispatching", "origin": "superseded",
                        "binding_kind": "acme.chat", "pin": pin(DRV_A, "acme.chat")},
                    {"kind": "reset", "state": "pending", "origin": "reset", "binding_kind": "paseo",
                        "pin": null}]},
                "approved_launch": {"alice": {"generation": 0, "launch_digest": d("bb"),
                    "prompt_digest": d("cc"), "binding_kind": "paseo"}},
                "audit_counts": {"member.reset": 1}
            }),
        );
    }

    /// A plan reset that keeps the kind of the expected session goes only to its owner, and
    /// a create only to a driver that declared its kind (SPEC §15.8).
    #[test]
    fn each_plan_entry_goes_to_a_driver_of_its_kind() {
        let plan = commit(
            "op-plan",
            json!([
                entry("reset", "alice", Some("acme.chat")),
                entry("create", "carol", Some("paseo")),
                entry("create", "dave", Some("acme.chat"))
            ]),
        );
        run(
            "plan kinds",
            json!({"fixture": fixture(&[&plan]), "steps": [
                attach("a", "w", "driver_a", 1, &["acme.chat"]),
                attach("b", "x", "driver_b", 1, &["paseo"]),
                operator("plan", "policy.commit", plan.clone()),
                lease("lease_b", "x", "driver_b"),
                lease("lease_a", "w", "driver_a"),
                lease("lease_b_again", "x", "driver_b")
            ]}),
            json!({
                "step_expectations": [
                    {"name": "plan", "result_fields": {"revision": 2}},
                    {"name": "lease_b", "result_fields": {"intents.0.member_id": "carol"}},
                    nothing("lease_b_again")
                ],
                "intents_of": {
                    "alice": [{"kind": "reset", "state": "dispatching", "binding_kind": "acme.chat",
                        "pin": pin(DRV_A, "acme.chat")}],
                    "carol": [{"kind": "create", "state": "dispatching", "binding_kind": "paseo",
                        "pin": pin(DRV_B, "paseo")}],
                    "dave": [{"kind": "create", "state": "dispatching", "binding_kind": "acme.chat",
                        "pin": pin(DRV_A, "acme.chat")}]},
                "intent_counts": {"dispatching": 3}
            }),
        );
    }

    /// A plan entry's `binding_kind` names the kind of a new session: a `create` or `reset`
    /// without one, an `archive` with one, the pull-only `none` and a kind outside the pattern are
    /// `invalid_params`, and nothing is issued.
    #[test]
    fn plan_entry_kinds_that_name_no_new_session_are_invalid() {
        let cases = [
            ("create", entry("create", "carol", None)),
            ("reset", entry("reset", "alice", None)),
            ("archive", entry("archive", "alice", Some("acme.chat"))),
            ("none", entry("reset", "alice", Some("none"))),
            ("pattern", entry("create", "carol", Some("Acme.Chat"))),
        ];
        let mut steps = Vec::new();
        let mut expectations = Vec::new();
        let mut granted = Vec::new();
        for (name, e) in cases {
            let params = commit(&format!("op-{name}"), json!([e]));
            steps.push(operator(name, "policy.commit", params.clone()));
            expectations.push(json!({"name": name, "error_code": "invalid_params"}));
            granted.push(params);
        }
        let grants: Vec<&Value> = granted.iter().collect();
        run(
            "invalid plan kinds",
            json!({"fixture": fixture(&grants), "steps": steps}),
            json!({
                "step_expectations": expectations,
                "intents_of": {"alice": [], "carol": []},
                "authority": {SWARM: {"lineage_revision": 0}}
            }),
        );
    }
}
