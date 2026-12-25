//! Policy format 2 (SPEC §15.6, §15.7; task H1-1) through the step runner, on both
//! store backends, without Paseo: pools, an optional display-only Orchestrator,
//! `swarm.terminate`, `contact_members` and extension capabilities, as
//! `policy.commit`, `capability.check`, `message.send`, `member.terminate`,
//! `member.spawn` and `driver.lease` see them. Until the 0.4 wire (H1-7) these run on
//! the 0.3 wire, which accepts `format: 2` on `kernel` Swarms.

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with, vectors_dir};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const DESK: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const BOSS: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_5123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn run_vector(id: &str, area: &str, input: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: id.into(),
            applies_to: "kernel".into(),
            area: area.into(),
            input,
            expected,
        };
        for (store, verdict) in [
            ("memory", run_with::<MemoryStore>(&v)),
            ("sqlite", run_with::<SqliteStore>(&v)),
        ] {
            assert_eq!(verdict, Verdict::Passed, "{id} on {store}");
        }
    }

    fn run(input: Value, expected: Value) {
        run_vector("inline", "member", input, expected);
    }

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A format-2 policy: `lead` is a display-only Orchestrator with default grants,
    /// `desk` the one contact member (no pool), `alice` may spawn and holds
    /// `acme:read` for `x`, `boss` holds `swarm.terminate`, `bob` has default grants.
    fn policy() -> Value {
        json!({
            "format": 2,
            "orchestrator_member_id": "lead",
            "contact_members": ["desk"],
            "roles": [
                {"role_id": "plain"},
                {"role_id": "spawner", "grants": [
                    {"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"},
                    {"capability": "acme:read", "scope": ["x"]}]},
                {"role_id": "boss", "grants": [
                    {"capability": "swarm.terminate"},
                    {"capability": "team.message", "scope": "*"}]}
            ],
            "members": [
                {"member_id": "lead", "role_id": "plain", "pool": "fast"},
                {"member_id": "desk", "role_id": "plain"},
                {"member_id": "alice", "role_id": "spawner", "pool": "fast"},
                {"member_id": "boss", "role_id": "boss"},
                {"member_id": "bob", "role_id": "plain", "pool": "slow"}
            ],
            "concurrency": {"pools": {"fast": 4}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                "max_depth": 2, "allowed_pools": ["fast"]}
        })
    }

    /// A `kernel` Swarm with [`policy`], every member bound by `driver_a`, and `kid`
    /// generated under `alice` with `team.message` to `bob` only.
    fn fixture() -> Value {
        json!({
            "policy": policy(),
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "lineage": [{"member_id": "kid", "parent_member_id": "alice", "provider": "fast",
                "grants": [{"capability": "team.message", "scope": ["bob"]}],
                "state": "active", "admitted_at_ms": NOW}],
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": DESK, "member_id": "desk", "driver_id": DRV, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": BOSS, "member_id": "boss", "driver_id": DRV, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1}
            ]
        })
    }

    fn attach() -> Value {
        json!({"name": "attach", "connection": "w", "caller": "driver_a", "method": "driver.attach",
            "params": {"swarm_id": SWARM, "worker_generation": 1, "expected_mode_revision": 1,
                "operation_id": "op-attach"}})
    }

    fn check(name: &str, actor: &str, capability: &str, scope: Option<&str>) -> Value {
        let mut params = json!({"swarm_id": SWARM, "actor": {"session_id": actor, "epoch": 1},
            "capability": capability, "purpose": "acme.audit"});
        if let Some(s) = scope {
            params["scope"] = json!(s);
        }
        json!({"name": name, "connection": "w", "caller": "driver_a",
            "method": "capability.check", "params": params})
    }

    fn allowed(name: &str, yes: bool) -> Value {
        json!({"name": name, "result_fields": {"allowed": yes}})
    }

    fn send(name: &str, from: &str, to: &str) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "message.send",
            "params": {"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1}, "to": to,
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": name}})
    }

    fn terminate(name: &str, actor: &str, target: &str) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "member.terminate",
            "params": {"swarm_id": SWARM, "scope": "one", "actor": {"session_id": actor, "epoch": 1},
                "target_member_id": target, "operation_id": format!("op-{name}")}})
    }

    fn spawn(name: &str, member: &str, grants: Value) -> Value {
        json!({"name": name, "connection": "w", "caller": "driver_a", "method": "member.spawn",
            "params": {"swarm_id": SWARM, "parent": {"session_id": ALICE, "epoch": 1},
                "member_id": member, "provider": "fast", "grants": grants,
                "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": format!("rk-{name}"), "operation_id": format!("op-{name}")}})
    }

    fn forbidden(name: &str, reason: &str) -> Value {
        json!({"name": name, "error_code": "forbidden", "error_reason": reason})
    }

    /// SPEC §15.6: omitted grants imply the core capabilities but not `swarm.spawn`,
    /// `swarm.terminate` or any extension capability; extension capabilities match
    /// scopes exactly; format 1's names are not part of format 2; `purpose` is opaque.
    #[test]
    fn capability_check_follows_the_format_2_presence_rule() {
        let steps = json!([
            attach(),
            check("bob_shell", BOB, "shell", None),
            check("bob_files", BOB, "files.read", Some("/any")),
            check("bob_spawn", BOB, "swarm.spawn", None),
            check("bob_terminate", BOB, "swarm.terminate", None),
            check("bob_ext", BOB, "acme:read", None),
            check("alice_ext", ALICE, "acme:read", None),
            check("alice_ext_x", ALICE, "acme:read", Some("x")),
            check("alice_ext_y", ALICE, "acme:read", Some("y")),
            check("alice_other_ext", ALICE, "acme:write", None),
            check("boss_terminate", BOSS, "swarm.terminate", None),
            check("boss_shell", BOSS, "shell", None),
            // kid's chain: kid (bob only) and alice (any); kid holds no acme:read.
            check("kid_bob", KID, "team.message", Some("bob")),
            check("kid_ext", KID, "acme:read", Some("x")),
            check("paseo_read", BOB, "paseo.read", None),
            check("swarm_propose", BOB, "swarm.propose", None),
            {"name": "bad_purpose", "connection": "w", "caller": "driver_a",
                "method": "capability.check", "params": {"swarm_id": SWARM,
                    "actor": {"session_id": BOB, "epoch": 1}, "capability": "shell",
                    "purpose": "Not Opaque"}}
        ]);
        run(
            json!({"fixture": fixture(), "steps": steps}),
            json!({
                "step_expectations": [
                    allowed("bob_shell", true),
                    allowed("bob_files", true),
                    allowed("bob_spawn", false),
                    allowed("bob_terminate", false),
                    allowed("bob_ext", false),
                    allowed("alice_ext", true),
                    allowed("alice_ext_x", true),
                    allowed("alice_ext_y", false),
                    allowed("alice_other_ext", false),
                    allowed("boss_terminate", true),
                    allowed("boss_shell", false),
                    allowed("kid_bob", true),
                    allowed("kid_ext", false),
                    {"name": "paseo_read", "error_code": "invalid_params"},
                    {"name": "swarm_propose", "error_code": "invalid_params"},
                    {"name": "bad_purpose", "error_code": "invalid_params"}
                ],
                "audit_counts": {"capability.checked": 13},
                "audit_details": {"capability.checked": {
                    "count": 13,
                    "includes": ["purpose acme.audit"]
                }}
            }),
        );
    }

    /// SPEC §14.11 "Order and audit" (BUG_REPORT #84): a name outside the policy's
    /// format is a shape error. It is refused before the budget, spends no token, and
    /// is still `invalid_params` when the budget is exhausted. A refused check reads
    /// no lineage row: the membership is loaded only after a token is taken
    /// (verifier-critical #104 item 7).
    #[test]
    fn capability_names_outside_the_format_spend_no_budget() {
        let mut f = fixture();
        f["config"] = json!({"capability_check_burst": 1, "capability_check_per_minute": 1});
        let steps = json!([
            attach(),
            check("paseo_read", BOB, "paseo.read", None),
            check("swarm_propose", BOB, "swarm.propose", None),
            check("first_valid", BOB, "shell", None),
            check("over_budget", BOB, "shell", None),
            check("paseo_read_over_budget", BOB, "paseo.read", None)
        ]);
        run(
            json!({"fixture": f, "steps": steps}),
            json!({
                "step_expectations": [
                    {"name": "paseo_read", "error_code": "invalid_params", "rows_read_at_most": 0},
                    {"name": "swarm_propose", "error_code": "invalid_params", "rows_read_at_most": 0},
                    allowed("first_valid", true),
                    {"name": "over_budget", "error_code": "busy", "rows_read_at_most": 0},
                    {"name": "paseo_read_over_budget", "error_code": "invalid_params",
                     "rows_read_at_most": 0}
                ],
                "audit_counts": {"capability.checked": 1}
            }),
        );
    }

    /// SPEC §15.6: the topology exception reaches the direct parent and the contact
    /// members, never the Orchestrator, and needs an explicit `team.message` grant.
    #[test]
    fn contact_members_replace_the_orchestrator_in_the_topology_exception() {
        let steps = json!([
            attach(),
            send("kid_desk", KID, "desk"),
            send("kid_parent", KID, "alice"),
            send("kid_lead", KID, "lead"),
            send("kid_bob", KID, "bob"),
            send("bob_lead", BOB, "lead"),
            send("boss_desk", BOSS, "desk")
        ]);
        run(
            json!({"fixture": fixture(), "steps": steps}),
            json!({
                "step_expectations": [
                    {"name": "kid_desk", "result_has": ["message_id"]},
                    {"name": "kid_parent", "result_has": ["message_id"]},
                    {"name": "kid_lead", "error_code": "forbidden"},
                    {"name": "kid_bob", "result_has": ["message_id"]},
                    {"name": "bob_lead", "result_has": ["message_id"]},
                    {"name": "boss_desk", "result_has": ["message_id"]}
                ]
            }),
        );
        // Without the contact entry, desk is out of kid's reach.
        let mut f = fixture();
        f["policy"]["contact_members"] = json!([]);
        run(
            json!({"fixture": f, "steps": [attach(), send("kid_desk", KID, "desk")]}),
            json!({"step_expectations": [{"name": "kid_desk", "error_code": "forbidden"}]}),
        );
    }

    /// SPEC §15.6: the Orchestrator has no powers; `swarm.terminate` along the chain
    /// terminates generated members only; the ancestor rule stays.
    #[test]
    fn terminate_needs_swarm_terminate_or_the_ancestor_rule() {
        let steps = json!([
            attach(),
            terminate("lead_kid", LEAD, "kid"),
            terminate("bob_kid", BOB, "kid"),
            terminate("boss_bob", BOSS, "bob"),
            terminate("boss_kid", BOSS, "kid")
        ]);
        run(
            json!({"fixture": fixture(), "steps": steps}),
            json!({
                "step_expectations": [
                    forbidden("lead_kid", "not_granted"),
                    forbidden("bob_kid", "not_granted"),
                    forbidden("boss_bob", "configured_target"),
                    {"name": "boss_kid", "result_has": ["terminated"]}
                ]
            }),
        );
        let ancestor = json!([attach(), terminate("alice_kid", ALICE, "kid")]);
        run(
            json!({"fixture": fixture(), "steps": ancestor}),
            json!({"step_expectations": [{"name": "alice_kid", "result_has": ["terminated"]}]}),
        );
    }

    /// SPEC §15.6: delegation only narrows, for extension capabilities too; the
    /// requested grants use format 2's names.
    #[test]
    fn spawn_delegates_extension_capabilities_only_within_the_chain() {
        let steps = json!([
            attach(),
            spawn(
                "ext_x",
                "k1",
                json!([{"capability": "acme:read", "scope": ["x"]}])
            ),
            spawn("ext_any", "k2", json!([{"capability": "acme:read"}])),
            spawn("ext_other", "k3", json!([{"capability": "acme:write"}])),
            spawn(
                "terminate",
                "k4",
                json!([{"capability": "swarm.terminate"}])
            ),
            spawn("paseo_read", "k5", json!([{"capability": "paseo.read"}])),
            spawn("shell", "k6", json!([{"capability": "shell"}]))
        ]);
        run(
            json!({"fixture": fixture(), "steps": steps}),
            json!({
                "step_expectations": [
                    {"name": "ext_x", "result_fields": {"outcome": "admitted"}},
                    forbidden("ext_any", "delegation_exceeds"),
                    forbidden("ext_other", "delegation_exceeds"),
                    forbidden("terminate", "delegation_exceeds"),
                    {"name": "paseo_read", "error_code": "invalid_params"},
                    forbidden("shell", "delegation_exceeds")
                ]
            }),
        );
    }

    /// SPEC §15.10: on a `native` Swarm format 2 needs the `ext.paseo` echo of a 0.4
    /// session, which the 0.3 wire cannot give; format 1 is unchanged.
    #[test]
    fn format_2_on_a_native_swarm_needs_the_echo() {
        let mut f = fixture();
        f["authority"] =
            json!({SWARM: {"authority": "native", "native_mode": "off", "mode_revision": 0}});
        f.as_object_mut().unwrap().remove("lineage");
        f.as_object_mut().unwrap().remove("policy");
        f["policy_revision"] = json!(0);
        let commit = |name: &str, policy: Value| {
            json!({"name": name, "caller": "operator", "method": "policy.commit",
                "params": {"swarm_id": SWARM, "expected_revision": 0, "policy": policy,
                    "digest": format!("sha256:{}", "0".repeat(64)),
                    "operation_id": format!("op-{name}")}})
        };
        let mut v1 = policy();
        v1["format"] = json!(1);
        v1.as_object_mut().unwrap().remove("contact_members");
        v1["concurrency"] = json!({"per_provider": {"fast": 4}, "expiry_minutes": 30});
        for m in v1["members"].as_array_mut().unwrap() {
            let pool = m.as_object_mut().unwrap().remove("pool");
            m["provider"] = pool.unwrap_or(json!("fast"));
        }
        v1["roles"][1]["grants"] = json!([{"capability": "swarm.spawn"}]);
        v1["roles"][2]["grants"] = json!([]);
        v1["spawn_policy"] = json!({"auto_approve": true, "max_generated_members": 6,
            "max_depth": 2, "allowed_providers": ["fast"]});
        // Without the echo no policy of a `native` Swarm can be reached (SPEC §15.12).
        let mut plain = f.clone();
        plain["principals"]["operator"]["capabilities"] = json!([]);
        for (f, format, expected) in [
            (&f, policy(), json!({"result_fields": {"revision": 1}})),
            (&f, v1.clone(), json!({"result_fields": {"revision": 1}})),
            (
                &plain,
                policy(),
                json!({"error_code": "conflict", "error_reason": "not_kernel_authority"}),
            ),
            (
                &plain,
                v1,
                json!({"error_code": "conflict", "error_reason": "not_kernel_authority"}),
            ),
        ] {
            let mut expected = expected;
            expected["name"] = json!("commit");
            run(
                json!({"fixture": f, "steps": [commit("commit", format)]}),
                json!({"step_expectations": [expected]}),
            );
        }
    }

    /// A format-1 policy in format 2: `provider` → `pool`, `per_provider` → `pools`,
    /// `allowed_providers` → `allowed_pools`, `paseo.read` / `swarm.propose` →
    /// `paseo:read` / `paseo:swarm.propose`. Members whose provider has no cap lose
    /// their pool when `drop_uncapped`: a member without a pool is uncapped.
    fn to_format_2(policy: &mut Value, drop_uncapped: bool) {
        if policy["format"] != json!(1) {
            return;
        }
        policy["format"] = json!(2);
        let caps = policy["concurrency"]
            .as_object_mut()
            .unwrap()
            .remove("per_provider")
            .unwrap();
        for m in policy["members"].as_array_mut().unwrap() {
            let provider = m.as_object_mut().unwrap().remove("provider").unwrap();
            let capped = caps.get(provider.as_str().unwrap()).is_some();
            if capped || !drop_uncapped {
                m["pool"] = provider;
            }
        }
        policy["concurrency"]["pools"] = caps;
        for role in policy["roles"].as_array_mut().unwrap() {
            let grants = role.get_mut("grants").and_then(Value::as_array_mut);
            for grant in grants.into_iter().flatten() {
                match grant["capability"].as_str() {
                    Some("paseo.read") => grant["capability"] = json!("paseo:read"),
                    Some("swarm.propose") => grant["capability"] = json!("paseo:swarm.propose"),
                    _ => {}
                }
            }
        }
        if let Some(spawn) = policy.get_mut("spawn_policy") {
            let allowed = spawn
                .as_object_mut()
                .unwrap()
                .remove("allowed_providers")
                .unwrap();
            spawn["allowed_pools"] = allowed;
        }
    }

    fn convert_policies(value: &mut Value, drop_uncapped: bool) {
        match value {
            Value::Object(map) => {
                for (key, v) in map.iter_mut() {
                    if key == "policy" && v.is_object() {
                        to_format_2(v, drop_uncapped);
                    } else {
                        convert_policies(v, drop_uncapped);
                    }
                }
            }
            Value::Array(items) => items
                .iter_mut()
                .for_each(|v| convert_policies(v, drop_uncapped)),
            _ => {}
        }
    }

    /// SPEC §15.6: pools follow the §7.1 lease concurrency rule exactly as providers
    /// did, and a member without a pool is uncapped. Every lease-concurrency vector of
    /// the 0.3 suite passes with its policy converted to format 2, with and without
    /// the pools of uncapped members. None of these vectors depends on an
    /// Orchestrator power (their fixtures send only between configured members).
    #[test]
    fn lease_concurrency_vectors_pass_with_pools() {
        let ids = [
            "lease-provider-cap-and-occupancy",
            "lease-provider-cap-run-and-hold",
            "lease-concurrency-cap-and-occupancy",
            "lease-cap-blocked-recipient-skipped",
            "lease-cross-recipient-oldest-admission",
            "lease-handed-off-sets-occupancy-running",
            "lease-round-robin-across-senders",
        ];
        for file in ids {
            let path = vectors_dir().join("driver").join(format!("{file}.json"));
            let text = std::fs::read_to_string(Path::new(&path)).unwrap();
            let vector: Value = serde_json::from_str(&text).unwrap();
            for drop_uncapped in [false, true] {
                let mut input = vector["input"].clone();
                convert_policies(&mut input, drop_uncapped);
                assert!(!input.to_string().contains("per_provider"), "{file}");
                run_vector(
                    vector["id"].as_str().unwrap(),
                    "driver",
                    input,
                    vector["expected"].clone(),
                );
            }
        }
    }
}
