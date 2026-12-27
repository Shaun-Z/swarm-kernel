//! P3-11b: the 0.3 read surface (SPEC §14.11) through the phase-3 step runner, on
//! both store backends: `capability.check` and its budget, `swarm.status` and its
//! member paging, `as_of` on message reads, principal-bound cursors on every paged
//! read (Lead ruling #1693 D1), `auth_method` on window records and the Feed
//! view proof.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN: &str = "sess_7123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// SHA-256 of `/repo/a.md` (`printf '%s' /repo/a.md | sha256sum`).
    const SCOPE_A_SHA: &str = "8fc1457889f3881196eea8a0448feb4450ded92980c6ca0d7007de929ce1423f";

    fn run(input: Value, expected: Value) {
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
            assert_eq!(verdict, Verdict::Passed, "{store}");
        }
    }

    /// A `kernel` Swarm: Orchestrator `lead` (default grants), `alice` (worker:
    /// team.message to lead, files.read `/repo/a.md`, paseo.read `list_models`),
    /// `bob` (default grants), and generated `kid` under alice (team.message to
    /// lead), all bound by `driver_a`; one queued message alice → bob.
    fn fixture() -> Value {
        json!({
            "policy": {
                "format": 2,
                "orchestrator_member_id": "lead",
                "roles": [
                    {"role_id": "orchestrator"},
                    {"role_id": "worker", "grants": [
                        {"capability": "team.message", "scope": ["lead", "bob"]},
                        {"capability": "files.read", "scope": ["/repo/a.md"]},
                        {"capability": "paseo:read", "scope": ["list_models"]},
                        {"capability": "paseo:swarm.propose"}]},
                    {"role_id": "plain"}
                ],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                    {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                    {"member_id": "bob", "role_id": "plain", "pool": "codex"}
                ],
                "concurrency": {"pools": {"claude": 1, "codex": 4}, "expiry_minutes": 30}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "lineage": [{"member_id": "kid", "parent_member_id": "alice", "pool": "codex",
                "grants": [{"capability": "team.message", "scope": ["lead"]}],
                "state": "active", "admitted_at_ms": NOW}],
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM],
                    "capabilities": ["ack", "ext.paseo"]},
                "driver_b": {"kind": "driver", "id": "drv_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM],
                    "capabilities": ["ack", "ext.paseo"]}
            },
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1}
            ],
            "messages": [{
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": "alice", "to_member_id": "bob",
                "admitted_at_utc_ms": NOW
            }],
            "deliveries": [{
                "delivery_id": DLV,
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1},
                "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
                "expires_at_utc_ms": NOW + 1_800_000
            }]
        })
    }

    fn attach(conn: &str) -> Value {
        json!({"name": format!("attach_{conn}"), "connection": conn, "caller": "driver_a",
            "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("op-attach-{conn}")}})
    }

    fn check_step(name: &str, actor: &str, capability: &str, scope: Option<&str>) -> Value {
        let mut params = json!({"swarm_id": SWARM, "actor": {"session_id": actor, "epoch": 1},
            "capability": capability, "purpose": "other"});
        if let Some(s) = scope {
            params["scope"] = json!(s);
        }
        json!({"name": name, "connection": "w", "caller": "driver_a",
            "method": "capability.check", "params": params})
    }

    fn allowed(name: &str, yes: bool) -> Value {
        json!({"name": name, "result_fields": {"allowed": yes, "actor_epoch": 1},
            "result_has": ["as_of"]})
    }

    fn refused(name: &str, code: &str, reason: &str) -> Value {
        json!({"name": name, "error_code": code, "error_reason": reason})
    }

    /// SPEC §14.11 (P3-11b): one grant rule over the live actor chain, with scopes matched
    /// exactly. A capability of an extension has only who was given it: neither the
    /// Orchestrator nor omitted grants have the model guide. One audit row per
    /// evaluated call, holding the scope's SHA-256 and never the scope.
    #[test]
    fn capability_check_answers_from_effective_grants() {
        let steps = json!([
            attach("w"),
            check_step("lead_propose", LEAD, "paseo:swarm.propose", None),
            check_step("bob_propose", BOB, "paseo:swarm.propose", None),
            check_step("alice_propose", ALICE, "paseo:swarm.propose", None),
            check_step("propose_scoped", ALICE, "paseo:swarm.propose", Some("x")),
            // The names of the removed format 1.
            check_step("old_propose", ALICE, "swarm.propose", None),
            check_step("old_read", ALICE, "paseo.read", None),
            // Without a scope: may the member use it at all.
            check_step("lead_guide_read", LEAD, "paseo:read", None),
            check_step("bob_guide_read", BOB, "paseo:read", None),
            check_step("alice_guide_read", ALICE, "paseo:read", None),
            check_step("alice_tool", ALICE, "paseo:read", Some("list_models")),
            check_step("alice_tool_other", ALICE, "paseo:read", Some("list_providers")),
            check_step("alice_file", ALICE, "files.read", Some("/repo/a.md")),
            check_step("alice_file_other", ALICE, "files.read", Some("/repo/b.md")),
            check_step("alice_file_glob", ALICE, "files.read", Some("/repo/*")),
            check_step("alice_write", ALICE, "files.write", None),
            check_step("bob_file", BOB, "files.read", Some("/anything")),
            check_step("bob_spawn", BOB, "swarm.spawn", None),
            check_step("kid_lead", KID, "team.message", Some("lead")),
            // Narrowing: alice allows bob, kid's own grants do not.
            check_step("kid_bob", KID, "team.message", Some("bob")),
            check_step("alice_bob", ALICE, "team.message", Some("bob")),
            // Actor rules (no audit row).
            check_step("unknown_actor", UNKNOWN, "shell", None),
            {"name": "stale_actor", "connection": "w", "caller": "driver_a",
                "method": "capability.check", "params": {"swarm_id": SWARM,
                    "actor": {"session_id": ALICE, "epoch": 2}, "capability": "shell",
                    "purpose": "model_guide.read"}},
            {"name": "unattached", "connection": "x", "caller": "driver_a",
                "method": "capability.check", "params": {"swarm_id": SWARM,
                    "actor": {"session_id": ALICE, "epoch": 1}, "capability": "shell",
                    "purpose": "other"}}
        ]);
        run(
            json!({"fixture": fixture(), "steps": steps}),
            json!({
                "step_expectations": [
                    allowed("lead_propose", false),
                    allowed("bob_propose", false),
                    allowed("alice_propose", true),
                    allowed("propose_scoped", true),
                    {"name": "old_propose", "error_code": "invalid_params"},
                    {"name": "old_read", "error_code": "invalid_params"},
                    allowed("lead_guide_read", false),
                    allowed("bob_guide_read", false),
                    allowed("alice_guide_read", true),
                    allowed("alice_tool", true),
                    allowed("alice_tool_other", false),
                    allowed("alice_file", true),
                    allowed("alice_file_other", false),
                    allowed("alice_file_glob", false),
                    allowed("alice_write", false),
                    allowed("bob_file", true),
                    allowed("bob_spawn", false),
                    allowed("kid_lead", true),
                    allowed("kid_bob", false),
                    allowed("alice_bob", true),
                    {"name": "unknown_actor", "error_code": "not_found"},
                    refused("stale_actor", "forbidden", "not_live"),
                    refused("unattached", "conflict", "not_attached")
                ],
                "audit_counts": {"capability.checked": 18},
                "audit_details": {"capability.checked": {
                    "count": 18,
                    "includes": ["capability ", "purpose ", "scope_sha256 ", "allowed "],
                    "excludes": ["/repo/", "list_models", "list_providers", "/anything"],
                    "max_detail_bytes": 400
                }}
            }),
        );
    }

    /// The audit row holds the scope's SHA-256, and an over-budget call is `busy`.
    #[test]
    fn capability_check_audits_the_scope_hash_only() {
        run(
            json!({"fixture": fixture(), "steps": [
                attach("w"),
                check_step("file", ALICE, "files.read", Some("/repo/a.md"))
            ]}),
            json!({
                "step_expectations": [allowed("file", true)],
                "audit_details": {"capability.checked": {"count": 1,
                    "includes": [SCOPE_A_SHA, "capability files.read", "purpose other",
                        "allowed true", ALICE],
                    "excludes": ["/repo/a.md"]}}
            }),
        );
    }

    /// Lead rulings #1693 D2, #1699, #1709: one bucket per (principal, Swarm).
    /// Over budget: `busy`, no audit row, nothing allowed. Closing and reconnecting
    /// does not refill it; another Driver's bucket is its own.
    #[test]
    fn capability_check_budget_survives_reconnect_and_is_per_principal() {
        let mut f = fixture();
        f["config"] = json!({"capability_check_burst": 2, "capability_check_per_minute": 1});
        let b_attach = json!({"name": "attach_b", "connection": "v", "caller": "driver_b",
            "method": "driver.attach", "params": {"swarm_id": SWARM, "worker_generation": 2,
                "binding_kinds": ["paseo"], "operation_id": "op-attach-b"}});
        let b_check = json!({"name": "b_check", "connection": "v", "caller": "driver_b",
            "method": "capability.check", "params": {"swarm_id": SWARM,
                "actor": {"session_id": ALICE, "epoch": 1}, "capability": "shell",
                "purpose": "other"}});
        run(
            json!({"fixture": f, "steps": [
                attach("w"),
                check_step("c1", BOB, "shell", None),
                check_step("c2", BOB, "shell", None),
                check_step("c3", BOB, "shell", None),
                {"name": "close", "close": "w"},
                attach("w"),
                check_step("after_reconnect", BOB, "shell", None),
                b_attach,
                b_check
            ]}),
            json!({
                "step_expectations": [
                    allowed("c1", true),
                    allowed("c2", true),
                    {"name": "c3", "error_code": "busy"},
                    {"name": "after_reconnect", "error_code": "busy"},
                    // driver_b is a different principal: its own full bucket. ALICE
                    // was bound by driver_a, so the actor is not driver_b's.
                    {"name": "b_check", "error_code": "not_found"}
                ],
                "audit_counts": {"capability.checked": 2}
            }),
        );
    }

    /// Both methods are kernel-only (P3-11b, fail closed).
    #[test]
    fn capability_check_and_status_refuse_native_swarms() {
        let mut f = fixture();
        f["authority"] = json!({SWARM: {"authority": "native", "native_mode": "off",
            "mode_revision": 0}});
        f.as_object_mut().map(|o| o.remove("lineage"));
        run(
            json!({"fixture": f, "steps": [
                check_step("check", ALICE, "shell", None),
                {"name": "status", "caller": "operator", "method": "swarm.status",
                    "params": {"swarm_id": SWARM}}
            ]}),
            json!({"step_expectations": [
                refused("check", "conflict", "not_kernel_authority"),
                refused("status", "conflict", "not_kernel_authority")
            ], "audit_counts": {"capability.checked": 0}}),
        );
    }

    /// The audit detail of a format-1 question (64-character member ID, the longest
    /// capability and reason) stays within 360 bytes (P3-11b). `session_methods.rs`
    /// measures the longest row of all, which the SPEC §14.11 growth bound uses.
    #[test]
    fn capability_check_detail_has_a_fixed_bound() {
        let long = "m".repeat(64);
        let session = "sess_4123456789ABCDEFGHJKMNPQRS";
        let mut f = fixture();
        if let Some(members) = f["policy"]["members"].as_array_mut() {
            members.push(json!({"member_id": long, "role_id": "plain", "pool": "codex"}));
        }
        if let Some(sessions) = f["sessions"].as_array_mut() {
            sessions.push(
                json!({"session_id": session, "member_id": long, "driver_id": DRV,
                "epoch": 1}),
            );
        }
        run(
            json!({"fixture": f, "steps": [
                attach("w"),
                {"name": "long", "connection": "w", "caller": "driver_a",
                    "method": "capability.check", "params": {"swarm_id": SWARM,
                        "actor": {"session_id": session, "epoch": 1},
                        "capability": "team.message", "scope": "x".repeat(1_024),
                        "purpose": "model_guide.propose"}}
            ]}),
            json!({
                // The scope names no member (#1720): denied, with the longest
                // reason in the detail.
                "step_expectations": [allowed("long", false)],
                "audit_details": {"capability.checked": {"count": 1,
                    "includes": [long.as_str(), "purpose model_guide.propose",
                        "reason unknown_target"],
                    "excludes": ["xxxx"], "max_detail_bytes": 360}}
            }),
        );
    }

    fn status(name: &str, caller: &str, conn: Option<&str>) -> Value {
        let mut step = json!({"name": name, "caller": caller, "method": "swarm.status",
            "params": {"swarm_id": SWARM}});
        if let Some(c) = conn {
            step["connection"] = json!(c);
        }
        step
    }

    /// SPEC §14.11: the record, provider counts as `driver.lease` counts them, one
    /// row per member ordered by ID, intent counts, attachment and `as_of`.
    #[test]
    fn swarm_status_reports_counts_members_and_attachment() {
        run(
            json!({"fixture": fixture(), "steps": [
                status("before_attach", "operator", None),
                attach("w"),
                {"name": "occ", "connection": "w", "caller": "driver_a", "method": "driver.occupancy",
                    "params": {"sessions": [{"session": {"session_id": BOB, "epoch": 1},
                        "state": "running"}]}},
                status("after", "operator", None),
                status("driver", "driver_a", Some("w"))
            ]}),
            json!({"step_expectations": [
                {"name": "before_attach", "result_fields": {"drivers": []}},
                {"name": "after", "result_fields": {
                    "drivers.0.driver_id": DRV,
                    "drivers.0.attached": true,
                    "policy_revision": 1,
                    "record.authority": "kernel",
                    "pools.0.pool": "claude",
                    "pools.0.cap": 1,
                    "pools.0.occupied": 0,
                    "pools.0.queued": 0,
                    "pools.1.pool": "codex",
                    "pools.1.cap": 4,
                    "pools.1.occupied": 1,
                    "pools.1.queued": 1,
                    "pools.1.dispatching": 0,
                    "pools.1.uncertain": 0,
                    "members.0.member_id": "alice",
                    "members.0.origin": "configured",
                    "members.0.state": "configured",
                    "members.0.session.session_id": ALICE,
                    "members.0.queued_out": 1,
                    "members.0.queued_in": 0,
                    "members.1.member_id": "bob",
                    "members.1.occupancy": "running",
                    "members.1.queued_in": 1,
                    "members.2.member_id": "kid",
                    "members.2.origin": "generated",
                    "members.2.state": "active",
                    "members.2.generation": 1,
                    "members.3.member_id": "lead",
                    "intents.pending": 0,
                    "intents.dispatching": 0,
                    "intents.uncertain": 0
                }, "result_has": ["as_of", "record", "lineage_revision"],
                   "result_absent": ["members_next_cursor"]},
                {"name": "driver", "result_fields": {"members.1.occupancy": "running"}}
            ]}),
        );
    }

    /// SPEC §15.15: whatever is not over is in a counter. Each state has another number here.
    #[test]
    fn swarm_status_counts_every_open_delivery_and_intent() {
        let mut f = fixture();
        (f["messages"], f["deliveries"]) = (json!([]), json!([]));
        let mut n = 0;
        for (state, count) in [
            ("queued", 1),
            ("dispatching", 2),
            ("uncertain", 3),
            ("handed_off", 1),
            ("failed", 1),
        ] {
            for _ in 0..count {
                n += 1;
                let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n});
                f["messages"].as_array_mut().unwrap().push(json!({
                    "message_id": id, "thread_id": "t", "summary": "s", "body": "b",
                    "from_member_id": "alice", "to_member_id": "bob",
                    "admitted_at_utc_ms": NOW}));
                let mut d = json!({"message_id": id, "state": state,
                    "delivery_id": format!("dlv_0{n}23456789ABCDEFGHJKMNPQRS"),
                    "lease_epoch": u8::from(state != "queued"),
                    "lease_open": state == "dispatching",
                    "outcome_unknown": state == "uncertain",
                    "expires_at_utc_ms": NOW + 1_800_000});
                if state != "queued" {
                    d["lease_holder"] = json!("driver_a");
                }
                f["deliveries"].as_array_mut().unwrap().push(d);
            }
        }
        let mut intents = Vec::new();
        for (state, count) in [
            ("pending", 1),
            ("dispatching", 2),
            ("uncertain", 3),
            ("done", 1),
        ] {
            for _ in 0..count {
                let n = intents.len();
                let mut i = json!({"intent_id": format!("int_0{n}23456789ABCDEFGHJKMNPQRS"),
                    "kind": "create", "member_id": "bob", "origin": "apply",
                    "replay_key": format!("rk-{n}"), "launch_digest": d("aa"),
                    "prompt_digest": d("bb"), "binding_kind": "paseo", "state": state,
                    "lease_epoch": u8::from(state != "pending")});
                if state == "uncertain" {
                    i["outcome_unknown"] = json!(true);
                    i["pin"] = json!({"driver_id": DRV, "kind": "paseo"});
                }
                intents.push(i);
            }
        }
        f["intents"] = json!(intents);
        run(
            json!({"fixture": f, "steps": [status("s", "operator", None)]}),
            json!({"step_expectations": [{"name": "s", "result_fields": {
                "pools.1.queued": 1, "pools.1.dispatching": 2, "pools.1.uncertain": 3,
                "intents.pending": 1, "intents.dispatching": 2, "intents.uncertain": 3}}]}),
        );
    }

    /// Lead ruling #1693 D3: at most 512 members per page, by ID, with a cursor;
    /// the aggregates repeat on every page.
    #[test]
    fn swarm_status_pages_members_by_512() {
        let f = big_fixture();
        run(
            json!({"fixture": f, "steps": [
                status("p1", "operator", None),
                {"name": "p2", "caller": "operator", "method": "swarm.status",
                    "params": {"swarm_id": SWARM,
                        "use_results": {"member_cursor": "p1.members_next_cursor"}}}
            ]}),
            json!({"step_expectations": [
                {"name": "p1", "result_fields": {
                    "members.0.member_id": "g000",
                    "members.299.member_id": "g299",
                    "members.300.member_id": "lead",
                    "members.511.member_id": "m210",
                    "pools.1.pool": "codex"
                }, "result_has": ["members_next_cursor"]},
                {"name": "p2", "result_fields": {
                    "members.0.member_id": "m211",
                    "members.43.member_id": "m254",
                    "pools.1.pool": "codex"
                }, "result_absent": ["members_next_cursor"]}
            ]}),
        );
    }

    /// 256 policy members (lead and m000–m254) and 300 active lineage members
    /// (g000–g299): 556 rows, no deliveries.
    fn big_fixture() -> Value {
        let mut f = fixture();
        f.as_object_mut().map(|o| o.remove("deliveries"));
        f.as_object_mut().map(|o| o.remove("messages"));
        let mut members = vec![json!({"member_id": "lead", "role_id": "orchestrator",
            "pool": "claude"})];
        for i in 0..255 {
            members.push(json!({"member_id": format!("m{i:03}"), "role_id": "plain",
                "pool": "codex"}));
        }
        f["policy"]["members"] = json!(members);
        f["sessions"] = json!([{"session_id": LEAD, "member_id": "lead", "driver_id": DRV,
            "epoch": 1}]);
        let lineage: Vec<Value> = (0..300)
            .map(|i| {
                json!({"member_id": format!("g{i:03}"), "parent_member_id": "lead",
                "pool": "codex", "grants": [], "state": "active", "admitted_at_ms": NOW})
            })
            .collect();
        f["lineage"] = json!(lineage);
        f
    }

    /// A page never exceeds `max_frame`: at the smallest configurable frame
    /// (16,384 bytes) the 556 members take several pages, each with a cursor.
    #[test]
    fn swarm_status_pages_fit_max_frame() {
        let mut f = big_fixture();
        f["config"] = json!({"max_frame": 16_384});
        run(
            json!({"fixture": f, "steps": [
                status("p1", "operator", None),
                {"name": "p2", "caller": "operator", "method": "swarm.status",
                    "params": {"swarm_id": SWARM,
                        "use_results": {"member_cursor": "p1.members_next_cursor"}}}
            ]}),
            json!({"step_expectations": [
                {"name": "p1", "result_fields": {"members.0.member_id": "g000"},
                    "result_has": ["members_next_cursor"]},
                {"name": "p2", "result_has": ["members_next_cursor", "pools", "as_of"]}
            ]}),
        );
    }

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// Two messages, two Swarms in scope, two intents and two proposals, and a
    /// second operator and driver with the same scopes.
    fn paging_fixture(authority: &str) -> Value {
        const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
        let mut f = fixture();
        f["authority"] = json!({
            SWARM: {"authority": authority, "native_mode": "off",
                "mode_revision": if authority == "kernel" { 1 } else { 0 },
                "registered_at_ms": 10},
            OTHER: {"registered_at_ms": 20}
        });
        if authority != "kernel" {
            f.as_object_mut().map(|o| o.remove("lineage"));
        }
        f["principals"]["operator"]["scopes"] = json!([SWARM, OTHER]);
        f["principals"]["operator2"] = json!({"kind": "operator",
            "id": "op_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM, OTHER]});
        if let Some(m) = f["messages"].as_array_mut() {
            m.push(json!({
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
                "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": "alice", "to_member_id": "bob", "admitted_at_utc_ms": NOW}));
        }
        if let Some(ds) = f["deliveries"].as_array_mut() {
            ds.push(json!({
                "delivery_id": "dlv_1123456789ABCDEFGHJKMNPQRS",
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
                "state": "queued", "outcome_unknown": false, "lease_epoch": 0,
                "lease_open": false, "expires_at_utc_ms": NOW + 1_800_000}));
        }
        if authority == "kernel" {
            let intent = |id: &str, member: &str| {
                json!({"intent_id": id, "kind": "create", "member_id": member,
                    "origin": "apply", "replay_key": format!("rk-{member}"),
                    "state": "pending", "launch_digest": d("11"), "prompt_digest": d("22"),
                    "issued_at_ms": NOW})
            };
            f["intents"] = json!([
                intent("int_0123456789ABCDEFGHJKMNPQRS", "alice"),
                intent("int_1123456789ABCDEFGHJKMNPQRS", "bob")
            ]);
            let proposal = |id: &str, member: &str| {
                json!({"proposal_id": id, "parent_member_id": "lead", "member_id": member,
                    "binding_kind": "paseo", "pool": "codex", "request_digest": d("aa"), "launch_digest": d("bb"),
                    "prompt_digest": d("cc"), "replay_key": format!("rk-{member}"),
                    "reasons": ["disabled"], "created_at_ms": NOW})
            };
            f["proposals"] = json!([
                proposal("prop_0123456789ABCDEFGHJKMNPQRS", "p1"),
                proposal("prop_1123456789ABCDEFGHJKMNPQRS", "p2")
            ]);
        }
        f
    }

    /// Steps: the owner's first page, the owner's continuation, and the same cursor
    /// presented by another principal with the same scope, and by the owner with another
    /// `limit`: only `message.inbox` lets that change (SPEC §7.1).
    fn bound_pages(
        prefix: &str,
        caller: &str,
        other: &str,
        method: &str,
        params: Value,
    ) -> Vec<Value> {
        let first = format!("{prefix}_first");
        let mut next = params.clone();
        next["use_cursor_from"] = json!(first);
        let mut longer = next.clone();
        longer["limit"] = json!(2);
        vec![
            json!({"name": first, "caller": caller, "method": method,
                "params": params}),
            json!({"name": format!("{prefix}_owner"), "caller": caller, "method": method, "params": next.clone()}),
            json!({"name": format!("{prefix}_foreign"), "caller": other, "method": method, "params": next}),
            json!({"name": format!("{prefix}_longer"), "caller": caller, "method": method, "params": longer}),
        ]
    }

    fn bound_expectations(prefix: &str, items: &str) -> Vec<Value> {
        vec![
            json!({"name": format!("{prefix}_first"), "result_has": [items, "next_cursor"]}),
            json!({"name": format!("{prefix}_owner"), "result_has": [items]}),
            json!({"name": format!("{prefix}_foreign"), "error_code": "invalid_params"}),
            json!({"name": format!("{prefix}_longer"), "error_code": "invalid_params"}),
        ]
    }

    /// Lead ruling #1693 D1 (SPEC §7.1, every version): a cursor is valid only for
    /// the principal it was issued to and its params; another principal with the
    /// same scope gets the existing `invalid_params`. Shadow pagers and
    /// `paseo.swarm.handback.get` are covered in the server shadow tests and the downgrade
    /// tests.
    #[test]
    fn cursors_are_bound_to_the_principal_on_every_paged_read() {
        // On a never-switched native Swarm: message.list.
        let mut steps = bound_pages(
            "m2",
            "operator",
            "operator2",
            "message.list",
            json!({"swarm_id": SWARM, "limit": 1}),
        );
        let mut expect = bound_expectations("m2", "messages");
        run(
            json!({"fixture": paging_fixture("native"), "steps": steps}),
            json!({"step_expectations": expect}),
        );
        // On a kernel Swarm: message.list (operator and driver viewer),
        // swarm.list, intent.list, member.proposals and swarm.status members.
        steps = vec![attach("w")];
        expect = Vec::new();
        steps.extend(bound_pages(
            "m3",
            "operator",
            "operator2",
            "message.list",
            json!({"swarm_id": SWARM, "limit": 1}),
        ));
        expect.extend(bound_expectations("m3", "messages"));
        steps.extend(bound_pages(
            "s3",
            "operator",
            "operator2",
            "swarm.list",
            json!({"limit": 1}),
        ));
        expect.extend(bound_expectations("s3", "swarms"));
        steps.extend(bound_pages(
            "i3",
            "operator",
            "operator2",
            "intent.list",
            json!({"swarm_id": SWARM, "limit": 1}),
        ));
        expect.extend(bound_expectations("i3", "intents"));
        steps.extend(bound_pages(
            "p3",
            "operator",
            "operator2",
            "member.proposals",
            json!({"swarm_id": SWARM, "limit": 1}),
        ));
        expect.extend(bound_expectations("p3", "proposals"));
        steps.extend(bound_pages(
            "d3",
            "driver_a",
            "driver_b",
            "intent.list",
            json!({"swarm_id": SWARM, "limit": 1}),
        ));
        expect.extend(bound_expectations("d3", "intents"));
        // An operator's cursor is not a driver's either.
        steps.push(
            json!({"name": "cross_role", "caller": "driver_a", "method": "intent.list",
            "params": {"swarm_id": SWARM, "limit": 1, "use_cursor_from": "i3_first"}}),
        );
        expect.push(json!({"name": "cross_role", "error_code": "invalid_params"}));
        run(
            json!({"fixture": paging_fixture("kernel"), "steps": steps}),
            json!({"step_expectations": expect}),
        );
        // swarm.status members (member_cursor / members_next_cursor).
        let mut f = big_fixture();
        f["principals"]["operator2"] = json!({"kind": "operator",
            "id": "op_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM]});
        let next = |name: &str, caller: &str| {
            json!({"name": name, "caller": caller, "method": "swarm.status",
                "params": {"swarm_id": SWARM,
                    "use_results": {"member_cursor": "p1.members_next_cursor"}}})
        };
        run(
            json!({"fixture": f, "steps": [
                status("p1", "operator", None),
                next("owner", "operator"),
                next("foreign", "operator2"),
                next("driver", "driver_a")
            ]}),
            json!({"step_expectations": [
                {"name": "p1", "result_has": ["members_next_cursor"]},
                {"name": "owner", "result_fields": {"members.0.member_id": "m211"}},
                {"name": "foreign", "error_code": "invalid_params"},
                {"name": "driver", "error_code": "invalid_params"}
            ]}),
        );
    }

    /// P3-11b: `message.get` and `message.list` carry `as_of`.
    #[test]
    fn message_reads_carry_as_of() {
        let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
        for authority in ["native", "kernel"] {
            let mode = if authority == "kernel" { 1 } else { 0 };
            let mut steps = Vec::new();
            let mut expect = Vec::new();
            steps.push(
                json!({"name": "get", "caller": "operator", "method": "message.get",
                "params": {"message_id": id}}),
            );
            steps.push(
                json!({"name": "list", "caller": "operator", "method": "message.list",
                "params": {"swarm_id": SWARM, "limit": 5}}),
            );
            for kind in ["get", "list"] {
                let field = if kind == "get" {
                    "message.summary"
                } else {
                    "messages.0.summary"
                };
                expect.push(json!({"name": kind,
                    "result_fields": {field: "s", "as_of.mode_revision": mode,
                        "as_of.read_at_ms": NOW}}));
            }
            run(
                json!({"fixture": paging_fixture(authority), "steps": steps}),
                json!({"step_expectations": expect}),
            );
        }
    }

    fn feed(name: &str, caller: &str, method: &str, viewer: Option<Value>) -> Value {
        let mut params = if method == "message.get" {
            json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1}})
        } else {
            json!({"swarm_id": SWARM, "limit": 5})
        };
        if let Some(v) = viewer {
            params["viewer"] = v;
        }
        json!({"name": name, "caller": caller, "method": method, "params": params})
    }

    /// The Feed proof (P3-11 plan §2): operator `message.get`/`list` need only the
    /// token on `kernel` and managed `native` Swarms (the fixture operator holds no
    /// grant); a driver's `viewer` must be the current session of a policy member
    /// or an `active` lineage member; no member ID, native agent ID or plugin
    /// field stands in for a viewer.
    #[test]
    fn feed_reads_need_a_token_or_a_current_viewer() {
        for (authority, mode) in [("kernel", "off"), ("native", "shadow")] {
            let mut f = fixture();
            f["authority"] = json!({SWARM: {"authority": authority, "native_mode": mode,
                "mode_revision": 2}});
            run(
                json!({"fixture": f, "steps": [
                    feed("get", "operator", "message.get", None),
                    feed("list", "operator", "message.list", None)
                ]}),
                json!({"step_expectations": [
                    {"name": "get", "result_fields": {"message.summary": "s"}},
                    {"name": "list", "result_fields": {"messages.0.summary": "s"}}
                ]}),
            );
        }
        let at = |sid: &str, epoch: u64| json!({"session_id": sid, "epoch": epoch});
        // A managed `native` Swarm: drivers cannot read, even with a session the
        // driver bound while the Swarm was kernel-primary.
        let mut f = fixture();
        f["authority"] = json!({SWARM: {"authority": "native", "native_mode": "shadow",
            "mode_revision": 2}});
        run(
            json!({"fixture": f, "steps": [
                feed("get", "driver_a", "message.get", Some(at(ALICE, 1))),
                feed("list", "driver_a", "message.list", Some(at(BOB, 1)))
            ]}),
            json!({"step_expectations": [
                refused("get", "conflict", "not_kernel_authority"),
                refused("list", "conflict", "not_kernel_authority")
            ]}),
        );
        let mut f = fixture();
        if let Some(l) = f["lineage"].as_array_mut() {
            l.push(json!({"member_id": "gone", "parent_member_id": "alice",
                "pool": "codex", "state": "terminated", "admitted_at_ms": NOW,
                "terminated_at_ms": NOW}));
        }
        if let Some(ss) = f["sessions"].as_array_mut() {
            ss.push(json!({"session_id": "sess_4123456789ABCDEFGHJKMNPQRS",
                "member_id": "gone", "driver_id": DRV, "epoch": 1}));
            ss.push(json!({"session_id": "sess_5123456789ABCDEFGHJKMNPQRS",
                "member_id": "ghost", "driver_id": DRV, "epoch": 1}));
        }
        let steps = json!([
            feed("alice_get", "driver_a", "message.get", Some(at(ALICE, 1))),
            feed("bob_list", "driver_a", "message.list", Some(at(BOB, 1))),
            feed("lead_get", "driver_a", "message.get", Some(at(LEAD, 1))),
            feed("kid_list", "driver_a", "message.list", Some(at(KID, 1))),
            feed("stale", "driver_a", "message.list", Some(at(ALICE, 2))),
            feed(
                "terminated",
                "driver_a",
                "message.list",
                Some(at("sess_4123456789ABCDEFGHJKMNPQRS", 1))
            ),
            feed(
                "ghost",
                "driver_a",
                "message.list",
                Some(at("sess_5123456789ABCDEFGHJKMNPQRS", 1))
            ),
            feed("unknown", "driver_a", "message.list", Some(at(UNKNOWN, 1))),
            feed("other_driver", "driver_b", "message.get", Some(at(BOB, 1))),
            feed("no_viewer", "driver_a", "message.list", None),
            feed(
                "member_id",
                "driver_a",
                "message.list",
                Some(json!({"member_id": "bob"}))
            ),
            feed(
                "handle",
                "driver_a",
                "message.list",
                Some(json!("paseo-agent-1234"))
            ),
            feed(
                "plugin_field",
                "driver_a",
                "message.list",
                Some(json!({"session_id": BOB, "epoch": 1, "member_id": "bob"}))
            ),
            feed(
                "operator_viewer",
                "operator",
                "message.list",
                Some(at(BOB, 1))
            )
        ]);
        let mut extra = feed("extra_param", "driver_a", "message.get", Some(at(BOB, 1)));
        extra["params"]["member_id"] = json!("bob");
        // Driver reads run on the attached connection `w`; driver_b then takes the
        // attachment on `v`, and BOB (bound by driver_a) is not its session.
        let mut all = vec![attach("w")];
        for mut step in steps
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .chain([extra])
        {
            match step["caller"].as_str() {
                Some("driver_a") => step["connection"] = json!("w"),
                Some("driver_b") => {
                    all.push(json!({"name": "attach_b", "connection": "v",
                        "caller": "driver_b", "method": "driver.attach",
                        "params": {"swarm_id": SWARM, "worker_generation": 2,
                            "binding_kinds": ["paseo"], "operation_id": "op-attach-b"}}));
                    step["connection"] = json!("v");
                }
                _ => {}
            }
            all.push(step);
        }
        run(
            json!({"fixture": f, "steps": all}),
            json!({"step_expectations": [
                {"name": "alice_get", "result_fields": {"message.summary": "s"}},
                {"name": "bob_list", "result_fields": {"messages.0.summary": "s"}},
                {"name": "lead_get", "error_code": "not_found"},
                {"name": "kid_list", "result_fields": {"messages": []}},
                {"name": "stale", "error_code": "conflict"},
                {"name": "terminated", "error_code": "conflict"},
                {"name": "ghost", "error_code": "forbidden", "error_reason": "not_live"},
                {"name": "unknown", "error_code": "not_found"},
                {"name": "other_driver", "error_code": "not_found"},
                {"name": "no_viewer", "error_code": "invalid_params"},
                {"name": "member_id", "error_code": "invalid_params"},
                {"name": "handle", "error_code": "invalid_params"},
                {"name": "plugin_field", "error_code": "invalid_params"},
                // An operator must not send `viewer` (SPEC §7.1). Only a driver's read
                // with one needs an attachment.
                {"name": "operator_viewer", "error_code": "invalid_params"},
                {"name": "extra_param", "error_code": "invalid_params"}
            ]}),
        );
    }

    /// Lead ruling #1720: `capability.check` `team.message` with a recipient scope
    /// is `message.send`'s own decision (one function, the rule-4 topology
    /// exception included), so the two never disagree in either direction. For
    /// each (actor, recipient) the check's `allowed` equals the send's success;
    /// a refused send keeps its own error (`not_found`, `invalid_params`,
    /// `forbidden`).
    #[test]
    fn team_message_check_agrees_with_message_send() {
        const MUTE: &str = "sess_6123456789ABCDEFGHJKMNPQRS";
        let mut f = fixture();
        // `mute`: generated under alice with no team.message grant of its own, so
        // the topology exception does not apply to it.
        if let Some(l) = f["lineage"].as_array_mut() {
            l.push(json!({"member_id": "mute", "parent_member_id": "alice",
                "pool": "codex",
                "grants": [{"capability": "files.read", "scope": ["/repo/a.md"]}],
                "state": "active", "admitted_at_ms": NOW}));
        }
        if let Some(ss) = f["sessions"].as_array_mut() {
            ss.push(
                json!({"session_id": MUTE, "member_id": "mute", "driver_id": DRV,
                "epoch": 1}),
            );
        }
        // (actor session, recipient, allowed, the send's error when refused)
        let cases: [(&str, &str, &str, bool, Option<&str>); 11] = [
            ("kid_parent", KID, "alice", true, None), // rule 4: direct parent
            ("kid_lead", KID, "lead", true, None),    // rule 4 and its grant
            ("kid_bob", KID, "bob", false, Some("forbidden")), // narrowed
            ("mute_parent", MUTE, "alice", false, Some("forbidden")), // no explicit grant
            ("mute_lead", MUTE, "lead", false, Some("forbidden")),
            ("alice_bob", ALICE, "bob", true, None),
            ("alice_kid", ALICE, "kid", false, Some("forbidden")),
            ("bob_kid", BOB, "kid", true, None), // default grants, active lineage member
            ("bob_self", BOB, "bob", false, Some("invalid_params")),
            ("bob_nobody", BOB, "nobody", false, Some("not_found")),
            ("bob_bad_id", BOB, "Not A Member!", false, None),
        ];
        let mut steps = vec![attach("w")];
        let mut expect = Vec::new();
        for (i, (name, actor, to, ok, send_error)) in cases.iter().enumerate() {
            steps.push(check_step(
                &format!("check_{name}"),
                actor,
                "team.message",
                Some(to),
            ));
            expect.push(allowed(&format!("check_{name}"), *ok));
            // An invalid member ID cannot be sent at all (schema refusal): the
            // check answers false and there is no send to compare.
            if *name == "bob_bad_id" {
                continue;
            }
            steps.push(json!({"name": format!("send_{name}"), "connection": "w",
                "caller": "driver_a", "method": "message.send", "params": {
                    "swarm_id": SWARM, "from": {"session_id": actor, "epoch": 1},
                    "to": to, "thread_id": "t9", "summary": "s", "body": "b",
                    "idempotency_key": format!("agree-{i}")}}));
            expect.push(match send_error {
                None => json!({"name": format!("send_{name}"), "result_has": ["message_id"]}),
                Some(code) => json!({"name": format!("send_{name}"), "error_code": code}),
            });
        }
        run(
            json!({"fixture": f, "steps": steps}),
            json!({"step_expectations": expect,
                "audit_counts": {"capability.checked": 11}}),
        );
    }

    /// Lead ruling #1722: `files.*` and `web.fetch` scopes match by exact string
    /// only; a pattern grant is not interpreted (the check answers false where the
    /// harness might allow) and an unscoped grant covers any scope.
    #[test]
    fn file_scopes_match_exact_strings_only() {
        let mut f = fixture();
        if let Some(roles) = f["policy"]["roles"].as_array_mut() {
            roles.push(json!({"role_id": "globber", "grants": [
                {"capability": "files.read", "scope": ["/repo/*"]},
                {"capability": "files.write"},
                {"capability": "web.fetch", "scope": ["https://example.com/*"]}]}));
        }
        if let Some(ms) = f["policy"]["members"].as_array_mut() {
            ms.push(json!({"member_id": "globber", "role_id": "globber", "pool": "codex"}));
        }
        const GLOB: &str = "sess_5223456789ABCDEFGHJKMNPQRS";
        if let Some(ss) = f["sessions"].as_array_mut() {
            ss.push(
                json!({"session_id": GLOB, "member_id": "globber", "driver_id": DRV,
                "epoch": 1}),
            );
        }
        run(
            json!({"fixture": f, "steps": [
                attach("w"),
                check_step("glob_vs_file", GLOB, "files.read", Some("/repo/a.md")),
                check_step("glob_literal", GLOB, "files.read", Some("/repo/*")),
                check_step("unscoped", GLOB, "files.write", Some("/repo/a.md")),
                check_step("web_glob", GLOB, "web.fetch", Some("https://example.com/a")),
                check_step("web_unscoped_kind", GLOB, "web.search", None)
            ]}),
            json!({"step_expectations": [
                allowed("glob_vs_file", false),
                allowed("glob_literal", true),
                allowed("unscoped", true),
                allowed("web_glob", false),
                allowed("web_unscoped_kind", false)
            ]}),
        );
    }
}
