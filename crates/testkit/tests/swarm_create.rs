//! `swarm.create` (SPEC §15.5, §15.12; H1-3) through the step runner, on both store
//! backends, without Paseo. The verifier's language-neutral vectors live in
//! `protocol/vectors/swarm/`; these are the implementation's own.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    /// The fixture Swarm: registered, `native`, natural key
    /// (`fixture-locator-0`, `fixture-team`).
    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";

    fn run(input: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "swarm".into(),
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

    /// A format-2 policy with two workers and a display-only Orchestrator.
    fn policy() -> Value {
        json!({
            "format": 2,
            "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "plain"},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}
            ],
            "members": [
                {"member_id": "lead", "role_id": "plain"},
                {"member_id": "alice", "role_id": "worker", "pool": "fast"},
                {"member_id": "bob", "role_id": "worker"}
            ],
            "concurrency": {"pools": {"fast": 2}, "expiry_minutes": 30}
        })
    }

    fn create_entry(member: &str, kind: &str) -> Value {
        json!({"action": "create", "member_id": member, "launch_digest": d("bb"),
            "prompt_digest": d("cc"), "binding_kind": kind, "replay_key": format!("rk-{member}")})
    }

    fn params(op: &str, team: &str, plan: Value) -> Value {
        json!({"operation_id": op,
            "registration": {"locator": "loc-1", "team_id": team, "title": "A team",
                "placement": "proj-1"},
            "policy": policy(), "plan": plan})
    }

    /// The fixture Swarm, the operator (with a passphrase), a second operator and a
    /// driver created under the first one.
    fn fixture() -> Value {
        json!({
            "authority": {SWARM: {"authority": "native", "native_mode": "off"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "other": {"kind": "operator", "id": OP2, "scopes": []},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "passphrases": ["operator", "other"]
        })
    }

    /// A pre-creation grant: no `swarm_id` (SPEC §15.5 "Gate").
    fn grant(f: &mut Value, who: &str, params: &Value) {
        let g = json!({"operator": who, "kind": "operation", "method": "swarm.create",
            "operation_id": params["operation_id"].clone(),
            "request": {"method": "swarm.create", "params": params}});
        match f.get_mut("grants").and_then(Value::as_array_mut) {
            Some(list) => list.push(g),
            None => f["grants"] = json!([g]),
        }
    }

    fn create(name: &str, who: &str, params: &Value) -> Value {
        json!({"name": name, "caller": who, "method": "swarm.create", "params": params})
    }

    /// SPEC §15.5: one transaction makes a `kernel` Swarm with `mode_revision` 0,
    /// policy revision 1 and one `create` intent per plan entry, each with its own
    /// kind; the Swarm is in the scopes of the operator and of its driver; a replay
    /// returns the stored result and writes nothing.
    #[test]
    fn create_makes_a_kernel_swarm_from_birth() {
        let mut f = fixture();
        let p = params(
            "op-c",
            "team-a",
            json!([
                create_entry("alice", "acme.chat"),
                create_entry("bob", "paseo")
            ]),
        );
        grant(&mut f, "operator", &p);
        run(
            json!({"fixture": f, "steps": [
                create("c", "operator", &p),
                create("replay", "operator", &p),
                {"name": "get", "caller": "operator", "method": "policy.get",
                    "params": {"use_results": {"swarm_id": "c.swarm_id"}}},
                {"name": "attach", "connection": "w", "caller": "driver_a",
                    "method": "driver.attach",
                    "params": {"worker_generation": 1,
                        "binding_kinds": ["acme.chat", "paseo"], "operation_id": "op-attach",
                        "use_results": {"swarm_id": "c.swarm_id"}}}
            ]}),
            json!({
                "step_expectations": [
                    {"name": "c", "origin": "created", "result_fields": {
                        "policy_revision": 1, "lineage_revision": 0,
                        "intents.0.member_id": "alice", "intents.1.member_id": "bob"},
                        "result_has": ["project_id", "swarm_id"]},
                    {"name": "replay", "same_result_as": "c", "writes_nothing": true},
                    {"name": "get", "result_fields": {"revision": 1}},
                    {"name": "attach", "result_has": ["driver_epoch"]}
                ],
                "swarm_count": 2,
                "origins": {SWARM: "registered"},
                "audit_counts": {"swarm.created": 1, "operator.grant.consumed": 1}
            }),
        );
    }

    /// SPEC §15.5 step 1: a natural-key hit in the caller's scopes is `conflict` /
    /// `swarm_exists`; outside them `not_found`. Neither creates anything.
    #[test]
    fn a_natural_key_hit_never_returns_the_existing_swarm() {
        let mut f = fixture();
        let first = params("op-1", "team-a", json!([]));
        let again = params("op-2", "team-a", json!([]));
        let theirs = params("op-3", "team-a", json!([]));
        let fixture_key = json!({"operation_id": "op-4",
            "registration": {"locator": "fixture-locator-0", "team_id": "fixture-team"},
            "policy": policy()});
        grant(&mut f, "operator", &first);
        grant(&mut f, "operator", &again);
        grant(&mut f, "other", &theirs);
        grant(&mut f, "other", &fixture_key);
        run(
            json!({"fixture": f, "steps": [
                create("first", "operator", &first),
                create("again", "operator", &again),
                create("theirs", "other", &theirs),
                create("fixture_key", "other", &fixture_key)
            ]}),
            json!({
                "step_expectations": [
                    {"name": "first", "origin": "created"},
                    {"name": "again", "error_code": "conflict", "error_reason": "swarm_exists"},
                    {"name": "theirs", "error_code": "not_found"},
                    {"name": "fixture_key", "error_code": "not_found"}
                ],
                "swarm_count": 2,
                "audit_counts": {"swarm.created": 1}
            }),
        );
    }

    /// SPEC §15.5: format 2 only, no generated members, and a plan of `create`
    /// entries that each name their kind; every refusal creates nothing, and the
    /// grant stays consumed.
    #[test]
    fn invalid_definitions_create_nothing() {
        let mut f = fixture();
        let mut format1 = params("op-f1", "t1", json!([]));
        format1["policy"] = json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "r", "grants": []}],
            "members": [{"member_id": "lead", "role_id": "r", "provider": "claude"}],
            "concurrency": {"per_provider": {"claude": 1}, "expiry_minutes": 30}});
        let mut generated = params("op-g", "t2", json!([]));
        generated["policy"]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": "kid", "role_id": "plain", "parent_member_id": "alice"}));
        let mut reset = create_entry("alice", "paseo");
        reset["action"] = json!("reset");
        reset["expected_session"] =
            json!({"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1});
        let reset = params("op-r", "t3", json!([reset]));
        let mut kindless = create_entry("alice", "paseo");
        kindless.as_object_mut().unwrap().remove("binding_kind");
        let kindless = params("op-k", "t4", json!([kindless]));
        let twice = params(
            "op-t",
            "t5",
            json!([
                create_entry("alice", "paseo"),
                create_entry("alice", "paseo")
            ]),
        );
        let stranger = params("op-s", "t6", json!([create_entry("carol", "paseo")]));
        let mut steps = Vec::new();
        for (name, p) in [
            ("format1", &format1),
            ("generated", &generated),
            ("reset", &reset),
            ("kindless", &kindless),
            ("twice", &twice),
            ("stranger", &stranger),
        ] {
            grant(&mut f, "operator", p);
            steps.push(create(name, "operator", p));
        }
        run(
            json!({"fixture": f, "steps": steps}),
            json!({
                "step_expectations": [
                    {"name": "format1", "error_code": "invalid_params"},
                    {"name": "generated", "error_code": "invalid_params",
                        "error_reason": "generated_member_in_policy"},
                    {"name": "reset", "error_code": "invalid_params", "error_reason": "plan_invalid"},
                    {"name": "kindless", "error_code": "invalid_params", "error_reason": "plan_invalid"},
                    {"name": "twice", "error_code": "invalid_params", "error_reason": "plan_invalid"},
                    {"name": "stranger", "error_code": "invalid_params", "error_reason": "plan_invalid"}
                ],
                "swarm_count": 1,
                "audit_counts": {"swarm.created": 0, "operator.grant.consumed": 6}
            }),
        );
    }

    /// SPEC §15.5 "Gate": only an operator, and only with a pre-creation grant for
    /// exactly this request; a grant naming a Swarm does not match.
    #[test]
    fn creation_needs_a_pre_creation_grant() {
        let mut f = fixture();
        let p = params("op-c", "team-a", json!([]));
        let other = params("op-c", "team-b", json!([]));
        let mut named = json!({"operator": "operator", "kind": "operation",
            "method": "swarm.create", "operation_id": "op-c", "swarm_id": SWARM,
            "request": {"method": "swarm.create", "params": p}});
        named["grant_id"] = json!(null);
        named.as_object_mut().unwrap().remove("grant_id");
        f["grants"] = json!([named]);
        grant(&mut f, "operator", &other);
        run(
            json!({"fixture": f, "steps": [
                {"name": "driver", "caller": "driver_a", "method": "swarm.create", "params": p},
                create("named_grant", "operator", &p),
                create("other_digest", "operator", &json!({"operation_id": "op-c",
                    "registration": {"locator": "loc-1", "team_id": "team-c"},
                    "policy": policy()}))
            ]}),
            json!({
                "step_expectations": [
                    {"name": "driver", "error_code": "forbidden", "writes_nothing": true},
                    {"name": "named_grant", "error_code": "forbidden",
                        "error_reason": "approval_required", "writes_nothing": true},
                    {"name": "other_digest", "error_code": "forbidden",
                        "error_reason": "approval_required", "writes_nothing": true}
                ],
                "swarm_count": 1
            }),
        );
    }

    /// SPEC §15.12 "Created Swarms never switch": every extension method refuses a
    /// created Swarm with `conflict` / `not_extension_swarm`, before the replay,
    /// any passphrase and any effect; core reads still work.
    #[test]
    fn extension_methods_refuse_a_created_swarm() {
        let f = json!({
            "policy": policy(),
            "authority": {SWARM: {"origin": "created", "created_title": "A team",
                "created_placement": "proj-1"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "passphrases": ["operator"]
        });
        let refused = |name: &str| {
            json!({"name": name, "error_code": "conflict", "error_reason": "not_extension_swarm",
                "writes_nothing": true})
        };
        run(
            json!({"fixture": f, "steps": [
                {"name": "mode_get", "caller": "operator", "method": "swarm.mode.get",
                    "params": {"swarm_id": SWARM}},
                {"name": "begin", "caller": "operator", "method": "swarm.mode.begin",
                    "params": {"swarm_id": SWARM, "operation_id": "op-b", "to": "kernel",
                        "expected_mode_revision": 0, "expected_policy_revision": 1,
                        "expected_lineage_revision": 0, "expected_placement_revision": 1,
                        "expected_driver_epoch": 0, "drain_timeout_ms": 60_000,
                        "host": {"control_revision": 7, "worker_ref": "worker-1",
                            "barrier": {"closed_at_ms": 1_700_000_000_000_u64,
                                "workers_quiesced": true}},
                        "manifest_digest": d("aa"), "manifest_count": 0,
                        "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
                        "import": [], "parentless_generated": [],
                        "resulting_policy_digest": d("ab"),
                        "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0}},
                {"name": "handback", "caller": "operator", "method": "swarm.handback.get",
                    "params": {"swarm_id": SWARM, "handback_id": "hbk_0123456789ABCDEFGHJKMNPQRS",
                        "part": "header"}},
                {"name": "placement", "caller": "operator", "method": "placement.change",
                    "params": {"swarm_id": SWARM, "operation_id": "op-p",
                        "expected_placement_revision": 1,
                        "placement": {"project_ref": "p", "workspace_ref": "w"}, "rebind": []}},
                {"name": "register", "caller": "operator", "method": "swarm.register",
                    "params": {"locator": "fixture-locator-0", "team_id": "fixture-team",
                        "operation_id": "op-r"}},
                {"name": "windows", "caller": "operator", "method": "shadow.windows",
                    "params": {"swarm_id": SWARM}},
                {"name": "get", "caller": "operator", "method": "policy.get",
                    "params": {"swarm_id": SWARM}},
                {"name": "status", "caller": "operator", "method": "swarm.status",
                    "params": {"swarm_id": SWARM}}
            ]}),
            json!({
                "step_expectations": [
                    refused("mode_get"), refused("begin"), refused("handback"),
                    refused("placement"), refused("register"), refused("windows"),
                    {"name": "get", "result_has": ["policy"]},
                    {"name": "status", "result_has": ["members"]}
                ],
                "origins": {SWARM: "created"}
            }),
        );
    }

    // ------------------------------------------------------------ direct harness tests

    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response};
    use swarm_kernel_testkit::vectors::authority_harness;

    fn harness<S: FixtureStore>(f: &Value) -> Harness<S> {
        authority_harness::<S>(f).unwrap()
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call_at(&c, Version::V0_3, "swarm.create", p)
    }

    fn count<S: FixtureStore>(h: &Harness<S>, kind: &str) -> usize {
        h.service
            .store()
            .audit_details()
            .iter()
            .filter(|(k, _)| k == kind)
            .count()
    }

    fn swarms<S: FixtureStore>(h: &Harness<S>) -> usize {
        h.service.store().swarms().unwrap().len()
    }

    /// SPEC §15.5 step 0: an operator revoked by another connection (the offline
    /// `principal revoke`) after the gate consumed the grant and before the creation
    /// commits: the creation's own transaction reads the operator again and refuses
    /// with `unauthenticated`. Nothing is created and the grant stays consumed.
    /// SQLite only (two connections); a hook, no sleeps.
    #[test]
    fn a_revocation_before_the_create_write_refuses_it() {
        use std::sync::{Arc, Mutex};
        use swarm_kernel_core::ids::NodeId;
        use swarm_kernel_core::traits::{NoFaults, WallMs};
        use swarm_kernel_server::{Config, Service};
        use swarm_kernel_store::points;
        use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};

        let mut f = fixture();
        let p = params("op-c", "team-a", json!([create_entry("alice", "paseo")]));
        grant(&mut f, "operator", &p);
        let mut h = harness::<SqliteStore>(&f);
        let dir = h.service.store().dir().unwrap().to_owned();
        let op: swarm_kernel_core::ids::OperatorId = OP.parse().unwrap();
        let slot: Arc<Mutex<Option<Result<(), String>>>> = Arc::new(Mutex::new(None));
        let out = slot.clone();
        h.faults.hook(points::LIFECYCLE, move || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            let mut other = Service::new(
                store,
                Arc::new(ManualClock::new(WallMs(1_700_000_000_000))),
                Arc::new(SeededRandom::new(9)),
                Arc::new(NoFaults),
                Config::new(NodeId::from_u128(0)),
            )
            .unwrap();
            let r = other
                .revoke_principal(&PrincipalRef::Operator(op))
                .map(drop)
                .map_err(|e| e.to_string());
            *out.lock().unwrap() = Some(r);
        });
        let created = call(&mut h, "operator", &p);
        assert_eq!(slot.lock().unwrap().take(), Some(Ok(())));
        assert_eq!(created.code(), Some("unauthenticated"), "{created:?}");
        assert_eq!(swarms(&h), 1);
        assert_eq!(count(&h, "swarm.created"), 0);
        assert_eq!(count(&h, "operator.grant.consumed"), 1);
    }

    /// SPEC §15.5 step 0 at the store, on both stores: a creation whose operator
    /// was rotated past the epoch it authenticated with, or revoked, writes nothing;
    /// at the current epoch it commits.
    #[test]
    fn the_create_write_reads_the_operator_again() {
        fn check<S: FixtureStore>() {
            use swarm_kernel_core::authority::{AuthorityRecord, CreatedRegistration};
            use swarm_kernel_core::ids::{OperatorId, ProjectId, SwarmId, TeamId};
            use swarm_kernel_core::lineage::LifecycleWrite;
            use swarm_kernel_core::traits::{NewSwarm, StoreError, SwarmRecord, WallMs};
            let mut h = harness::<S>(&fixture());
            let op: OperatorId = OP.parse().unwrap();
            let epoch = h
                .service
                .store()
                .principal(&PrincipalRef::Operator(op))
                .unwrap()
                .unwrap()
                .epoch;
            let write = |n: u128, epoch: Option<u64>| {
                let swarm = SwarmId::from_u128(100 + n);
                let mut w = LifecycleWrite::new(swarm, WallMs(5), 0);
                w.create = Some(Box::new(NewSwarm {
                    swarm: SwarmRecord {
                        swarm_id: swarm,
                        project_id: ProjectId::from_u128(100 + n),
                        locator: format!("loc-{n}"),
                        team_id: TeamId::parse("t").unwrap(),
                    },
                    authority: AuthorityRecord::created(
                        swarm,
                        WallMs(5),
                        CreatedRegistration::default(),
                    ),
                    operator: op,
                    credential_epoch: epoch,
                }));
                w.audit.push(AuditEvent {
                    kind: "test",
                    detail: String::new(),
                });
                w
            };
            let stale = epoch.checked_add(1).unwrap();
            let store = h.service.store_mut();
            assert_eq!(
                store.commit_lifecycle(write(1, Some(stale))),
                Err(StoreError::Revoked)
            );
            assert_eq!(store.commit_lifecycle(write(2, Some(epoch))), Ok(()));
            assert_eq!(swarms(&h), 2);
        }
        check::<MemoryStore>();
        check::<SqliteStore>();
    }

    /// Crash points (ATK-016 for `swarm.create`): a fault at every point of the
    /// creation's transaction leaves no Swarm, scope, policy, intent, audit row or
    /// stored operation; the consumed grant stays consumed, and a retry with a
    /// second grant for the same request commits.
    #[test]
    fn a_crash_anywhere_in_the_create_write_leaves_nothing() {
        fn check<S: FixtureStore>(points: &[&'static str]) {
            for point in points {
                let mut f = fixture();
                let p = params("op-c", "team-a", json!([create_entry("alice", "paseo")]));
                grant(&mut f, "operator", &p);
                grant(&mut f, "operator", &p);
                let mut h = harness::<S>(&f);
                let before = count(&h, "operator.grant.consumed");
                h.faults.arm(point, 1);
                let crashed = call(&mut h, "operator", &p);
                assert!(crashed.code().is_some(), "{point}: {crashed:?}");
                assert_eq!(swarms(&h), 1, "{point}");
                assert_eq!(count(&h, "swarm.created"), 0, "{point}");
                assert_eq!(count(&h, "operator.grant.consumed"), before + 1, "{point}");
                let retried = call(&mut h, "operator", &p);
                assert!(retried.ok().is_some(), "{point}: {retried:?}");
                assert_eq!(swarms(&h), 2, "{point}");
                assert_eq!(count(&h, "swarm.created"), 1, "{point}");
            }
        }
        use swarm_kernel_store::points as sql;
        check::<MemoryStore>(&[swarm_kernel_testkit::store::points::LIFECYCLE]);
        check::<SqliteStore>(&[
            sql::LIFECYCLE,
            sql::LIFECYCLE_AFTER_CREATE,
            sql::LIFECYCLE_AFTER_CAS,
            sql::LIFECYCLE_AFTER_ROWS,
            sql::LIFECYCLE_AFTER_DELIVERIES,
            sql::LIFECYCLE_COMMIT,
        ]);
    }

    /// Lead #224: the revocation tick covers a created Swarm (`kernel`,
    /// `mode_revision` 0): after its driver principal is revoked, the next tick
    /// drops the attachment, and the driver holds no lease there.
    #[test]
    fn the_revocation_tick_covers_created_swarms() {
        fn check<S: FixtureStore>() {
            let mut f = fixture();
            let p = params("op-c", "team-a", json!([create_entry("alice", "paseo")]));
            grant(&mut f, "operator", &p);
            let mut h = harness::<S>(&f);
            let created = call(&mut h, "operator", &p);
            let swarm = created.ok().unwrap()["swarm_id"].clone();
            let d = h.caller("driver_a").unwrap().on(ConnectionId(2));
            let attach = h.call_at(
                &d,
                Version::V0_3,
                "driver.attach",
                &json!({"swarm_id": swarm, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": "op-a"}),
            );
            assert!(attach.ok().is_some(), "{attach:?}");
            let leased = h.call_at(
                &d,
                Version::V0_3,
                "driver.intents",
                &json!({"swarm_id": swarm}),
            );
            assert_eq!(
                leased.ok().unwrap()["intents"].as_array().map(Vec::len),
                Some(1)
            );
            let drv: swarm_kernel_core::ids::DriverId = DRV.parse().unwrap();
            let id: swarm_kernel_core::ids::SwarmId = swarm.as_str().unwrap().parse().unwrap();
            let states = |h: &Harness<S>| -> Vec<String> {
                swarm_kernel_core::lineage::LifecycleStore::open_intents(h.service.store(), &id)
                    .unwrap()
                    .iter()
                    .map(|i| format!("{:?}", i.state))
                    .collect()
            };
            assert_eq!(states(&h), ["Dispatching"]);
            h.tick().unwrap();
            assert_eq!(states(&h), ["Dispatching"], "a tick alone keeps the lease");
            h.service
                .revoke_principal(&PrincipalRef::Driver(drv))
                .unwrap();
            h.tick().unwrap();
            // The lease lapsed: the effect may have happened, so the intent is
            // `uncertain` (SPEC §14.7), not leased to the revoked driver.
            assert_eq!(states(&h), ["Uncertain"]);
        }
        check::<MemoryStore>();
        check::<SqliteStore>();
    }
}
