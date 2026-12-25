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
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "other": {"kind": "operator", "id": OP2, "scopes": [], "capabilities": ["ext.paseo"]},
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
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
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
                {"name": "mode_get", "caller": "operator", "method": "paseo.swarm.mode.get",
                    "params": {"swarm_id": SWARM}},
                {"name": "begin", "caller": "operator", "method": "paseo.swarm.mode.begin",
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
                {"name": "handback", "caller": "operator", "method": "paseo.swarm.handback.get",
                    "params": {"swarm_id": SWARM, "handback_id": "hbk_0123456789ABCDEFGHJKMNPQRS",
                        "part": "header"}},
                {"name": "placement", "caller": "operator", "method": "paseo.placement.change",
                    "params": {"swarm_id": SWARM, "operation_id": "op-p",
                        "expected_placement_revision": 1,
                        "placement": {"project_ref": "p", "workspace_ref": "w"}, "rebind": []}},
                {"name": "register", "caller": "operator", "method": "paseo.swarm.register",
                    "params": {"locator": "fixture-locator-0", "team_id": "fixture-team",
                        "operation_id": "op-r"}},
                {"name": "windows", "caller": "operator", "method": "paseo.shadow.windows",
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
    use swarm_kernel_server::caller::{Caller, ConnectionId};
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

    /// Lead #342, on both stores: neither writer gives a locator a second Project,
    /// whatever its caller read before; with the locator's own Project both commit.
    #[test]
    fn a_locator_never_gets_a_second_project() {
        fn check<S: FixtureStore>() {
            use swarm_kernel_core::authority::{AuthorityRecord, CreatedRegistration};
            use swarm_kernel_core::ids::{OperatorId, ProjectId, SwarmId, TeamId};
            use swarm_kernel_core::lineage::LifecycleWrite;
            use swarm_kernel_core::traits::{
                NewSwarm, OperationKey, OperationRecord, StoreError, SwarmRecord, WallMs,
            };
            let mut h = harness::<S>(&fixture());
            let op: OperatorId = OP.parse().unwrap();
            let record = |n: u128, project: u128| SwarmRecord {
                swarm_id: SwarmId::from_u128(100 + n),
                project_id: ProjectId::from_u128(project),
                locator: "loc-new".to_owned(),
                team_id: TeamId::parse(&format!("t{n}")).unwrap(),
            };
            let register = |store: &mut S, n: u128, project: u128| {
                let operation = OperationRecord {
                    key: OperationKey {
                        principal: PrincipalRef::Operator(op),
                        method: "paseo.swarm.register",
                        operation_id: format!("op-{n}").parse().unwrap(),
                    },
                    params_digest: [0; 32],
                    request_digest: None,
                    result: b"{}".to_vec(),
                    at: WallMs(5),
                    auth: None,
                };
                let who = PrincipalRef::Operator(op);
                store.register_swarm(record(n, project), None, who, operation)
            };
            let create = |store: &mut S, n: u128, project: u128| {
                let swarm = record(n, project);
                let id = swarm.swarm_id;
                let mut w = LifecycleWrite::new(id, WallMs(5), 0);
                w.create = Some(Box::new(NewSwarm {
                    swarm,
                    authority: AuthorityRecord::created(
                        id,
                        WallMs(5),
                        CreatedRegistration::default(),
                    ),
                    operator: op,
                    credential_epoch: None,
                }));
                store.commit_lifecycle(w)
            };
            let store = h.service.store_mut();
            assert_eq!(register(store, 1, 7), Ok(()));
            assert_eq!(register(store, 2, 8), Err(StoreError::Conflict));
            assert_eq!(create(store, 3, 8), Err(StoreError::Conflict));
            assert_eq!(register(store, 2, 7), Ok(()));
            assert_eq!(create(store, 3, 7), Ok(()));
            assert_eq!(swarms(&h), 4);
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

    /// Lead #215 item 8, #286: a Swarm made by `swarm.create` carries a whole
    /// exchange without Paseo. Its plan creates alice (`paseo`) and bob
    /// (`acme.chat`, a kind no part of the kernel knows); two fake drivers, one per
    /// kind, attach, each leases only the `create` of its own kind and binds it; then
    /// alice sends to bob, and only bob's driver leases the delivery, with bob's
    /// binding, and settles it.
    #[test]
    fn a_created_swarm_routes_between_two_drivers_of_different_kinds() {
        fn check<S: FixtureStore>(store: &str) {
            const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
            let mut f = fixture();
            f["principals"]["driver_b"] = json!({"kind": "driver", "id": DRV_B,
                "scopes": [], "operator": OP, "capabilities": ["ack", "lifecycle"]});
            let p = params(
                "op-c",
                "team-a",
                json!([
                    create_entry("alice", "paseo"),
                    create_entry("bob", "acme.chat")
                ]),
            );
            grant(&mut f, "operator", &p);
            let mut h = harness::<S>(&f);
            let created = call(&mut h, "operator", &p);
            let swarm = created.ok().unwrap()["swarm_id"].clone();
            let a = h.caller("driver_a").unwrap().on(ConnectionId(1));
            let b = h.caller("driver_b").unwrap().on(ConnectionId(2));
            let ask = |h: &mut Harness<S>, c: &Caller, method: &str, p: Value| {
                let r = h.call_at(c, Version::V0_3, method, &p);
                r.ok()
                    .cloned()
                    .unwrap_or_else(|| panic!("{store}: {method}: {r:?}"))
            };
            let mut sessions = Vec::new();
            for (c, kind, member) in [(&a, "paseo", "alice"), (&b, "acme.chat", "bob")] {
                ask(
                    &mut h,
                    c,
                    "driver.attach",
                    json!({"swarm_id": swarm, "worker_generation": 1,
                        "binding_kinds": [kind], "operation_id": format!("op-a-{kind}")}),
                );
                let intents = ask(&mut h, c, "driver.intents", json!({"swarm_id": swarm}));
                let intents = intents["intents"].as_array().cloned().unwrap_or_default();
                assert_eq!(intents.len(), 1, "{store}: {kind}: {intents:?}");
                assert_eq!(intents[0]["member_id"], json!(member), "{store}");
                let bound = ask(
                    &mut h,
                    c,
                    "session.bind",
                    json!({"swarm_id": swarm, "member_id": member,
                        "binding": {"kind": kind, "handle": format!("{kind}-{member}")},
                        "operation_id": format!("op-b-{member}"),
                        "intent_id": intents[0]["intent_id"]}),
                );
                sessions.push(bound["session"].clone());
            }
            let alice = sessions[0].clone();
            let sent = ask(
                &mut h,
                &a,
                "message.send",
                json!({"swarm_id": swarm,
                    "from": {"session_id": alice["session_id"], "epoch": alice["epoch"]},
                    "to": "bob", "thread_id": "t", "summary": "s", "body": "hello bob",
                    "idempotency_key": "k1"}),
            );
            let delivery = sent["delivery_id"].clone();
            let none = ask(&mut h, &a, "driver.lease", json!({"max": 8}));
            assert_eq!(none["leases"], json!([]), "{store}");
            let leased = ask(&mut h, &b, "driver.lease", json!({"max": 8}));
            let lease = &leased["leases"][0];
            assert_eq!(lease["delivery_id"], delivery, "{store}");
            assert_eq!(lease["recipient"]["member_id"], json!("bob"), "{store}");
            assert_eq!(
                lease["recipient"]["binding"],
                json!({"kind": "acme.chat", "handle": "acme.chat-bob"}),
                "{store}"
            );
            assert_eq!(lease["message"]["body"], json!("hello bob"), "{store}");
            let settled = ask(
                &mut h,
                &b,
                "driver.report",
                json!({"delivery_id": delivery, "lease_epoch": lease["lease_epoch"],
                    "outcome": {"kind": "handed_off"}}),
            );
            assert_eq!(settled["state"], json!("handed_off"), "{store}");
        }
        check::<MemoryStore>("memory");
        check::<SqliteStore>("sqlite");
    }

    /// Verifier #319: another connection commits a Swarm with the same natural key
    /// (`loc-1`, `team-a`) after this request's checks, while its write waits.
    /// The answer is the one the checks would have given: in the caller's scopes,
    /// `swarm.create` gets `conflict`/`swarm_exists` with that Swarm's id and
    /// `paseo.swarm.register` gets it with `created: false`; outside them, both get
    /// `not_found` without data, as for any Swarm the caller may not see. Never a
    /// bare `conflict`. SQLite only (two connections); a hook, no sleeps.
    mod natural_key_race {
        use std::sync::{Arc, Mutex};

        use serde_json::{Value, json};
        use swarm_kernel_core::ids::{OperatorId, ProjectId, SwarmId};
        use swarm_kernel_core::traits::{
            ControlStore, NoFaults, OperationKey, OperationRecord, PrincipalRef, WallMs,
        };
        use swarm_kernel_proto::handshake::Version;
        use swarm_kernel_server::caller::ConnectionId;
        use swarm_kernel_store::{SqliteStore, points};
        use swarm_kernel_testkit::harness::{Harness, Response};
        use swarm_kernel_testkit::vectors::authority_harness;

        use super::{OP, OP2, create_entry, fixture, grant, params};

        const RACER: u128 = 0x5eed;

        fn racer() -> SwarmId {
            SwarmId::from_u128(RACER)
        }

        /// At the first check of `at`, another connection registers the natural
        /// key for `owner` (it is then in `owner`'s scopes).
        fn race(h: &Harness<SqliteStore>, at: &'static str, owner: &str) -> Arc<Mutex<bool>> {
            race_for(h, at, owner, "team-a")
        }

        /// As [`race`], with the team the other connection registers at `loc-1`.
        fn race_for(
            h: &Harness<SqliteStore>,
            at: &'static str,
            owner: &str,
            team: &'static str,
        ) -> Arc<Mutex<bool>> {
            let dir = h.service.store().dir().unwrap().to_owned();
            let owner: OperatorId = owner.parse().unwrap();
            let done = Arc::new(Mutex::new(false));
            let flag = done.clone();
            h.faults.hook(at, move || {
                let mut store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
                let record = swarm_kernel_core::traits::SwarmRecord {
                    swarm_id: racer(),
                    project_id: ProjectId::from_u128(RACER),
                    locator: "loc-1".to_owned(),
                    team_id: team.parse().unwrap(),
                };
                let op = OperationRecord {
                    key: OperationKey {
                        principal: PrincipalRef::Operator(owner),
                        method: "paseo.swarm.register",
                        operation_id: "op-racer".parse().unwrap(),
                    },
                    params_digest: [0; 32],
                    request_digest: None,
                    result: b"{}".to_vec(),
                    at: WallMs(1_700_000_000_000),
                    auth: None,
                };
                store
                    .register_swarm(record, None, PrincipalRef::Operator(owner), op)
                    .unwrap();
                *flag.lock().unwrap() = true;
            });
            done
        }

        fn call(h: &mut Harness<SqliteStore>, method: &str, p: &Value) -> Response {
            let c = h.caller("operator").unwrap().on(ConnectionId(1));
            h.call_at(&c, Version::V0_3, method, p)
        }

        fn error(r: &Response) -> Value {
            serde_json::from_slice::<Value>(&r.raw).unwrap()["error"].clone()
        }

        fn swarm_ids(h: &Harness<SqliteStore>) -> Vec<SwarmId> {
            h.service
                .store()
                .swarms()
                .unwrap()
                .into_iter()
                .map(|s| s.swarm_id)
                .collect()
        }

        fn create_case(owner: &str) -> (Response, Harness<SqliteStore>) {
            let mut f = fixture();
            let p = params("op-c", "team-a", json!([create_entry("alice", "paseo")]));
            grant(&mut f, "operator", &p);
            let mut h = authority_harness::<SqliteStore>(&f).unwrap();
            let done = race(&h, points::LIFECYCLE, owner);
            let r = call(&mut h, "swarm.create", &p);
            assert!(*done.lock().unwrap(), "the other connection ran");
            (r, h)
        }

        #[test]
        fn a_create_that_loses_the_race_in_scope_gets_swarm_exists() {
            let (r, h) = create_case(OP);
            let e = error(&r);
            assert_eq!(e["code"], json!("conflict"), "{e}");
            assert_eq!(e["data"]["reason"], json!("swarm_exists"), "{e}");
            assert_eq!(e["data"]["swarm_id"], json!(racer().to_string()), "{e}");
            assert_eq!(swarm_ids(&h).len(), 2, "the fixture Swarm and the racer");
        }

        #[test]
        fn a_create_that_loses_the_race_out_of_scope_gets_not_found() {
            let (r, h) = create_case(OP2);
            let e = error(&r);
            assert_eq!(e["code"], json!("not_found"), "{e}");
            assert!(e.get("data").is_none(), "{e}");
            assert_eq!(swarm_ids(&h).len(), 2);
        }

        /// The other connection wrote the first Swarm of this locator, for another
        /// team: the request creates its own Swarm in that Project, whoever owns it
        /// (as without the race, Lead #342).
        #[test]
        fn a_race_for_another_team_of_the_locator_gives_one_project() {
            let project = json!(ProjectId::from_u128(RACER).to_string());
            for (method, at) in [
                ("swarm.create", points::LIFECYCLE),
                ("paseo.swarm.register", points::REGISTER_SWARM),
            ] {
                for owner in [OP, OP2] {
                    let mut f = fixture();
                    let p = if method == "swarm.create" {
                        params("op-c", "team-a", json!([create_entry("alice", "paseo")]))
                    } else {
                        json!({"locator": "loc-1", "team_id": "team-a", "operation_id": "op-reg"})
                    };
                    grant(&mut f, "operator", &p);
                    f["grants"][0]["method"] = json!(method);
                    f["grants"][0]["request"]["method"] = json!(method);
                    let mut h = authority_harness::<SqliteStore>(&f).unwrap();
                    let done = race_for(&h, at, owner, "team-b");
                    let r = call(&mut h, method, &p);
                    assert!(*done.lock().unwrap(), "the other connection ran");
                    let ok = r.ok().unwrap_or_else(|| panic!("{method} {owner}: {r:?}"));
                    assert_eq!(ok["project_id"], project, "{method} {owner}");
                    assert_ne!(ok["swarm_id"], json!(racer().to_string()));
                    let id: SwarmId = ok["swarm_id"].as_str().unwrap().parse().unwrap();
                    let stored = h.service.store().swarm(&id).unwrap().unwrap();
                    assert_eq!(json!(stored.project_id.to_string()), project);
                    assert_eq!(swarm_ids(&h).len(), 3, "fixture, racer and this one");
                }
            }
        }

        fn register_case(owner: &str) -> (Response, Harness<SqliteStore>) {
            let p = json!({"locator": "loc-1", "team_id": "team-a", "operation_id": "op-reg"});
            let mut f = fixture();
            f["grants"] = json!([{"operator": "operator", "kind": "operation",
                "method": "paseo.swarm.register", "operation_id": "op-reg",
                "request": {"method": "paseo.swarm.register", "params": p}}]);
            let mut h = authority_harness::<SqliteStore>(&f).unwrap();
            let done = race(&h, points::REGISTER_SWARM, owner);
            let r = call(&mut h, "paseo.swarm.register", &p);
            assert!(*done.lock().unwrap(), "the other connection ran");
            (r, h)
        }

        #[test]
        fn a_register_that_loses_the_race_in_scope_gets_the_existing_swarm() {
            let (r, h) = register_case(OP);
            let ok = r.ok().unwrap_or_else(|| panic!("{r:?}"));
            assert_eq!(ok["swarm_id"], json!(racer().to_string()), "{r:?}");
            assert_eq!(ok["created"], json!(false), "{r:?}");
            assert_eq!(swarm_ids(&h).len(), 2);
        }

        #[test]
        fn a_register_that_loses_the_race_out_of_scope_gets_not_found() {
            let (r, h) = register_case(OP2);
            let e = error(&r);
            assert_eq!(e["code"], json!("not_found"), "{e}");
            assert!(e.get("data").is_none(), "{e}");
            assert_eq!(swarm_ids(&h).len(), 2);
        }

        /// Lead #334 B1: a `paseo.swarm.register` at `version` whose natural key another
        /// connection takes with a real `swarm.create` by `creator`, after the
        /// register's checks and before its write. Returns the register's error,
        /// after checking that the refused call recorded nothing and that the
        /// created Swarm is what `swarm.create` made.
        fn register_against_create(creator: &str, version: Version) -> Value {
            use swarm_kernel_core::authority::Authority;
            use swarm_kernel_core::ids::SwarmId;
            use swarm_kernel_core::traits::AuthorityStore;
            use swarm_kernel_proto::envelope::{Method, parse_params};
            use swarm_kernel_server::{Config, Service};
            use swarm_kernel_testkit::fakes::SeededRandom;
            use swarm_kernel_testkit::harness::INSTANCE;

            let reg = json!({"locator": "loc-1", "team_id": "team-a", "operation_id": "op-reg"});
            let make = params(
                "op-c",
                "team-a",
                json!([create_entry("alice", "acme.chat")]),
            );
            let mut f = fixture();
            f["grants"] = json!([{"operator": "operator", "kind": "operation",
                "method": "paseo.swarm.register", "operation_id": "op-reg",
                "request": {"method": "paseo.swarm.register", "params": reg}}]);
            grant(&mut f, creator, &make);
            let mut h = authority_harness::<SqliteStore>(&f).unwrap();
            let (dir, node, clock) = (
                h.service.store().dir().unwrap().to_owned(),
                h.node,
                h.clock.clone(),
            );
            let other = h
                .caller(creator)
                .unwrap()
                .on(ConnectionId(2))
                .at(Version::V0_3);
            let made: Arc<Mutex<Option<SwarmId>>> = Arc::new(Mutex::new(None));
            let slot = made.clone();
            h.faults.hook(points::REGISTER_SWARM, move || {
                let mut config = Config::new(node);
                config.kernel_instance = Some(INSTANCE.parse().unwrap());
                let mut second = Service::new(
                    SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap(),
                    clock.clone(),
                    Arc::new(SeededRandom::new(9)),
                    Arc::new(NoFaults),
                    config,
                )
                .unwrap();
                let p = parse_params(Method::SwarmCreate, make.as_object().unwrap().clone());
                let reply = second.handle_request(&other, Method::SwarmCreate, p.unwrap(), None);
                let created = reply.result.expect("the create committed");
                *slot.lock().unwrap() =
                    Some(created["swarm_id"].as_str().unwrap().parse().unwrap());
            });
            let c = h.caller("operator").unwrap().on(ConnectionId(1));
            let r = h.call_at(&c, version, "paseo.swarm.register", &reg);
            let made = made.lock().unwrap().take().expect("the create ran");

            let key = OperationKey {
                principal: PrincipalRef::Operator(OP.parse().unwrap()),
                method: "paseo.swarm.register",
                operation_id: "op-reg".parse().unwrap(),
            };
            let store = h.service.store();
            assert!(store.operation(&key).unwrap().is_none(), "{r:?}");
            assert_eq!(
                swarm_ids(&h).len(),
                2,
                "the fixture Swarm and the created one"
            );
            let record = store.authority(&made).unwrap().unwrap();
            assert!(record.is_created());
            assert_eq!(
                (record.authority, record.ext.mode_revision),
                (Authority::Kernel, 0)
            );

            let raced = error(&r);
            assert!(raced.is_object(), "{r:?}");
            if creator == "operator" {
                // In scope, the gate now sees the created Swarm: the same call gets
                // the same answer from it, so both passes decide alike.
                let again = h.call_at(&c, version, "paseo.swarm.register", &reg);
                assert_eq!(error(&again), raced, "the gate and the retry differ");
            }
            raced
        }

        #[test]
        fn a_register_that_loses_the_race_to_a_create_in_scope_is_refused() {
            let e = register_against_create("operator", Version::V0_3);
            assert_eq!(e["code"], json!("conflict"), "{e}");
            assert_eq!(e["data"]["reason"], json!("not_extension_swarm"), "{e}");
        }

        /// A lower session has no `paseo.swarm.register` (SPEC §15.12), so there is no
        /// race that it could lose.
        #[test]
        fn a_lower_session_has_no_register() {
            for version in [Version::V0_1, Version::V0_2] {
                let mut h = authority_harness::<SqliteStore>(&fixture()).unwrap();
                let before = swarm_ids(&h);
                let c = h.caller("operator").unwrap().on(ConnectionId(1));
                let p = json!({"locator": "loc-1", "team_id": "team-a", "operation_id": "op-reg"});
                let r = h.call_at(&c, version, "paseo.swarm.register", &p);
                assert_eq!(r.code(), Some("protocol_error"), "{version:?}");
                assert!(r.closed, "{version:?}");
                assert_eq!(swarm_ids(&h), before, "{version:?}");
            }
        }

        #[test]
        fn a_register_that_loses_the_race_to_a_create_out_of_scope_gets_not_found() {
            let e = register_against_create("other", Version::V0_3);
            assert_eq!(e["code"], json!("not_found"), "{e}");
            assert!(e.get("data").is_none(), "{e}");
        }
    }

    /// Lead #325: a concurrent replay of one `operation_id` with identical params
    /// (two connections, two grants for the same request) gets the stored result
    /// from the replay path, not a second Swarm and not a conflict.
    #[test]
    fn a_concurrent_replay_of_one_operation_id_returns_the_stored_result() {
        use std::sync::{Arc, Mutex};
        use swarm_kernel_core::traits::NoFaults;
        use swarm_kernel_proto::envelope::{Method, parse_params};
        use swarm_kernel_proto::handshake::Version;
        use swarm_kernel_server::{Config, Service};
        use swarm_kernel_store::points;
        use swarm_kernel_testkit::fakes::SeededRandom;
        use swarm_kernel_testkit::harness::INSTANCE;

        let mut f = fixture();
        let p = params("op-c", "team-a", json!([create_entry("alice", "paseo")]));
        // Two approvals for the same request: the concurrent retry consumes the
        // second one; the store conflict is answered from the operation record.
        grant(&mut f, "operator", &p);
        grant(&mut f, "operator", &p);
        let mut h = harness::<SqliteStore>(&f);
        let dir = h.service.store().dir().unwrap().to_owned();
        let node = h.node;
        let clock = h.clock.clone();
        let c2 = h
            .caller("operator")
            .unwrap()
            .on(ConnectionId(2))
            .at(Version::V0_3);
        let p2 = p.clone();
        let slot: Arc<Mutex<Option<Result<Value, String>>>> = Arc::new(Mutex::new(None));
        let out = slot.clone();
        h.faults.hook(points::LIFECYCLE, move || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            let mut cfg = Config::new(node);
            cfg.kernel_instance = Some(INSTANCE.parse().unwrap());
            let mut other = Service::new(
                store,
                clock.clone(),
                Arc::new(SeededRandom::new(9)),
                Arc::new(NoFaults),
                cfg,
            )
            .unwrap();
            let params =
                parse_params(Method::SwarmCreate, p2.as_object().unwrap().clone()).unwrap();
            let reply = other.handle_request(&c2, Method::SwarmCreate, params, None);
            *out.lock().unwrap() = Some(match reply.result {
                Ok(map) => Ok(Value::Object(map)),
                Err(e) => Err(format!("{e:?}")),
            });
        });
        let first = call(&mut h, "operator", &p);
        let first_ok = first.ok().cloned().expect("first create committed");
        let second = slot
            .lock()
            .unwrap()
            .take()
            .expect("the second request ran")
            .expect("the second request returned a result");
        assert_eq!(
            second,
            Value::Object(first_ok),
            "the concurrent replay returned another result"
        );
        assert_eq!(swarms(&h), 2, "only the fixture Swarm and the created one");
        assert_eq!(count(&h, "swarm.created"), 1);
        assert_eq!(count(&h, "operator.grant.consumed"), 2);
    }
}
