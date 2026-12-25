//! Attacks on `session.open` and pull-only sessions (SPEC §15.4, verifier, H1-4): races
//! with a revocation from another process, a failure at every write point, plans that move
//! the member to a driver, work under way at the replaced session, reports of a driver
//! about a session it has no part in, and operators against each other. Without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel_core::binding::SessionOwner;
    use swarm_kernel_core::credential::CredentialState;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_core::lineage::{IntentKind, IntentState};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{
        AuthorityStore as _, NoFaults, OutboxStore as _, PrincipalRef, SessionRecord, WallMs,
    };
    use swarm_kernel_proto::handshake::Version;

    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    use swarm_kernel_core::lineage::LifecycleStore as _;
    const OPEN: &str = "session.open";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const REGISTERED: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// Every backend runs `$body`.
    macro_rules! both {
        ($($name:ident),+ $(,)?) => {$(
            #[test]
            fn $name() {
                bodies::$name::<MemoryStore>();
                bodies::$name::<SqliteStore>();
            }
        )+};
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A created Swarm: `driver` owns lead's and alice's sessions, bob and carol have
    /// none; kid is `admitted` under lead since `NOW`.
    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(&["lead", "alice", "bob", "carol"]),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, REGISTERED]},
                "second": {"kind": "operator", "id": OP2, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP2,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {
                SWARM: {"origin": "created", "authority": "kernel", "native_mode": "off"},
                REGISTERED: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1}],
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "provider": "codex",
                "depth": 1, "state": "admitted", "admitted_at_ms": NOW,
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "grants": []
        })
    }

    fn policy(members: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "boss"}))
            .collect();
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"},
                {"capability": "files.read", "scope": ["a"]}]}],
            "members": members,
            "concurrency": {"pools": {"codex": 1}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_pools": ["codex"]}})
    }

    fn intent(kind: &str, member: &str) -> Value {
        let mut i = json!({"intent_id": INTENT, "kind": kind, "member_id": member,
            "origin": "apply", "replay_key": "rk", "launch_digest": digest("bb"),
            "prompt_digest": digest("cc")});
        if kind != "create" {
            i["expected_session"] = json!({"session_id": ALICE, "epoch": 1});
        }
        i
    }

    fn harness<S: FixtureStore>(intents: Value) -> Harness<S> {
        let mut f = fixture();
        f["intents"] = intents;
        harness_of(&f)
    }

    fn harness_of<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).expect("harness");
        let r = call(
            &mut h,
            "driver",
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "att"}),
        );
        ok(&r);
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).expect("caller").on(ConnectionId(1));
        h.call_at(&c, Version::V0_3, method, p)
    }

    /// Approves exactly this call for `who`, as `operator approve` does.
    fn approve<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value, n: u8) {
        let params = p.as_object().expect("params");
        let grant = Grant {
            grant_id: GrantId::from_bytes([n; 32]),
            principal: h.caller(who).expect("caller").operator_id().expect("op"),
            node: h.node,
            instance: h.service.config().kernel_instance.expect("instance"),
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: Some(p["swarm_id"].as_str().expect("swarm").parse().expect("id")),
            operation_id: Some(p["operation_id"].as_str().expect("op").parse().expect("id")),
            request_digest: Some(
                swarm_kernel_proto::canonical::request_digest_bytes(method, params)
                    .expect("digest"),
            ),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: WallMs(h.wall()),
            expires_at: WallMs(h.wall().saturating_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).expect("grant");
    }

    trait Wall {
        fn wall(&self) -> u64;
    }

    impl<S: FixtureStore> Wall for Harness<S> {
        fn wall(&self) -> u64 {
            use swarm_kernel_core::traits::Clock as _;
            self.clock.wall().0
        }
    }

    fn params(member: &str, expected: &Value, n: u8) -> Value {
        json!({"swarm_id": SWARM, "member_id": member, "expected_session": expected,
            "operation_id": format!("open-{n}")})
    }

    fn with(mut p: Value, key: &str, v: Value) -> Value {
        p[key] = v;
        p
    }

    /// Approved and called by `operator`.
    fn open<S: FixtureStore>(h: &mut Harness<S>, p: &Value, n: u8) -> Response {
        approve(h, "operator", OPEN, p, n);
        call(h, "operator", OPEN, p)
    }

    fn ok(r: &Response) -> Value {
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    fn error(r: &Response) -> (String, Option<String>) {
        assert!(r.ok().is_none(), "{r:?}");
        let e = serde_json::from_slice::<Value>(&r.raw).expect("json")["error"].clone();
        (
            e["code"].as_str().expect("code").to_owned(),
            e["data"]["reason"].as_str().map(str::to_owned),
        )
    }

    fn refused(code: &str, reason: &str) -> (String, Option<String>) {
        (code.to_owned(), Some(reason.to_owned()))
    }

    fn alice() -> Value {
        json!({"session_id": ALICE, "epoch": 1})
    }

    fn current<S: FixtureStore>(h: &Harness<S>, member: &str) -> Option<SessionRecord> {
        let member = member.parse().expect("member");
        let store = h.service.store();
        store.current_session(&h.swarm, &member).expect("read")
    }

    fn stored<S: FixtureStore>(h: &Harness<S>, id: &str) -> SessionRecord {
        let id = id.parse().expect("session");
        h.service.store().session(&id).expect("read").expect("row")
    }

    fn kinds<S: FixtureStore>(h: &Harness<S>) -> Vec<(IntentKind, IntentState)> {
        let open = h.service.store().open_intents(&h.swarm).expect("read");
        open.iter().map(|i| (i.kind, i.state)).collect()
    }

    fn credential<S: FixtureStore>(h: &Harness<S>, result: &Value) -> CredentialState {
        let id: CredentialId = result["credential_id"]
            .as_str()
            .expect("credential")
            .parse()
            .expect("id");
        let store = h.service.store();
        store.credential(&id).expect("read").expect("row").state
    }

    /// The caller the transport builds for the credential in `result`.
    fn session(result: &Value) -> Caller {
        let id = result["credential_id"].as_str().expect("credential");
        let mut c = Caller::session(id.parse().expect("id"), SWARM.parse().expect("swarm"));
        c.credential_epoch = Some(1);
        c
    }

    fn act<S: FixtureStore>(h: &mut Harness<S>, c: &Caller, method: &str, p: &Value) -> Response {
        h.call_at(c, Version::V0_3, method, p)
    }

    fn send(to: &str, key: &str) -> Value {
        json!({"to": to, "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key})
    }

    fn lead_sends<S: FixtureStore>(h: &mut Harness<S>, to: &str, key: &str) -> Value {
        let p = with(
            with(send(to, key), "swarm_id", json!(SWARM)),
            "from",
            json!({"session_id": LEAD, "epoch": 1}),
        );
        ok(&call(h, "driver", "message.send", &p))
    }

    fn audits<S: FixtureStore>(h: &Harness<S>, kind: &str) -> Vec<String> {
        let rows = h.service.store().audit_details();
        rows.into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, d)| d)
            .collect()
    }

    fn second_service(
        h: &Harness<SqliteStore>,
        seed: u64,
    ) -> impl FnMut() -> Service<SqliteStore> + use<> {
        let dir = h.service.store().dir().expect("dir").to_owned();
        let (clock, node) = (h.clock.clone(), h.node);
        let instance = h.service.config().kernel_instance;
        move || {
            let mut c = Config::new(node);
            c.kernel_instance = instance;
            Service::new(
                SqliteStore::open(&dir, Arc::new(NoFaults)).expect("store"),
                clock.clone(),
                Arc::new(SeededRandom::new(seed)),
                Arc::new(NoFaults),
                c,
            )
            .expect("service")
        }
    }
    fn op1() -> PrincipalRef {
        PrincipalRef::Operator(OP.parse().expect("op"))
    }

    /// the calling operator is revoked by another process after the checks.
    #[test]
    fn revoked_caller_opens_nothing() {
        for cred in [false, true] {
            for member in ["bob", "alice"] {
                let mut h = harness::<SqliteStore>(json!([]));
                let exp = if member == "alice" {
                    alice()
                } else {
                    Value::Null
                };
                let mut p = params(member, &exp, 1);
                if cred {
                    p["credential"] = json!({});
                }
                approve(&mut h, "operator", OPEN, &p, 1);
                let mut other = second_service(&h, 7);
                h.faults.hook(points::LIFECYCLE, move || {
                    other().revoke_principal(&op1()).expect("revoked");
                });
                let r = call(&mut h, "operator", OPEN, &p);
                assert!(h.faults.hits(points::LIFECYCLE) > 0);
                assert_eq!(error(&r).0, "unauthenticated", "{r:?}");
                assert!(audits(&h, "session.opened").is_empty());
                assert!(audits(&h, "credential.issued").is_empty());
                let c = current(&h, member);
                assert_eq!(c.is_some(), member == "alice");
                if let Some(c) = c {
                    assert_eq!(c.epoch.get(), 1);
                }
            }
        }
    }

    /// the revocation holds the write lock from its first read, so an open from
    /// another process cannot land behind its plan.
    #[test]
    fn no_open_lands_behind_a_revocation() {
        let mut h = harness::<SqliteStore>(json!([]));
        let dir = h.service.store().dir().expect("dir").to_owned();
        let model = stored(&h, ALICE);
        let done = Arc::new(AtomicU32::new(0));
        let d = done.clone();
        h.faults.hook(points::PRINCIPAL, move || {
            let mut other = SqliteStore::open(&dir, Arc::new(NoFaults)).expect("store");
            other.set_busy_timeout_ms(0).expect("timeout");
            let id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().expect("id");
            let s = SessionRecord {
                session_id: id,
                member: "bob".parse().expect("m"),
                owner: SessionOwner::Operator(OP.parse().expect("op")),
                binding: swarm_kernel_core::binding::pull_only_binding_bytes(&id),
                ..model
            };
            let rev = other
                .authority(&s.swarm)
                .expect("a")
                .expect("row")
                .lineage_revision;
            let mut w = swarm_kernel_core::lineage::LifecycleWrite::new(s.swarm, WallMs(NOW), rev);
            w.session = Some(s);
            assert!(other.commit_lifecycle(w).is_err());
            d.fetch_add(1, Ordering::SeqCst);
        });
        let r = h.service.revoke_principal(&op1()).expect("revoked");
        assert_eq!(done.load(Ordering::SeqCst), 1);
        assert!(r.0.unsettled.is_empty());
        assert!(current(&h, "bob").is_none());
    }

    /// Lead #438, V2: a session that another store commits between the check and the write
    /// gets the answer of the check, against absence and against a named session. The
    /// session that won stays, and no credential is left.
    #[test]
    fn an_open_that_loses_gets_the_answer_of_the_check() {
        for (member, expected, epoch) in [
            ("bob", Value::Null, 1),
            ("alice", alice(), 2),
            // Only admitted: the session that wins activates the member too (Lead #458, M1).
            ("kid", Value::Null, 1),
        ] {
            let mut h = harness::<SqliteStore>(json!([]));
            let dir = h.service.store().dir().expect("dir").to_owned();
            let model = stored(&h, ALICE);
            let done = Arc::new(AtomicU32::new(0));
            let d = done.clone();
            let winner = "sess_7123456789ABCDEFGHJKMNPQRS";
            h.faults.hook(points::LIFECYCLE, move || {
                if d.fetch_add(1, Ordering::SeqCst) > 0 {
                    return;
                }
                let mut other = SqliteStore::open(&dir, Arc::new(NoFaults)).expect("store");
                let id = winner.parse().expect("id");
                let member = member.parse().expect("member");
                let s = SessionRecord {
                    session_id: id,
                    member,
                    epoch: swarm_kernel_core::ids::Epoch::new(epoch).expect("epoch"),
                    owner: SessionOwner::Operator(OP.parse().expect("op")),
                    binding: swarm_kernel_core::binding::pull_only_binding_bytes(&id),
                    ..model.clone()
                };
                let row = other.authority(&s.swarm).expect("a").expect("row");
                let mut w = swarm_kernel_core::lineage::LifecycleWrite::new(
                    s.swarm,
                    WallMs(NOW),
                    row.lineage_revision,
                );
                if let Some(mut kid) = other.latest_lineage(&s.swarm, &s.member).expect("lineage") {
                    kid.state = swarm_kernel_core::lineage::LineageState::Active;
                    kid.activated_at = Some(WallMs(NOW));
                    kid.activated_epoch = Some(epoch);
                    w.lineage.push(kid);
                    w.raise_lineage().expect("revision");
                }
                w.session = Some(s);
                other.commit_lifecycle(w).expect("the other wins");
            });
            let p = with(params(member, &expected, 1), "credential", json!({}));
            let e = error(&open(&mut h, &p, 1));
            assert!(done.load(Ordering::SeqCst) > 0);
            assert_eq!(e, refused("conflict", "revision_mismatch"), "{member}");
            let now = current(&h, member).expect("session");
            assert_eq!(now.session_id.to_string(), winner, "{member}");
            let left = h.service.store().audit_details();
            assert!(
                left.iter().flatten().all(|a| a.0 != "credential.issued"),
                "{left:?}"
            );
        }
    }

    /// a failure at every write point leaves everything but the approval.
    #[test]
    fn a_crash_at_any_point_changes_nothing() {
        for point in [
            points::LIFECYCLE,
            points::LIFECYCLE_AFTER_CAS,
            points::LIFECYCLE_AFTER_ROWS,
            points::BIND_AFTER_EPOCH,
            points::LIFECYCLE_AFTER_DELIVERIES,
            points::LIFECYCLE_COMMIT,
        ] {
            let mut h = harness::<SqliteStore>(json!([intent("reset", "alice")]));
            let q = json!({"swarm_id": SWARM, "session": alice()});
            let old = ok(&call(&mut h, "driver", "session.credential.issue", &q));
            lead_sends(&mut h, "alice", "k");
            let l = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 8})));
            assert_eq!(l["leases"].as_array().expect("l").len(), 1, "{l}");
            let p = with(params("alice", &alice(), 1), "credential", json!({}));
            approve(&mut h, "operator", OPEN, &p, 1);
            let before = h.faults.hits(point);
            h.faults.arm(point, 1);
            let r = call(&mut h, "operator", OPEN, &p);
            assert!(h.faults.hits(point) > before, "{point}");
            assert_eq!(error(&r).0, "internal", "{point} {r:?}");
            assert_eq!(credential(&h, &old), CredentialState::Live, "{point}");
            assert_eq!(
                kinds(&h),
                [(IntentKind::Reset, IntentState::Pending)],
                "{point}"
            );
            assert_eq!(current(&h, "alice").expect("a").epoch.get(), 1);
            assert!(
                audits(&h, "session.opened").is_empty()
                    && audits(&h, "delivery.stranded").is_empty()
            );
            let store = h.service.store();
            assert_eq!(
                store
                    .deliveries_in(&h.swarm, &[DeliveryState::Dispatching])
                    .expect("d")
                    .len(),
                1
            );
            // The approval is used; the same request asks again.
            assert_eq!(
                error(&call(&mut h, "operator", OPEN, &p)).1.as_deref(),
                Some("approval_required")
            );
        }
    }

    mod bodies {
        use super::*;

        /// a gated plan's reset to a driver kind replaces a pull-only session for good.
        pub fn plan_reset_moves_to_a_driver<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let r = ok(&open(
                &mut h,
                &with(params("bob", &Value::Null, 1), "credential", json!({})),
                1,
            ));
            lead_sends(&mut h, "bob", "k1");
            let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                "policy": policy(&["lead", "alice", "bob", "carol"]), "operation_id": "c",
                "plan": [{"action": "reset", "member_id": "bob", "replay_key": "rk-b", "binding_kind": "paseo",
                    "expected_session": r["session"], "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]});
            approve(&mut h, "operator", "policy.commit", &p, 9);
            ok(&call(&mut h, "operator", "policy.commit", &p));
            assert_eq!(credential(&h, &r), CredentialState::Live);
            let w = ok(&call(
                &mut h,
                "driver",
                "driver.intents",
                &json!({"swarm_id": SWARM}),
            ));
            let i = &w["intents"][0];
            assert_eq!(i["kind"], "reset", "{w}");
            let b = json!({"swarm_id": SWARM, "member_id": "bob", "binding": {"kind": "paseo", "agent_id": "nb"},
                "operation_id": "b", "intent_id": i["intent_id"]});
            ok(&call(&mut h, "driver", "session.bind", &b));
            assert!(matches!(
                credential(&h, &r),
                CredentialState::Revoked { .. }
            ));
            assert_eq!(kinds(&h), []);
            let e = error(&act(&mut h, &session(&r), "session.info", &json!({})));
            assert_eq!(e.0, "unauthenticated");
            let l = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 8})));
            assert_eq!(l["leases"].as_array().expect("l").len(), 1, "{l}");
            // The operator no longer ends it, and an open replaces it with an archive.
            let end = json!({"swarm_id": SWARM, "session": r["session"], "reason": "lost", "operation_id": "e"});
            let r = ok(&call(&mut h, "operator", "session.end", &end));
            assert_eq!(r, json!({"ended": false}));
            assert!(current(&h, "bob").expect("bob").ended.is_none());
        }

        /// an open between that plan and its bind makes the intent stale.
        pub fn open_supersedes_a_plan_reset<S: FixtureStore>() {
            for leased in [false, true] {
                let mut h = harness::<S>(json!([]));
                let r = ok(&open(&mut h, &params("bob", &Value::Null, 1), 1));
                let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                    "policy": policy(&["lead", "alice", "bob", "carol"]), "operation_id": "c",
                    "plan": [{"action": "reset", "member_id": "bob", "replay_key": "rk-b", "binding_kind": "paseo",
                        "expected_session": r["session"], "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]});
                approve(&mut h, "operator", "policy.commit", &p, 9);
                ok(&call(&mut h, "operator", "policy.commit", &p));
                if leased {
                    ok(&call(
                        &mut h,
                        "driver",
                        "driver.intents",
                        &json!({"swarm_id": SWARM}),
                    ));
                    let e = error(&open(&mut h, &params("bob", &r["session"], 2), 2));
                    assert_eq!(e, refused("conflict", "member_busy"));
                    // Ending it by its operator settles the leased reset with a cleanup.
                    let end = json!({"swarm_id": SWARM, "session": r["session"], "reason": "lost", "operation_id": "e"});
                    ok(&call(&mut h, "operator", "session.end", &end));
                    assert_eq!(kinds(&h), [(IntentKind::Cleanup, IntentState::Pending)]);
                    let w = ok(&call(
                        &mut h,
                        "driver",
                        "driver.intents",
                        &json!({"swarm_id": SWARM}),
                    ));
                    assert_eq!(w["intents"][0]["kind"], "cleanup", "{w}");
                } else {
                    ok(&open(&mut h, &params("bob", &r["session"], 2), 2));
                    assert_eq!(kinds(&h), []);
                    let w = ok(&call(
                        &mut h,
                        "driver",
                        "driver.intents",
                        &json!({"swarm_id": SWARM}),
                    ));
                    assert_eq!(w["intents"], json!([]));
                }
            }
        }

        /// work on the way at a replaced driver session.
        pub fn a_lease_at_the_open_is_fenced<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            lead_sends(&mut h, "alice", "k");
            let l = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 8})))["leases"][0]
                .clone();
            ok(&open(&mut h, &params("alice", &alice(), 1), 1));
            let id: swarm_kernel_core::ids::DeliveryId =
                l["delivery_id"].as_str().expect("d").parse().expect("id");
            let state = |h: &Harness<S>| h.status(&id).expect("delivery").state;
            assert_eq!(state(&h), DeliveryState::Dispatching);
            let rep = |o: Value| json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"], "outcome": o});
            let r = call(
                &mut h,
                "driver",
                "driver.report",
                &rep(json!({"kind": "refused", "retryable": true, "reason": "x"})),
            );
            assert_eq!(
                ok(&r),
                json!({"state": "queued"}),
                "a definite refusal has no effect"
            );
            assert_eq!(state(&h), DeliveryState::Queued);
            let again = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 8})));
            assert_eq!(
                again["leases"],
                json!([]),
                "nothing is leased for the pull-only session"
            );
        }

        /// an archive already open for the replaced session is not doubled.
        pub fn one_archive_only<S: FixtureStore>() {
            let mut h = harness::<S>(json!([intent("archive", "alice")]));
            assert_eq!(kinds(&h), [(IntentKind::Archive, IntentState::Pending)]);
            ok(&open(&mut h, &params("alice", &alice(), 1), 1));
            assert_eq!(kinds(&h), [(IntentKind::Archive, IntentState::Pending)]);
            let w = ok(&call(
                &mut h,
                "driver",
                "driver.intents",
                &json!({"swarm_id": SWARM}),
            ));
            let rep = json!({"intent_id": w["intents"][0]["intent_id"],
                "lease_epoch": w["intents"][0]["lease_epoch"], "outcome": {"kind": "done"}});
            let r = call(&mut h, "driver", "driver.intent_report", &rep);
            assert_eq!(ok(&r), json!({"state": "done"}));
            assert!(
                current(&h, "alice").expect("alice").ended.is_none(),
                "the done ends only the session it names"
            );
        }

        /// a driver's reports about a pull-only session.
        pub fn a_driver_reports_nothing_about_it<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let bob = ok(&open(&mut h, &params("bob", &Value::Null, 1), 1))["session"].clone();
            let out = json!({"swarm_id": SWARM, "session": bob, "report_id": "r", "state": "unavailable", "reason": "usage_limit"});
            assert_eq!(
                error(&call(&mut h, "driver", "driver.availability", &out)).0,
                "not_found"
            );
            let occ = json!({"sessions": [{"session": bob, "state": "running"}]});
            ok(&call(&mut h, "driver", "driver.occupancy", &occ));
            let st = ok(&call(
                &mut h,
                "operator",
                "swarm.status",
                &json!({"swarm_id": SWARM}),
            ));
            let row = st["members"]
                .as_array()
                .expect("members")
                .iter()
                .find(|m| m["member_id"] == "bob")
                .expect("bob");
            assert!(row.get("occupancy").is_none(), "{row}");
            let sp = json!({"swarm_id": SWARM, "parent": bob, "member_id": "kid2", "grants": [], "request_digest": digest("aa"),
                "provider": "codex", "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rk2", "operation_id": "sp"});
            assert_eq!(
                error(&call(&mut h, "driver", "member.spawn", &sp)).0,
                "not_found"
            );
            let t = json!({"swarm_id": SWARM, "scope": "one", "actor": bob, "target_member_id": "kid", "operation_id": "t"});
            assert_eq!(
                error(&call(&mut h, "driver", "member.terminate", &t)).0,
                "not_found"
            );
            assert_eq!(audits(&h, "member.terminated").len(), 0);
        }

        /// operators against each other, replays, lookup.
        pub fn operators_and_replays<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = with(
                params("bob", &Value::Null, 1),
                "credential",
                json!({"ceiling": []}),
            );
            // An approval of one operator is no approval for another.
            approve(&mut h, "operator", OPEN, &p, 1);
            assert_eq!(
                error(&call(&mut h, "second", OPEN, &p)).1.as_deref(),
                Some("approval_required")
            );
            let first = ok(&call(&mut h, "operator", OPEN, &p));
            let token = first["token"].as_str().expect("t").to_owned();
            // Receive only.
            let c = session(&first);
            let e = error(&act(&mut h, &c, "message.send", &send("alice", "k")));
            assert_eq!(e.0, "forbidden");
            let cc = ok(&act(
                &mut h,
                &c,
                "capability.check",
                &json!({"capability": "team.message", "scope": "alice", "purpose": "p"}),
            ));
            assert_eq!(cc["allowed"], json!(false), "{cc}");
            // The other operator replaces it with its own approval.
            let q = params("bob", &first["session"], 2);
            approve(&mut h, "second", OPEN, &q, 2);
            let second = ok(&call(&mut h, "second", OPEN, &q));
            assert_eq!(second["revoked"], first["session"]);
            assert!(matches!(
                credential(&h, &first),
                CredentialState::Revoked { .. }
            ));
            // The replay of the first still answers, opens nothing, gives no token.
            let again = ok(&call(&mut h, "operator", OPEN, &p));
            assert!(again.get("token").is_none());
            assert_eq!(current(&h, "bob").expect("b").epoch.get(), 2);
            let lk = ok(&call(
                &mut h,
                "operator",
                "operation.lookup",
                &json!({"method": OPEN, "operation_id": "open-1"}),
            ));
            assert!(
                !lk.to_string().contains(&token) && lk.to_string().contains("credential_withheld"),
                "{lk}"
            );
            // Other params, and another operator's same ID.
            let e = error(&call(
                &mut h,
                "operator",
                OPEN,
                &with(p.clone(), "expected_session", first["session"].clone()),
            ));
            assert_eq!(e, refused("conflict", "operation_conflict"));
            // The first operator cannot end the second's; an old session is no longer its to end.
            let end = |s: &Value, op: &str| json!({"swarm_id": SWARM, "session": s, "reason": "lost", "operation_id": op});
            assert_eq!(
                error(&call(
                    &mut h,
                    "operator",
                    "session.end",
                    &end(&second["session"], "e1")
                ))
                .0,
                "not_found"
            );
            let r = ok(&call(
                &mut h,
                "operator",
                "session.end",
                &end(&first["session"], "e2"),
            ));
            assert_eq!(r, json!({"ended": false}));
            assert!(current(&h, "bob").expect("b").ended.is_none());
            let r = ok(&call(
                &mut h,
                "second",
                "session.end",
                &end(&second["session"], "e3"),
            ));
            assert_eq!(
                ok(&call(
                    &mut h,
                    "second",
                    "session.end",
                    &end(&second["session"], "e3")
                )),
                r
            );
            let mut other = end(&second["session"], "e3");
            other["reason"] = json!("exited");
            assert_eq!(
                error(&call(&mut h, "second", "session.end", &other)),
                refused("conflict", "operation_conflict")
            );
            let r = ok(&call(
                &mut h,
                "second",
                "session.end",
                &end(&second["session"], "e4"),
            ));
            assert_eq!(r, json!({"ended": false}));
            assert_eq!(audits(&h, "session.ended").len(), 1);
            // Nothing printed or stored holds the token.
            assert!(!format!("{:?}", h.service.store().audit_details()).contains(&token));
        }

        /// shapes that must cost no approval.
        pub fn shapes_cost_no_approval<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let good = params("bob", &Value::Null, 1);
            let many: Vec<Value> = (0..33)
                .map(|_| json!({"capability": "swarm.spawn"}))
                .collect();
            for (k, v) in [
                ("credential", json!({"ttl_ms": 59_999})),
                ("credential", json!({"ttl_ms": 604_800_001})),
                ("credential", json!({"ceiling": many})),
                ("credential", Value::Null),
                ("credential", json!({"ceiling": null})),
                ("credential", json!({"token": "x"})),
                ("binding", json!({"kind": "none"})),
                ("owner", json!(OP2)),
                ("session_id", json!(ALICE)),
                ("expected_session", json!({"session_id": ALICE})),
                ("expected_session", json!("none")),
                ("member_id", json!("")),
                ("operation_id", Value::Null),
            ] {
                let bad = with(good.clone(), k, v.clone());
                assert_eq!(
                    error(&call(&mut h, "operator", OPEN, &bad)).0,
                    "invalid_params",
                    "{k} {v}"
                );
            }
            let foreign = with(good, "swarm_id", json!("swarm_7123456789ABCDEFGHJKMNPQRS"));
            assert_eq!(
                error(&call(&mut h, "operator", OPEN, &foreign)).0,
                "not_found"
            );
            assert_eq!(audits(&h, "operator.grant.consumed").len(), 0);
        }
        /// sessions, observers and lower versions may not open.
        pub fn who_may_call<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let r = ok(&open(
                &mut h,
                &with(params("bob", &Value::Null, 1), "credential", json!({})),
                1,
            ));
            let p = params("carol", &Value::Null, 2);
            assert_eq!(error(&act(&mut h, &session(&r), OPEN, &p)).0, "forbidden");
            let e = json!({"swarm_id": SWARM, "session": r["session"], "reason": "lost", "operation_id": "e"});
            assert_eq!(
                error(&act(&mut h, &session(&r), "session.end", &e)).0,
                "forbidden"
            );
            approve(&mut h, "operator", OPEN, &p, 2);
            let c = h.caller("operator").expect("c").on(ConnectionId(1));
            for v in [Version::V0_1, Version::V0_2] {
                assert_eq!(error(&h.call_at(&c, v, OPEN, &p)).0, "protocol_error");
            }
            assert!(current(&h, "carol").is_none());
        }

        /// the member removed and named again gets no old credential back.
        pub fn a_removed_member_comes_back_clean<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let r = ok(&open(
                &mut h,
                &with(params("bob", &Value::Null, 1), "credential", json!({})),
                1,
            ));
            for (n, rev, m) in [
                (5_u8, 1, &["lead", "alice", "carol"][..]),
                (6, 2, &["lead", "alice", "bob", "carol"][..]),
            ] {
                let p = json!({"swarm_id": SWARM, "expected_revision": rev, "digest": digest("dd"),
                    "policy": policy(m), "plan": [], "operation_id": format!("c{n}")});
                approve(&mut h, "operator", "policy.commit", &p, n);
                let x = call(&mut h, "operator", "policy.commit", &p);
                assert!(x.ok().is_some(), "{x:?}");
            }
            assert_eq!(
                error(&act(&mut h, &session(&r), "session.info", &json!({}))).0,
                "unauthenticated"
            );
            let e = error(&open(&mut h, &params("bob", &r["session"], 2), 2));
            assert_eq!(e, refused("conflict", "revision_mismatch"));
            let r2 = ok(&open(&mut h, &params("bob", &Value::Null, 3), 3));
            assert_eq!(r2["session"]["epoch"], json!(2));
        }
        /// SPEC §14.3: a termination ends the session of its generation in the same write,
        /// so the member that comes back opens against absence and nothing of the old one counts.
        pub fn a_generated_member_that_comes_back_opens_against_absence<S: FixtureStore>() {
            let mut f = fixture();
            let old = json!({"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1});
            f["sessions"].as_array_mut().expect("sessions").push(old);
            f["lineage"][0]["state"] = json!("active");
            f["lineage"][0]["first_epoch"] = json!(1);
            let mut h = harness_of::<S>(&f);
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                "operation_id": "rm"});
            approve(&mut h, "operator", "member.terminate", &p, 5);
            ok(&call(&mut h, "operator", "member.terminate", &p));
            assert!(current(&h, "kid").is_none_or(|s| s.ended.is_some()));
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
                "member_id": "kid", "provider": "codex",
                "grants": [{"capability": "team.message", "scope": "*"}],
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "request_digest": digest("aa"), "replay_key": "rk2",
                "operation_id": "again"});
            // The ID names the same member for good (MEMBER-ID): only the operator brings it
            // back.
            let e = error(&call(&mut h, "driver", "member.spawn", &p));
            assert_eq!(e, refused("conflict", "member_exists"));
            let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                "policy": policy(&["lead", "alice", "bob", "carol", "kid"]), "plan": [],
                "operation_id": "back"});
            approve(&mut h, "operator", "policy.commit", &p, 6);
            ok(&call(&mut h, "operator", "policy.commit", &p));
            let was = json!({"session_id": KID, "epoch": 1});
            let e = error(&open(&mut h, &params("kid", &was, 1), 1));
            assert_eq!(e, refused("conflict", "revision_mismatch"));
            let r = ok(&open(&mut h, &params("kid", &Value::Null, 2), 2));
            assert_eq!(r["session"]["epoch"], json!(2));
        }
    }
    both!(
        plan_reset_moves_to_a_driver,
        open_supersedes_a_plan_reset,
        a_lease_at_the_open_is_fenced,
        one_archive_only,
        a_driver_reports_nothing_about_it,
        operators_and_replays,
        shapes_cost_no_approval,
        who_may_call,
        a_removed_member_comes_back_clean,
        a_generated_member_that_comes_back_opens_against_absence
    );
}
