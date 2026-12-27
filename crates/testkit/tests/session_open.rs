//! `session.open` (SPEC §15.4 "Pull-only sessions", H1-4 step e) on both store backends,
//! without Paseo: who may open for whom, the compare-and-set on the current session, the
//! open intents, the session's first credential under one approval, what never happens
//! to a session without a driver, and every way it ends.

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel_core::binding::{SessionEndReason, SessionOwner};
    use swarm_kernel_core::credential::{Credential, CredentialState, NewCredential};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{CredentialId, DriverId, OperatorId};
    use swarm_kernel_core::lineage::{
        IntentKind, IntentState, LifecycleWrite, LineageMember, LineageState, SettlementReason,
    };
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{
        AuditEvent, NoFaults, PrincipalRef, SessionRecord, StoreError, WallMs,
    };
    use swarm_kernel_server::AdoptCheck;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, authority_harness, run_with};

    const OPEN: &str = "session.open";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const OP3: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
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
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "pool": "codex",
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
        let mut h = authority_harness::<S>(&f).expect("harness");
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
        h.call(&c, method, p)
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
        h.call(c, method, p)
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

    fn queued<S: FixtureStore>(h: &Harness<S>) -> usize {
        let store = h.service.store();
        let d = store.deliveries_in(&h.swarm, &[DeliveryState::Queued]);
        d.expect("read").len()
    }

    fn audits<S: FixtureStore>(h: &Harness<S>, kind: &str) -> Vec<String> {
        let rows = h.service.store().audit_details();
        rows.into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, d)| d)
            .collect()
    }

    /// 1,024 live credentials: one for alice's session, the others for sessions of
    /// generated members.
    fn fill<S: FixtureStore>(h: &mut Harness<S>) {
        let (swarm, node) = (h.swarm, h.node);
        let store = h.service.store_mut();
        let record = store.authority(&swarm).expect("read").expect("authority");
        let mut w = LifecycleWrite::new(swarm, WallMs(NOW), record.lineage_revision);
        w.raise_lineage().expect("revision");
        for n in 0..256 {
            w.lineage.push(LineageMember {
                swarm,
                member_id: format!("m{n}").parse().expect("member"),
                generation: 1,
                parent: "lead".parse().expect("member"),
                pool: Some("codex".parse().expect("pool")),
                grants_json: None,
                depth: 1,
                state: LineageState::Active,
                origin_node: node,
                admitted_at: WallMs(NOW),
                activated_at: Some(WallMs(NOW)),
                activated_epoch: Some(1),
                terminated_at: None,
                terminated_reason: None,
                terminated_by: None,
            });
        }
        let driver: DriverId = DRV.parse().expect("driver");
        for m in &w.lineage {
            w.asked
                .insert(m.member_id.clone(), Some([driver].into_iter().collect()));
        }
        store.commit_lifecycle(w).expect("members");
        let model = SessionRecord {
            owner: SessionOwner::Driver(DRV.parse().expect("driver")),
            ..store
                .session(&ALICE.parse().expect("id"))
                .expect("read")
                .expect("alice")
        };
        for n in 0..1_024_u64 {
            let s = if n == 0 {
                model.clone()
            } else {
                SessionRecord {
                    session_id: format!("sess_2{:025}", n / 4).parse().expect("id"),
                    member: format!("m{}", n / 4).parse().expect("member"),
                    ..model.clone()
                }
            };
            if n == 1 || (n > 1 && n % 4 == 0) {
                store.seed_session(s.clone()).expect("session");
            }
            let mut token_hash = [0; 32];
            token_hash[..8].copy_from_slice(&n.to_be_bytes());
            let new = NewCredential {
                credential: Credential {
                    credential_id: format!("cred_{n:026}").parse().expect("id"),
                    swarm: s.swarm,
                    member: s.member,
                    session: s.session_id,
                    epoch: s.epoch,
                    ceiling: None,
                    issued_by: PrincipalRef::Driver(DRV.parse().expect("driver")),
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(NOW.saturating_add(3_600_000)),
                    state: CredentialState::Live,
                },
                token_hash,
                audit: AuditEvent {
                    kind: "credential.issued",
                    detail: String::new(),
                },
                operation: None,
            };
            store.issue_credential(new, WallMs(NOW)).expect("issue");
        }
    }

    mod bodies {
        use super::*;

        /// One approval, one call: a session the operator owns, of kind `none`, and
        /// its first credential, which works at once.
        pub fn an_open_binds_a_session_of_the_operator_with_its_credential<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = with(
                params("bob", &Value::Null, 1),
                "credential",
                json!({"ttl_ms": 60_000}),
            );
            let r = ok(&open(&mut h, &p, 1));
            assert_eq!(r["session"]["epoch"], json!(1));
            assert_eq!(r["expires_at_ms"], json!(NOW + 60_000));
            assert!(r.get("revoked").is_none() && r.get("credential_withheld").is_none());
            let s = current(&h, "bob").expect("session");
            let op: OperatorId = OP.parse().expect("op");
            assert_eq!(s.owner, SessionOwner::Operator(op));
            let handle = r["session"]["session_id"].clone();
            assert_eq!(
                serde_json::from_slice::<Value>(&s.binding).expect("binding"),
                json!({"kind": "none", "handle": handle})
            );
            assert_eq!(credential(&h, &r), CredentialState::Live);
            assert_eq!(audits(&h, "session.opened").len(), 1);
            assert_eq!(audits(&h, "credential.issued").len(), 1);
            // It sends as bob.
            let c = session(&r);
            let sent = ok(&act(&mut h, &c, "message.send", &send("alice", "k1")));
            assert!(sent["message_id"].is_object(), "{sent}");
            let info = ok(&act(&mut h, &c, "session.info", &json!({})));
            assert_eq!(info["member_id"], json!("bob"));
        }

        /// The stored answer never has the token, and neither do audit and notes.
        pub fn a_repeat_withholds_the_token<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = with(params("alice", &alice(), 1), "credential", json!({}));
            let first = ok(&open(&mut h, &p, 1));
            let token = first["token"].as_str().expect("token").to_owned();
            let again = ok(&call(&mut h, "operator", OPEN, &p));
            let mut want = first.clone();
            want.as_object_mut().expect("object").remove("token");
            want["credential_withheld"] = json!(true);
            assert_eq!(again, want);
            assert_eq!(audits(&h, "session.opened").len(), 1);
            let rows = format!("{:?}", h.service.store().audit_details());
            assert!(!rows.contains(&token));
            // Without a credential there is nothing to withhold.
            let p = params("bob", &Value::Null, 2);
            let first = ok(&open(&mut h, &p, 2));
            assert_eq!(first.as_object().expect("object").len(), 1);
            assert_eq!(ok(&call(&mut h, "operator", OPEN, &p)), first);
            // Another request under the same operation is refused before the gate.
            let other = with(p, "member_id", json!("carol"));
            assert_eq!(error(&call(&mut h, "operator", OPEN, &other)).0, "conflict");
        }

        /// Only an approved operator call; a driver may not call it at all.
        pub fn an_open_needs_its_own_approval<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = params("bob", &Value::Null, 1);
            let denied = error(&call(&mut h, "operator", OPEN, &p));
            assert_eq!(denied.1.as_deref(), Some("approval_required"));
            assert_eq!(error(&call(&mut h, "driver", OPEN, &p)).0, "forbidden");
            // An approval for another member does not cover it.
            approve(
                &mut h,
                "operator",
                OPEN,
                &params("carol", &Value::Null, 1),
                1,
            );
            let denied = error(&call(&mut h, "operator", OPEN, &p));
            assert_eq!(denied.1.as_deref(), Some("approval_required"));
            assert!(current(&h, "bob").is_none());
            // A malformed call or a Swarm out of scope consumes no approval.
            let bad = with(p.clone(), "credential", json!({"ttl_ms": 1}));
            assert_eq!(
                error(&call(&mut h, "operator", OPEN, &bad)).0,
                "invalid_params"
            );
            let mut absent = p;
            absent
                .as_object_mut()
                .expect("p")
                .remove("expected_session");
            let r = call(&mut h, "operator", OPEN, &absent);
            assert_eq!(error(&r).0, "invalid_params");
            assert!(audits(&h, "operator.grant.consumed").is_empty());
        }

        /// The named session is the current one exactly, absence included.
        pub fn the_expected_session_is_compared<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let mismatch = refused("conflict", "revision_mismatch");
            for (n, member, expected) in [
                (1, "alice", Value::Null),
                (2, "alice", json!({"session_id": ALICE, "epoch": 2})),
                (3, "alice", json!({"session_id": LEAD, "epoch": 1})),
                (4, "bob", alice()),
            ] {
                let r = open(&mut h, &params(member, &expected, n), n);
                assert_eq!(error(&r), mismatch, "{member} {expected}");
            }
            assert!(stored(&h, ALICE).ended.is_none());
            // The approval is used up all the same (SPEC §12.4).
            assert_eq!(audits(&h, "operator.grant.consumed").len(), 4);
        }

        /// Replacing a driver's session: its owner archives the native object, and the
        /// old session's credentials end.
        pub fn a_drivers_session_is_replaced_and_archived<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = json!({"swarm_id": SWARM, "session": alice()});
            let old = ok(&call(&mut h, "driver", "session.credential.issue", &p));
            let r = ok(&open(&mut h, &params("alice", &alice(), 1), 1));
            assert_eq!(r["session"]["epoch"], json!(2));
            assert_eq!(r["revoked"], alice());
            assert!(matches!(
                credential(&h, &old),
                CredentialState::Revoked { .. }
            ));
            assert_eq!(kinds(&h), [(IntentKind::Archive, IntentState::Pending)]);
            let swarm = json!({"swarm_id": SWARM});
            let work = ok(&call(&mut h, "driver", "driver.intents", &swarm));
            assert_eq!(work["intents"][0]["kind"], json!("archive"));
            assert_eq!(work["intents"][0]["expected_session"], alice());
        }

        /// What a driver reported about its native session says nothing about the new one.
        pub fn an_outage_of_the_replaced_session_ends<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let out = json!({"swarm_id": SWARM, "session": alice(), "report_id": "r",
                "state": "unavailable", "reason": "usage_limit"});
            ok(&call(&mut h, "driver", "driver.availability", &out));
            let member = "alice".parse().expect("member");
            let reported = |h: &Harness<S>| {
                let r = h.service.store().availability(&h.swarm, &member);
                r.expect("read").is_some()
            };
            assert!(reported(&h));
            ok(&open(&mut h, &params("alice", &alice(), 1), 1));
            assert!(!reported(&h));
        }

        /// The store refuses a revocation that would leave the operator a session.
        pub fn no_revocation_leaves_a_session_open<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            ok(&open(&mut h, &params("bob", &Value::Null, 1), 1));
            let who = PrincipalRef::Operator(OP.parse().expect("operator"));
            let r = h
                .service
                .store_mut()
                .revoke_principal(&who, WallMs(NOW), &[]);
            assert!(matches!(r, Err(StoreError::Conflict)), "{r:?}");
            let row = h.service.store().principal(&who).expect("read");
            assert!(!row.expect("row").revoked);
        }

        /// Another open replaces a pull-only session without an archive.
        pub fn a_pull_only_session_is_replaced_without_archive<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = with(params("bob", &Value::Null, 1), "credential", json!({}));
            let first = ok(&open(&mut h, &p, 1));
            let second = ok(&open(&mut h, &params("bob", &first["session"], 2), 2));
            assert_eq!(second["revoked"], first["session"]);
            assert_eq!(second["session"]["epoch"], json!(2));
            assert!(matches!(
                credential(&h, &first),
                CredentialState::Revoked { .. }
            ));
            assert_eq!(kinds(&h), []);
        }

        /// Work that never ran ends with the open; work that may have run stops it.
        pub fn open_intents_are_superseded_or_keep_the_member_busy<S: FixtureStore>() {
            for (kind, member, expected) in
                [("create", "bob", Value::Null), ("reset", "alice", alice())]
            {
                let pending = intent(kind, member);
                let mut h = harness::<S>(json!([pending]));
                ok(&open(&mut h, &params(member, &expected, 1), 1));
                let id = INTENT.parse().expect("intent");
                let i = h.service.store().intent(&id).expect("read").expect("row");
                let superseded = Some(SettlementReason::Superseded);
                assert_eq!((i.state, i.reason), (IntentState::Cancelled, superseded));
                assert!(!kinds(&h).iter().any(|(k, _)| *k == IntentKind::Cleanup));

                let mut ran = intent(kind, member);
                ran["lease_epoch"] = json!(1);
                ran["driver_epoch"] = json!(1);
                ran["outcome_unknown"] = json!(true);
                ran["leased_by"] = json!("driver");
                let mut h = harness::<S>(json!([ran]));
                let r = open(&mut h, &params(member, &expected, 1), 1);
                assert_eq!(error(&r), refused("conflict", "member_busy"));
                assert_eq!(kinds(&h).len(), 1);
                assert!(audits(&h, "session.opened").is_empty());
            }
        }

        /// An admitted member becomes active, once, and is never `never_bound` later; also one
        /// that the policy adopted meanwhile (SPEC §14.8).
        pub fn an_admitted_member_becomes_active<S: FixtureStore>() {
            for adopted in [false, true] {
                let mut h = harness::<S>(json!([]));
                let revision = |h: &Harness<S>| {
                    let a = h.service.store().authority(&h.swarm).expect("read");
                    a.expect("row").lineage_revision
                };
                if adopted {
                    let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                    "policy": policy(&["lead", "alice", "bob", "carol", "kid"]), "plan": [],
                    "operation_id": "adopt"});
                    approve(&mut h, "operator", "policy.commit", &p, 9);
                    ok(&call(&mut h, "operator", "policy.commit", &p));
                }
                let before = revision(&h);
                h.clock.advance(899_999);
                let p = with(
                    params("kid", &Value::Null, 1),
                    "credential",
                    json!({"ceiling": [{"capability": "team.message", "scope": "*"}]}),
                );
                let r = ok(&open(&mut h, &p, 1));
                assert_eq!(revision(&h), before.saturating_add(1));
                h.clock.advance(60_000);
                h.tick().expect("tick");
                let kid = current(&h, "kid").expect("still open");
                assert!(kid.ended.is_none());
                let id = "kid".parse().expect("id");
                let m = h.service.store().latest_lineage(&h.swarm, &id);
                let m = m.expect("read").expect("row");
                assert_eq!(
                    (m.state, m.activated_epoch),
                    (LineageState::Active, Some(1))
                );
                ok(&act(
                    &mut h,
                    &session(&r),
                    "message.send",
                    &send("lead", "k"),
                ));
            }
        }

        /// SPEC §15.3 check 8: the grants of kid name bob only. Its parent is reached by the
        /// topology exception, so a ceiling may name it, at the open and at an issue.
        pub fn a_ceiling_may_name_the_parent<S: FixtureStore>() {
            let ceiling =
                |scope: Value| json!({"ceiling": [{"capability": "team.message", "scope": scope}]});
            for (scope, fits) in [
                (json!(["lead"]), true),
                (json!(["lead", "bob"]), true),
                (json!(["alice"]), false),
                (json!(["lead", "alice"]), false),
                (json!(["kid"]), false),
                (json!("*"), false),
            ] {
                let mut f = fixture();
                f["lineage"][0]["grants"] =
                    json!([{"capability": "team.message", "scope": ["bob"]}]);
                let mut h = authority_harness::<S>(&f).expect("harness");
                let p = params("kid", &Value::Null, 1);
                let r = open(
                    &mut h,
                    &with(p.clone(), "credential", ceiling(scope.clone())),
                    1,
                );
                let opened = if fits {
                    ok(&r)
                } else {
                    assert_eq!(
                        error(&r),
                        refused("forbidden", "ceiling_exceeds"),
                        "{scope}"
                    );
                    let p = params("kid", &Value::Null, 2);
                    ok(&open(&mut h, &with(p, "credential", json!({})), 2))
                };
                let mut issue = ceiling(scope.clone());
                issue["swarm_id"] = json!(SWARM);
                issue["session"] = opened["session"].clone();
                issue["operation_id"] = json!("issue");
                approve(&mut h, "operator", "session.credential.issue", &issue, 3);
                let r = call(&mut h, "operator", "session.credential.issue", &issue);
                if !fits {
                    assert_eq!(
                        error(&r),
                        refused("forbidden", "ceiling_exceeds"),
                        "{scope}"
                    );
                    continue;
                }
                ok(&r);
                let kid = session(&opened);
                ok(&act(&mut h, &kid, "message.send", &send("lead", "a")));
                let r = act(&mut h, &kid, "message.send", &send("bob", "b"));
                let bob = scope.as_array().is_some_and(|s| s.contains(&json!("bob")));
                assert_eq!(r.ok().is_some(), bob, "{scope}: {r:?}");
            }
        }

        pub fn no_session_for_a_member_that_is_not_live<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let not_live = refused("forbidden", "not_live");
            let r = open(&mut h, &params("stranger", &Value::Null, 1), 1);
            assert_eq!(error(&r), not_live);
            // At the deadline, before the tick ended the member.
            h.clock.advance(900_000);
            let r = open(&mut h, &params("kid", &Value::Null, 2), 2);
            assert_eq!(error(&r), not_live);
            assert!(current(&h, "kid").is_none());
        }

        /// The first credential obeys the ceiling rules of an issue; one refusal stops
        /// the session too.
        pub fn a_refused_credential_opens_nothing<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let wide = json!({"ceiling": [{"capability": "files.read", "scope": ["b"]}]});
            for (n, member, expected) in [(1, "alice", alice()), (2, "kid", Value::Null)] {
                let p = with(params(member, &expected, n), "credential", wide.clone());
                let r = open(&mut h, &p, n);
                assert_eq!(error(&r).1.as_deref(), Some("ceiling_exceeds"), "{r:?}");
            }
            assert!(stored(&h, ALICE).ended.is_none());
            assert_eq!(current(&h, "alice").expect("alice").epoch.get(), 1);
            assert!(audits(&h, "session.opened").is_empty());
        }

        /// SPEC §15.3 check 10: a Swarm with all its 1,024 live credentials gets no session
        /// with another one, but one without, and one whose predecessor frees a place.
        pub fn the_credential_limit_opens_nothing<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            fill(&mut h);
            let p = with(params("bob", &Value::Null, 1), "credential", json!({}));
            let r = open(&mut h, &p, 1);
            assert_eq!(error(&r), refused("busy", "credential_limit"), "{r:?}");
            assert!(current(&h, "bob").is_none());
            assert!(audits(&h, "session.opened").is_empty());
            ok(&open(&mut h, &params("bob", &Value::Null, 2), 2));
            // One of the 1,024 is alice's, and ends with the session it is for.
            let p = with(params("alice", &alice(), 3), "credential", json!({}));
            ok(&open(&mut h, &p, 3));
        }

        /// A result that does not fit the frame changes nothing but the approval.
        pub fn a_result_above_the_frame_limit_opens_nothing<S: FixtureStore>() {
            let mut h = harness::<S>(json!([intent("reset", "alice")]));
            let p = json!({"swarm_id": SWARM, "session": alice()});
            let old = ok(&call(&mut h, "driver", "session.credential.issue", &p));
            let mut h = h.restart_with(|c| c.max_frame = 300).expect("restart");
            let p = with(params("alice", &alice(), 1), "credential", json!({}));
            assert_eq!(error(&open(&mut h, &p, 1)).0, "invalid_params");
            assert_eq!(credential(&h, &old), CredentialState::Live);
            assert_eq!(kinds(&h), [(IntentKind::Reset, IntentState::Pending)]);
            assert_eq!(current(&h, "alice").expect("alice").epoch.get(), 1);
            assert_eq!(audits(&h, "operator.grant.consumed").len(), 1);
        }

        /// Without the `ext.paseo` echo, a registered Swarm gets no pull-only session.
        pub fn a_registered_swarm_refuses<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = with(
                params("bob", &Value::Null, 1),
                "swarm_id",
                json!(REGISTERED),
            );
            let r = open(&mut h, &p, 1);
            assert_eq!(error(&r), ("forbidden".to_owned(), None));
            assert_eq!(audits(&h, "operator.grant.consumed").len(), 0);
        }

        /// With the echo it does (SPEC §15.12). The refusal before spent no approval, and a
        /// repeat never shows the token again. A created Swarm makes no difference.
        pub fn the_echo_opens_on_a_registered_swarm<S: FixtureStore>() {
            for registered in [true, false] {
                let mut f = fixture();
                if registered {
                    f["authority"][SWARM] = f["authority"][REGISTERED].clone();
                }
                let mut h = authority_harness::<S>(&f).expect("harness");
                let bare = h.caller("operator").expect("caller").on(ConnectionId(1));
                let echo = bare.clone().on(ConnectionId(2)).with_extension(true);
                let p = with(params("bob", &Value::Null, 1), "credential", json!({}));
                approve(&mut h, "operator", OPEN, &p, 1);
                if registered {
                    let r = act(&mut h, &bare, OPEN, &p);
                    assert_eq!(error(&r), ("forbidden".to_owned(), None));
                    assert!(audits(&h, "operator.grant.consumed").is_empty());
                    assert!(current(&h, "bob").is_none());
                }
                let first = ok(&act(&mut h, &echo, OPEN, &p));
                assert!(first["token"].is_string(), "{first}");
                assert_eq!(audits(&h, "operator.grant.consumed").len(), 1);
                assert!(current(&h, "bob").is_some());
                let again = ok(&act(&mut h, &echo, OPEN, &p));
                assert_eq!(again["credential_withheld"], true);
                assert!(again.get("token").is_none(), "{again}");
                assert_eq!(again["session"], first["session"]);
                if registered {
                    let r = act(&mut h, &bare, OPEN, &p);
                    assert_eq!(error(&r), ("forbidden".to_owned(), None));
                } else {
                    assert_eq!(ok(&act(&mut h, &bare, OPEN, &p)), again);
                }
            }
        }

        /// No driver leases for it, and it takes no slot of its pool.
        pub fn nothing_is_leased_for_it<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            ok(&open(&mut h, &params("bob", &Value::Null, 1), 1));
            lead_sends(&mut h, "bob", "k1");
            lead_sends(&mut h, "alice", "k2");
            let r = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 8})));
            let to: Vec<&Value> = r["leases"]
                .as_array()
                .expect("leases")
                .iter()
                .map(|l| &l["to_member_id"])
                .collect();
            assert_eq!(to.len(), 1, "{r}");
            assert_eq!(queued(&h), 1);
        }

        /// No driver may declare the kind, attest the session or end it.
        pub fn a_driver_has_no_part_in_it<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["none"], "operation_id": "none"});
            let r = call(&mut h, "driver", "driver.attach", &attach);
            assert_eq!(error(&r).0, "invalid_params");
            let bob = ok(&open(&mut h, &params("bob", &Value::Null, 1), 1))["session"].clone();
            let send = with(
                with(send("lead", "k"), "swarm_id", json!(SWARM)),
                "from",
                bob.clone(),
            );
            let end = json!({"swarm_id": SWARM, "session": bob, "reason": "lost",
                "operation_id": "end"});
            let issue = json!({"swarm_id": SWARM, "session": bob});
            for (method, p) in [
                ("message.send", send),
                ("session.end", end),
                ("session.credential.issue", issue),
            ] {
                let r = call(&mut h, "driver", method, &p);
                assert_eq!(error(&r).0, "not_found", "{method}");
            }
        }

        /// A token-only reset never moves it to a driver.
        pub fn a_reset_is_gated<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let bob = ok(&open(&mut h, &params("bob", &Value::Null, 1), 1))["session"].clone();
            let p = json!({"swarm_id": SWARM, "member_id": "bob", "expected_session": bob,
                "replay_key": "rk-r", "operation_id": "reset"});
            let r = call(&mut h, "operator", "member.reset", &p);
            assert_eq!(error(&r), refused("conflict", "kind_change_gated"));
        }

        /// `session.end` from its operator, and from no other.
        pub fn its_operator_ends_it<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = with(params("bob", &Value::Null, 1), "credential", json!({}));
            let r = ok(&open(&mut h, &p, 1));
            let end = |op: &str, s: &Value| {
                json!({"swarm_id": SWARM, "session": s, "reason": "exited",
                "operation_id": op})
            };
            let other = call(&mut h, "second", "session.end", &end("e1", &r["session"]));
            assert_eq!(error(&other).0, "not_found");
            let driven = call(&mut h, "operator", "session.end", &end("e2", &alice()));
            assert_eq!(error(&driven).0, "not_found");
            let done = ok(&call(
                &mut h,
                "operator",
                "session.end",
                &end("e3", &r["session"]),
            ));
            assert_eq!(done, json!({"ended": true}));
            assert!(current(&h, "bob").is_none());
            assert!(matches!(
                credential(&h, &r),
                CredentialState::Revoked { .. }
            ));
            // The next epoch follows it.
            let r = ok(&open(&mut h, &params("bob", &Value::Null, 2), 2));
            assert_eq!(r["session"]["epoch"], json!(2));
        }

        /// A plan: `reset` to a named driver kind replaces it, nothing else does; the
        /// removal of its member ends it without an archive.
        pub fn a_plan_replaces_or_removes_it<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let p = with(params("bob", &Value::Null, 1), "credential", json!({}));
            let r = ok(&open(&mut h, &p, 1));
            let entry = |action: &str| {
                let mut e = json!({"action": action, "member_id": "bob",
                    "replay_key": format!("rk-{action}"), "expected_session": r["session"]});
                if action == "reset" {
                    e["launch_digest"] = json!(digest("bb"));
                    e["prompt_digest"] = json!(digest("cc"));
                }
                e
            };
            let all = ["lead", "alice", "bob", "carol"];
            let commit = |n: u8, members: &[&str], plan: Value| {
                json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                    "policy": policy(members), "plan": plan, "operation_id": format!("c-{n}")})
            };
            let invalid = Some("plan_invalid");
            for (n, members, plan, reason) in [
                // A reset names the kind of the new session.
                (11, &all[..], json!([entry("reset")]), None),
                (12, &all[..], json!([entry("archive")]), invalid),
                (
                    13,
                    &["lead", "alice", "carol"][..],
                    json!([entry("archive")]),
                    invalid,
                ),
            ] {
                let p = commit(n, members, plan);
                approve(&mut h, "operator", "policy.commit", &p, n);
                let r = call(&mut h, "operator", "policy.commit", &p);
                let (code, why) = error(&r);
                assert_eq!(code, "invalid_params", "{n}: {r:?}");
                assert_eq!(why.as_deref(), reason, "{n}: {r:?}");
            }
            let p = commit(14, &["lead", "alice", "carol"], json!([]));
            approve(&mut h, "operator", "policy.commit", &p, 14);
            ok(&call(&mut h, "operator", "policy.commit", &p));
            let id = r["session"]["session_id"].as_str().expect("id");
            let ended = stored(&h, id).ended.expect("ended");
            assert_eq!(ended.reason, SessionEndReason::Terminated);
            assert!(matches!(
                credential(&h, &r),
                CredentialState::Revoked { .. }
            ));
            assert_eq!(kinds(&h), []);
        }

        /// The termination of its member ends it without an archive.
        pub fn a_termination_ends_it_without_archive<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let r = ok(&open(&mut h, &params("kid", &Value::Null, 1), 1));
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                "operation_id": "t"});
            ok(&call(&mut h, "operator", "member.terminate", &p));
            let id = r["session"]["session_id"].as_str().expect("id");
            let ended = stored(&h, id).ended.expect("ended");
            assert_eq!(ended.reason, SessionEndReason::Terminated);
            assert_eq!(kinds(&h), []);
        }

        /// Revoking its operator ends it and every credential for it, also those
        /// another operator issued; its queued message waits, no archive is issued, and
        /// a rotation ends nothing (Lead #364). After an adoption the new operator opens
        /// again, and the member's next epoch follows.
        pub fn it_ends_with_its_operator<S: FixtureStore>() {
            let mut h = harness::<S>(json!([]));
            let op = PrincipalRef::Operator(OP.parse().expect("op"));
            let p = with(params("bob", &Value::Null, 1), "credential", json!({}));
            let own = ok(&open(&mut h, &p, 1));
            let p = json!({"swarm_id": SWARM, "session": own["session"], "operation_id": "i"});
            approve(&mut h, "second", "session.credential.issue", &p, 2);
            let other = ok(&call(&mut h, "second", "session.credential.issue", &p));
            lead_sends(&mut h, "bob", "k1");
            let at = WallMs(h.wall());
            let store = h.service.store_mut();
            store.rotate_principal(&op, [9; 32], at).expect("rotate");
            assert!(current(&h, "bob").is_some());
            assert_eq!(credential(&h, &own), CredentialState::Live);

            let (done, _) = h.service.revoke_principal(&op).expect("revoke");
            assert!(done.unsettled.is_empty());
            assert!(current(&h, "bob").is_none());
            let id = own["session"]["session_id"].as_str().expect("id");
            let ended = stored(&h, id).ended.expect("ended");
            assert_eq!(ended.reason, SessionEndReason::Revoked);
            for c in [&own, &other] {
                assert!(matches!(credential(&h, c), CredentialState::Revoked { .. }));
                let r = act(&mut h, &session(c), "session.info", &json!({}));
                assert_eq!(error(&r).0, "unauthenticated");
            }
            assert_eq!(kinds(&h), []);
            assert_eq!(queued(&h), 1);
            // The second operator's driver and its sessions are untouched.
            assert!(current(&h, "alice").is_some());

            let p = params("bob", &Value::Null, 3);
            approve(&mut h, "second", OPEN, &p, 3);
            let r = ok(&call(&mut h, "second", OPEN, &p));
            assert_eq!(r["session"]["epoch"], json!(2));
            assert_eq!(queued(&h), 1);
        }

        /// The same after `swarm adopt` by an operator that had no part in the Swarm.
        pub fn an_adopter_opens_again<S: FixtureStore>() {
            let mut f = fixture();
            // Only `operator` holds the Swarm.
            f["principals"] = json!({
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "next": {"kind": "operator", "id": OP3, "scopes": []}});
            let created = f["authority"][SWARM].clone();
            f["authority"] = json!({SWARM: created});
            f["sessions"] = json!([]);
            f["lineage"] = json!([]);
            let mut h = authority_harness::<S>(&f).expect("harness");
            ok(&open(&mut h, &params("bob", &Value::Null, 1), 1));
            let first: OperatorId = OP.parse().expect("op");
            let swarm = h.swarm;
            h.service
                .store_mut()
                .seed_given(&swarm, first)
                .expect("event");
            let op = PrincipalRef::Operator(first);
            h.service.revoke_principal(&op).expect("revoke");
            let next: OperatorId = OP3.parse().expect("op");
            let AdoptCheck::Proceed(view) = h.service.adopt_check(next, &swarm).expect("view")
            else {
                panic!("already adopted");
            };
            assert!(
                swarm_kernel_testkit::harness::adopt(&mut h.service, &view)
                    .expect("adopt")
                    .adopted
            );
            let p = params("bob", &Value::Null, 2);
            approve(&mut h, "next", OPEN, &p, 2);
            let r = ok(&call(&mut h, "next", OPEN, &p));
            assert_eq!(r["session"]["epoch"], json!(2));
            let s = current(&h, "bob").expect("session");
            assert_eq!(s.owner, SessionOwner::Operator(next));
        }
    }

    both!(
        an_open_binds_a_session_of_the_operator_with_its_credential,
        a_repeat_withholds_the_token,
        an_open_needs_its_own_approval,
        the_expected_session_is_compared,
        a_drivers_session_is_replaced_and_archived,
        a_pull_only_session_is_replaced_without_archive,
        open_intents_are_superseded_or_keep_the_member_busy,
        an_admitted_member_becomes_active,
        a_ceiling_may_name_the_parent,
        no_session_for_a_member_that_is_not_live,
        a_refused_credential_opens_nothing,
        the_credential_limit_opens_nothing,
        a_result_above_the_frame_limit_opens_nothing,
        a_registered_swarm_refuses,
        the_echo_opens_on_a_registered_swarm,
        nothing_is_leased_for_it,
        a_driver_has_no_part_in_it,
        a_reset_is_gated,
        its_operator_ends_it,
        a_plan_replaces_or_removes_it,
        a_termination_ends_it_without_archive,
        it_ends_with_its_operator,
        an_adopter_opens_again,
        an_outage_of_the_replaced_session_ends,
        no_revocation_leaves_a_session_open,
    );

    /// The driver's revocation commits, through another process, after the open's
    /// checks and before its write. The open gets the answer its check would have
    /// given: the compare-and-set for the replaced session, the ceiling rule for a
    /// session of the chain (Lead #364).
    #[test]
    fn a_revocation_before_the_write_refuses_the_open() {
        let ceiling = json!({"ceiling": [{"capability": "team.message", "scope": "*"}]});
        for (member, expected, code, reason) in [
            ("alice", alice(), "conflict", "revision_mismatch"),
            ("kid", Value::Null, "forbidden", "ceiling_exceeds"),
        ] {
            let mut h = harness::<SqliteStore>(json!([]));
            let p = with(params(member, &expected, 1), "credential", ceiling.clone());
            approve(&mut h, "operator", "session.open", &p, 1);
            let dir = h.service.store().dir().expect("dir").to_owned();
            let (clock, node) = (h.clock.clone(), h.node);
            let reached = Arc::new(AtomicU32::new(0));
            let count = reached.clone();
            h.faults.hook(points::LIFECYCLE, move || {
                if count.fetch_add(1, Ordering::SeqCst) > 0 {
                    return;
                }
                let store = SqliteStore::open(&dir, Arc::new(NoFaults)).expect("store");
                Service::new(
                    store,
                    clock.clone(),
                    Arc::new(SeededRandom::new(7)),
                    Arc::new(NoFaults),
                    Config::new(node),
                )
                .expect("service")
                .revoke_principal(&PrincipalRef::Driver(DRV.parse().expect("driver")))
                .expect("revoked");
            });
            let r = call(&mut h, "operator", "session.open", &p);
            assert!(reached.load(Ordering::SeqCst) > 0, "{member}");
            assert_eq!(error(&r), refused(code, reason), "{member}");
            assert!(audits(&h, "session.opened").is_empty(), "{member}");
            assert!(
                current(&h, member).is_none_or(|s| s.ended.is_some()),
                "{member}"
            );
        }
    }

    /// The language-neutral runner carries the method, and a later step acts as the
    /// session that `session.open` made, until its operator ends it.
    #[test]
    fn a_vector_opens_a_session_and_acts_as_it() {
        let p = with(params("bob", &Value::Null, 1), "credential", json!({}));
        let mut f = fixture();
        f["grants"] = json!([{"operator": "operator", "kind": "operation", "method": OPEN,
            "swarm_id": SWARM, "operation_id": "open-1",
            "request": {"method": OPEN, "params": p}}]);
        let as_bob = |name: &str, key: &str| {
            json!({"name": name, "session_of": "open", "method": "message.send",
                "params": send("alice", key)})
        };
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "authority".into(),
            input: json!({"fixture": f, "steps": [
                {"name": "open", "caller": "operator", "method": OPEN, "params": p},
                as_bob("sends", "k1"),
                {"name": "revoke", "caller": "operator", "method": "session.credential.revoke",
                    "params": {"swarm_id": SWARM,
                        "use_results": {"credential_id": "open.credential_id"}}},
                as_bob("late", "k2")]}),
            expected: json!({"step_expectations": [
                {"name": "open", "result_has": ["session", "credential_id", "token"]},
                {"name": "sends", "result_has": ["delivery_id"]},
                {"name": "late", "error_code": "unauthenticated", "writes_nothing": true}],
                "audit_counts": {"session.opened": 1, "operator.grant.consumed": 1}}),
        };
        assert_eq!(run_with::<MemoryStore>(&v), Verdict::Passed);
        assert_eq!(run_with::<SqliteStore>(&v), Verdict::Passed);
    }
}
