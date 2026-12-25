//! H1-4 (a+b+c), verifier: session credentials attacked through the service (SPEC
//! §15.3), without Paseo. Real session-ending methods instead of seeded rows, writes
//! that lose a race on a second SQLite connection, and the revocation table's rows
//! that the implementation's own tests do not reach.

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, NewCredential, Revoke, TTL_DEFAULT_MS,
    };
    use swarm_kernel_core::ids::{CredentialId, SessionId};
    use swarm_kernel_core::traits::{
        AuditEvent, ControlStore, NoFaults, PrincipalRef, StoreError, WallMs,
    };
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::envelope::{Method, parse_params};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_proto::preauth::TokenVerifier;
    use swarm_kernel_server::auth::PrincipalVerifier;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, INSTANCE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const ISSUE: &str = "session.credential.issue";
    const REVOKE: &str = "session.credential.revoke";

    fn issue_params(op: Option<&str>, session: &str) -> Value {
        let mut p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
        if let Some(op) = op {
            p["operation_id"] = json!(op);
        }
        p
    }

    /// `driver_a` owns lead's and alice's sessions; the operator holds two grants
    /// for the issue `op-1` (alice).
    fn fixture() -> Value {
        let p = issue_params(Some("op-1"), ALICE);
        let grant = json!({"operator": "operator", "kind": "operation", "method": ISSUE,
            "swarm_id": SWARM, "operation_id": "op-1",
            "request": {"method": ISSUE, "params": p}});
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "worker", "grants": [
                    {"capability": "team.message", "scope": ["lead", "bob"]},
                    {"capability": "web.search"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "worker"},
                    {"member_id": "alice", "role_id": "worker"},
                    {"member_id": "bob", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1}],
            "passphrases": ["operator"],
            "grants": [grant.clone(), grant]
        })
    }

    fn harness<S: FixtureStore>() -> Harness<S> {
        let mut h = authority_harness::<S>(&fixture()).expect("harness");
        for who in ["driver_a", "driver_b"] {
            let r = call(
                &mut h,
                who,
                "driver.attach",
                &json!({"swarm_id": SWARM, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("att-{who}")}),
            );
            assert!(r.ok().is_some(), "{r:?}");
        }
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let conn = if who == "driver_b" { 2 } else { 1 };
        let c = h.caller(who).expect("caller").on(ConnectionId(conn));
        h.call_at(&c, Version::V0_3, method, p)
    }

    fn error(r: &Response) -> Value {
        serde_json::from_slice::<Value>(&r.raw).expect("json")["error"].clone()
    }

    fn issue<S: FixtureStore>(h: &mut Harness<S>, session: &str) -> (CredentialId, [u8; 32]) {
        let r = call(h, "driver_a", ISSUE, &issue_params(None, session));
        let ok = r.ok().unwrap_or_else(|| panic!("{r:?}"));
        (
            ok["credential_id"].as_str().unwrap().parse().unwrap(),
            b64::decode_32(ok["token"].as_str().unwrap()).unwrap(),
        )
    }

    /// Whether the credential would serve a request now, and whether its token
    /// would authenticate (both reads that the transport makes).
    fn works<S: FixtureStore>(
        h: &mut Harness<S>,
        id: CredentialId,
        token: &[u8; 32],
    ) -> (bool, bool) {
        let now = h.service.observe_wall();
        let mut c = Caller::session(id, SWARM.parse().unwrap()).at(Version::V0_3);
        c.credential_epoch = Some(1);
        (
            matches!(h.service.credential_current(&c), Ok(true)),
            PrincipalVerifier::new(h.service.store())
                .at(now)
                .verify(token)
                .is_some(),
        )
    }

    fn state<S: FixtureStore>(h: &Harness<S>, id: &CredentialId) -> CredentialState {
        h.service.store().credential(id).unwrap().unwrap().state
    }

    // -------------------------------------------------- revocation table, real methods

    fn session_enders<S: FixtureStore>() {
        let ref_ = json!({"session_id": ALICE, "epoch": 1});
        type End<S> = Box<dyn Fn(&mut Harness<S>)>;
        let ok = |r: Response| assert!(r.ok().is_some(), "{r:?}");
        let ends: Vec<(&str, End<S>)> = vec![
            (
                "session.end",
                Box::new(move |h| {
                    ok(call(
                        h,
                        "driver_a",
                        "session.end",
                        &json!({"swarm_id": SWARM, "session": ref_, "reason": "exited", "operation_id": "e"}),
                    ))
                }),
            ),
            (
                "driver.detach end_sessions",
                Box::new(move |h| {
                    ok(call(
                        h,
                        "driver_a",
                        "driver.detach",
                        &json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "d"}),
                    ))
                }),
            ),
            (
                "issuing driver revoked",
                Box::new(|h| {
                    h.service
                        .revoke_principal(&PrincipalRef::Driver(DRV_A.parse().unwrap()))
                        .unwrap();
                }),
            ),
        ];
        for (name, end) in ends {
            let mut h = harness::<S>();
            let (id, token) = issue(&mut h, ALICE);
            assert_eq!(works(&mut h, id, &token), (true, true), "{name}");
            end(&mut h);
            assert_eq!(works(&mut h, id, &token), (false, false), "{name}");
        }
    }

    #[test]
    fn a_session_that_ends_by_any_method_ends_its_credentials() {
        session_enders::<MemoryStore>();
        session_enders::<SqliteStore>();
    }

    /// Owner detached without ending sessions, and a rotation, end nothing.
    #[test]
    fn a_detach_that_keeps_sessions_keeps_the_credential() {
        let mut h = harness::<SqliteStore>();
        let (id, token) = issue(&mut h, ALICE);
        let r = call(
            &mut h,
            "driver_a",
            "driver.detach",
            &json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "d"}),
        );
        assert!(r.ok().is_some(), "{r:?}");
        assert_eq!(works(&mut h, id, &token), (true, true));
        // Detached: it can still revoke, and no longer issue.
        let r = call(&mut h, "driver_a", ISSUE, &issue_params(None, ALICE));
        assert_eq!(error(&r)["data"]["reason"], json!("not_attached"), "{r:?}");
        let r = call(
            &mut h,
            "driver_a",
            REVOKE,
            &json!({"swarm_id": SWARM, "credential_id": id.to_string()}),
        );
        assert_eq!(r.ok().unwrap()["revoked"], json!([id.to_string()]));
        assert_eq!(works(&mut h, id, &token), (false, false));
    }

    /// SPEC §15.3 table: "The Swarm leaves `kernel` authority" ends the credential,
    /// and a credential that stopped working never works again. A configured member
    /// without a commit binding keeps its session across a downgrade and a later
    /// switch back, so its session alone does not end the credential. The steps are
    /// those of the vector `authority/switch-last-handback`.
    fn leaving_kernel<S: FixtureStore>() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../protocol/vectors/authority/switch-last-handback.json"
        ))
        .unwrap();
        // The attachment below raises `driver_epoch` by one, so every begin does too.
        let mut f = v["input"]["fixture"].clone();
        for g in f["grants"].as_array_mut().unwrap() {
            if let Some(e) = g["request"]["params"].get_mut("expected_driver_epoch") {
                *e = json!(e.as_u64().unwrap().saturating_add(1));
            }
        }
        let mut h = authority_harness::<S>(&f).unwrap();
        let alice = "sess_0123456789ABCDEFGHJKMNPQRS";
        let r = call(
            &mut h,
            "driver_a",
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "att"}),
        );
        assert!(r.ok().is_some(), "{r:?}");
        let (id, token) = issue(&mut h, alice);
        assert_eq!(works(&mut h, id, &token), (true, true));
        let steps = v["input"]["steps"].as_array().unwrap();
        let run = |h: &mut Harness<S>, begin: &str, commit: &str, epoch: u64| {
            let step =
                |n: &str| steps.iter().find(|s| s["name"] == json!(n)).unwrap()["params"].clone();
            let mut p = step(begin);
            // Members and drivers change it, so a switch to `native` does not name it.
            if p["to"] != "native" {
                p["expected_driver_epoch"] = json!(epoch);
            }
            let r = call(h, "operator", "paseo.swarm.mode.begin", &p);
            let t =
                r.ok().unwrap_or_else(|| panic!("{begin}: {}", error(&r)))["transition_id"].clone();
            let mut p = step(commit);
            p.as_object_mut().unwrap().remove("use_results");
            p["transition_id"] = t;
            let r = call(h, "operator", "paseo.swarm.mode.commit", &p);
            assert!(r.ok().is_some(), "{commit}: {}", error(&r));
        };
        run(&mut h, "out", "out_commit", 1);
        assert!(
            !works(&mut h, id, &token).0,
            "a native Swarm serves no session"
        );
        h.tick().unwrap();
        run(&mut h, "back", "back_commit", 2);
        assert_eq!(
            works(&mut h, id, &token),
            (false, false),
            "revived by the switch back"
        );
    }

    #[test]
    fn a_credential_does_not_survive_a_downgrade_and_a_later_switch() {
        leaving_kernel::<MemoryStore>();
        leaving_kernel::<SqliteStore>();
    }

    // ---------------------------------------------------------------- expiry

    /// An expired credential is not "moved from live to revoked", whether or not the
    /// timer recorded the expiry first.
    fn revoke_expired<S: FixtureStore>(tick: bool) {
        for by_session in [false, true] {
            let mut h = harness::<S>();
            let (id, _) = issue(&mut h, ALICE);
            h.clock.advance(TTL_DEFAULT_MS);
            if tick {
                h.tick().unwrap();
            }
            let p = if by_session {
                json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1}})
            } else {
                json!({"swarm_id": SWARM, "credential_id": id.to_string()})
            };
            let r = call(&mut h, "operator", REVOKE, &p);
            assert_eq!(
                r.ok().unwrap()["revoked"],
                json!([]),
                "session {by_session}: {:?}",
                state(&h, &id)
            );
        }
    }

    #[test]
    fn a_recorded_expiry_is_not_revoked() {
        revoke_expired::<MemoryStore>(true);
        revoke_expired::<SqliteStore>(true);
    }

    #[test]
    fn an_expiry_the_revoke_sees_first_is_not_revoked() {
        revoke_expired::<MemoryStore>(false);
        revoke_expired::<SqliteStore>(false);
    }

    // ---------------------------------------------------------------- audit

    /// SPEC §15.3 "Effect": `credential.issued` holds every field except the token
    /// and its hash. The ceiling is the authority that was handed out.
    #[test]
    fn the_issue_audit_names_the_ceiling() {
        let mut h = harness::<SqliteStore>();
        let mut p = issue_params(None, ALICE);
        p["ceiling"] = json!([{"capability": "team.message", "scope": ["bob"]}]);
        assert!(call(&mut h, "driver_a", ISSUE, &p).ok().is_some());
        let details = FixtureStore::audit_details(h.service.store());
        let (_, d) = details
            .iter()
            .find(|(k, _)| k == "credential.issued")
            .unwrap();
        println!("AUDIT {d}");
        assert!(d.contains("team.message") && d.contains("bob"), "{d}");
    }

    // ---------------------------------------------------------------- gate

    /// A refusal after the gate keeps the grant consumed and stores no operation;
    /// here the result that does not fit the frame.
    #[test]
    fn an_operator_result_too_large_keeps_the_grant_consumed() {
        let h = authority_harness::<SqliteStore>(&fixture()).unwrap();
        let mut h = h
            .restart_with(|c| {
                c.max_frame = 160;
                c.kernel_instance = Some(INSTANCE.parse().unwrap());
            })
            .unwrap();
        let r = call(
            &mut h,
            "operator",
            ISSUE,
            &issue_params(Some("op-1"), ALICE),
        );
        assert_eq!(error(&r)["code"], json!("invalid_params"), "{r:?}");
        let used = h.service.store().all_grants().unwrap();
        assert_eq!(used.iter().filter(|g| g.consumed_at.is_some()).count(), 1);
        assert!(
            !FixtureStore::audit_details(h.service.store())
                .iter()
                .any(|(k, _)| k == "credential.issued")
        );
    }

    // ---------------------------------------------------------- ceiling and limits

    /// §15.3 check 8, §15.7: scopes narrow and never widen, over the union of the
    /// member's grants; a refusal issues nothing.
    fn ceilings<S: FixtureStore>() {
        let msg = |scope: Value| json!({"capability": "team.message", "scope": scope});
        let cases = [
            (json!([msg(json!(["bob"]))]), true),
            (json!([msg(json!(["lead"])), msg(json!(["bob"]))]), true),
            (
                json!([msg(json!(["bob", "lead"])), {"capability": "web.search"}]),
                true,
            ),
            (json!([msg(json!(["alice"]))]), false),
            (json!([msg(json!(["bob", "carol"]))]), false),
            (json!([msg(json!("*"))]), false),
            (
                json!([{"capability": "web.search"}, {"capability": "web.fetch"}]),
                false,
            ),
            (json!([{"capability": "swarm.terminate"}]), false),
            (json!([{"capability": "acme:read"}]), false),
        ];
        for (ceiling, allowed) in cases {
            let mut h = harness::<S>();
            let mut p = issue_params(None, ALICE);
            p["ceiling"] = ceiling.clone();
            let r = call(&mut h, "driver_a", ISSUE, &p);
            if allowed {
                let ok = r.ok().unwrap_or_else(|| panic!("{ceiling}: {}", error(&r)));
                assert_eq!(ok["ceiling"], ceiling);
            } else {
                let e = error(&r);
                assert_eq!(e["code"], json!("forbidden"), "{ceiling}: {e}");
                assert_eq!(
                    e["data"]["reason"],
                    json!("ceiling_exceeds"),
                    "{ceiling}: {e}"
                );
                let audit = FixtureStore::audit_details(h.service.store());
                assert!(
                    !audit.iter().any(|(k, _)| k == "credential.issued"),
                    "{ceiling}"
                );
            }
        }
        let mut h = harness::<S>();
        let mut p = issue_params(None, ALICE);
        p["ceiling"] = json!(vec![json!({"capability": "web.search"}); 33]);
        let r = call(&mut h, "driver_a", ISSUE, &p);
        assert_eq!(error(&r)["code"], json!("invalid_params"));
    }

    #[test]
    fn a_ceiling_is_a_subset_of_the_members_grants() {
        ceilings::<MemoryStore>();
        ceilings::<SqliteStore>();
    }

    /// §15.3 check 10: 1,024 live credentials per Swarm; only a revocation or an
    /// expiry makes room. At the store: a policy has too few members to reach it
    /// with four credentials each and one more session.
    fn per_swarm<S: FixtureStore>() {
        let mut h = harness::<S>();
        let swarm = h.swarm;
        let member = "alice".parse().unwrap();
        let alice = h.service.store().current_session(&swarm, &member);
        let alice = alice.unwrap().unwrap();
        let session = |n: usize| -> SessionId { format!("sess_{n:026}").parse().unwrap() };
        let store = h.service.store_mut();
        for n in 0..257 {
            let mut s = alice.clone();
            s.session_id = session(n);
            s.member = format!("m{n}").parse().unwrap();
            FixtureStore::seed_session(store, s).unwrap();
        }
        let new = |n: usize| {
            let mut token_hash = [0u8; 32];
            token_hash[..8].copy_from_slice(&n.to_be_bytes());
            NewCredential {
                credential: Credential {
                    credential_id: format!("cred_{n:026}").parse().unwrap(),
                    swarm,
                    member: format!("m{}", n / 4).parse().unwrap(),
                    session: session(n / 4),
                    epoch: alice.epoch,
                    ceiling: None,
                    issued_by: PrincipalRef::Driver(DRV_A.parse().unwrap()),
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(NOW.saturating_add(if n == 1 { 60_000 } else { 120_000 })),
                    state: CredentialState::Live,
                },
                token_hash,
                audit: AuditEvent {
                    kind: "credential.issued",
                    detail: String::new(),
                },
                operation: None,
            }
        };
        for n in 0..1_024 {
            store.issue_credential(new(n), WallMs(NOW)).unwrap();
        }
        let full = Err(StoreError::Exhausted);
        assert_eq!(store.issue_credential(new(1_024), WallMs(NOW)), full);
        let one = Revoke::One(new(0).credential.credential_id);
        let audit = |_: &Credential| AuditEvent {
            kind: "credential.revoked",
            detail: String::new(),
        };
        let moved = store.revoke_credentials(&swarm, one, WallMs(NOW), &audit);
        assert_eq!(moved.unwrap().len(), 1);
        store.issue_credential(new(1_024), WallMs(NOW)).unwrap();
        assert_eq!(store.issue_credential(new(1_025), WallMs(NOW)), full);
        // The expiry of one makes room, before any timer recorded it.
        let later = WallMs(NOW + 60_000);
        store.issue_credential(new(1_025), later).unwrap();
        assert_eq!(store.issue_credential(new(1_026), later), full);
    }

    #[test]
    fn a_swarm_holds_at_most_1024_live_credentials() {
        per_swarm::<MemoryStore>();
        per_swarm::<SqliteStore>();
    }

    // ---------------------------------------------------------------- races

    /// Runs `other` on a second connection at the first check of the credential
    /// write of an issue by `who`.
    fn race(
        h: &mut Harness<SqliteStore>,
        who: &str,
        p: &Value,
        other: impl FnOnce(&mut Service<SqliteStore>) + Send + 'static,
    ) -> Response {
        let dir = h.service.store().dir().unwrap().to_owned();
        let (node, clock) = (h.node, h.clock.clone());
        let ran = Arc::new(Mutex::new(false));
        let flag = ran.clone();
        h.faults.hook(points::CREDENTIAL, move || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            let mut cfg = Config::new(node);
            cfg.kernel_instance = Some(INSTANCE.parse().unwrap());
            let random = Arc::new(SeededRandom::new(77));
            let mut s = Service::new(store, clock, random, Arc::new(NoFaults), cfg).unwrap();
            other(&mut s);
            *flag.lock().unwrap() = true;
        });
        let r = call(h, who, ISSUE, p);
        assert!(*ran.lock().unwrap(), "the other connection ran");
        r
    }

    fn issued(h: &Harness<SqliteStore>) -> usize {
        let a = FixtureStore::audit_details(h.service.store());
        a.iter().filter(|(k, _)| k == "credential.issued").count()
    }

    #[test]
    fn an_issue_whose_issuer_is_revoked_meanwhile_is_unauthenticated() {
        for (who, id) in [
            ("driver_a", PrincipalRef::Driver(DRV_A.parse().unwrap())),
            ("operator", PrincipalRef::Operator(OP.parse().unwrap())),
        ] {
            let mut h = harness::<SqliteStore>();
            let p = issue_params((who == "operator").then_some("op-1"), ALICE);
            let r = race(&mut h, who, &p, move |s| {
                s.revoke_principal(&id).unwrap();
            });
            assert_eq!(error(&r)["code"], json!("unauthenticated"), "{who}: {r:?}");
            assert_eq!(issued(&h), 0, "{who}");
        }
    }

    #[test]
    fn an_issue_whose_session_is_replaced_meanwhile_is_a_conflict() {
        let mut h = harness::<SqliteStore>();
        let mut s = h
            .service
            .store()
            .current_session(&h.swarm, &"alice".parse().unwrap())
            .unwrap()
            .unwrap();
        s.epoch = s.epoch.next().unwrap();
        s.session_id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let r = race(&mut h, "driver_a", &issue_params(None, ALICE), move |o| {
            FixtureStore::seed_session(o.store_mut(), s).unwrap();
        });
        assert_eq!(error(&r)["code"], json!("conflict"), "{r:?}");
        assert_eq!(issued(&h), 0);
    }

    #[test]
    fn a_concurrent_replay_of_one_issue_withholds_the_token() {
        let mut h = harness::<SqliteStore>();
        let p = issue_params(Some("op-1"), ALICE);
        let c = h
            .caller("operator")
            .unwrap()
            .on(ConnectionId(3))
            .at(Version::V0_3);
        let p2 = p.clone();
        let slot = Arc::new(Mutex::new(Value::Null));
        let out = slot.clone();
        let r = race(&mut h, "operator", &p, move |s| {
            let q = parse_params(
                Method::SessionCredentialIssue,
                p2.as_object().unwrap().clone(),
            );
            let reply = s.handle_request(&c, Method::SessionCredentialIssue, q.unwrap(), None);
            *out.lock().unwrap() = Value::Object(reply.result.unwrap());
        });
        let winner = slot.lock().unwrap().clone();
        assert!(winner["token"].is_string(), "{winner}");
        let loser = r.ok().unwrap_or_else(|| panic!("{r:?}"));
        assert_eq!(loser["credential_withheld"], json!(true));
        assert!(loser.get("token").is_none());
        assert_eq!(loser["credential_id"], winner["credential_id"]);
        assert_eq!(issued(&h), 1);
    }

    #[test]
    fn the_session_limit_holds_against_a_concurrent_issue() {
        let mut h = harness::<SqliteStore>();
        for _ in 0..3 {
            issue(&mut h, ALICE);
        }
        let c = h
            .caller("operator")
            .unwrap()
            .on(ConnectionId(3))
            .at(Version::V0_3);
        let r = race(&mut h, "driver_a", &issue_params(None, ALICE), move |s| {
            let q = issue_params(Some("op-1"), ALICE);
            let q = parse_params(
                Method::SessionCredentialIssue,
                q.as_object().unwrap().clone(),
            );
            s.handle_request(&c, Method::SessionCredentialIssue, q.unwrap(), None)
                .result
                .unwrap();
        });
        assert_eq!(
            error(&r)["data"],
            json!({"reason": "credential_limit"}),
            "{r:?}"
        );
        assert_eq!(issued(&h), 4);
    }
}
