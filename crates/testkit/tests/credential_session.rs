//! A session credential as a principal (SPEC §15.3 "Presentation", H1-4 step c)
//! on both store backends, without Paseo: its token verifies as `role: session`
//! with its Swarm, member and session; the caller built from it is bound to its
//! one Swarm; and the liveness the service reads at every request and the
//! transport at every tick ends with each row of the revocation table: explicit
//! revocation, the issuer's revocation, a replaced session, a member removed from
//! the policy, a stale epoch and expiry. The timer records expiry once and prunes
//! dead records after their retention.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{CredentialState, DEAD_RETENTION_MS, TTL_DEFAULT_MS};
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_core::traits::{PolicyRecord, PrincipalRef, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::handshake::{AuthResult, ClientRole, PrincipalKind, Version};
    use swarm_kernel_proto::preauth::{Authenticated, TokenVerifier};
    use swarm_kernel_proto::text::Str;
    use swarm_kernel_server::auth::{PrincipalVerifier, revoke_principal};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const ISSUER: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const ISSUE: &str = "session.credential.issue";
    const REVOKE: &str = "session.credential.revoke";

    /// A `kernel` Swarm: `driver_a` owns lead's and alice's sessions; `issuer` is
    /// an operator without a passphrase that holds a grant for each issue.
    fn fixture() -> Value {
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"}],
                "members": [
                    {"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "issuer": {"kind": "operator", "id": ISSUER, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1}],
            "passphrases": ["operator"],
            "grants": []
        });
        for n in 1..=3 {
            let p = issue_params(n);
            let g = json!({"operator": "issuer", "kind": "operation", "method": ISSUE,
                "swarm_id": SWARM, "operation_id": p["operation_id"].clone(),
                "request": {"method": ISSUE, "params": p}});
            f["grants"].as_array_mut().expect("grants").push(g);
        }
        f
    }

    fn issue_params(n: u8) -> Value {
        json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1},
            "operation_id": format!("op-{n}")})
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).expect("caller").on(ConnectionId(1));
        h.call_at(&c, Version::V0_3, method, p)
    }

    /// Issues alice's `n`th credential as `issuer`: its ID and token.
    fn issue<S: FixtureStore>(h: &mut Harness<S>, n: u8) -> (CredentialId, [u8; 32]) {
        let r = call(h, "issuer", ISSUE, &issue_params(n));
        let ok = r.ok().unwrap_or_else(|| panic!("issue: {r:?}"));
        let id = ok["credential_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("credential id");
        let token = b64::decode_32(ok["token"].as_str().expect("token")).expect("32 bytes");
        (id, token)
    }

    /// The caller the transport builds for the credential at epoch 1.
    fn session_caller(id: CredentialId) -> Caller {
        let mut c = Caller::session(id, SWARM.parse().expect("swarm")).at(Version::V0_3);
        c.credential_epoch = Some(1);
        c
    }

    fn verify<S: FixtureStore>(h: &Harness<S>, token: &[u8; 32]) -> Option<AuthResult> {
        let now = WallMs(h.clock_now());
        PrincipalVerifier::new(h.service.store())
            .at(now)
            .verify(token)
    }

    fn live<S: FixtureStore>(h: &Harness<S>, id: CredentialId) -> bool {
        matches!(h.service.credential_current(&session_caller(id)), Ok(true))
    }

    fn state<S: FixtureStore>(h: &Harness<S>, id: &CredentialId) -> Option<CredentialState> {
        h.service
            .store()
            .credential(id)
            .expect("read")
            .map(|c| c.state)
    }

    fn audits<S: FixtureStore>(h: &Harness<S>, kind: &str) -> usize {
        h.service
            .store()
            .audit_details()
            .iter()
            .filter(|(k, _)| k == kind)
            .count()
    }

    trait Clock {
        fn clock_now(&self) -> u64;
    }

    impl<S: FixtureStore> Clock for Harness<S> {
        fn clock_now(&self) -> u64 {
            use swarm_kernel_core::traits::Clock as _;
            self.clock.wall().0
        }
    }

    fn both(test: fn(&str, &dyn Fn() -> Box<dyn Case>)) {
        test("memory", &|| Box::new(harness::<MemoryStore>()));
        test("sqlite", &|| Box::new(harness::<SqliteStore>()));
    }

    fn harness<S: FixtureStore>() -> Harness<S> {
        authority_harness::<S>(&fixture()).expect("harness")
    }

    /// Object-safe access to one harness, so each test runs on both backends.
    trait Case {
        fn issue(&mut self, n: u8) -> (CredentialId, [u8; 32]);
        fn verify(&self, token: &[u8; 32]) -> Option<AuthResult>;
        fn verifier_without_clock(&self, token: &[u8; 32]) -> Option<AuthResult>;
        fn live(&self, id: CredentialId) -> bool;
        fn live_at_epoch(&self, id: CredentialId, epoch: u64) -> bool;
        fn state(&self, id: &CredentialId) -> Option<CredentialState>;
        fn audits(&self, kind: &str) -> usize;
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Response;
        fn revoke_issuer(&mut self);
        fn rebind_alice(&mut self);
        fn remove_alice_from_policy(&mut self);
        fn advance(&mut self, ms: u64);
        fn set_wall(&mut self, ms: u64);
        fn tick(&mut self);
    }

    impl<S: FixtureStore + 'static> Case for Harness<S> {
        fn issue(&mut self, n: u8) -> (CredentialId, [u8; 32]) {
            issue(self, n)
        }
        fn verify(&self, token: &[u8; 32]) -> Option<AuthResult> {
            verify(self, token)
        }
        fn verifier_without_clock(&self, token: &[u8; 32]) -> Option<AuthResult> {
            PrincipalVerifier::new(self.service.store()).verify(token)
        }
        fn live(&self, id: CredentialId) -> bool {
            live(self, id)
        }
        fn live_at_epoch(&self, id: CredentialId, epoch: u64) -> bool {
            let mut c = session_caller(id);
            c.credential_epoch = Some(epoch);
            matches!(self.service.credential_current(&c), Ok(true))
        }
        fn state(&self, id: &CredentialId) -> Option<CredentialState> {
            state(self, id)
        }
        fn audits(&self, kind: &str) -> usize {
            audits(self, kind)
        }
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Response {
            call(self, who, method, p)
        }
        fn revoke_issuer(&mut self) {
            let who = PrincipalRef::Operator(ISSUER.parse().expect("op"));
            revoke_principal(self.service.store_mut(), &who, WallMs(NOW)).expect("revoke");
            assert!(
                self.service
                    .store()
                    .principal(&who)
                    .expect("read")
                    .expect("row")
                    .revoked
            );
        }
        fn rebind_alice(&mut self) {
            let mut s = self
                .service
                .store()
                .current_session(&self.swarm, &"alice".parse().expect("member"))
                .expect("read")
                .expect("session");
            s.epoch = s.epoch.next().expect("epoch");
            s.session_id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().expect("id");
            self.service.store_mut().seed_session(s).expect("seed");
        }
        fn remove_alice_from_policy(&mut self) {
            let old = self
                .service
                .store()
                .policy(&self.swarm)
                .expect("read")
                .expect("policy");
            let mut wire: Value = serde_json::from_slice(&old.policy).expect("json");
            wire["members"]
                .as_array_mut()
                .expect("members")
                .retain(|m| m["member_id"] != json!("alice"));
            let record = PolicyRecord {
                revision: old.revision.saturating_add(1),
                policy: serde_json::to_vec(&wire).expect("encode"),
                ..old
            };
            self.service.store_mut().seed_policy(record).expect("seed");
        }
        fn advance(&mut self, ms: u64) {
            self.clock.advance(ms);
            self.service.observe_wall();
        }
        fn set_wall(&mut self, ms: u64) {
            self.clock.set_wall(WallMs(ms));
            self.service.observe_wall();
        }
        fn tick(&mut self) {
            self.service.tick().expect("tick");
        }
    }

    /// A credential's token verifies as `role: session`: the principal names the
    /// credential, its Swarm, member and session, the scopes are exactly its
    /// Swarm, and the recorded epoch is the session's. Without the kernel clock,
    /// or for a token nobody holds, nothing verifies.
    #[test]
    fn a_credential_token_verifies_as_its_session() {
        both(|name, make| {
            let mut h = make();
            let (id, token) = h.issue(1);
            let auth = h.verify(&token).unwrap_or_else(|| panic!("{name}"));
            let p = &auth.principal;
            assert_eq!(p.kind, PrincipalKind::Session, "{name}");
            assert_eq!(p.id, id.to_string(), "{name}");
            assert!(p.operator.is_none(), "{name}");
            assert_eq!(
                p.swarm_id.as_ref().map(|s| s.0.to_string()).as_deref(),
                Some(SWARM)
            );
            assert_eq!(
                p.member_id.as_ref().map(|m| m.0.to_string()).as_deref(),
                Some("alice")
            );
            let s = p.session.as_ref().expect("session");
            assert_eq!(s.session_id.0.to_string(), ALICE, "{name}");
            assert_eq!(s.epoch.get(), 1, "{name}");
            assert!(p.is_valid(), "{name}");
            let scopes: Vec<String> = auth.scopes.iter().map(|s| s.0.to_string()).collect();
            assert_eq!(scopes, vec![SWARM.to_owned()], "{name}");
            assert!(h.verifier_without_clock(&token).is_none(), "{name}");
            assert!(h.verify(&[0x5a; 32]).is_none(), "{name}");
            // Alice's second credential verifies as the second one.
            let (id2, token2) = h.issue(2);
            let auth2 = h.verify(&token2).expect("second");
            assert_eq!(auth2.principal.id, id2.to_string(), "{name}");
        });
    }

    fn authenticated(role: ClientRole, auth: AuthResult) -> Authenticated {
        Authenticated {
            role,
            version: Version::V0_3,
            auth,
            capabilities: Vec::new(),
            max_frame: 1_048_576,
        }
    }

    /// The caller of a session connection is bound to the credential's one Swarm;
    /// a session principal under another role, or with scopes that disagree with
    /// its Swarm, has no caller (refuse when uncertain).
    #[test]
    fn the_session_caller_is_bound_to_its_one_swarm() {
        both(|name, make| {
            let mut h = make();
            let (id, token) = h.issue(1);
            let auth = h.verify(&token).expect("verified");
            let caller =
                Caller::from_authenticated(&authenticated(ClientRole::Session, auth.clone()))
                    .unwrap_or_else(|| panic!("{name}"));
            assert_eq!(caller.principal, PrincipalRef::Session(id), "{name}");
            assert_eq!(caller.credential_id(), Some(id), "{name}");
            assert_eq!(caller.role(), ClientRole::Session, "{name}");
            let scopes: Vec<String> = caller.scopes.iter().map(ToString::to_string).collect();
            assert_eq!(scopes, vec![SWARM.to_owned()], "{name}");
            for role in [
                ClientRole::Operator,
                ClientRole::Driver,
                ClientRole::Observer,
            ] {
                assert!(
                    Caller::from_authenticated(&authenticated(role, auth.clone())).is_none(),
                    "{name}: {role:?}"
                );
            }
            let mut wider = auth.clone();
            wider.scopes.push(Str("swarm_1123456789ABCDEFGHJKMNPQRS"
                .parse()
                .expect("swarm")));
            assert!(
                Caller::from_authenticated(&authenticated(ClientRole::Session, wider)).is_none(),
                "{name}"
            );
            let mut other = auth;
            other.scopes = vec![Str("swarm_1123456789ABCDEFGHJKMNPQRS"
                .parse()
                .expect("swarm"))];
            assert!(
                Caller::from_authenticated(&authenticated(ClientRole::Session, other)).is_none(),
                "{name}"
            );
        });
    }

    /// Each row of the revocation table ends the credential for the check the
    /// service makes at every request and the transport at every tick; the token
    /// stops verifying for the rows the verifier reads. Alice's other credential
    /// survives an explicit revocation of the first.
    #[test]
    fn every_row_of_the_revocation_table_ends_the_credential() {
        both(|name, make| {
            // Explicit revocation of one credential.
            let mut h = make();
            let (a, ta) = h.issue(1);
            let (b, tb) = h.issue(2);
            assert!(h.live(a) && h.live(b), "{name}");
            let r = h.call(
                "issuer",
                REVOKE,
                &json!({"swarm_id": SWARM, "credential_id": a.to_string()}),
            );
            assert!(r.ok().is_some(), "{name}: {r:?}");
            assert!(!h.live(a), "{name}: revoked");
            assert!(h.verify(&ta).is_none(), "{name}");
            assert!(
                h.live(b) && h.verify(&tb).is_some(),
                "{name}: the other survives"
            );

            // The issuer's revocation.
            let mut h = make();
            let (a, ta) = h.issue(1);
            assert!(h.live(a), "{name}: live before");
            h.revoke_issuer();
            assert!(!h.live(a), "{name}: issuer revoked");
            assert!(h.verify(&ta).is_none(), "{name}");

            // A replaced session.
            let mut h = make();
            let (a, ta) = h.issue(1);
            assert!(h.live(a), "{name}: live before");
            h.rebind_alice();
            assert!(!h.live(a), "{name}: session replaced");
            assert!(h.verify(&ta).is_none(), "{name}");

            // A member removed from the policy: the service refuses it although the
            // token itself still matches a live row.
            let mut h = make();
            let (a, _) = h.issue(1);
            assert!(h.live(a), "{name}: live before");
            h.remove_alice_from_policy();
            assert!(!h.live(a), "{name}: member removed");

            // A connection that authenticated at another epoch.
            let mut h = make();
            let (a, _) = h.issue(1);
            assert!(h.live_at_epoch(a, 1), "{name}");
            assert!(!h.live_at_epoch(a, 2), "{name}: stale epoch");

            // Expiry, by the kernel clock the request observed.
            let mut h = make();
            let (a, ta) = h.issue(1);
            h.advance(TTL_DEFAULT_MS - 1);
            assert!(
                h.live(a) && h.verify(&ta).is_some(),
                "{name}: before expiry"
            );
            h.advance(1);
            assert!(!h.live(a), "{name}: expired");
            assert!(h.verify(&ta).is_none(), "{name}");
        });
    }

    /// The timer records an expiry once, with its audit, and a later clock step
    /// back does not revive it; dead records are pruned after their retention.
    #[test]
    fn the_timer_records_expiry_once_and_prunes_after_retention() {
        both(|name, make| {
            let mut h = make();
            let (a, _) = h.issue(1);
            h.tick();
            assert_eq!(h.state(&a), Some(CredentialState::Live), "{name}");
            h.advance(TTL_DEFAULT_MS);
            h.tick();
            assert!(
                matches!(h.state(&a), Some(CredentialState::Expired { .. })),
                "{name}"
            );
            assert_eq!(h.audits("credential.expired"), 1, "{name}");
            h.tick();
            assert_eq!(h.audits("credential.expired"), 1, "{name}: once");
            assert!(!h.live(a), "{name}");
            // A clock step back does not revive it.
            h.set_wall(NOW);
            h.tick();
            assert!(!h.live(a), "{name}: stays expired");
            assert!(
                matches!(h.state(&a), Some(CredentialState::Expired { .. })),
                "{name}"
            );
            h.set_wall(NOW + TTL_DEFAULT_MS);
            // Retention not yet over: the record stays.
            h.advance(DEAD_RETENTION_MS - 1);
            h.tick();
            assert!(h.state(&a).is_some(), "{name}: kept");
            // A minute later the prune pass is due again and removes it.
            h.advance(61_000);
            h.tick();
            assert_eq!(h.state(&a), None, "{name}: pruned");
        });
    }
}
