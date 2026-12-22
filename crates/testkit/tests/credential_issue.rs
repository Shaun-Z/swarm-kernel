//! `session.credential.issue` and `session.credential.revoke` (SPEC §15.3, H1-4
//! step b) through the service on both store backends, without Paseo: the check
//! order (shape and scope before the gate, Swarm state after it), the replay that
//! withholds the token, the driver path, the ceiling, the limits, the result size,
//! revocation, and that neither the token nor its hash reaches the audit or the
//! operation store.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{CredentialState, TTL_DEFAULT_MS};
    use swarm_kernel_core::ids::{CredentialId, OperationId};
    use swarm_kernel_core::traits::{OperationKey, PrincipalRef};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const ISSUE: &str = "session.credential.issue";
    const REVOKE: &str = "session.credential.revoke";

    /// A `kernel` Swarm with a format-2 policy: `driver_a` owns lead's and alice's
    /// sessions, `driver_b` bob's. `alice` may message everyone and search the web.
    /// `other` is an operator without a passphrase. `OTHER` is a `native` Swarm in
    /// the operator's scope.
    fn fixture(authority: &str) -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"},
                    {"role_id": "worker", "grants": [
                        {"capability": "team.message", "scope": "*"},
                        {"capability": "web.search"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "worker"},
                    {"member_id": "bob", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "other": {"kind": "operator", "id": OP2, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": authority, "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "passphrases": ["operator"],
            "grants": []
        })
    }

    fn harness<S: FixtureStore>(f: &Value) -> Harness<S> {
        authority_harness::<S>(f).expect("harness")
    }

    /// An `operation` grant for exactly `params` (SPEC §15.3 check 4).
    fn grant(f: &mut Value, who: &str, params: &Value) {
        let g = json!({"operator": who, "kind": "operation", "method": ISSUE,
            "swarm_id": params["swarm_id"].clone(),
            "operation_id": params["operation_id"].clone(),
            "request": {"method": ISSUE, "params": params}});
        f["grants"].as_array_mut().expect("grants").push(g);
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).expect("caller").on(ConnectionId(1));
        h.call_at(&c, Version::V0_3, method, p)
    }

    fn attach<S: FixtureStore>(h: &mut Harness<S>, who: &str) {
        let r = call(
            h,
            who,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("att-{who}")}),
        );
        assert!(r.ok().is_some(), "{r:?}");
    }

    fn session(id: &str) -> Value {
        json!({"session_id": id, "epoch": 1})
    }

    /// The error as written: the harness decodes errors without 0.3 `data`.
    fn error(r: &Response) -> Value {
        serde_json::from_slice::<Value>(&r.raw).map_or(Value::Null, |v| v["error"].clone())
    }

    fn code(r: &Response) -> Option<String> {
        error(r)["code"].as_str().map(str::to_owned)
    }

    fn reason(r: &Response) -> Option<String> {
        error(r)["data"]["reason"].as_str().map(str::to_owned)
    }

    fn consumed<S: FixtureStore>(h: &Harness<S>) -> usize {
        h.service
            .store()
            .all_grants()
            .expect("grants")
            .iter()
            .filter(|g| g.consumed_at.is_some())
            .count()
    }

    fn credentials<S: FixtureStore>(h: &Harness<S>, ids: &[&Value]) -> Vec<CredentialState> {
        ids.iter()
            .map(|v| {
                let id: CredentialId = v.as_str().expect("id").parse().expect("credential id");
                h.service
                    .store()
                    .credential(&id)
                    .expect("read")
                    .expect("stored")
                    .state
            })
            .collect()
    }

    /// Builds one harness from a fixture.
    type Make = Box<dyn Fn(&Value) -> Box<dyn Run>>;

    fn both(test: fn(&str, Make)) {
        test(
            "memory",
            Box::new(|f| Box::new(harness::<MemoryStore>(f)) as Box<dyn Run>),
        );
        test(
            "sqlite",
            Box::new(|f| Box::new(harness::<SqliteStore>(f)) as Box<dyn Run>),
        );
    }

    /// Object-safe access to one harness, so each test runs on both backends.
    trait Run {
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Response;
        fn attach(&mut self, who: &str);
        fn consumed(&self) -> usize;
        fn states(&self, ids: &[&Value]) -> Vec<CredentialState>;
        fn audit(&self) -> Vec<(String, String)>;
        fn snapshot(&self) -> String;
        fn operation_result(&self, op: &str) -> Option<Vec<u8>>;
        fn db_bytes(&self) -> Option<Vec<u8>>;
        fn rebind(&mut self, member: &str);
        fn set_max_frame(self: Box<Self>, max: usize) -> Box<dyn Run>;
    }

    impl<S: FixtureStore + 'static> Run for Harness<S> {
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Response {
            call(self, who, method, p)
        }
        fn attach(&mut self, who: &str) {
            attach(self, who);
        }
        fn consumed(&self) -> usize {
            consumed(self)
        }
        fn states(&self, ids: &[&Value]) -> Vec<CredentialState> {
            credentials(self, ids)
        }
        fn audit(&self) -> Vec<(String, String)> {
            self.service.store().audit_details()
        }
        fn snapshot(&self) -> String {
            self.service.store().snapshot_text()
        }
        fn operation_result(&self, op: &str) -> Option<Vec<u8>> {
            let key = OperationKey {
                principal: PrincipalRef::Operator(OP.parse().ok()?),
                method: ISSUE,
                operation_id: op.parse::<OperationId>().ok()?,
            };
            self.service.store().operation(&key).ok()?.map(|o| o.result)
        }
        fn db_bytes(&self) -> Option<Vec<u8>> {
            let dir = self.service.store().temp_dir()?;
            let mut all = Vec::new();
            for entry in std::fs::read_dir(dir).ok()? {
                let path = entry.ok()?.path();
                if path.is_file() {
                    all.extend(std::fs::read(path).ok()?);
                }
            }
            Some(all)
        }
        fn rebind(&mut self, member: &str) {
            let mut s = self
                .service
                .store()
                .current_session(&self.swarm, &member.parse().expect("member"))
                .expect("read")
                .expect("session");
            s.epoch = s.epoch.next().expect("epoch");
            s.session_id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().expect("id");
            self.service.store_mut().seed_session(s).expect("seed");
        }
        fn set_max_frame(self: Box<Self>, max: usize) -> Box<dyn Run> {
            Box::new(
                (*self)
                    .restart_with(|c| c.max_frame = max)
                    .expect("restart"),
            )
        }
    }

    fn issue_params(op: Option<&str>, s: &str) -> Value {
        let mut p = json!({"swarm_id": SWARM, "session": session(s)});
        if let Some(op) = op {
            p["operation_id"] = json!(op);
        }
        p
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Item 2 (Lead #327): the token is returned once. The fresh result carries a
    /// 32-byte token, and the credential's stored hash is its SHA-256; the replay
    /// returns `credential_withheld` and writes nothing; neither the token nor its
    /// hash is in the audit log, the operation store or (SQLite) anywhere in the
    /// ledger files except the hash in the credential row itself.
    #[test]
    fn an_operator_issue_returns_the_token_once_and_never_stores_it() {
        both(|name, make| {
            let mut f = fixture("kernel");
            let p = issue_params(Some("op-1"), ALICE);
            grant(&mut f, "operator", &p);
            let mut h = make(&f);
            let r = h.call("operator", ISSUE, &p);
            let fresh = r.ok().unwrap_or_else(|| panic!("{name}: {r:?}")).clone();
            let token_text = fresh["token"].as_str().expect("token").to_owned();
            let token = b64::decode_32(&token_text).expect("32 bytes");
            assert_eq!(
                fresh["expires_at_ms"],
                json!(NOW + TTL_DEFAULT_MS),
                "{name}"
            );
            assert!(fresh.get("credential_withheld").is_none(), "{name}");
            assert_eq!(h.consumed(), 1, "{name}");
            assert_eq!(
                h.states(&[&fresh["credential_id"]]),
                vec![CredentialState::Live],
                "{name}"
            );
            let hash = token_hash(&token);
            // The replay: the stored result, never the token, and no write.
            let before = h.snapshot();
            let again = h.call("operator", ISSUE, &p);
            let replay = again.ok().unwrap_or_else(|| panic!("{name}: {again:?}"));
            assert_eq!(replay.get("token"), None, "{name}");
            assert_eq!(replay["credential_withheld"], json!(true), "{name}");
            assert_eq!(replay["credential_id"], fresh["credential_id"], "{name}");
            assert_eq!(h.snapshot(), before, "{name}: the replay wrote");
            // Other params under the same operation_id: a conflict.
            let mut other = p.clone();
            other["ttl_ms"] = json!(60_000);
            assert_eq!(
                code(&h.call("operator", ISSUE, &other)).as_deref(),
                Some("conflict")
            );
            // Nowhere but the credential row.
            let needles = [
                token_text.clone(),
                hex(&token),
                hex(&hash),
                b64::encode(&hash),
            ];
            let stored =
                String::from_utf8(h.operation_result("op-1").expect("stored op")).expect("utf-8");
            for (kind, detail) in h.audit() {
                for n in &needles {
                    assert!(!detail.contains(n.as_str()), "{name}: {kind} {detail}");
                }
            }
            for n in &needles {
                assert!(!stored.contains(n.as_str()), "{name}: operation {stored}");
            }
            if let Some(bytes) = h.db_bytes() {
                let find = |n: &[u8]| bytes.windows(n.len()).any(|w| w == n);
                assert!(!find(&token), "{name}: the raw token is in the ledger");
                assert!(!find(token_text.as_bytes()), "{name}: the token text");
                assert!(!find(hex(&hash).as_bytes()), "{name}: the hex hash");
                assert!(find(&hash), "{name}: the credential row keeps the hash");
            }
        });
    }

    /// SPEC §15.3 checks 1–4: the shape and the scope come before the gate and
    /// consume no grant; an operator without a grant gets `approval_required`.
    #[test]
    fn shape_and_scope_are_checked_before_the_gate() {
        both(|name, make| {
            let mut f = fixture("kernel");
            let p = issue_params(Some("op-1"), ALICE);
            grant(&mut f, "operator", &p);
            let mut h = make(&f);
            // No operation_id on an operator call.
            let r = h.call("operator", ISSUE, &issue_params(None, ALICE));
            assert_eq!(code(&r).as_deref(), Some("invalid_params"), "{name}: {r:?}");
            // A Swarm outside the scope.
            let mut out = p.clone();
            out["swarm_id"] = json!(OTHER);
            let r = h.call("operator", ISSUE, &out);
            assert_eq!(code(&r).as_deref(), Some("not_found"), "{name}: {r:?}");
            // TTL outside the range is the schema's.
            let mut ttl = p.clone();
            ttl["ttl_ms"] = json!(59_999);
            assert_eq!(
                code(&h.call("operator", ISSUE, &ttl)).as_deref(),
                Some("invalid_params")
            );
            assert_eq!(h.consumed(), 0, "{name}");
            // No grant: refused at the gate (an operator without a passphrase too).
            let r = h.call("other", ISSUE, &issue_params(Some("op-2"), ALICE));
            assert_eq!(
                (code(&r).as_deref(), reason(&r).as_deref()),
                (Some("forbidden"), Some("approval_required")),
                "{name}"
            );
            // A driver never sends an operation_id.
            h.attach("driver_a");
            let r = h.call("driver_a", ISSUE, &issue_params(Some("op-3"), ALICE));
            assert_eq!(code(&r).as_deref(), Some("invalid_params"), "{name}: {r:?}");
            assert_eq!(h.consumed(), 0, "{name}");
        });
    }

    /// SPEC §15.3 check 5, after the gate: a `native` Swarm is refused, and the
    /// grant stays consumed.
    #[test]
    fn a_native_swarm_is_refused_after_the_grant_is_consumed() {
        both(|name, make| {
            let mut f = fixture("native");
            let p = issue_params(Some("op-1"), ALICE);
            grant(&mut f, "operator", &p);
            let mut h = make(&f);
            let r = h.call("operator", ISSUE, &p);
            assert_eq!(
                (code(&r).as_deref(), reason(&r).as_deref()),
                (Some("conflict"), Some("not_kernel_primary")),
                "{name}: {r:?}"
            );
            assert_eq!(h.consumed(), 1, "{name}");
        });
    }

    /// A driver issues only on its attached connection and only for sessions it
    /// owns; it needs no grant, stores no operation, and a retry issues another
    /// credential.
    #[test]
    fn a_driver_issues_for_its_own_current_sessions() {
        both(|name, make| {
            let mut h = make(&fixture("kernel"));
            let p = issue_params(None, ALICE);
            let r = h.call("driver_a", ISSUE, &p);
            assert_eq!(
                (code(&r).as_deref(), reason(&r).as_deref()),
                (Some("conflict"), Some("not_attached")),
                "{name}"
            );
            h.attach("driver_a");
            let a = h.call("driver_a", ISSUE, &p);
            let b = h.call("driver_a", ISSUE, &p);
            let (a, b) = (a.ok().expect("first"), b.ok().expect("second"));
            assert_ne!(a["credential_id"], b["credential_id"], "{name}");
            assert_ne!(a["token"], b["token"], "{name}");
            // bob's session belongs to driver_b: not revealed.
            let r = h.call("driver_a", ISSUE, &issue_params(None, BOB));
            assert_eq!(code(&r).as_deref(), Some("not_found"), "{name}");
            // A stale epoch.
            let mut stale = p.clone();
            stale["session"]["epoch"] = json!(2);
            assert_eq!(
                code(&h.call("driver_a", ISSUE, &stale)).as_deref(),
                Some("conflict")
            );
            // A superseded session.
            h.rebind("alice");
            assert_eq!(
                code(&h.call("driver_a", ISSUE, &p)).as_deref(),
                Some("conflict")
            );
        });
    }

    /// SPEC §15.3 checks 8 and 9: a ceiling must be delegable from the member's
    /// grants (`[]` is receive-only and always is); at most 4 per session.
    #[test]
    fn ceilings_must_be_delegable_and_sessions_hold_at_most_four() {
        both(|name, make| {
            let mut h = make(&fixture("kernel"));
            h.attach("driver_a");
            let with = |c: Value| {
                let mut p = issue_params(None, ALICE);
                p["ceiling"] = c;
                p
            };
            let r = h.call(
                "driver_a",
                ISSUE,
                &with(json!([{"capability": "swarm.spawn"}])),
            );
            assert_eq!(
                (code(&r).as_deref(), reason(&r).as_deref()),
                (Some("forbidden"), Some("ceiling_exceeds")),
                "{name}: {r:?}"
            );
            let ok = h.call("driver_a", ISSUE, &with(json!([])));
            assert_eq!(
                ok.ok().expect("receive only")["ceiling"],
                json!([]),
                "{name}"
            );
            let ok = h.call(
                "driver_a",
                ISSUE,
                &with(json!([{"capability": "web.search"}])),
            );
            assert!(ok.ok().is_some(), "{name}: {ok:?}");
            h.call("driver_a", ISSUE, &issue_params(None, ALICE))
                .ok()
                .expect("third");
            h.call("driver_a", ISSUE, &issue_params(None, ALICE))
                .ok()
                .expect("fourth");
            let r = h.call("driver_a", ISSUE, &issue_params(None, ALICE));
            assert_eq!(code(&r).as_deref(), Some("busy"), "{name}: {r:?}");
            assert_eq!(
                error(&r)["data"],
                json!({"reason": "credential_limit"}),
                "{name}"
            );
            // Another session has its own four.
            h.call("driver_a", ISSUE, &issue_params(None, LEAD))
                .ok()
                .expect("lead");
        });
    }

    /// SPEC §15.3 check 10: a result that would not fit `max_frame` is refused
    /// before anything is committed.
    #[test]
    fn a_result_too_large_for_the_frame_commits_nothing() {
        both(|name, make| {
            let h = make(&fixture("kernel"));
            let mut h = h.set_max_frame(160);
            h.attach("driver_a");
            let before = h.snapshot();
            let r = h.call("driver_a", ISSUE, &issue_params(None, ALICE));
            assert_eq!(code(&r).as_deref(), Some("invalid_params"), "{name}: {r:?}");
            assert_eq!(h.snapshot(), before, "{name}");
        });
    }

    /// `session.credential.revoke`: an operator in scope or the owning driver
    /// (attached or not); every other case is the same `not_found`; the result lists
    /// only what this call moved.
    #[test]
    fn revocation_names_only_what_it_moved() {
        both(|name, make| {
            let mut h = make(&fixture("kernel"));
            h.attach("driver_a");
            h.attach("driver_b");
            let a1 = h.call("driver_a", ISSUE, &issue_params(None, ALICE));
            let a2 = h.call("driver_a", ISSUE, &issue_params(None, ALICE));
            let b1 = h.call("driver_b", ISSUE, &issue_params(None, BOB));
            let (a1, a2, b1) = (
                a1.ok().expect("a1")["credential_id"].clone(),
                a2.ok().expect("a2")["credential_id"].clone(),
                b1.ok().expect("b1")["credential_id"].clone(),
            );
            let by_id = |id: &Value| json!({"swarm_id": SWARM, "credential_id": id});
            let by_session = |s: &str| json!({"swarm_id": SWARM, "session": session(s)});
            // driver_a does not own bob's session or its credential.
            for p in [by_id(&b1), by_session(BOB)] {
                assert_eq!(
                    code(&h.call("driver_a", REVOKE, &p)).as_deref(),
                    Some("not_found")
                );
            }
            // Unknown, and another Swarm.
            let unknown = json!("cred_0123456789ABCDEFGHJKMNPQRS");
            assert_eq!(
                code(&h.call("operator", REVOKE, &by_id(&unknown))).as_deref(),
                Some("not_found")
            );
            let mut other = by_id(&a1);
            other["swarm_id"] = json!(OTHER);
            assert_eq!(
                code(&h.call("operator", REVOKE, &other)).as_deref(),
                Some("not_found")
            );
            // Both or neither of the selectors: the schema's `oneOf`.
            let mut both_named = by_id(&a1);
            both_named["session"] = session(ALICE);
            assert_eq!(
                code(&h.call("operator", REVOKE, &both_named)).as_deref(),
                Some("invalid_params")
            );
            // The operator revokes one; the owning driver the rest of the session.
            let r = h.call("operator", REVOKE, &by_id(&a1));
            assert_eq!(r.ok().expect("one")["revoked"], json!([a1]), "{name}");
            let r = h.call("driver_a", REVOKE, &by_session(ALICE));
            assert_eq!(r.ok().expect("session")["revoked"], json!([a2]), "{name}");
            let r = h.call("driver_a", REVOKE, &by_session(ALICE));
            assert_eq!(r.ok().expect("repeat")["revoked"], json!([]), "{name}");
            assert_eq!(
                h.states(&[&a1, &a2, &b1])
                    .iter()
                    .map(CredentialState::as_str)
                    .collect::<Vec<_>>(),
                vec!["revoked", "revoked", "live"],
                "{name}"
            );
            let revoked = h
                .audit()
                .iter()
                .filter(|(k, _)| k == "credential.revoked")
                .count();
            assert_eq!(revoked, 2, "{name}");
        });
    }
}
