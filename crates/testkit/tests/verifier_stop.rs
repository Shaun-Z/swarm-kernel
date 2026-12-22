//! Verifier security & boundary tests for P3-29 (`member.terminate` `remove` /
//! `stop_all` with the operator token alone): prevents widening token-only privilege
//! across methods, parameters, scopes, roles, target kinds, authorities, or rotated
//! credentials. Runs on both `MemoryStore` and `SqliteStore`.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const PROP: &str = "prop_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn base_fixture(authority: Value) -> Value {
        json!({
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "provider": "claude"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_providers": ["codex"], "out_of_policy": "propose"}},
            "authority": {SWARM: authority},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1}],
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "provider": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1}],
            "proposals": [{"proposal_id": PROP, "parent_member_id": "lead",
                "member_id": "kid2", "provider": "codex", "grants": [], "depth": 1,
                "state": "pending", "request_digest": digest("aa"), "launch_digest": digest("aa"),
                "prompt_digest": digest("bb"), "replay_key": "rk-prop-1",
                "reasons": ["provider"], "created_at_ms": NOW}],
            "grants": []
        })
    }

    fn kernel_fixture() -> Value {
        base_fixture(json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1}))
    }

    struct Kit<S: FixtureStore> {
        h: Harness<S>,
    }

    impl<S: FixtureStore> Kit<S> {
        fn new(f: &Value) -> Self {
            Self {
                h: authority_harness::<S>(f).unwrap(),
            }
        }

        fn call_with_epoch(
            &mut self,
            who: &str,
            epoch: Option<u64>,
            method: &str,
            params: &Value,
        ) -> Value {
            let mut caller = self.h.caller(who).unwrap();
            caller.credential_epoch = epoch;
            let connection = ConnectionId(if who == "driver" { 1 } else { 1_000 });
            let caller = caller.on(connection).at(Version::V0_3);
            let mut conn = Connection::authenticated_at(caller.clone(), Version::V0_3);
            let payload = json!({"id": 1, "method": method, "params": params}).to_string();
            let Step::Execute { id, method, params } =
                conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
            else {
                let out = conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens);
                panic!("unexpected step for {method}: {out:?}");
            };
            let digest = conn.request_digest(id);
            let reply = self
                .h
                .service
                .handle_request(&caller, method, params, digest);
            serde_json::from_slice(&conn.complete(id, &reply).unwrap()).unwrap()
        }

        fn raw_step(&self, who: &str, method: &str, params: &Value) -> Step {
            let caller = self
                .h
                .caller(who)
                .unwrap()
                .on(ConnectionId(1_000))
                .at(Version::V0_3);
            let mut conn = Connection::authenticated_at(caller, Version::V0_3);
            let payload = json!({"id": 1, "method": method, "params": params}).to_string();
            conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
        }

        fn refused(&mut self, who: &str, method: &str, params: &Value, code: &str, reason: Value) {
            let before = self.h.service.store().snapshot_text();
            let body = self.call_with_epoch(who, None, method, params);
            let err = &body["error"];
            assert_eq!(
                (err["code"].as_str(), err["data"]["reason"].clone()),
                (Some(code), reason),
                "{who} {method}: {body}"
            );
            assert_eq!(self.h.service.store().snapshot_text(), before);
        }
    }

    /// Cross-method `operation_id` replay: committing token-only `member.terminate`
    /// with `op-x` must NOT unlock `policy.commit` or `member.approve` with `op-x`,
    /// and reusing `op-x` across different `member.terminate` scopes gets `conflict`.
    fn cross_method_operation_replay<S: FixtureStore>() {
        let mut f = kernel_fixture();
        // Also seed a grant specifically for `member.terminate` ("op-x"): it stays
        // unused and must not authorize any other method.
        let remove = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
            "operation_id": "op-x"});
        f["grants"].as_array_mut().unwrap().push(json!({
            "operator": "operator", "kind": "operation", "method": "member.terminate",
            "swarm_id": SWARM, "operation_id": "op-x",
            "request": {"method": "member.terminate", "params": remove}
        }));
        let mut k = Kit::<S>::new(&f);
        let ok = k.call_with_epoch("operator", None, "member.terminate", &remove);
        assert!(ok.get("result").is_some(), "{ok}");

        // Same `operation_id`, different gated methods without their own grants: refused.
        let approve = json!({"swarm_id": SWARM, "proposal_id": PROP,
            "proposal_digest": digest("aa"), "operation_id": "op-x"});
        k.refused(
            "operator",
            "member.approve",
            &approve,
            "forbidden",
            json!("approval_required"),
        );
        let commit = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("cc"),
            "policy": f["policy"], "operation_id": "op-x", "plan": []});
        k.refused(
            "operator",
            "policy.commit",
            &commit,
            "forbidden",
            json!("approval_required"),
        );

        // Same `operation_id`, different `member.terminate` scope (SPEC §7.1, Lead #327).
        let stop = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-x"});
        k.refused(
            "operator",
            "member.terminate",
            &stop,
            "conflict",
            json!("operation_conflict"),
        );
    }

    /// Strict schema (`deny_unknown_fields`): smuggled `policy`, `auto_approve`, `digest`,
    /// `grant_id`, or wrong `actor` fields on `stop_all`/`remove` are rejected at decode.
    fn smuggled_fields_rejected<S: FixtureStore>() {
        let k = Kit::<S>::new(&kernel_fixture());
        let bad_payloads = [
            json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-1", "auto_approve": true}),
            json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-2", "policy": {"x": 1}}),
            json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-3", "digest": digest("aa")}),
            json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-4", "grant_id": "g_1"}),
            json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                "operation_id": "op-5", "extra": 1}),
        ];
        for params in bad_payloads {
            match k.raw_step("operator", "member.terminate", &params) {
                Step::Respond {
                    reply: Some(payload),
                    close,
                } => {
                    let v: Value = serde_json::from_slice(&payload).unwrap();
                    assert_eq!(
                        v["error"]["code"],
                        json!("invalid_params"),
                        "{params} -> {v}"
                    );
                    assert!(!close);
                }
                other => panic!("expected invalid_params reply for {params}, got {other:?}"),
            }
        }
    }

    /// Operator calling `scope: "one"`, configured target, unknown/already-terminated target,
    /// and non-kernel (`native` off / shadow) Swarms keep strict refusals.
    fn role_target_and_authority_bounds<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&kernel_fixture());
        k.refused(
            "operator",
            "member.terminate",
            &json!({"swarm_id": SWARM, "scope": "one",
                "actor": {"session_id": LEAD, "epoch": 1},
                "target_member_id": "kid", "operation_id": "op-one"}),
            "forbidden",
            Value::Null,
        );
        k.refused(
            "operator",
            "member.terminate",
            &json!({"swarm_id": SWARM, "scope": "remove",
                "target_member_id": "lead", "operation_id": "op-cfg"}),
            "forbidden",
            json!("configured_target"),
        );
        k.refused(
            "operator",
            "member.terminate",
            &json!({"swarm_id": SWARM, "scope": "remove",
                "target_member_id": "ghost", "operation_id": "op-ghost"}),
            "not_found",
            Value::Null,
        );
        // Remove `kid` once, then remove again -> `not_found`.
        let rm = json!({"swarm_id": SWARM, "scope": "remove",
            "target_member_id": "kid", "operation_id": "op-rm1"});
        assert!(
            k.call_with_epoch("operator", None, "member.terminate", &rm)
                .get("result")
                .is_some()
        );
        k.refused(
            "operator",
            "member.terminate",
            &json!({"swarm_id": SWARM, "scope": "remove",
                "target_member_id": "kid", "operation_id": "op-rm2"}),
            "not_found",
            Value::Null,
        );

        // `native` (off & shadow) and managed native refuse `member.terminate` as `not_kernel_primary`.
        for auth in [
            json!({"authority": "native", "native_mode": "off", "mode_revision": 0}),
            json!({"authority": "native", "native_mode": "shadow", "mode_revision": 0}),
            json!({"authority": "native", "native_mode": "shadow", "mode_revision": 2}),
        ] {
            let mut nk = Kit::<S>::new(&base_fixture(auth));
            for p in [
                json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-n1"}),
                json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid", "operation_id": "op-n2"}),
            ] {
                nk.refused(
                    "operator",
                    "member.terminate",
                    &p,
                    "conflict",
                    json!("not_kernel_primary"),
                );
            }
        }
    }

    /// A rotated-out Operator token still gets `unauthenticated` for `member.terminate`.
    fn rotated_operator_token_rejected<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&kernel_fixture());
        let op = k.h.caller("operator").unwrap().principal;
        let epoch = k.h.service.store().principal(&op).unwrap().unwrap().epoch;
        k.h.service
            .store_mut()
            .rotate_principal(&op, [9; 32], WallMs(NOW + 1))
            .unwrap();
        let before = k.h.service.store().snapshot_text();
        let res = k.call_with_epoch(
            "operator",
            Some(epoch),
            "member.terminate",
            &json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-rot"}),
        );
        assert_eq!(res["error"]["code"], json!("unauthenticated"), "{res}");
        assert_eq!(k.h.service.store().snapshot_text(), before);
    }

    macro_rules! on_both_stores {
        ($($name:ident => $check:ident;)*) => {$(
            #[test]
            fn $name() {
                $check::<MemoryStore>();
                $check::<SqliteStore>();
            }
        )*};
    }

    on_both_stores! {
        cross_method_operation_id_replay_stays_gated => cross_method_operation_replay;
        parameter_smuggling_on_member_terminate_is_rejected => smuggled_fields_rejected;
        role_target_and_authority_boundaries_hold => role_target_and_authority_bounds;
        rotated_operator_token_cannot_call_member_terminate => rotated_operator_token_rejected;
    }
}
