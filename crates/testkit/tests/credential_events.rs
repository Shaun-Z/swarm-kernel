//! H1-4, verifier (Lead #355, #356): the events of the SPEC §15.3 table driven through
//! the service, on both stores and without Paseo. Each marks the rows it ends in its
//! own transaction, with one audit event per Swarm; a transaction that fails at any
//! point leaves them live; and what does not end a credential leaves it alone.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{Credential, CredentialState, NewCredential};
    use swarm_kernel_core::ids::{CredentialId, SwarmId};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, INSTANCE, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// `SWARM`: lead and alice (configured) and kid (generated, alice's child), all on
    /// `driver_a`. `SWARM2`: carol on `driver_b`.
    fn fixture() -> Value {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let scopes = json!([SWARM, SWARM2]);
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "boss", "provider": "claude"},
                    {"member_id": "carol", "role_id": "boss", "provider": "claude"},
                    {"member_id": "alice", "role_id": "boss", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_providers": ["codex"]}},
            "authority": {SWARM: kernel, SWARM2: kernel},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": scopes},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": scopes, "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": scopes, "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "lineage": [{"member_id": "kid", "parent_member_id": "alice", "provider": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1,
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1,
                    "binding": {"kind": "paseo", "agent_id": "fixture-agent"}},
                {"session_id": CAROL, "member_id": "carol", "driver_id": DRV_B, "epoch": 1,
                    "swarm_id": SWARM2}],
            "grants": []
        })
    }

    struct Kit<S: FixtureStore> {
        h: Harness<S>,
        grants: u8,
    }

    /// Credentials 1 (alice) and 2 (kid) issued by `driver_a`, 3 (alice) by the
    /// operator, 4 (lead) by `driver_b`, which owns no session there, and 5 (carol,
    /// `SWARM2`) by `driver_a`, for a session of `driver_b`, which issued nothing there.
    fn kit<S: FixtureStore>() -> Kit<S> {
        kit_of(&fixture())
    }

    fn kit_of<S: FixtureStore>(fixture: &Value) -> Kit<S> {
        kit_by(fixture, DRV_B)
    }

    /// With credential 4 (lead) issued by `fourth`.
    fn kit_by<S: FixtureStore>(fixture: &Value, fourth: &str) -> Kit<S> {
        let mut k = Kit {
            h: authority_harness::<S>(fixture).unwrap(),
            grants: 0x80,
        };
        // The fixture gives only `SWARM` a policy.
        let mut policy = k.h.service.store().policy(&k.h.swarm).unwrap().unwrap();
        policy.swarm = SWARM2.parse().unwrap();
        FixtureStore::seed_policy(k.h.service.store_mut(), policy).unwrap();
        for (n, member, session, by, swarm) in [
            (1, "alice", ALICE, DRV_A, SWARM),
            (2, "kid", KID, DRV_A, SWARM),
            (3, "alice", ALICE, OP, SWARM),
            (4, "lead", LEAD, fourth, SWARM),
            (5, "carol", CAROL, DRV_A, SWARM2),
        ] {
            let issued_by = if by == OP {
                PrincipalRef::Operator(by.parse().unwrap())
            } else {
                PrincipalRef::Driver(by.parse().unwrap())
            };
            let new = NewCredential {
                credential: Credential {
                    credential_id: id(n),
                    swarm: swarm.parse().unwrap(),
                    member: member.parse().unwrap(),
                    session: session.parse().unwrap(),
                    epoch: swarm_kernel_core::ids::Epoch::new(1).unwrap(),
                    ceiling: None,
                    issued_by,
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(NOW + 86_400_000),
                    state: CredentialState::Live,
                },
                token_hash: token_hash(&[n; 32]),
                audit: AuditEvent {
                    kind: "credential.issued",
                    detail: String::new(),
                },
                operation: None,
            };
            k.h.service
                .store_mut()
                .issue_credential(new, WallMs(NOW))
                .unwrap();
            assert!(k.works(n), "{n}");
        }
        k
    }

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    impl<S: FixtureStore> Kit<S> {
        fn works(&self, n: u8) -> bool {
            let swarm: SwarmId = if n == 5 { SWARM2 } else { SWARM }.parse().unwrap();
            let mut c = Caller::session(id(n), swarm);
            c.credential_epoch = Some(1);
            matches!(self.h.service.credential_current(&c), Ok(true))
        }

        /// The end each credential has on its row: "live", "expired" or the cause.
        fn ends(&self) -> Vec<&'static str> {
            (1..=5)
                .map(|n| {
                    let c = self.h.service.store().credential(&id(n)).unwrap().unwrap();
                    match c.state {
                        CredentialState::Live => "live",
                        CredentialState::Expired { .. } => "expired",
                        CredentialState::Revoked { cause, .. } => cause.as_str(),
                    }
                })
                .collect()
        }

        fn events(&self) -> Vec<String> {
            FixtureStore::audit_details(self.h.service.store())
                .into_iter()
                .filter(|(k, _)| k == "credential.ended")
                .map(|(_, d)| d)
                .collect()
        }

        fn call(&mut self, who: &str, method: &str, params: &Value) -> Result<Value, Value> {
            let caller = self.h.caller(who).unwrap().on(ConnectionId(1));
            let r = self.h.call_at(&caller, Version::V0_3, method, params);
            r.ok()
                .map(|m| Value::Object(m.clone()))
                .ok_or_else(|| serde_json::from_slice::<Value>(&r.raw).unwrap()["error"].clone())
        }

        /// The operator's `method` with a grant issued now.
        fn gated(&mut self, method: &str, params: &Value) -> Result<Value, Value> {
            self.grants = self.grants.checked_add(1).unwrap();
            let grant = Grant {
                grant_id: GrantId::from_bytes([self.grants; 32]),
                principal: OP.parse().unwrap(),
                node: self.h.node,
                instance: INSTANCE.parse().unwrap(),
                kind: GrantKind::Operation,
                method: method.to_owned(),
                swarm: Some(self.h.swarm),
                operation_id: Some(params["operation_id"].as_str().unwrap().parse().unwrap()),
                request_digest: Some(
                    request_digest_bytes(method, params.as_object().unwrap()).unwrap(),
                ),
                facts_digest: Some(self.h.facts_digest(method, params)),
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW + 300_000),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
            self.call("operator", method, params)
        }

        fn attach(&mut self) {
            self.attach_as(1);
        }

        fn attach_as(&mut self, generation: u8) {
            let p = json!({"swarm_id": SWARM, "worker_generation": generation,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{generation}")});
            self.call("driver_a", "driver.attach", &p).unwrap();
        }

        /// `driver_a` leases its intents and gives the outcome `done` of alice's
        /// `archive`, by report or, after a reconnect, by evidence.
        fn archive_done(&mut self, by_evidence: bool) {
            let leased = self
                .call("driver_a", "driver.intents", &json!({"swarm_id": SWARM}))
                .unwrap();
            let archive = leased["intents"].as_array().unwrap().iter().find(|i| {
                i["kind"] == json!("archive") && i["expected_session"]["session_id"] == json!(ALICE)
            });
            let archive = archive.unwrap_or_else(|| panic!("{leased}"))["intent_id"].clone();
            let (method, params) = if by_evidence {
                let p = json!({"sessions": [], "deliveries": [],
                    "intents": [{"intent_id": archive, "lease_epoch": 1, "evidence": "done"}]});
                ("driver.reconcile", p)
            } else {
                let p = json!({"intent_id": archive, "lease_epoch": 1,
                    "outcome": {"kind": "done"}});
                ("driver.intent_report", p)
            };
            if by_evidence {
                self.h.service.connection_closed(ConnectionId(1));
                self.attach_as(2);
            }
            self.call("driver_a", method, &params).unwrap();
        }

        /// Commits the policy that `change` makes of the fixture's.
        fn policy(
            &mut self,
            revision: u64,
            plan: &Value,
            change: impl Fn(&mut Value),
        ) -> Result<Value, Value> {
            let mut policy = fixture()["policy"].clone();
            change(&mut policy);
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": format!("sha256:{}", "dd".repeat(32)), "policy": policy,
                "operation_id": format!("apply-{revision}"), "plan": plan});
            self.gated("policy.commit", &p)
        }

        fn revoke(&mut self, who: PrincipalRef) -> Result<Value, Value> {
            match self.h.service.revoke_principal(&who) {
                Ok(_) => Ok(Value::Null),
                Err(e) => Err(json!(format!("{e:?}"))),
            }
        }
    }

    fn without_alice(policy: &mut Value) {
        policy["members"].as_array_mut().unwrap().pop();
    }

    fn remove_alice<S: FixtureStore>(k: &mut Kit<S>) -> Result<Value, Value> {
        let plan = json!([{"action": "archive", "member_id": "alice", "replay_key": "rk-alice",
            "expected_session": {"session_id": ALICE, "epoch": 1}}]);
        k.policy(1, &plan, without_alice)
    }

    type Event<S> = fn(&mut Kit<S>) -> Result<Value, Value>;

    /// Every event: its name, the call, the end of each credential, the audit events.
    #[allow(clippy::type_complexity)]
    fn table<S: FixtureStore>()
    -> Vec<(&'static str, Event<S>, [&'static str; 5], Vec<&'static str>)> {
        let (l, m, s, i) = ("live", "member_ended", "session_ended", "issuer_revoked");
        vec![
            (
                "session.end",
                |k| {
                    let p = json!({"swarm_id": SWARM, "reason": "exited", "operation_id": "e",
                        "session": {"session_id": ALICE, "epoch": 1}});
                    k.call("driver_a", "session.end", &p)
                },
                [s, l, s, l, l],
                vec!["session_ended 2"],
            ),
            (
                "driver.detach with end_sessions",
                |k| {
                    let p = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "d"});
                    k.call("driver_a", "driver.detach", &p)
                },
                [s, s, s, s, l],
                vec!["session_ended 4"],
            ),
            (
                "member.terminate one",
                |k| {
                    let p = json!({"swarm_id": SWARM, "scope": "one", "target_member_id": "kid",
                        "actor": {"session_id": ALICE, "epoch": 1}, "operation_id": "t"});
                    k.call("driver_a", "member.terminate", &p)
                },
                [l, m, l, l, l],
                vec!["member_ended 1"],
            ),
            (
                "member.terminate stop_all",
                |k| {
                    let p = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "t"});
                    k.gated("member.terminate", &p)
                },
                [l, m, l, l, l],
                vec!["member_ended 1"],
            ),
            (
                "policy.commit without the parent",
                remove_alice,
                [m, m, m, l, l],
                vec!["member_ended 3"],
            ),
            (
                "revoked owner",
                |k| k.revoke(PrincipalRef::Driver(DRV_A.parse().unwrap())),
                [i, i, s, s, i],
                vec!["issuer_revoked 2 session_ended 2", "issuer_revoked 1"],
            ),
            (
                "revoked issuer in one Swarm, only the owner in the other",
                |k| k.revoke(PrincipalRef::Driver(DRV_B.parse().unwrap())),
                [l, l, l, i, s],
                vec!["issuer_revoked 1", "session_ended 1"],
            ),
            (
                "revoked operator with its drivers",
                |k| k.revoke(PrincipalRef::Operator(OP.parse().unwrap())),
                [i, i, i, i, i],
                vec!["issuer_revoked 4", "issuer_revoked 1"],
            ),
        ]
    }

    fn each_event<S: FixtureStore>() {
        for (name, event, ends, audit) in table::<S>() {
            let mut k = kit::<S>();
            k.attach();
            event(&mut k).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(k.ends(), ends, "{name}");
            assert_eq!(k.events(), audit, "{name}");
            for (n, end) in (1..).zip(ends) {
                assert_eq!(k.works(n), end == "live", "{name}: {n}");
            }
        }
    }

    #[test]
    fn each_event_marks_the_rows_it_ends_with_one_audit_event_per_swarm() {
        each_event::<MemoryStore>();
        each_event::<SqliteStore>();
    }

    /// A fault at any point of an event's transaction leaves every row live and
    /// working, and the event done again marks them.
    fn each_fault<S: FixtureStore>() -> usize {
        let mut reached = 0_usize;
        let all: Vec<&'static str> = points::LIFECYCLE_WRITE_POINTS
            .into_iter()
            .chain(points::WRITE_POINTS)
            .chain([
                points::PRINCIPAL,
                points::REVOKE_AFTER_ATTACHMENTS,
                points::PRINCIPAL_COMMIT,
            ])
            .collect();
        for (name, event, ends, audit) in table::<S>() {
            // The points that the event reaches, from a run without a fault.
            let mut k = kit::<S>();
            k.attach();
            let before: Vec<u64> = all.iter().map(|p| k.h.faults.hits(p)).collect();
            event(&mut k).unwrap();
            let hit = all.iter().zip(before);
            let hit = hit.filter(|(p, n)| k.h.faults.hits(p) > *n);
            for (point, _) in hit {
                let mut k = kit::<S>();
                k.attach();
                k.h.faults.arm(point, 1);
                let failed = event(&mut k);
                k.h.faults.disarm(point);
                assert!(failed.is_err(), "{name} at {point}");
                reached = reached.saturating_add(1);
                assert_eq!(k.ends(), ["live"; 5], "{name} at {point}");
                assert!(k.events().is_empty(), "{name} at {point}");
                assert!((1..=5).all(|n| k.works(n)), "{name} at {point}");
                event(&mut k).unwrap_or_else(|e| panic!("{name} after {point}: {e}"));
                assert_eq!(k.ends(), ends, "{name} after {point}");
                assert_eq!(k.events(), audit, "{name} after {point}");
            }
        }
        reached
    }

    #[test]
    fn an_event_that_fails_marks_nothing_and_its_retry_marks_all() {
        assert!(each_fault::<MemoryStore>() >= 8);
        assert!(each_fault::<SqliteStore>() >= 40);
    }

    /// An `archive` that is done ends the session it names, by report and by evidence.
    fn archived<S: FixtureStore>(by_evidence: bool) {
        let mut f = fixture();
        f["intents"] = json!([{"intent_id": "int_1123456789ABCDEFGHJKMNPQRS",
            "kind": "archive", "member_id": "alice", "origin": "apply", "replay_key": "rk-a",
            "expected_session": {"session_id": ALICE, "epoch": 1}, "exempt": true,
            "binding": {"kind": "paseo", "agent_id": "fixture-agent-alice"}}]);
        let mut k = kit_of::<S>(&f);
        k.attach();
        k.archive_done(by_evidence);
        assert_eq!(
            k.ends(),
            ["session_ended", "live", "session_ended", "live", "live"]
        );
        assert_eq!(k.events(), ["session_ended 2"]);
    }

    #[test]
    fn an_archive_that_is_done_marks_the_rows_of_its_session() {
        for by_evidence in [false, true] {
            archived::<MemoryStore>(by_evidence);
            archived::<SqliteStore>(by_evidence);
        }
    }

    /// A removed member that comes back under its ID starts without the credential.
    fn added_again<S: FixtureStore>() {
        // Credential 4 comes from the driver of its session here. No kernel lets another one
        // issue it, and beside such a row a used name is not given again (MEMBER-ID).
        let mut k = kit_by::<S>(&fixture(), DRV_A);
        k.attach();
        remove_alice(&mut k).unwrap();
        k.archive_done(false);
        let digest = |b: &str| format!("sha256:{}", b.repeat(32));
        let plan = json!([{"action": "create", "member_id": "alice", "replay_key": "rk-again",
            "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
        k.policy(2, &plan, |_| ()).unwrap();
        assert_eq!(
            k.ends(),
            [
                "member_ended",
                "member_ended",
                "member_ended",
                "live",
                "live"
            ]
        );
        assert!((1..=3).all(|n| !k.works(n)));
        assert_eq!(k.events().len(), 1);
    }

    #[test]
    fn a_member_added_again_does_not_revive_its_credentials() {
        added_again::<MemoryStore>();
        added_again::<SqliteStore>();
    }

    /// Revoking a principal removes power, so one Swarm whose policy cannot be read
    /// does not keep the principal alive in every Swarm. `driver_b` issued credential 4
    /// there and owns no session.
    fn unreadable_policy<S: FixtureStore>() {
        let mut k = kit::<S>();
        let mut policy = k.h.service.store().policy(&k.h.swarm).unwrap().unwrap();
        policy.policy = b"{".to_vec();
        FixtureStore::seed_policy(k.h.service.store_mut(), policy).unwrap();
        let who = PrincipalRef::Driver(DRV_B.parse().unwrap());
        assert_eq!(k.revoke(who), Ok(Value::Null));
        let stored = k.h.service.store().principal(&who).unwrap().unwrap();
        assert!(stored.revoked);
        assert_eq!(k.ends()[3..], ["issuer_revoked", "session_ended"]);
        assert!((1..=5).all(|n| !k.works(n)));
    }

    #[test]
    fn an_unreadable_policy_does_not_block_a_revocation() {
        unreadable_policy::<MemoryStore>();
        unreadable_policy::<SqliteStore>();
    }

    /// Narrowed grants, a policy that keeps every member, a detach that keeps the
    /// sessions, a tick and a restart end nothing.
    fn nothing_ends<S: FixtureStore>() {
        let mut k = kit::<S>();
        k.attach();
        k.policy(1, &json!([]), |p| {
            p["roles"][0]["grants"] = json!([{"capability": "team.message", "scope": ["lead"]}]);
        })
        .unwrap();
        k.policy(2, &json!([]), |p| {
            p["concurrency"]["expiry_minutes"] = json!(20)
        })
        .unwrap();
        let p = json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "d"});
        k.call("driver_a", "driver.detach", &p).unwrap();
        k.h.service.connection_closed(ConnectionId(1));
        k.h.tick().unwrap();
        k.h = k.h.restart().unwrap();
        k.h.tick().unwrap();
        assert_eq!(k.ends(), ["live"; 5]);
        assert!(k.events().is_empty());
        assert!((1..=5).all(|n| k.works(n)));
    }

    #[test]
    fn what_ends_nothing_marks_nothing() {
        nothing_ends::<MemoryStore>();
        nothing_ends::<SqliteStore>();
    }

    /// An ended row stays ended over a restart.
    #[test]
    fn a_marked_row_survives_a_restart() {
        let mut k = kit::<SqliteStore>();
        k.attach();
        remove_alice(&mut k).unwrap();
        let ends = k.ends();
        k.h = k.h.restart().unwrap();
        k.h.tick().unwrap();
        assert_eq!(k.ends(), ends);
        assert_eq!(k.events().len(), 1);
        assert!((1..=3).all(|n| !k.works(n)));
    }
}
