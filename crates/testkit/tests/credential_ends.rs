//! SPEC §15.3 "Revocation": the transaction that ends a credential's session, member,
//! issuer or Swarm authority marks the credential dead with its cause and time, and
//! nothing that comes back later revives it (Lead #355). Both store backends, without
//! Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::authority::Authority;
    use swarm_kernel_core::binding::SessionEndReason;
    use swarm_kernel_core::credential::{
        Credential, CredentialState, EndCause, NewCredential, Revoke,
    };
    use swarm_kernel_core::ids::{CredentialId, SwarmId};
    use swarm_kernel_core::lineage::{
        LifecycleWrite, LineageMember, LineageState, SessionEnd, TerminationReason,
    };
    use swarm_kernel_core::traits::{
        AuditEvent, OperationKey, OperationRecord, PolicyRecord, PrincipalRef, SessionRecord,
        StoreError, WallMs, policy_digest,
    };
    use swarm_kernel_proto::preauth::TokenVerifier;
    use swarm_kernel_server::OfflineRequest;
    use swarm_kernel_server::auth::{PrincipalVerifier, token_hash};
    use swarm_kernel_server::caller::Caller;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::{FixtureStore, bind_session};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const TTL: u64 = 86_400_000;

    macro_rules! both {
        ($body:ident) => {
            $body::<MemoryStore>();
            $body::<SqliteStore>();
        };
    }

    /// A `kernel` Swarm with lead and alice configured (sessions of `driver_a`) and
    /// kid, an active lineage member with a session.
    fn harness<S: FixtureStore>() -> Harness<S> {
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "plain"}],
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
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1}],
            "grants": []
        }))
        .expect("harness");
        let mut w = write(&h);
        w.raise_lineage().expect("revision");
        w.lineage.push(kid(LineageState::Active));
        h.service.store_mut().commit_lifecycle(w).expect("lineage");
        h
    }

    fn swarm() -> SwarmId {
        SWARM.parse().expect("swarm")
    }

    fn kid(state: LineageState) -> LineageMember {
        let ended = state == LineageState::Terminated;
        LineageMember {
            swarm: swarm(),
            member_id: "kid".parse().expect("member"),
            generation: 1,
            parent: "lead".parse().expect("member"),
            pool: Some("claude".parse().expect("pool")),
            grants_json: Some(b"[]".to_vec()),
            depth: 1,
            state,
            origin_node: swarm_kernel_core::ids::NodeId::from_u128(1),
            admitted_at: WallMs(NOW),
            activated_at: Some(WallMs(NOW)),
            activated_epoch: Some(1),
            terminated_at: ended.then_some(WallMs(NOW + 1)),
            terminated_reason: ended.then_some(TerminationReason::NeverBound),
            terminated_by: ended.then(|| "kernel".to_owned()),
        }
    }

    /// An empty lifecycle write at `NOW + 1`.
    fn write<S: FixtureStore>(h: &Harness<S>) -> LifecycleWrite {
        let record = h
            .service
            .store()
            .authority(&swarm())
            .expect("read")
            .expect("record");
        LifecycleWrite::new(swarm(), WallMs(NOW + 1), record.lineage_revision)
    }

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn driver(id: &str) -> PrincipalRef {
        PrincipalRef::Driver(id.parse().expect("driver"))
    }

    /// Issues credential `n` for `member`'s session `session` by `issuer`.
    fn issue<S: FixtureStore>(h: &mut Harness<S>, n: u8, member: &str, session: &str, by: &str) {
        issue_at(h, n, (member, session, 1), by, NOW).expect("issue");
    }

    fn issue_at<S: FixtureStore>(
        h: &mut Harness<S>,
        n: u8,
        (member, session, epoch): (&str, &str, u64),
        by: &str,
        at: u64,
    ) -> Result<(), StoreError> {
        let new = NewCredential {
            credential: Credential {
                credential_id: id(n),
                swarm: swarm(),
                member: member.parse().expect("member"),
                session: session.parse().expect("session"),
                epoch: swarm_kernel_core::ids::Epoch::new(epoch).expect("epoch"),
                ceiling: None,
                issued_by: driver(by),
                issued_at: WallMs(at),
                expires_at: WallMs(at.saturating_add(TTL)),
                state: CredentialState::Live,
            },
            token_hash: token_hash(&[n; 32]),
            audit: AuditEvent {
                kind: "credential.issued",
                detail: String::new(),
            },
            operation: None,
        };
        h.service.store_mut().issue_credential(new, WallMs(at))
    }

    fn state<S: FixtureStore>(h: &Harness<S>, n: u8) -> CredentialState {
        h.service
            .store()
            .credential(&id(n))
            .expect("read")
            .expect("row")
            .state
    }

    fn ended(at: u64, cause: EndCause) -> CredentialState {
        CredentialState::Revoked {
            at: WallMs(at),
            cause,
        }
    }

    /// Whether the service accepts the credential now.
    fn works<S: FixtureStore>(h: &Harness<S>, n: u8) -> bool {
        let mut c = Caller::session(id(n), swarm());
        c.credential_epoch = Some(1);
        matches!(h.service.credential_current(&c), Ok(true))
    }

    fn events<S: FixtureStore>(h: &Harness<S>) -> Vec<String> {
        h.service
            .store()
            .audit_details()
            .into_iter()
            .filter(|(k, _)| k == "credential.ended")
            .map(|(_, d)| d)
            .collect()
    }

    fn operation(n: u8) -> OperationRecord {
        OperationRecord {
            key: OperationKey {
                principal: PrincipalRef::Operator(OP.parse().expect("op")),
                method: "test",
                operation_id: format!("t{n}").parse().expect("id"),
            },
            params_digest: [0; 32],
            request_digest: None,
            result: b"{}".to_vec(),
            at: WallMs(NOW + 1),
            auth: None,
        }
    }

    fn session(id: &str, member: &str, epoch: u64) -> SessionRecord {
        SessionRecord {
            session_id: id.parse().expect("session"),
            swarm: swarm(),
            member: member.parse().expect("member"),
            epoch: swarm_kernel_core::ids::Epoch::new(epoch).expect("epoch"),
            owner: swarm_kernel_core::binding::SessionOwner::Driver(DRV_A.parse().expect("d")),
            binding: format!(r#"{{"kind":"acme.chat","handle":"{id}"}}"#).into_bytes(),
            ended: None,
            suspended: None,
        }
    }

    /// The next policy revision with exactly `members`.
    fn policy<S: FixtureStore>(h: &Harness<S>, members: &[&str]) -> PolicyRecord {
        let old = h
            .service
            .store()
            .policy(&swarm())
            .expect("read")
            .expect("policy");
        let mut wire: Value = serde_json::from_slice(&old.policy).expect("json");
        wire["members"] = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "plain"}))
            .collect();
        let policy = serde_json::to_vec(&wire).expect("encode");
        PolicyRecord {
            revision: old.revision.saturating_add(1),
            policy_digest: policy_digest(&policy),
            policy,
            ..old
        }
    }

    /// A new bind and an ended session each end exactly the credentials of that
    /// session, in the same transaction.
    fn sessions<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_A);
        issue(&mut h, 2, "alice", ALICE, DRV_B);
        issue(&mut h, 3, "lead", LEAD, DRV_A);
        let next = session("sess_7123456789ABCDEFGHJKMNPQRS", "alice", 2);
        bind_session(h.service.store_mut(), next, operation(1)).expect("bind");
        for n in [1, 2] {
            assert_eq!(state(&h, n), ended(NOW + 1, EndCause::SessionEnded), "{n}");
        }
        assert_eq!(state(&h, 3), CredentialState::Live);
        assert_eq!(events(&h), vec!["session_ended 2".to_owned()]);

        let mut w = write(&h);
        w.ended_sessions.push(SessionEnd {
            session_id: LEAD.parse().expect("session"),
            swarm: swarm(),
            member: "lead".parse().expect("member"),
            epoch: swarm_kernel_core::ids::Epoch::new(1).expect("epoch"),
            reason: SessionEndReason::Exited,
        });
        h.service.store_mut().commit_lifecycle(w).expect("end");
        assert_eq!(state(&h, 3), ended(NOW + 1, EndCause::SessionEnded));
        assert_eq!(events(&h).len(), 2);
        // Dead rows are not revoked again.
        let audit = |_: &Credential| AuditEvent {
            kind: "credential.revoked",
            detail: String::new(),
        };
        let gone = h.service.store_mut().revoke_credentials(
            &swarm(),
            Revoke::One(id(3)),
            WallMs(NOW + 2),
            &audit,
        );
        assert_eq!(gone, Ok(vec![]));
    }

    /// A member removed from the policy, and a terminated lineage member whose
    /// session is still current, end their credentials; adding the member again under
    /// the same ID and session revives nothing. Keeping the member ends nothing.
    fn members<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_A);
        issue(&mut h, 2, "kid", KID, DRV_A);
        let same = policy(&h, &["lead", "alice"]);
        h.service
            .store_mut()
            .commit_policy(same, operation(1))
            .expect("kept");
        assert!(works(&h, 1) && works(&h, 2));
        assert!(events(&h).is_empty());
        let without = policy(&h, &["lead"]);
        h.service
            .store_mut()
            .commit_policy(without, operation(2))
            .expect("removed");
        assert_eq!(state(&h, 1), ended(NOW + 1, EndCause::MemberEnded));
        assert!(works(&h, 2));
        let again = policy(&h, &["lead", "alice"]);
        h.service
            .store_mut()
            .commit_policy(again, operation(3))
            .expect("added");
        assert_eq!(state(&h, 1), ended(NOW + 1, EndCause::MemberEnded));
        assert!(!works(&h, 1));

        let mut w = write(&h);
        w.raise_lineage().expect("revision");
        w.lineage.push(kid(LineageState::Terminated));
        h.service.store_mut().commit_lifecycle(w).expect("end");
        assert_eq!(state(&h, 2), ended(NOW + 1, EndCause::MemberEnded));
        assert_eq!(events(&h), vec!["member_ended 1".to_owned(); 2]);
    }

    /// The issuer's revocation ends what it issued, also for sessions it does not
    /// own, with one event; its rotation ends nothing.
    fn issuer<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_B);
        issue(&mut h, 2, "lead", LEAD, DRV_B);
        issue(&mut h, 3, "lead", LEAD, DRV_A);
        h.service
            .store_mut()
            .rotate_principal(&driver(DRV_B), [9; 32], WallMs(NOW))
            .expect("rotate");
        assert!(works(&h, 1));
        h.service.revoke_principal(&driver(DRV_B)).expect("revoke");
        for n in [1, 2] {
            assert_eq!(state(&h, n), ended(NOW, EndCause::IssuerRevoked), "{n}");
        }
        assert!(works(&h, 3));
        // `driver_a` issued 3 and owns every session: one event, by the issuer.
        h.service.revoke_principal(&driver(DRV_A)).expect("revoke");
        assert_eq!(state(&h, 3), ended(NOW, EndCause::IssuerRevoked));
        assert_eq!(
            events(&h),
            vec!["issuer_revoked 2".to_owned(), "issuer_revoked 1".to_owned()]
        );
    }

    /// The offline downgrade ends every credential of the Swarm; a later return to
    /// `kernel` revives none.
    fn offline<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_A);
        issue(&mut h, 2, "kid", KID, DRV_A);
        let kernel = h
            .service
            .store()
            .authority(&swarm())
            .expect("read")
            .expect("record");
        let params = json!({"swarm_id": SWARM, "operation_id": "down", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": kernel.lineage_revision,
            "expected_placement_revision": 0, "expected_driver_epoch": kernel.driver_epoch});
        let request = OfflineRequest {
            operator: OP.parse().expect("op"),
            params: serde_json::from_value(params).expect("params"),
            request_digest: [1; 32],
        };
        let who = PrincipalRef::Operator(request.operator);
        let epoch = h
            .service
            .store()
            .principal(&who)
            .expect("read")
            .expect("row")
            .epoch;
        swarm_kernel_testkit::harness::offline_downgrade(&mut h.service, &request, epoch)
            .expect("downgrade");
        for n in [1, 2] {
            assert_eq!(state(&h, n), ended(NOW, EndCause::AuthorityLeft), "{n}");
        }
        assert_eq!(events(&h), vec!["authority_left 2".to_owned()]);
        h.service
            .store_mut()
            .seed_authority(kernel)
            .expect("kernel again");
        assert!(!works(&h, 1));
        let v = PrincipalVerifier::new(h.service.store()).at(WallMs(NOW + 1));
        assert!(v.verify(&[1; 32]).is_none());
    }

    /// The second defence: a row that is still `live` on a Swarm that is not under
    /// `kernel` authority is refused at each request. No event leaves such a row.
    fn authority_is_read_at_each_request<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_A);
        assert!(works(&h, 1));
        let mut record = h
            .service
            .store()
            .authority(&swarm())
            .expect("read")
            .expect("record");
        record.authority = Authority::Native;
        h.service.store_mut().seed_authority(record).expect("seed");
        assert_eq!(state(&h, 1), CredentialState::Live);
        assert!(!works(&h, 1));
    }

    /// Replaced sessions leave no `live` row behind, however many there were.
    fn churn<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut current = ALICE.to_owned();
        for e in 1..=30_u8 {
            let epoch = u64::from(e);
            issue_at(&mut h, e, ("alice", &current, epoch), DRV_A, NOW).expect("issue");
            current =
                swarm_kernel_core::ids::SessionId::from_u128(1_000 + u128::from(e)).to_string();
            bind_session(
                h.service.store_mut(),
                session(&current, "alice", epoch + 1),
                operation(e),
            )
            .expect("bind");
        }
        assert!((1..=30).all(|n| state(&h, n) != CredentialState::Live));
    }

    /// An event that ends a credential whose expiry had passed unobserved records the
    /// expiry; and one first seen at `auth` is reported to be recorded.
    fn unobserved_expiry<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue_at(&mut h, 1, ("alice", ALICE, 1), DRV_A, NOW - TTL).expect("issue");
        issue_at(&mut h, 2, ("lead", LEAD, 1), DRV_A, NOW - TTL).expect("issue");
        let next = session("sess_7123456789ABCDEFGHJKMNPQRS", "alice", 2);
        bind_session(h.service.store_mut(), next, operation(1)).expect("bind");
        assert_eq!(
            state(&h, 1),
            CredentialState::Expired {
                at: WallMs(NOW + 1)
            }
        );
        assert_eq!(events(&h), Vec::<String>::new());
        let audit = h.service.store().audit_details();
        let mut expired = audit.iter().filter(|(k, _)| k == "credential.expired");
        let (_, detail) = expired.next().expect("the event of the expiry");
        let of = format!("credential {} member alice session {ALICE}/1 ", id(1));
        assert!(detail.starts_with(&of), "{detail}");
        assert!(expired.next().is_none());
        let expired = {
            let v = PrincipalVerifier::new(h.service.store()).at(WallMs(NOW));
            assert!(v.verify(&[2; 32]).is_none());
            v.expired()
        };
        assert_eq!(expired, Some(id(2)));
    }

    /// A credential is never issued by a principal without a record.
    fn no_issuer_record<S: FixtureStore>() {
        let mut h = harness::<S>();
        let r = issue_at(
            &mut h,
            1,
            ("alice", ALICE, 1),
            "drv_7123456789ABCDEFGHJKMNPQRS",
            NOW,
        );
        assert_eq!(r, Err(StoreError::Revoked));
    }

    /// A live row whose issuer has no record is refused at `auth` and at each request.
    fn issuer_gone<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_B);
        assert!(works(&h, 1));
        h.service
            .store_mut()
            .remove_principal(&driver(DRV_B))
            .expect("removed");
        assert_eq!(state(&h, 1), CredentialState::Live);
        assert!(!works(&h, 1));
        let v = PrincipalVerifier::new(h.service.store()).at(WallMs(NOW));
        assert!(v.verify(&[1; 32]).is_none());
    }

    /// A transaction that fails after marking leaves the row live.
    fn failed_transaction<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_A);
        // The operation key is taken by another request: the bind fails last.
        let mut other = operation(1);
        other.params_digest = [7; 32];
        h.service
            .store_mut()
            .seed_operation(other)
            .expect("operation");
        let next = session("sess_7123456789ABCDEFGHJKMNPQRS", "alice", 2);
        let r = bind_session(h.service.store_mut(), next, operation(1));
        assert!(r.is_err(), "{r:?}");
        assert_eq!(state(&h, 1), CredentialState::Live);
        assert!(events(&h).is_empty());
        assert!(works(&h, 1));
    }

    /// The Swarm's policy row is not JSON (a damaged ledger).
    fn damage_policy<S: FixtureStore>(h: &mut Harness<S>) {
        let old = h
            .service
            .store()
            .policy(&swarm())
            .expect("read")
            .expect("policy");
        let bad = PolicyRecord {
            policy: b"{".to_vec(),
            ..old
        };
        h.service.store_mut().seed_policy(bad).expect("damaged");
    }

    /// SPEC §12.2: a revocation always succeeds. A damaged policy or authority row
    /// keeps no issuer alive, and does not mark what the revocation did not end; that
    /// credential is refused while the row is damaged.
    fn damaged_revocation<S: FixtureStore>() {
        for policy in [true, false] {
            let mut h = harness::<S>();
            issue(&mut h, 1, "alice", ALICE, DRV_B);
            issue(&mut h, 2, "lead", LEAD, DRV_A);
            if policy {
                damage_policy(&mut h);
            } else {
                h.service
                    .store_mut()
                    .corrupt_authority(&swarm())
                    .expect("damaged");
            }
            let r = h.service.revoke_principal(&driver(DRV_B));
            assert!(r.is_ok(), "policy {policy}: {r:?}");
            assert_eq!(state(&h, 1), ended(NOW, EndCause::IssuerRevoked));
            assert_eq!(state(&h, 2), CredentialState::Live, "policy {policy}");
            assert!(!works(&h, 2), "policy {policy}");
            assert_eq!(events(&h), vec!["issuer_revoked 1".to_owned()]);
        }
    }

    /// Every other event still refuses to decide on a policy it cannot read.
    fn damaged_bind<S: FixtureStore>() {
        let mut h = harness::<S>();
        issue(&mut h, 1, "alice", ALICE, DRV_A);
        damage_policy(&mut h);
        let next = session("sess_7123456789ABCDEFGHJKMNPQRS", "alice", 2);
        let r = bind_session(h.service.store_mut(), next, operation(1));
        assert!(r.is_err(), "{r:?}");
        assert_eq!(state(&h, 1), CredentialState::Live);
        assert!(events(&h).is_empty());
    }

    #[test]
    fn a_damaged_row_never_blocks_a_revocation() {
        both!(damaged_revocation);
    }

    #[test]
    fn a_bind_still_fails_on_an_unreadable_policy() {
        both!(damaged_bind);
    }

    #[test]
    fn a_session_that_ends_marks_its_credentials() {
        both!(sessions);
    }

    #[test]
    fn a_member_that_ends_marks_its_credentials_for_good() {
        both!(members);
    }

    #[test]
    fn an_issuer_that_is_revoked_marks_what_it_issued() {
        both!(issuer);
    }

    #[test]
    fn an_offline_downgrade_marks_every_credential_for_good() {
        both!(offline);
    }

    #[test]
    fn a_live_row_on_a_native_swarm_is_refused() {
        both!(authority_is_read_at_each_request);
    }

    #[test]
    fn replaced_sessions_leave_no_live_rows() {
        both!(churn);
    }

    #[test]
    fn an_expiry_seen_first_elsewhere_is_an_expiry() {
        both!(unobserved_expiry);
    }

    #[test]
    fn an_issuer_without_a_record_issues_nothing() {
        both!(no_issuer_record);
    }

    #[test]
    fn a_live_row_whose_issuer_has_no_record_is_refused() {
        both!(issuer_gone);
    }

    #[test]
    fn a_failed_transaction_marks_nothing() {
        both!(failed_transaction);
    }
}
