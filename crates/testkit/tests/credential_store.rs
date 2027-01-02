//! Session credential rows (SPEC §15.3, store v17) on both store backends: the
//! limits, the use-time liveness rows (session current, issuer not revoked), explicit
//! revocation, observed expiry, pruning, the write fence of a `session` principal and
//! atomicity under an injected fault. The token hash never reaches the audit.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use swarm_kernel_core::authority::{Authority, AuthorityRecord};
    use swarm_kernel_core::binding::SessionEndReason;
    use swarm_kernel_core::binding::SessionOwner;
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore, DEAD_RETENTION_MS, EndCause, NewCredential,
        PER_SESSION, Revoke,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch, MemberId, SessionId, SwarmId};
    use swarm_kernel_core::traits::{
        AuditEvent, PolicyRecord, PrincipalRef, PrincipalStore, SessionEnded, SessionRecord,
        StoreError, SwarmRecord, WallMs, WriteFence,
    };
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::{DirGuard, FixtureStore};
    use swarm_kernel_testkit::fakes::Failpoints;
    use swarm_kernel_testkit::store::MemoryStore;

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    /// A driver that owns no session, so revoking it ends none.
    const ISSUER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const S1: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const S2: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DAY: u64 = 86_400_000;

    struct Fx<S> {
        store: S,
        faults: Arc<Failpoints>,
        _dir: Option<DirGuard>,
    }

    fn fx<S: FixtureStore>() -> Fx<S> {
        let faults = Arc::new(Failpoints::new());
        let mut store = S::create(faults.clone()).unwrap();
        let dir = store.temp_dir().map(DirGuard);
        // A `kernel` Swarm with alice and bob, whose issuers have records.
        for (n, who, under) in [
            (0xA0, PrincipalRef::Operator(OP.parse().unwrap()), None),
            (
                0xA1,
                PrincipalRef::Driver(DRV.parse().unwrap()),
                Some(OP.parse().unwrap()),
            ),
        ] {
            store
                .create_principal(who, under, [n; 32], WallMs(NOW))
                .unwrap();
        }
        let swarm: SwarmId = SWARM.parse().unwrap();
        store
            .seed_swarm(SwarmRecord {
                swarm_id: swarm,
                project_id: "proj_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
                locator: "l".into(),
                team_id: "t".parse().unwrap(),
            })
            .unwrap();
        let mut kernel = AuthorityRecord::registered(swarm, WallMs(0), None);
        kernel.authority = Authority::Kernel;
        kernel.ext.mode_revision = 1;
        store.seed_authority(kernel).unwrap();
        store
            .seed_policy(PolicyRecord {
                swarm,
                revision: 1,
                digest: "d".into(),
                policy_digest: "d".into(),
                policy: br#"{"members":[{"member_id":"alice"},{"member_id":"bob"}]}"#.to_vec(),
                committed_at: WallMs(NOW),
            })
            .unwrap();
        store
            .seed_session(session(
                S1,
                "alice",
                1,
                SessionOwner::Driver(DRV.parse().unwrap()),
            ))
            .unwrap();
        Fx {
            store,
            faults,
            _dir: dir,
        }
    }

    fn session(id: &str, member: &str, epoch: u64, owner: SessionOwner) -> SessionRecord {
        SessionRecord {
            session_id: id.parse().unwrap(),
            swarm: SWARM.parse().unwrap(),
            member: member.parse().unwrap(),
            epoch: Epoch::new(epoch).unwrap(),
            owner,
            binding: br#"{"kind":"acme.chat","handle":"h"}"#.to_vec(),
            ended: None,
            suspended: None,
        }
    }

    /// A later session of `member` (another handle, the same driver).
    fn session_of(id: &str, member: &str, epoch: u64) -> SessionRecord {
        let mut s = session(
            id,
            member,
            epoch,
            SessionOwner::Driver(DRV.parse().unwrap()),
        );
        s.binding = br#"{"kind":"acme.chat","handle":"h2"}"#.to_vec();
        s
    }

    fn id(n: u8) -> CredentialId {
        format!("cred_0123456789ABCDEFGHJKMNP{n:03}")
            .parse()
            .unwrap()
    }

    fn new(n: u8, session: &str, epoch: u64, issuer: &str) -> NewCredential {
        let issued_by = if issuer.starts_with("op_") {
            PrincipalRef::Operator(issuer.parse().unwrap())
        } else {
            PrincipalRef::Driver(issuer.parse().unwrap())
        };
        NewCredential {
            credential: Credential {
                credential_id: id(n),
                swarm: SWARM.parse().unwrap(),
                member: "alice".parse().unwrap(),
                session: session.parse().unwrap(),
                epoch: Epoch::new(epoch).unwrap(),
                ceiling: None,
                issued_by,
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW + DAY),
                state: CredentialState::Live,
            },
            token_hash: [n; 32],
            audit: AuditEvent {
                kind: "credential.issued",
                detail: format!("credential {} issued", id(n)),
            },
            operation: None,
        }
    }

    fn revoked(c: &Credential) -> AuditEvent {
        AuditEvent {
            kind: "credential.revoked",
            detail: format!("credential {} revoked", c.credential_id),
        }
    }

    fn both(test: fn(&str, &mut dyn FnMut() -> Box<dyn Run>)) {
        test("memory", &mut || Box::new(fx::<MemoryStore>()));
        test("sqlite", &mut || Box::new(fx::<SqliteStore>()));
    }

    /// Object-safe access to one fixture, so each test runs on both backends.
    trait Run {
        fn s(&mut self) -> &mut dyn CredentialOps;
        fn faults(&self) -> &Failpoints;
        fn point(&self, sql: &str) -> &'static str;
        fn audit(&self) -> Vec<(String, String)>;
        fn snapshot(&self) -> String;
        fn end(&mut self, session: &str, epoch: u64);
        fn supersede(&mut self, member: &str, id: &str, epoch: u64);
        fn remove(&mut self, member: &str);
        fn principal(&mut self, who: PrincipalRef);
        fn revoke(&mut self, who: &PrincipalRef);
    }

    trait CredentialOps: CredentialStore + PrincipalStore {}
    impl<T: CredentialStore + PrincipalStore> CredentialOps for T {}

    impl<S: FixtureStore + 'static> Run for Fx<S> {
        fn s(&mut self) -> &mut dyn CredentialOps {
            &mut self.store
        }
        fn faults(&self) -> &Failpoints {
            &self.faults
        }
        fn point(&self, sql: &str) -> &'static str {
            S::write_point(sql).unwrap()
        }
        fn audit(&self) -> Vec<(String, String)> {
            self.store.audit_details()
        }
        fn snapshot(&self) -> String {
            self.store.snapshot_text()
        }
        fn end(&mut self, session: &str, epoch: u64) {
            let mut s = session_of(session, "alice", epoch);
            s.ended = Some(SessionEnded {
                at: WallMs(NOW + 1),
                reason: SessionEndReason::Exited,
            });
            self.store.seed_session(s).unwrap();
        }
        fn supersede(&mut self, member: &str, id: &str, epoch: u64) {
            self.store
                .seed_session(session_of(id, member, epoch))
                .unwrap();
        }
        fn remove(&mut self, member: &str) {
            let swarm: SwarmId = SWARM.parse().unwrap();
            let member: MemberId = member.parse().unwrap();
            self.store.remove_member_sessions(&swarm, &member).unwrap();
        }
        fn principal(&mut self, who: PrincipalRef) {
            let operator = match who {
                PrincipalRef::Driver(_) => Some(OP.parse().unwrap()),
                _ => None,
            };
            self.store
                .create_principal(
                    who,
                    operator,
                    [u8::from(operator.is_some()); 32],
                    WallMs(NOW),
                )
                .unwrap();
        }
        fn revoke(&mut self, who: &PrincipalRef) {
            self.store
                .revoke_principal(who, WallMs(NOW + 2), &[])
                .unwrap()
                .unwrap();
        }
    }

    fn swarm() -> SwarmId {
        SWARM.parse().unwrap()
    }

    fn s1() -> SessionId {
        S1.parse().unwrap()
    }

    #[test]
    fn an_issued_credential_reads_back_by_id_and_by_token_and_its_hash_is_not_audited() {
        both(|name, make| {
            let mut f = make();
            f.s()
                .issue_credential(new(1, S1, 1, OP), WallMs(NOW))
                .unwrap();
            let c = f.s().credential(&id(1)).unwrap().unwrap();
            assert_eq!(c, new(1, S1, 1, OP).credential, "{name}");
            let (by_token, hash) = f.s().credential_by_token(&[1; 32]).unwrap().unwrap();
            assert_eq!((by_token.credential_id, hash), (id(1), [1; 32]), "{name}");
            assert_eq!(f.s().credential_by_token(&[2; 32]).unwrap(), None, "{name}");
            let audit = f.audit();
            assert!(
                audit.iter().any(|(k, _)| k == "credential.issued"),
                "{name}: {audit:?}"
            );
            let hex: String = [1u8; 32].iter().map(|b| format!("{b:02x}")).collect();
            for (_, detail) in &audit {
                assert!(!detail.contains(&hex), "{name}: {detail}");
            }
            // A repeated ID or token hash is a conflict.
            let mut again = new(2, S1, 1, OP);
            again.token_hash = [1; 32];
            assert_eq!(
                f.s().issue_credential(again, WallMs(NOW)),
                Err(StoreError::Conflict),
                "{name}"
            );
        });
    }

    #[test]
    fn the_per_session_limit_counts_only_credentials_that_still_work() {
        both(|name, make| {
            let mut f = make();
            for n in 1..=u8::try_from(PER_SESSION).unwrap() {
                f.s()
                    .issue_credential(new(n, S1, 1, OP), WallMs(NOW))
                    .unwrap();
            }
            assert_eq!(
                f.s().issue_credential(new(7, S1, 1, OP), WallMs(NOW)),
                Err(StoreError::Exhausted),
                "{name}"
            );
            // A revoked one frees its place.
            let gone = f
                .s()
                .revoke_credentials(&swarm(), Revoke::One(id(1)), WallMs(NOW + 1), &revoked)
                .unwrap();
            assert_eq!(gone, vec![id(1)], "{name}");
            f.s()
                .issue_credential(new(7, S1, 1, OP), WallMs(NOW))
                .unwrap();
            // An expired one frees its place before the timer records it.
            assert_eq!(
                f.s().issue_credential(new(8, S1, 1, OP), WallMs(NOW)),
                Err(StoreError::Exhausted),
                "{name}"
            );
            let mut late = new(8, S1, 1, OP);
            late.credential.issued_at = WallMs(NOW + DAY);
            late.credential.expires_at = WallMs(NOW + 2 * DAY);
            f.s().issue_credential(late, WallMs(NOW + DAY)).unwrap();
        });
    }

    #[test]
    fn a_credential_works_only_while_its_session_is_current() {
        both(|name, make| {
            let mut f = make();
            let one = Epoch::new(1).unwrap();
            assert!(
                f.s().session_current(&swarm(), &s1(), one).unwrap(),
                "{name}"
            );
            assert!(
                !f.s()
                    .session_current(&swarm(), &s1(), Epoch::new(2).unwrap())
                    .unwrap(),
                "{name}"
            );
            let other: SwarmId = OTHER.parse().unwrap();
            assert!(
                !f.s().session_current(&other, &s1(), one).unwrap(),
                "{name}"
            );
            // A new bind supersedes it.
            f.supersede("alice", S2, 2);
            assert!(
                !f.s().session_current(&swarm(), &s1(), one).unwrap(),
                "{name}"
            );
            assert_eq!(
                f.s().issue_credential(new(1, S1, 1, OP), WallMs(NOW)),
                Err(StoreError::Conflict),
                "{name}"
            );
            f.s()
                .issue_credential(new(1, S2, 2, OP), WallMs(NOW))
                .unwrap();
            // An ended session.
            f.end(S2, 2);
            assert!(
                !f.s()
                    .session_current(&swarm(), &S2.parse().unwrap(), Epoch::new(2).unwrap())
                    .unwrap(),
                "{name}"
            );
            assert_eq!(
                f.s().issue_credential(new(2, S2, 2, OP), WallMs(NOW)),
                Err(StoreError::Conflict),
                "{name}"
            );
        });
    }

    #[test]
    fn a_removed_members_session_is_not_current() {
        both(|name, make| {
            let mut f = make();
            f.remove("alice");
            assert!(
                !f.s()
                    .session_current(&swarm(), &s1(), Epoch::new(1).unwrap())
                    .unwrap(),
                "{name}"
            );
            assert_eq!(
                f.s().issue_credential(new(1, S1, 1, OP), WallMs(NOW)),
                Err(StoreError::Conflict),
                "{name}"
            );
        });
    }

    #[test]
    fn a_revoked_issuer_issues_nothing_and_its_credentials_stop_counting() {
        both(|name, make| {
            let mut f = make();
            let drv = PrincipalRef::Driver(ISSUER.parse().unwrap());
            f.principal(drv);
            for n in 1..=u8::try_from(PER_SESSION).unwrap() {
                f.s()
                    .issue_credential(new(n, S1, 1, ISSUER), WallMs(NOW))
                    .unwrap();
            }
            // Rotation ends nothing (§12.2).
            f.s()
                .rotate_principal(&drv, [0xDD; 32], WallMs(NOW))
                .unwrap()
                .unwrap();
            assert_eq!(
                f.s().issue_credential(new(7, S1, 1, OP), WallMs(NOW)),
                Err(StoreError::Exhausted),
                "{name}"
            );
            f.revoke(&drv);
            assert_eq!(
                f.s().issue_credential(new(8, S1, 1, ISSUER), WallMs(NOW)),
                Err(StoreError::Revoked),
                "{name}"
            );
            // The revoked driver's four no longer count.
            f.s()
                .issue_credential(new(7, S1, 1, OP), WallMs(NOW))
                .unwrap();
        });
    }

    #[test]
    fn revocation_by_session_moves_every_live_credential_once() {
        both(|name, make| {
            let mut f = make();
            for n in 1..=3 {
                f.s()
                    .issue_credential(new(n, S1, 1, OP), WallMs(NOW))
                    .unwrap();
            }
            let other: SwarmId = OTHER.parse().unwrap();
            assert_eq!(
                f.s()
                    .revoke_credentials(&other, Revoke::Session(s1()), WallMs(NOW + 1), &revoked)
                    .unwrap(),
                vec![],
                "{name}: another Swarm names nothing"
            );
            f.s()
                .revoke_credentials(&swarm(), Revoke::One(id(2)), WallMs(NOW + 1), &revoked)
                .unwrap();
            let gone = f
                .s()
                .revoke_credentials(&swarm(), Revoke::Session(s1()), WallMs(NOW + 2), &revoked)
                .unwrap();
            assert_eq!(gone, vec![id(1), id(3)], "{name}");
            assert_eq!(
                f.s()
                    .revoke_credentials(&swarm(), Revoke::Session(s1()), WallMs(NOW + 3), &revoked)
                    .unwrap(),
                vec![],
                "{name}"
            );
            assert_eq!(
                f.s().credential(&id(2)).unwrap().unwrap().state,
                CredentialState::Revoked {
                    at: WallMs(NOW + 1),
                    cause: EndCause::Revoked,
                },
                "{name}"
            );
            let events = f
                .audit()
                .into_iter()
                .filter(|(k, _)| k == "credential.revoked")
                .count();
            assert_eq!(events, 3, "{name}");
        });
    }

    #[test]
    fn expiry_is_recorded_once_and_the_timer_reads_in_order() {
        both(|name, make| {
            let mut f = make();
            for (n, ttl) in [(1u8, 3 * DAY), (2, DAY), (3, 2 * DAY)] {
                let mut c = new(n, S1, 1, OP);
                c.credential.expires_at = WallMs(NOW + ttl);
                f.s().issue_credential(c, WallMs(NOW)).unwrap();
            }
            let due = |f: &mut Box<dyn Run>, at: u64, max: usize| -> Vec<CredentialId> {
                f.s()
                    .credentials_expiring(WallMs(at), max)
                    .unwrap()
                    .into_iter()
                    .map(|c| c.credential_id)
                    .collect()
            };
            assert_eq!(due(&mut f, NOW + DAY - 1, 10), vec![], "{name}");
            assert_eq!(due(&mut f, NOW + 2 * DAY, 10), vec![id(2), id(3)], "{name}");
            assert_eq!(due(&mut f, NOW + 3 * DAY, 1), vec![id(2)], "{name}");
            let event = || AuditEvent {
                kind: "credential.expired",
                detail: "expired".into(),
            };
            // Not yet expired: nothing.
            assert!(
                !f.s()
                    .expire_credential(&id(1), WallMs(NOW + DAY), event())
                    .unwrap()
            );
            assert!(
                f.s()
                    .expire_credential(&id(2), WallMs(NOW + DAY), event())
                    .unwrap()
            );
            assert!(
                !f.s()
                    .expire_credential(&id(2), WallMs(NOW + DAY + 5), event())
                    .unwrap()
            );
            assert_eq!(
                f.s().credential(&id(2)).unwrap().unwrap().state,
                CredentialState::Expired {
                    at: WallMs(NOW + DAY)
                },
                "{name}"
            );
            assert_eq!(due(&mut f, NOW + 2 * DAY, 10), vec![id(3)], "{name}");
            // A revoked credential does not expire.
            f.s()
                .revoke_credentials(&swarm(), Revoke::One(id(1)), WallMs(NOW + 1), &revoked)
                .unwrap();
            assert!(
                !f.s()
                    .expire_credential(&id(1), WallMs(NOW + 4 * DAY), event())
                    .unwrap()
            );
        });
    }

    #[test]
    fn pruning_removes_only_old_dead_records() {
        both(|name, make| {
            let mut f = make();
            for n in 1..=3 {
                f.s()
                    .issue_credential(new(n, S1, 1, OP), WallMs(NOW))
                    .unwrap();
            }
            f.s()
                .revoke_credentials(&swarm(), Revoke::One(id(1)), WallMs(NOW + 1), &revoked)
                .unwrap();
            f.s()
                .revoke_credentials(&swarm(), Revoke::One(id(2)), WallMs(NOW + 10), &revoked)
                .unwrap();
            let cutoff = WallMs(NOW + 5);
            assert_eq!(f.s().prune_credentials(cutoff, 10).unwrap(), 1, "{name}");
            assert_eq!(f.s().credential(&id(1)).unwrap(), None, "{name}");
            assert!(f.s().credential(&id(2)).unwrap().is_some(), "{name}");
            assert!(
                f.s().credential(&id(3)).unwrap().is_some(),
                "{name}: live stays"
            );
            let far = WallMs(NOW + 10 + DEAD_RETENTION_MS + 1);
            assert_eq!(f.s().prune_credentials(far, 0).unwrap(), 0, "{name}: max 0");
            assert_eq!(f.s().prune_credentials(far, 10).unwrap(), 1, "{name}");
            assert!(f.s().credential(&id(3)).unwrap().is_some(), "{name}");
        });
    }

    /// Lead #327 item 1 (D1 for session principals): a write made for a credential
    /// reads it again inside its transaction and refuses once it no longer works.
    #[test]
    fn the_write_fence_of_a_session_principal_reads_the_credential_again() {
        both(|name, make| {
            let mut f = make();
            f.s()
                .issue_credential(new(1, S1, 1, OP), WallMs(NOW))
                .unwrap();
            let fence = WriteFence {
                principal: PrincipalRef::Session(id(1)),
                credential_epoch: None,
            };
            f.s().set_write_fence(Some(fence));
            f.s()
                .issue_credential(new(2, S1, 1, OP), WallMs(NOW))
                .unwrap();
            assert!(!f.s().take_fence_tripped(), "{name}");
            f.s().set_write_fence(None);
            f.s()
                .revoke_credentials(&swarm(), Revoke::One(id(1)), WallMs(NOW + 1), &revoked)
                .unwrap();
            f.s().set_write_fence(Some(fence));
            assert_eq!(
                f.s().issue_credential(new(3, S1, 1, OP), WallMs(NOW)),
                Err(StoreError::Revoked),
                "{name}"
            );
            assert!(f.s().take_fence_tripped(), "{name}");
            assert_eq!(f.s().credential(&id(3)).unwrap(), None, "{name}");
            // An unknown credential is never live, and nor is one whose session ended.
            let unknown = WriteFence {
                principal: PrincipalRef::Session(id(9)),
                credential_epoch: None,
            };
            f.s().set_write_fence(Some(unknown));
            assert_eq!(
                f.s().issue_credential(new(4, S1, 1, OP), WallMs(NOW)),
                Err(StoreError::Revoked),
                "{name}"
            );
            f.s().set_write_fence(None);
            let fence2 = WriteFence {
                principal: PrincipalRef::Session(id(2)),
                credential_epoch: None,
            };
            f.supersede("alice", S2, 2);
            f.s().set_write_fence(Some(fence2));
            assert_eq!(
                f.s().issue_credential(new(4, S2, 2, OP), WallMs(NOW)),
                Err(StoreError::Revoked),
                "{name}"
            );
            f.s().set_write_fence(None);
        });
    }

    #[test]
    fn a_fault_inside_a_credential_write_leaves_nothing() {
        both(|name, make| {
            let mut f = make();
            f.s()
                .issue_credential(new(1, S1, 1, OP), WallMs(NOW))
                .unwrap();
            f.s()
                .issue_credential(new(2, S1, 1, OP), WallMs(NOW))
                .unwrap();
            for sql in points::CREDENTIAL_WRITE_POINTS {
                let point = f.point(sql);
                let before = f.snapshot();
                let audit = f.audit().len();
                f.faults().arm(point, 1);
                assert!(
                    f.s()
                        .issue_credential(new(3, S1, 1, OP), WallMs(NOW))
                        .is_err()
                );
                f.faults().arm(point, 1);
                assert!(
                    f.s()
                        .revoke_credentials(
                            &swarm(),
                            Revoke::Session(s1()),
                            WallMs(NOW + 1),
                            &revoked
                        )
                        .is_err()
                );
                f.faults().disarm(point);
                assert_eq!(f.snapshot(), before, "{name} {sql}");
                assert_eq!(f.audit().len(), audit, "{name} {sql}");
                assert_eq!(
                    f.s().credential(&id(1)).unwrap().unwrap().state,
                    CredentialState::Live,
                    "{name} {sql}"
                );
            }
        });
    }
}
