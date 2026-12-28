//! A new `reset` or `rebind` replaces a session. The write requires that this session is still
//! the current one (SPEC §15.4): a revocation in another process settles only the intents that
//! it finds, so one that comes after it would stay open for nobody.

#[cfg(test)]
mod tests {
    use serde_json::json;
    use swarm_kernel_core::ext_paseo::plan::IntentPart;
    use swarm_kernel_core::ids::ReplayKey;
    use swarm_kernel_core::lineage::{
        Intent, IntentKind, IntentOrigin, IntentState, IntentUpsert, LifecycleWrite, SessionPin,
    };
    use swarm_kernel_core::traits::{PrincipalRef, StoreError, WallMs};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::SWARM;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const OLD: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn replaces(kind: IntentKind, session: &str, epoch: u64) -> LifecycleWrite {
        let swarm = SWARM.parse().unwrap();
        let mut write = LifecycleWrite::new(swarm, WallMs(NOW), 0);
        write.intents.push(IntentUpsert {
            expected: None,
            intent: Intent {
                intent_id: "int_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
                swarm,
                seq: 99,
                kind,
                member: Some("bob".parse().unwrap()),
                generation: None,
                origin: IntentOrigin::Apply,
                expected_session: Some(SessionPin {
                    session_id: session.parse().unwrap(),
                    epoch,
                }),
                binding: None,
                launch: None,
                placement: None,
                ext: IntentPart::default(),
                depends_on: Vec::new(),
                replay_key: ReplayKey::parse("late").unwrap(),
                state: IntentState::Pending,
                lease_epoch: 0,
                outcome_unknown: false,
                lease: None,
                binding_kind: "paseo".parse().unwrap(),
                pin: None,
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW + 900_000),
                settled_at: None,
                reason: None,
                exempt: false,
            },
        });
        write
    }

    fn only_a_current_session_is_replaced<S: FixtureStore>() {
        for kind in [IntentKind::Reset, IntentKind::Rebind] {
            for (session, epoch, revoked, stored) in [
                (BOB, 1, false, true),
                (BOB, 2, false, false),
                (OLD, 1, false, false),
                (BOB, 1, true, false),
            ] {
                let mut h = authority_harness::<S>(&json!({
                    "clock": {"now_utc_ms": NOW},
                    "policy": {"format": 2, "orchestrator_member_id": "bob",
                        "roles": [{"role_id": "r", "grants": []}],
                        "members": [{"member_id": "bob", "role_id": "r", "pool": "p"}],
                        "concurrency": {"pools": {"p": 1}, "expiry_minutes": 30}},
                    "principals": {"driver": {"kind": "driver", "id": DRV, "scopes": [SWARM]}},
                    "sessions": [{"session_id": BOB, "member_id": "bob", "driver_id": DRV,
                        "epoch": 1}]
                }))
                .unwrap();
                if revoked {
                    let driver = PrincipalRef::Driver(DRV.parse().unwrap());
                    h.service.revoke_principal(&driver).unwrap();
                }
                let case = format!("{kind:?} of {session} epoch {epoch}, revoked: {revoked}");
                let store = h.service.store_mut();
                let written = store.commit_lifecycle(replaces(kind, session, epoch));
                let expected = if stored {
                    Ok(())
                } else {
                    Err(StoreError::Conflict)
                };
                assert_eq!(written, expected, "{case}");
                let open = store.open_intents(&SWARM.parse().unwrap()).unwrap();
                assert_eq!(open.len(), usize::from(stored), "{case}");
            }
        }
    }

    #[test]
    fn only_a_current_session_is_replaced_memory() {
        only_a_current_session_is_replaced::<MemoryStore>();
    }

    #[test]
    fn only_a_current_session_is_replaced_sqlite() {
        only_a_current_session_is_replaced::<SqliteStore>();
    }
}
