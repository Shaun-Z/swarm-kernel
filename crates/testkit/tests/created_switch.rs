//! Lead #334 H1 and H2 (SPEC §15.12): a created Swarm never switches, also when
//! the ledger holds a transition row for it. The store refuses every switch step
//! except the adoption by the Swarm's origin, before it reads anything else, and a
//! created record whose `native_mode` is not `off` is corrupt. Both store
//! backends, without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::KernelError;
    use swarm_kernel_core::authority::{Authority, AuthorityRecord};
    use swarm_kernel_core::error::Reason;
    use swarm_kernel_core::ext_paseo::switch::{
        HandbackMeta, HandbackRecord, ModeChange, NativeMode, OfflineDowngrade, OwnCounter,
        Revisions, SwitchCommit, SwitchStep, SwitchWrite, TransitionDetail, TransitionPhase,
        TransitionRecord,
    };
    use swarm_kernel_core::ids::{HandbackId, NodeId, OperatorId, SwarmId, TransitionId};
    use swarm_kernel_core::lineage::LifecycleWrite;
    use swarm_kernel_core::operator::Verified;
    use swarm_kernel_core::traits::{PrincipalRef, StoreError, WallMs};
    use swarm_kernel_proto::handshake::PrincipalKind;
    use swarm_kernel_server::auth::create_principal;
    use swarm_kernel_server::{AdoptCheck, caller::ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// A kernel with one Swarm made by `swarm.create`.
    fn created<S: FixtureStore>() -> (Harness<S>, SwarmId) {
        let p = json!({"operation_id": "op-c",
            "registration": {"locator": "loc-1", "team_id": "team-a", "title": "A team",
                "placement": "proj-1"},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "plan": []});
        let f = json!({
            "clock": {"now_utc_ms": NOW},
            "authority": {SWARM: {"authority": "native", "native_mode": "off"}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]}},
            "grants": [{"operator": "operator", "kind": "operation", "method": "swarm.create",
                "operation_id": "op-c", "request": {"method": "swarm.create", "params": p}}]
        });
        let mut h = authority_harness::<S>(&f).unwrap();
        let c = h.caller("operator").unwrap().on(ConnectionId(1));
        let r = h.call(&c, "swarm.create", &p);
        let ok: &serde_json::Map<String, Value> = r.ok().unwrap_or_else(|| panic!("{r:?}"));
        let swarm = ok["swarm_id"].as_str().unwrap().parse().unwrap();
        (h, swarm)
    }

    fn record<S: FixtureStore>(h: &Harness<S>, swarm: &SwarmId) -> AuthorityRecord {
        h.service.store().authority(swarm).unwrap().unwrap()
    }

    fn transition(phase: TransitionPhase) -> TransitionRecord {
        TransitionRecord {
            transition_id: TransitionId::from_u128(1),
            operation_id: "op-b".parse().unwrap(),
            from: Authority::Kernel,
            to: Authority::Native,
            phase,
            started_at: WallMs(NOW),
            drain_deadline: WallMs(NOW + 60_000),
            committed_at: None,
            auth_method: None,
        }
    }

    /// Every switch step but the adoption, each with the values the stored record
    /// has, so that only the origin can refuse it.
    fn steps(
        swarm: SwarmId,
        record: &AuthorityRecord,
        by: &Verified,
    ) -> Vec<(&'static str, SwitchStep)> {
        let id = TransitionId::from_u128(1);
        let revisions = Revisions {
            mode: 0,
            policy: 1,
            lineage: record.lineage_revision,
            placement: record.placement_revision,
        };
        let change = || ModeChange {
            authority: Authority::Native,
            native_mode: NativeMode::Off,
            mode_revision: 1,
            driver_epoch: record.driver_epoch.saturating_add(1),
        };
        let counter = OwnCounter {
            node: NodeId::from_u128(7),
            before: 0,
            after: 0,
        };
        vec![
            (
                "begin",
                SwitchStep::Begin {
                    detail: Box::new(TransitionDetail {
                        swarm,
                        record: transition(TransitionPhase::DrainingOut),
                        principal: OP.parse().unwrap(),
                        grant: None,
                        begin_params: b"{}".to_vec(),
                        revisions,
                        policy_digest: None,
                        closed_at: None,
                        abort_reason: None,
                    }),
                    expected_driver_epoch: record.driver_epoch,
                    manifest: Vec::new(),
                    lifecycle: None,
                },
            ),
            (
                "settle",
                SwitchStep::Settle {
                    transition: id,
                    items: Vec::new(),
                },
            ),
            (
                "abort",
                SwitchStep::Abort {
                    transition: id,
                    reason: "operator".to_owned(),
                },
            ),
            (
                "commit",
                SwitchStep::Commit(Box::new(SwitchCommit {
                    transition: id,
                    expected: revisions,
                    change: change(),
                    lifecycle: LifecycleWrite::new(swarm, WallMs(NOW), 0),
                    sessions: Vec::new(),
                    close_window: None,
                    handback: None,
                    counter,
                })),
            ),
            (
                "offline",
                SwitchStep::Offline(Box::new(OfflineDowngrade {
                    operator: OP.parse().unwrap(),
                    operator_epoch: 1,
                    by: by.clone(),
                    expected: revisions,
                    expected_driver_epoch: record.driver_epoch,
                    abort: None,
                    change: change(),
                    lifecycle: LifecycleWrite::new(swarm, WallMs(NOW), 0),
                    handback: HandbackRecord {
                        meta: HandbackMeta {
                            handback_id: HandbackId::from_u128(1),
                            swarm,
                            transition: None,
                            digest: format!("sha256:{}", "aa".repeat(32)),
                            created_at: WallMs(NOW),
                            consumed: None,
                            lineage: 0,
                            intents: 0,
                            deliveries: 0,
                        },
                        header: b"{}".to_vec(),
                        policy: b"{}".to_vec(),
                        lineage: Vec::new(),
                        intents: Vec::new(),
                        deliveries: Vec::new(),
                    },
                    counter,
                })),
            ),
        ]
    }

    /// No step but the adoption passes on a created Swarm: neither on a clean
    /// record nor with a crafted open transition of either phase. Each refusal is
    /// `not_extension_swarm` and changes nothing.
    fn every_switch_step_is_refused<S: FixtureStore>() {
        let crafted = [
            None,
            Some(TransitionPhase::FencingIn),
            Some(TransitionPhase::DrainingOut),
        ];
        for phase in crafted {
            let (mut h, swarm) = created::<S>();
            let clean = record(&h, &swarm);
            let by = swarm_kernel_testkit::harness::approval(
                h.service.store_mut(),
                &OP.parse().unwrap(),
            );
            let store = h.service.store_mut();
            if let Some(phase) = phase {
                let mut r = clean.clone();
                r.ext.transition = Some(transition(phase));
                store.seed_authority(r).unwrap();
            }
            let before = store.snapshot_text();
            for (name, step) in steps(swarm, &clean, &by) {
                let refused = store
                    .switch(SwitchWrite {
                        swarm,
                        at: WallMs(NOW),
                        step,
                        audit: Vec::new(),
                        operation: None,
                    })
                    .unwrap_err();
                assert_eq!(refused, StoreError::CreatedSwarm, "{name} {phase:?}");
                assert!(
                    matches!(
                        KernelError::from(refused),
                        KernelError::Refused(Reason::NotExtensionSwarm)
                    ),
                    "{name}"
                );
                assert_eq!(store.snapshot_text(), before, "{name} {phase:?}");
            }
        }
    }

    #[test]
    fn the_memory_store_refuses_every_switch_step() {
        every_switch_step_is_refused::<MemoryStore>();
    }

    #[test]
    fn the_sqlite_store_refuses_every_switch_step() {
        every_switch_step_is_refused::<SqliteStore>();
    }

    /// `swarm adopt` stays allowed, and changes neither the origin nor the authority.
    fn an_adoption_keeps_a_created_swarm<S: FixtureStore>() {
        let (mut h, swarm) = created::<S>();
        let before = record(&h, &swarm);
        let old: OperatorId = OP.parse().unwrap();
        h.service
            .revoke_principal(&PrincipalRef::Operator(old))
            .unwrap();
        let issued = create_principal(
            h.service.store_mut(),
            &SeededRandom::new(5),
            None,
            PrincipalKind::Operator,
            WallMs(NOW),
        )
        .unwrap();
        let PrincipalRef::Operator(new) = issued.principal else {
            panic!("operator expected");
        };
        let AdoptCheck::Proceed(view) = h.service.adopt_check(new, &swarm).unwrap() else {
            panic!("already adopted");
        };
        assert!(
            swarm_kernel_testkit::harness::adopt(&mut h.service, &view)
                .unwrap()
                .adopted
        );
        let scopes = h.service.store().granted_swarms(issued.principal).unwrap();
        assert!(scopes.contains(&swarm));
        let after = record(&h, &swarm);
        assert!(after.is_created());
        assert_eq!(after.origin, before.origin);
        assert_eq!(
            (
                after.authority,
                after.ext.native_mode,
                after.ext.mode_revision
            ),
            (Authority::Kernel, NativeMode::Off, 0)
        );
    }

    #[test]
    fn an_adoption_is_still_allowed() {
        an_adoption_keeps_a_created_swarm::<MemoryStore>();
        an_adoption_keeps_a_created_swarm::<SqliteStore>();
    }

    /// H2: a created record is `native_mode: off`; any other stored value is corrupt.
    fn a_created_record_is_native_mode_off<S: FixtureStore>() {
        let (mut h, swarm) = created::<S>();
        let good = record(&h, &swarm);
        let store = h.service.store_mut();
        let mut bad = good.clone();
        bad.ext.native_mode = NativeMode::Shadow;
        assert!(good.is_consistent() && !bad.is_consistent());
        store.seed_authority(bad).unwrap();
        assert_eq!(store.authority(&swarm), Err(StoreError::corrupt()));
        store.seed_authority(good.clone()).unwrap();
        assert_eq!(store.authority(&swarm), Ok(Some(good)));
    }

    #[test]
    fn a_created_record_with_another_native_mode_is_corrupt() {
        a_created_record_is_native_mode_off::<MemoryStore>();
        a_created_record_is_native_mode_off::<SqliteStore>();
    }
}
