//! H1-4 (Lead #380): the revocation of a driver that owns a session in a Swarm whose
//! records are damaged. Both stores end the session there and nothing else, say so in
//! the audit and to the caller, and settle the healthy Swarm in full. Only damage takes
//! that path: any other failure revokes nothing. Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::binding::SessionEndReason;
    use swarm_kernel_core::ids::{Epoch, SwarmId};
    use swarm_kernel_core::lineage::{
        IntentKind, IntentState, LifecycleWrite, SessionEnd, SettlementReason,
    };
    use swarm_kernel_core::traits::{PrincipalRef, SessionRecord, StoreError, WallMs};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    /// Has a session and no authority record.
    const DAMAGED: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const RESET: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const REBIND: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const MAY_HAVE_RUN: &str = "int_2123456789ABCDEFGHJKMNPQRS";
    const HERE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const THERE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const UNSETTLED: &str = "revocation.lifecycle_unsettled";
    const NOW: u64 = 1_700_000_000_000;

    fn harness<S: FixtureStore>() -> Harness<S> {
        let reset = |id: &str, leases: u64| {
            let mut i = json!({"intent_id": id, "kind": "reset", "member_id": "alice",
                "origin": "apply", "replay_key": id, "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"),
                "expected_session": {"session_id": HERE, "epoch": 1}});
            if leases > 0 {
                i["lease_epoch"] = json!(leases);
                i["driver_epoch"] = json!(1);
                i["outcome_unknown"] = json!(true);
                i["leased_by"] = json!("driver");
            }
            i
        };
        let mut rebind = reset(REBIND, 0);
        rebind["kind"] = json!("rebind");
        rebind["origin"] = json!("placement");
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "alice", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM],
                    "operator": OP, "capabilities": ["ack", "lifecycle"]},
                "other": {"kind": "driver", "id": OTHER, "scopes": [SWARM],
                    "operator": OP, "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [{"session_id": HERE, "member_id": "alice", "driver_id": DRV,
                "epoch": 1}],
            "intents": [reset(RESET, 0), rebind, reset(MAY_HAVE_RUN, 1)],
            "grants": []
        }))
        .unwrap();
        let there = SessionRecord {
            session_id: THERE.parse().unwrap(),
            swarm: DAMAGED.parse().unwrap(),
            ..session(&h, HERE)
        };
        h.service.store_mut().seed_session(there).unwrap();
        h
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn session<S: FixtureStore>(h: &Harness<S>, id: &str) -> SessionRecord {
        let id = id.parse().unwrap();
        h.service.store().session(&id).unwrap().unwrap()
    }

    fn driver() -> PrincipalRef {
        PrincipalRef::Driver(DRV.parse().unwrap())
    }

    fn revoked<S: FixtureStore>(h: &Harness<S>) -> bool {
        h.service
            .store()
            .principal(&driver())
            .unwrap()
            .unwrap()
            .revoked
    }

    fn audited<S: FixtureStore>(h: &Harness<S>, kind: &str) -> Vec<String> {
        let rows = h.service.store().audit_details();
        rows.into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, d)| d)
            .collect()
    }

    /// Nothing of a revocation is there.
    fn assert_untouched<S: FixtureStore>(h: &Harness<S>) {
        assert!(!revoked(h));
        assert!(session(h, HERE).ended.is_none() && session(h, THERE).ended.is_none());
        assert!(audited(h, "session.ended").is_empty() && audited(h, UNSETTLED).is_empty());
    }

    fn damage_in_one_swarm<S: FixtureStore>() {
        let mut h = harness::<S>();
        let damaged: SwarmId = DAMAGED.parse().unwrap();
        let (done, _) = h.service.revoke_principal(&driver()).unwrap();
        assert_eq!(done.unsettled, [damaged]);
        assert!(revoked(&h));
        for id in [HERE, THERE] {
            let ended = session(&h, id).ended.expect(id);
            assert_eq!(ended.reason, SessionEndReason::Revoked);
        }
        assert_eq!(audited(&h, "session.ended").len(), 2);
        assert_eq!(audited(&h, UNSETTLED), ["sessions 1"]);
        // Again: nothing is left to end, so nothing is reported.
        let (done, _) = h.service.revoke_principal(&driver()).unwrap();
        assert!(done.unsettled.is_empty());
        assert_eq!(audited(&h, UNSETTLED).len(), 1);
    }

    /// The write of the service for a damaged Swarm.
    fn sessions_only<S: FixtureStore>(h: &Harness<S>, id: &str, epoch: u64) -> LifecycleWrite {
        let s = session(h, id);
        let mut w = LifecycleWrite::new(s.swarm, WallMs(NOW), 0);
        w.sessions_only = true;
        w.ended_sessions.push(SessionEnd {
            session_id: s.session_id,
            swarm: s.swarm,
            member: s.member,
            epoch: Epoch::new(epoch).unwrap(),
            reason: SessionEndReason::Revoked,
        });
        w
    }

    fn state<S: FixtureStore>(h: &Harness<S>, id: &str) -> (IntentState, Option<SettlementReason>) {
        let i = h.service.store().intent(&id.parse().unwrap()).unwrap();
        let i = i.unwrap();
        (i.state, i.reason)
    }

    /// What such an ending leaves open to replace the ended session is leased to nobody
    /// and ends at the first tick that can read the records (Lead #391). The Swarm here
    /// is healthy, as after a repair.
    fn the_leftovers_end_at_the_tick<S: FixtureStore>() {
        let mut h = harness::<S>();
        let endings = [sessions_only(&h, HERE, 1), sessions_only(&h, THERE, 1)];
        let store = h.service.store_mut();
        store
            .revoke_principal(&driver(), WallMs(NOW), &endings)
            .unwrap();
        for id in [RESET, REBIND, MAY_HAVE_RUN] {
            assert_eq!(state(&h, id).0, IntentState::Pending);
        }
        let c = h.caller("other").unwrap().on(ConnectionId(1));
        let mut call = |method: &str, p: Value| {
            let r = h.call_at(&c, "0.3".parse().unwrap(), method, &p);
            r.ok().cloned().unwrap_or_else(|| panic!("{method}: {r:?}"))
        };
        call(
            "driver.attach",
            json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "a"}),
        );
        let work = call("driver.intents", json!({"swarm_id": SWARM}));
        assert_eq!(work["intents"], json!([]));

        h.clock.advance(1_000);
        h.tick().unwrap();
        let superseded = Some(SettlementReason::Superseded);
        for id in [RESET, REBIND] {
            assert_eq!(state(&h, id), (IntentState::Cancelled, superseded));
        }
        assert_eq!(state(&h, MAY_HAVE_RUN), (IntentState::Failed, superseded));
        let swarm: SwarmId = SWARM.parse().unwrap();
        let open = h.service.store().open_intents(&swarm).unwrap();
        let kinds: Vec<IntentKind> = open.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, [IntentKind::Cleanup]);
        // Once: the next tick has nothing to do.
        h.clock.advance(1_000);
        h.tick().unwrap();
        assert_eq!(audited(&h, "intent.superseded").len(), 3);
    }

    /// The store applies such a write only inside a revocation, and only to the exact
    /// session it names.
    fn the_store_guards_it<S: FixtureStore>() {
        let mut h = harness::<S>();
        // Only the mark is wrong with `exact`: without it this ending would commit.
        let mut exact = sessions_only(&h, HERE, 1);
        let record = h.service.store().authority(&exact.swarm).unwrap().unwrap();
        exact.expected_lineage_revision = record.lineage_revision;
        exact.lineage_revision = record.lineage_revision;
        let stale = sessions_only(&h, THERE, 2);
        let store = h.service.store_mut();
        assert_eq!(store.commit_lifecycle(exact), Err(StoreError::Conflict));
        let r = store.revoke_principal(&driver(), WallMs(NOW), &[stale]);
        assert_eq!(r.unwrap_err(), StoreError::Conflict);
        assert_untouched(&h);
    }

    #[test]
    fn the_session_ends_and_the_rest_is_reported_memory() {
        damage_in_one_swarm::<MemoryStore>();
    }

    #[test]
    fn the_session_ends_and_the_rest_is_reported_sqlite() {
        damage_in_one_swarm::<SqliteStore>();
    }

    #[test]
    fn only_a_revocation_ends_sessions_without_a_plan_memory() {
        the_store_guards_it::<MemoryStore>();
    }

    #[test]
    fn only_a_revocation_ends_sessions_without_a_plan_sqlite() {
        the_store_guards_it::<SqliteStore>();
    }

    #[test]
    fn leftovers_for_the_ended_session_end_at_the_tick_memory() {
        the_leftovers_end_at_the_tick::<MemoryStore>();
    }

    #[test]
    fn leftovers_for_the_ended_session_end_at_the_tick_sqlite() {
        the_leftovers_end_at_the_tick::<SqliteStore>();
    }

    /// A read that fails for another reason than damage revokes nothing.
    #[test]
    fn another_failure_still_fails_the_call() {
        let mut h = harness::<SqliteStore>();
        let dir = h.service.store().dir().unwrap().to_owned();
        let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
        db.execute_batch("ALTER TABLE swarm_authority RENAME TO away")
            .unwrap();
        let r = h.service.revoke_principal(&driver());
        db.execute_batch("ALTER TABLE away RENAME TO swarm_authority")
            .unwrap();
        assert!(r.is_err());
        assert_untouched(&h);
    }
}
