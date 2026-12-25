//! Lead #224 B3: `principal revoke` runs in its own process with its own SQLite
//! connection while `serve` runs. These tests interleave the two connections at an
//! exact step with store hooks (no sleeps), on SQLite only, without Paseo:
//!
//! - a revocation that commits after a bind's or an attach's service checks and
//!   before its write: the write's own transaction sees the revoked principal and
//!   refuses with `unauthenticated`, writing nothing;
//! - a write by another connection between what the revocation read and its commit:
//!   the revocation holds the write lock from its first read, so that write cannot
//!   land in between.
//!
//! Afterwards no revoked principal owns an open session or an attachment. The
//! switch import is in `switch.rs` (`a_revocation_before_the_import_write_refuses_it`).

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
    use swarm_kernel_core::ext_paseo::plan::IntentPart;
    use swarm_kernel_core::ids::{
        BindingKind, DeliveryId, DriverId, IntentId, MemberId, NodeId, ReplayKey, SessionId,
        SwarmId,
    };
    use swarm_kernel_core::lineage::{
        Intent, IntentKind, IntentOrigin, IntentState, IntentUpsert, LifecycleStore,
        LifecycleWrite, SessionPin,
    };
    use swarm_kernel_core::traits::{
        AuditEvent, AuthorityStore, ControlStore, NoFaults, OutboxStore, PrincipalRef,
        PrincipalStore, StoreError, TransitionWrite, WallMs,
    };
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const D2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const CREATE: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const LATE_RESET: &str = "int_7123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A `kernel` Swarm: `driver_a` owns lead's and alice's sessions, `driver_b`
    /// bob's; carol has none and a pending `create`. Both drivers are stored under
    /// the operator. D2 (alice → bob) is queued.
    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"},
                    {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"},
                    {"member_id": "carol", "role_id": "worker", "provider": "codex"}],
                "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "messages": [{"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
                "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": "alice", "to_member_id": "bob", "admitted_at_utc_ms": NOW}],
            "deliveries": [{"delivery_id": D2,
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 2},
                "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
                "expires_at_utc_ms": NOW + 1_800_000}],
            "intents": [{"intent_id": CREATE, "kind": "create", "member_id": "carol",
                "origin": "apply", "replay_key": "rk-carol", "launch_digest": d("bb"),
                "prompt_digest": d("cc")}],
            "grants": []
        })
    }

    fn harness() -> H {
        authority_harness::<SqliteStore>(&fixture()).expect("harness")
    }

    fn dir(h: &H) -> PathBuf {
        h.service
            .store()
            .dir()
            .expect("an SQLite store has a directory")
            .to_owned()
    }

    fn driver(id: &str) -> DriverId {
        id.parse().expect("driver id")
    }

    fn swarm() -> SwarmId {
        SWARM.parse().expect("swarm id")
    }

    /// A service on a second connection to the same database, as `principal revoke`
    /// opens one.
    fn second_service(dir: &Path) -> Service<SqliteStore> {
        let store = SqliteStore::open(dir, Arc::new(NoFaults)).expect("second connection");
        Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(NOW))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(NoFaults),
            Config::new(NodeId::from_u128(0)),
        )
        .expect("second service")
    }

    type Slot<T> = Arc<Mutex<Option<T>>>;

    /// Arms a hook at `point`: at its next check another connection revokes `who`
    /// through the service, as the CLI does. The slot receives the outcome.
    fn revoke_at(h: &H, point: &'static str, who: &str) -> Slot<Result<(), String>> {
        let slot: Slot<Result<(), String>> = Arc::new(Mutex::new(None));
        let (dir, id, out) = (dir(h), PrincipalRef::Driver(driver(who)), slot.clone());
        h.faults.hook(point, move || {
            let r = second_service(&dir)
                .revoke_principal(&id)
                .map(drop)
                .map_err(|e| e.to_string());
            if let Ok(mut g) = out.lock() {
                *g = Some(r);
            }
        });
        slot
    }

    fn taken<T>(slot: &Slot<T>) -> Option<T> {
        slot.lock().ok().and_then(|mut g| g.take())
    }

    /// No revoked principal owns an open session or an attachment.
    fn nothing_left(h: &H, who: &str) {
        let store = h.service.store();
        assert_eq!(store.open_sessions_of(&driver(who)).unwrap(), Vec::new());
        assert_eq!(store.attachment(&swarm(), &driver(who)).unwrap(), None);
        let p = store
            .principal(&PrincipalRef::Driver(driver(who)))
            .unwrap()
            .unwrap();
        assert!(p.revoked);
    }

    fn attach(h: &mut H, who: &str, op: &str) -> swarm_kernel_testkit::harness::Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call_at(
            &c,
            Version::V0_3,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": op}),
        )
    }

    fn bind_carol(h: &mut H) -> swarm_kernel_testkit::harness::Response {
        let c = h.caller("driver_b").unwrap().on(ConnectionId(1));
        h.call_at(
            &c,
            Version::V0_3,
            "session.bind",
            &json!({"swarm_id": SWARM, "member_id": "carol",
            "binding": {"kind": "paseo", "handle": "h-carol"}, "operation_id": "op-bind",
            "intent_id": CREATE}),
        )
    }

    /// `driver_b` attached and holding carol's `create`.
    fn leased(h: &mut H) {
        let a = attach(h, "driver_b", "op-a");
        assert!(a.ok().is_some(), "{a:?}");
        let c = h.caller("driver_b").unwrap().on(ConnectionId(1));
        let l = h.call_at(
            &c,
            Version::V0_3,
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        );
        assert_eq!(l.ok().unwrap()["intents"][0]["intent_id"], json!(CREATE));
    }

    /// A first bind whose checks passed meets a revocation committed by another
    /// connection before its write: refused as at authentication, carol has no
    /// session, and `driver_b` owns nothing. Without the revocation the same bind
    /// succeeds (control).
    #[test]
    fn a_revocation_before_a_first_bind_write_refuses_the_bind() {
        let mut h = harness();
        leased(&mut h);
        let revoked = revoke_at(&h, points::LIFECYCLE, DRV_B);
        let r = bind_carol(&mut h);
        assert_eq!(taken(&revoked), Some(Ok(())));
        assert_eq!(r.code(), Some("unauthenticated"), "{r:?}");
        let carol: MemberId = "carol".parse().unwrap();
        assert_eq!(
            h.service.store().current_session(&swarm(), &carol).unwrap(),
            None
        );
        nothing_left(&h, DRV_B);

        let mut control = harness();
        leased(&mut control);
        let r = bind_carol(&mut control);
        assert_eq!(r.ok().unwrap()["session"]["epoch"], json!(1));
    }

    /// A first attach meets a revocation committed by another connection before its
    /// write: refused as at authentication, and no attachment record is written.
    #[test]
    fn a_revocation_before_a_first_attach_write_refuses_the_attach() {
        let mut h = harness();
        let revoked = revoke_at(&h, points::ATTACH, DRV_B);
        let r = attach(&mut h, "driver_b", "op-a");
        assert_eq!(taken(&revoked), Some(Ok(())));
        assert_eq!(r.code(), Some("unauthenticated"), "{r:?}");
        nothing_left(&h, DRV_B);
    }

    fn reset_pinned_to_bob() -> Intent {
        Intent {
            intent_id: LATE_RESET.parse().unwrap(),
            swarm: swarm(),
            seq: 99,
            kind: IntentKind::Reset,
            member: Some("bob".parse().unwrap()),
            generation: None,
            origin: IntentOrigin::Apply,
            expected_session: Some(SessionPin {
                session_id: BOB.parse::<SessionId>().unwrap(),
                epoch: 1,
            }),
            binding: None,
            launch: None,
            placement: None,
            ext: IntentPart::default(),
            depends_on: Vec::new(),
            replay_key: ReplayKey::parse("rk-late").unwrap(),
            state: IntentState::Pending,
            lease_epoch: 0,
            outcome_unknown: false,
            lease: None,
            binding_kind: BindingKind::paseo(),
            pin: None,
            issued_at: WallMs(NOW),
            expires_at: WallMs(NOW + 900_000),
            settled_at: None,
            reason: None,
            exempt: false,
        }
    }

    /// What the second connection saw and got while the revocation held the lock.
    #[derive(Debug, PartialEq)]
    struct Between {
        bob_open: bool,
        reset: Result<(), StoreError>,
        delivery: Result<(), StoreError>,
    }

    /// Between the revocation's reads (its ends are built) and its commit, another
    /// connection tries to issue a reset pinned to bob's session and to change D2,
    /// bob's delivery. Bob's session is still open there, but neither write lands:
    /// the revocation holds the write lock from its first read. After it commits,
    /// bob's session has ended, the reset does not exist and D2 is as the
    /// revocation left it.
    #[test]
    fn no_write_lands_between_the_revocations_reads_and_its_commit() {
        let mut h = harness();
        let slot: Slot<Between> = Arc::new(Mutex::new(None));
        let (path, out) = (dir(&h), slot.clone());
        h.faults.hook(points::PRINCIPAL, move || {
            let mut other = SqliteStore::open(&path, Arc::new(NoFaults)).unwrap();
            other.set_busy_timeout_ms(0).unwrap();
            let bob: MemberId = "bob".parse().unwrap();
            let bob_open = other.current_session(&swarm(), &bob).unwrap().is_some();
            let mut write = LifecycleWrite::new(swarm(), WallMs(NOW), 0);
            write.intents.push(IntentUpsert {
                intent: reset_pinned_to_bob(),
                expected: None,
            });
            let reset = other.commit_lifecycle(write);
            let d2: DeliveryId = D2.parse().unwrap();
            let current = other.delivery(&d2).unwrap().unwrap();
            let change = TransitionWrite {
                close_lease: false,
                also_audit: None,
                delivery_id: d2,
                expected: current.status,
                expected_lease: current.lease_epoch,
                next: DeliveryStatus::new(DeliveryState::Expired, false),
                lease: None,
                deadline: None,
                domain: None,
                audit: AuditEvent {
                    kind: "delivery.deadline",
                    detail: D2.to_owned(),
                },
                at: WallMs(NOW),
            };
            let delivery = other.apply(&[change], &[], None);
            if let Ok(mut g) = out.lock() {
                *g = Some(Between {
                    bob_open,
                    reset,
                    delivery,
                });
            }
        });
        let id = PrincipalRef::Driver(driver(DRV_B));
        h.service.revoke_principal(&id).unwrap();
        assert_eq!(
            taken(&slot),
            Some(Between {
                bob_open: true,
                reset: Err(StoreError::Unavailable),
                delivery: Err(StoreError::Unavailable),
            })
        );
        let store = h.service.store();
        let bob: MemberId = "bob".parse().unwrap();
        assert_eq!(store.current_session(&swarm(), &bob).unwrap(), None);
        let late: IntentId = LATE_RESET.parse().unwrap();
        assert_eq!(store.intent(&late).unwrap(), None);
        let d2: DeliveryId = D2.parse().unwrap();
        assert_eq!(
            store.delivery(&d2).unwrap().unwrap().status.state,
            DeliveryState::Queued
        );
        nothing_left(&h, DRV_B);
    }
}
