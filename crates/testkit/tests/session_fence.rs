//! Lead #275 D1 for a session principal (H1-4 step d): `message.send` passes every
//! service check, then waits for another connection's write lock; that connection
//! commits the end of the credential (its own revocation, or the revocation of the
//! driver that issued it and owns its session); the admission reads the credential
//! again inside its transaction, answers `unauthenticated` and stores nothing.
//! SQLite, two connections, without Paseo.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{CredentialStore, Revoke};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{CredentialId, NodeId};
    use swarm_kernel_core::traits::{AuditEvent, FaultInjector, OutboxStore, PrincipalRef, WallMs};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{Failpoints, ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// A `kernel` Swarm whose driver issued alice's credential.
    fn harness() -> (H, CredentialId) {
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1}],
            "grants": []
        }))
        .expect("harness");
        let driver = h.caller("driver_a").expect("caller").on(ConnectionId(1));
        let a = h.call_at(
            &driver,
            Version::V0_3,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "a"}),
        );
        assert!(a.ok().is_some(), "{a:?}");
        let r = h.call_at(
            &driver,
            Version::V0_3,
            "session.credential.issue",
            &json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1}}),
        );
        let id = r.ok().expect("issued")["credential_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("credential id");
        (h, id)
    }

    fn session(id: CredentialId) -> Caller {
        let mut c = Caller::session(id, SWARM.parse().expect("swarm"));
        c.credential_epoch = Some(1);
        c
    }

    fn send() -> Value {
        json!({"to": "lead", "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": "k"})
    }

    fn queued(h: &H) -> usize {
        h.service
            .store()
            .deliveries_in(&h.swarm, &[DeliveryState::Queued])
            .expect("read")
            .len()
    }

    #[derive(Clone, Copy)]
    enum End {
        Credential(CredentialId),
        Issuer,
    }

    /// Another process's connection ends the credential, holding the write lock for
    /// a while inside its transaction.
    fn end_it(dir: &Path, end: End, locked: mpsc::Sender<()>) -> Result<(), String> {
        let faults = Arc::new(Failpoints::new());
        let inside = match end {
            End::Credential(_) => points::CREDENTIAL_COMMIT,
            End::Issuer => points::REVOKE_AFTER_ATTACHMENTS,
        };
        faults.hook(inside, move || {
            let _ = locked.send(());
            std::thread::sleep(Duration::from_millis(200));
        });
        let injector: Arc<dyn FaultInjector> = faults;
        let mut store = SqliteStore::open(dir, injector.clone()).map_err(|e| e.to_string())?;
        match end {
            End::Credential(id) => {
                let swarm = SWARM.parse().map_err(|_| "swarm")?;
                let done = store
                    .revoke_credentials(&swarm, Revoke::One(id), WallMs(NOW), &|_| AuditEvent {
                        kind: "credential.revoked",
                        detail: String::new(),
                    })
                    .map_err(|e| format!("{e:?}"))?;
                (done == vec![id]).then_some(()).ok_or("not revoked".into())
            }
            End::Issuer => Service::new(
                store,
                Arc::new(ManualClock::new(WallMs(NOW))),
                Arc::new(SeededRandom::new(9)),
                injector,
                Config::new(NodeId::from_u128(0)),
            )
            .map_err(|e| e.to_string())?
            .revoke_principal(&PrincipalRef::Driver(DRV_A.parse().map_err(|_| "driver")?))
            .map(drop)
            .map_err(|e| e.to_string()),
        }
    }

    type Done = Arc<Mutex<Option<JoinHandle<Result<(), String>>>>>;

    fn blocked(end: fn(CredentialId) -> End) {
        let (mut h, id) = harness();
        let dir: PathBuf = h.service.store().dir().expect("sqlite").to_owned();
        let done: Done = Arc::new(Mutex::new(None));
        let slot = done.clone();
        h.faults.hook(points::ADMIT, move || {
            let Ok(mut slot) = slot.lock() else { return };
            if slot.is_some() {
                return;
            }
            let (locked, held) = mpsc::channel::<()>();
            let dir = dir.clone();
            *slot = Some(std::thread::spawn(move || end_it(&dir, end(id), locked)));
            held.recv_timeout(Duration::from_secs(10))
                .expect("the other connection holds the lock");
        });
        let r = h.call_at(&session(id), Version::V0_3, "message.send", &send());
        let handle = done.lock().expect("lock").take().expect("the end ran");
        assert_eq!(handle.join().expect("thread"), Ok(()));
        assert_eq!(r.code(), Some("unauthenticated"), "{r:?}");
        assert_eq!(queued(&h), 0);
        assert!(r.events.is_empty(), "{:?}", r.events);
    }

    #[test]
    fn a_session_send_without_interference_is_stored() {
        let (mut h, id) = harness();
        let r = h.call_at(&session(id), Version::V0_3, "message.send", &send());
        assert!(r.ok().is_some(), "{r:?}");
        assert_eq!(queued(&h), 1);
    }

    #[test]
    fn a_session_send_blocked_by_its_revocation_is_refused() {
        blocked(End::Credential);
    }

    #[test]
    fn a_session_send_blocked_by_its_issuers_revocation_is_refused() {
        blocked(|_| End::Issuer);
    }
}
