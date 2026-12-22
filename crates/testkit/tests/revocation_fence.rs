//! Lead #275 D1: every write a request makes reads its principal again inside the
//! write transaction ([`WriteFence`]). `principal revoke` and `principal rotate` run
//! in their own process with their own SQLite connection while `serve` runs; these
//! tests interleave the two connections on SQLite, without Paseo:
//!
//! - **blocked, then landing:** the revocation (or rotation) holds the write lock
//!   when the request's write begins; the write waits on the busy timeout (5 s, not
//!   zero), and when the revocation commits the write's own transaction sees the
//!   dead principal, refuses with `unauthenticated` (which closes the connection,
//!   SPEC §12.2) and writes nothing. This covers `driver.lease`, `driver.report`,
//!   `driver.reconcile` and `message.send`, and a rotation of an authenticated
//!   caller.
//! - **reverse order:** an attach or a bind that commits before the revocation is
//!   ended by it.
//!
//! Afterwards the revoked principal holds no active lease, attachment or open
//! session. The waiting side is ordered by a hook inside the revocation's held
//! transaction; a short pause there only makes it likely that the request's write
//! is already waiting on the lock (if it is not, it begins after the commit, which
//! the fence refuses the same way).

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_core::KernelError;
    use swarm_kernel_core::availability::AvailabilityStore;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{DeliveryId, DriverId, NodeId, SwarmId};
    use swarm_kernel_core::lineage::{IntentState, LifecycleStore};
    use swarm_kernel_core::operator::OperatorStore;
    use swarm_kernel_core::traits::{
        AuthorityStore, ControlStore, FaultInjector, OutboxStore, PrincipalRef, PrincipalStore,
        WallMs,
    };
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::{Event, Reply};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{Failpoints, ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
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
    const NOW: u64 = 1_700_000_000_000;

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A `kernel` Swarm: `driver_a` owns lead's and alice's sessions, `driver_b`
    /// bob's; carol has none and a pending `create`. D2 (alice → bob) is queued.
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

    fn d2() -> DeliveryId {
        D2.parse().expect("delivery id")
    }

    fn caller(h: &H, who: &str) -> Caller {
        h.caller(who).expect("caller").on(ConnectionId(1))
    }

    fn call(h: &mut H, who: &str, method: &str, params: &Value) -> Response {
        let c = caller(h, who);
        h.call_at(&c, Version::V0_3, method, params)
    }

    /// The kind of change another process commits while the request waits.
    #[derive(Clone, Copy)]
    enum Change {
        Revoke(&'static str),
        Rotate(&'static str),
        /// Rotates the fixture operator.
        RotateOperator,
        /// Revokes the fixture operator.
        RevokeOperator,
    }

    type Done = Arc<Mutex<Option<JoinHandle<Result<(), String>>>>>;

    /// Arms hooks at `at`: at the first of them, another connection starts `change`
    /// in a thread and holds the write lock (it pauses inside its own transaction);
    /// the hook returns once the lock is held, so the request's write waits for it.
    /// Join the returned handle after the call.
    fn change_while_blocked(h: &H, at: &[&'static str], change: Change) -> Done {
        let done: Done = Arc::new(Mutex::new(None));
        let once = Arc::new(AtomicBool::new(false));
        for point in at {
            let (dir, done, once) = (dir(h), done.clone(), once.clone());
            h.faults.hook(point, move || {
                if once.swap(true, Ordering::SeqCst) {
                    return;
                }
                let (locked, held) = mpsc::channel::<()>();
                let handle = std::thread::spawn(move || run_change(&dir, change, locked));
                // The other connection holds the write lock from here on.
                held.recv_timeout(Duration::from_secs(10))
                    .expect("the other connection holds the lock");
                if let Ok(mut g) = done.lock() {
                    *g = Some(handle);
                }
            });
        }
        done
    }

    fn run_change(dir: &Path, change: Change, locked: mpsc::Sender<()>) -> Result<(), String> {
        let faults = Arc::new(Failpoints::new());
        let inside = match change {
            Change::Revoke(_) | Change::RevokeOperator => points::REVOKE_AFTER_ATTACHMENTS,
            Change::Rotate(_) | Change::RotateOperator => points::PRINCIPAL_COMMIT,
        };
        faults.hook(inside, move || {
            let _ = locked.send(());
            std::thread::sleep(Duration::from_millis(200));
        });
        let injector: Arc<dyn FaultInjector> = faults;
        let store = SqliteStore::open(dir, injector.clone()).map_err(|e| e.to_string())?;
        let mut other = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(NOW))),
            Arc::new(SeededRandom::new(9)),
            injector,
            Config::new(NodeId::from_u128(0)),
        )
        .map_err(|e| e.to_string())?;
        match change {
            Change::Revoke(who) => other
                .revoke_principal(&PrincipalRef::Driver(driver(who)))
                .map(drop)
                .map_err(|e| e.to_string()),
            Change::Rotate(who) => other
                .store_mut()
                .rotate_principal(&PrincipalRef::Driver(driver(who)), [7; 32], WallMs(NOW))
                .map(drop)
                .map_err(|e| format!("{e:?}")),
            Change::RevokeOperator => other
                .revoke_principal(&PrincipalRef::Operator(OP.parse().expect("operator id")))
                .map(drop)
                .map_err(|e| e.to_string()),
            Change::RotateOperator => other
                .store_mut()
                .rotate_principal(
                    &PrincipalRef::Operator(OP.parse().expect("operator id")),
                    [8; 32],
                    WallMs(NOW),
                )
                .map(drop)
                .map_err(|e| format!("{e:?}")),
        }
    }

    fn joined(done: &Done) -> Result<(), String> {
        let handle = done
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .expect("the change ran");
        handle.join().expect("the change thread")
    }

    /// No revoked principal owns an open session, an attachment or an active lease
    /// once the serving kernel's next tick has lapsed the leases it issued before
    /// the revocation (SPEC §15.4; the revocation's own write ends sessions and
    /// attachments).
    fn nothing_left(h: &mut H, who: &str) {
        h.tick().expect("tick");
        let store = h.service.store();
        let id = driver(who);
        assert_eq!(store.open_sessions_of(&id).unwrap(), Vec::new());
        assert_eq!(store.attachment(&swarm(), &id).unwrap(), None);
        let p = store.principal(&PrincipalRef::Driver(id)).unwrap().unwrap();
        assert!(p.revoked);
        let d = store.delivery(&d2()).unwrap().unwrap();
        let active = d.status.state == DeliveryState::Dispatching
            && d.lease_holder.is_some_and(|l| l.driver == id);
        assert!(!active, "{d:?}");
    }

    fn attach(h: &mut H, who: &str, op: &str) -> Response {
        call(
            h,
            who,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": op}),
        )
    }

    fn lease(h: &mut H, who: &str) -> Response {
        call(h, who, "driver.lease", &json!({"max": 8}))
    }

    /// `driver_b` attached and holding D2's lease.
    fn leased(h: &mut H) {
        let a = attach(h, "driver_b", "op-a");
        assert!(a.ok().is_some(), "{a:?}");
        let l = lease(h, "driver_b");
        assert_eq!(
            l.ok().unwrap()["leases"][0]["delivery_id"],
            json!(D2),
            "{l:?}"
        );
    }

    fn state(h: &H) -> DeliveryState {
        h.service
            .store()
            .delivery(&d2())
            .unwrap()
            .unwrap()
            .status
            .state
    }

    /// A lease whose service checks passed waits for a revocation's lock; when the
    /// revocation commits, the lease's own write refuses it: D2 stays queued and
    /// leased to nobody. Without the revocation it is leased (control).
    #[test]
    fn a_lease_blocked_by_a_revocation_is_refused() {
        let mut control = harness();
        leased(&mut control);

        let mut h = harness();
        let a = attach(&mut h, "driver_b", "op-a");
        assert!(a.ok().is_some(), "{a:?}");
        let done = change_while_blocked(&h, &[points::APPLY], Change::Revoke(DRV_B));
        let l = lease(&mut h, "driver_b");
        assert_eq!(joined(&done), Ok(()));
        assert_eq!(l.code(), Some("unauthenticated"), "{l:?}");
        let d = h.service.store().delivery(&d2()).unwrap().unwrap();
        assert_eq!(d.status.state, DeliveryState::Queued);
        assert_eq!(d.lease_epoch, 0);
        nothing_left(&mut h, DRV_B);
    }

    /// A report on a held lease waits for the revocation; its write is refused, so
    /// the `handed_off` does not land on what the revocation left. Without the
    /// revocation it lands (control).
    #[test]
    fn a_report_blocked_by_a_revocation_is_refused() {
        let report = json!({"delivery_id": D2, "lease_epoch": 1,
            "outcome": {"kind": "handed_off"}});
        let mut control = harness();
        leased(&mut control);
        let r = call(&mut control, "driver_b", "driver.report", &report);
        assert!(r.ok().is_some(), "{r:?}");
        assert_eq!(state(&control), DeliveryState::HandedOff);

        let mut h = harness();
        leased(&mut h);
        let done = change_while_blocked(&h, &[points::APPLY], Change::Revoke(DRV_B));
        let r = call(&mut h, "driver_b", "driver.report", &report);
        assert_eq!(joined(&done), Ok(()));
        assert_eq!(r.code(), Some("unauthenticated"), "{r:?}");
        assert_ne!(state(&h), DeliveryState::HandedOff);
        nothing_left(&mut h, DRV_B);
    }

    /// A reconcile with evidence waits for the revocation; its write is refused.
    #[test]
    fn a_reconcile_blocked_by_a_revocation_is_refused() {
        let reconcile = json!({"sessions": [], "deliveries": [{"delivery_id": D2,
            "lease_epoch": 1, "evidence": "handed_off"}]});
        let mut control = harness();
        leased(&mut control);
        let r = call(&mut control, "driver_b", "driver.reconcile", &reconcile);
        assert!(r.ok().is_some(), "{r:?}");
        assert_eq!(state(&control), DeliveryState::HandedOff);

        let mut h = harness();
        leased(&mut h);
        let done = change_while_blocked(
            &h,
            &[points::APPLY, points::LIFECYCLE, points::AVAILABILITY],
            Change::Revoke(DRV_B),
        );
        let r = call(&mut h, "driver_b", "driver.reconcile", &reconcile);
        assert_eq!(joined(&done), Ok(()));
        assert_eq!(r.code(), Some("unauthenticated"), "{r:?}");
        assert_ne!(state(&h), DeliveryState::HandedOff);
        nothing_left(&mut h, DRV_B);
    }

    fn send(key: &str) -> Value {
        json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
            "to": "bob", "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": key})
    }

    fn messages(h: &H) -> usize {
        h.service
            .store()
            .deliveries_in(&swarm(), &[DeliveryState::Queued])
            .unwrap()
            .len()
    }

    /// A send for lead's session waits for the revocation of lead's driver; the
    /// admission is refused and no message is stored.
    #[test]
    fn a_send_blocked_by_a_revocation_is_refused() {
        let mut control = harness();
        let a = attach(&mut control, "driver_a", "op-a");
        assert!(a.ok().is_some(), "{a:?}");
        let s = call(&mut control, "driver_a", "message.send", &send("k1"));
        assert!(s.ok().is_some(), "{s:?}");
        assert_eq!(messages(&control), 2);

        let mut h = harness();
        let a = attach(&mut h, "driver_a", "op-a");
        assert!(a.ok().is_some(), "{a:?}");
        let done = change_while_blocked(&h, &[points::ADMIT], Change::Revoke(DRV_A));
        let s = call(&mut h, "driver_a", "message.send", &send("k1"));
        assert_eq!(joined(&done), Ok(()));
        assert_eq!(s.code(), Some("unauthenticated"), "{s:?}");
        assert_eq!(messages(&h), 1);
        let store = h.service.store();
        assert_eq!(store.open_sessions_of(&driver(DRV_A)).unwrap(), Vec::new());
        assert_eq!(store.attachment(&swarm(), &driver(DRV_A)).unwrap(), None);
    }

    /// A caller that authenticated at its credential's epoch: a rotation that
    /// commits while its lease waits ends that credential, and the write is refused
    /// although the principal is not revoked.
    #[test]
    fn a_lease_blocked_by_a_rotation_is_refused() {
        let mut h = harness();
        let a = attach(&mut h, "driver_b", "op-a");
        assert!(a.ok().is_some(), "{a:?}");
        let epoch = h
            .service
            .store()
            .principal(&PrincipalRef::Driver(driver(DRV_B)))
            .unwrap()
            .unwrap()
            .epoch;
        let mut c = caller(&h, "driver_b");
        c.credential_epoch = Some(epoch);
        let done = change_while_blocked(&h, &[points::APPLY], Change::Rotate(DRV_B));
        let l = h.call_at(&c, Version::V0_3, "driver.lease", &json!({"max": 8}));
        assert_eq!(joined(&done), Ok(()));
        assert_eq!(l.code(), Some("unauthenticated"), "{l:?}");
        assert_eq!(state(&h), DeliveryState::Queued);
    }

    /// Lead #302: a rotation cuts off the old credential for every write, also
    /// `swarm.register` (SPEC §12.2). An operator that authenticated at its epoch
    /// is rotated while its register waits for the write lock: the register's own
    /// transaction refuses it with `unauthenticated` and no Swarm is registered.
    /// Without the rotation the same register succeeds (control).
    #[test]
    fn a_register_blocked_by_a_rotation_is_refused() {
        let register = json!({"locator": "loc-new", "team_id": "t",
            "operation_id": "op-reg"});
        let authenticated = |h: &H| {
            let epoch = h
                .service
                .store()
                .principal(&PrincipalRef::Operator(OP.parse().unwrap()))
                .unwrap()
                .unwrap()
                .epoch;
            let mut c = caller(h, "operator");
            c.credential_epoch = Some(epoch);
            c
        };
        let swarms = |h: &H| h.service.store().swarms().unwrap().len();

        let mut control = harness();
        let c = authenticated(&control);
        let r = control.call_at(&c, Version::V0_3, "swarm.register", &register);
        assert!(r.ok().is_some(), "{r:?}");
        assert_eq!(swarms(&control), 2);

        let mut h = harness();
        let c = authenticated(&h);
        let done = change_while_blocked(&h, &[points::REGISTER_SWARM], Change::RotateOperator);
        let r = h.call_at(&c, Version::V0_3, "swarm.register", &register);
        assert_eq!(joined(&done), Ok(()));
        assert_eq!(r.code(), Some("unauthenticated"), "{r:?}");
        assert_eq!(swarms(&h), 1);
        let p = h
            .service
            .store()
            .principal(&PrincipalRef::Operator(OP.parse().unwrap()))
            .unwrap()
            .unwrap();
        assert!(!p.revoked, "a rotation, not a revocation");
    }

    /// Reverse order: an attach and a bind that commit before the revocation are
    /// ended by it; the revoked driver owns nothing afterwards.
    #[test]
    fn a_revocation_after_an_attach_and_a_bind_ends_them() {
        let mut h = harness();
        let a = attach(&mut h, "driver_b", "op-a");
        assert!(a.ok().is_some(), "{a:?}");
        let i = call(
            &mut h,
            "driver_b",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        );
        assert_eq!(i.ok().unwrap()["intents"][0]["intent_id"], json!(CREATE));
        let b = call(
            &mut h,
            "driver_b",
            "session.bind",
            &json!({"swarm_id": SWARM, "member_id": "carol",
                "binding": {"kind": "paseo", "handle": "h-carol"}, "operation_id": "op-bind",
                "intent_id": CREATE}),
        );
        assert!(b.ok().is_some(), "{b:?}");
        assert_eq!(
            h.service
                .store()
                .open_sessions_of(&driver(DRV_B))
                .unwrap()
                .len(),
            2
        );
        // `principal revoke` on another connection, after both committed.
        let r = run_change(&dir(&h), Change::Revoke(DRV_B), mpsc::channel().0);
        assert_eq!(r, Ok(()));
        nothing_left(&mut h, DRV_B);
    }

    /// Lead #275/#276 D1, Lead #299: an operator-originated write,
    /// `member.terminate` (Stop All), blocked behind an offline revocation of the
    /// operator on a second connection gets `unauthenticated`, closes the
    /// connection, and leaves no operation, policy change or audit row of its own.
    /// Control: the same call without the revocation commits.
    fn wire_call_closing(h: &mut H, c: &Caller, method: &str, params: &Value) -> (bool, bool) {
        use swarm_kernel_server::conn::{Connection, Step};
        use swarm_kernel_testkit::harness::NoTokens;
        let payload = json!({"id": 1, "method": method, "params": params}).to_string();
        let mut conn = Connection::authenticated_at(c.clone(), Version::V0_3);
        let Step::Execute { id, method, params } =
            conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
        else {
            panic!("{method} was not executed");
        };
        let digest = conn.request_digest(id);
        let reply = h.service.handle_request(c, method, params, digest);
        let unauthenticated = matches!(
            reply.result,
            Err(swarm_kernel_core::KernelError::Unauthenticated)
        );
        let closes = reply.closes();
        let _ = conn.complete(id, &reply).unwrap();
        assert_eq!(
            conn.is_closed(),
            closes,
            "connection phase matches Reply::closes"
        );
        (unauthenticated, conn.is_closed())
    }

    #[test]
    fn an_operator_write_blocked_by_its_revocation_is_refused() {
        let stop = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"});
        let mut control = harness();
        let ok = call(&mut control, "operator", "member.terminate", &stop);
        assert!(ok.ok().is_some(), "{ok:?}");

        let mut h = harness();
        let before_policy = h.service.store().policy(&swarm()).unwrap();
        let done: Done = Arc::new(Mutex::new(None));
        let (dir, done2) = (dir(&h), done.clone());
        h.faults.hook(points::LIFECYCLE, move || {
            let (locked, held) = mpsc::channel::<()>();
            let done3 = done2.clone();
            let dir = dir.clone();
            let handle = std::thread::spawn(move || -> Result<(), String> {
                let faults = Arc::new(Failpoints::new());
                faults.hook(points::REVOKE_AFTER_ATTACHMENTS, move || {
                    let _ = locked.send(());
                    std::thread::sleep(Duration::from_millis(200));
                });
                let injector: Arc<dyn FaultInjector> = faults;
                let store = SqliteStore::open(&dir, injector.clone()).map_err(|e| e.to_string())?;
                let mut other = Service::new(
                    store,
                    Arc::new(ManualClock::new(WallMs(NOW))),
                    Arc::new(SeededRandom::new(9)),
                    injector,
                    Config::new(NodeId::from_u128(0)),
                )
                .map_err(|e| e.to_string())?;
                other
                    .revoke_principal(&PrincipalRef::Operator(OP.parse().expect("operator id")))
                    .map(drop)
                    .map_err(|e| e.to_string())
            });
            // The revocation holds BEGIN IMMEDIATE from here.
            held.recv_timeout(Duration::from_secs(10))
                .expect("the other connection holds the lock");
            *done3.lock().unwrap() = Some(handle);
        });
        let c = caller(&h, "operator").at(Version::V0_3);
        let (unauthenticated, closed) = wire_call_closing(&mut h, &c, "member.terminate", &stop);
        assert_eq!(joined(&done), Ok(()));
        assert!(unauthenticated, "expected unauthenticated");
        assert!(closed, "unauthenticated must close the connection");
        let store = h.service.store();
        let key = swarm_kernel_core::traits::OperationKey {
            principal: PrincipalRef::Operator(OP.parse().expect("operator id")),
            method: "member.terminate",
            operation_id: "op-stop".parse().expect("operation id"),
        };
        assert!(store.operation(&key).unwrap().is_none(), "operation landed");
        let audits = store.audit_details().unwrap();
        assert!(
            !audits.iter().any(|(kind, _)| kind == "member.terminate"),
            "audit landed: {audits:?}"
        );
        assert_eq!(
            store.policy(&swarm()).unwrap(),
            before_policy,
            "the refused Stop All changed the policy"
        );
        let p = store
            .principal(&PrincipalRef::Operator(OP.parse().expect("operator id")))
            .unwrap()
            .unwrap();
        assert!(p.revoked);
    }

    /// Lead #275/#276 D1, Lead #299: a Driver-originated write, `session.end`,
    /// blocked behind an offline revocation of the Driver on a second connection
    /// gets `unauthenticated`, closes the connection, and records no operation and
    /// no `session.ended` audit with the request's reason (`exited`). The
    /// revocation itself ends the session with reason `revoked`. Control: the
    /// same call without the revocation ends the session with reason `exited`.
    #[test]
    fn a_driver_session_end_blocked_by_its_revocation_is_refused() {
        let end = json!({"swarm_id": SWARM,
            "session": {"session_id": ALICE, "epoch": 1},
            "reason": "exited", "operation_id": "op-end"});
        let mut control = harness();
        let attached = attach(&mut control, "driver_a", "op-a");
        assert!(attached.ok().is_some(), "{attached:?}");
        let ok = call(&mut control, "driver_a", "session.end", &end);
        assert!(ok.ok().is_some(), "{ok:?}");

        let mut h = harness();
        let attached = attach(&mut h, "driver_a", "op-a");
        assert!(attached.ok().is_some(), "{attached:?}");
        let done = change_while_blocked(&h, &[points::LIFECYCLE], Change::Revoke(DRV_A));
        let c = caller(&h, "driver_a").at(Version::V0_3);
        let (unauthenticated, closed) = wire_call_closing(&mut h, &c, "session.end", &end);
        assert_eq!(joined(&done), Ok(()));
        assert!(unauthenticated, "expected unauthenticated");
        assert!(closed, "unauthenticated must close the connection");
        let store = h.service.store();
        let key = swarm_kernel_core::traits::OperationKey {
            principal: PrincipalRef::Driver(driver(DRV_A)),
            method: "session.end",
            operation_id: "op-end".parse().expect("operation id"),
        };
        assert!(store.operation(&key).unwrap().is_none(), "operation landed");
        let audits = store.audit_details().unwrap();
        assert!(
            !audits
                .iter()
                .any(|(kind, detail)| kind == "session.ended" && detail.contains("reason exited")),
            "the refused session.end audit landed: {audits:?}"
        );
        assert!(
            audits
                .iter()
                .any(|(kind, detail)| kind == "session.ended" && detail.contains("reason revoked")),
            "the revocation did not end the session: {audits:?}"
        );
        nothing_left(&mut h, DRV_A);
    }

    // ------------------------------------------------------------ Lead #307

    /// Executes `params` as `c` the way the transport does, with the request digest
    /// of the params as received (a grant is bound to it), and returns the reply.
    fn wire(h: &mut H, c: &Caller, method: &str, params: &Value) -> Reply {
        use swarm_kernel_server::conn::{Connection, Step};
        use swarm_kernel_testkit::harness::NoTokens;
        let c = c.clone().at(Version::V0_3);
        let payload = json!({"id": 1, "method": method, "params": params}).to_string();
        let mut conn = Connection::authenticated_at(c.clone(), Version::V0_3);
        let Step::Execute { id, method, params } =
            conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
        else {
            panic!("{method} was not executed");
        };
        let digest = conn.request_digest(id);
        h.service.handle_request(&c, method, params, digest)
    }

    fn unauthenticated(reply: &Reply) -> bool {
        matches!(reply.result, Err(KernelError::Unauthenticated)) && reply.closes()
    }

    fn audits(h: &H, kind: &str) -> Vec<String> {
        h.service
            .store()
            .audit_details()
            .unwrap()
            .into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, d)| d)
            .collect()
    }

    const REQUEUE: &str = "op-requeue";

    fn requeue() -> Value {
        json!({"swarm_id": SWARM, "delivery_id": D2, "operation_id": REQUEUE,
            "action": "requeue", "accept_duplicate": true})
    }

    /// D2 is `uncertain`, and the operator holds a single-use grant for the
    /// `delivery.resolve` that requeues it (SPEC §12.4: always gated on a `kernel`
    /// Swarm).
    fn granted() -> H {
        let mut f = fixture();
        f["deliveries"][0]["state"] = json!("uncertain");
        f["deliveries"][0]["lease_epoch"] = json!(1);
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "delivery.resolve", "swarm_id": SWARM, "operation_id": REQUEUE,
            "request": {"method": "delivery.resolve", "params": requeue()}}]);
        authority_harness::<SqliteStore>(&f).expect("harness")
    }

    fn resolve_landed(h: &H) -> bool {
        let key = swarm_kernel_core::traits::OperationKey {
            principal: PrincipalRef::Operator(OP.parse().expect("operator id")),
            method: "delivery.resolve",
            operation_id: REQUEUE.parse().expect("operation id"),
        };
        h.service.store().operation(&key).unwrap().is_some()
    }

    /// Lead #307: an operator-gated operation whose operator is revoked while the
    /// request runs. The grant is consumed in its own transaction before the
    /// operation (SPEC §12.4), so the order decides what is left:
    ///
    /// - revoked while the consumption waits: the consumption is refused, so the
    ///   grant is never consumed (no `operator.grant.consumed`); the revocation
    ///   deletes it with the operator's other grants;
    /// - revoked after the consumption committed, while the resolve's write waits:
    ///   the grant stays consumed and the operation is refused.
    ///
    /// Either way the request gets `unauthenticated`, the connection closes, no
    /// operation is stored and D2 stays `uncertain`. Control: the grant authorizes
    /// the requeue.
    #[test]
    fn a_granted_operation_blocked_by_its_operators_revocation_is_refused() {
        let mut control = granted();
        let c = caller(&control, "operator");
        let r = wire(&mut control, &c, "delivery.resolve", &requeue());
        assert!(r.result.is_ok(), "{r:?}");
        assert_eq!(state(&control), DeliveryState::Queued);
        assert_eq!(audits(&control, "operator.grant.consumed").len(), 1);

        for (at, consumed) in [(points::GRANT_CONSUME, false), (points::APPLY, true)] {
            let mut h = granted();
            let c = caller(&h, "operator");
            let done = change_while_blocked(&h, &[at], Change::RevokeOperator);
            let r = wire(&mut h, &c, "delivery.resolve", &requeue());
            assert_eq!(joined(&done), Ok(()), "{at}");
            assert!(unauthenticated(&r), "{at}: {r:?}");
            assert!(!resolve_landed(&h), "{at}: the operation landed");
            assert_eq!(state(&h), DeliveryState::Uncertain, "{at}");
            assert_eq!(
                audits(&h, "operator.grant.consumed").len(),
                usize::from(consumed),
                "{at}"
            );
            let op = OP.parse().expect("operator id");
            let p = h
                .service
                .store()
                .principal(&PrincipalRef::Operator(op))
                .unwrap()
                .unwrap();
            assert!(p.revoked, "{at}");
            // Nothing is left to authorize a retry.
            let digest = swarm_kernel_proto::canonical::request_digest_bytes(
                "delivery.resolve",
                requeue().as_object().unwrap(),
            )
            .unwrap();
            assert_eq!(
                h.service.store().operation_grants(&op, &digest).unwrap(),
                Vec::new(),
                "{at}"
            );
        }
    }

    /// `driver_b` attached, holding D2's lease and carol's `create` intent; returns
    /// the intent's lease epoch.
    fn leased_with_intent(h: &mut H) -> u64 {
        leased(h);
        let i = call(h, "driver_b", "driver.intents", &json!({"swarm_id": SWARM}));
        let first = &i.ok().unwrap()["intents"][0];
        assert_eq!(first["intent_id"], json!(CREATE), "{i:?}");
        first["lease_epoch"].as_u64().expect("intent lease_epoch")
    }

    fn create_state(h: &H) -> IntentState {
        h.service
            .store()
            .intent(&CREATE.parse().expect("intent id"))
            .unwrap()
            .unwrap()
            .state
    }

    fn d2_state_events(events: &[Event]) -> usize {
        events
            .iter()
            .filter(|e| {
                matches!(e, Event::MessageState { params, .. }
                    if serde_json::to_value(params).unwrap()["delivery_id"] == json!(D2))
            })
            .count()
    }

    /// Lead #307: a `driver.reconcile` with deliveries and intents commits the
    /// deliveries first, then the intents in a lifecycle write. A revocation that
    /// commits between the two: the delivery write stands, and its `message.state`
    /// event goes out with the reply; the intent write is refused, the request gets
    /// `unauthenticated` and the connection closes. Control: both land.
    #[test]
    fn a_reconcile_revoked_between_its_writes_keeps_the_first_and_its_events() {
        let reconcile = |intent_epoch: u64| {
            json!({"sessions": [],
                "deliveries": [{"delivery_id": D2, "lease_epoch": 1, "evidence": "handed_off"}],
                "intents": [{"intent_id": CREATE, "lease_epoch": intent_epoch,
                    "evidence": "refused"}]})
        };
        let mut control = harness();
        let epoch = leased_with_intent(&mut control);
        let c = caller(&control, "driver_b");
        let r = wire(&mut control, &c, "driver.reconcile", &reconcile(epoch));
        assert!(r.result.is_ok(), "{r:?}");
        assert_eq!(state(&control), DeliveryState::HandedOff);
        assert_eq!(create_state(&control), IntentState::Failed);
        assert_eq!(d2_state_events(&r.events), 1, "{r:?}");

        let mut h = harness();
        let epoch = leased_with_intent(&mut h);
        let c = caller(&h, "driver_b");
        let done = change_while_blocked(&h, &[points::LIFECYCLE], Change::Revoke(DRV_B));
        let r = wire(&mut h, &c, "driver.reconcile", &reconcile(epoch));
        assert_eq!(joined(&done), Ok(()));
        assert!(unauthenticated(&r), "{r:?}");
        assert_eq!(
            state(&h),
            DeliveryState::HandedOff,
            "the first write stands"
        );
        assert_eq!(d2_state_events(&r.events), 1, "its event goes out: {r:?}");
        assert_ne!(
            create_state(&h),
            IntentState::Failed,
            "the second write landed"
        );
        nothing_left(&mut h, DRV_B);
    }

    /// Lead #307: `driver.detach` with `end_sessions` writes the detach (sessions
    /// ended, operation stored) and then lapses the attachment's leases.
    ///
    /// - revoked while the detach's own write waits: nothing of the detach lands
    ///   (no operation, no `reason detached`); the revocation ends the sessions;
    /// - revoked after the detach committed, while the lease lapse waits: the
    ///   detach stands, the lapse is refused and left to the timer, which lapses D2
    ///   at the next tick; the request still gets `unauthenticated`.
    ///
    /// Control: the detach ends the sessions and lapses D2 at once.
    #[test]
    fn a_detach_ending_sessions_blocked_by_a_revocation() {
        let detach = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "op-det"});
        let landed = |h: &H| {
            let key = swarm_kernel_core::traits::OperationKey {
                principal: PrincipalRef::Driver(driver(DRV_B)),
                method: "driver.detach",
                operation_id: "op-det".parse().expect("operation id"),
            };
            h.service.store().operation(&key).unwrap().is_some()
        };
        let detached = |h: &H| {
            audits(h, "session.ended")
                .iter()
                .any(|d| d.contains(BOB) && d.contains("reason detached"))
        };

        let mut control = harness();
        leased(&mut control);
        let c = caller(&control, "driver_b");
        let r = wire(&mut control, &c, "driver.detach", &detach);
        assert!(r.result.is_ok(), "{r:?}");
        assert!(landed(&control) && detached(&control));
        assert_ne!(state(&control), DeliveryState::Dispatching);

        for (at, stands) in [(points::LIFECYCLE, false), (points::APPLY, true)] {
            let mut h = harness();
            leased(&mut h);
            let c = caller(&h, "driver_b");
            let done = change_while_blocked(&h, &[at], Change::Revoke(DRV_B));
            let r = wire(&mut h, &c, "driver.detach", &detach);
            assert_eq!(joined(&done), Ok(()), "{at}");
            assert!(unauthenticated(&r), "{at}: {r:?}");
            assert_eq!(landed(&h), stands, "{at}");
            assert_eq!(detached(&h), stands, "{at}");
            nothing_left(&mut h, DRV_B);
        }
    }

    /// Lead #307: the fence is cleared when a request unwinds. A report panics
    /// inside its write; `driver_b` is then revoked on another connection. The
    /// serving kernel's next tick, which writes for nobody, still lapses D2's lease;
    /// under a stale fence for `driver_b` it would be refused.
    #[test]
    fn a_request_that_unwinds_leaves_no_fence_behind() {
        let mut h = harness();
        leased(&mut h);
        let once = Arc::new(AtomicBool::new(false));
        h.faults.hook(points::APPLY, move || {
            if !once.swap(true, Ordering::SeqCst) {
                panic!("forced unwind inside the report's write");
            }
        });
        let report = json!({"delivery_id": D2, "lease_epoch": 1,
            "outcome": {"kind": "handed_off"}});
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            call(&mut h, "driver_b", "driver.report", &report)
        }));
        assert!(unwound.is_err(), "the report did not unwind");
        assert_eq!(state(&h), DeliveryState::Dispatching);
        let r = run_change(&dir(&h), Change::Revoke(DRV_B), mpsc::channel().0);
        assert_eq!(r, Ok(()));
        nothing_left(&mut h, DRV_B);
    }

    /// Lead #318: the correction of waits that a request makes runs under the
    /// request's fence. The wall clock went back an hour while the kernel was
    /// stopped, so alice's stored wait end is too far away. `driver_a` is revoked
    /// on another connection while the correction made for its `swarm.status`
    /// waits: the correction is refused with the request (`unauthenticated`) and
    /// writes nothing; the next tick, which writes for nobody, makes it. Control:
    /// without the revocation the request's correction lands.
    #[test]
    fn the_wait_correction_of_a_revoked_caller_writes_nothing() {
        const MINUTE: u64 = 60_000;
        let back = NOW - 60 * MINUTE;
        let corrected = back + 10 * MINUTE;
        let stretched = NOW + 10 * MINUTE;
        let fresh = || {
            let mut f = fixture();
            f["availability"] = json!({"alice": {"state": "unavailable",
                "retry_after_ms": 10 * MINUTE, "reported_at_ms": NOW,
                "wait_end_ms": stretched}});
            let h = authority_harness::<SqliteStore>(&f).expect("harness");
            // Stopped, the clock goes back, started again: the first request or
            // timer pass checks the stored waits.
            h.clock.set_wall(WallMs(back));
            h.restart().expect("restart")
        };
        let wait_end = |h: &H| {
            h.service
                .store()
                .availability(&swarm(), &"alice".parse().expect("member"))
                .unwrap()
                .expect("alice's record")
                .wait_end
        };
        let status = json!({"swarm_id": SWARM});

        let mut control = fresh();
        assert_eq!(wait_end(&control), Some(WallMs(stretched)));
        let r = call(&mut control, "driver_a", "swarm.status", &status);
        assert!(r.ok().is_some(), "{r:?}");
        assert_eq!(wait_end(&control), Some(WallMs(corrected)));

        let mut h = fresh();
        let done = change_while_blocked(&h, &[points::AVAILABILITY], Change::Revoke(DRV_A));
        let r = call(&mut h, "driver_a", "swarm.status", &status);
        assert_eq!(joined(&done), Ok(()));
        assert_eq!(r.code(), Some("unauthenticated"), "{r:?}");
        assert_eq!(
            wait_end(&h),
            Some(WallMs(stretched)),
            "the correction landed"
        );
        h.tick().expect("tick");
        assert_eq!(
            wait_end(&h),
            Some(WallMs(corrected)),
            "the tick corrects it"
        );
    }
}
