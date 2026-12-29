//! H1-LIMITS part 3a, verifier (SPEC §8 "Whose turn it is" and "A closed connection"), over a
//! real Unix socket and without Paseo: a driver that reports and closes at once keeps what it
//! reported, and the many requests of one agent keep nobody else waiting.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_core::credential::CredentialStore;
    use swarm_kernel_core::credential::{Credential, CredentialState, NewCredential};
    use swarm_kernel_core::ids::{CredentialId, Epoch, KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{AuditEvent, NoFaults, PrincipalRef, PrincipalStore, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::SWARM;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;
    use swarm_kernel_transport::{Limits, NoLog};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const DRV_C: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// One token per principal: the operator, the drivers, alice's credential.
    const TOKENS: [(&str, u8); 5] = [
        ("operator", 1),
        ("driver_a", 2),
        ("driver_b", 3),
        ("driver_c", 4),
        ("alice", 5),
    ];

    fn token(who: &str) -> [u8; 32] {
        [TOKENS.iter().find(|(n, _)| *n == who).unwrap().1; 32]
    }

    /// `driver_a` owns alice's session, `driver_b` bob's; `driver_c` owns none and
    /// issued alice's credential.
    fn fixture() -> Value {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "alice", "role_id": "plain"},
                    {"member_id": "bob", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B),
                "driver_c": driver(DRV_C)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "grants": []
        })
    }

    struct Kernel {
        path: std::path::PathBuf,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Kernel {
        fn drop(&mut self) {
            if let Some(s) = self.stop.take() {
                let _ = s.send(());
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            let _ = std::fs::remove_dir_all(self.path.parent().unwrap());
        }
    }

    fn start(tag: &str) -> Kernel {
        let h = authority_harness::<MemoryStore>(&fixture()).unwrap();
        let mut store = h.service.into_store();
        for (who, id) in [
            ("operator", PrincipalRef::Operator(OP.parse().unwrap())),
            ("driver_a", PrincipalRef::Driver(DRV_A.parse().unwrap())),
            ("driver_b", PrincipalRef::Driver(DRV_B.parse().unwrap())),
            ("driver_c", PrincipalRef::Driver(DRV_C.parse().unwrap())),
        ] {
            let hash = token_hash(&token(who));
            store.seed_scope(id, SWARM.parse().unwrap());
            store
                .rotate_principal(&id, hash, WallMs(NOW))
                .unwrap()
                .unwrap();
        }
        let new = NewCredential {
            credential: Credential {
                credential_id: CredentialId::from_u128(7),
                swarm: SWARM.parse().unwrap(),
                member: "alice".parse().unwrap(),
                session: ALICE.parse().unwrap(),
                epoch: Epoch::new(1).unwrap(),
                ceiling: None,
                issued_by: PrincipalRef::Driver(DRV_C.parse().unwrap()),
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW + 86_400_000),
                state: CredentialState::Live,
            },
            token_hash: token_hash(&token("alice")),
            audit: AuditEvent {
                kind: "credential.issued",
                detail: String::new(),
            },
            operation: None,
        };
        store.issue_credential(new, WallMs(NOW)).unwrap();
        let dir = std::env::temp_dir().join(format!("skv-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.sock");
        let service = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(NOW))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(NoFaults),
            Config::new(NodeId::from_u128(1)),
        )
        .unwrap();
        let hello = KernelHello {
            versions: swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
            instance: KernelInstanceId::from_u128(2),
            node: NodeId::from_u128(1),
            max_frame: 1_048_576,
            secret: [3; 32],
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready) = std::sync::mpsc::channel();
        let sock = path.clone();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&sock).unwrap();
                let uid = std::fs::metadata(&sock).unwrap().uid();
                ready_tx.send(()).unwrap();
                let shutdown = async {
                    let _ = stopped.await;
                };
                let limits = Limits::default();
                let log = Arc::new(NoLog);
                swarm_kernel_transport::serve(listener, service, hello, limits, uid, shutdown, log)
                    .await
                    .unwrap();
            });
        });
        ready.recv().unwrap();
        Kernel {
            path,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    struct Client {
        socket: UnixStream,
        next: u64,
        /// The events read so far.
        events: Vec<Value>,
    }

    impl Client {
        fn open(k: &Kernel, who: &str) -> Self {
            let socket = UnixStream::connect(&k.path).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut c = Self {
                socket,
                next: 0,
                events: Vec::new(),
            };
            let (role, capabilities) = match who {
                "operator" => ("operator", json!([])),
                "alice" => ("session", json!([])),
                _ => ("driver", json!(["ack", "lifecycle"])),
            };
            let hello = c.call(
                "hello",
                &json!({"versions": ["0.4"], "role": role, "capabilities": capabilities,
                    "client_nonce": b64::encode(&[1; 32])}),
            );
            assert!(hello.get("result").is_some(), "{hello}");
            let auth = c.call("auth", &json!({"token": b64::encode(&token(who))}));
            assert!(auth.get("result").is_some(), "{who}: {auth}");
            c
        }

        fn read(&mut self) -> Value {
            let mut len = [0u8; 4];
            self.socket.read_exact(&mut len).unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
            self.socket.read_exact(&mut buf).unwrap();
            serde_json::from_slice(&buf).unwrap()
        }

        /// Sends one request and reads to its reply, keeping the events before it.
        fn call(&mut self, method: &str, params: &Value) -> Value {
            let id = self.next;
            self.next = self.next.saturating_add(1);
            let payload = json!({"id": id, "method": method, "params": params}).to_string();
            let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
            f.extend_from_slice(payload.as_bytes());
            self.socket.write_all(&f).unwrap();
            loop {
                let v = self.read();
                if v.get("id") == Some(&json!(id)) {
                    return v;
                }
                self.events.push(v);
            }
        }

        /// Sends one request and reads nothing.
        fn write(&mut self, method: &str, params: &Value) {
            let id = self.next;
            self.next = self.next.saturating_add(1);
            let payload = json!({"id": id, "method": method, "params": params}).to_string();
            let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
            f.extend_from_slice(payload.as_bytes());
            self.socket.write_all(&f).unwrap();
        }

        fn ok(&mut self, method: &str, params: &Value) -> Value {
            let r = self.call(method, params);
            assert!(r.get("result").is_some(), "{method}: {r}");
            r["result"].clone()
        }
    }

    fn send(key: &str) -> Value {
        json!({"to": "bob", "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key})
    }

    fn attach(c: &mut Client, n: u64) {
        c.ok(
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": n,
                "binding_kinds": ["paseo"], "operation_id": format!("a{n}")}),
        );
    }

    /// The delivery of one message to bob, leased on `driver`: what a report needs, and the ID of
    /// the message.
    fn leased(alice: &mut Client, driver: &mut Client, key: &str) -> (Value, Value) {
        let sent = alice.ok("message.send", &send(key));
        let leases = driver.ok("driver.lease", &json!({"max": 8}));
        let l = &leases["leases"][0];
        assert!(l.is_object(), "{leases}");
        let report = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
            "outcome": {"kind": "handed_off"}});
        (report, sent["message_id"].clone())
    }

    fn state(op: &mut Client, message: &Value) -> String {
        let got = op.ok("message.get", &json!({"message_id": message}));
        got.to_string()
    }

    /// Fills three connections of alice with requests until `stop`, and gives how many were
    /// answered.
    fn flood(k: &Kernel, stop: &Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<u64>> {
        (0..3)
            .map(|_| {
                let mut c = Client::open(k, "alice");
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut answered = 0_u64;
                    for _ in 0..32 {
                        c.write("message.list", &json!({}));
                    }
                    while !stop.load(Ordering::Relaxed) {
                        let v = c.read();
                        if v.get("id").is_some() {
                            answered = answered.saturating_add(1);
                            c.write("message.list", &json!({}));
                        }
                    }
                    answered
                })
            })
            .collect()
    }

    /// The driver reports, closes without reading the answer, and attaches again on a new
    /// connection. Each report still finds its lease, also while one agent keeps the kernel busy.
    #[test]
    fn a_report_and_a_close_at_once_keep_the_report() {
        let k = start("report");
        let mut op = Client::open(&k, "operator");
        let mut alice = Client::open(&k, "alice");
        let stop = Arc::new(AtomicBool::new(false));
        let mut driver = Client::open(&k, "driver_b");
        attach(&mut driver, 1);
        let mut noise = Vec::new();
        for n in 2..=60_u64 {
            if n == 30 {
                noise = flood(&k, &stop);
            }
            let (report, message) = leased(&mut alice, &mut driver, &format!("k{n}"));
            driver.write("driver.report", &report);
            driver = Client::open(&k, "driver_b");
            attach(&mut driver, n);
            let got = state(&mut op, &message);
            assert!(got.contains("handed_off"), "{n}: {got}");
        }
        stop.store(true, Ordering::Relaxed);
        for t in noise {
            assert!(t.join().unwrap() > 0);
        }
    }

    /// Three connections of one agent always have 32 requests each waiting. Whoever asks for one
    /// thing at a time waits for a few of them, not for all 96.
    #[test]
    fn one_agent_that_never_pauses_keeps_nobody_waiting() {
        let k = start("flood");
        let mut op = Client::open(&k, "operator");
        let mut driver = Client::open(&k, "driver_b");
        let stop = Arc::new(AtomicBool::new(false));
        let answered = Arc::new(AtomicU64::new(0));
        let noise: Vec<_> = (0..3)
            .map(|_| {
                let mut c = Client::open(&k, "alice");
                let (stop, answered) = (stop.clone(), answered.clone());
                for _ in 0..32 {
                    c.write("message.list", &json!({}));
                }
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        if c.read().get("id").is_some() {
                            answered.fetch_add(1, Ordering::Relaxed);
                            c.write("message.list", &json!({}));
                        }
                    }
                })
            })
            .collect();
        while answered.load(Ordering::Relaxed) < 500 {
            std::thread::yield_now();
        }
        for (who, c) in [("operator", &mut op), ("driver", &mut driver)] {
            let mut beside: Vec<u64> = (0..200)
                .map(|_| {
                    let before = answered.load(Ordering::Relaxed);
                    c.ok("swarm.list", &json!({}));
                    answered.load(Ordering::Relaxed).saturating_sub(before)
                })
                .collect();
            beside.sort_unstable();
            println!(
                "MEASURED {who}: median {}, most {}",
                beside[100], beside[199]
            );
            assert!(beside[100] < 64, "{who}: {beside:?}");
        }
        stop.store(true, Ordering::Relaxed);
        for t in noise {
            t.join().unwrap();
        }
    }

    /// A measurement: the driver has a second connection that is ready. It reports on the first
    /// one, closes that and attaches on the other in the same moment.
    #[test]
    #[ignore = "a measurement"]
    fn a_second_connection_that_is_ready_takes_over() {
        let k = start("ready");
        let mut op = Client::open(&k, "operator");
        let mut alice = Client::open(&k, "alice");
        let stop = Arc::new(AtomicBool::new(false));
        let mut driver = Client::open(&k, "driver_b");
        attach(&mut driver, 1);
        for busy in [false, true] {
            let noise = if busy { flood(&k, &stop) } else { Vec::new() };
            let mut lost = 0_u32;
            for n in 2..=400_u64 {
                let n = n + if busy { 1_000 } else { 0 };
                let mut next = Client::open(&k, "driver_b");
                let (report, message) = leased(&mut alice, &mut driver, &format!("k{n}"));
                driver.write("driver.report", &report);
                drop(driver);
                attach(&mut next, n);
                driver = next;
                let got = state(&mut op, &message);
                lost += u32::from(!got.contains("handed_off"));
            }
            println!("MEASURED busy {busy}: {lost} of 399 reports came too late");
            stop.store(busy, Ordering::Relaxed);
            for t in noise {
                t.join().unwrap();
            }
        }
    }
}
