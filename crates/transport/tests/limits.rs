//! The id rules enforced by the transport, through a real Unix socket: the 65th
//! in-flight request gets `busy` (the connection stays open), a duplicate in-flight id
//! gets `protocol_error` and closes, `hello` after authentication closes, and a frame
//! the strict decoder rejects is closed without reaching the service. A gate at a
//! store write holds the service thread, so requests really stay in flight.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{FaultInjector, InjectedFault, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::auth::create_principal;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::store::{MemoryStore, points};
    use swarm_kernel_transport::{Limits, NoLog};

    /// Blocks the caller at `point` while closed.
    #[derive(Default)]
    struct Gate {
        closed: Mutex<bool>,
        cv: Condvar,
    }

    impl Gate {
        fn set(&self, closed: bool) {
            *self.closed.lock().unwrap() = closed;
            self.cv.notify_all();
        }
    }

    impl FaultInjector for Gate {
        fn check(&self, point: &'static str) -> Result<(), InjectedFault> {
            if point == points::REGISTER_SWARM {
                let mut closed = self.closed.lock().unwrap();
                while *closed {
                    closed = self.cv.wait(closed).unwrap();
                }
            }
            Ok(())
        }
    }

    struct Kernel {
        path: std::path::PathBuf,
        token: String,
        gate: Arc<Gate>,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Kernel {
        fn drop(&mut self) {
            self.gate.set(false);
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
        let gate = Arc::new(Gate::default());
        let mut store = MemoryStore::new(gate.clone());
        let rng = SeededRandom::new(5);
        let issued = create_principal(&mut store, &rng, None, false, WallMs(1)).unwrap();
        let dir = std::env::temp_dir().join(format!("skl-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.sock");
        let service = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(1_700_000_000_000))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(swarm_kernel_core::traits::NoFaults),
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
        let sock = path.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&sock).unwrap();
                ready_tx.send(()).unwrap();
                let uid = std::fs::metadata(&sock).map(|m| {
                    use std::os::unix::fs::MetadataExt;
                    m.uid()
                });
                let shutdown = async {
                    let _ = stopped.await;
                };
                let _ = swarm_kernel_transport::serve(
                    listener,
                    service,
                    hello,
                    Limits::default(),
                    uid.unwrap(),
                    shutdown,
                    Arc::new(NoLog),
                )
                .await;
            });
        });
        ready_rx.recv().unwrap();
        Kernel {
            path,
            token: issued.token,
            gate,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    struct Client(UnixStream);

    impl Client {
        fn connect(k: &Kernel) -> Self {
            let s = UnixStream::connect(&k.path).unwrap();
            // On Darwin, setsockopt can fail with EINVAL once the peer has closed the
            // socket (the kernel may close at once, e.g. at a connection cap). Reads
            // then return end-of-file immediately, so the timeout is not needed.
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let mut c = Self(s);
            c.send(
                json!({"id": 0, "method": "hello", "params": {"versions": ["0.1"],
                "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[1; 32])}}),
            );
            assert!(c.read().unwrap().get("result").is_some());
            c.send(json!({"id": 0, "method": "auth", "params": {"token": k.token}}));
            assert!(c.read().unwrap().get("result").is_some());
            c
        }

        fn send_raw(&mut self, payload: &[u8]) {
            let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
            f.extend_from_slice(payload);
            self.0.write_all(&f).unwrap();
        }

        fn send(&mut self, v: Value) {
            self.send_raw(v.to_string().as_bytes());
        }

        fn read(&mut self) -> Option<Value> {
            let mut len = [0u8; 4];
            self.0.read_exact(&mut len).ok()?;
            let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
            self.0.read_exact(&mut buf).ok()?;
            serde_json::from_slice(&buf).ok()
        }

        fn register(&mut self, id: u64) {
            self.send(json!({"id": id, "method": "swarm.register", "params": {
                "locator": format!("loc-{id}"), "team_id": "t", "operation_id": format!("op-{id}")}}));
        }
    }

    #[test]
    fn the_65th_in_flight_request_is_busy_and_the_connection_stays_open() {
        let k = start("busy");
        let mut c = Client::connect(&k);
        k.gate.set(true);
        for id in 1..=64 {
            c.register(id);
        }
        std::thread::sleep(Duration::from_millis(200));
        c.register(65);
        let busy = c.read().unwrap();
        assert_eq!(busy["id"], json!(65));
        assert_eq!(busy["error"]["code"], json!("busy"));
        assert_eq!(busy["error"]["data"]["retry_after_ms"], json!(1_000));
        k.gate.set(false);
        let mut ids: Vec<u64> = (0..64)
            .map(|_| c.read().unwrap()["id"].as_u64().unwrap())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (1..=64).collect::<Vec<_>>());
        // The busy id was not left in flight: it can be used again.
        c.register(65);
        assert!(c.read().unwrap().get("result").is_some());
    }

    #[test]
    fn a_duplicate_in_flight_id_closes_with_protocol_error() {
        let k = start("dup");
        let mut c = Client::connect(&k);
        k.gate.set(true);
        c.register(7);
        std::thread::sleep(Duration::from_millis(100));
        c.register(7);
        let e = c.read().unwrap();
        assert_eq!(
            (e["id"].clone(), e["error"]["code"].clone()),
            (json!(7), json!("protocol_error"))
        );
        k.gate.set(false);
        // Closed: nothing further is answered (the held request's response is dropped).
        while c.read().is_some() {}
    }

    #[test]
    fn hello_after_authentication_and_malformed_frames_close() {
        let k = start("hello");
        let mut c = Client::connect(&k);
        c.send(json!({"id": 3, "method": "hello", "params": {}}));
        assert_eq!(c.read().unwrap()["error"]["code"], json!("protocol_error"));
        assert!(c.read().is_none());
        // Duplicate keys: no valid envelope, closed without a response (SPEC §3).
        let mut c = Client::connect(&k);
        c.send_raw(br#"{"id":1,"id":2,"method":"policy.get","params":{}}"#);
        assert!(c.read().is_none());
        // A client-sent event: closed without a response.
        let mut c = Client::connect(&k);
        c.send(json!({"event": "delivery.available", "params": {}}));
        assert!(c.read().is_none());
    }
}
