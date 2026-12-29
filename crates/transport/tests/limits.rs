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
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{FaultInjector, InjectedFault, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::handshake::PrincipalKind;
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::auth::create_principal;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::SWARM;
    use swarm_kernel_testkit::store::{MemoryStore, points};
    use swarm_kernel_testkit::vectors::authority_harness;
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
        observer_token: String,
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
        start_with(tag, Limits::default())
    }

    fn start_with(tag: &str, limits: Limits) -> Kernel {
        let gate = Arc::new(Gate::default());
        start_on(tag, limits, MemoryStore::new(gate.clone()), gate, 1_048_576)
    }

    /// A kernel over `store` at `max_frame`; its operator is scoped to the fixture Swarm.
    fn start_on(
        tag: &str,
        limits: Limits,
        mut store: MemoryStore,
        gate: Arc<Gate>,
        max_frame: u32,
    ) -> Kernel {
        let rng = SeededRandom::new(5);
        let issued =
            create_principal(&mut store, &rng, None, PrincipalKind::Operator, WallMs(1)).unwrap();
        let swarm_kernel_core::traits::PrincipalRef::Operator(op) = issued.principal else {
            panic!("operator expected")
        };
        store.seed_scope(issued.principal, SWARM.parse().unwrap());
        let observer = create_principal(
            &mut store,
            &rng,
            Some(op),
            PrincipalKind::Observer,
            WallMs(1),
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("skl-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.sock");
        let mut config = Config::new(NodeId::from_u128(1));
        config.max_frame = usize::try_from(max_frame).unwrap();
        let service = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(1_700_000_000_000))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(swarm_kernel_core::traits::NoFaults),
            config,
        )
        .unwrap();
        let hello = KernelHello {
            versions: swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
            instance: KernelInstanceId::from_u128(2),
            node: NodeId::from_u128(1),
            max_frame,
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
                    limits,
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
            observer_token: observer.token,
            gate,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// The capabilities that a client of `role` asks for: the extension, where it exists.
    fn extension(role: &str, version: &str) -> &'static [&'static str] {
        match (role, version) {
            ("operator" | "observer", "0.4") => &["ext.paseo"],
            _ => &[],
        }
    }

    struct Client(UnixStream);

    impl Client {
        fn connect(k: &Kernel) -> Self {
            Self::connect_at(k, "0.4")
        }

        fn connect_at(k: &Kernel, version: &str) -> Self {
            let s = UnixStream::connect(&k.path).unwrap();
            // On Darwin, setsockopt can fail with EINVAL once the peer has closed the
            // socket (the kernel may close at once, e.g. at a connection cap). Reads
            // then return end-of-file immediately, so the timeout is not needed.
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let mut c = Self(s);
            c.send(
                json!({"id": 0, "method": "hello", "params": {"versions": [version],
                "role": "operator", "capabilities": extension("operator", version), "client_nonce": b64::encode(&[1; 32])}}),
            );
            assert!(c.read().unwrap().get("result").is_some());
            c.send(json!({"id": 0, "method": "auth", "params": {"token": k.token}}));
            assert!(c.read().unwrap().get("result").is_some());
            c
        }

        /// Connects as the observer (with the extension); `None` if the kernel refused `auth`.
        fn observer(k: &Kernel) -> Result<Self, Value> {
            let s = UnixStream::connect(&k.path).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let mut c = Self(s);
            c.send(
                json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
                "role": "observer", "capabilities": ["ext.paseo"], "client_nonce": b64::encode(&[1; 32])}}),
            );
            assert!(c.read().unwrap().get("result").is_some());
            c.send(json!({"id": 0, "method": "auth", "params": {"token": k.observer_token}}));
            let r = c.read().unwrap();
            if r.get("result").is_some() {
                Ok(c)
            } else {
                Err(r)
            }
        }

        fn send_raw(&mut self, payload: &[u8]) {
            let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
            f.extend_from_slice(payload);
            self.0.write_all(&f).unwrap();
        }

        fn send(&mut self, v: Value) {
            self.send_raw(v.to_string().as_bytes());
        }

        /// Sends `v`; the answer, or `None` if the kernel closed the connection.
        fn ask(&mut self, v: Value) -> Option<Value> {
            let payload = v.to_string();
            let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
            let sent = self.0.write_all(&[&len, payload.as_bytes()].concat());
            sent.ok().and_then(|()| self.read())
        }

        fn read(&mut self) -> Option<Value> {
            let mut len = [0u8; 4];
            self.0.read_exact(&mut len).ok()?;
            let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
            self.0.read_exact(&mut buf).ok()?;
            serde_json::from_slice(&buf).ok()
        }

        fn register(&mut self, id: u64) {
            self.send(json!({"id": id, "method": "paseo.swarm.register", "params": {
                "locator": format!("loc-{id}"), "team_id": "t", "operation_id": format!("op-{id}")}}));
        }
    }

    /// The time of a whole call on one connection, with nobody beside it.
    #[test]
    #[ignore = "a measurement"]
    fn the_time_of_a_call_over_the_socket() {
        const CALLS: u64 = 5_000;
        let k = start("time");
        let mut c = Client::connect_at(&k, "0.4");
        let mut times = Vec::new();
        for _ in 0..15 {
            let began = Instant::now();
            for id in 1..=CALLS {
                c.ask(json!({"id": id, "method": "swarm.list", "params": {}}));
            }
            times.push(began.elapsed().as_nanos() / u128::from(CALLS));
        }
        times.sort_unstable();
        println!("MEASURED {times:?} ns for each call");
    }

    #[test]
    fn the_65th_in_flight_request_is_busy_and_the_connection_stays_open() {
        let k = start("busy");
        let mut c = Client::connect_at(&k, "0.4");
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

    /// A kernel whose `lineage.get` answers with about 24 KB.
    fn start_long(tag: &str, limits: Limits, max_frame: u32) -> Kernel {
        let scope: Vec<String> = (0..77).map(|i| format!("{i:0>100}")).collect();
        let lineage: Vec<Value> = (0..3)
            .map(|i| {
                json!({"member_id": format!("k{i}"), "parent_member_id": "lead",
                    "pool": "codex", "depth": 1, "state": "admitted",
                    "grants": [{"capability": "files.read", "scope": scope}]})
            })
            .collect();
        let fixture = json!({
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "orchestrator"}],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "lineage": lineage
        });
        let harness = authority_harness::<MemoryStore>(&fixture).unwrap();
        let store = harness.service.into_store();
        start_on(tag, limits, store, Arc::new(Gate::default()), max_frame)
    }

    /// A result too large for one frame is answered `internal`, and the next request on
    /// the same connection works (SPEC §7.1, P3-24).
    #[test]
    fn a_response_above_max_frame_keeps_the_connection_open() {
        for (max_frame, served) in [(16_384, false), (1_048_576, true)] {
            let k = start_long(&format!("frame-{max_frame}"), Limits::default(), max_frame);
            let mut c = Client::connect_at(&k, "0.4");
            let params = json!({"swarm_id": SWARM});
            c.send(json!({"id": 1, "method": "lineage.get", "params": params}));
            let first = c.read().unwrap();
            assert_eq!(first["id"], json!(1));
            if served {
                assert_eq!(first["result"]["members"].as_array().unwrap().len(), 3);
            } else {
                assert_eq!(first["error"]["code"], json!("internal"));
            }
            c.send(json!({"id": 2, "method": "paseo.swarm.mode.get", "params": params}));
            let next = c.read().unwrap();
            assert_eq!(next["id"], json!(2));
            assert!(next.get("result").is_some(), "{next}");
        }
    }

    /// A connection of `k` that has sent nothing.
    fn raw(k: &Kernel) -> UnixStream {
        let s = UnixStream::connect(&k.path).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        s
    }

    /// Waits until the kernel closes `s` without a byte; how long that took.
    fn closed_after(mut s: UnixStream) -> Duration {
        let start = Instant::now();
        match s.read(&mut [0u8; 1]) {
            Ok(0) => start.elapsed(),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => start.elapsed(),
            other => panic!("not closed: {other:?}"),
        }
    }

    /// One connection slot, and short limits for clients that do not read.
    fn one_slot(write_stall: Duration, close_deadline: Duration) -> Limits {
        Limits {
            authenticated: 1,
            write_stall,
            close_deadline,
            ..Limits::default()
        }
    }

    fn lineage(id: u64) -> Vec<u8> {
        let p = json!({"id": id, "method": "lineage.get", "params": {"swarm_id": SWARM}});
        let p = p.to_string();
        [&u32::try_from(p.len()).unwrap().to_be_bytes(), p.as_bytes()].concat()
    }

    /// How long it takes until another client can log in at `k`, which has one slot.
    fn slot_free_after(k: &Kernel) -> Option<Duration> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            let mut c = Client(raw(k));
            c.send(
                json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
                "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[1; 32])}}),
            );
            assert!(c.read().unwrap().get("result").is_some());
            let auth = c.ask(json!({"id": 0, "method": "auth", "params": {"token": k.token}}));
            if auth.is_some_and(|a| a.get("result").is_some()) {
                return Some(start.elapsed());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    /// Reads until the kernel's end of `s` is closed; how much came.
    fn rest(s: &mut UnixStream) -> usize {
        let mut all = Vec::new();
        match s.read_to_end(&mut all) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("still open after {} bytes: {e}", all.len()),
        }
        all.len()
    }

    /// A client that sends without end and never reads: its answers soon exceed the
    /// outbound queue. The connection closes at once, although the client takes nothing
    /// (SPEC §8): no further request is read, the slot is free, and after the close
    /// deadline nothing waits for the client any more.
    #[test]
    fn a_client_that_sends_and_never_reads_is_closed() {
        let close = Duration::from_millis(500);
        let k = start_long("flood", one_slot(Duration::from_secs(60), close), 65_536);
        let mut c = Client::connect_at(&k, "0.4").0;
        c.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let start = Instant::now();
        let mut sent = 0;
        while start.elapsed() < Duration::from_secs(10) && c.write_all(&lineage(sent)).is_ok() {
            sent += 1;
        }
        let ended = start.elapsed();
        assert!(ended < Duration::from_secs(5), "{sent} requests, {ended:?}");
        let free = slot_free_after(&k).expect("the slot stays taken");
        assert!(free < Duration::from_secs(2), "{free:?}");
        std::thread::sleep(close);
        // The rest of the 128 KB that were queued is gone: only what the socket held.
        let start = Instant::now();
        let taken = rest(&mut c);
        assert!(start.elapsed() < Duration::from_secs(1), "{taken} bytes");
    }

    /// The same with answers that fit in the outbound queue: the connection closes once
    /// the client has taken nothing for the stall limit.
    #[test]
    fn a_client_that_takes_nothing_is_closed_after_the_stall_limit() {
        let stall = Duration::from_millis(1_000);
        let k = start_long("stall", one_slot(stall, stall), 1_048_576);
        let mut c = Client::connect_at(&k, "0.4").0;
        let start = Instant::now();
        for id in 0..40 {
            c.write_all(&lineage(id)).unwrap();
        }
        slot_free_after(&k).expect("the slot stays taken");
        let ended = start.elapsed();
        assert!((stall..stall * 5).contains(&ended), "{ended:?}");
        let taken = rest(&mut c);
        assert!((1..900_000).contains(&taken), "{taken} bytes");
    }

    /// A client that reads slowly keeps its connection for much longer than the stall
    /// limit and gets every answer.
    #[test]
    fn a_slow_client_that_reads_gets_every_answer() {
        let stall = Duration::from_millis(1_500);
        let k = start_long("slow", one_slot(stall, stall), 1_048_576);
        let mut c = Client::connect_at(&k, "0.4").0;
        for id in 0..40 {
            c.write_all(&lineage(id)).unwrap();
        }
        let start = Instant::now();
        let (mut all, mut buf, mut answers) = (Vec::new(), vec![0u8; 16_384], Vec::new());
        while answers.len() < 40 {
            std::thread::sleep(Duration::from_millis(80));
            let n = c.read(&mut buf).unwrap();
            assert!(n > 0, "closed after {} answers", answers.len());
            all.extend_from_slice(&buf[..n]);
            while let Some(len) = all.first_chunk::<4>().map(|l| u32::from_be_bytes(*l)) {
                let end = 4 + len as usize;
                if all.len() < end {
                    break;
                }
                let v: Value = serde_json::from_slice(&all[4..end]).unwrap();
                answers.push(v["id"].as_u64().unwrap());
                all.drain(..end);
            }
        }
        assert_eq!(answers, (0..40).collect::<Vec<_>>());
        let took = start.elapsed();
        assert!(took > stall * 2, "too fast to say anything: {took:?}");
        assert!(slot_taken(&k));
    }

    fn slot_taken(k: &Kernel) -> bool {
        let mut c = Client(raw(k));
        c.send(
            json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
            "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[1; 32])}}),
        );
        c.read().unwrap();
        let auth = c.ask(json!({"id": 0, "method": "auth", "params": {"token": k.token}}));
        auth.is_some_and(|a| a["error"]["code"] == json!("busy"))
    }

    /// Before the login one request at a time is served and the answers are short, so the
    /// handshake deadline is the limit for a client that does not read.
    #[test]
    fn a_client_that_never_reads_the_greeting_is_closed_at_the_deadline() {
        let deadline = Duration::from_millis(500);
        let limits = Limits {
            handshake_deadline: deadline,
            unauthenticated: 1,
            write_stall: Duration::from_secs(60),
            close_deadline: Duration::from_secs(60),
            ..Limits::default()
        };
        let hello = json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
            "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[1; 32])}});
        let auth = json!({"id": 0, "method": "auth", "params": {"token": b64::encode(&[7; 32])}});
        for (tag, sent) in [("greeting", vec![&hello]), ("refused", vec![&hello, &auth])] {
            // A kernel of its own: the last probe of the other one may still have the place.
            let k = start_with(tag, limits);
            let mut c = Client(raw(&k));
            let start = Instant::now();
            for v in sent {
                c.send(v.clone());
                std::thread::sleep(Duration::from_millis(50));
            }
            // The one place for a client without a login is free again.
            while raw_refused(&k) {
                assert!(start.elapsed() < Duration::from_secs(5), "still open");
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(rest(&mut c.0) > 0);
        }
    }

    /// Whether the kernel closes a new connection at once, because the places for clients
    /// without a login are taken.
    fn raw_refused(k: &Kernel) -> bool {
        let mut c = Client(raw(k));
        let hello = json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
            "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[1; 32])}});
        c.ask(hello).is_none()
    }

    /// Other clients do not notice one that never reads, and an orderly shutdown does not
    /// wait for it, whatever the two limits are.
    #[test]
    fn a_client_that_never_reads_holds_up_nobody() {
        let long = Duration::from_secs(60);
        let limits = Limits {
            write_stall: long,
            close_deadline: long,
            ..Limits::default()
        };
        let k = start_long("others", limits, 1_048_576);
        let mut other = Client::connect_at(&k, "0.4");
        let mut stuck: Vec<UnixStream> = (0..3).map(|_| Client::connect_at(&k, "0.4").0).collect();
        // One of them is over the outbound queue, the others wait below it.
        for (n, c) in stuck.iter_mut().enumerate() {
            let _ = c.set_write_timeout(Some(Duration::from_secs(10)));
            for id in 0..if n == 0 { 400 } else { 40 } {
                if c.write_all(&lineage(id)).is_err() {
                    break;
                }
            }
        }
        for id in 1..=50 {
            let start = Instant::now();
            let get =
                json!({"id": id, "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}});
            assert!(other.ask(get).unwrap().get("result").is_some());
            let took = start.elapsed();
            assert!(took < Duration::from_secs(2), "request {id}: {took:?}");
        }
        let start = Instant::now();
        drop(k);
        let took = start.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}");
    }

    /// The handshake deadline ends with the `auth` reply (SPEC §5, P3-33), although the
    /// connection sends nothing afterwards. One that has not authenticated is closed.
    #[test]
    fn an_idle_connection_outlives_the_handshake_deadline() {
        let deadline = Duration::from_secs(1);
        let limits = Limits {
            handshake_deadline: deadline,
            ..Limits::default()
        };
        let k = start_with("idle", limits);
        let mut idle: Vec<Client> = (0..8).map(|_| Client::connect(&k)).collect();
        let waited = closed_after(raw(&k)).as_millis();
        assert!((500..5_000).contains(&waited), "before auth: {waited} ms");
        std::thread::sleep(deadline);
        let closed = idle
            .iter_mut()
            .map(|c| c.ask(json!({"id": 1, "method": "policy.get", "params": {"swarm_id": SWARM}})))
            .filter(Option::is_none)
            .count();
        assert_eq!(closed, 0, "idle connections closed, of 8");
    }

    /// `max_frame` applies to the first frame after the `auth` reply (SPEC §3, P3-33).
    /// Before `auth` the limit stays 16,384 bytes: one more closes the connection.
    #[test]
    fn the_first_request_may_be_as_long_as_max_frame_allows() {
        let k = start("first");
        for size in [17_000, 60_000, 1_000_000] {
            let request = json!({"id": 1, "method": "policy.get",
                "params": {"swarm_id": SWARM, "pad": "x".repeat(size)}});
            let answers: Vec<Option<Value>> = (0..10)
                .map(|_| Client::connect(&k).ask(request.clone()))
                .collect();
            let code = |a: &Value| a["error"]["code"] == json!("invalid_params");
            let answered = answers.iter().flatten().filter(|a| code(a)).count();
            assert_eq!(answered, 10, "answers at {size} bytes: {answers:?}");
        }
        let mut early = raw(&k);
        early.write_all(&16_385_u32.to_be_bytes()).unwrap();
        let waited = closed_after(early);
        assert!(waited < Duration::from_secs(4), "before auth: {waited:?}");
    }

    #[test]
    fn a_duplicate_in_flight_id_closes_with_protocol_error() {
        let k = start("dup");
        let mut c = Client::connect_at(&k, "0.4");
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

    fn submission(id: u64) -> Value {
        json!({"id": id, "method": "paseo.shadow.submit", "params": {
            "window_id": "win_0123456789ABCDEFGHJKMNPQRS",
            "observations": [
                {"observation_id": format!("o-{id}-1"), "observed_at": 1_700_000_000_000_u64,
                 "capture": {"run_id": "run-1", "ordinal": id}, "kind": "fact",
                 "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": "agent-bob",
                    "state": "idle", "reserved": false}},
                {"observation_id": format!("o-{id}-2"), "observed_at": 1_700_000_000_000_u64,
                 "capture": {"run_id": "run-2", "ordinal": id}, "kind": "fact",
                 "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": "agent-bob",
                    "state": "running", "reserved": false}}]}})
    }

    #[test]
    fn an_observer_holds_at_most_four_connections() {
        let k = start("observers");
        let held: Vec<Client> = (0..4).map(|_| Client::observer(&k).unwrap()).collect();
        let refused = Client::observer(&k).err().unwrap();
        assert_eq!(refused["error"]["code"], json!("busy"));
        // Operators are not counted against the observer cap.
        let _op = Client::connect(&k);
        drop(held);
        std::thread::sleep(Duration::from_millis(200));
        assert!(Client::observer(&k).is_ok());
    }

    #[test]
    fn a_full_shadow_share_answers_at_once_and_never_busy_for_submissions() {
        let limits = Limits {
            shadow_queue: 2,
            ..Limits::default()
        };
        let k = start_with("share", limits);
        let mut op = Client::connect_at(&k, "0.4");
        let mut obs = Client::observer(&k).unwrap();
        // Block the service thread inside an operator request.
        k.gate.set(true);
        op.register(1);
        std::thread::sleep(Duration::from_millis(200));
        obs.send(submission(1));
        obs.send(submission(2));
        std::thread::sleep(Duration::from_millis(100));
        // The share is full: answered by the transport while the service is blocked.
        obs.send(submission(3));
        let dropped = obs.read().unwrap();
        assert_eq!(dropped["id"], json!(3));
        let results = dropped["result"]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        for (r, n) in results.iter().zip(1..) {
            assert_eq!(r["observation_id"], json!(format!("o-3-{n}")));
            assert_eq!(r["status"], json!("dropped"));
            assert_eq!(r["reason"], json!("queue_share"));
        }
        // A gap is answered `busy`; a malformed submission `invalid_params`.
        obs.send(json!({"id": 4, "method": "paseo.shadow.gap", "params": {
            "window_id": "win_0123456789ABCDEFGHJKMNPQRS", "gap_id": "g", "reason": "restart",
            "count": 1, "from": 1, "to": 2}}));
        let busy = obs.read().unwrap();
        assert_eq!(
            (busy["id"].clone(), busy["error"]["code"].clone()),
            (json!(4), json!("busy"))
        );
        // A method that is not the observer's is `forbidden`, as from the service.
        obs.send(json!({"id": 6, "method": "paseo.shadow.report", "params": {
            "swarm_id": "swarm_0123456789ABCDEFGHJKMNPQRS",
            "window_id": "win_0123456789ABCDEFGHJKMNPQRS"}}));
        let forbidden = obs.read().unwrap();
        assert_eq!(
            (forbidden["id"].clone(), forbidden["error"]["code"].clone()),
            (json!(6), json!("forbidden"))
        );
        obs.send(json!({"id": 5, "method": "paseo.shadow.submit", "params": {
            "window_id": "win_0123456789ABCDEFGHJKMNPQRS", "observations": []}}));
        let invalid = obs.read().unwrap();
        assert_eq!(invalid["error"]["code"], json!("invalid_params"));
        // Unblocked, the queued submissions are executed (the window is unknown here).
        k.gate.set(false);
        assert_eq!(op.read().unwrap()["id"], json!(1));
        let mut ids: Vec<u64> = (0..2)
            .map(|_| {
                let r = obs.read().unwrap();
                assert_eq!(r["error"]["code"], json!("not_found"));
                r["id"].as_u64().unwrap()
            })
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 2]);
    }

    struct RoleKernel {
        kernel: Kernel,
        driver_token: String,
        observer_tokens: Vec<String>,
    }

    fn start_all_roles(tag: &str, limits: Limits, max_frame: u32) -> RoleKernel {
        let gate = Arc::new(Gate::default());
        let mut store = MemoryStore::new(gate.clone());
        let rng = SeededRandom::new(5);
        let op_issued =
            create_principal(&mut store, &rng, None, PrincipalKind::Operator, WallMs(1)).unwrap();
        let swarm_kernel_core::traits::PrincipalRef::Operator(op) = op_issued.principal else {
            panic!("operator expected");
        };
        let swarm = SWARM.parse().unwrap();
        store.seed_scope(op_issued.principal, swarm);
        let observer = create_principal(
            &mut store,
            &rng,
            Some(op),
            PrincipalKind::Observer,
            WallMs(1),
        )
        .unwrap();
        store.seed_scope(observer.principal, swarm);
        let mut observer_tokens = vec![observer.token.clone()];
        for _ in 0..2 {
            let extra_obs = create_principal(
                &mut store,
                &rng,
                Some(op),
                PrincipalKind::Observer,
                WallMs(1),
            )
            .unwrap();
            store.seed_scope(extra_obs.principal, swarm);
            observer_tokens.push(extra_obs.token);
        }
        let driver =
            create_principal(&mut store, &rng, Some(op), PrincipalKind::Driver, WallMs(1)).unwrap();
        store.seed_scope(driver.principal, swarm);
        let dir = std::env::temp_dir().join(format!("skl-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.sock");
        let mut config = Config::new(NodeId::from_u128(1));
        config.max_frame = usize::try_from(max_frame).unwrap();
        let service = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(1_700_000_000_000))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(swarm_kernel_core::traits::NoFaults),
            config,
        )
        .unwrap();
        let hello = KernelHello {
            versions: swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
            instance: KernelInstanceId::from_u128(2),
            node: NodeId::from_u128(1),
            max_frame,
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
                    limits,
                    uid.unwrap(),
                    shutdown,
                    Arc::new(NoLog),
                )
                .await;
            });
        });
        ready_rx.recv().unwrap();
        RoleKernel {
            kernel: Kernel {
                path,
                token: op_issued.token,
                observer_token: observer.token,
                gate,
                stop: Some(stop),
                thread: Some(thread),
            },
            driver_token: driver.token,
            observer_tokens,
        }
    }

    fn connect_role(k: &Kernel, role: &str, version: &str, token: &str) -> Client {
        let s = UnixStream::connect(&k.path).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let mut c = Client(s);
        c.send(
            json!({"id": 0, "method": "hello", "params": {"versions": [version],
            "role": role, "capabilities": extension(role, version), "client_nonce": b64::encode(&[1; 32])}}),
        );
        assert!(
            c.read().unwrap().get("result").is_some(),
            "hello failed for {role}"
        );
        c.send(json!({"id": 0, "method": "auth", "params": {"token": token}}));
        assert!(
            c.read().unwrap().get("result").is_some(),
            "auth failed for {role}"
        );
        c
    }

    /// SPEC §8: an operator and a driver have 8 connections each. The next one gets `busy` until
    /// one of them has closed.
    #[test]
    fn the_ninth_connection_of_a_principal_is_busy() {
        let rk = start_all_roles("ninth", Limits::default(), 1_048_576);
        let k = &rk.kernel;
        for (role, token) in [("operator", &k.token), ("driver", &rk.driver_token)] {
            let mut open: Vec<Client> = (0..8)
                .map(|_| connect_role(k, role, "0.4", token))
                .collect();
            let auth = json!({"id": 0, "method": "auth", "params": {"token": token}});
            let ninth = || {
                let mut c = Client(UnixStream::connect(&k.path).unwrap());
                c.send(
                    json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
                    "role": role, "capabilities": [], "client_nonce": b64::encode(&[1; 32])}}),
                );
                assert!(c.read().is_some());
                c.ask(auth.clone()).unwrap()
            };
            assert_eq!(ninth()["error"]["code"], json!("busy"), "{role}");
            drop(open.pop());
            let began = Instant::now();
            while ninth().get("result").is_none() {
                assert!(began.elapsed() < Duration::from_secs(5), "{role}");
                std::thread::sleep(Duration::from_millis(10));
            }
            let list = json!({"id": 1, "method": "swarm.list", "params": {}});
            let answers = open.iter_mut().filter_map(|c| c.ask(list.clone()));
            assert_eq!(answers.count(), 7, "{role}: the others stay");
        }
    }

    /// SPEC §8: on one connection of a driver 8 messages of one session may wait. The next one is
    /// `busy`; messages of other sessions and the driver's own requests still get in.
    #[test]
    fn a_driver_passes_on_only_a_few_messages_of_one_member() {
        let rk = start_all_roles("one-member", Limits::default(), 1_048_576);
        let k = &rk.kernel;
        let mut operator = Client::connect(k);
        let mut c = connect_role(k, "driver", "0.4", &rk.driver_token);
        k.gate.set(true);
        operator.register(1);
        std::thread::sleep(Duration::from_millis(200));
        let message = |id: u64, session: &str| {
            json!({"id": id, "method": "message.send", "params": {"swarm_id": SWARM,
                "from": {"session_id": session, "epoch": 1}, "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": format!("k{id}")}})
        };
        let (one, other) = (
            "sess_0123456789ABCDEFGHJKMNPQRS",
            "sess_1123456789ABCDEFGHJKMNPQRS",
        );
        for id in 1..=9 {
            c.send(message(id, one));
        }
        c.send(message(10, other));
        c.send(json!({"id": 11, "method": "swarm.list", "params": {}}));
        let refused = c.read().unwrap();
        assert_eq!(refused["id"], json!(9));
        assert_eq!(refused["error"]["code"], json!("busy"));
        k.gate.set(false);
        // They ran. What the service said to them does not matter here.
        let answers = (0..10).map(|_| c.read().unwrap());
        let ran: Vec<u64> = answers
            .filter(|a| a["error"]["code"] != json!("busy"))
            .map(|a| a["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ran, [1, 2, 3, 4, 5, 6, 7, 8, 10, 11]);
    }

    /// SPEC §8: a driver has used up its part of the shared places. Two attaches on
    /// two other connections find a place there, wait for all that is older, and get their answers,
    /// also when one of the full connections has closed meanwhile.
    #[test]
    fn an_attach_gets_its_answer_beside_a_full_share() {
        let rk = start_all_roles("full-share", Limits::default(), 1_048_576);
        let k = &rk.kernel;
        let driver = || connect_role(k, "driver", "0.4", &rk.driver_token);
        let list = |id: u64| json!({"id": id, "method": "swarm.list", "params": {}});
        let attach = |id: u64| {
            json!({"id": id, "method": "driver.attach", "params": {"swarm_id": SWARM,
                "worker_generation": id, "binding_kinds": ["paseo"], "operation_id": format!("a{id}")}})
        };
        let mut operator = Client::connect(k);
        let (mut full, mut new, mut later) = ([driver(), driver(), driver()], driver(), driver());
        k.gate.set(true);
        operator.register(1);
        std::thread::sleep(Duration::from_millis(200));
        // 8 places of each connection and 128 shared ones: 64, 64 and 24.
        for (c, n) in full.iter_mut().zip([64, 64, 24]) {
            for id in 1..=n {
                c.send(list(id));
            }
        }
        std::thread::sleep(Duration::from_millis(200));
        let [_, _, last] = &mut full;
        let refused = last.ask(list(25)).unwrap();
        assert_eq!(refused["error"]["code"], json!("busy"), "the share is full");
        assert_eq!(refused["id"], json!(25));
        new.send(attach(1));
        std::thread::sleep(Duration::from_millis(200));
        let [gone, second, third] = full;
        drop(gone);
        std::thread::sleep(Duration::from_millis(200));
        later.send(attach(2));
        std::thread::sleep(Duration::from_millis(200));
        k.gate.set(false);
        for c in [&mut new, &mut later] {
            let answer = c.read().unwrap();
            // It ran: this driver has the scope, and nobody has registered the Swarm.
            assert_eq!(answer["error"]["code"], json!("not_found"), "{answer}");
        }
        for (mut c, n) in [(second, 64), (third, 24)] {
            for id in 1..=n {
                let answer = c.read().unwrap();
                assert_eq!(answer["id"], json!(id));
                assert!(answer.get("result").is_some());
            }
        }
    }

    /// SPEC §8: a client that logs in, sends 64 requests, closes and logs in again, without a
    /// pause. Each call of an operator beside it is accepted.
    #[test]
    fn whoever_comes_and_goes_fills_no_queue() {
        let k = start_all_roles("churn", Limits::default(), 1_048_576);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let (path, token) = (&k.kernel.path, &k.driver_token);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let mut c = Client(UnixStream::connect(path).unwrap());
                        // One write, so that the kernel reads the requests before it answers any.
                        let mut frames = Vec::new();
                        for id in 1..=64 {
                            let v = json!({"id": id, "method": "swarm.list", "params": {}});
                            frames.extend(u32::try_from(v.to_string().len()).unwrap().to_be_bytes());
                            frames.extend(v.to_string().into_bytes());
                        }
                        c.send(json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
                            "role": "driver", "capabilities": [], "client_nonce": b64::encode(&[1; 32])}}));
                        let hello = c.read();
                        let auth = json!({"id": 0, "method": "auth", "params": {"token": token}});
                        if hello.is_some() && c.ask(auth).is_some() {
                            let _ = c.0.write_all(&frames);
                        }
                    }
                });
            }
            let mut c = Client::connect(&k.kernel);
            let began = Instant::now();
            let mut calls = 0;
            let mut refused = None;
            while began.elapsed() < Duration::from_secs(3) && refused.is_none() {
                calls += 1;
                let r = c.ask(json!({"id": calls, "method": "swarm.list", "params": {}}));
                refused = r.is_none_or(|r| r.get("result").is_none()).then_some(calls);
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(refused, None);
            assert!(calls > 50, "{calls}");
        });
    }

    /// Pads JSON `v` with trailing ASCII spaces so its wire length equals `exact_len`.
    fn padded_json(v: &Value, exact_len: usize) -> Vec<u8> {
        let mut bytes = v.to_string().into_bytes();
        assert!(bytes.len() <= exact_len, "{} > {exact_len}", bytes.len());
        bytes.resize(exact_len, b' ');
        bytes
    }

    /// Sends a framed payload, tolerating early socket closure (broken pipe / reset)
    /// when sending an oversized frame that the kernel rejects from its 4-byte header.
    fn send_raw_or_closed(c: &mut Client, payload: &[u8]) {
        let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        f.extend_from_slice(payload);
        let _ = c.0.write_all(&f);
    }

    /// P3-33 Criteria 1 & 3 (verifier): idle authenticated `operator`, `driver` and
    /// `observer` connections (8 operators, 8 drivers, 10 observers) survive past `handshake_deadline` and answer
    /// a later request; `hello` without `auth` closes at `handshake_deadline`; `session`
    /// role is still refused and closed.
    #[test]
    fn all_roles_outlive_handshake_deadline_and_unauthenticated_closes() {
        let deadline = Duration::from_millis(800);
        let rk = start_all_roles(
            "roles-idle",
            Limits {
                handshake_deadline: deadline,
                ..Limits::default()
            },
            65_536,
        );
        let mut ops: Vec<Client> = (0..8)
            .map(|_| connect_role(&rk.kernel, "operator", "0.4", &rk.kernel.token))
            .collect();
        let mut drvs: Vec<Client> = (0..8)
            .map(|_| connect_role(&rk.kernel, "driver", "0.4", &rk.driver_token))
            .collect();
        let mut obss: Vec<Client> = (0..10)
            .map(|i| {
                connect_role(
                    &rk.kernel,
                    "observer",
                    "0.4",
                    &rk.observer_tokens[i % rk.observer_tokens.len()],
                )
            })
            .collect();

        // Between `hello` and `auth`, silence still closes at `handshake_deadline`.
        let mut half = raw(&rk.kernel);
        let hello = json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
            "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[2; 32])}})
        .to_string();
        let prefix = u32::try_from(hello.len()).unwrap().to_be_bytes();
        half.write_all(&prefix).unwrap();
        half.write_all(hello.as_bytes()).unwrap();
        let mut hdr = [0u8; 4];
        half.read_exact(&mut hdr).unwrap();
        let hlen = usize::try_from(u32::from_be_bytes(hdr)).unwrap();
        half.read_exact(&mut vec![0u8; hlen]).unwrap();
        let waited = closed_after(half).as_millis();
        assert!(
            (400..4_000).contains(&waited),
            "between hello/auth: {waited} ms"
        );

        // `session` role still gets `unauthenticated` and closes.
        let mut sess = Client(raw(&rk.kernel));
        sess.send(
            json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
            "role": "session", "capabilities": [], "client_nonce": b64::encode(&[3; 32])}}),
        );
        let sess_hello = sess.read().unwrap();
        assert!(sess_hello.get("result").is_some(), "{sess_hello}");
        sess.send(json!({"id": 0, "method": "auth", "params": {"token": rk.driver_token}}));
        let auth_err = sess.read().unwrap();
        assert_eq!(auth_err["error"]["code"], json!("unauthenticated"));
        assert!(sess.read().is_none(), "session connection must close");

        std::thread::sleep(deadline + Duration::from_millis(300));
        for c in &mut ops {
            let r = c.ask(json!({"id": 1, "method": "swarm.list", "params": {}}));
            assert!(
                r.as_ref().is_some_and(|v| v.get("result").is_some()),
                "op: {r:?}"
            );
        }
        for c in &mut drvs {
            let r = c.ask(json!({"id": 1, "method": "policy.get", "params": {"swarm_id": SWARM}}));
            assert!(
                r.as_ref().is_some_and(|v| v.get("error").is_some()),
                "drv: {r:?}"
            );
        }
        for c in &mut obss {
            let r = c.ask(json!({"id": 1, "method": "paseo.shadow.windows",
                "params": {"swarm_id": SWARM}}));
            assert!(r.is_some(), "observer closed");
        }
    }

    /// P3-33 Criteria 2 & 3 (verifier): the exact negotiated `max_frame` is accepted
    /// immediately after `auth` across `operator`, `driver`, and `observer` (>= 10 each);
    /// `max_frame + 1` closes immediately (first or second request); between `hello` and
    /// `auth`, `16_384` bytes decodes while `16_385` bytes closes.
    #[test]
    fn exact_max_frame_and_preauth_boundaries_hold_after_auth() {
        let max_frame: u32 = 32_768;
        let rk = start_all_roles("exact-frame", Limits::default(), max_frame);
        let exact = usize::try_from(max_frame).unwrap();

        let op_req = padded_json(
            &json!({"id": 1, "method": "swarm.list", "params": {}}),
            exact,
        );
        let obs_req = padded_json(
            &json!({"id": 1, "method": "paseo.shadow.windows", "params": {"swarm_id": SWARM}}),
            exact,
        );
        for (role, ver, tok, req) in [
            ("operator", "0.4", rk.kernel.token.as_str(), &op_req),
            ("driver", "0.4", rk.driver_token.as_str(), &op_req),
            (
                "observer",
                "0.4",
                rk.kernel.observer_token.as_str(),
                &obs_req,
            ),
        ] {
            for i in 0..10 {
                let mut c = connect_role(&rk.kernel, role, ver, tok);
                c.send_raw(req);
                let reply = c.read();
                assert!(reply.is_some(), "{role} #{i}: exact max_frame closed");
            }
        }

        // First post-auth frame at `max_frame + 1` closes without reply.
        let over = padded_json(
            &json!({"id": 1, "method": "swarm.list", "params": {}}),
            exact + 1,
        );
        let mut c_over = connect_role(&rk.kernel, "operator", "0.4", &rk.kernel.token);
        send_raw_or_closed(&mut c_over, &over);
        assert!(c_over.read().is_none(), "max_frame + 1 must close");

        // Exact `max_frame` followed by `max_frame + 1` answers the first and closes the second.
        let mut c_seq = connect_role(&rk.kernel, "operator", "0.4", &rk.kernel.token);
        c_seq.send_raw(&op_req);
        assert!(c_seq.read().is_some());
        send_raw_or_closed(&mut c_seq, &over);
        assert!(
            c_seq.read().is_none(),
            "second frame at max_frame + 1 must close"
        );

        // Between `hello` and `auth`: exact 16_384-byte `auth` succeeds; 16_385 closes.
        let mut c_pre = Client(raw(&rk.kernel));
        c_pre.send(
            json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
            "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[4; 32])}}),
        );
        assert!(c_pre.read().unwrap().get("result").is_some());
        let pre_exact = padded_json(
            &json!({"id": 0, "method": "auth", "params": {"token": rk.kernel.token}}),
            16_384,
        );
        c_pre.send_raw(&pre_exact);
        assert!(c_pre.read().unwrap().get("result").is_some());

        let mut c_pre_over = Client(raw(&rk.kernel));
        c_pre_over.send(
            json!({"id": 0, "method": "hello", "params": {"versions": ["0.4"],
            "role": "operator", "capabilities": [], "client_nonce": b64::encode(&[5; 32])}}),
        );
        assert!(c_pre_over.read().unwrap().get("result").is_some());
        c_pre_over.0.write_all(&16_385_u32.to_be_bytes()).unwrap();
        let waited = closed_after(c_pre_over.0);
        assert!(
            waited < Duration::from_secs(4),
            "16_385 after hello: {waited:?}"
        );
    }
}
