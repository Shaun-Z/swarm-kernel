//! SPEC §6 "Unread caller", from the outside: the ledger of a running kernel cannot be read for a
//! while, also not for a ROLLBACK. Everybody hears `busy`, nobody is told that his access has
//! ended, and the same programs, connections and credentials work again afterwards. The kernel
//! runs in the test, so that its reads can be made to fail; the clients are the real programs.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_client::texts;
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{NoFaults, PrincipalStore as _, RandomSource as _, WallMs};
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::config::Config;
    use swarm_kernel_server::service::Service;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_transport::{Limits, Log};
    use tokio::sync::oneshot;

    use super::common::mcp::{Mcp, Pair, mode, private};
    use super::common::{BIN, Client, code};

    /// What the kernel has logged.
    #[derive(Default)]
    struct Lines(Mutex<Vec<String>>, Condvar);

    impl Lines {
        /// The kernel writes a line about a login only with its next timer.
        fn wait_for(&self, part: &str) {
            let missing = |lines: &mut Vec<String>| !lines.iter().any(|l| l.contains(part));
            let lines = self.0.lock().expect("log");
            let limit = Duration::from_secs(30);
            let (lines, got) = (self.1.wait_timeout_while(lines, limit, missing)).expect("log");
            assert!(!got.timed_out(), "no line says '{part}': {lines:?}");
        }
    }

    impl Log for Lines {
        fn info(&self, message: &str) {
            self.0.lock().expect("log").push(message.to_owned());
            self.1.notify_all();
        }
        fn warn(&self, message: &str) {
            self.info(message);
        }
    }

    /// The kernel of a home, inside the test.
    struct Inside {
        fails: Arc<AtomicBool>,
        /// The steps of SQLite that still work before it fails; 0 for no limit.
        left: Arc<AtomicU64>,
        log: Arc<Lines>,
        stop: Option<oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Inside {
        /// Takes over from the real kernel of `w`, which ends first.
        fn over(w: &mut Pair) -> Self {
            let kernel = w.kernel.take().expect("kernel");
            let mut found = w.home.discovery();
            let socket = w.home.socket();
            kernel.signal("TERM");
            assert!(kernel.wait().0);
            let home = w.home.path.clone();
            let mut store = SqliteStore::open_to_serve(&home, Arc::new(NoFaults)).expect("open");
            let fails = Arc::new(AtomicBool::new(false));
            let left = Arc::new(AtomicU64::new(0));
            let (now, of) = (fails.clone(), left.clone());
            let stops = move || {
                if of.try_update(Relaxed, Relaxed, |n| n.checked_sub(1)) == Ok(1) {
                    now.store(true, Relaxed);
                }
                now.load(Relaxed)
            };
            store.at_each_step(stops).expect("steps");
            let node = store.node_id(NodeId::from_u128(1)).expect("node");
            let rng = SeededRandom::new(77);
            let instance = KernelInstanceId::generate(&rng).expect("id");
            let mut secret = [0_u8; 32];
            rng.fill(&mut secret).expect("secret");
            let mut config = Config::new(node);
            config.kernel_instance = Some(instance);
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            let at = u64::try_from(at.expect("time").as_millis()).expect("time");
            let clock = Arc::new(ManualClock::new(WallMs(at)));
            let mut service =
                Service::to_serve(store, clock, Arc::new(rng), Arc::new(NoFaults), config)
                    .expect("service");
            service.start().expect("start");
            let hello = KernelHello {
                versions: swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
                instance,
                node,
                max_frame: 262_144,
                secret,
            };
            found["kernel_instance_id"] = json!(instance.to_string());
            found["discovery_secret"] = json!(swarm_kernel_proto::b64::encode(&secret));
            let uid = std::fs::metadata(&home).expect("home").uid();
            let (ready, is_ready) = std::sync::mpsc::channel();
            let (stop, stopped) = oneshot::channel::<()>();
            let log = Arc::new(Lines::default());
            let lines = log.clone();
            let thread = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                runtime.block_on(async {
                    let listener = tokio::net::UnixListener::bind(&socket).expect("bind");
                    mode(&socket, 0o600);
                    private(&home.join("discovery.json"), found.to_string().as_bytes());
                    ready.send(()).expect("ready");
                    let end = async {
                        let _ = stopped.await;
                    };
                    // A connection that is left open must not be closed by this deadline instead.
                    let limits = Limits {
                        handshake_deadline: Duration::from_secs(3_600),
                        ..Limits::default()
                    };
                    swarm_kernel_transport::serve(
                        listener, service, hello, limits, uid, end, lines,
                    )
                    .await
                    .expect("serve");
                });
            });
            is_ready.recv().expect("ready");
            Self {
                fails,
                left,
                log,
                stop: Some(stop),
                thread: Some(thread),
            }
        }

        /// Ends it; what it has logged.
        fn end(mut self) -> Vec<String> {
            self.fails.store(false, Relaxed);
            let _ = self.stop.take().expect("once").send(());
            self.thread.take().expect("once").join().expect("kernel");
            std::mem::take(&mut *self.log.0.lock().expect("log"))
        }
    }

    /// `swarm-kernel agent`: its exit code and what it printed.
    fn agent(home: &Path, file: &Path, args: &[&str]) -> std::process::Child {
        Command::new(BIN)
            .arg("--home")
            .arg(home)
            .arg("agent")
            .args(args)
            .env("SWARM_KERNEL_CREDENTIAL_FILE", file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("agent")
    }

    fn done(child: std::process::Child) -> (Option<i32>, String) {
        let out = child.wait_with_output().expect("agent");
        let text = [out.stdout, out.stderr].concat();
        (out.status.code(), String::from_utf8(text).expect("text"))
    }

    /// What says who may come in.
    fn ledger(home: &Path) -> Vec<String> {
        let db = rusqlite::Connection::open(home.join("ledger.sqlite3")).expect("open");
        let mut out = Vec::new();
        for sql in [
            "SELECT credential_id || state || ifnull(state_at, '') FROM credentials ORDER BY 1",
            "SELECT principal_id || epoch || revoked FROM principals ORDER BY 1",
            "SELECT session_id || epoch FROM sessions ORDER BY 1",
            "SELECT count(*) || '' FROM audit",
        ] {
            let mut stmt = db.prepare(sql).expect(sql);
            let rows = stmt.query_map([], |r| r.get::<_, String>(0)).expect(sql);
            out.extend(rows.map(|r| r.expect(sql)));
        }
        out
    }

    fn invented() -> String {
        swarm_kernel_proto::b64::encode(&[0x5a; 32])
    }

    /// Logs in. Whoever is refused has lost the connection too, whatever the answer was.
    fn enters(w: &Pair, role: &str, token: &str) -> Result<Client, Value> {
        let stream = Client::raw(&w.home);
        let mut same = stream.try_clone().expect("stream");
        let capabilities: &[&str] = if role == "driver" { &["ack"] } else { &[] };
        let got = Client::connect_over(&w.home, stream, (role, token), "0.4", capabilities);
        if let Err(e) = &got {
            // It is closed already, so this needs no time. On Darwin the call can fail then.
            let _ = same.set_read_timeout(Some(Duration::from_secs(10)));
            let rest = same.read(&mut [0; 64]);
            assert!(
                matches!(rest, Ok(0)),
                "{role}: {e}, and it stays open: {rest:?}"
            );
        }
        got
    }

    /// Refused logins alone say in the log that nobody can be checked: once, however many come,
    /// and whether somebody has the token or nobody.
    #[test]
    fn logins_that_nobody_can_check_are_one_line_in_the_log() {
        let mut w = Pair::new();
        let (live, _) = w.token("alice");
        let driver = w.secrets[1].clone();
        let mut said = Vec::new();
        for (role, token) in [
            ("driver", driver),
            ("session", live),
            ("session", invented()),
        ] {
            let kernel = Inside::over(&mut w);
            kernel.fails.store(true, Relaxed);
            for _ in 0..3 {
                let e = enters(&w, role, &token).err().expect("nobody comes in");
                assert_eq!(code(&e), "busy", "{role}: {e}");
            }
            let part = "nobody can check who is calling";
            kernel.log.wait_for(part);
            let lines = kernel.end();
            let about = |l: &&String| l.contains(part);
            let lines: Vec<_> = lines.iter().filter(about).cloned().collect();
            assert_eq!(lines.len(), 1, "{role}: {lines:?}");
            said.push(lines);
            w.kernel = Some(w.home.serve());
        }
        assert!(said.iter().all(|l| *l == said[0]), "{said:?}");
    }

    /// The ledger fails in the middle of the login of a session, which reads the credential twice:
    /// for the token, and for whether its session may still come in.
    #[test]
    fn a_login_that_fails_half_way_is_no_refusal() {
        let mut w = Pair::new();
        let (live, _) = w.token("alice");
        let kernel = Inside::over(&mut w);
        let mut waits = 0;
        for steps in (1..).step_by(3) {
            kernel.left.store(steps, Relaxed);
            let got = enters(&w, "session", &live).map(drop);
            let whole = kernel.left.swap(0, Relaxed) > 0;
            kernel.fails.store(false, Relaxed);
            match got {
                Ok(()) if whole => break,
                // It failed right behind the last read.
                Ok(()) => {}
                Err(e) => {
                    assert_eq!(code(&e), "busy", "step {steps}: {e}");
                    waits += 1;
                }
            }
        }
        assert!(waits > 20, "{waits}");
        kernel.end();
    }

    #[test]
    fn everybody_waits_and_nobody_has_ended() {
        let mut w = Pair::new();
        let (op, drv) = (w.secrets[0].clone(), w.secrets[1].clone());
        let (old, id) = w.token("alice");
        w.revoke(&id);
        let (live, _) = w.token("alice");
        let bob = w.file("bob");
        let kernel = Inside::over(&mut w);
        let home = w.home.path.clone();
        let of = json!({"swarm_id": w.swarm});
        let tokens: [(&str, String, bool); 5] = [
            ("operator", op, true),
            ("driver", drv, true),
            ("session", live, true),
            ("session", old, false),
            ("session", invented(), false),
        ];
        let connect = |role: &str, token: &str| Client::connect_at(&w.home, role, token, "0.4");
        let mut open: Vec<(&str, Value, Client)> = Vec::new();
        for (role, token, works) in &tokens {
            match connect(role, token) {
                Ok(client) => {
                    assert!(works, "{role}");
                    let (method, p) = match *role {
                        "operator" => ("swarm.status", of.clone()),
                        "driver" => ("swarm.list", json!({})),
                        _ => ("session.info", json!({})),
                    };
                    open.push((method, p, client));
                }
                Err(e) => assert!(!works && code(&e) == "unauthenticated", "{role}: {e}"),
            }
        }
        // One agent has a connection already when it begins.
        let mut early_mcp = Mcp::start(&home, &bob, &[]);
        assert!(!early_mcp.tool("swarm_inbox", json!({})).is_error);
        let before = ledger(&home);
        kernel.fails.store(true, Relaxed);
        let mut answers = Vec::new();
        for (role, token, _) in &tokens {
            let e = enters(&w, role, token).err().expect("nobody comes in");
            assert_eq!(code(&e), "busy", "{role}: {e}");
            answers.push(e["data"].clone());
        }
        for (method, p, client) in &mut open {
            let e = client.call(method, p.clone()).expect_err("busy");
            assert_eq!(code(&e), "busy", "{method}: {e}");
            answers.push(e["data"].clone());
        }
        assert!(answers[0]["retry_after_ms"].as_u64().is_some());
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");

        // It lasts longer than a client tries: "later", and not that the access has ended.
        let first = agent(&home, &bob, &["inbox"]);
        let mut late_mcp = Mcp::start(&home, &bob, &[]);
        let (early, late) = std::thread::scope(|s| {
            let one = s.spawn(|| early_mcp.tool("swarm_inbox", json!({})));
            let two = s.spawn(|| late_mcp.tool("swarm_inbox", json!({})));
            (one.join().expect("early"), two.join().expect("late"))
        });
        let (exit, said) = done(first);
        assert_eq!(exit, Some(4), "{said}");
        assert!(early.is_error && late.is_error);
        for said in [&said, &early.raw, &late.raw] {
            assert!(said.contains(texts::LATER), "{said}");
        }
        assert_eq!(ledger(&home), before, "nothing is marked as ended");

        // It is over before a client gives up: whoever waited goes on by himself.
        let first = agent(&home, &bob, &["inbox"]);
        std::thread::sleep(Duration::from_millis(1_500));
        kernel.fails.store(false, Relaxed);
        let (exit, said) = done(first);
        assert_eq!(exit, Some(0), "{said}");
        for (method, p, client) in &mut open {
            assert!(client.call(method, p.clone()).is_ok(), "{method}");
        }
        for (role, token, works) in &tokens {
            match connect(role, token) {
                Ok(_) => assert!(works, "{role}"),
                Err(e) => assert!(!works && code(&e) == "unauthenticated", "{role}: {e}"),
            }
        }
        for mcp in [&mut early_mcp, &mut late_mcp] {
            let got = mcp.tool("swarm_inbox", json!({}));
            assert!(!got.is_error, "{}", got.raw);
        }
        kernel.end();
    }
}
