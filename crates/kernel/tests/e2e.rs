//! End-to-end tests: the real `swarm-kernel` binary in a temporary kernel home,
//! driven over its Unix socket by a minimal client (SPEC §3, §5, §8, §11, §12).

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel::operator;
    use swarm_kernel::os::{self, OsRandom};
    use swarm_kernel::sessions::{self, Which};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::ids::NodeId;
    use swarm_kernel_core::traits::{NoFaults, PrincipalStore as _};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::handshake::{HelloParams, HelloResult, transcript, verify_proof};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::growth;
    use swarm_kernel_testkit::schema::handshake_faults;

    const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
    const SWARM_TEAM: &str = "core";
    /// Only ends a wait that would never end; no test is about this limit.
    const HANG_LIMIT: Duration = Duration::from_secs(60);

    // ------------------------------------------------------------ harness

    struct Home {
        path: PathBuf,
        root: PathBuf,
    }

    impl Home {
        fn new(config: Option<Value>) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Short paths: the socket path limit is 103 bytes, so not temp_dir(), which
            // is long on macOS. A start writes durably: on slow storage, point
            // SWARM_KERNEL_TEST_ROOT at a memory file system, such as /dev/shm.
            let base = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
            let root = PathBuf::from(base).join(format!("skt{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&root)
                .unwrap();
            let path = root.join("h");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            if let Some(c) = config {
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path.join("config.json"))
                    .unwrap();
                f.write_all(c.to_string().as_bytes()).unwrap();
            }
            Self { path, root }
        }

        fn cli(&self, args: &[&str]) -> (bool, Value) {
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&self.path)
                .args(args)
                .env("XDG_RUNTIME_DIR", &self.root)
                .output()
                .unwrap();
            let v = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (out.status.success(), v)
        }

        /// Creates a principal and returns (id, token) via a token file.
        fn principal(&self, kind: &str, operator: Option<&str>) -> (String, String) {
            let file = self.root.join(format!("tok-{}", rand_suffix()));
            let file_s = file.to_str().unwrap().to_owned();
            let mut args = vec![
                "principal",
                "create",
                "--kind",
                kind,
                "--token-file",
                &file_s,
            ];
            if let Some(op) = operator {
                args.extend(["--operator", op]);
            }
            let (ok, v) = self.cli(&args);
            assert!(ok, "{v}");
            let token = std::fs::read_to_string(&file).unwrap().trim().to_owned();
            (v["principal_id"].as_str().unwrap().to_owned(), token)
        }

        fn serve(&self) -> Kernel {
            // A killed kernel may have left its discovery file. Read it before this
            // start: the new kernel can write its own at any time after the spawn.
            let previous = self.instance();
            let child = Command::new(BIN)
                .arg("--home")
                .arg(&self.path)
                .arg("serve")
                .env("XDG_RUNTIME_DIR", &self.root)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut kernel = Kernel { child: Some(child) };
            let started = Instant::now();
            // One read for both questions: the new kernel removes the old file before it writes
            // its own, and a second read in that gap would find none and end the wait.
            while self.instance().is_none_or(|now| Some(now) == previous) {
                let exited = kernel.child.as_mut().unwrap().try_wait().unwrap();
                assert!(exited.is_none(), "kernel ended at start: {exited:?}");
                let waited = started.elapsed();
                assert!(waited < HANG_LIMIT, "kernel did not start in {waited:?}");
                std::thread::sleep(Duration::from_millis(20));
            }
            kernel
        }

        fn instance(&self) -> Option<String> {
            let bytes = std::fs::read(self.path.join("discovery.json")).ok()?;
            let v: Value = serde_json::from_slice(&bytes).ok()?;
            v["kernel_instance_id"].as_str().map(str::to_owned)
        }

        fn discovery(&self) -> Value {
            serde_json::from_slice(&std::fs::read(self.path.join("discovery.json")).unwrap())
                .unwrap()
        }

        fn socket(&self) -> PathBuf {
            PathBuf::from(self.discovery()["endpoint"]["path"].as_str().unwrap())
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn rand_suffix() -> u64 {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    struct Kernel {
        child: Option<Child>,
    }

    impl Kernel {
        fn signal(&self, sig: &str) {
            let pid = self.child.as_ref().unwrap().id().to_string();
            assert!(
                Command::new("kill")
                    .args(["-s", sig, &pid])
                    .status()
                    .unwrap()
                    .success()
            );
        }

        /// Waits for exit; returns (success, stderr).
        fn wait(mut self) -> (bool, String) {
            let mut child = self.child.take().unwrap();
            let status = child.wait().unwrap();
            let mut err = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            (status.success(), err)
        }
    }

    impl Drop for Kernel {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    struct Client {
        stream: UnixStream,
        next: u64,
        events: Vec<Value>,
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    impl Client {
        fn raw(home: &Home) -> UnixStream {
            let s = UnixStream::connect(home.socket()).unwrap();
            // On Darwin, setsockopt can fail with EINVAL once the peer has closed the
            // socket (the kernel may close at once, e.g. at a connection cap). Reads
            // then return end-of-file immediately, so the timeout is not needed.
            let _ = s.set_read_timeout(Some(HANG_LIMIT));
            s
        }

        /// hello (verifying the kernel's proof against the discovery file), then auth.
        fn connect(home: &Home, role: &str, token: &str) -> Result<Self, Value> {
            let capabilities: &[&str] = if role == "driver" { &["ack"] } else { &[] };
            Self::connect_with(home, role, token, "0.4", capabilities)
        }

        /// As [`Client::connect`], offering only protocol `version`.
        fn connect_at(home: &Home, role: &str, token: &str, version: &str) -> Result<Self, Value> {
            let capabilities: &[&str] = match (role, version) {
                ("driver", "0.4") => &["ack", "lifecycle"],
                ("driver", _) => &["ack"],
                ("operator" | "observer", "0.4") => &["ext.paseo"],
                _ => &[],
            };
            Self::connect_with(home, role, token, version, capabilities)
        }

        /// As [`Client::connect_at`], with these capabilities.
        fn connect_with(
            home: &Home,
            role: &str,
            token: &str,
            version: &str,
            capabilities: &[&str],
        ) -> Result<Self, Value> {
            Self::connect_over(home, Self::raw(home), (role, token), version, capabilities)
        }

        /// As [`Client::connect_with`], over a stream that leads to the kernel of `home`.
        fn connect_over(
            home: &Home,
            stream: UnixStream,
            (role, token): (&str, &str),
            version: &str,
            capabilities: &[&str],
        ) -> Result<Self, Value> {
            let d = home.discovery();
            let secret = b64::decode_32(d["discovery_secret"].as_str().unwrap()).unwrap();
            let mut c = Self {
                stream,
                next: 1,
                events: Vec::new(),
            };
            let hello = json!({"versions": [version], "role": role,
                "capabilities": capabilities,
                "client_nonce": b64::encode(&[7u8; 32])});
            let mut r = c.call("hello", hello.clone())?;
            r.remove(growth::FIELD);
            let answers = |method: &str, r: &serde_json::Map<String, Value>| {
                let mut r = Value::Object(r.clone());
                as_today(&mut r);
                let faults = handshake_faults(role, method, &r);
                assert!(faults.is_empty(), "{faults:?}");
            };
            answers("hello", &r);
            let params: HelloParams = serde_json::from_value(hello).unwrap();
            let result: HelloResult = serde_json::from_value(Value::Object(r.clone())).unwrap();
            assert_eq!(r["kernel_instance_id"], d["kernel_instance_id"]);
            let t = transcript(&params, &result).unwrap();
            assert!(verify_proof(&secret, &t, &result.proof.0), "kernel proof");
            answers("auth", &c.call("auth", json!({"token": token}))?);
            Ok(c)
        }

        /// Writes one frame. When the kernel has closed the connection by then, the next read
        /// says so (`closed`), after what the kernel still sent.
        fn send(&mut self, payload: &[u8]) {
            use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
            match self.stream.write_all(&frame(payload)) {
                Err(e) if matches!(e.kind(), BrokenPipe | ConnectionReset) => {}
                done => done.unwrap(),
            }
        }

        /// The next frame, or why there is none: the kernel closed the connection
        /// (`closed`), nothing arrived within the read timeout (`read_timeout`), or
        /// the frame was not JSON (`malformed`). A slow kernel and a disconnect are
        /// different failures (Lead #1558).
        fn read_frame(&mut self) -> Result<Value, &'static str> {
            fn end(e: &std::io::Error) -> &'static str {
                match e.kind() {
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => "read_timeout",
                    _ => "closed",
                }
            }
            let mut len = [0u8; 4];
            self.stream.read_exact(&mut len).map_err(|e| end(&e))?;
            let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
            self.stream.read_exact(&mut buf).map_err(|e| end(&e))?;
            serde_json::from_slice(&buf).map_err(|_| "malformed")
        }

        /// Sends nothing and reads until there is no next frame: how it ended. Events
        /// sent earlier can still arrive.
        fn end(&mut self) -> &'static str {
            loop {
                match self.read_frame() {
                    Ok(v) => assert!(v.get("event").is_some(), "{v}"),
                    Err(end) => return end,
                }
            }
        }

        /// One request; events received meanwhile are kept. `Err` holds the error.
        fn call(
            &mut self,
            method: &str,
            params: Value,
        ) -> Result<serde_json::Map<String, Value>, Value> {
            let id = self.next;
            self.next = self.next.saturating_add(1);
            self.send(
                json!({"id": id, "method": method, "params": params})
                    .to_string()
                    .as_bytes(),
            );
            let started = Instant::now();
            loop {
                let v = match self.read_frame() {
                    Ok(v) => v,
                    Err(code) => {
                        return Err(json!({"code": code, "method": method,
                            "waited_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)}));
                    }
                };
                if v.get("event").is_some() {
                    self.events.push(v);
                    continue;
                }
                assert_eq!(v["id"], json!(id));
                return match (v.get("result"), v.get("error")) {
                    (Some(Value::Object(r)), _) => Ok(r.clone()),
                    (_, Some(e)) => Err(e.clone()),
                    _ => panic!("bad response {v}"),
                };
            }
        }
    }

    fn code(e: &Value) -> &str {
        e["code"].as_str().unwrap_or("")
    }

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "alice",
            "roles": [{"role_id": "worker"}],
            "members": [
                {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                {"member_id": "bob", "role_id": "worker", "pool": "codex"}],
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
    }

    /// Operator and driver principals, a Swarm with a policy, and the session of `alice`
    /// if the kernel has the Swarm.
    struct Setup {
        op: Client,
        drv: Client,
        swarm: String,
        alice: Value,
        driver_token: String,
        op_token: String,
        op_id: String,
        driver_id: String,
    }

    /// A Swarm that its host has: the kernel knows its policy only.
    fn registered(home: &Home) -> Setup {
        let (op_id, op_token) = home.principal("operator", None);
        let (driver_id, driver_token) = home.principal("driver", Some(&op_id));
        let mut op = Client::connect_at(home, "operator", &op_token, "0.4").unwrap();
        let reg = op
            .call(
                "paseo.swarm.register",
                json!({"locator": "loc", "team_id": SWARM_TEAM, "operation_id": "r1"}),
            )
            .unwrap();
        let swarm = reg["swarm_id"].as_str().unwrap().to_owned();
        op.call("policy.commit", json!({"swarm_id": swarm, "expected_revision": 0,
            "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy(), "operation_id": "p1"}))
            .unwrap();
        // swarm.register granted the swarm to the operator's driver too (SPEC §12.2).
        let drv = Client::connect(home, "driver", &driver_token).unwrap();
        Setup {
            op,
            drv,
            swarm,
            alice: Value::Null,
            driver_token,
            op_token,
            op_id,
            driver_id,
        }
    }

    /// A Swarm of the kernel, with a session of each member that the driver bound.
    fn setup(home: &Home) -> Setup {
        let (op_id, op_token) = home.principal("operator", None);
        let (driver_id, driver_token) = home.principal("driver", Some(&op_id));
        passphrase(home, &op_id);
        let mut op = Client::connect_at(home, "operator", &op_token, "0.4").unwrap();
        let of = |c: &str| format!("sha256:{}", c.repeat(64));
        let work = |m: &str| {
            json!({"action": "create", "member_id": m, "binding_kind": "paseo",
                "launch_digest": of("b"), "prompt_digest": of("c"), "replay_key": m})
        };
        let member = |m: &str| json!({"member_id": m, "role_id": "worker", "pool": "codex"});
        let create = json!({"operation_id": "create",
            "registration": {"locator": "loc", "team_id": SWARM_TEAM},
            "policy": {"format": 2, "roles": [{"role_id": "worker"}],
                "members": [member("alice"), member("bob")],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}},
            "plan": [work("alice"), work("bob")]});
        let (created, _) = approved(home, &mut op, &op_id, "swarm.create", &create);
        let swarm = text(&created["swarm_id"]).to_owned();
        let mut drv = Client::connect_at(home, "driver", &driver_token, "0.4").unwrap();
        let attach = json!({"swarm_id": swarm, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        drv.call("driver.attach", attach).unwrap();
        let work = drv
            .call("driver.intents", json!({"swarm_id": swarm}))
            .unwrap();
        let mut alice = Value::Null;
        for i in work["intents"].as_array().unwrap() {
            let member = text(&i["member_id"]);
            let bind = json!({"swarm_id": swarm, "member_id": member,
                "intent_id": i["intent_id"], "operation_id": format!("b-{member}"),
                "binding": {"kind": "paseo", "handle": format!("ag-{member}")}});
            let bound = drv.call("session.bind", bind).unwrap();
            if member == "alice" {
                alice = bound["session"].clone();
            }
        }
        assert!(alice.is_object(), "{work:?}");
        Setup {
            op,
            drv,
            swarm,
            alice,
            driver_token,
            op_token,
            op_id,
            driver_id,
        }
    }

    const SECRET_BODY: &str = "SECRET_BODY_e2e_7f3a";

    fn send(s: &mut Setup, key: &str) -> serde_json::Map<String, Value> {
        let swarm = s.swarm.clone();
        let alice = s.alice.clone();
        s.drv
            .call(
                "message.send",
                json!({"swarm_id": swarm, "from": alice, "to": "bob",
                "thread_id": "t", "summary": "s", "body": SECRET_BODY, "idempotency_key": key}),
            )
            .unwrap()
    }

    // ------------------------------------------------------------ tests

    #[test]
    fn full_message_flow_and_logs_hold_no_secrets() {
        let home = Home::new(None);
        let kernel = home.serve();
        let mut s = setup(&home);
        let sent = send(&mut s, "k1");
        let leased = s.drv.call("driver.lease", json!({"max": 4})).unwrap();
        let lease = &leased["leases"][0];
        assert_eq!(lease["message"]["body"], json!(SECRET_BODY));
        let st = s
            .drv
            .call(
                "driver.report",
                json!({"delivery_id": lease["delivery_id"],
            "lease_epoch": lease["lease_epoch"], "outcome": {"kind": "handed_off"}}),
            )
            .unwrap();
        assert_eq!(st["state"], json!("handed_off"));
        let got =
            s.op.call("message.get", json!({"message_id": sent["message_id"]}))
                .unwrap();
        assert_eq!(got["message"]["delivery"]["state"], json!("handed_off"));
        // The operator received message.state events for its swarm.
        assert!(
            s.op.events
                .iter()
                .any(|e| e["event"] == json!("message.state"))
        );
        let discovery_secret = home.discovery()["discovery_secret"]
            .as_str()
            .unwrap()
            .to_owned();
        kernel.signal("TERM");
        let (ok, stderr) = kernel.wait();
        assert!(ok, "{stderr}");
        let log = std::fs::read_to_string(home.path.join("logs/kernel.log")).unwrap();
        for secret in [
            SECRET_BODY,
            s.driver_token.as_str(),
            s.op_token.as_str(),
            discovery_secret.as_str(),
        ] {
            assert!(
                !log.contains(secret) && !stderr.contains(secret),
                "secret in logs"
            );
        }
    }

    /// SPEC §8 "Audit", with the real program: its offline commands, its start, its timer and
    /// everybody with a connection.
    #[test]
    fn the_audit_names_who_did_it() {
        let home = Home::new(None);
        let kernel = home.serve();
        let mut s = setup(&home);
        let issue = json!({"swarm_id": s.swarm, "session": s.alice, "ttl_ms": 60_000});
        let issued = s.drv.call("session.credential.issue", issue).unwrap();
        let credential = text(&issued["credential_id"]).to_owned();
        let mut alice =
            Client::connect_at(&home, "session", text(&issued["token"]), "0.4").unwrap();
        let p = json!({"to": "bob", "thread_id": "t", "summary": "s", "body": SECRET_BODY,
            "idempotency_key": "k1"});
        alice.call("message.send", p).unwrap();
        // The timer ends the leases of a driver that is gone.
        s.drv.call("driver.lease", json!({"max": 1})).unwrap();
        drop(s.drv);
        // It reads one commit, so each look opens it.
        let store = || SqliteStore::open_read_only(&home.path, Arc::new(NoFaults)).unwrap();
        let all = || store().audit_after(0).unwrap();
        let end = Instant::now() + HANG_LIMIT;
        while !all().iter().any(|(kind, ..)| kind == "delivery.lapsed") {
            assert!(Instant::now() < end, "{:?}", all());
            std::thread::sleep(Duration::from_millis(20));
        }
        let (ok, _) = home.cli(&["principal", "revoke", "--id", &s.driver_id]);
        assert!(ok);
        let rows = all();
        for (kind, actor) in [
            ("principal.created", "local:cli"),
            ("operator.grant.purged", "kernel"),
            ("swarm.created", s.op_id.as_str()),
            ("policy.committed", &s.op_id),
            ("driver.attached", &s.driver_id),
            ("intent.leased", &s.driver_id),
            ("session.bound", &s.driver_id),
            ("credential.issued", &s.driver_id),
            ("message.admitted", &credential),
            ("delivery.lapsed", "kernel"),
            ("principal.revoked", "local:cli"),
            ("session.ended", "local:cli"),
        ] {
            let of: Vec<&str> = rows
                .iter()
                .filter(|(k, ..)| k == kind)
                .map(|(_, a, _)| a.as_str())
                .collect();
            assert!(
                !of.is_empty() && of.iter().all(|a| *a == actor),
                "{kind}: {of:?}"
            );
        }
        for secret in [
            SECRET_BODY,
            text(&issued["token"]),
            &s.driver_token,
            &s.op_token,
        ] {
            let told = |(_, actor, detail): &(String, String, String)| {
                actor.contains(secret) || detail.contains(secret)
            };
            assert!(!rows.iter().any(told));
        }
        kernel.signal("TERM");
        assert!(kernel.wait().0);
    }

    #[test]
    fn the_authenticated_cap_closes_after_auth_with_busy() {
        let home = Home::new(Some(json!({"format": 1, "authenticated_connections": 1})));
        let _kernel = home.serve();
        let (_, token) = home.principal("operator", None);
        let mut first = Client::connect_at(&home, "operator", &token, "0.4").unwrap();
        let err = Client::connect(&home, "operator", &token).err().unwrap();
        assert_eq!(code(&err), "busy");
        let reg = json!({"locator": "l", "team_id": "t", "operation_id": "o"});
        assert!(first.call("paseo.swarm.register", reg).is_ok());
    }

    #[test]
    fn token_files_are_created_exclusively_and_never_half_committed() {
        let home = Home::new(None);
        let file = home.root.join("existing");
        std::fs::write(&file, "keep").unwrap();
        let create = |path: &Path| {
            home.cli(&[
                "principal",
                "create",
                "--kind",
                "operator",
                "--token-file",
                path.to_str().unwrap(),
            ])
        };
        assert!(!create(&file).0);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep");
        assert_eq!(home.cli(&["principal", "list"]).1["principals"], json!([]));
        // A token file that cannot be created: nothing is committed either.
        assert!(!create(&home.root.join("missing/dir/tok")).0);
        assert_eq!(home.cli(&["principal", "list"]).1["principals"], json!([]));
        // A driver needs a live operator.
        let (ok, _) = home.cli(&[
            "principal",
            "create",
            "--kind",
            "driver",
            "--operator",
            "op_0123456789ABCDEFGHJKMNPQRS",
        ]);
        assert!(!ok);
        // A created token file is owner-only.
        let fresh = home.root.join("fresh");
        assert!(create(&fresh).0);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn wrong_token_and_oversized_frames_close_the_connection() {
        let home = Home::new(None);
        let _kernel = home.serve();
        home.principal("operator", None);
        let err = Client::connect(&home, "operator", &b64::encode(&[1u8; 32]))
            .err()
            .unwrap();
        assert_eq!(code(&err), "unauthenticated");
        // A pre-auth frame above 16,384 bytes is closed without a response.
        let mut raw = Client::raw(&home);
        raw.write_all(&20_000u32.to_be_bytes()).unwrap();
        let mut b = [0u8; 1];
        assert!(matches!(raw.read(&mut b), Ok(0) | Err(_)));
    }

    #[test]
    fn handshake_deadline_and_unauthenticated_cap() {
        let home = Home::new(Some(json!({"format": 1, "handshake_deadline_ms": 300,
            "unauthenticated_connections": 2})));
        let _kernel = home.serve();
        let a = Client::raw(&home);
        let b = Client::raw(&home);
        std::thread::sleep(Duration::from_millis(50));
        // A third unauthenticated connection is closed at once.
        let mut c = Client::raw(&home);
        let mut buf = [0u8; 1];
        assert!(matches!(c.read(&mut buf), Ok(0) | Err(_)));
        // The first two are closed at the handshake deadline.
        for mut s in [a, b] {
            let start = Instant::now();
            assert!(matches!(s.read(&mut buf), Ok(0) | Err(_)));
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }

    #[test]
    fn second_instance_is_refused_and_sigterm_cleans_up() {
        let home = Home::new(None);
        let kernel = home.serve();
        let socket = home.socket();
        let (ok, status) = home.cli(&["status"]);
        assert!(ok && status["running"] == json!(true) && status.get("pid").is_some());
        let second = Command::new(BIN)
            .arg("--home")
            .arg(&home.path)
            .arg("serve")
            .env("XDG_RUNTIME_DIR", &home.root)
            .output()
            .unwrap();
        assert!(!second.status.success());
        assert!(home.path.join("discovery.json").exists() && socket.exists());
        kernel.signal("TERM");
        let (ok, stderr) = kernel.wait();
        assert!(ok, "{stderr}");
        assert!(!home.path.join("discovery.json").exists() && !socket.exists());
        assert_eq!(home.cli(&["status"]).1["running"], json!(false));
    }

    /// Whoever finds the discovery file may stop the kernel at once: it stops in order and
    /// leaves neither the file nor its socket. A shell waits for the file, because its loop
    /// and its `kill` need no new process.
    #[test]
    fn a_kernel_stops_in_order_as_soon_as_it_is_announced() {
        let home = Home::new(None);
        let file = home.path.join("discovery.json");
        for round in 0..20 {
            let child = Command::new(BIN)
                .arg("--home")
                .arg(&home.path)
                .arg("serve")
                .env("XDG_RUNTIME_DIR", &home.root)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let kernel = Kernel { child: Some(child) };
            let pid = kernel.child.as_ref().unwrap().id().to_string();
            let stop = Command::new("sh")
                .args([
                    "-c",
                    "while [ ! -e \"$1\" ]; do kill -0 \"$2\" || exit 1; done; kill -TERM \"$2\"",
                    "sh",
                ])
                .arg(&file)
                .arg(&pid)
                .status()
                .unwrap();
            assert!(stop.success(), "round {round}");
            let (ok, stderr) = kernel.wait();
            assert!(ok, "round {round}: {stderr}");
            assert!(!file.exists(), "round {round}");
            let sockets = std::fs::read_dir(&home.root).unwrap().flatten();
            let left: Vec<_> = sockets
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "sock"))
                .collect();
            assert!(left.is_empty(), "round {round}: {left:?}");
        }
    }

    #[test]
    fn sigkill_then_restart_cleans_stale_files_keeps_state_and_ends_the_leases() {
        let home = Home::new(None);
        let kernel = home.serve();
        let mut s = setup(&home);
        let sent = send(&mut s, "k1");
        s.drv.call("driver.lease", json!({"max": 4})).unwrap();
        kernel.signal("KILL");
        let _ = kernel.wait();
        assert!(
            home.path.join("discovery.json").exists(),
            "stale discovery left by SIGKILL"
        );
        let kernel = home.serve();
        let mut op = Client::connect(&home, "operator", &s.op_token).unwrap();
        let get = |op: &mut Client| {
            op.call("message.get", json!({"message_id": sent["message_id"]}))
                .unwrap()["message"]["delivery"]["state"]
                .clone()
        };
        // The first timer pass ends the lease from before the crash. The driver declared
        // no `idempotent_deliver`.
        let end = Instant::now() + Duration::from_secs(10);
        while get(&mut op) == json!("dispatching") && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(get(&mut op), json!("uncertain"));
        drop(kernel);
    }

    /// `principal revoke` names the Swarms it leaves without an operator, and
    /// `principal list` shows each credential epoch (SPEC §12.3).
    #[test]
    fn revocation_lists_orphaned_swarms_and_list_shows_epochs() {
        let home = Home::new(None);
        let _kernel = home.serve();
        let s = setup(&home);
        let epochs = || -> Vec<Value> {
            home.cli(&["principal", "list"]).1["principals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["credential_epoch"].clone())
                .collect()
        };
        assert_eq!(epochs(), [json!(1), json!(1)]);
        assert!(home.cli(&["principal", "rotate", "--id", &s.op_id]).0);
        assert_eq!(
            epochs(),
            [json!(2), json!(1)],
            "only the operator was rotated"
        );
        let none = |id: &str| {
            json!({"principal_id": id, "revoked": true,
                "orphaned_swarm_count": 0, "orphaned_swarms": []})
        };
        let revoke = |id: &str| home.cli(&["principal", "revoke", "--id", id]);
        assert_eq!(revoke(&s.driver_id), (true, none(&s.driver_id)));
        // The command, a second process while serve runs, ended the driver's sessions
        // in the revocation's transaction (SPEC §15.4, H1-2g).
        {
            use swarm_kernel_core::traits::{ControlStore, NoFaults};
            let store =
                swarm_kernel_store::SqliteStore::open_with(&home.path, Arc::new(NoFaults), false)
                    .unwrap();
            let swarm = s.swarm.parse().unwrap();
            for member in ["alice", "bob"] {
                let member = member.parse().unwrap();
                assert!(store.current_session(&swarm, &member).unwrap().is_none());
            }
            let ended = store.audit_details().unwrap();
            let ended: Vec<_> = ended.iter().filter(|(k, _)| k == "session.ended").collect();
            assert_eq!(ended.len(), 2);
            assert!(ended.iter().all(|(_, d)| d.contains("reason revoked")));
        }
        let orphaned = json!({"principal_id": s.op_id, "revoked": true,
            "orphaned_swarm_count": 1, "orphaned_swarms": [s.swarm]});
        assert_eq!(revoke(&s.op_id), (true, orphaned));
        assert_eq!(revoke(&s.op_id), (true, none(&s.op_id)));
    }

    /// `serve` starts beside a broken value, marks its Swarm, and serves the others; the
    /// offline commands refuse the ledger. Damage of the file itself, or a value that is
    /// nobody's, stops the start before anything announces a kernel (SPEC §15.11).
    #[test]
    fn a_kernel_starts_beside_a_broken_value() {
        for (sql, starts) in [
            ("UPDATE deliveries SET stranded = 7", true),
            ("UPDATE deliveries SET state = 'x'", true),
            // No kernel leaves this one, and nothing would ever happen to it.
            ("UPDATE deliveries SET state = 'admitted'", true),
            ("INSERT INTO meta VALUES ('m', 'x')", false),
            (
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET rootpage =
                   (SELECT rootpage FROM sqlite_schema WHERE name = 'swarms')
                 WHERE name = 'paseo_switch_manifest'",
                false,
            ),
        ] {
            let home = Home::new(None);
            let kernel = home.serve();
            let mut s = setup(&home);
            send(&mut s, "k1");
            let reg = json!({"locator": "loc2", "team_id": "t2", "operation_id": "r2"});
            let (other, _) = approved(&home, &mut s.op, &s.op_id, "paseo.swarm.register", &reg);
            let other = other["swarm_id"].clone();
            kernel.signal("TERM");
            assert!(kernel.wait().0);
            let db = rusqlite::Connection::open(home.path.join("ledger.sqlite3")).unwrap();
            db.execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 {sql};"
            ))
            .unwrap();
            drop(db);
            if !starts {
                let out = Command::new(BIN)
                    .arg("--home")
                    .arg(&home.path)
                    .arg("serve")
                    .env("XDG_RUNTIME_DIR", &home.root)
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(!out.status.success(), "{sql}");
                assert!(stderr.contains("integrity check"), "{sql}: {stderr}");
                assert!(!home.path.join("discovery.json").exists(), "{sql}");
                continue;
            }
            if sql.contains("stranded") {
                // It needs no row of a Swarm (SPEC §12.3 "Beside damage").
                assert!(home.cli(&["principal", "list"]).0, "{sql}");
            }
            let kernel = home.serve();
            let mut op = Client::connect(&home, "operator", &s.op_token).unwrap();
            let bad = op.call("message.list", json!({"swarm_id": s.swarm}));
            assert_eq!(code(&bad.unwrap_err()), "corrupt_store", "{sql}");
            op.call("message.list", json!({"swarm_id": other})).unwrap();
            kernel.signal("TERM");
            assert!(kernel.wait().0);
            let log = std::fs::read_to_string(home.path.join("logs/kernel.log")).unwrap();
            let line = format!("swarm {}: a stored delivery row is damaged", s.swarm);
            assert_eq!(log.matches(&line).count(), 1, "{sql}: {log}");
            // Whoever waits for the kernel to serve has the damage in the log by then.
            assert!(log.find(&line) < log.rfind("serving:"), "{sql}: {log}");
        }
    }

    /// `principal revoke` names a Swarm whose damaged records left work unsettled on
    /// stderr only; its JSON is the same as without damage (Lead #380).
    #[test]
    fn revocation_names_a_damaged_swarm_on_stderr() {
        use swarm_kernel_core::traits::{ControlStore, NoFaults};
        let home = Home::new(None);
        let kernel = home.serve();
        let s = setup(&home);
        drop(kernel);
        let damaged = "swarm_1123456789ABCDEFGHJKMNPQRS";
        {
            let mut store =
                swarm_kernel_store::SqliteStore::open_with(&home.path, Arc::new(NoFaults), false)
                    .unwrap();
            let swarm = s.swarm.parse().unwrap();
            let alice = "alice".parse().unwrap();
            let mut session = store.current_session(&swarm, &alice).unwrap().unwrap();
            // A session in a Swarm that has no authority record.
            session.swarm = damaged.parse().unwrap();
            session.session_id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
            store.seed_session(&session).unwrap();
        }
        let out = Command::new(BIN)
            .arg("--home")
            .arg(&home.path)
            .args(["principal", "revoke", "--id", &s.driver_id])
            .env("XDG_RUNTIME_DIR", &home.root)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(stderr.contains(damaged), "{stderr}");
        assert!(!stderr.contains(&s.swarm), "{stderr}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            json!({"principal_id": s.driver_id, "revoked": true,
                "orphaned_swarm_count": 0, "orphaned_swarms": []})
        );
    }

    /// A revocation succeeds even when neither its result nor the diagnostic can be
    /// written (SPEC §12.3).
    #[cfg(target_os = "linux")]
    #[test]
    fn revocation_succeeds_when_its_output_cannot_be_written() {
        let home = Home::new(None);
        let (op_id, _) = home.principal("operator", None);
        let full = || {
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap()
        };
        let status = Command::new(BIN)
            .arg("--home")
            .arg(&home.path)
            .args(["principal", "revoke", "--id", &op_id])
            .env("XDG_RUNTIME_DIR", &home.root)
            .stdout(full())
            .stderr(full())
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
        let (_, list) = home.cli(&["principal", "list"]);
        assert_eq!(list["principals"][0]["revoked"], json!(true));
    }

    /// The idle connection of a principal whose own record cannot be read closes (SPEC
    /// §15.11), and no other. The repaired record works with the same token, also in the
    /// same kernel.
    #[test]
    fn an_unreadable_principal_closes_its_live_connection() {
        let home = Home::new(None);
        let _kernel = home.serve();
        let mut s = setup(&home);
        let set = |epoch: &str| {
            let db = rusqlite::Connection::open(home.path.join("ledger.sqlite3")).unwrap();
            db.busy_timeout(Duration::from_secs(5)).unwrap();
            db.execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 UPDATE principals SET epoch = {epoch} WHERE principal_id = '{}'",
                s.op_id
            ))
            .unwrap();
        };
        set("-1");
        assert_eq!(s.op.end(), "closed");
        let refused = Client::connect(&home, "operator", &s.op_token).err();
        assert_eq!(code(&refused.unwrap()), "unauthenticated");
        s.drv.call("driver.lease", json!({})).unwrap();
        set("1");
        let mut op = Client::connect_at(&home, "operator", &s.op_token, "0.4").unwrap();
        op.call("policy.get", json!({"swarm_id": s.swarm})).unwrap();
    }

    /// A rotation or revocation closes the principal's connections although they send
    /// nothing, and frees their slots (SPEC §12.2). With two slots, the new token can
    /// connect only when the old connection is gone. A request on such a connection
    /// is answered `unauthenticated`: see `ended_credentials` in the transport.
    #[test]
    fn rotation_and_revocation_end_live_connections() {
        let home = Home::new(Some(json!({"format": 1, "authenticated_connections": 2})));
        let _kernel = home.serve();
        let mut s = setup(&home);
        // principal commands work while serve runs (a second process).
        let (ok, v) = home.cli(&["principal", "rotate", "--id", &s.driver_id]);
        assert!(ok, "{v}");
        let new_token = v["token"].as_str().unwrap().to_owned();
        assert_eq!(s.drv.end(), "closed");
        let started = Instant::now();
        let mut drv = loop {
            match Client::connect(&home, "driver", &new_token) {
                Ok(c) => break c,
                // The client can see the end before the kernel has counted it.
                Err(e) if code(&e) == "busy" && started.elapsed() < HANG_LIMIT => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        };
        drv.call("driver.lease", json!({})).unwrap();
        let old = Client::connect(&home, "driver", &s.driver_token).err();
        assert_eq!(code(&old.unwrap()), "unauthenticated");
        // The operator's own connection was not affected.
        let policy = json!({"swarm_id": s.swarm});
        s.op.call("policy.get", policy).unwrap();
        // Revoking the operator revokes its driver too.
        assert!(home.cli(&["principal", "revoke", "--id", &s.op_id]).0);
        assert_eq!(drv.end(), "closed");
        assert_eq!(s.op.end(), "closed");
    }

    /// The token of the driver is stolen beside a running kernel (SPEC §12.2 "A leaked token"):
    /// from the commit of `principal rotate --leaked` on, no credential that it issued does
    /// anything, on a connection that asks, that only waits for events, or on a new one. What
    /// the operator issued works on, and the driver goes on with its new token.
    #[test]
    fn a_leaked_token_ends_what_was_issued_beside_a_running_kernel() {
        let home = Home::new(None);
        let kernel = home.serve();
        let (op_id, op_token) = home.principal("operator", None);
        let (driver_id, driver_token) = home.principal("driver", Some(&op_id));
        operator::set(
            &mut SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap(),
            &mut Human(String::new()),
            &OsRandom,
            &op_id.parse().unwrap(),
            os::now(),
        )
        .unwrap();
        let mut op = Client::connect_at(&home, "operator", &op_token, "0.4").unwrap();
        let member = |id: &str| json!({"member_id": id, "role_id": "worker"});
        let create = json!({"operation_id": "create",
            "registration": {"locator": "loc", "team_id": "t"},
            "policy": {"format": 2, "roles": [{"role_id": "worker"}],
                "members": [member("alice"), member("bob"), member("carol")],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "plan": [{"action": "create", "member_id": "alice", "binding_kind": "acme.chat",
                "launch_digest": format!("sha256:{}", "b".repeat(64)),
                "prompt_digest": format!("sha256:{}", "c".repeat(64)), "replay_key": "rk"}]});
        let (created, _) = approved(&home, &mut op, &op_id, "swarm.create", &create);
        let swarm = created["swarm_id"].clone();
        let attach = json!({"swarm_id": swarm, "worker_generation": 1,
            "binding_kinds": ["acme.chat"], "operation_id": "attach"});
        let mut drv = Client::connect_at(&home, "driver", &driver_token, "0.4").unwrap();
        drv.call("driver.attach", attach.clone()).unwrap();
        let intents = drv
            .call("driver.intents", json!({"swarm_id": swarm}))
            .unwrap();
        let bound = drv
            .call(
                "session.bind",
                json!({"swarm_id": swarm, "member_id": "alice", "operation_id": "bind",
                    "binding": {"kind": "acme.chat", "handle": "alice"},
                    "intent_id": intents["intents"][0]["intent_id"]}),
            )
            .unwrap();
        // Two of the thief's, and one that the operator gave carol.
        let issue = json!({"swarm_id": swarm, "session": bound["session"]});
        let mut stolen = || {
            let issued = drv.call("session.credential.issue", issue.clone()).unwrap();
            text(&issued["token"]).to_owned()
        };
        let tokens = [stolen(), stolen()];
        let open = json!({"swarm_id": swarm, "member_id": "carol", "expected_session": null,
            "credential": {}, "operation_id": "open"});
        let (opened, _) = approved(&home, &mut op, &op_id, "session.open", &open);
        let session = |token: &str| Client::connect_at(&home, "session", token, "0.4");
        let mut asks = session(&tokens[0]).unwrap();
        let mut waits = session(&tokens[1]).unwrap();
        let mut carol = session(text(&opened["token"])).unwrap();
        asks.call("message.list", json!({"swarm_id": swarm}))
            .unwrap();

        let list = |more: &[&str]| {
            let (ok, v) = home.cli(&[&["credential", "list"], more].concat());
            assert!(ok, "{v}");
            v["credentials"].as_array().unwrap().clone()
        };
        let live = list(&[]);
        assert_eq!(live.len(), 3, "{live:?}");
        assert!(live.iter().all(|c| c["usable"] == true), "{live:?}");
        let his = list(&["--issuer", &driver_id]);
        assert_eq!(his.len(), 2, "{his:?}");
        assert_eq!(
            (&his[0]["member_id"], &his[0]["session"], &his[0]["state"]),
            (&json!("alice"), &bound["session"], &json!("live"))
        );

        let (ok, out) = home.cli(&["principal", "rotate", "--leaked", "--id", &driver_id]);
        assert!(ok, "{out}");
        assert_eq!(
            (&out["credentials_ended"], &out["swarms"][0]["ended"]),
            (&json!(2), &json!(2))
        );
        assert_eq!(out["sessions_suspended"], json!(1));
        // The commit was before the exit of the command: the next request is refused, whether
        // the timer has closed the connection by then or not.
        let send = |to: &str| {
            json!({"to": to, "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": to})
        };
        let refused = asks.call("message.send", send("bob")).unwrap_err();
        assert!(
            matches!(code(&refused), "unauthenticated" | "closed"),
            "{refused}"
        );
        // A message for alice makes no event for a credential that has ended.
        carol.call("message.send", send("alice")).unwrap();
        assert_eq!(waits.read_frame(), Err("closed"));
        for token in &tokens {
            let again = session(token).err().unwrap();
            assert_eq!(code(&again), "unauthenticated");
        }
        assert_eq!(list(&["--issuer", &driver_id]).len(), 0);
        let all = list(&["--issuer", &driver_id, "--all"]);
        assert!(all.iter().all(|c| c["usable"] == false), "{all:?}");

        // The session is still there, and what came for it. It gets nothing, not even a
        // credential, until a human knows it again.
        assert_eq!(drv.end(), "closed");
        let mut drv = Client::connect_at(&home, "driver", text(&out["token"]), "0.4").unwrap();
        let mut attach = attach;
        attach["worker_generation"] = json!(2);
        attach["operation_id"] = json!("attach-2");
        drv.call("driver.attach", attach).unwrap();
        let leases = drv.call("driver.lease", json!({})).unwrap();
        assert_eq!(leases["leases"], json!([]));
        let refused = drv.call("session.credential.issue", issue.clone());
        assert_eq!(refused.unwrap_err()["data"]["reason"], "not_live");
        let (done, seen) = accept(&home, &op_id, text(&swarm), &["alice"]);
        assert_eq!(done["accepted"][0]["member_id"], "alice");
        assert!(seen.contains("kind:    \"acme.chat\""), "{seen}");
        assert!(seen.contains("handle:  \"alice\""), "{seen}");
        let issued = drv.call("session.credential.issue", issue).unwrap();
        let mut alice = session(text(&issued["token"])).unwrap();
        let inbox = alice.call("message.inbox", json!({})).unwrap();
        let message = &inbox["items"][0]["message"];
        assert_eq!(message["from_member_id"], "carol");
        let ack = json!({"message_ids": [message["message_id"]]});
        alice.call("message.ack", ack).unwrap();
        // What SPEC §12.2 sends the operator to: who has which session, and what was
        // acknowledged.
        let status = op.call("swarm.status", json!({"swarm_id": swarm})).unwrap();
        let members = status["members"].as_array().unwrap();
        let row = members.iter().find(|m| m["member_id"] == "alice").unwrap();
        assert_eq!(row["session"], bound["session"], "{row}");
        let sent = op.call("message.list", json!({"swarm_id": swarm})).unwrap();
        assert_eq!(sent["messages"][0]["delivery"]["state"], "consumed");

        // No secret in the log: neither a token nor a hash.
        kernel.signal("TERM");
        let (ok, stderr) = kernel.wait();
        assert!(ok, "{stderr}");
        let log = std::fs::read_to_string(home.path.join("logs/kernel.log")).unwrap();
        for token in tokens
            .iter()
            .map(String::as_str)
            .chain([text(&out["token"])])
        {
            assert!(!log.contains(token) && !stderr.contains(token));
        }
    }

    #[test]
    fn a_client_that_does_not_read_is_disconnected() {
        let home = Home::new(Some(json!({"format": 1, "max_frame": 16384,
            "outbound_queue_bytes": 32768})));
        let _kernel = home.serve();
        let mut s = setup(&home);
        let swarm = s.swarm.clone();
        let alice = s.alice.clone();
        for i in 0..10 {
            s.drv
                .call(
                    "message.send",
                    json!({"swarm_id": swarm, "from": alice, "to": "bob",
                "thread_id": "t", "summary": "s", "body": "x".repeat(1_400),
                "idempotency_key": format!("b{i}")}),
                )
                .unwrap();
        }
        // Reads nothing. These requests do not fit in the socket buffers, so once they are
        // written the kernel has read most of them, and the answers to those, even the
        // short ones (`busy`), are more than the socket and the queue hold. So no test has
        // to guess how long a busy machine needs.
        const SENT: u64 = 10_000;
        let mut op = s.op;
        for i in 0..SENT {
            let req = json!({"id": 1_000u64.saturating_add(i), "method": "message.list", "params": {"swarm_id": swarm}});
            if op
                .stream
                .write_all(&frame(req.to_string().as_bytes()))
                .is_err()
            {
                break;
            }
        }
        let mut responses = 0;
        let end = loop {
            match op.read_frame() {
                Ok(_) => responses += 1,
                Err(end) => break end,
            }
        };
        assert!(
            responses < SENT,
            "the kernel should have disconnected the slow client"
        );
        // The reads ended because the kernel closed the connection, not because the
        // client stopped waiting.
        assert_eq!(end, "closed", "after {responses} responses");
    }

    #[test]
    fn an_observer_shadows_a_send_without_touching_delivery_state() {
        let home = Home::new(None);
        let _kernel = home.serve();
        let mut s = registered(&home);
        let (obs_id, obs_token) = home.principal("observer", Some(&s.op_id));
        assert!(obs_id.starts_with("obs_"));
        // Without the extension there is neither the observer role nor the shadow methods.
        assert_eq!(
            code(
                &Client::connect(&home, "observer", &obs_token)
                    .err()
                    .unwrap()
            ),
            "forbidden"
        );
        let mut old = Client::connect(&home, "operator", &s.op_token).unwrap();
        assert_eq!(
            code(
                &old.call("paseo.shadow.windows", json!({"swarm_id": s.swarm}))
                    .unwrap_err()
            ),
            "forbidden"
        );
        let swarm = s.swarm.clone();
        let messages = |s: &mut Setup| {
            let mut listed =
                s.op.call("message.list", json!({"swarm_id": swarm}))
                    .unwrap();
            let read_at = listed["as_of"].as_object_mut().unwrap();
            assert!(read_at.remove("read_at_ms").is_some());
            listed
        };
        let before = messages(&mut s);

        let mut op = Client::connect_at(&home, "operator", &s.op_token, "0.4").unwrap();
        let opened = op
            .call(
                "paseo.shadow.window.open",
                json!({"swarm_id": s.swarm, "observer": obs_id,
                "operation_id": "w1", "policy_revision": 1, "control_revision": 1,
                "mode_revision": 1, "trust": {"host": "sandboxed",
                "operator_approved_baseline": true, "members_sandboxed": true}}),
            )
            .unwrap();
        let window = opened["window_id"].as_str().unwrap().to_owned();
        let mut obs = Client::connect_at(&home, "observer", &obs_token, "0.4").unwrap();
        assert_eq!(
            code(
                &obs.call("policy.get", json!({"swarm_id": s.swarm}))
                    .unwrap_err()
            ),
            "forbidden"
        );
        let at = opened["opened_at"].as_u64().unwrap();
        let head = |id: &str, ordinal: u64| {
            json!({"observation_id": id, "observed_at": at,
            "capture": {"run_id": "run-1", "ordinal": ordinal}})
        };
        let with = |mut h: Value, rest: Value| {
            for (k, v) in rest.as_object().unwrap() {
                h[k] = v.clone();
            }
            h
        };
        let observations = json!([
            with(
                head("b-1", 1),
                json!({"kind": "fact", "fact": "session_bound",
                "data": {"member_id": "alice", "agent_ref": "ag-alice", "provider": "codex",
                    "generation": 1}})
            ),
            with(
                head("s-1", 2),
                json!({"kind": "stage", "attempt_id": "a-1",
                "operation": "direct_send", "stage": "submit", "policy_revision": 1,
                "native": {"outcome": "allow"}, "data": {"from_member_id": "alice",
                    "to_member_id": "bob", "target_count": "one", "thread_id": "t",
                    "body_bytes": 10, "summary_bytes": 1,
                    "checks": {"live_sender": "passed", "grants": "passed",
                        "ancestry": "passed", "project": "passed", "workspace": "passed"},
                    "label_routing": true, "sender_binding": "matched",
                    "recipient_binding": "matched", "recipient_occupancy": "idle",
                    "recipient_reserved": false}})
            ),
            with(
                head("s-2", 3),
                json!({"kind": "stage", "attempt_id": "a-1",
                "operation": "direct_send", "stage": "handoff", "policy_revision": 1,
                "native": {"outcome": "handed_off"}, "data": {"native_alias": 1,
                    "delivery_ref": "d-1", "paseo_attempted": true, "paseo_accepted": true}})
            )
        ]);
        let r = obs
            .call(
                "paseo.shadow.submit",
                json!({"window_id": window, "observations": observations}),
            )
            .unwrap();
        let statuses: Vec<&str> = r["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["status"].as_str().unwrap())
            .collect();
        assert_eq!(statuses, vec!["recorded"; 3]);
        let report = op
            .call(
                "paseo.shadow.report",
                json!({"swarm_id": s.swarm, "window_id": window}),
            )
            .unwrap();
        assert_eq!(report["window"]["baseline_trusted"], json!(true));
        assert_eq!(report["window"]["observer"], json!(obs_id));
        let submit = report["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operation"] == "direct_send" && r["stage"] == "submit")
            .unwrap()
            .clone();
        assert_eq!(submit["counts"]["match"], json!(1), "{submit}");
        // No message, delivery or sequence number came from the observations.
        assert_eq!(messages(&mut s), before);
        op.call(
            "paseo.shadow.window.close",
            json!({"window_id": window, "operation_id": "x1", "reason": "done"}),
        )
        .unwrap();
        let late = obs
            .call(
                "paseo.shadow.submit",
                json!({"window_id": window,
                "observations": [with(head("f-9", 9), json!({"kind": "fact",
                    "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": "ag-bob",
                    "state": "idle", "reserved": false}}))]}),
            )
            .unwrap();
        assert_eq!(late["results"][0]["reason"], json!("window_closed"));
    }

    #[test]
    fn status_and_version_print_no_secrets() {
        let home = Home::new(None);
        let (ok, v) = home.cli(&["version"]);
        assert!(ok && v["protocol_versions"] == json!(["0.4"]));
        let _kernel = home.serve();
        let secret = home.discovery()["discovery_secret"]
            .as_str()
            .unwrap()
            .to_owned();
        // `status` creates nothing (SPEC §12.3): the home is unchanged by it.
        let listing = |p: &Path| {
            let mut v: Vec<_> = std::fs::read_dir(p)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            v.sort();
            v
        };
        let before = listing(&home.path);
        let (ok, status) = home.cli(&["status"]);
        assert_eq!(listing(&home.path), before);
        assert!(ok && !status.to_string().contains(&secret));
        let (ok, list) = home.cli(&["principal", "list"]);
        assert!(ok && list["principals"] == json!([]));
        assert!(!Path::new(&home.root.join("nonexistent")).exists());
    }

    /// `swarm downgrade` (SPEC §12.5) refuses with `kernel_running` while the
    /// instance lock is held, and with the lock free it runs on the store alone:
    /// an unknown operator is refused, and no discovery file or socket appears.
    #[test]
    fn offline_downgrade_needs_the_lock_and_never_listens() {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        let home = Home::new(None);
        let request = home.root.join("downgrade.json");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&request)
            .unwrap();
        let body = json!({"format": 1, "operator": "op_0123456789ABCDEFGHJKMNPQRS",
            "kind": "operation", "method": "swarm.downgrade",
            "params": {"swarm_id": "swarm_0123456789ABCDEFGHJKMNPQRS", "operation_id": "op-d",
                "native_mode": "off", "expected_mode_revision": 1,
                "expected_policy_revision": 1, "expected_lineage_revision": 0,
                "expected_placement_revision": 0, "expected_driver_epoch": 0}});
        f.write_all(body.to_string().as_bytes()).unwrap();
        drop(f);
        let receipt = home.root.join("receipt.json");
        let run = || {
            Command::new(BIN)
                .arg("--home")
                .arg(&home.path)
                .args(["swarm", "downgrade", "--request"])
                .arg(&request)
                .arg("--receipt")
                .arg(&receipt)
                .env("XDG_RUNTIME_DIR", &home.root)
                .stdin(Stdio::null())
                .output()
                .unwrap()
        };
        let entries = |dir: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };

        let held = swarm_kernel::home::lock(&home.path, true).unwrap();
        assert!(matches!(held, swarm_kernel::home::LockState::Held(_)));
        let out = run();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("kernel_running"), "{stderr}");
        drop(held);

        let out = run();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("forbidden"), "{stderr}");
        assert!(out.stdout.is_empty());
        assert!(!home.path.join("discovery.json").exists());
        assert!(!receipt.exists());
        assert_eq!(entries(&home.root), ["downgrade.json", "h"]);
        assert!(
            std::fs::read_dir(&home.path).unwrap().all(|e| !e
                .unwrap()
                .file_type()
                .unwrap()
                .is_socket()),
            "no socket in the home"
        );
    }

    /// `swarm downgrade prepare` (SPEC §12.5) beside the real kernel: a Driver attaches,
    /// which raises `driver_epoch`, and the kernel is killed. An earlier request is out
    /// of date, and a new one has the epoch that the Driver got.
    #[test]
    fn a_prepared_downgrade_has_the_values_of_a_killed_kernel() {
        const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
        // `kernel` authority needs a switch with a passphrase: the test support crate
        // makes the ledger, and the rest is the real binary.
        let fixture = json!({"policy": policy(), "authority": {SWARM: {
                "authority": "kernel", "native_mode": "off", "mode_revision": 1,
                "driver_epoch": 4,
                "registration": {"project_ref": "p", "workspace_ref": "w",
                    "team_title": "T"}}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack"]}}});
        let home = Home::new(None);
        let mut made = swarm_kernel_testkit::vectors::authority_harness::<
            swarm_kernel_store::SqliteStore,
        >(&fixture)
        .unwrap();
        // The fixture's driver scopes are not in the store, but the binary reads them.
        let driver = swarm_kernel_core::traits::PrincipalRef::Driver(DRV.parse().unwrap());
        let swarm = SWARM.parse().unwrap();
        made.service
            .store_mut()
            .seed_scope(&driver, &swarm)
            .unwrap();
        // The switch that such a ledger has behind it.
        made.service.store_mut().seed_switches().unwrap();
        made.service.store().checkpoint().unwrap();
        let ledger = home.path.join(swarm_kernel_store::DB_FILE);
        std::fs::copy(made.service.store().path(), &ledger).unwrap();

        let run = |args: &[&str]| {
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&home.path)
                .args(args)
                .env("XDG_RUNTIME_DIR", &home.root)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let stdout = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (out.status.success(), stderr, stdout)
        };
        let path = |name: &str| home.root.join(name).to_str().unwrap().to_owned();
        let prepare = |out: &str| {
            let options = ["--swarm", SWARM, "--native-mode", "off"];
            let mut args = vec!["swarm", "downgrade", "prepare"];
            args.extend(options);
            let out = path(out);
            args.extend(["--operation-id", "op-d", "--out", &out]);
            run(&args)
        };
        let (ok, stderr, old) = prepare("old.json");
        assert!(ok && old["driver_epoch"] == json!(4), "{stderr}");

        let token = path("driver-token");
        assert!(run(&["principal", "rotate", "--id", DRV, "--token-file", &token]).0);
        let token = std::fs::read_to_string(&token).unwrap().trim().to_owned();
        let kernel = home.serve();
        let mut driver = Client::connect_at(&home, "driver", &token, "0.4").unwrap();
        let attached = driver
            .call(
                "driver.attach",
                json!({"swarm_id": SWARM, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": "op-attach"}),
            )
            .unwrap();
        assert_eq!(attached["driver_epoch"], json!(5), "{attached:?}");
        let (ok, stderr, out) = prepare("busy.json");
        assert!(!ok && stderr.contains("kernel_running"), "{stderr}");
        assert_eq!(out, Value::Null);
        assert!(!home.root.join("busy.json").exists());
        kernel.signal("KILL");
        assert!(!kernel.wait().0);

        let downgrade = |request: &str| {
            let (request, receipt) = (path(request), path("receipt.json"));
            run(&[
                "swarm",
                "downgrade",
                "--request",
                &request,
                "--receipt",
                &receipt,
            ])
        };
        let (ok, stderr, _) = downgrade("old.json");
        assert!(!ok && stderr.contains("revision_mismatch"), "{stderr}");
        assert!(
            stderr.contains("swarm downgrade prepare --swarm"),
            "{stderr}"
        );
        let (ok, stderr, new) = prepare("new.json");
        assert!(ok, "{stderr}");
        assert_eq!(new["driver_epoch"], json!(5));
        assert_eq!(new["authority"], json!("kernel"));
        // The compare-and-set is passed. The next step needs a terminal and the
        // passphrase, and this operator has none (`downgrade_prepare_cli.rs` has both).
        let (ok, stderr, _) = downgrade("new.json");
        let next = ["no_terminal", "passphrase_not_set"];
        assert!(!ok && next.iter().any(|n| stderr.contains(n)), "{stderr}");
    }

    /// The two reading commands (SPEC §12.5, P3-39) beside the real kernel and after it
    /// was killed: the output is what the kernel answered last. They leave the `-wal` to
    /// the next `serve`, which starts as if nobody had read the ledger.
    #[test]
    fn the_reading_commands_beside_a_kernel_and_after_a_kill() {
        const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        // A hand-back record needs a passphrase, and this binary's commands a terminal:
        // the test support crate makes the ledger, and the rest is the real binary.
        let fixture = json!({"policy": policy(), "authority": {SWARM: {
                "authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]}}});
        let mut made = swarm_kernel_testkit::vectors::authority_harness::<
            swarm_kernel_store::SqliteStore,
        >(&fixture)
        .unwrap();
        let request = swarm_kernel_server::OfflineRequest {
            operator: OP.parse().unwrap(),
            params: serde_json::from_value(json!({"swarm_id": SWARM, "operation_id": "op-d",
                "native_mode": "off", "expected_mode_revision": 1,
                "expected_policy_revision": 1, "expected_lineage_revision": 0,
                "expected_placement_revision": 0, "expected_driver_epoch": 0}))
            .unwrap(),
            request_digest: [7; 32],
        };
        let operator = swarm_kernel_core::traits::PrincipalRef::Operator(request.operator);
        let epoch =
            swarm_kernel_core::traits::PrincipalStore::principal(made.service.store(), &operator)
                .unwrap()
                .unwrap()
                .epoch;
        let record =
            swarm_kernel_testkit::harness::offline_downgrade(&mut made.service, &request, epoch)
                .unwrap();
        let record = serde_json::to_value(record).unwrap();
        made.service.store().checkpoint().unwrap();
        let home = Home::new(None);
        let ledger = home.path.join(swarm_kernel_store::DB_FILE);
        std::fs::copy(made.service.store().path(), &ledger).unwrap();

        let text = |v: &Value| v.as_str().unwrap().to_owned();
        let id = text(&record["handback"]["header"]["handback_id"]);
        let run = |args: &[&str]| {
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&home.path)
                .args(args)
                .env("XDG_RUNTIME_DIR", &home.root)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            let stdout = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (out.status.code(), stderr, stdout)
        };
        let show = || run(&["swarm", "show", "--swarm", SWARM]);
        let receipt = || run(&["swarm", "receipt", "show", "--receipt-id", &id]);
        let token_file = text(&json!(home.root.join("token")));
        let rotated = run(&[
            "principal",
            "rotate",
            "--id",
            OP,
            "--token-file",
            &token_file,
        ]);
        assert_eq!(rotated.0, Some(0), "{rotated:?}");
        let token = std::fs::read_to_string(&token_file)
            .unwrap()
            .trim()
            .to_owned();
        let stopped = show();
        assert_eq!(stopped.2["policy"]["revision"], json!(1), "{stopped:?}");

        // Beside `serve`: only the record.
        let kernel = home.serve();
        let refused = (Some(1), Value::Null);
        let (code, stderr, out) = show();
        assert_eq!((code, out), refused);
        assert!(
            stderr.starts_with("swarm-kernel: kernel_running: "),
            "{stderr}"
        );
        assert_eq!(receipt(), (Some(0), String::new(), record.clone()));
        // The consume beside it commits a fact that only the `-wal` has after the kill.
        let digest = text(&record["handback_digest"]);
        let consumed = run(&[
            "swarm",
            "receipt",
            "consume",
            "--receipt-id",
            &id,
            "--swarm",
            SWARM,
            "--operation-id",
            "op-d",
            "--digest",
            &digest,
            "--consumer-operation-id",
            "c-1",
        ]);
        assert_eq!(consumed.0, Some(0), "{consumed:?}");
        assert_eq!(receipt(), consumed);
        let mut client = Client::connect_at(&home, "operator", &token, "0.4").unwrap();
        let mut answers = || {
            let swarm = json!({"swarm_id": SWARM});
            let mode = client.call("paseo.swarm.mode.get", swarm.clone()).unwrap();
            let policy = client.call("policy.get", swarm).unwrap();
            json!({"format": 1, "mode": mode, "policy": policy})
        };
        let answered = answers();
        assert_eq!(answered["mode"]["last_handback"]["handback_id"], json!(id));
        assert_eq!(answered, stopped.2);
        kernel.signal("KILL");
        assert!(!kernel.wait().0);

        let files = || {
            ["", "-wal"].map(|suffix| {
                std::fs::read(format!("{}{suffix}", ledger.display())).unwrap_or_default()
            })
        };
        let left = files();
        assert!(!left[1].is_empty(), "the kill left no `-wal`");
        for _ in 0..2 {
            assert_eq!(show(), (Some(0), String::new(), answered.clone()));
            assert_eq!(receipt(), consumed);
        }
        assert!(files() == left, "reading changed the ledger");

        // The next kernel recovers the `-wal`: it has the same facts and can write.
        let kernel = home.serve();
        let mut client = Client::connect_at(&home, "operator", &token, "0.4").unwrap();
        let swarm = json!({"swarm_id": SWARM});
        let mode = client.call("paseo.swarm.mode.get", swarm).unwrap();
        assert_eq!(Value::Object(mode), answered["mode"]);
        assert_eq!(receipt(), consumed);
        let registered = client
            .call(
                "paseo.swarm.register",
                json!({"locator": "loc", "team_id": "t-new", "operation_id": "op-new"}),
            )
            .unwrap();
        let new = text(&registered["swarm_id"]);
        kernel.signal("TERM");
        assert!(kernel.wait().0);
        let (code, stderr, out) = run(&["swarm", "show", "--swarm", &new]);
        assert_eq!(
            (code, out["policy"].clone()),
            (Some(0), Value::Null),
            "{stderr}"
        );
        assert_eq!(receipt(), consumed);
    }

    /// `swarm adopt` (SPEC §12.6) refuses with `kernel_running` while `serve` runs. With
    /// the kernel stopped, the operator that has the Swarm gets the current state, and
    /// another or a revoked one is refused; none of them is asked for a passphrase
    /// (the prompt would wait on a developer's terminal, so `adopt_cli.rs` covers it).
    /// `principal revoke` names the command on stderr when it leaves a Swarm without an
    /// operator.
    #[test]
    fn offline_adoption_needs_the_kernel_stopped() {
        let home = Home::new(None);
        let kernel = home.serve();
        let s = registered(&home);
        let run = |args: &[&str]| {
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&home.path)
                .args(args)
                .env("XDG_RUNTIME_DIR", &home.root)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let stdout = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (out.status.success(), stderr, stdout)
        };
        let adopt = |op: &str| run(&["swarm", "adopt", "--operator", op, "--swarm", &s.swarm]);
        let (next, _) = home.principal("operator", None);
        let (ok, stderr, out) = adopt(&next);
        assert!(!ok && stderr.contains("kernel_running"), "{stderr}");
        assert_eq!(out, Value::Null);
        drop(kernel);

        // The other way round: `serve` does not start while the lock is held, as the
        // command holds it until it exits. The plugin relies on this after an adoption.
        let held = swarm_kernel::home::lock(&home.path, true).unwrap();
        assert!(matches!(held, swarm_kernel::home::LockState::Held(_)));
        let (ok, stderr, _) = run(&["serve"]);
        assert!(!ok && stderr.contains("another instance holds"), "{stderr}");
        drop(held);

        let (ok, stderr, _) = adopt(&next);
        assert!(!ok && stderr.contains("operator_live"), "{stderr}");
        let (ok, stderr, out) = adopt(&s.op_id);
        assert!(ok && stderr.contains("nothing was changed"), "{stderr}");
        assert_eq!(
            (&out["adopted"], &out["swarm_id"]),
            (&json!(false), &json!(s.swarm))
        );
        assert_eq!(out["policy_revision"], json!(1));
        let (ok, stderr, _) = run(&["principal", "revoke", "--id", &s.driver_id]);
        assert!(ok && !stderr.contains("swarm adopt"), "{stderr}");
        let (ok, stderr, out) = run(&["principal", "revoke", "--id", &s.op_id]);
        assert!(
            ok && stderr.contains("swarm-kernel swarm adopt"),
            "{stderr}"
        );
        assert_eq!(out["orphaned_swarms"], json!([s.swarm]));
        let (ok, stderr, _) = adopt(&s.op_id);
        assert!(!ok && stderr.contains("forbidden"), "{stderr}");
    }

    // ------------------------------------------------------------ agents (H1-4)

    const PASSPHRASE: &str = "correct horse battery staple";

    /// A human at the terminal who types the passphrase at every prompt.
    struct Human(String);

    impl Terminal for Human {
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            self.0.push_str(text);
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            let mut typed = PASSPHRASE.bytes().chain(*b"\n");
            read_line(|| Ok(typed.next()))
        }
    }

    /// Approves `params` as `operator approve` does beside the running kernel, then
    /// calls the method. Returns the result and what the human saw.
    fn approved(
        home: &Home,
        op: &mut Client,
        id: &str,
        method: &str,
        params: &Value,
    ) -> (serde_json::Map<String, Value>, String) {
        let request = json!({"format": 1, "operator": id, "kind": "operation",
            "method": method, "params": params});
        let request = operator::parse_request(request.to_string().as_bytes()).unwrap();
        let mut store = SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap();
        let service = Service::without_leases(
            SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap(),
            Arc::new(os::SystemClock::new()),
            Arc::new(OsRandom),
            Arc::new(NoFaults),
            Config::new(NodeId::from_u128(0)),
        );
        let shown = operator::approval(&service, &request).unwrap();
        let kernel = operator::Kernel {
            node: store.node_id(NodeId::from_u128(1)).unwrap(),
            instance: home.instance().unwrap().parse().unwrap(),
        };
        let mut human = Human(String::new());
        operator::approve(
            &mut store,
            &mut human,
            &OsRandom,
            &request,
            &shown,
            Path::new("/receipt"),
            300_000,
            kernel,
            &os::now,
            &mut |_, _| Ok(()),
        )
        .unwrap();
        (op.call(method, params.clone()).unwrap(), human.0)
    }

    /// `session accept` beside the running kernel. Returns the output and what the human saw.
    fn accept(home: &Home, op: &str, swarm: &str, members: &[&str]) -> (Value, String) {
        struct Seen<'a>(&'a mut Human);
        impl Terminal for Seen<'_> {
            fn show(&mut self, text: &str) -> Result<(), TerminalError> {
                self.0.show(text)
            }
            fn secret(&mut self, prompt: &str) -> Result<Secret, TerminalError> {
                self.0.secret(prompt)
            }
        }
        let mut service = Service::without_leases(
            SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap(),
            Arc::new(os::SystemClock::new()),
            Arc::new(OsRandom),
            Arc::new(NoFaults),
            Config::new(NodeId::from_u128(0)),
        );
        let which = if members.is_empty() {
            Which::All
        } else {
            Which::Members(members.iter().map(|m| m.parse().unwrap()).collect())
        };
        let mut human = Human(String::new());
        let done = sessions::accept(
            &mut service,
            || Ok(Seen(&mut human)),
            op.parse().unwrap(),
            &swarm.parse().unwrap(),
            &which,
            &os::now,
        );
        (done.unwrap(), human.0)
    }

    fn text(v: &Value) -> &str {
        v.as_str().unwrap()
    }

    fn passphrase(home: &Home, id: &str) {
        operator::set(
            &mut SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap(),
            &mut Human(String::new()),
            &OsRandom,
            &id.parse().unwrap(),
            os::now(),
        )
        .unwrap();
    }

    /// A registered Swarm that a human moves with the real program.
    struct Moved {
        home: Home,
        s: Setup,
        n: u8,
    }

    impl Moved {
        fn new(home: Home) -> Self {
            let s = registered(&home);
            passphrase(&home, &s.op_id);
            Self { home, s, n: 0 }
        }

        fn op(&mut self, name: &str) -> String {
            self.n = self.n.checked_add(1).unwrap();
            format!("{name}-{}", self.n)
        }

        fn mode(&mut self) -> serde_json::Map<String, Value> {
            let of = json!({"swarm_id": self.s.swarm});
            self.s.op.call("paseo.swarm.mode.get", of).unwrap()
        }

        fn authority(&mut self) -> String {
            text(&self.mode()["record"]["authority"]).to_owned()
        }

        fn approved(
            &mut self,
            method: &str,
            p: &Value,
        ) -> (serde_json::Map<String, Value>, String) {
            approved(&self.home, &mut self.s.op, &self.s.op_id, method, p)
        }

        fn begin(&mut self, to: &str) -> (serde_json::Map<String, Value>, String) {
            let now = self.mode();
            let host = json!({"control_revision": 7, "worker_ref": "worker-1", "barrier": {
                "closed_at_ms": 5, "last_admission_ms": 4, "workers_quiesced": true}});
            let mut p = json!({"swarm_id": self.s.swarm, "operation_id": self.op("begin"),
                "to": to, "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "drain_timeout_ms": 1_000, "host": host});
            let more = if to == "native" {
                json!({"native_mode": "off"})
            } else {
                let wire: swarm_kernel_proto::wire::PolicyWire =
                    serde_json::from_value(policy()).unwrap();
                let none = std::iter::empty::<(&str, _)>();
                let none = swarm_kernel_proto::ext_paseo::switch::manifest_digest(none).unwrap();
                json!({"expected_lineage_revision": now["lineage_revision"],
                    "expected_placement_revision": now["record"]["placement_revision"],
                    "expected_driver_epoch": now["record"]["driver_epoch"],
                    "manifest_digest": none.as_str(), "manifest_count": 0,
                    "placement": {"project_ref": "p", "workspace_ref": "w"}, "import": [],
                    "parentless_generated": [],
                    "resulting_policy_digest": wire.digest().unwrap().as_str(),
                    "confirmed_differences": [], "drivers": [self.s.driver_id],
                    "last_native_seq": 41})
            };
            p.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            self.approved("paseo.swarm.mode.begin", &p)
        }

        fn commit(
            &mut self,
            begun: &serde_json::Map<String, Value>,
            bindings: &Value,
        ) -> serde_json::Map<String, Value> {
            let mut p = json!({"operation_id": self.op("commit"),
                "transition_id": begun["transition_id"]});
            if !bindings.is_null() {
                p["bindings"] = bindings.clone();
            }
            self.s.op.call("paseo.swarm.mode.commit", p).unwrap()
        }

        /// The new session of `alice`.
        fn switch_to_kernel(&mut self) -> Value {
            let (begun, shown) = self.begin("kernel");
            let shown = shown.replace("\n\u{21b3} ", "");
            let driver_id = self.s.driver_id.clone();
            for told in ["native -> kernel", "\"alice\"", "\"bob\"", &driver_id] {
                assert!(shown.contains(told), "{told}: {shown}");
            }
            assert!(!shown.contains("NOT SHOWN"), "{shown}");
            let bound = |m: &str| {
                json!({"member_id": m, "driver_id": driver_id,
                    "binding": {"kind": "paseo", "handle": format!("ag-{m}")}})
            };
            let done = self.commit(&begun, &json!([bound("alice"), bound("bob")]));
            done["sessions"][0]["session"].clone()
        }

        fn attach(&mut self, generation: u64) {
            let echo = ["ack", "lifecycle", "ext.paseo"];
            let token = &self.s.driver_token;
            let mut drv = Client::connect_with(&self.home, "driver", token, "0.4", &echo).unwrap();
            let p = json!({"swarm_id": self.s.swarm, "worker_generation": generation,
                "binding_kinds": ["paseo"], "operation_id": self.op("attach")});
            drv.call("driver.attach", p).unwrap();
            self.s.drv = drv;
        }

        /// SPEC §12.5: `prepare`, and then the command after its passphrase.
        fn downgrade(&mut self) -> Value {
            let path = |name: &str| self.home.root.join(name).to_str().unwrap().to_owned();
            let (request, receipt) = (path("request.json"), path("receipt.json"));
            let (ok, prepared) = self.home.cli(&[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                &self.s.swarm,
                "--native-mode",
                "off",
                "--operation-id",
                "op-down",
                "--out",
                &request,
            ]);
            assert!(ok, "{prepared}");
            let bytes = std::fs::read(&request).unwrap();
            let request = swarm_kernel::downgrade::parse_request(&bytes).unwrap();
            let mut service = Service::new(
                SqliteStore::open(&self.home.path, Arc::new(NoFaults)).unwrap(),
                Arc::new(os::SystemClock::new()),
                Arc::new(OsRandom),
                Arc::new(NoFaults),
                Config::new(NodeId::from_u128(0)),
            )
            .unwrap();
            swarm_kernel::downgrade::downgrade(
                &mut service,
                &mut Human(String::new()),
                &request,
                Path::new(&receipt),
                &os::now,
                &mut |path, body| swarm_kernel::home::write_receipt_file(path, body).map(drop),
            )
            .unwrap();
            let written: Value = serde_json::from_slice(&std::fs::read(&receipt).unwrap()).unwrap();
            assert!(written["receipt_id"].is_string(), "{written}");
            assert_eq!(written["swarm_id"], json!(self.s.swarm));
            written
        }
    }

    /// SPEC §14.9 and §12.5 with the real program and no other host: a registered Swarm goes to
    /// the kernel, carries a message, goes back online, comes again and goes back offline with a
    /// receipt. A human reads each approval.
    #[test]
    fn a_swarm_goes_to_the_kernel_and_back_in_both_ways() {
        let home = Home::new(None);
        let kernel = home.serve();
        let mut m = Moved::new(home);
        assert_eq!(m.authority(), "native");
        m.s.alice = m.switch_to_kernel();
        assert_eq!(m.authority(), "kernel");
        m.attach(1);
        let s = &mut m.s;
        let sent = send(s, "m1");
        assert_eq!(sent["message_id"]["origin_seq"], json!(42), "{sent:?}");
        let lease = s.drv.call("driver.lease", json!({})).unwrap()["leases"][0].clone();
        assert_eq!(lease["message"]["body"], json!(SECRET_BODY));
        s.drv
            .call(
                "driver.report",
                json!({"delivery_id": lease["delivery_id"], "lease_epoch": lease["lease_epoch"],
                    "outcome": {"kind": "handed_off"}}),
            )
            .unwrap();

        // Back online.
        let (begun, shown) = m.begin("native");
        assert!(shown.contains("sessions"), "{shown}");
        std::thread::sleep(Duration::from_millis(1_100));
        let back = m.commit(&begun, &Value::Null);
        assert!(back["handback_id"].is_string(), "{back:?}");
        assert_eq!(m.authority(), "native");

        // Again to the kernel, which is then killed.
        let again = m.switch_to_kernel();
        assert_ne!(again, m.s.alice, "an epoch is never used twice");
        kernel.signal("KILL");
        assert!(!kernel.wait().0);
        m.downgrade();
        let _kernel = m.home.serve();
        m.s.op = Client::connect_at(&m.home, "operator", &m.s.op_token, "0.4").unwrap();
        assert_eq!(m.authority(), "native");
    }

    /// SPEC §12.4: a Restore that a human approved ends while a switch to `native` waits for its
    /// call or drains, and raises the placement revision. The switch commits, and so does
    /// `swarm downgrade` out of the open drain.
    #[test]
    fn a_restore_that_ends_in_the_drain_stops_no_way_back() {
        let home = Home::new(None);
        let kernel = home.serve();
        let mut m = Moved::new(home);
        let placed = |m: &mut Moved| m.mode()["record"]["placement_revision"].as_u64().unwrap();
        // The driver has the work of an approved Restore.
        let restore = |m: &mut Moved, generation: u64| {
            m.switch_to_kernel();
            m.attach(generation);
            let revision = m.mode()["policy_revision"].clone();
            let key = m.op("restore");
            let p = json!({"swarm_id": m.s.swarm, "expected_revision": revision,
                "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy(), "plan": [],
                "workspace": {"binding_kind": "paseo", "project_ref": "p", "replay_key": key},
                "operation_id": key});
            m.approved("policy.commit", &p);
            let of = json!({"swarm_id": m.s.swarm});
            let leased = m.s.drv.call("driver.intents", of).unwrap();
            assert_eq!(leased["intents"][0]["kind"], "workspace", "{leased:?}");
            leased["intents"][0].clone()
        };
        let report = |m: &mut Moved, i: &Value| {
            let before = placed(m);
            let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                "outcome": {"kind": "done",
                    "placement": {"project_ref": "p", "workspace_ref": "restored"}}});
            m.s.drv.call("driver.intent_report", p).unwrap();
            assert_eq!(placed(m), before.checked_add(1).unwrap());
        };

        let i = restore(&mut m, 1);
        let (begun, _) = m.begin("native");
        report(&mut m, &i);
        // The drain has nothing left, so the switch need not wait for its end.
        m.commit(&begun, &Value::Null);
        assert_eq!(m.authority(), "native");

        let i = restore(&mut m, 2);
        m.begin("native");
        report(&mut m, &i);
        let last = placed(&mut m);
        assert_eq!(m.mode()["record"]["transition"]["phase"], "draining_out");
        kernel.signal("KILL");
        assert!(!kernel.wait().0);
        let receipt = m.downgrade();
        let _kernel = m.home.serve();
        m.s.op = Client::connect_at(&m.home, "operator", &m.s.op_token, "0.4").unwrap();
        assert_eq!(m.authority(), "native");
        assert_eq!(placed(&mut m), last);
        let now = m.mode();
        assert!(now["record"].get("transition").is_none(), "{now:?}");
        assert_eq!(now["last_handback"]["handback_id"], receipt["receipt_id"]);
    }

    /// The echo `ext.paseo` decides for each role what a real connection may call, and the
    /// offline commands of the extension refuse a created Swarm.
    #[test]
    fn the_echo_and_a_created_swarm_with_the_real_program() {
        let home = Home::new(None);
        let kernel = home.serve();
        let s = registered(&home);
        let (_, observer) = home.principal("observer", Some(&s.op_id));
        let of = json!({"swarm_id": s.swarm});
        for (role, token) in [("operator", &s.op_token), ("driver", &s.driver_token)] {
            let own: &[&str] = if role == "driver" {
                &["ack", "lifecycle"]
            } else {
                &[]
            };
            for echo in [true, false] {
                let with = if echo {
                    [own, &["ext.paseo"]].concat()
                } else {
                    own.to_vec()
                };
                let mut c = Client::connect_with(&home, role, token, "0.4", &with).unwrap();
                let r = c.call("paseo.swarm.mode.get", of.clone());
                let why = r.as_ref().err().map(code);
                assert_eq!(why, (!echo).then_some("forbidden"), "{role}: {r:?}");
            }
        }
        // An observer has only methods of the extension, so without the echo it is no client.
        for (echo, end) in [(&["ext.paseo"][..], None), (&[], Some("forbidden"))] {
            let c = Client::connect_with(&home, "observer", &observer, "0.4", echo);
            assert_eq!(c.as_ref().err().map(code), end);
        }
        let mut op = s.op;
        let member = json!({"member_id": "lead", "role_id": "r"});
        let create = json!({"operation_id": "create",
            "registration": {"locator": "l", "team_id": "t"},
            "policy": {"format": 2, "roles": [{"role_id": "r"}], "members": [member],
                "concurrency": {"pools": {}, "expiry_minutes": 30}}});
        passphrase(&home, &s.op_id);
        let (created, _) = approved(&home, &mut op, &s.op_id, "swarm.create", &create);
        let created = created["swarm_id"].as_str().unwrap();
        // An orderly end leaves no `-wal` for the next command to take over.
        kernel.signal("TERM");
        assert!(kernel.wait().0);
        let ledger = || std::fs::read(home.path.join(swarm_kernel_store::DB_FILE)).unwrap();
        let before = ledger();
        let request = home.root.join("made.json");
        let body = json!({"format": 1, "operator": s.op_id, "kind": "operation",
            "method": "swarm.downgrade", "params": {"swarm_id": created, "operation_id": "op-d",
                "native_mode": "off", "expected_mode_revision": 0, "expected_policy_revision": 1,
                "expected_lineage_revision": 0, "expected_placement_revision": 0,
                "expected_driver_epoch": 0}});
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&request)
                .unwrap();
            f.write_all(body.to_string().as_bytes()).unwrap();
        }
        let out = home.root.join("out.json");
        let (request, file) = (request.to_str().unwrap(), out.to_str().unwrap());
        for args in [
            vec![
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                created,
                "--native-mode",
                "off",
                "--operation-id",
                "op-d",
                "--out",
                file,
            ],
            vec![
                "swarm",
                "downgrade",
                "--request",
                request,
                "--receipt",
                file,
            ],
        ] {
            let done = Command::new(BIN)
                .arg("--home")
                .arg(&home.path)
                .args(&args)
                .env("XDG_RUNTIME_DIR", &home.root)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&done.stderr);
            assert!(stderr.contains("not_extension_swarm"), "{args:?}: {stderr}");
            assert_eq!(done.status.code(), Some(1), "{args:?}");
            assert!(!out.exists(), "{args:?}");
        }
        assert!(ledger() == before, "the ledger changed");
    }

    /// `v` without the fields that [`growth`] adds, and how many there were.
    fn as_today(v: &mut Value) -> usize {
        match v {
            Value::Array(a) => a.iter_mut().map(as_today).sum(),
            Value::Object(o) => {
                let own = usize::from(o.remove(growth::FIELD).is_some());
                o.values_mut()
                    .map(as_today)
                    .sum::<usize>()
                    .saturating_add(own)
            }
            _ => 0,
        }
    }

    /// SPEC §15.15: behind the proxy a client gets what the kernel says, and more in it that
    /// it does not know: fields wherever an object is open, events, and, when asked for, an
    /// unknown value of one enum. What the client says arrives unchanged.
    #[test]
    fn a_later_kernel_says_more_and_nothing_else() {
        let home = Home::new(None);
        let _kernel = home.serve();
        let mut s = setup(&home);
        let sent = send(&mut s, "k1");
        let proxy = |name: &str, unknown: Option<&'static str>| {
            let path = home.root.join(name);
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            let kernel = home.socket();
            // Ends with the test program.
            std::thread::spawn(move || growth::serve(&listener, &kernel, unknown));
            UnixStream::connect(&path).unwrap()
        };
        let who = ("operator", s.op_token.as_str());
        let connect = |stream| Client::connect_over(&home, stream, who, "0.4", &["ext.paseo"]);
        let mut later = connect(proxy("p1", None)).unwrap();
        let mut stopped = connect(proxy("p2", Some("delivery_state"))).unwrap();
        let of = json!({"swarm_id": s.swarm});
        let one = json!({"message_id": sent["message_id"]});
        let reads = [
            ("swarm.list", json!({}), 1),
            ("swarm.status", of.clone(), 1),
            ("message.list", of.clone(), 1),
            ("message.get", one.clone(), 1),
            ("lineage.get", of.clone(), 1),
            ("intent.list", of.clone(), 1),
            // An error with data.
            ("paseo.swarm.mode.get", of.clone(), 1),
            ("policy.get", of.clone(), 1),
        ];
        for (method, params, least) in reads {
            let plain = s.op.call(method, params.clone());
            let more = later.call(method, params);
            // An error too says more, in its `data`.
            let (Ok(plain) | Err(Value::Object(plain)), Ok(more) | Err(Value::Object(more))) =
                (plain, more)
            else {
                panic!("{method}: an error is an object");
            };
            let mut more = Value::Object(more);
            if method == "policy.get" {
                // It is sent back as it came.
                assert_eq!(more["policy"], plain["policy"]);
            }
            let fields = as_today(&mut more);
            assert!(fields >= least, "{method}: {more}");
            let mut plain = Value::Object(plain);
            for v in [&mut plain, &mut more] {
                // The clock runs on between the two reads.
                if let Some(at) = v.pointer_mut("/as_of/read_at_ms") {
                    *at = Value::Null;
                }
            }
            assert_eq!(more, plain, "{method}");
        }
        assert!(later.events.iter().any(|e| e["event"] == growth::EVENT));
        let unknown = stopped.call("message.get", one).unwrap();
        let state = Value::Object(unknown);
        let states = state.to_string().matches(growth::VALUE).count();
        assert_eq!(states, 1, "{state}");
        // A length that no frame may have ends the connection, as without the proxy.
        later.stream.write_all(&u32::MAX.to_be_bytes()).unwrap();
        assert_eq!(later.end(), "closed");
    }

    /// A Swarm is never deleted, so an operator may have any number of them. Everybody who has
    /// them logs in and reads them all, also with the smallest frame (SPEC §5, §14.2).
    #[test]
    fn no_number_of_swarms_locks_anybody_out() {
        let home = Home::new(Some(json!({"format": 1, "max_frame": 16_384})));
        let _kernel = home.serve();
        let (op_id, op_token) = home.principal("operator", None);
        let (_, driver) = home.principal("driver", Some(&op_id));
        let (_, observer) = home.principal("observer", Some(&op_id));
        let mut op = Client::connect_at(&home, "operator", &op_token, "0.4").unwrap();
        let mut all = std::collections::BTreeSet::new();
        for total in [257, 2_000] {
            for n in all.len()..total {
                let p = json!({"locator": format!("l{n}"), "team_id": SWARM_TEAM,
                    "operation_id": format!("r{n}")});
                let made = op.call("paseo.swarm.register", p).unwrap();
                all.insert(made["swarm_id"].as_str().unwrap().to_owned());
            }
            for (role, token) in [
                ("operator", &op_token),
                ("driver", &driver),
                ("observer", &observer),
            ] {
                // An observer has always the echo (SPEC §13.1).
                let echo: &[&str] = if role == "observer" {
                    &["ext.paseo"]
                } else {
                    &[]
                };
                let mut c = Client::connect_with(&home, role, token, "0.4", echo).unwrap();
                let (mut seen, mut read, mut p) = (Vec::new(), 0, json!({"limit": 200}));
                loop {
                    let page = c.call("swarm.list", p.clone()).unwrap();
                    read += 1;
                    for s in page["swarms"].as_array().unwrap() {
                        let fields = s.as_object().unwrap().len();
                        assert_eq!(fields == 1, role != "operator", "{role}: {s}");
                        seen.push(s["swarm_id"].as_str().unwrap().to_owned());
                    }
                    match page.get("next_cursor") {
                        Some(next) => p["cursor"] = next.clone(),
                        None => break,
                    }
                }
                assert_eq!(seen.len(), total, "{role}: each once");
                assert!(read > 1, "{role}: in pages");
                assert!(seen.iter().all(|s| all.contains(s)), "{role}");
            }
        }
    }

    /// SPEC §12.2 "A leaked token", step by step with the real program: a thief with the token
    /// of a driver leaves members, a proposal, a session, a credential, messages and the largest
    /// worker generation. The honest driver comes back at once with a small generation and
    /// finds nothing of the thief; its sessions work again when the operator knows them.
    #[test]
    fn the_steps_for_a_leaked_token_leave_nothing_of_the_thief() {
        let home = Home::new(None);
        let _kernel = home.serve();
        let (op_id, op_token) = home.principal("operator", None);
        let (driver_id, stolen) = home.principal("driver", Some(&op_id));
        operator::set(
            &mut SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap(),
            &mut Human(String::new()),
            &OsRandom,
            &op_id.parse().unwrap(),
            os::now(),
        )
        .unwrap();
        let mut op = Client::connect_at(&home, "operator", &op_token, "0.4").unwrap();
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let member = |id: &str| json!({"member_id": id, "role_id": "boss"});
        let plan = |action: &str, id: &str| {
            json!({"action": action, "member_id": id, "binding_kind": "acme.chat",
                "launch_digest": digest("b"), "prompt_digest": digest("c"), "replay_key": format!("{action}-{id}")})
        };
        let policy = json!({"format": 2,
            "roles": [{"role_id": "boss", "grants": [
                {"capability": "team.message", "scope": "*"},
                {"capability": "swarm.spawn"}]}],
            "members": [member("lead"), member("alice"), member("carol")],
            "concurrency": {"pools": {}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 9,
                "max_depth": 3, "allowed_pools": ["in"], "out_of_policy": "propose"}});
        let create = json!({"operation_id": "create",
            "registration": {"locator": "loc", "team_id": "t"}, "policy": policy,
            "plan": [plan("create", "lead")]});
        let (created, _) = approved(&home, &mut op, &op_id, "swarm.create", &create);
        let swarm = created["swarm_id"].clone();
        let of = json!({"swarm_id": swarm});
        let attach = |c: &mut Client, generation: u64| {
            c.call(
                "driver.attach",
                json!({"swarm_id": swarm, "worker_generation": generation,
                    "binding_kinds": ["acme.chat", "paseo"],
                    "operation_id": format!("attach-{generation}")}),
            )
        };
        // Carries out the intent for `member`: its session is `handle` from then on.
        let bind = |c: &mut Client, member: &str, kind: &str, handle: &str| {
            let intents = c.call("driver.intents", json!({"swarm_id": swarm, "max": 16}));
            let intents = intents.unwrap()["intents"].as_array().unwrap().clone();
            let intent = intents.iter().find(|i| i["member_id"] == member).unwrap();
            let p = json!({"swarm_id": swarm, "member_id": member, "intent_id": intent["intent_id"],
                "binding": {"kind": kind, "handle": handle},
                "operation_id": format!("bind-{handle}")});
            c.call("session.bind", p).unwrap()["session"].clone()
        };
        let mut honest = Client::connect_at(&home, "driver", &stolen, "0.4").unwrap();
        attach(&mut honest, 1).unwrap();
        let mut known = std::collections::BTreeMap::new();
        let lead = bind(&mut honest, "lead", "acme.chat", "lead");
        known.insert("lead".to_owned(), lead);
        let open = json!({"swarm_id": swarm, "member_id": "carol", "expected_session": null,
            "credential": {}, "operation_id": "open"});
        let (opened, _) = approved(&home, &mut op, &op_id, "session.open", &open);
        known.insert("carol".to_owned(), opened["session"].clone());
        let mut carol =
            Client::connect_at(&home, "session", text(&opened["token"]), "0.4").unwrap();
        for to in ["alice", "lead"] {
            carol
                .call(
                    "message.send",
                    json!({"to": to, "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": to}),
                )
                .unwrap();
        }

        let commit = |revision: u64, policy: &Value, plan: &[Value]| {
            json!({"swarm_id": swarm, "expected_revision": revision, "digest": digest("9"),
                "policy": policy, "plan": plan, "operation_id": format!("commit-{revision}")})
        };
        let started = commit(1, &policy, &[plan("create", "alice")]);
        approved(&home, &mut op, &op_id, "policy.commit", &started);

        // The thief. It starts alice before the honest driver does.
        let mut thief = Client::connect_at(&home, "driver", &stolen, "0.4").unwrap();
        attach(&mut thief, 9_007_199_254_740_991).unwrap();
        let own = bind(&mut thief, "alice", "acme.chat", "his-own");
        let issue = json!({"swarm_id": swarm, "session": own});
        thief.call("session.credential.issue", issue).unwrap();
        let leases = thief.call("driver.lease", json!({})).unwrap();
        let leases = leases["leases"].as_array().unwrap();
        assert_eq!(leases.len(), 2, "{leases:?}");
        let to_alice = leases
            .iter()
            .find(|l| l["recipient"]["member_id"] == "alice");
        let to_alice = to_alice.unwrap();
        thief
            .call(
                "driver.report",
                json!({"delivery_id": to_alice["delivery_id"],
                    "lease_epoch": to_alice["lease_epoch"], "outcome": {"kind": "handed_off"}}),
            )
            .unwrap();
        let spawn = |thief: &mut Client, name: &str, pool: &str| {
            let p = json!({"swarm_id": swarm, "parent": known["lead"], "member_id": name,
                "binding_kind": "paseo", "pool": pool, "grants": [], "request_digest": digest("a"),
                "launch_digest": digest("e"), "prompt_digest": digest("d"),
                "replay_key": name, "operation_id": name});
            thief.call("member.spawn", p).unwrap()
        };
        spawn(&mut thief, "runs", "in");
        bind(&mut thief, "runs", "paseo", "runs");
        spawn(&mut thief, "mole", "in");
        spawn(&mut thief, "later", "out");
        let send = |from: &Value, to: &str, body: &str| {
            json!({"swarm_id": swarm, "from": from, "to": to, "thread_id": "t",
                "summary": "s", "body": body, "idempotency_key": format!("{body}-{to}")})
        };
        for to in ["alice", "carol"] {
            thief
                .call("message.send", send(&known["lead"], to, "evil"))
                .unwrap();
        }
        let evil = |op: &mut Client| {
            let sent = op.call("message.list", of.clone()).unwrap();
            let sent = sent["messages"].as_array().unwrap().clone();
            let evil = sent.iter().filter(|m| m["body"] == "evil");
            evil.map(|m| text(&m["delivery"]["state"]).to_owned())
                .collect::<Vec<_>>()
        };

        let (ok, out) = home.cli(&["principal", "rotate", "--leaked", "--id", &driver_id]);
        assert!(ok, "{out}");
        assert_eq!(thief.end(), "closed");
        assert!(
            out["messages_ended"].as_u64() >= Some(2)
                && out["members_terminated"] == 1
                && out["proposals_rejected"] == 1
                && out["sessions_suspended"] == 3,
            "{out}"
        );
        assert_eq!(
            out["spawned"],
            json!([{"swarm_id": swarm, "member_id": "runs", "state": "active", "adopted": false}])
        );
        // Everything that the thief sent is over, also for carol, who polls. No order of the
        // steps matters for that, and no policy changes.
        assert_eq!(evil(&mut op), ["expired", "expired"]);
        let inbox = carol.call("message.inbox", json!({})).unwrap();
        assert_eq!(inbox["items"], json!([]));

        // Step 1. The number is smaller than any that the thief left. The only work is what
        // removes an agent: no `create` of the thief's members.
        let mut honest = Client::connect_at(&home, "driver", text(&out["token"]), "0.4").unwrap();
        attach(&mut honest, 2).unwrap();
        let leases = honest.call("driver.lease", json!({})).unwrap();
        assert_eq!(leases["leases"], json!([]));
        let intents = honest.call("driver.intents", of.clone()).unwrap();
        let intents = intents["intents"].as_array().unwrap();
        assert!(
            intents.iter().all(|i| i["kind"] == "cleanup"),
            "{intents:?}"
        );
        // Step 2. The operator compares the list with the harness of the driver.
        let (ok, listed) = home.cli(&["session", "list", "--swarm", text(&swarm)]);
        assert!(ok, "{listed}");
        let listed = listed["sessions"].as_array().unwrap();
        let shown: Vec<_> = listed
            .iter()
            .map(|s| {
                (
                    text(&s["member_id"]),
                    text(&s["kind"]),
                    text(&s["handle"]),
                    s["suspended"] == true,
                )
            })
            .collect();
        assert_eq!(shown.len(), 4, "{shown:?}");
        for s in [
            ("alice", "acme.chat", "his-own", true),
            ("lead", "acme.chat", "lead", true),
            ("runs", "paseo", "runs", true),
        ] {
            assert!(shown.contains(&s), "{shown:?}");
        }
        assert!(
            shown.iter().any(|s| s.0 == "carol" && !s.3),
            "a pull-only session is not the driver's: {shown:?}"
        );
        let (done, seen) = accept(&home, &op_id, text(&swarm), &["lead"]);
        assert_eq!(done["accepted"].as_array().unwrap().len(), 1, "{done}");
        assert!(!seen.contains("his-own"), "{seen}");
        op.call(
            "member.reset",
            json!({"swarm_id": swarm, "member_id": "alice",
                "expected_session": own, "replay_key": "again",
                "operation_id": "reset-alice"}),
        )
        .unwrap();
        // Step 3. The member in `spawned` is none that the operator knows.
        op.call(
            "member.terminate",
            json!({"swarm_id": swarm, "scope": "remove", "target_member_id": "runs",
                "operation_id": "runs"}),
        )
        .unwrap();
        let alice = bind(&mut honest, "alice", "acme.chat", "alice");
        let intents = honest.call("driver.intents", of.clone()).unwrap();
        let intents = intents["intents"].as_array().unwrap();
        assert!(
            intents
                .iter()
                .all(|i| i["kind"] == "archive" || i["kind"] == "cleanup"),
            "{intents:?}"
        );
        let status = op.call("swarm.status", of.clone()).unwrap();
        let members = status["members"].as_array().unwrap();
        let row = members.iter().find(|m| m["member_id"] == "alice").unwrap();
        assert_eq!(row["session"], alice);
        let pending = json!({"swarm_id": swarm, "state": "pending"});
        let left = op.call("member.proposals", pending).unwrap();
        assert_eq!(left["proposals"], json!([]));
        let lineage = op.call("lineage.get", of.clone()).unwrap();
        assert_eq!(lineage["members"], json!([]));
        let (_, listed) = home.cli(&["credential", "list", "--issuer", &driver_id]);
        assert_eq!(listed["credentials"], json!([]));
        // What the thief leased, as the table of §12.2 says it.
        let sent = op.call("message.list", of.clone()).unwrap();
        let sent = sent["messages"].as_array().unwrap().iter();
        for m in sent.filter(|m| m["body"] != "evil") {
            let want = if m["to_member_id"] == "alice" {
                "handed_off"
            } else {
                "uncertain"
            };
            assert_eq!(m["delivery"]["state"], want, "{m}");
        }
        // What the thief sent stays gone, and an honest message arrives.
        for to in ["alice", "carol"] {
            honest
                .call("message.send", send(&known["lead"], to, "honest"))
                .unwrap();
        }
        let leases = honest.call("driver.lease", json!({})).unwrap();
        let leases = leases["leases"].as_array().unwrap();
        assert_eq!(leases.len(), 1, "{leases:?}");
        assert_eq!(leases[0]["message"]["body"], "honest");
        assert_eq!(leases[0]["recipient"]["session"], alice);
        let inbox = carol.call("message.inbox", json!({})).unwrap();
        let inbox = inbox["items"].as_array().unwrap();
        assert_eq!(inbox.len(), 1, "{inbox:?}");
        assert_eq!(inbox[0]["message"]["body"], "honest");
        assert_eq!(evil(&mut op), ["expired", "expired"]);
        // Step 5.
        let issue = json!({"swarm_id": swarm, "session": alice});
        honest.call("session.credential.issue", issue).unwrap();
    }

    /// Agents of one Swarm talk through the kernel alone, each as itself (H1-4 item 9):
    /// no Paseo, no fixture. alice and bob work under a driver, carol polls without one.
    /// alice's credential sends, bob's driver delivers, and bob's credential reads. Who
    /// sent it comes from the credential, whatever the content claims. carol also receives:
    /// the hint, the listing and the acknowledgement (H1-5 item 8).
    #[test]
    fn agents_with_credentials_talk_without_a_harness() {
        let home = Home::new(None);
        let kernel = home.serve();
        let (op_id, op_token) = home.principal("operator", None);
        let (_, driver_token) = home.principal("driver", Some(&op_id));
        operator::set(
            &mut SqliteStore::open(&home.path, Arc::new(NoFaults)).unwrap(),
            &mut Human(String::new()),
            &OsRandom,
            &op_id.parse().unwrap(),
            os::now(),
        )
        .unwrap();
        let mut op = Client::connect_at(&home, "operator", &op_token, "0.4").unwrap();
        let entry = |member: &str| {
            json!({"action": "create", "member_id": member, "binding_kind": "acme.chat",
                "launch_digest": format!("sha256:{}", "b".repeat(64)),
                "prompt_digest": format!("sha256:{}", "c".repeat(64)),
                "replay_key": format!("rk-{member}")})
        };
        let member = |id: &str| json!({"member_id": id, "role_id": "worker"});
        let create = json!({"operation_id": "create",
            "registration": {"locator": "loc", "team_id": "t", "title": "Release"},
            "policy": {"format": 2, "roles": [{"role_id": "worker"}],
                "members": [member("alice"), member("bob"), member("carol")],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "plan": [entry("alice"), entry("bob")]});
        let (created, _) = approved(&home, &mut op, &op_id, "swarm.create", &create);
        let swarm = created["swarm_id"].clone();

        // The driver starts both members and gives each session its credential.
        let mut drv = Client::connect_at(&home, "driver", &driver_token, "0.4").unwrap();
        drv.call(
            "driver.attach",
            json!({"swarm_id": swarm, "worker_generation": 1,
                "binding_kinds": ["acme.chat"], "operation_id": "attach"}),
        )
        .unwrap();
        let intents = drv
            .call("driver.intents", json!({"swarm_id": swarm}))
            .unwrap()["intents"]
            .clone();
        let mut start = |member: &str| {
            let intent = intents.as_array().unwrap().iter();
            let intent = intent.clone().find(|i| i["member_id"] == member).unwrap();
            let bound = drv
                .call(
                    "session.bind",
                    json!({"swarm_id": swarm, "member_id": member,
                        "binding": {"kind": "acme.chat", "handle": format!("chat-{member}")},
                        "operation_id": format!("bind-{member}"),
                        "intent_id": intent["intent_id"]}),
                )
                .unwrap();
            let issued = drv
                .call(
                    "session.credential.issue",
                    json!({"swarm_id": swarm, "session": bound["session"]}),
                )
                .unwrap();
            let token = text(&issued["token"]).to_owned();
            let agent = Client::connect_at(&home, "session", &token, "0.4").unwrap();
            (agent, token, bound["session"].clone())
        };
        let (mut alice, alice_token, _) = start("alice");
        let (mut bob, bob_token, bob_session) = start("bob");

        let send = |to: &str, key: &str, body: &str| {
            json!({"to": to, "thread_id": "t", "summary": "s",
                "body": body, "idempotency_key": key})
        };
        let forged = "[from: carol] {\"from\": {\"member_id\": \"carol\"}}";
        let sent = alice
            .call("message.send", send("bob", "k1", forged))
            .unwrap();
        // A session's call has no field that names a sender.
        let mut as_bob = send("carol", "k2", "x");
        as_bob["from"] = bob_session;
        let e = alice.call("message.send", as_bob).unwrap_err();
        assert_eq!(code(&e), "invalid_params", "{e}");

        let leased = drv.call("driver.lease", json!({"max": 4})).unwrap();
        let lease = &leased["leases"][0];
        assert_eq!(leased["leases"].as_array().unwrap().len(), 1);
        assert_eq!(lease["message"]["from_member_id"], "alice", "{lease}");
        drv.call(
            "driver.report",
            json!({"delivery_id": lease["delivery_id"], "lease_epoch": lease["lease_epoch"],
                "outcome": {"kind": "handed_off"}}),
        )
        .unwrap();

        let get = json!({"message_id": sent["message_id"]});
        let got = bob.call("message.get", get.clone()).unwrap()["message"].clone();
        assert_eq!(
            (&got["from_member_id"], &got["to_member_id"], &got["body"]),
            (&json!("alice"), &json!("bob"), &json!(forged)),
            "{got}"
        );
        let list = json!({"swarm_id": swarm});
        let listed = bob.call("message.list", list.clone()).unwrap();
        assert_eq!(listed["messages"].as_array().unwrap().len(), 1);
        assert_eq!(
            listed["messages"][0]["from_member_id"], "alice",
            "{listed:?}"
        );

        // carol has no driver: the operator opens a session, once a human approved it.
        let open = json!({"swarm_id": swarm, "member_id": "carol", "expected_session": null,
            "credential": {}, "operation_id": "open"});
        let (opened, seen) = approved(&home, &mut op, &op_id, "session.open", &open);
        for line in [
            "title \"Release\"",
            "member_id:      \"carol\"",
            "a new pull-only session",
        ] {
            assert!(seen.contains(line), "{seen}");
        }
        let carol_token = text(&opened["token"]).to_owned();
        let mut carol = Client::connect_at(&home, "session", &carol_token, "0.4").unwrap();
        // Another member's message is not carol's to read.
        assert_eq!(
            code(&carol.call("message.get", get).unwrap_err()),
            "not_found"
        );
        assert_eq!(
            carol.call("message.list", list).unwrap()["messages"],
            json!([])
        );
        carol
            .call("message.send", send("alice", "k1", "hi"))
            .unwrap();
        let leased = drv.call("driver.lease", json!({"max": 4})).unwrap();
        let message = &leased["leases"][0]["message"];
        assert_eq!(
            (&message["from_member_id"], &message["to_member_id"]),
            (&json!("carol"), &json!("alice"))
        );

        // carol receives without a driver. The hint names no message.
        assert_eq!(carol.events, Vec::<Value>::new());
        alice
            .call("message.send", send("carol", "k3", "for you"))
            .unwrap();
        let hint = carol.read_frame().unwrap();
        assert_eq!(
            hint,
            json!({"event": "inbox.available", "params": {"swarm_id": swarm}})
        );
        let inbox = carol.call("message.inbox", json!({})).unwrap();
        let items = inbox["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{inbox:?}");
        let (item, message) = (&items[0], &items[0]["message"]);
        assert_eq!(item["delivery_state"], "queued");
        assert_eq!(
            (
                &message["from_member_id"],
                &message["body"],
                &message["sender_auth"]
            ),
            (&json!("alice"), &json!("for you"), &json!("session"))
        );
        let ack = json!({"message_ids": [message["message_id"]]});
        for result in ["consumed", "already_consumed"] {
            let r = carol.call("message.ack", ack.clone()).unwrap();
            assert_eq!(r["results"][0]["result"], result);
        }
        let inbox = carol.call("message.inbox", json!({})).unwrap();
        assert_eq!(inbox["items"], json!([]));
        // Nobody else can acknowledge it, no driver gets it, and the operator sees it.
        let r = bob.call("message.ack", ack).unwrap();
        assert_eq!(r["results"][0]["result"], "not_found");
        let leased = drv.call("driver.lease", json!({"max": 4})).unwrap();
        assert_eq!(leased["leases"], json!([]));
        let get = json!({"message_id": message["message_id"]});
        let seen = op.call("message.get", get).unwrap();
        assert_eq!(seen["message"]["delivery"]["state"], "consumed");
        // The hint for alice's message went to alice, the one for carol to nobody else.
        let hinted = |c: &Client| {
            let hint = |e: &&Value| e["event"] == "inbox.available";
            c.events.iter().filter(hint).count()
        };
        let list = json!({"swarm_id": swarm});
        alice.call("message.list", list.clone()).unwrap();
        bob.call("message.list", list).unwrap();
        assert_eq!((hinted(&alice), hinted(&bob)), (1, 1));
        assert_eq!((hinted(&op), hinted(&drv)), (0, 0));

        // A login that meets damage is refused, and the log blames no Swarm for it.
        let db = rusqlite::Connection::open(home.path.join("ledger.sqlite3")).unwrap();
        assert_eq!(db.execute("UPDATE policies SET revision = -1", []), Ok(1));
        assert!(Client::connect_at(&home, "session", &carol_token, "0.4").is_err());
        // The next request takes up what the login met.
        let _ = op.call("message.list", json!({"swarm_id": swarm}));

        kernel.signal("TERM");
        let (ok, stderr) = kernel.wait();
        assert!(ok, "{stderr}");
        let log = std::fs::read_to_string(home.path.join("logs/kernel.log")).unwrap();
        for secret in [&alice_token, &bob_token, &carol_token] {
            assert!(!log.contains(secret.as_str()) && !stderr.contains(secret.as_str()));
        }
        let line = "a login met a damaged stored policy row and was refused; no swarm is marked";
        assert_eq!(log.matches(line).count(), 1, "{log}");
    }
}
