//! What the tests of the real `swarm-kernel` program share: a throwaway kernel home, the
//! program in it, and a client on its socket (SPEC §3, §5, §11).
#![allow(dead_code, reason = "each test binary uses a part")]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use swarm_kernel_proto::b64;
use swarm_kernel_proto::handshake::{HelloParams, HelloResult, transcript, verify_proof};
use swarm_kernel_testkit::growth;
use swarm_kernel_testkit::schema::handshake_faults;

/// Stores the switch that left the authority of `swarm` as it is, in place of an earlier one.
pub fn store_its_switch(db: &rusqlite::Connection, swarm: &str) {
    db.execute(
        "INSERT OR REPLACE INTO paseo_swarm_transitions (transition_id, swarm_id, operation_id,
             from_authority, to_authority, phase, started_at, drain_deadline, committed_at,
             principal, begin_params, mode_revision, policy_revision, lineage_revision,
             placement_revision, closed_at, begin_policy_digest)
         SELECT 'trn_7123456789ABCDEFGHJKMNPQRS', swarm_id, 'the-last-switch',
             iif(authority = 'kernel', 'native', 'kernel'), authority, 'committed', 1, 1, 1,
             'op_7123456789ABCDEFGHJKMNPQRS', x'7b7d', mode_revision - 1, 0, 0, 0, 1,
             iif(authority = 'native', 'none', NULL)
         FROM paseo_swarms NATURAL JOIN swarm_authority WHERE swarm_id = ?1",
        [swarm],
    )
    .unwrap();
}

/// Every way of this system to give a program a stdout or stderr that takes nothing: a pipe
/// that nobody reads, and on Linux a full device too.
pub fn unwritable() -> Vec<fn() -> Stdio> {
    let closed: fn() -> Stdio = || std::io::pipe().unwrap().1.into();
    let full: fn() -> Stdio = || {
        let device = std::fs::File::options().write(true).open("/dev/full");
        device.unwrap().into()
    };
    if cfg!(target_os = "linux") {
        vec![closed, full]
    } else {
        vec![closed]
    }
}

pub mod driver;
pub mod mcp;
pub mod terminal;

pub const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
/// Only ends a wait that would never end; no test is about this limit.
pub const HANG_LIMIT: Duration = Duration::from_secs(60);

pub struct Home {
    pub path: PathBuf,
    pub root: PathBuf,
}

impl Home {
    pub fn new(config: Option<Value>) -> Self {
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

    pub fn cli(&self, args: &[&str]) -> (bool, Value) {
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

    /// A start reads every event of the real program whatever somebody chose in it
    /// (`compared_events.rs`). A ledger that a test made unreadable is passed over.
    fn events_have_their_forms(&self) {
        let file = self.path.join("ledger.sqlite3");
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let Ok(db) = rusqlite::Connection::open_with_flags(file, flags) else {
            return;
        };
        let Ok(mut events) = db.prepare("SELECT kind, detail FROM audit") else {
            return;
        };
        let rows = events.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)));
        for (kind, detail) in rows.into_iter().flatten().flatten() {
            let detail: String = detail;
            let good = swarm_kernel_testkit::compared_events::has_its_form(&kind, &detail);
            assert!(good, "{kind} with {detail:?} has none of its forms");
        }
    }

    /// Creates a principal and returns (id, token) via a token file.
    pub fn principal(&self, kind: &str, operator: Option<&str>) -> (String, String) {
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

    pub fn serve(&self) -> Kernel {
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

    pub fn instance(&self) -> Option<String> {
        let bytes = std::fs::read(self.path.join("discovery.json")).ok()?;
        let v: Value = serde_json::from_slice(&bytes).ok()?;
        v["kernel_instance_id"].as_str().map(str::to_owned)
    }

    pub fn discovery(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.path.join("discovery.json")).unwrap()).unwrap()
    }

    pub fn socket(&self) -> PathBuf {
        PathBuf::from(self.discovery()["endpoint"]["path"].as_str().unwrap())
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.events_have_their_forms();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn rand_suffix() -> u64 {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub struct Kernel {
    pub child: Option<Child>,
}

impl Kernel {
    pub fn signal(&self, sig: &str) {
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
    pub fn wait(mut self) -> (bool, String) {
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

pub struct Client {
    pub stream: UnixStream,
    next: u64,
    pub events: Vec<Value>,
}

pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

impl Client {
    pub fn raw(home: &Home) -> UnixStream {
        let s = UnixStream::connect(home.socket()).unwrap();
        // On Darwin, setsockopt can fail with EINVAL once the peer has closed the
        // socket (the kernel may close at once, e.g. at a connection cap). Reads
        // then return end-of-file immediately, so the timeout is not needed.
        let _ = s.set_read_timeout(Some(HANG_LIMIT));
        s
    }

    /// hello (verifying the kernel's proof against the discovery file), then auth.
    pub fn connect(home: &Home, role: &str, token: &str) -> Result<Self, Value> {
        let capabilities: &[&str] = if role == "driver" { &["ack"] } else { &[] };
        Self::connect_with(home, role, token, "0.4", capabilities)
    }

    /// As [`Client::connect`], offering only protocol `version`.
    pub fn connect_at(home: &Home, role: &str, token: &str, version: &str) -> Result<Self, Value> {
        let capabilities: &[&str] = match (role, version) {
            ("driver", "0.4") => &["ack", "lifecycle"],
            ("driver", _) => &["ack"],
            ("operator" | "observer", "0.4") => &["ext.paseo"],
            _ => &[],
        };
        Self::connect_with(home, role, token, version, capabilities)
    }

    /// As [`Client::connect_at`], with these capabilities.
    pub fn connect_with(
        home: &Home,
        role: &str,
        token: &str,
        version: &str,
        capabilities: &[&str],
    ) -> Result<Self, Value> {
        Self::connect_over(home, Self::raw(home), (role, token), version, capabilities)
    }

    /// As [`Client::connect_with`], over a stream that leads to the kernel of `home`.
    pub fn connect_over(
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
    pub fn send(&mut self, payload: &[u8]) {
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
    pub fn read_frame(&mut self) -> Result<Value, &'static str> {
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
    pub fn end(&mut self) -> &'static str {
        loop {
            match self.read_frame() {
                Ok(v) => assert!(v.get("event").is_some(), "{v}"),
                Err(end) => return end,
            }
        }
    }

    /// One request; events received meanwhile are kept. `Err` holds the error.
    pub fn call(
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

pub fn code(e: &Value) -> &str {
    e["code"].as_str().unwrap_or("")
}

/// `v` without the fields that [`growth`] adds, and how many there were.
pub fn as_today(v: &mut Value) -> usize {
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

pub fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}
