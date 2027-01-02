//! Two agents with their credentials, and a harness that starts `swarm-kernel mcp` for one.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::driver::FakeDriver;
use super::terminal::at_terminal;
use super::{BIN, Client, HANG_LIMIT, Home, Kernel, frame, rand_suffix, text};

const PASSPHRASE: &str = "a passphrase of the mcp test";

/// The kernel and a Swarm: `alice` may write to everybody, `bob` only to `alice`, and `carol`
/// has no session.
pub struct Pair {
    pub kernel: Option<Kernel>,
    pub op_id: String,
    pub op: Client,
    pub driver: FakeDriver,
    pub swarm: String,
    /// Every token that was made.
    pub secrets: Vec<String>,
    /// The last one: its directory is removed after everything else has ended.
    pub home: Home,
}

impl Pair {
    pub fn new() -> Self {
        let home = Home::new(None);
        let kernel = home.serve();
        let (op_id, op_token) = home.principal("operator", None);
        let (id, token) = home.principal("driver", Some(&op_id));
        let set = ["operator", "passphrase", "set", "--id", &op_id];
        assert!(at_terminal(&home, &set, PASSPHRASE).ok);
        let mut w = Self {
            kernel: Some(kernel),
            op: Client::connect_at(&home, "operator", &op_token, "0.4").unwrap(),
            driver: FakeDriver::connect(&home, &id, &token, &["fake"]),
            swarm: String::new(),
            secrets: vec![op_token, token],
            op_id,
            home,
        };
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let create = |member: &str| {
            json!({"action": "create", "member_id": member, "binding_kind": "fake",
                "launch_digest": digest("b"), "prompt_digest": digest("c"),
                "replay_key": format!("key-{member}")})
        };
        let params = json!({"operation_id": "create",
            "registration": {"locator": "mcp", "team_id": "t", "title": "MCP"},
            "policy": policy(), "plan": [create("alice"), create("bob")]});
        let made = w.approved("swarm.create", &params);
        w.swarm = text(&made["swarm_id"]).to_owned();
        w.driver.attach(&w.swarm).unwrap();
        for work in w.driver.intents(&w.swarm) {
            w.driver.start(&work);
        }
        w
    }

    pub fn approved(&mut self, method: &str, params: &Value) -> Value {
        let request = self.home.root.join(format!("request-{}", rand_suffix()));
        let receipt = self.home.root.join(format!("receipt-{}", rand_suffix()));
        let body = json!({"format": 1, "operator": self.op_id, "kind": "operation",
            "method": method, "params": params});
        private(&request, body.to_string().as_bytes());
        let args = [
            "operator",
            "approve",
            "--request",
            request.to_str().unwrap(),
            "--receipt",
            receipt.to_str().unwrap(),
        ];
        let done = at_terminal(&self.home, &args, PASSPHRASE);
        assert!(done.ok, "{method}: {}", done.printed);
        Value::Object(self.op.call(method, params.clone()).unwrap())
    }

    /// A new token for the session of `member`, and its ID.
    pub fn token(&mut self, member: &str) -> (String, String) {
        let issued = self.driver.credential(&self.swarm, member, &json!({}));
        let issued = issued.unwrap();
        let token = text(&issued["token"]).to_owned();
        self.secrets.push(token.clone());
        (token, text(&issued["credential_id"]).to_owned())
    }

    pub fn revoke(&mut self, credential: &str) {
        let p = json!({"swarm_id": self.swarm, "credential_id": credential});
        self.driver
            .client
            .call("session.credential.revoke", p)
            .unwrap();
    }

    /// A credential file for `member` in a directory of its own.
    pub fn file(&mut self, member: &str) -> PathBuf {
        let token = self.token(member).0;
        let file = self.dir().join("credential");
        private(&file, format!("{token}\n").as_bytes());
        file
    }

    pub fn dir(&self) -> PathBuf {
        let dir = self.home.root.join(format!("c{}", rand_suffix()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    pub fn agent(&mut self, member: &str) -> Mcp {
        let file = self.file(member);
        Mcp::start(&self.home.path, &file, &[])
    }

    /// What the operator sees of a message, by the ID that a tool gave.
    pub fn message(&mut self, id: &str) -> Value {
        let (node, seq) = id.split_once(':').unwrap();
        let id = json!({"swarm_id": self.swarm, "origin_node": node,
            "origin_seq": seq.parse::<u64>().unwrap()});
        let got = self.op.call("message.get", json!({"message_id": id}));
        got.unwrap()["message"].clone()
    }

    /// Every message of the Swarm.
    pub fn messages(&mut self) -> Vec<Value> {
        let mut all = Vec::new();
        let mut params = json!({"swarm_id": self.swarm, "limit": 200});
        loop {
            let page = self.op.call("message.list", params.clone()).unwrap();
            all.extend(page["messages"].as_array().unwrap().iter().cloned());
            match page.get("next_cursor") {
                Some(cursor) => params["cursor"] = cursor.clone(),
                None => return all,
            }
        }
    }

    /// The kernel is killed and started again.
    pub fn killed(&mut self) {
        let kernel = self.kernel.take().unwrap();
        kernel.signal("KILL");
        kernel.wait();
        self.kernel = Some(self.home.serve());
    }

    /// A kernel home whose discovery file leads to `listen` instead of the kernel.
    pub fn detour(&self, name: &str) -> (PathBuf, UnixListener) {
        let dir = self.dir();
        let socket = dir.join(name);
        let mut found = self.home.discovery();
        found["endpoint"]["path"] = json!(socket.to_str().unwrap());
        private(&dir.join("discovery.json"), found.to_string().as_bytes());
        (dir, UnixListener::bind(&socket).unwrap())
    }
}

fn policy() -> Value {
    json!({"format": 2,
        "roles": [
            {"role_id": "lead", "grants": [{"capability": "team.message", "scope": "*"}]},
            {"role_id": "worker", "grants": [{"capability": "team.message", "scope": ["alice"]}]}],
        "members": [
            {"member_id": "alice", "role_id": "lead"},
            {"member_id": "bob", "role_id": "worker"},
            {"member_id": "carol", "role_id": "worker"}],
        "concurrency": {"pools": {}, "expiry_minutes": 30}})
}

/// Writes a file that only its owner may read. It takes the place of an older one at once.
pub fn private(path: &Path, bytes: &[u8]) {
    let new = path.with_extension("new");
    let mut file = std::fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)
        .unwrap();
    file.write_all(bytes).unwrap();
    std::fs::rename(&new, path).unwrap();
}

pub fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A result of a tool: its JSON, its length, and whether it is an error.
#[derive(Debug, Clone)]
pub struct Got {
    pub v: Value,
    pub raw: String,
    pub is_error: bool,
}

impl Got {
    pub fn status(&self) -> &str {
        self.v["status"].as_str().unwrap()
    }
    pub fn id(&self) -> &str {
        self.v["message_id"].as_str().unwrap()
    }
    pub fn items(&self) -> &[Value] {
        self.v["items"].as_array().unwrap()
    }
}

/// A harness that speaks to the MCP server of one agent.
pub struct Mcp {
    child: Child,
    input: Option<ChildStdin>,
    output: Receiver<String>,
    next: u64,
    /// Whether every request names its version itself, as from 2026-07-28 on.
    pub new_era: bool,
    /// Everything that the program printed.
    pub printed: String,
}

impl Mcp {
    pub fn start(home: &Path, file: &Path, more: &[&str]) -> Self {
        let mut child = Command::new(BIN)
            .arg("--home")
            .arg(home)
            .args(["mcp", "--credential-file"])
            .arg(file)
            .args(more)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (to, output) = channel();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in stdout.lines() {
                if to.send(line.unwrap()).is_err() {
                    return;
                }
            }
        });
        Self {
            input: child.stdin.take(),
            child,
            output,
            next: 0,
            new_era: false,
            printed: String::new(),
        }
    }

    pub fn write(&mut self, line: &[u8]) {
        let input = self.input.as_mut().unwrap();
        input.write_all(line).unwrap();
        input.write_all(b"\n").unwrap();
    }

    pub fn line(&mut self) -> Value {
        let line = self.output.recv_timeout(HANG_LIMIT).unwrap();
        self.printed.push_str(&line);
        self.printed.push('\n');
        serde_json::from_str(&line).unwrap()
    }

    /// One request, and its whole answer.
    pub fn ask(&mut self, method: &str, mut params: Value) -> Value {
        self.next = self.next.saturating_add(1);
        if self.new_era {
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}});
        }
        let id = self.next;
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.write(request.to_string().as_bytes());
        let answer = self.line();
        assert_eq!(answer["id"], json!(id), "{answer}");
        assert_eq!(answer["jsonrpc"], "2.0", "{answer}");
        answer
    }

    pub fn tool(&mut self, name: &str, input: Value) -> Got {
        let answer = self.ask("tools/call", json!({"name": name, "arguments": input}));
        let result = &answer["result"];
        let content = result["content"].as_array().unwrap();
        assert_eq!(content.len(), 1, "{answer}");
        let raw = text(&content[0]["text"]).to_owned();
        Got {
            v: serde_json::from_str(&raw).unwrap(),
            raw,
            is_error: result["isError"].as_bool().unwrap(),
        }
    }

    pub fn send(&mut self, to: &str, body: &str) -> Got {
        self.tool(
            "swarm_send",
            json!({"to": to, "summary": "a summary", "body": body}),
        )
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Ends the input, waits for the program and returns all that it printed.
    pub fn end(mut self) -> String {
        self.input = None;
        assert!(self.child.wait().unwrap().success());
        let mut out = std::mem::take(&mut self.printed);
        out.extend(self.output.iter());
        let mut err = self.child.stderr.take().unwrap();
        err.read_to_string(&mut out).unwrap();
        out
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type Hook = Box<dyn FnOnce() + Send>;
type RequestHook = Box<dyn FnOnce(Value) + Send>;

/// What happens to every call of one method.
#[derive(Clone)]
pub struct Every {
    pub method: &'static str,
    /// So many calls go through first.
    pub after: u32,
    /// The kernel gets it.
    pub carry: bool,
    /// The client gets this error in place of the answer, or the result in its field `result`.
    pub error: Value,
}

fn instead(id: &Value, error: &Value) -> Value {
    match error.get("result") {
        Some(result) => json!({"id": id, "result": result}),
        None => json!({"id": id, "error": error}),
    }
}

/// Stands between a client and the kernel, and can lose the answer to one call.
#[derive(Clone, Default)]
pub struct Relay {
    /// The method, whether the client hears `unauthenticated`, and what runs before.
    lose: Arc<Mutex<Option<(String, bool, Hook)>>>,
    refuse: Arc<Mutex<Option<String>>>,
    every: Arc<Mutex<Option<Every>>>,
    before: Arc<Mutex<Option<(String, RequestHook)>>>,
    /// The connections that were opened and those that ended.
    pub opened: Arc<[AtomicU32; 2]>,
    /// After so many connections every new one gets no answer.
    pub silent_after: Arc<Mutex<Option<u32>>>,
    /// The method of every request.
    pub asked: Arc<Mutex<Vec<String>>>,
}

impl Relay {
    pub fn start(listener: UnixListener, kernel: PathBuf) -> Self {
        let relay = Self::default();
        let this = relay.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let (this, kernel) = (this.clone(), kernel.clone());
                std::thread::spawn(move || {
                    let before = this.opened[0].fetch_add(1, Ordering::SeqCst);
                    let mut client = client.unwrap();
                    if this
                        .silent_after
                        .lock()
                        .unwrap()
                        .is_some_and(|n| before >= n)
                    {
                        let _ = std::io::copy(&mut client, &mut std::io::sink());
                    } else {
                        let _ = this.carry(client, UnixStream::connect(kernel).unwrap());
                    }
                    this.opened[1].fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        relay
    }

    /// The kernel gets the next call of `method` and answers it. Then `then` runs, and the
    /// connection ends without the answer.
    pub fn lose(&self, method: &str, then: impl FnOnce() + Send + 'static) {
        *self.lose.lock().unwrap() = Some((method.to_owned(), false, Box::new(then)));
    }

    /// As [`Self::lose`], but the client gets `unauthenticated` in place of the answer. So does
    /// the kernel when a credential ends after the write (§15.16).
    pub fn fence(&self, method: &str, then: impl FnOnce() + Send + 'static) {
        *self.lose.lock().unwrap() = Some((method.to_owned(), true, Box::new(then)));
    }

    /// The next call of `method` gets `unauthenticated` instead of reaching the kernel, and the
    /// connection ends, as when its credential has just ended.
    pub fn refuse(&self, method: &str) {
        *self.refuse.lock().unwrap() = Some(method.to_owned());
    }

    /// Ends the next connection that asks for `method`, before the kernel receives it.
    pub fn drop_before(&self, method: &str, hook: impl FnOnce(Value) + Send + 'static) {
        *self.before.lock().unwrap() = Some((method.to_owned(), Box::new(hook)));
    }

    /// Holds until the next call of this function.
    pub fn every(&self, every: Option<Every>) {
        *self.every.lock().unwrap() = every;
    }

    fn carry(&self, mut client: UnixStream, mut kernel: UnixStream) -> std::io::Result<()> {
        fn next(from: &mut UnixStream) -> std::io::Result<Vec<u8>> {
            let mut len = [0; 4];
            from.read_exact(&mut len)?;
            let mut payload = vec![0; u32::from_be_bytes(len) as usize];
            from.read_exact(&mut payload)?;
            Ok(payload)
        }
        loop {
            let bytes = next(&mut client)?;
            let asked: Value = serde_json::from_slice(&bytes)?;
            let method = text(&asked["method"]).to_owned();
            self.asked.lock().unwrap().push(method.clone());
            let before = self
                .before
                .lock()
                .unwrap()
                .take_if(|(name, _)| *name == method);
            if let Some((_, hook)) = before {
                hook(asked);
                return Ok(());
            }
            let error = json!({"code": "unauthenticated", "message": "ended"});
            let ended = json!({"id": asked["id"], "error": error}).to_string();
            let refused = self.refuse.lock().unwrap().take_if(|m| *m == method);
            if refused.is_some() {
                return client.write_all(&frame(ended.as_bytes()));
            }
            let every = match self.every.lock().unwrap().as_mut() {
                Some(e) if e.method == method && e.after > 0 => {
                    e.after = e.after.saturating_sub(1);
                    None
                }
                e => e.filter(|e| e.method == method).cloned(),
            };
            if let Some(Every {
                carry: false,
                error,
                ..
            }) = &every
            {
                let answer = instead(&asked["id"], error).to_string();
                client.write_all(&frame(answer.as_bytes()))?;
                continue;
            }
            kernel.write_all(&frame(&bytes))?;
            let answer = loop {
                let answer = next(&mut kernel)?;
                let v: Value = serde_json::from_slice(&answer)?;
                if v["id"] == asked["id"] {
                    break answer;
                }
                client.write_all(&frame(&answer))?;
            };
            if let Some(Every { error, .. }) = every {
                let answer = instead(&asked["id"], &error).to_string();
                client.write_all(&frame(answer.as_bytes()))?;
                continue;
            }
            let mut lose = self.lose.lock().unwrap();
            if lose
                .as_ref()
                .is_some_and(|(method, _, _)| asked["method"] == **method)
            {
                let (_, say, then) = lose.take().unwrap();
                drop(lose);
                then();
                if say {
                    client.write_all(&frame(ended.as_bytes()))?;
                }
                return Ok(());
            }
            drop(lose);
            client.write_all(&frame(&answer))?;
        }
    }
}
