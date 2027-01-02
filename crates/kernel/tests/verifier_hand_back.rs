//! What an agent gets once its Swarm has gone back to the host (EXT-PASEO §14.9 "The earlier
//! period ends", SPEC §12.8), written by the verifier from the specification: real commands and a
//! real MCP server against a real kernel. No access that the kernel gave outlives the hand-back.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use serde_json::{Map, Value, json};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;

    use super::common::mcp::{Got, Mcp, private};
    use super::common::terminal::at_terminal;
    use super::common::{BIN, Client, Home, Kernel, rand_suffix, text};

    const PASSPHRASE: &str = "a passphrase of the hand-back test";

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "alice",
            "roles": [{"role_id": "worker"}],
            "members": [
                {"member_id": "alice", "role_id": "worker", "pool": "one"},
                {"member_id": "bob", "role_id": "worker", "pool": "one"}],
            "concurrency": {"pools": {"one": 4}, "expiry_minutes": 30}})
    }

    /// The exit code of an agent's command and its result.
    type Ran = (i32, Value);

    /// A Swarm of a host, which a human moves to the kernel and back.
    struct Hosted {
        kernel: Option<Kernel>,
        op: Client,
        op_id: String,
        op_token: String,
        driver_id: String,
        driver_token: String,
        /// The connection of the attached driver, and the session of `alice`.
        driver: Option<Client>,
        alice: Value,
        swarm: String,
        n: u64,
        home: Home,
    }

    impl Hosted {
        fn new() -> Self {
            let home = Home::new(None);
            let kernel = home.serve();
            let (op_id, op_token) = home.principal("operator", None);
            let (driver_id, driver_token) = home.principal("driver", Some(&op_id));
            let mut op = Client::connect_at(&home, "operator", &op_token, "0.4").unwrap();
            let register = json!({"locator": "loc", "team_id": "t", "operation_id": "register"});
            let made = op.call("paseo.swarm.register", register).unwrap();
            let swarm = text(&made["swarm_id"]).to_owned();
            let commit = json!({"swarm_id": swarm, "expected_revision": 0,
                "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy(),
                "operation_id": "policy"});
            op.call("policy.commit", commit).unwrap();
            // From here on a human approves what needs it.
            let set = ["operator", "passphrase", "set", "--id", &op_id];
            assert!(at_terminal(&home, &set, PASSPHRASE).ok);
            Self {
                kernel: Some(kernel),
                op,
                op_id,
                op_token,
                driver_id,
                driver_token,
                driver: None,
                alice: Value::Null,
                swarm,
                n: 0,
                home,
            }
        }

        fn name(&mut self, of: &str) -> String {
            self.n = self.n.saturating_add(1);
            format!("{of}-{}", self.n)
        }

        fn path(&self, name: &str) -> String {
            let path = self.home.root.join(format!("{name}-{}", rand_suffix()));
            path.to_str().unwrap().to_owned()
        }

        /// The begin of a switch, which a human approves at a terminal.
        fn begin(&mut self, to: &str) -> Value {
            let of = json!({"swarm_id": self.swarm});
            let now = self.op.call("paseo.swarm.mode.get", of).unwrap();
            let host = json!({"control_revision": 7, "worker_ref": "worker-1", "barrier": {
                "closed_at_ms": 5, "last_admission_ms": 4, "workers_quiesced": true}});
            let mut p = json!({"swarm_id": self.swarm, "operation_id": self.name("begin"),
                "to": to, "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "drain_timeout_ms": 1_000, "host": host});
            let more = if to == "native" {
                json!({"native_mode": "off"})
            } else {
                let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
                let none = manifest_digest(std::iter::empty::<(&str, _)>()).unwrap();
                json!({"expected_lineage_revision": now["lineage_revision"],
                    "expected_placement_revision": now["record"]["placement_revision"],
                    "expected_driver_epoch": now["record"]["driver_epoch"],
                    "manifest_digest": none.as_str(), "manifest_count": 0,
                    "placement": {"project_ref": "p", "workspace_ref": "w"}, "import": [],
                    "parentless_generated": [], "confirmed_differences": [],
                    "resulting_policy_digest": wire.digest().unwrap().as_str(),
                    "drivers": [self.driver_id], "last_native_seq": 41})
            };
            let more: Map<String, Value> = more.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            let (request, receipt) = (self.path("request"), self.path("receipt"));
            let method = "paseo.swarm.mode.begin";
            let body = json!({"format": 1, "operator": self.op_id, "kind": "operation",
                "method": method, "params": p});
            private(Path::new(&request), body.to_string().as_bytes());
            let approve = [
                "operator",
                "approve",
                "--request",
                &request,
                "--receipt",
                &receipt,
            ];
            let done = at_terminal(&self.home, &approve, PASSPHRASE);
            assert!(done.ok, "{}", done.printed);
            self.op.call(method, p).unwrap()["transition_id"].clone()
        }

        fn commit(&mut self, transition: &Value, bindings: Option<Value>) -> Map<String, Value> {
            let mut p = json!({"operation_id": self.name("commit"), "transition_id": transition});
            if let Some(bindings) = bindings {
                p["bindings"] = bindings;
            }
            self.op.call("paseo.swarm.mode.commit", p).unwrap()
        }

        /// The kernel gets the Swarm, with a session of both members, and the driver attaches.
        fn switch_to_kernel(&mut self) {
            let transition = self.begin("kernel");
            let bound = |m: &str| {
                json!({"member_id": m, "driver_id": self.driver_id,
                    "binding": {"kind": "paseo", "handle": format!("agent-{m}")}})
            };
            let bindings = json!([bound("alice"), bound("bob")]);
            let done = self.commit(&transition, Some(bindings));
            let sessions = done["sessions"].as_array().unwrap();
            let alice = sessions.iter().find(|s| s["member_id"] == "alice");
            self.alice = alice.unwrap_or_else(|| panic!("{done:?}"))["session"].clone();
            let token = &self.driver_token;
            let mut driver = Client::connect_at(&self.home, "driver", token, "0.4").unwrap();
            let p = json!({"swarm_id": self.swarm, "worker_generation": self.n,
                "binding_kinds": ["paseo"], "operation_id": self.name("attach")});
            driver.call("driver.attach", p).unwrap();
            self.driver = Some(driver);
        }

        /// A credential file for the session of `alice`.
        fn file(&mut self) -> PathBuf {
            let p = json!({"swarm_id": self.swarm, "session": self.alice});
            let driver = self.driver.as_mut().unwrap();
            let issued = driver.call("session.credential.issue", p).unwrap();
            let file = PathBuf::from(self.path("credential"));
            private(&file, text(&issued["token"]).as_bytes());
            file
        }

        /// The way back that needs no running kernel (SPEC §12.5), after a crash.
        fn downgrade(&mut self) {
            let kernel = self.kernel.take().unwrap();
            kernel.signal("KILL");
            kernel.wait();
            let (request, receipt) = (self.path("downgrade"), self.path("receipt"));
            let name = self.name("downgrade");
            let prepare = ["swarm", "downgrade", "prepare", "--swarm", &self.swarm];
            let how = [
                "--native-mode",
                "off",
                "--operation-id",
                &name,
                "--out",
                &request,
            ];
            let (ok, v) = self.home.cli(&[&prepare[..], &how[..]].concat());
            assert!(ok, "{v}");
            let args = [
                "swarm",
                "downgrade",
                "--request",
                &request,
                "--receipt",
                &receipt,
            ];
            let done = at_terminal(&self.home, &args, PASSPHRASE);
            assert!(done.ok, "{}", done.printed);
            self.kernel = Some(self.home.serve());
            self.op = Client::connect_at(&self.home, "operator", &self.op_token, "0.4").unwrap();
        }

        fn authority(&mut self) -> String {
            let of = json!({"swarm_id": self.swarm});
            let now = self.op.call("paseo.swarm.mode.get", of).unwrap();
            text(&now["record"]["authority"]).to_owned()
        }

        fn messages(&mut self) -> usize {
            let p = json!({"swarm_id": self.swarm, "limit": 200});
            let page = self.op.call("message.list", p).unwrap();
            page["messages"].as_array().unwrap().len()
        }

        fn agent(&self, file: &Path, args: &[&str], input: Option<&Value>) -> Ran {
            let mut child = Command::new(BIN)
                .arg("--home")
                .arg(&self.home.path)
                .arg("agent")
                .args(args)
                .env("SWARM_KERNEL_CREDENTIAL_FILE", file)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let input = input.map(Value::to_string).unwrap_or_default();
            let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
            let done = child.wait_with_output().unwrap();
            let v = serde_json::from_slice(&done.stdout).unwrap_or_default();
            (done.status.code().unwrap(), v)
        }

        fn send(&self, file: &Path, key: Option<&str>) -> Ran {
            let mut input = note();
            if let Some(key) = key {
                input["retry_key"] = json!(key);
            }
            self.agent(file, &["send"], Some(&input))
        }
    }

    fn note() -> Value {
        json!({"to": "bob", "summary": "a summary", "body": "a body"})
    }

    fn raw_send() -> Value {
        json!({"to": "bob", "thread_id": "t", "summary": "s", "body": "raw",
            "idempotency_key": "before the hand-back"})
    }

    fn new_key() -> String {
        let done = Command::new(BIN).args(["agent", "key"]).output().unwrap();
        let v: Value = serde_json::from_slice(&done.stdout).unwrap();
        text(&v["retry_key"]).to_owned()
    }

    /// The access has ended for every command and for a server that was connected all the time,
    /// and the kernel stores nothing.
    fn ended(w: &mut Hosted, file: &Path, server: &mut Mcp, id: &str, case: &str) {
        let before = w.messages();
        for args in [&["info"][..], &["inbox"]] {
            let (code, v) = w.agent(file, args, None);
            assert_eq!(code, 6, "{case} {args:?}: {v}");
            assert!(text(&v["status"]).starts_with("Your access to the swarm has ended"));
        }
        let (code, v) = w.send(file, None);
        assert_eq!(code, 6, "{case}: {v}");
        let (code, v) = w.send(file, Some(&new_key()));
        assert_eq!(
            (code, &v["this_call"]),
            (5, &json!("access_ended")),
            "{case}: {v}"
        );
        let (code, v) = w.agent(file, &["ack", "--message-id", id], None);
        assert_eq!(code, 6, "{case}: {v}");

        // The first call after the end is the one on the open connection.
        for n in 0..2 {
            let got = server.send("bob", &format!("{case} {n}"));
            no_access(&got, case);
            let got = server.tool("swarm_info", json!({}));
            no_access(&got, case);
        }
        assert_eq!(w.messages(), before, "{case}");
    }

    fn no_access(got: &Got, case: &str) {
        assert!(got.is_error, "{case}: {got:?}");
        let ended = got
            .status()
            .starts_with("Your access to the swarm has ended");
        assert!(
            ended || got.v["this_call"] == "access_ended",
            "{case}: {got:?}"
        );
    }

    #[test]
    fn no_access_of_an_agent_outlives_a_hand_back() {
        let mut w = Hosted::new();
        w.switch_to_kernel();
        let first = w.file();
        let mut server = Mcp::start(&w.home.path, &first, &[]);

        // Two connections of its own, one for each call, because a refusal may close it.
        let token = std::fs::read_to_string(&first).unwrap();
        let connect = || Client::connect_at(&w.home, "session", &token, "0.4").unwrap();
        let mut open = [("session.info", json!({})), ("message.send", raw_send())]
            .map(|(method, p)| (method, p, connect()));
        for (method, p, c) in &mut open {
            c.call(method, p.clone())
                .unwrap_or_else(|e| panic!("{method}: {e}"));
        }

        // The same calls work while the kernel has the Swarm.
        assert_eq!(w.agent(&first, &["info"], None).0, 0);
        assert_eq!(w.send(&first, None).0, 0);
        assert_eq!(w.send(&first, Some(&new_key())).0, 0);
        let sent = server.send("bob", "one");
        assert!(!sent.is_error, "{sent:?}");
        let id = sent.id().to_owned();
        assert_eq!(w.messages(), 4);

        // While the switch is open, a send may be tried again, and it stores nothing.
        let transition = w.begin("native");
        assert_eq!(w.agent(&first, &["info"], None).0, 0);
        let (code, v) = w.send(&first, None);
        assert_eq!((code, v.get("this_call")), (4, None), "{v}");
        let (code, v) = w.send(&first, Some(&new_key()));
        assert_eq!((code, &v["this_call"]), (5, &json!("conflict")), "{v}");
        let got = server.send("bob", "two");
        assert!(got.is_error, "{got:?}");
        assert_eq!(w.messages(), 4);

        std::thread::sleep(Duration::from_millis(1_100));
        let back = w.commit(&transition, None);
        assert!(back["handback_id"].is_string(), "{back:?}");
        assert_eq!(w.authority(), "native");
        // The kernel itself refuses, or it has closed the connection.
        for (method, p, c) in &mut open {
            if *method == "message.send" {
                p["idempotency_key"] = json!("after the hand-back");
            }
            let refused = c.call(method, p.clone()).unwrap_err();
            assert!(
                ["unauthenticated", "closed"].contains(&text(&refused["code"])),
                "{method}: {refused}"
            );
        }
        assert_eq!(w.messages(), 4);
        assert!(Client::connect_at(&w.home, "session", &token, "0.4").is_err());
        ended(&mut w, &first, &mut server, &id, "online");

        // The kernel has the Swarm again. That gives the earlier credential nothing back.
        w.switch_to_kernel();
        ended(&mut w, &first, &mut server, &id, "served again");
        let second = w.file();
        assert_eq!(w.send(&second, None).0, 0);
        let mut server = Mcp::start(&w.home.path, &second, &[]);
        assert!(!server.send("bob", "three").is_error);

        w.downgrade();
        assert_eq!(w.authority(), "native");
        ended(&mut w, &second, &mut server, &id, "offline");
        ended(&mut w, &first, &mut server, &id, "offline, the first one");
    }
}
