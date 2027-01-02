//! H1-8: agents behind two different drivers work together through the kernel alone (ADR
//! 261221-232657, phase H1). The real program with a home of its own: its CLI sets it up, and
//! everybody else has a connection and a secret of their own. Nothing is written into the
//! ledger from outside, and nothing here belongs to a real harness.
//!
//! The refusal of an expired credential is not here: the shortest lifetime is a minute.
//! `an_expiry_closes_the_connection_within_a_second` and `an_expiry_first_seen_at_auth_is_recorded`
//! in `crates/transport/tests/session_credential.rs` have it, on a real socket, and
//! `a_session_authenticates_and_every_refusal_is_the_same` there compares the whole error.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use rusqlite::{Connection, OpenFlags, types::ValueRef};
    use serde_json::{Value, json};

    use super::common::driver::{Answer, FakeDriver};
    use super::common::terminal::at_terminal;
    use super::common::{Client, HANG_LIMIT, Home, Kernel, code, text};

    const PASSPHRASE: &str = "a passphrase of the acceptance test";

    /// The kernel, a Swarm, its operator and two drivers of different kinds.
    struct World {
        home: Home,
        kernel: Option<Kernel>,
        op_id: String,
        op_token: String,
        op: Client,
        swarm: String,
        a: FakeDriver,
        b: FakeDriver,
        /// What must be written nowhere, with a name for the failure.
        secrets: Vec<(String, String)>,
        /// What the programs printed. A terminal is not in it: a person reads it.
        printed: String,
        requests: u32,
    }

    fn digest(c: &str) -> String {
        format!("sha256:{}", c.repeat(64))
    }

    /// `alice` may write to everybody and spawn, `bob` may write to `alice` only. `carol` has
    /// no session. A spawn needs an approval.
    fn swarm() -> Value {
        let create = |member: &str, kind: &str| {
            json!({"action": "create", "member_id": member, "binding_kind": kind,
                "launch_digest": digest("b"), "prompt_digest": digest("c"),
                "replay_key": format!("key-{member}")})
        };
        json!({"operation_id": "create",
            "registration": {"locator": "acceptance", "team_id": "t", "title": "Acceptance"},
            "policy": {"format": 2,
                "roles": [
                    {"role_id": "lead", "grants": [
                        {"capability": "team.message", "scope": "*"},
                        {"capability": "swarm.spawn"}]},
                    {"role_id": "worker", "grants": [
                        {"capability": "team.message", "scope": ["alice"]}]}],
                "members": [
                    {"member_id": "alice", "role_id": "lead", "pool": "quick"},
                    {"member_id": "bob", "role_id": "worker", "pool": "deep"},
                    {"member_id": "carol", "role_id": "worker"}],
                "spawn_policy": {"auto_approve": false, "max_generated_members": 4,
                    "max_depth": 1, "allowed_pools": ["deep"], "out_of_policy": "propose"},
                "concurrency": {"pools": {"quick": 2, "deep": 2}, "expiry_minutes": 30}},
            "plan": [create("alice", "fake-a"), create("bob", "fake-b")]})
    }

    fn mail(to: &str, key: &str) -> Value {
        json!({"to": to, "thread_id": "task", "summary": key, "body": format!("text of {key}"),
            "idempotency_key": key})
    }

    impl World {
        /// The Swarm is there and both drivers are attached. No member has a session yet.
        fn new() -> Self {
            let home = Home::new(None);
            let kernel = home.serve();
            let (op_id, op_token) = home.principal("operator", None);
            let (a_id, a_token) = home.principal("driver", Some(&op_id));
            let (b_id, b_token) = home.principal("driver", Some(&op_id));
            let set = ["operator", "passphrase", "set", "--id", &op_id];
            let set = at_terminal(&home, &set, PASSPHRASE);
            assert!(set.ok, "{}", set.printed);
            let recovery = set.seen.lines().map(str::trim);
            let recovery = recovery.filter(|l| l.len() == 39 && l.matches('-').count() == 7);
            let mut secrets = vec![
                ("the passphrase".to_owned(), PASSPHRASE.to_owned()),
                ("the token of the operator".to_owned(), op_token.clone()),
                ("the token of driver a".to_owned(), a_token.clone()),
                ("the token of driver b".to_owned(), b_token.clone()),
            ];
            secrets.extend(recovery.map(|r| ("the recovery code".to_owned(), r.to_owned())));
            assert_eq!(secrets.len(), 5, "no recovery code in {:?}", set.seen);
            let mut w = Self {
                kernel: Some(kernel),
                // Only this echo shows the methods of the extension, to be refused below.
                op: Client::connect_at(&home, "operator", &op_token, "0.4").unwrap(),
                a: FakeDriver::connect(&home, &a_id, &a_token, &["fake-a"]),
                b: FakeDriver::connect(&home, &b_id, &b_token, &["fake-b"]),
                home,
                op_id,
                op_token,
                swarm: String::new(),
                secrets,
                printed: set.printed,
                requests: 0,
            };
            let made = w.approved("swarm.create", &swarm()).unwrap();
            w.swarm = text(&made["swarm_id"]).to_owned();
            w.a.attach(&w.swarm).unwrap();
            w.b.attach(&w.swarm).unwrap();
            w
        }

        /// The operator writes the request, approves it at a terminal and makes the call.
        fn approved(&mut self, method: &str, params: &Value) -> Answer {
            self.requests = self.requests.saturating_add(1);
            let request = self.home.root.join(format!("request-{}", self.requests));
            let receipt = self.home.root.join(format!("receipt-{}", self.requests));
            let mut file = std::fs::File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&request)
                .unwrap();
            let body = json!({"format": 1, "operator": self.op_id, "kind": "operation",
                "method": method, "params": params});
            file.write_all(body.to_string().as_bytes()).unwrap();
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
            self.printed.push_str(&done.printed);
            self.op.call(method, params.clone())
        }

        /// A credential for the session of `member` from its driver, with these params besides.
        fn token(&mut self, of_b: bool, member: &str, more: &Value) -> (String, String) {
            let driver = if of_b { &mut self.b } else { &mut self.a };
            let issued = driver.credential(&self.swarm, member, more).unwrap();
            let token = text(&issued["token"]).to_owned();
            let name = format!("a credential of {member}");
            self.secrets.push((name, token.clone()));
            (token, text(&issued["credential_id"]).to_owned())
        }

        fn agent(&self, token: &str) -> Client {
            Client::connect_at(&self.home, "session", token, "0.4").unwrap()
        }

        /// Each driver starts the member that it has work for. Returns their tokens.
        fn start(&mut self) -> [(String, String); 2] {
            for driver in [&mut self.a, &mut self.b] {
                let work = driver.intents(&self.swarm);
                assert_eq!(work.len(), 1, "{work:?}");
                driver.start(&work[0]);
            }
            let alice = self.token(false, "alice", &json!({}));
            [alice, self.token(true, "bob", &json!({}))]
        }

        fn delivery(&mut self, message: &Value) -> Value {
            let get = json!({"message_id": message});
            self.op.call("message.get", get).unwrap()["message"]["delivery"].clone()
        }

        fn status(&mut self) -> Value {
            let p = json!({"swarm_id": self.swarm});
            Value::Object(self.op.call("swarm.status", p).unwrap())
        }

        fn ledger(&self) -> Connection {
            let file = self.home.path.join("ledger.sqlite3");
            Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
        }

        /// Every row of the ledger but those of the audit, which a refusal may add to.
        fn rows(&self) -> Vec<String> {
            let db = self.ledger();
            let sql = "SELECT name FROM sqlite_schema WHERE type = 'table' AND name <> 'audit'
                AND name NOT LIKE 'sqlite_%' ORDER BY name";
            let mut names = db.prepare(sql).unwrap();
            let names = names.query_map([], |r| r.get::<_, String>(0)).unwrap();
            let mut all = Vec::new();
            for name in names {
                let name = name.unwrap();
                let mut q = db.prepare(&format!("SELECT * FROM {name}")).unwrap();
                let n = q.column_count();
                let mut rows = q.query([]).unwrap();
                while let Some(row) = rows.next().unwrap() {
                    let cells = (0..n).map(|i| match row.get_ref(i).unwrap() {
                        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                        other => format!("{other:?}"),
                    });
                    all.push(format!("{name}: {}", cells.collect::<Vec<_>>().join(" | ")));
                }
            }
            all
        }

        /// `call` is refused with `code` and `reason`, and the ledger is what it was.
        fn refuses(
            &mut self,
            what: &str,
            (want, reason): (&str, Option<&str>),
            call: impl FnOnce(&mut Self) -> Answer,
        ) {
            let before = self.rows();
            let e = call(self).unwrap_err();
            assert_eq!(code(&e), want, "{what}: {e}");
            assert_eq!(e["data"]["reason"].as_str(), reason, "{what}: {e}");
            assert!(self.rows() == before, "{what}: the ledger changed");
        }

        /// The kernel is killed and started again. Every connection is a new one.
        fn killed(&mut self) {
            let kernel = self.kernel.take().unwrap();
            kernel.signal("KILL");
            self.printed.push_str(&kernel.wait().1);
            self.kernel = Some(self.home.serve());
            self.op = Client::connect_at(&self.home, "operator", &self.op_token, "0.4").unwrap();
            for driver in [&mut self.a, &mut self.b] {
                driver.reconnect(&self.home);
                driver.attach(&self.swarm).unwrap();
            }
        }

        /// No file of the home and nothing that was printed has a secret. The kernel runs, so
        /// this sees what waits in the write-ahead log too; then it stops, and once more.
        fn hides_every_secret(mut self) {
            assert!(self.secrets.len() > 5);
            self.search();
            let kernel = self.kernel.take().unwrap();
            kernel.signal("TERM");
            let (ok, stderr) = kernel.wait();
            assert!(ok, "{stderr}");
            self.printed.push_str(&stderr);
            self.search();
        }

        fn search(&self) {
            fn files(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
                    if kind.is_dir() {
                        files(&path, out);
                    } else if kind.is_file() {
                        out.push((path.display().to_string(), std::fs::read(&path).unwrap()));
                    }
                }
            }
            let mut all = vec![("the output".to_owned(), self.printed.clone().into_bytes())];
            files(&self.home.path, &mut all);
            assert!(all.iter().any(|(f, _)| f.ends_with("ledger.sqlite3")));
            assert!(all.iter().any(|(f, _)| f.ends_with("kernel.log")));
            for (name, secret) in &self.secrets {
                // A token is 32 random bytes, so its raw form must not be there either.
                let raw = swarm_kernel_proto::b64::decode_32(secret).map(|b| b.to_vec());
                let forms = [Some(secret.clone().into_bytes()), raw.ok()];
                for form in forms.into_iter().flatten() {
                    for (file, bytes) in &all {
                        let there = bytes.windows(form.len()).any(|w| w == form);
                        assert!(!there, "{name} is in {file}");
                    }
                }
            }
        }
    }

    fn inbox(agent: &mut Client) -> Vec<Value> {
        let items = agent.call("message.inbox", json!({})).unwrap()["items"].clone();
        items.as_array().unwrap().clone()
    }

    /// The agent reads its inbox, finds exactly this message and acknowledges it.
    fn reads(agent: &mut Client, from: &str, key: &str) {
        let items = inbox(agent);
        assert_eq!(items.len(), 1, "{key}: {items:?}");
        let message = &items[0]["message"];
        assert_eq!(message["from_member_id"], from, "{message}");
        assert_eq!(message["body"], format!("text of {key}"), "{message}");
        assert_eq!(message["thread_id"], "task", "{message}");
        let ack = json!({"message_ids": [message["message_id"]]});
        let done = agent.call("message.ack", ack).unwrap();
        assert_eq!(done["results"][0]["result"], "consumed", "{done:?}");
        assert_eq!(inbox(agent), Vec::<Value>::new());
    }

    /// `agent` sends to `reader`, the member `to`, and only its driver gets the message to hand
    /// off. The reader does not see it before.
    fn delivers(
        w: &mut World,
        agent: &mut Client,
        (reader, to): (&mut Client, &str),
        key: &str,
        by_b: bool,
    ) -> Value {
        let sent = agent.call("message.send", mail(to, key)).unwrap();
        let swarm = w.swarm.clone();
        assert!(!keys(reader, &swarm).contains(&key.to_owned()), "{key}");
        let (one, other) = if by_b {
            (&mut w.b, &mut w.a)
        } else {
            (&mut w.a, &mut w.b)
        };
        assert_eq!(other.lease(), Vec::<Value>::new(), "{key}");
        let leased = one.lease();
        assert_eq!(leased.len(), 1, "{key}: {leased:?}");
        let message = &leased[0]["message"];
        assert_eq!(message["message_id"], sent["message_id"], "{key}");
        assert_eq!(leased[0]["recipient"]["member_id"], to, "{key}");
        assert_eq!(message["delivery"]["outcome_unknown"], false, "{key}");
        let done = one.report(&leased[0], "handed_off").unwrap();
        assert_eq!(done["state"], "handed_off", "{key}");
        sent["message_id"].clone()
    }

    fn keys(agent: &mut Client, swarm: &str) -> Vec<String> {
        let list = agent
            .call("message.list", json!({"swarm_id": swarm}))
            .unwrap();
        let list = list["messages"].as_array().unwrap().iter();
        let mut keys: Vec<String> = list.map(|m| text(&m["summary"]).to_owned()).collect();
        keys.sort();
        keys
    }

    #[test]
    fn an_approval_without_a_receipt_is_usable_over_the_socket() {
        let home = Home::new(None);
        let _kernel = home.serve();
        let (op_id, token) = home.principal("operator", None);
        let set = at_terminal(
            &home,
            &["operator", "passphrase", "set", "--id", &op_id],
            PASSPHRASE,
        );
        assert!(set.ok, "{}", set.printed);

        let request = home.root.join("request");
        let params = swarm();
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&request)
            .unwrap();
        let body = json!({"format": 1, "operator": op_id, "kind": "operation",
            "method": "swarm.create", "params": params});
        file.write_all(body.to_string().as_bytes()).unwrap();
        let approved = at_terminal(
            &home,
            &[
                "operator",
                "approve",
                "--request",
                request.to_str().unwrap(),
            ],
            PASSPHRASE,
        );
        assert!(approved.ok, "{}", approved.printed);
        use swarm_kernel_client::connection::Connection;
        use swarm_kernel_proto::envelope::Method;

        let token_file = home.root.join("operator-token");
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&token_file)
            .unwrap();
        file.write_all(token.as_bytes()).unwrap();
        let deadline = Instant::now() + HANG_LIMIT;
        let (mut client, operator) =
            Connection::open_operator(Path::new(&home.path), &token_file, deadline).unwrap();
        assert_eq!(operator.to_string(), op_id);
        let created = client.call(Method::SwarmCreate, &params, deadline).unwrap();
        assert!(created["swarm_id"].is_string());
    }

    #[test]
    fn two_drivers_and_three_agents_work_through_the_kernel_alone() {
        let mut w = World::new();
        let swarm = w.swarm.clone();
        let [(alice, alice_credential), (bob, bob_credential)] = w.start();
        let (mut alice, mut bob) = (w.agent(&alice), w.agent(&bob));

        // A question and its answer, over both drivers.
        let question = delivers(&mut w, &mut alice, (&mut bob, "bob"), "question", true);
        reads(&mut bob, "alice", "question");
        assert_eq!(w.delivery(&question)["state"], "consumed");
        delivers(&mut w, &mut bob, (&mut alice, "alice"), "answer", false);
        reads(&mut alice, "bob", "answer");

        // alice has a driver of the kind fake-a. Her new member gets one of the kind fake-b.
        let spawn = json!({"swarm_id": swarm, "parent": w.a.sessions["alice"],
            "member_id": "helper", "binding_kind": "fake-b", "pool": "deep",
            "grants": [{"capability": "team.message", "scope": ["bob"]}],
            "request_digest": digest("d"), "launch_digest": digest("e"),
            "prompt_digest": digest("f"), "replay_key": "key-helper", "operation_id": "spawn"});
        let asked = w.a.client.call("member.spawn", spawn).unwrap();
        assert_eq!(asked["outcome"], "pending", "{asked:?}");
        assert_eq!(w.b.intents(&swarm), Vec::<Value>::new());
        let proposal = &asked["proposal"];
        let approve = json!({"swarm_id": swarm, "proposal_id": proposal["proposal_id"],
            "proposal_digest": proposal["proposal_digest"], "operation_id": "approve"});
        w.approved("member.approve", &approve).unwrap();
        assert_eq!(w.a.intents(&swarm), Vec::<Value>::new());
        let work = w.b.intents(&swarm);
        assert_eq!(work.len(), 1, "{work:?}");
        assert_eq!(work[0]["member_id"], "helper", "{work:?}");
        assert_eq!(work[0]["launch_digest"], digest("e"), "{work:?}");
        w.b.start(&work[0]);
        let (helper, helper_credential) = w.token(true, "helper", &json!({}));
        let mut helper = w.agent(&helper);
        delivers(&mut w, &mut alice, (&mut helper, "helper"), "order", true);
        reads(&mut helper, "alice", "order");
        delivers(&mut w, &mut helper, (&mut alice, "alice"), "result", false);
        reads(&mut alice, "helper", "result");

        // The operator sees everything, and each agent its own.
        let all = ["answer", "order", "question", "result"];
        assert_eq!(keys(&mut w.op, &swarm), all);
        assert_eq!(keys(&mut alice, &swarm), all);
        assert_eq!(keys(&mut bob, &swarm), ["answer", "question"]);
        assert_eq!(keys(&mut helper, &swarm), ["order", "result"]);
        let status = w.status();
        for (member, owner) in [("alice", &w.a), ("bob", &w.b), ("helper", &w.b)] {
            let rows = status["members"].as_array().unwrap();
            let row = rows.iter().find(|r| r["member_id"] == member).unwrap();
            assert_eq!(row["owner"], owner.principal, "{row}");
            assert_eq!(row["owner_attached"], true, "{row}");
            assert_eq!(row["session"], owner.sessions[member], "{row}");
        }
        assert_eq!(status["drivers"].as_array().unwrap().len(), 2, "{status}");
        let open = json!({"pending": 0, "dispatching": 0, "uncertain": 0});
        assert_eq!(status["intents"], open, "{status}");

        // The audit names who did each step. `local:cli` is the terminal of this computer before
        // the passphrase, and `kernel` what the kernel did by itself.
        let audit: Vec<(String, String, String)> = {
            let db = w.ledger();
            let mut q = db.prepare("SELECT kind, actor, detail FROM audit").unwrap();
            let rows = q
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap();
            rows.map(|r| r.unwrap()).collect()
        };
        let (op, a, b) = (&w.op_id, &w.a.principal, &w.b.principal);
        let (ac, bc, hc) = (&alice_credential, &bob_credential, &helper_credential);
        let bobs = text(&w.b.sessions["bob"]["session_id"]);
        for (kind, actor, names) in [
            ("principal.created", "local:cli", vec![op.as_str()]),
            ("principal.created", "local:cli", vec![a]),
            ("operator.passphrase.set", "local:cli", vec![op]),
            ("operator.grant.issued", op, vec!["swarm.create"]),
            ("operator.grant.issued", op, vec!["member.approve"]),
            ("swarm.created", op, vec![&swarm, "token+passphrase"]),
            ("driver.attached", a, vec!["fake-a"]),
            ("driver.attached", b, vec!["fake-b"]),
            ("intent.leased", a, vec![]),
            ("intent.leased", b, vec![]),
            ("session.bound", a, vec!["member alice"]),
            ("session.bound", b, vec!["member bob", bobs]),
            ("session.bound", b, vec!["member helper"]),
            ("credential.issued", a, vec!["member alice", ac]),
            ("credential.issued", b, vec!["member bob", bc]),
            ("credential.issued", b, vec!["member helper", hc]),
            ("message.admitted", ac, vec!["from alice", "to bob"]),
            ("message.admitted", bc, vec!["from bob", "to alice"]),
            ("message.admitted", ac, vec!["from alice", "to helper"]),
            ("message.admitted", hc, vec!["from helper", "to alice"]),
            ("delivery.leased", a, vec![]),
            ("delivery.leased", b, vec![]),
            ("driver.report", a, vec![]),
            ("driver.report", b, vec![]),
            ("message.consumed", ac, vec![]),
            ("message.consumed", bc, vec![bobs]),
            ("message.consumed", hc, vec![]),
            ("member.spawn", a, vec!["helper"]),
            ("member.approve", op, vec!["helper", "token+passphrase"]),
        ] {
            let named = |(k, who, d): &(String, String, String)| {
                k == kind && who == actor && names.iter().all(|n| d.contains(n))
            };
            assert!(
                audit.iter().any(named),
                "{kind} {actor} {names:?}: {audit:#?}"
            );
        }
        let known = ["local:cli", "kernel", op, a, b, ac, bc, hc];
        for (kind, actor, detail) in &audit {
            assert!(known.contains(&actor.as_str()), "{kind} {actor}: {detail}");
        }
        w.hides_every_secret();
    }

    /// One message waits and another one is leased when the kernel is killed.
    #[test]
    fn a_kill_in_the_middle_loses_no_message_and_repeats_none_in_silence() {
        let mut w = World::new();
        let swarm = w.swarm.clone();
        let [(alice_token, _), (bob_token, _)] = w.start();
        let (mut alice, mut bob) = (w.agent(&alice_token), w.agent(&bob_token));
        let leased = alice.call("message.send", mail("bob", "leased")).unwrap();
        let leased = leased["message_id"].clone();
        assert_eq!(w.b.lease().len(), 1);
        let waiting = bob.call("message.send", mail("alice", "waiting")).unwrap();
        let waiting = waiting["message_id"].clone();
        assert_eq!(w.delivery(&leased)["state"], "dispatching");
        assert_eq!(w.delivery(&waiting)["state"], "queued");

        w.killed();
        assert_eq!(keys(&mut w.op, &swarm), ["leased", "waiting"]);
        let (mut alice, mut bob) = (w.agent(&alice_token), w.agent(&bob_token));

        // The one that waited goes on as if nothing had happened.
        let got = w.a.lease();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["message"]["message_id"], waiting);
        assert_eq!(got[0]["message"]["delivery"]["outcome_unknown"], false);
        w.a.report(&got[0], "handed_off").unwrap();
        reads(&mut alice, "bob", "waiting");

        // Nobody knows whether bob got the other one. The kernel says so, and offers it to no
        // driver again by itself.
        let end = Instant::now() + HANG_LIMIT;
        while w.delivery(&leased)["state"] == "dispatching" && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        let delivery = w.delivery(&leased);
        assert_eq!(delivery["state"], "uncertain", "{delivery}");
        assert_eq!(delivery["outcome_unknown"], true, "{delivery}");
        assert_eq!(w.b.lease(), Vec::<Value>::new());
        let again = json!({"swarm_id": swarm, "delivery_id": delivery["delivery_id"],
            "action": "requeue", "accept_duplicate": true, "operation_id": "again"});
        w.approved("delivery.resolve", &again).unwrap();
        let got = w.b.lease();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["message"]["message_id"], leased);
        assert_eq!(got[0]["message"]["delivery"]["outcome_unknown"], true);
        w.b.report(&got[0], "handed_off").unwrap();
        reads(&mut bob, "alice", "leased");
        for message in [&leased, &waiting] {
            assert_eq!(w.delivery(message)["state"], "consumed");
        }
        assert_eq!(keys(&mut w.op, &swarm), ["leased", "waiting"]);
        w.hides_every_secret();
    }

    /// Every refusal has its code, and leaves the ledger as it was.
    #[test]
    fn nobody_gets_more_than_is_theirs() {
        const HIDDEN: (&str, Option<&str>) = ("not_found", None);
        const SHAPE: (&str, Option<&str>) = ("invalid_params", None);
        const DENIED: (&str, Option<&str>) = ("forbidden", None);
        let mut w = World::new();
        let swarm = w.swarm.clone();

        // The work of driver b, for driver a: it does not see it, and cannot end or bind it.
        let own = w.a.intents(&swarm);
        let others = w.b.intents(&swarm);
        assert_eq!(own[0]["member_id"], "alice", "{own:?}");
        assert_eq!(others[0]["member_id"], "bob", "{others:?}");
        assert_eq!((own.len(), others.len()), (1, 1));
        let refuse = json!({"intent_id": others[0]["intent_id"],
            "lease_epoch": others[0]["lease_epoch"],
            "outcome": {"kind": "refused", "retryable": false, "reason": "x"}});
        w.refuses("report of another's intent", HIDDEN, |w| {
            w.a.client.call("driver.intent_report", refuse)
        });
        let undeclared = ("forbidden", Some("binding_kind_undeclared"));
        w.refuses("a kind that it did not declare", undeclared, |w| {
            w.a.bind(&own[0], "fake-b")
        });
        w.refuses("bind of another's intent", undeclared, |w| {
            w.a.bind(&others[0], "fake-b")
        });
        w.refuses(
            "the same with its own kind",
            ("conflict", Some("intent_stale")),
            |w| w.a.bind(&others[0], "fake-a"),
        );
        let alice_session = w.a.start(&own[0]);
        let bob_session = w.b.start(&others[0]);

        // More than the member has, when the credential is issued.
        let wide = json!({"ceiling": [{"capability": "team.message", "scope": "*"}]});
        let exceeds = ("forbidden", Some("ceiling_exceeds"));
        w.refuses("a ceiling above the member", exceeds, |w| {
            w.b.credential(&swarm, "bob", &wide)
        });
        let issue = json!({"swarm_id": swarm, "session": bob_session});
        w.refuses("a credential for another's session", HIDDEN, |w| {
            w.a.client.call("session.credential.issue", issue)
        });

        // More than the credential has, when it is used.
        let narrow = json!({"ceiling": [{"capability": "team.message", "scope": ["bob"]}]});
        let (alice_token, alice_credential) = w.token(false, "alice", &narrow);
        let (bob_token, _) = w.token(true, "bob", &json!({}));
        let (mut alice, mut bob) = (w.agent(&alice_token), w.agent(&bob_token));
        w.refuses("alice above her ceiling", DENIED, |_| {
            alice.call("message.send", mail("carol", "x1"))
        });
        w.refuses("bob outside his grant", DENIED, |_| {
            bob.call("message.send", mail("carol", "x2"))
        });

        // Another sender.
        let mut forged = mail("alice", "x3");
        forged["from"] = bob_session.clone();
        w.refuses("alice as bob", SHAPE, |_| {
            alice.call("message.send", forged.clone())
        });
        forged["swarm_id"] = json!(swarm);
        w.refuses("driver a as bob", HIDDEN, |w| {
            w.a.client.call("message.send", forged)
        });

        // The deliveries of driver b.
        alice.call("message.send", mail("bob", "real")).unwrap();
        assert_eq!(w.a.lease(), Vec::<Value>::new());
        let lease = w.b.lease().remove(0);
        w.refuses("report of another's delivery", HIDDEN, |w| {
            w.a.report(&lease, "handed_off")
        });
        w.refuses("a driver that says consumed", SHAPE, |w| {
            w.b.report(&lease, "consumed")
        });
        w.b.report(&lease, "handed_off").unwrap();
        let message = lease["message"]["message_id"].clone();
        let before = w.rows();
        let ack = json!({"message_ids": [message]});
        let answer = alice.call("message.ack", ack).unwrap();
        assert_eq!(answer["results"][0]["result"], "not_found", "{answer:?}");
        assert!(
            w.rows() == before,
            "an ack of another's message changed the ledger"
        );

        // The extension, and an older client.
        let transition = "trn_0123456789ABCDEFGHJKMNPQRS";
        for (method, p) in [
            ("paseo.swarm.mode.get", json!({"swarm_id": swarm})),
            (
                "paseo.swarm.mode.manifest",
                json!({"swarm_id": swarm, "transition_id": transition}),
            ),
        ] {
            w.refuses(method, ("conflict", Some("not_extension_swarm")), |w| {
                w.op.call(method, p)
            });
        }
        let token = w.a.token.clone();
        let connect = |w: &World, role: &str, token: &str, version: &str| {
            let r = Client::connect_with(&w.home, role, token, version, &[]);
            r.map(|_| serde_json::Map::new())
        };
        w.refuses("a client of 0.3", ("unsupported_version", None), |w| {
            connect(w, "driver", &token, "0.3")
        });

        // Credentials that are none, and one that was.
        const NOBODY: (&str, Option<&str>) = ("unauthenticated", None);
        let mut changed = alice_token.clone().into_bytes();
        changed[0] = if changed[0] == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(changed).unwrap();
        for forged in [&changed, &"A".repeat(43)] {
            w.refuses("a forged credential", NOBODY, |w| {
                connect(w, "session", forged, "0.4")
            });
        }
        w.refuses("the token of a driver as a session", NOBODY, |w| {
            connect(w, "session", &token, "0.4")
        });
        let revoke = json!({"swarm_id": swarm, "credential_id": alice_credential});
        w.refuses("revocation by the other driver", HIDDEN, |w| {
            w.b.client.call("session.credential.revoke", revoke.clone())
        });
        w.a.client
            .call("session.credential.revoke", revoke)
            .unwrap();
        assert_eq!(alice.end(), "closed");
        w.refuses("a revoked credential", NOBODY, |w| {
            connect(w, "session", &alice_token, "0.4")
        });

        // Only alice's credential ended. Everybody else goes on, and so does she with a new one.
        reads(&mut bob, "alice", "real");
        assert_eq!(w.a.sessions["alice"], alice_session);
        let (alice, _) = w.token(false, "alice", &json!({}));
        let mut alice = w.agent(&alice);
        delivers(&mut w, &mut alice, (&mut bob, "bob"), "after", true);
        reads(&mut bob, "alice", "after");
        assert_eq!(keys(&mut w.op, &swarm), ["after", "real"]);
        w.hides_every_secret();
    }
}
