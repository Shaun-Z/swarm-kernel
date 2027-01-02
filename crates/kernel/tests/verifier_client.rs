//! Attacks on the client library of agents (SPEC §12.7, §15.15), written from the
//! specification: answers that were changed on their way, a request that only partly left, and
//! places that are not private.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel_client::agent::{Agent, Options, Why};
    use swarm_kernel_client::connection::{CallError, Connection, Stream};
    use swarm_kernel_client::discovery::Discovery;
    use swarm_kernel_client::end::End;
    use swarm_kernel_client::texts;
    use swarm_kernel_client::token::Token;
    use swarm_kernel_client::tools::Tools;
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::ClientRole;

    use super::common::mcp::{Every, Pair, Relay, mode, private};
    use super::common::{frame, text};

    type Change = fn(&Value) -> String;

    /// Stands before the kernel and changes the next answer to one method.
    #[derive(Clone, Default)]
    struct Forger(Arc<Mutex<Option<(&'static str, Change)>>>);

    impl Forger {
        fn new(w: &Pair) -> (Self, PathBuf) {
            let (home, listener) = w.detour("k.sock");
            let (this, kernel) = (Self::default(), w.home.socket());
            let out = this.clone();
            std::thread::spawn(move || {
                for client in listener.incoming() {
                    let (this, kernel) = (this.clone(), UnixStream::connect(&kernel).unwrap());
                    std::thread::spawn(move || this.carry(client.unwrap(), kernel));
                }
            });
            (out, home)
        }

        fn next(&self, method: &'static str, change: Change) {
            *self.0.lock().unwrap() = Some((method, change));
        }

        fn carry(&self, mut client: UnixStream, mut kernel: UnixStream) -> io::Result<()> {
            fn next(from: &mut UnixStream) -> io::Result<Vec<u8>> {
                let mut len = [0; 4];
                from.read_exact(&mut len)?;
                let mut bytes = vec![0; u32::from_be_bytes(len) as usize];
                from.read_exact(&mut bytes)?;
                Ok(bytes)
            }
            loop {
                let bytes = next(&mut client)?;
                let asked: Value = serde_json::from_slice(&bytes)?;
                kernel.write_all(&frame(&bytes))?;
                let mut answer = next(&mut kernel)?;
                let method = text(&asked["method"]);
                let change = self.0.lock().unwrap().take_if(|(m, _)| *m == method);
                if let Some((_, change)) = change {
                    answer = change(&serde_json::from_slice(&answer)?).into_bytes();
                }
                client.write_all(&frame(&answer))?;
            }
        }
    }

    fn tools(home: &Path, file: &Path) -> Tools {
        Tools::new(Options::new(home.to_owned(), file.to_owned()), 16_384)
    }

    fn call(tools: &mut Tools, name: &str, input: &Value) -> (Value, bool) {
        let got = tools.call(name, input.as_object().unwrap().clone());
        let got = got.unwrap();
        (serde_json::from_str(&got.text).unwrap(), got.is_error)
    }

    fn message(body: &str) -> Value {
        json!({"to": "bob", "summary": "s", "body": body})
    }

    /// The answer `v` with the ID of a message that does not exist.
    fn wrong(v: &Value) -> Value {
        let mut v = v.clone();
        v["result"]["message_id"]["origin_seq"] = json!(999);
        v
    }

    /// Whatever is no answer to the call (SPEC §4) says nothing about it, whether it is the
    /// answer to another one or has a field twice. The call is repeated, and what the tool says
    /// is what the ledger holds.
    #[test]
    fn an_answer_that_is_none_is_not_believed() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (forger, home) = Forger::new(&w);
        let changes: [(&str, Change); 4] = [
            ("of the next call", |v| {
                let mut v = wrong(v);
                v["id"] = json!(v["id"].as_u64().unwrap() + 1);
                v.to_string()
            }),
            ("of no call", |v| {
                let mut v = wrong(v);
                v["id"] = Value::Null;
                v.to_string()
            }),
            ("two results", |v| {
                let (id, first, last) = (&v["id"], &v["result"], &wrong(v)["result"]);
                format!(r#"{{"id":{id},"result":{first},"result":{last}}}"#)
            }),
            ("a result and an error", |v| {
                let mut v = wrong(v);
                v["error"] = json!({"code": "forbidden", "message": "m"});
                v.to_string()
            }),
        ];
        for (n, (what, change)) in changes.into_iter().enumerate() {
            let mut alice = tools(&home, &file);
            forger.next("message.send", change);
            let (got, is_error) = call(&mut alice, "swarm_send", &message(what));
            assert!(!is_error, "{what}: {got}");
            let stored = w.messages();
            assert_eq!(stored.len(), n + 1, "{what}: stored once");
            let id = text(&got["message_id"]);
            assert_eq!(w.message(id)["body"], what, "{got}");
        }
    }

    /// The result of `ack` for each message is a word that a later kernel may add to
    /// (§15.15). An unknown one is no acknowledgement.
    #[test]
    fn an_unknown_word_for_an_acknowledgement_is_not_a_success() {
        let mut w = Pair::new();
        let (alice, bob) = (w.file("alice"), w.file("bob"));
        let (forger, home) = Forger::new(&w);
        let (sent, _) = call(&mut tools(&home, &alice), "swarm_send", &message("a"));
        let mut bob = tools(&home, &bob);
        call(&mut bob, "swarm_inbox", &json!({}));
        forger.next("message.ack", |v| {
            let mut v = v.clone();
            v["result"]["results"][0]["result"] = json!("later_word");
            v.to_string()
        });
        let ids = json!({"message_ids": [sent["message_id"]]});
        let (got, _) = call(&mut bob, "swarm_ack", &ids);
        assert_eq!(got["results"][0]["result"], "unknown", "{got}");
    }

    /// "Unread" needs a proof: neither a lost attempt nor a list that showed the message (§15.16).
    #[test]
    fn a_message_that_may_have_arrived_is_not_called_unread() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (forger, home) = Forger::new(&w);
        let mut alice = tools(&home, &file);
        let (sent, _) = call(&mut alice, "swarm_send", &message("a"));
        let input = json!({"message_id": sent["message_id"]});
        let changes: [(Change, &str); 4] = [
            (|v| ended(v, false, false), texts::OUT_UNREAD),
            (|v| ended(v, true, false), texts::OUT_ENDED),
            (|v| ended(v, false, true), texts::OUT_ENDED),
            (|v| ended(v, true, true), texts::OUT_ENDED),
        ];
        for (n, (change, outcome)) in changes.into_iter().enumerate() {
            forger.next("message.get", change);
            let (got, _) = call(&mut alice, "swarm_read", &input);
            assert_eq!(got["outcome"], outcome, "{n}");
        }
    }

    /// The message of the answer `v`, expired.
    fn ended(v: &Value, outcome_unknown: bool, exposed: bool) -> String {
        let mut v = v.clone();
        let delivery = &mut v["result"]["message"]["delivery"];
        delivery["state"] = json!("expired");
        delivery["outcome_unknown"] = json!(outcome_unknown);
        delivery["exposed"] = json!(exposed);
        v.to_string()
    }

    /// A credential of somebody who is no session gives no agent, whatever else it says.
    #[test]
    fn only_a_session_is_an_agent() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (forger, home) = Forger::new(&w);
        forger.next("auth", |v| {
            assert_eq!(v["result"]["principal"]["kind"], "session");
            let mut v = v.clone();
            v["result"]["principal"]["kind"] = json!("later_kind");
            v.to_string()
        });
        let (got, is_error) = call(&mut tools(&home, &file), "swarm_info", &json!({}));
        assert_eq!((text(&got["status"]), is_error), (texts::ENDED, true));
    }

    /// A `busy` from before an attempt that the kernel may have carried out is not what the call
    /// got in the end (SPEC §12.7, `this_call`).
    #[test]
    fn a_busy_does_not_outlive_an_attempt_that_may_have_arrived() {
        for thrown_out in [false, true] {
            let mut w = Pair::new();
            let file = w.file("alice");
            let (home, listener) = w.detour("k.sock");
            let relay = Relay::start(listener, w.home.socket());
            let every = |carry, error| {
                let (method, after) = ("message.send", 0);
                relay.every(Some(Every {
                    method,
                    after,
                    carry,
                    error,
                }));
            };
            every(
                false,
                json!({"code": "busy", "message": "x", "data": {"retry_after_ms": 1_000}}),
            );
            let mut options = Options::new(home, file);
            options.call = Duration::from_millis(3_000);
            let deadline = Instant::now() + options.call;
            let failed = std::thread::scope(|s| {
                s.spawn(|| {
                    while !relay.asked.lock().unwrap().contains(&"message.send".into()) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    // The answer is on its way, and the next attempt comes a second later.
                    std::thread::sleep(Duration::from_millis(300));
                    if thrown_out {
                        every(true, json!({"code": "unauthenticated", "message": "x"}));
                    } else {
                        relay.every(None);
                        relay.lose("message.send", || {});
                    }
                    let opened = relay.opened[0].load(Ordering::SeqCst);
                    *relay.silent_after.lock().unwrap() = Some(opened);
                });
                let send = json!({"to": "bob", "thread_id": "general", "summary": "s", "body": "b",
                    "idempotency_key": "one"});
                Agent::new(options)
                    .call(Method::MessageSend, &send, deadline)
                    .unwrap_err()
            });
            assert_eq!(w.messages().len(), 1);
            assert_eq!(
                (&failed.why, failed.maybe_done),
                (&Why::Unreachable, true),
                "{thrown_out}"
            );
        }
    }

    /// The other way round: the kernel has carried out the first attempt, its answer is lost, and
    /// then it is busy until the time is over. The refusal speaks of the last attempt only.
    #[test]
    fn a_busy_after_a_lost_answer_does_not_say_that_nothing_was_done() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (home, listener) = w.detour("k.sock");
        let relay = Arc::new(Relay::start(listener, w.home.socket()));
        let after = relay.clone();
        relay.lose("message.send", move || {
            after.every(Some(Every {
                method: "message.send",
                after: 0,
                carry: false,
                error: json!({"code": "busy", "message": "x", "data": {"retry_after_ms": 200}}),
            }));
        });
        let mut options = Options::new(home, file);
        options.call = Duration::from_millis(1_500);
        let mut tools = Tools::for_command(options, 16_384);
        let Value::Object(input) = json!({"to": "bob", "summary": "s", "body": "b"}) else {
            unreachable!()
        };
        let answer = tools.call("swarm_send", input).unwrap();
        assert_eq!(answer.end, End::Unknown, "{}", answer.text);
        let v: Value = serde_json::from_str(&answer.text).unwrap();
        assert_eq!(v["this_call"], "busy");
        assert!(v["retry_key"].is_string());
        assert_eq!(w.messages().len(), 1);
    }

    /// `busy` without a time asks for no repeat (§4), so the model does not wait for one.
    #[test]
    fn busy_without_a_time_is_answered_at_once() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (forger, home) = Forger::new(&w);
        let mut alice = tools(&home, &file);
        call(&mut alice, "swarm_info", &json!({}));
        forger.next("message.inbox", |v| {
            json!({"id": v["id"], "error": {"code": "busy", "message": "m"}}).to_string()
        });
        let (_, is_error) = call(&mut alice, "swarm_inbox", &json!({}));
        assert!(is_error, "a repeat would have found the inbox");
    }

    /// Lets some bytes out and then breaks.
    struct Breaks {
        inner: UnixStream,
        left: Arc<AtomicUsize>,
    }

    impl Read for Breaks {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Write for Breaks {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = buf.len().min(self.left.load(Ordering::SeqCst));
            if n == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let n = self.inner.write(&buf[..n])?;
            self.left.fetch_sub(n, Ordering::SeqCst);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    impl Stream for Breaks {
        fn set_timeout(&self, limit: Duration) -> io::Result<()> {
            self.inner.set_timeout(limit)
        }
    }

    /// Only a request of which no byte left is certain not to have arrived. After either end
    /// the connection takes no other call.
    #[test]
    fn a_request_that_partly_left_may_have_arrived() {
        let mut w = Pair::new();
        let token = Token::read(&w.file("alice")).unwrap();
        let found = Discovery::read(&w.home.path).unwrap();
        for (bytes, error) in [(0, CallError::NotSent), (9, CallError::Lost)] {
            let left = Arc::new(AtomicUsize::new(usize::MAX));
            let inner = UnixStream::connect(w.home.socket()).unwrap();
            let stream = Breaks {
                inner,
                left: left.clone(),
            };
            let end = Instant::now() + Duration::from_secs(10);
            let role = ClientRole::Session;
            let open = Connection::over(Box::new(stream), &found, role, &token, end);
            let (mut connection, _) = open.unwrap();
            left.store(bytes, Ordering::SeqCst);
            let info = |c: &mut Connection| c.call(Method::SessionInfo, &json!({}), end);
            assert_eq!(info(&mut connection), Err(error), "{bytes} bytes");
            left.store(usize::MAX, Ordering::SeqCst);
            assert!(!connection.is_open());
            assert_eq!(info(&mut connection), Err(CallError::NotSent));
        }
    }

    /// The directory of the credential file and the kernel home (§11, §12.7) are real
    /// directories that only the user can enter.
    #[test]
    fn a_link_or_an_open_directory_is_no_private_place() {
        let mut w = Pair::new();
        let good = std::fs::read_to_string(w.file("alice")).unwrap();
        let dir = w.dir();
        let link = w.dir().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        private(&dir.join("credential"), good.as_bytes());
        assert!(Token::read(&dir.join("credential")).is_ok());
        assert!(Token::read(&link.join("credential")).is_err(), "a link");
        let good = dir.join("credential");
        let up = "../".repeat(40);
        let relative = format!("{up}{}", good.strip_prefix("/").unwrap().display());
        assert!(std::fs::read(&relative).is_ok());
        assert!(Token::read(Path::new(&relative)).is_err(), "relative");

        let (home, _listener) = w.detour("k.sock");
        assert!(Discovery::read(&home).is_ok());
        let link = w.dir().join("home");
        std::os::unix::fs::symlink(&home, &link).unwrap();
        assert!(Discovery::read(&link).is_err(), "a link to the home");
        for open in [0o710, 0o701, 0o750] {
            mode(&home, open);
            assert!(Discovery::read(&home).is_err(), "{open:o}");
        }
        mode(&home, 0o700);
        mode(&home.join("discovery.json"), 0o640);
        assert!(Discovery::read(&home).is_err(), "a file for the group");
    }

    /// What a program may print of itself has neither the token nor the secret of the kernel.
    #[test]
    fn debug_forms_have_no_secret() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let secret = text(&w.home.discovery()["discovery_secret"]).to_owned();
        let token = Token::read(&file).unwrap();
        let mut alice = tools(&w.home.path, &file);
        assert!(!call(&mut alice, "swarm_info", &json!({})).1);
        let found = Discovery::read(&w.home.path).unwrap();
        let shown = format!("{token:?} {token:#?} {alice:?} {found:?}");
        let bytes = format!("{:?}", swarm_kernel_proto::b64::decode_32(&secret).unwrap());
        for hidden in w.secrets.iter().chain([&secret, &bytes]) {
            assert!(!shown.contains(hidden.as_str()));
        }
    }
}
