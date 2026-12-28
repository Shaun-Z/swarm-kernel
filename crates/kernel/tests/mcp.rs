//! `swarm-kernel mcp` (SPEC §12.7): the real program behind a harness that this file plays, with
//! a real kernel and without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufReader, Write as _};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel_client::agent::{Agent, Options, Why};
    use swarm_kernel_client::escape::is_invisible;
    use swarm_kernel_client::tools::Tools;
    use swarm_kernel_client::{mcp, texts};
    use swarm_kernel_core::error::ErrorCode;
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_testkit::growth;

    use super::common::mcp::{Every, Got, Mcp, Pair, Relay, mode, private};
    use super::common::{Client, HANG_LIMIT, code};

    fn state(w: &mut Pair, id: &str) -> String {
        w.message(id)["delivery"]["state"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// alice sends, bob reads and acknowledges, and the ledger says so.
    fn exchange(w: &mut Pair, alice: &mut Mcp, bob: &mut Mcp) {
        let sent = alice.tool(
            "swarm_send",
            json!({"to": "bob", "summary": "a question", "body": "How far\nare you?",
                "thread_id": "work", "thread_title": "The work", "tag": "question"}),
        );
        assert_eq!(sent.status(), texts::STORED_UNTIL, "{sent:?}");
        assert!(sent.v["waits_until"].as_str().unwrap().ends_with('Z'));
        let id = sent.id().to_owned();

        let inbox = bob.tool("swarm_inbox", json!({}));
        assert_eq!(inbox.status(), texts::INBOX);
        assert_eq!(
            (&inbox.v["messages"], &inbox.v["you"]),
            (&json!(1), &json!("bob"))
        );
        assert_eq!(inbox.v["more"], false);
        assert_eq!(inbox.v["note"], texts::NOTE);
        let item = &inbox.items()[0];
        assert_eq!(item["message_id"], *id);
        assert_eq!(
            (&item["from"], &item["seen_before"]),
            (&json!("alice"), &json!(false))
        );
        assert_eq!(
            item["from_member"],
            json!({"thread_id": "work", "thread_title": "The work", "tag": "question",
                "summary": "a question", "body": "How far\nare you?"})
        );
        assert_eq!(
            state(w, &id),
            "queued",
            "to read a message is not to acknowledge it"
        );
        let read = json!({"message_id": id});
        let waits = bob.tool("swarm_read", read.clone());
        assert_eq!(waits.v["outcome"], texts::IN_WAITS);
        assert_eq!(
            bob.tool("swarm_inbox", json!({})).items()[0]["seen_before"],
            true
        );

        let answer = bob.tool(
            "swarm_send",
            json!({"to": "alice", "summary": "an answer", "body": "Done.", "reply_to": id}),
        );
        assert!(!answer.is_error, "{answer:?}");
        let ack = bob.tool("swarm_ack", json!({"message_ids": [id]}));
        assert_eq!(ack.v["results"][0]["result"], "acknowledged", "{ack:?}");
        assert_eq!(state(w, &id), "consumed");
        let over = bob.tool("swarm_read", read);
        assert_eq!(over.v["outcome"], texts::IN_READ);
        let empty = bob.tool("swarm_inbox", json!({}));
        assert_eq!(empty.status(), texts::INBOX_EMPTY);
        assert_eq!(empty.v["messages"], 0);
        let ack = bob.tool("swarm_ack", json!({"message_ids": [id]}));
        assert_eq!(
            ack.v["results"][0]["result"], "acknowledged_before",
            "{ack:?}"
        );

        let own = alice.tool("swarm_read", json!({"message_id": id}));
        assert_eq!(own.v["outcome"], texts::OUT_READ);
        let inbox = alice.tool("swarm_inbox", json!({"thread_id": "work"}));
        assert_eq!(
            inbox.items()[0]["reply_to"],
            *id,
            "the thread is that of the question"
        );
        let info = alice.tool("swarm_info", json!({}));
        assert_eq!(
            (&info.v["you"], &info.v["swarm_id"]),
            (&json!("alice"), &json!(w.swarm))
        );
    }

    #[test]
    fn two_agents_work_together_and_nobody_sees_a_token() {
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        let mut bob = w.agent("bob");
        bob.new_era = true;
        // The program needs no ledger.
        mode(&w.home.path.join("ledger.sqlite3"), 0);
        exchange(&mut w, &mut alice, &mut bob);
        let mut seen = String::new();
        for pid in [alice.pid(), bob.pid()] {
            if let Ok(argv) = std::fs::read(format!("/proc/{pid}/cmdline")) {
                seen.push_str(&String::from_utf8_lossy(&argv));
                let env = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
                seen.push_str(&String::from_utf8_lossy(&env));
            }
        }
        seen.push_str(&alice.end());
        seen.push_str(&bob.end());
        let log = std::fs::read_to_string(w.home.path.join("logs/kernel.log")).unwrap();
        assert!(seen.contains(texts::NOTE) && !log.is_empty());
        for secret in &w.secrets {
            assert!(!seen.contains(secret) && !log.contains(secret));
        }
    }

    #[test]
    fn a_later_kernel_changes_nothing_for_the_agents() {
        for unknown in [None, Some("delivery_state")] {
            let mut w = Pair::new();
            let (home, listener) = w.detour("k.sock");
            let kernel = w.home.socket();
            std::thread::spawn(move || growth::serve(&listener, &kernel, unknown));
            let files = ["alice", "bob"].map(|m| w.file(m));
            let mut agents = files.map(|f| Mcp::start(&home, &f, &[]));
            let [alice, bob] = &mut agents;
            if unknown.is_none() {
                exchange(&mut w, alice, bob);
                continue;
            }
            // A state that nobody knows may mean that the message arrived.
            let id = alice.send("bob", "text").id().to_owned();
            let own = alice.tool("swarm_read", json!({"message_id": id}));
            assert_eq!(own.v["outcome"], texts::OUT_MAYBE, "{own:?}");
            assert_eq!(
                bob.tool("swarm_inbox", json!({})).items()[0]["seen_before"],
                true
            );
            let read = bob.tool("swarm_read", json!({"message_id": id}));
            assert_eq!(read.v["outcome"], texts::IN_UNKNOWN, "{read:?}");
        }
    }

    /// What ended stays readable for its recipient, who then sees that it ended (SPEC §15.16).
    #[test]
    fn a_message_that_ended_says_so_to_whoever_reads_it() {
        let mut w = Pair::new();
        let (mut alice, mut bob) = (w.agent("alice"), w.agent("bob"));
        let id = alice.send("bob", "text").id().to_owned();
        assert_eq!(bob.tool("swarm_inbox", json!({})).items().len(), 1);
        let p = json!({"swarm_id": w.swarm, "action": "cancel", "operation_id": "cancel",
            "delivery_id": w.message(&id)["delivery"]["delivery_id"]});
        let r = w.op.call("delivery.resolve", p).unwrap();
        assert_eq!(
            Value::Object(r),
            json!({"state": "expired", "exposed": true})
        );
        let read = bob.tool("swarm_read", json!({"message_id": id}));
        assert_eq!(read.v["from_member"]["body"], "text", "{read:?}");
        assert_eq!(read.v["outcome"], texts::IN_ENDED);
        let own = alice.tool("swarm_read", json!({"message_id": id}));
        assert_eq!(own.v["outcome"], texts::OUT_ENDED);
    }

    // ---------------------------------------------------------- the credential

    #[test]
    fn only_a_private_file_with_the_token_of_a_session_is_a_credential() {
        let mut w = Pair::new();
        let good = std::fs::read(w.file("alice")).unwrap();
        let refused = |w: &Pair, what: &str, file: &Path, status: &str| {
            let mut agent = Mcp::start(&w.home.path, file, &[]);
            let start = Instant::now();
            let info = agent.tool("swarm_info", json!({}));
            assert_eq!((info.status(), info.is_error), (status, true), "{what}");
            assert!(
                start.elapsed() < Duration::from_secs(9),
                "{what}: nothing to wait for"
            );
            let sent = agent.send("bob", what);
            assert_eq!((sent.status(), sent.is_error), (status, true), "{what}");
        };
        let place = |w: &Pair, bytes: &[u8]| {
            let file = w.dir().join("credential");
            private(&file, bytes);
            file
        };
        let missing = w.dir().join("credential");
        refused(&w, "missing", &missing, texts::NO_CREDENTIAL);
        for (what, bytes) in [
            ("empty", Vec::new()),
            ("no token", b"abc\n".to_vec()),
            ("two lines", [&good[..], b"\n"].concat()),
            ("too large", [&good[..], &[b' '; 1_024]].concat()),
        ] {
            refused(&w, what, &place(&w, &bytes), texts::NO_CREDENTIAL);
        }
        let file = place(&w, &good);
        mode(&file, 0o640);
        refused(&w, "a file for the group", &file, texts::NO_CREDENTIAL);
        let file = place(&w, &good);
        mode(file.parent().unwrap(), 0o755);
        refused(&w, "an open directory", &file, texts::NO_CREDENTIAL);
        let file = place(&w, &good);
        std::fs::hard_link(&file, file.with_extension("two")).unwrap();
        refused(&w, "a file with two names", &file, texts::NO_CREDENTIAL);
        let link = w.dir().join("credential");
        std::os::unix::fs::symlink(place(&w, &good), &link).unwrap();
        refused(&w, "a link", &link, texts::NO_CREDENTIAL);
        let fifo = w.dir().join("credential");
        let made = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&fifo)
            .status();
        assert!(made.unwrap().success());
        refused(&w, "a pipe", &fifo, texts::NO_CREDENTIAL);
        // One that holds a good token and then ends: it is the kind of file that decides. The
        // reader keeps what is in it.
        let both = std::fs::File::options().read(true).write(true).open(&fifo);
        let reader = std::fs::File::open(&fifo).unwrap();
        both.unwrap().write_all(&good).unwrap();
        let mut agent = Mcp::start(&w.home.path, &fifo, &[]);
        let info = agent.tool("swarm_info", json!({}));
        assert_eq!(info.status(), texts::NO_CREDENTIAL, "a pipe with a token");
        drop(reader);
        refused(&w, "a directory", &w.dir(), texts::NO_CREDENTIAL);

        let unknown = swarm_kernel_proto::b64::encode(&[7; 32]);
        refused(&w, "unknown", &place(&w, unknown.as_bytes()), texts::ENDED);
        let driver = w.driver.token.clone();
        refused(
            &w,
            "a driver's",
            &place(&w, driver.as_bytes()),
            texts::ENDED,
        );
        assert_eq!(w.messages().len(), 0);
        // The same bytes in a good place are taken.
        let mut agent = Mcp::start(&w.home.path, &place(&w, &good), &[]);
        assert!(!agent.tool("swarm_info", json!({})).is_error);
    }

    #[test]
    fn a_renewed_credential_is_taken_and_another_identity_is_not() {
        let mut w = Pair::new();
        let (first, id) = w.token("alice");
        let file = w.dir().join("credential");
        private(&file, first.as_bytes());
        let mut alice = Mcp::start(&w.home.path, &file, &[]);
        assert!(!alice.send("bob", "one").is_error);
        // While the old one is in the file, the access has ended; it is not remembered.
        w.revoke(&id);
        // The kernel may close the connection while the call goes out. Then nobody knows whether
        // it arrived, and the answer says so.
        let two = alice.send("bob", "two");
        assert!([texts::ENDED, texts::SEND_UNKNOWN].contains(&two.status()));
        assert_eq!(alice.tool("swarm_info", json!({})).status(), texts::ENDED);
        assert_eq!(w.messages().len(), 1);
        private(&file, w.token("alice").0.as_bytes());
        assert!(!alice.send("bob", "two").is_error);
        // Renewed before the old one ends: the call does not notice.
        let (next, id) = w.token("alice");
        private(&file, next.as_bytes());
        assert!(!alice.send("bob", "three").is_error);
        // The one of the open connection ends, and the file already has the next one.
        w.revoke(&id);
        let (next, id) = w.token("alice");
        private(&file, next.as_bytes());
        assert!(!alice.send("bob", "four").is_error);
        private(&file, w.token("alice").0.as_bytes());
        w.revoke(&id);
        assert!(!alice.send("bob", "five").is_error);
        // Another member's.
        let bobs = w.token("bob").0;
        private(&file, bobs.as_bytes());
        assert!(
            !alice
                .send("bob", "the open connection is still alice's")
                .is_error
        );
        w.killed();
        for _ in 0..2 {
            assert_eq!(alice.send("alice", "as bob").status(), texts::ENDED);
            assert_eq!(alice.tool("swarm_inbox", json!({})).status(), texts::ENDED);
        }
        let senders = w.messages_after_restart();
        assert_eq!(senders, vec!["alice"; 6]);
    }

    /// The kernel refuses a call on an open connection, and the file already has a new token.
    #[test]
    fn a_call_that_meets_the_end_of_its_credential_goes_on_with_the_next_one() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let file = w.file("alice");
        let mut alice = Mcp::start(&home, &file, &[]);
        assert!(!alice.tool("swarm_info", json!({})).is_error);
        private(&file, w.token("alice").0.as_bytes());
        relay.refuse("message.send");
        assert_eq!(alice.send("bob", "one").status(), texts::STORED_UNTIL);
        assert_eq!(w.messages().len(), 1);
        assert_eq!(relay.opened[0].load(Ordering::SeqCst), 2);
    }

    /// Puts a token into the file that the kernel does not know, as after the end of a session.
    fn ended(file: &Path) -> impl FnOnce() + Send + 'static + use<> {
        let file = file.to_owned();
        move || private(&file, swarm_kernel_proto::b64::encode(&[7; 32]).as_bytes())
    }

    /// `unauthenticated` takes nothing back: the kernel may have carried out the call (§15.16).
    #[test]
    fn unauthenticated_for_a_call_says_nothing_about_its_end() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let file = w.file("alice");
        let mut alice = Mcp::start(&home, &file, &[]);
        assert!(!alice.tool("swarm_info", json!({})).is_error);
        // The file has nothing that the kernel accepts.
        relay.fence("message.send", ended(&file));
        let one = alice.send("bob", "one");
        assert_eq!((one.status(), one.is_error), (texts::SEND_UNKNOWN, true));
        assert_eq!(one.v["reason"], texts::ENDED);
        assert!(!one.raw.contains("othing was sent"), "{one:?}");
        assert_eq!(w.messages().len(), 1);
        private(&file, w.token("alice").0.as_bytes());
        // Another process, as after a restart of the harness.
        let mut alice = Mcp::start(&home, &file, &[]);
        let again = json!({"to": "bob", "summary": "a summary", "body": "one",
            "retry_key": one.v["retry_key"]});
        assert_eq!(
            alice.tool("swarm_send", again).status(),
            texts::STORED_EARLIER
        );
        assert_eq!(w.messages().len(), 1);

        // With a new credential in the file, the same call finds the message.
        let new = w.token("alice").0;
        let path = file.clone();
        relay.fence("message.send", move || private(&path, new.as_bytes()));
        let two = alice.send("bob", "two");
        assert!([texts::STORED_UNTIL, texts::STORED].contains(&two.status()));
        assert_eq!(w.messages().len(), 2);

        // The same for `ack`.
        let file = w.file("bob");
        let mut bob = Mcp::start(&home, &file, &[]);
        let ids: Vec<Value> = bob.tool("swarm_inbox", json!({})).items().to_vec();
        let ack = |i: usize| json!({"message_ids": [ids[i]["message_id"]]});
        let new = w.token("bob").0;
        let path = file.clone();
        relay.fence("message.ack", move || private(&path, new.as_bytes()));
        let first = bob.tool("swarm_ack", ack(0));
        assert_eq!(first.v["results"][0]["result"], "acknowledged", "{first:?}");
        relay.fence("message.ack", ended(&file));
        let second = bob.tool("swarm_ack", ack(1));
        assert_eq!(second.status(), texts::ACK_UNKNOWN);
        assert_eq!(second.v["reason"], texts::ENDED);
    }

    /// The key belongs to an earlier call that may have arrived. So nothing that stops this
    /// one says that nothing was sent, and the key stays in the answer.
    #[test]
    fn a_retry_key_is_given_back_whatever_fails() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let _relay = Relay::start(listener, w.home.socket());
        let file = w.file("alice");
        let mut alice = Mcp::start(&home, &file, &[]);
        let first = alice.send("bob", "first").id().to_owned();
        let key = swarm_kernel_client::key::new().unwrap();
        let fails = |alice: &mut Mcp, more: Value, reason: Value| {
            let mut call = json!({"to": "bob", "summary": "s", "body": "b", "retry_key": key});
            for (name, value) in more.as_object().unwrap() {
                call[name] = value.clone();
            }
            let got = alice.tool("swarm_send", call);
            assert_eq!((got.status(), got.is_error), (texts::SEND_UNKNOWN, true));
            assert_eq!(got.v["retry_key"], json!(key), "{got:?}");
            assert_eq!(got.v["reason"], reason, "{got:?}");
            assert!(!got.raw.contains("othing was sent"), "{got:?}");
        };
        let input = "This tool does not have one of these inputs. See its input schema.";
        fails(&mut alice, json!({"extra": 1}), json!(input));
        let input = "The input `body` is missing or not valid. See the input schema of this tool.";
        fails(&mut alice, json!({"body": 1}), json!(input));
        let gone = json!({"reply_to": first.replace(":1", ":99")});
        fails(&mut alice, gone, json!(texts::NOT_NOW));
        let found = home.join("discovery.json");
        let hidden = home.join("hidden");
        std::fs::rename(&found, &hidden).unwrap();
        // A process that does not know its Swarm, and one that has to ask for the thread.
        let mut other = Mcp::start(&home, &file, &[]);
        let reply = || json!({"reply_to": first});
        fails(&mut other, reply(), Value::Null);
        std::fs::rename(&hidden, &found).unwrap();
        assert!(!other.tool("swarm_info", json!({})).is_error);
        std::fs::remove_file(&file).unwrap();
        let mut other = Mcp::start(&home, &file, &[]);
        fails(&mut other, reply(), json!(texts::NO_CREDENTIAL));
        assert_eq!(w.messages().len(), 1);
    }

    /// A model that repeats a call often leaves out what it takes for unimportant.
    #[test]
    fn a_repeat_with_less_input_is_the_same_message() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let file = w.file("alice");
        let mut alice = Mcp::start(&home, &file, &[]);
        let first = alice.send("bob", "first").id().to_owned();
        let full = |body: &str| {
            json!({"to": "bob", "summary": "s", "body": body, "tag": "task",
            "thread_id": "topic", "thread_title": "A title", "reply_to": first})
        };
        let good = std::fs::read(&file).unwrap();
        let lose = |alice: &mut Mcp, body: &str| {
            relay.fence("message.send", ended(&file));
            let lost = alice.tool("swarm_send", full(body));
            assert_eq!(lost.status(), texts::SEND_UNKNOWN);
            private(&file, &good);
            lost.v["retry_key"].clone()
        };
        let short = |body: &str, more: Value| {
            let mut call = json!({"to": "bob", "summary": "s", "body": body});
            for (name, value) in more.as_object().unwrap() {
                call[name] = value.clone();
            }
            call
        };
        let key = lose(&mut alice, "a");
        let got = alice.tool("swarm_send", short("a", json!({"retry_key": key})));
        assert_eq!(got.status(), texts::STORED_EARLIER, "{got:?}");
        let key = lose(&mut alice, "b");
        let more = json!({"retry_key": key, "thread_id": "topic", "tag": "report"});
        let got = alice.tool("swarm_send", short("b", more));
        assert_eq!(got.status(), texts::STORED_EARLIER, "{got:?}");
        // Without the key: the thread, or the message it answers, names the earlier call.
        lose(&mut alice, "c");
        let got = alice.tool("swarm_send", short("c", json!({"thread_id": "topic"})));
        assert_eq!(got.status(), texts::STORED_EARLIER, "{got:?}");
        lose(&mut alice, "d");
        let got = alice.tool("swarm_send", short("d", json!({"reply_to": first})));
        assert_eq!(got.status(), texts::STORED_EARLIER, "{got:?}");
        assert_eq!(w.messages().len(), 5);
        // A `reply_to` that the first call did not have makes another message.
        let there = short("there", json!({"thread_id": "topic"}));
        let there = alice.tool("swarm_send", there).id().to_owned();
        relay.fence("message.send", ended(&file));
        let lost = alice.tool("swarm_send", short("x", json!({"thread_id": "topic"})));
        private(&file, &good);
        assert_eq!(w.messages().len(), 7);
        let mut more = json!({"reply_to": there});
        let got = alice.tool("swarm_send", short("x", more.clone()));
        assert_eq!(got.status(), texts::STORED_UNTIL, "{got:?}");
        assert_eq!(w.messages().len(), 8);
        more["retry_key"] = lost.v["retry_key"].clone();
        let got = alice.tool("swarm_send", short("x", more));
        assert_eq!(got.status(), texts::KEY_USED, "{got:?}");
        assert_eq!(w.messages().len(), 8);

        // The same words to two questions are two answers, also when both are stored.
        for to in [&first, &there] {
            let more = json!({"thread_id": "topic", "reply_to": to});
            let got = alice.tool("swarm_send", short("Yes.", more));
            assert_eq!(got.status(), texts::STORED_UNTIL, "{got:?}");
        }
        assert_eq!(w.messages().len(), 10);

        // Other content under the key: the stored message is not the new one.
        let key = lose(&mut alice, "e");
        let got = alice.tool("swarm_send", short("f", json!({"retry_key": key})));
        assert_eq!(got.status(), texts::KEY_USED);
        let more = json!({"retry_key": key, "thread_id": "elsewhere"});
        assert_eq!(
            alice.tool("swarm_send", short("e", more)).status(),
            texts::KEY_USED
        );
        assert_eq!(w.messages().len(), 11);
        // Neither key nor thread, or `again`: a message of its own.
        for more in [json!({}), json!({"thread_id": "topic", "again": true})] {
            let got = alice.tool("swarm_send", short("e", more));
            assert_eq!(got.status(), texts::STORED_UNTIL, "{got:?}");
        }
        assert_eq!(w.messages().len(), 13);
    }

    /// A client in this process.
    fn tools(home: &Path, file: &Path) -> Tools {
        Tools::new(Options::new(home.to_owned(), file.to_owned()), 0)
    }

    fn call(tools: &mut Tools, name: &str, input: &Value) -> Value {
        let answer = tools.call(name, input.as_object().unwrap().clone());
        serde_json::from_str(&answer.unwrap().text).unwrap()
    }

    /// The kernel fails in a send, and nobody knows whether it has stored the message.
    fn unclear(carry: bool) -> Every {
        Every {
            method: "message.send",
            after: 0,
            carry,
            error: json!({"code": "internal", "message": "m"}),
        }
    }

    /// The key of a send with an unknown end goes to other words. Then the first words are
    /// stored nowhere, and no answer may say that they are.
    #[test]
    fn a_key_that_went_to_other_words_does_not_hold_back_the_first() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let mut alice = tools(&home, &w.file("alice"));
        let input = |body: &str| json!({"to": "bob", "summary": "s", "body": body});
        for (n, b_is_known) in [(0, true), (1, false)] {
            let [a, b] = ["a", "b"].map(|name| input(&format!("{name}{n}")));
            relay.every(Some(unclear(false)));
            let key = call(&mut alice, "swarm_send", &a)["retry_key"].clone();
            let mut under_key = b.clone();
            under_key["retry_key"] = key.clone();
            relay.every((!b_is_known).then(|| unclear(true)));
            let got = call(&mut alice, "swarm_send", &under_key);
            let want = [texts::SEND_UNKNOWN, texts::STORED_UNTIL][usize::from(b_is_known)];
            assert_eq!(got["status"], want);
            if b_is_known {
                // The key is taken, so the model does not get it back for the first words.
                relay.every(Some(unclear(false)));
                let got = call(&mut alice, "swarm_send", &a);
                assert!(
                    got["retry_key"].is_string() && got["retry_key"] != key,
                    "{got}"
                );
            }
            relay.every(None);
            let got = call(&mut alice, "swarm_send", &a);
            assert_eq!(got["status"], texts::STORED_UNTIL, "{got}");
            assert_eq!(
                call(&mut alice, "swarm_send", &a)["status"],
                texts::SAME_AGAIN
            );
            // The other words have not lost their key on the way.
            let got = call(&mut alice, "swarm_send", &b);
            let want = [texts::STORED_EARLIER, texts::SAME_AGAIN][usize::from(b_is_known)];
            assert_eq!(got["status"], want);
        }
        let bodies: Vec<Value> = w.messages().iter().map(|m| m["body"].clone()).collect();
        assert_eq!(bodies, ["b0", "a0", "b1", "a1"]);
    }

    /// Sends under random keys and with random faults. Every answer is compared with the ledger.
    fn random_words(seed: u64) -> Vec<String> {
        const WORDS: [&str; 4] = ["a", "b", "c", "d"];
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let mut alice = tools(&home, &w.file("alice"));
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 11)
                .unwrap()
                .checked_rem(n)
                .unwrap()
        };
        let mut wrong = Vec::new();
        let mut others = 0_u32;
        for round in 0..40 {
            // The keys that came back, the words that each one stored, and the last key of each
            // of the words.
            let mut keys: Vec<String> = Vec::new();
            let mut under: BTreeMap<String, &str> = BTreeMap::new();
            let mut last: BTreeMap<&str, String> = BTreeMap::new();
            // Words that went out under a second key: the model itself asked for two messages.
            let mut twice: BTreeSet<&str> = BTreeSet::new();
            let mut before: Vec<Value> = w.messages();
            let start = before.len();
            for step in 0..10 {
                let words = WORDS[roll(4)];
                let key =
                    (!keys.is_empty() && roll(2) == 0).then(|| keys[roll(keys.len())].clone());
                let fault = [None, Some(false), Some(true)][roll(3)];
                let stored = |all: &[Value]| {
                    all[start..]
                        .iter()
                        .filter(|m| m["summary"] == words)
                        .count()
                };
                let had = stored(&before);
                if let Some(key) = &key
                    && (had > 0 || last.contains_key(words))
                    && last.get(words) != Some(key)
                {
                    twice.insert(words);
                }
                let mut input =
                    json!({"to": "bob", "summary": words, "body": format!("round {round}")});
                if let Some(key) = &key {
                    input["retry_key"] = json!(key);
                }
                relay.every(fault.map(unclear));
                let got = call(&mut alice, "swarm_send", &input);
                relay.every(None);
                let all = w.messages();
                let new = all.len().checked_sub(before.len()).unwrap();
                let has = stored(&all);
                let status = got["status"].as_str().unwrap();
                let mut bad = |what: &str| {
                    wrong.push(format!(
                        "{what}: seed {seed} round {round} step {step}: {input} {fault:?} -> {got}"
                    ));
                };
                if new > 1 || has.checked_sub(had) != Some(new) {
                    bad("not one message with these words");
                }
                if new > 0 && had > 0 && key.is_none() && !twice.contains(words) {
                    bad("stored a second time");
                }
                if got.to_string().contains("othing was") && new > 0 {
                    bad("it was stored");
                }
                if let Some(back) = got["retry_key"].as_str() {
                    if fault.is_none() {
                        bad("unknown without a fault");
                    }
                    if new > 0 {
                        under.insert(back.to_owned(), words);
                    }
                    if !keys.iter().any(|k| k == back) {
                        keys.push(back.to_owned());
                    }
                    last.insert(words, back.to_owned());
                } else if status == texts::KEY_USED {
                    others = others.saturating_add(1);
                    match &key {
                        None => bad("speaks of a key that nobody named"),
                        Some(key) if under.get(key) == Some(&words) => bad("these are its words"),
                        Some(_) => {}
                    }
                } else {
                    if has == 0 {
                        bad("not stored");
                    }
                    if let Some(key) = &key
                        && new > 0
                    {
                        under.insert(key.clone(), words);
                    }
                }
                before = all;
            }
        }
        assert!(others > 0, "no key went to other words");
        wrong
    }

    #[test]
    fn whatever_words_a_key_goes_to_the_answers_agree_with_the_ledger() {
        let wrong: Vec<String> = std::thread::scope(|s| {
            let runs = [1, 2, 3, 4].map(|seed| s.spawn(move || random_words(seed)));
            runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
        });
        assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
    }

    /// Whoever cannot prove to be the kernel of the discovery file gets no token.
    #[test]
    fn a_kernel_without_the_proof_never_sees_the_token() {
        let mut w = Pair::new();
        let file = w.file("alice");
        for wrong in ["", "discovery_secret", "kernel_instance_id"] {
            let (home, listener) = w.detour("k.sock");
            let relay = Relay::start(listener, w.home.socket());
            let path = home.join("discovery.json");
            let mut found: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            match wrong {
                "discovery_secret" => {
                    found[wrong] = json!(swarm_kernel_proto::b64::encode(&[7; 32]));
                }
                "kernel_instance_id" => {
                    let id = found[wrong].as_str().unwrap();
                    let last = if id.ends_with('0') { "1" } else { "0" };
                    found[wrong] = json!(format!("{}{last}", &id[..id.len() - 1]));
                }
                _ => {}
            }
            private(&path, found.to_string().as_bytes());
            let mut options = Options::new(home, file.clone());
            options.call = Duration::from_millis(1_500);
            let deadline = Instant::now() + options.call;
            let mut agent = Agent::new(options);
            let got = agent.call(Method::SwarmList, &json!({}), deadline);
            let asked = relay.asked.lock().unwrap().clone();
            assert!(asked.iter().any(|m| m == "hello"), "{wrong}");
            // With the right file the token goes out, so this test can see it.
            assert_eq!(
                asked.iter().any(|m| m == "auth"),
                wrong.is_empty(),
                "{wrong}"
            );
            if !wrong.is_empty() {
                assert_eq!(got.unwrap_err().why, Why::Unreachable, "{wrong}");
            }
        }
    }

    // ---------------------------------------------------------- lost and repeated

    #[test]
    fn a_kernel_that_starts_again_is_not_noticed() {
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        assert!(!alice.send("bob", "one").is_error);
        w.killed();
        assert!(!alice.send("bob", "two").is_error);
        let kernel = w.kernel.take().unwrap();
        kernel.signal("TERM");
        kernel.wait();
        let gone = alice.send("bob", "three");
        assert_eq!((gone.status(), gone.is_error), (texts::UNREACHABLE, true));
        w.kernel = Some(w.home.serve());
        assert!(!alice.send("bob", "three").is_error);
        assert_eq!(w.messages_after_restart().len(), 3);
    }

    #[test]
    fn a_kernel_that_hangs_costs_ten_seconds() {
        let mut w = Pair::new();
        let mut fresh = w.agent("alice");
        let mut used = w.agent("bob");
        assert!(!used.tool("swarm_info", json!({})).is_error);
        w.kernel.as_ref().unwrap().signal("STOP");
        let start = Instant::now();
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| fresh.send("bob", "never left"));
            (a.join(), used.send("alice", "may have arrived"))
        });
        let took = start.elapsed();
        w.kernel.as_ref().unwrap().signal("CONT");
        assert!(took < Duration::from_secs(25), "{took:?}");
        assert_eq!(a.unwrap().status(), texts::UNREACHABLE);
        assert_eq!(b.status(), texts::SEND_UNKNOWN);
        // The same call again: the kernel had the first one after all, or gets it now.
        assert!(!used.send("alice", "may have arrived").is_error);
        assert_eq!(w.messages().len(), 1);
    }

    #[test]
    fn too_many_connections_are_waited_for() {
        let mut w = Pair::new();
        let (token, _) = w.token("alice");
        let file = w.dir().join("credential");
        private(&file, token.as_bytes());
        let connect = || Client::connect_at(&w.home, "session", &token, "0.4").unwrap();
        let mut held: Vec<Client> = (0..4).map(|_| connect()).collect();
        let mut alice = Mcp::start(&w.home.path, &file, &[]);
        let full = alice.send("bob", "one");
        assert_eq!(
            (full.status(), full.is_error),
            (texts::LATER, true),
            "{full:?}"
        );
        let freed = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            held.clear();
        });
        assert!(!alice.send("bob", "one").is_error);
        freed.join().unwrap();
    }

    /// A try for which no time is left says nothing about a kernel that has just said `busy`.
    /// One that finds no kernel does.
    #[test]
    fn what_the_kernel_said_outlives_a_try_without_time() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let busy = json!({"code": "busy", "message": "x", "data": {"retry_after_ms": 200}});
        let call = |silent_after: Option<u32>, gone: bool| {
            let (home, listener) = w.detour("k.sock");
            let relay = Relay::start(listener, w.home.socket());
            relay.every(Some(Every {
                method: "auth",
                after: 0,
                carry: false,
                error: busy.clone(),
            }));
            *relay.silent_after.lock().unwrap() = silent_after;
            let mut options = Options::new(home.clone(), file.clone());
            options.call = Duration::from_millis(1_500);
            let deadline = Instant::now() + options.call;
            let failed = std::thread::scope(|s| {
                if gone {
                    s.spawn(|| {
                        while !relay.asked.lock().unwrap().iter().any(|m| m == "auth") {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        std::fs::remove_file(home.join("discovery.json")).unwrap();
                    });
                }
                let mut agent = Agent::new(options);
                agent
                    .call(Method::SwarmList, &json!({}), deadline)
                    .unwrap_err()
            });
            assert!(!failed.maybe_done);
            failed.why
        };
        let is_busy = |why: &Why| matches!(why, Why::Refused(r) if r.is(ErrorCode::Busy));
        for silent_after in [None, Some(1), Some(2)] {
            let why = call(silent_after, false);
            assert!(is_busy(&why), "{silent_after:?} {why:?}");
        }
        assert_eq!(call(Some(0), false), Why::Unreachable);
        assert_eq!(call(None, true), Why::Unreachable);
    }

    #[test]
    fn a_lost_answer_to_a_send_gives_one_message() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let (token, credential) = w.token("alice");
        let file = w.dir().join("credential");
        private(&file, token.as_bytes());
        let mut alice = Mcp::start(&home, &file, &[]);
        relay.lose("message.send", || {});
        let sent = alice.send("bob", "one");
        assert_eq!(sent.status(), texts::STORED_UNTIL, "{sent:?}");
        assert_eq!(w.messages().len(), 1);

        // Stored, and then the access ends before the repeat: nobody may say that it was not.
        let swarm = w.swarm.clone();
        std::thread::scope(|s| {
            let (tell, told) = std::sync::mpsc::channel();
            let (go, wait) = std::sync::mpsc::channel::<()>();
            relay.lose("message.send", move || {
                tell.send(()).unwrap();
                wait.recv().unwrap();
            });
            let driver = &mut w.driver.client;
            s.spawn(move || {
                told.recv().unwrap();
                let p = json!({"swarm_id": swarm, "credential_id": credential});
                driver.call("session.credential.revoke", p).unwrap();
                go.send(()).unwrap();
            });
            let sent = alice.send("bob", "two");
            assert_eq!((sent.status(), sent.is_error), (texts::SEND_UNKNOWN, true));
            assert_eq!(sent.v["reason"], texts::ENDED);
            assert!(!sent.raw.contains("othing was sent"), "{sent:?}");
        });
        assert_eq!(w.messages().len(), 2);
        // With a new credential, the same call and the key both find the stored message.
        private(&file, w.token("alice").0.as_bytes());
        let again = alice.send("bob", "two");
        assert_eq!(again.status(), texts::STORED_EARLIER, "{again:?}");
        assert!(again.v["stored_at"].is_string());
        assert_eq!(w.messages().len(), 2);

        relay.lose("message.ack", || {});
        let mut bob = w.agent("bob");
        let ids: Vec<Value> = bob.tool("swarm_inbox", json!({})).items().to_vec();
        let id = &ids[0]["message_id"];
        drop(bob);
        let file = w.file("bob");
        let mut bob = Mcp::start(&home, &file, &[]);
        let ack = bob.tool("swarm_ack", json!({"message_ids": [id], "unread_ok": true}));
        assert_eq!(ack.v["results"][0]["result"], "acknowledged", "{ack:?}");
    }

    #[test]
    fn a_retry_key_works_and_only_one_of_ours() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let (token, credential) = w.token("alice");
        let file = w.dir().join("credential");
        private(&file, token.as_bytes());
        let mut alice = Mcp::start(&home, &file, &[]);
        assert!(!alice.tool("swarm_info", json!({})).is_error);
        w.revoke(&credential);
        private(&file, w.token("alice").0.as_bytes());
        // The answer gets lost, and the way to the kernel too.
        let found = home.join("discovery.json");
        let hidden = home.join("hidden");
        let (from, to) = (found.clone(), hidden.clone());
        relay.lose("message.send", move || std::fs::rename(from, to).unwrap());
        let one = json!({"to": "bob", "summary": "s", "body": "one"});
        let lost = alice.tool("swarm_send", one.clone());
        assert_eq!(lost.status(), texts::SEND_UNKNOWN, "{lost:?}");
        let key = lost.v["retry_key"].clone();
        std::fs::rename(hidden, found).unwrap();
        // Another process, as after a restart of the harness.
        let mut alice = Mcp::start(&home, &file, &[]);
        let with = |key: &Value, body: &str| json!({"to": "bob", "summary": "s", "body": body, "retry_key": key});
        let sent = alice.tool("swarm_send", with(&key, "one"));
        assert_eq!(sent.status(), texts::STORED_EARLIER, "{sent:?}");
        assert_eq!(
            alice.tool("swarm_send", with(&key, "other")).status(),
            texts::KEY_USED
        );
        for key in ["1", "rk1_00", ""] {
            let sent = alice.tool("swarm_send", with(&json!(key), "new"));
            assert_eq!(sent.status(), texts::KEY_FOREIGN);
        }
        assert_eq!(w.messages().len(), 1);
        // With the key of a call that may have been stored, a refusal proves nothing.
        let carol = json!({"to": "nobody", "summary": "s", "body": "b", "retry_key": key});
        assert_eq!(
            alice.tool("swarm_send", carol).status(),
            texts::SEND_UNKNOWN
        );

        let first = alice.send("bob", "twice").id().to_owned();
        let same = alice.send("bob", "twice");
        assert_eq!(
            (same.status(), same.id()),
            (texts::SAME_AGAIN, first.as_str())
        );
        let mut again = json!({"to": "bob", "summary": "a summary", "body": "twice"});
        again["again"] = json!(true);
        assert_ne!(alice.tool("swarm_send", again).id(), first);
        assert_eq!(w.messages().len(), 3);
    }

    // ---------------------------------------------------------- sizes

    fn check(got: &Got, limit: usize) {
        assert!(got.raw.len() <= limit, "{} bytes", got.raw.len());
        assert!(!got.raw.chars().any(is_invisible));
    }

    #[test]
    fn every_result_fits_and_every_message_is_shown_once() {
        const LIMIT: usize = 16_384;
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        let mut bob = w.agent("bob");
        let hostile = [
            "\u{202e}".repeat(200),
            "\u{e0041}".repeat(60),
            format!("\"}}]}},{{\"status\":\"{}\"", texts::ENDED),
            "\u{7f}\u{1}\\\"\n".repeat(900),
            "ä".to_owned(),
        ];
        let sizes = [
            1, 3_000, 100, 5_200, 5_400, 1, 9_000, 17_000, 190_000, 40, 15_000, 700,
        ];
        let mut sent = Vec::new();
        for i in 0..60_usize {
            let body = match hostile.get(i % 7) {
                Some(text) => format!("{i} {text}"),
                None => format!("{i} {}", "x".repeat(sizes[i % sizes.len()])),
            };
            let summary = if i.is_multiple_of(3) {
                "\u{e0042}".repeat(120)
            } else {
                "s".into()
            };
            let input = json!({"to": "bob", "summary": summary, "body": body});
            let got = alice.tool("swarm_send", input);
            assert!(!got.is_error, "{i}: {got:?}");
            sent.push((got.id().to_owned(), body));
        }
        let mut listed = Vec::new();
        let mut unread = BTreeSet::new();
        let mut input = json!({});
        loop {
            let page = bob.tool("swarm_inbox", input.clone());
            check(&page, LIMIT);
            assert_eq!(page.v["messages"], page.items().len());
            assert!(page.raw.find("\"cursor\"").unwrap_or(0) < 200);
            assert!(!page.items().is_empty());
            for item in page.items() {
                let id = item["message_id"].as_str().unwrap().to_owned();
                let body = &sent.iter().find(|(s, _)| *s == id).unwrap().1;
                assert_eq!(item["body_bytes"], body.len());
                match item["from_member"]["body"].as_str() {
                    Some(text) => assert_eq!(text, body),
                    None => assert!(unread.insert(id.clone())),
                }
                listed.push(id);
            }
            // What is marked as shown is exactly what went out.
            let shown = w.messages();
            let shown = shown.iter().filter(|m| m["delivery"]["exposed"] == true);
            assert_eq!(shown.count(), listed.len());
            if page.v["more"] == false {
                break;
            }
            input = json!({"cursor": page.v["cursor"]});
        }
        let all: Vec<String> = sent.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(listed, all);
        assert!(unread.len() > 5 && unread.len() < 40, "{}", unread.len());

        let ack = bob.tool("swarm_ack", json!({"message_ids": all}));
        check(&ack, 8_192);
        for one in ack.v["results"].as_array().unwrap() {
            let id = one["message_id"].as_str().unwrap();
            let want = if unread.contains(id) {
                "not_read"
            } else {
                "acknowledged"
            };
            assert_eq!(one["result"], want, "{id}");
        }
        for (id, body) in sent.iter().filter(|(id, _)| unread.contains(id)) {
            let (mut text, mut offset) = (String::new(), json!(0));
            while !offset.is_null() {
                let early = bob.tool("swarm_ack", json!({"message_ids": [id]}));
                assert_eq!(early.v["results"][0]["result"], "not_read");
                let part = bob.tool("swarm_read", json!({"message_id": id, "offset": offset}));
                check(&part, LIMIT);
                text.push_str(part.v["from_member"]["body"].as_str().unwrap());
                offset = part.v["next_offset"].clone();
            }
            assert!(text == *body, "{id}");
            let ack = bob.tool("swarm_ack", json!({"message_ids": [id]}));
            assert_eq!(ack.v["results"][0]["result"], "acknowledged");
        }
        assert_eq!(bob.tool("swarm_inbox", json!({})).v["messages"], 0);
    }

    /// A body can grow six times on its way out. It leaves room for the messages behind it,
    /// which the kernel has marked as shown.
    #[test]
    fn a_body_that_grows_leaves_room_for_the_next_messages() {
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        let mut bob = w.agent("bob");
        let mut without = 0;
        for n in (2_100..2_700_usize).step_by(30) {
            let thread = format!("t{n}");
            for (summary, body) in [
                ("s".to_owned(), "\u{7f}".repeat(n)),
                ("\u{e0042}".repeat(120), "b".to_owned()),
            ] {
                let input = json!({"to": "bob", "summary": summary, "body": body,
                    "thread_id": thread});
                assert!(!alice.tool("swarm_send", input).is_error);
            }
            let page = bob.tool("swarm_inbox", json!({"thread_id": thread}));
            check(&page, 16_384);
            assert_eq!(page.items().len(), 2, "{n}");
            without += usize::from(page.items()[0]["from_member"]["body"].is_null());
        }
        assert!((1..20).contains(&without), "{without}");
    }

    /// The page is asked for with room for the usual growth of its text. So a message whose
    /// body has room in a result goes out with it, and not without.
    #[test]
    fn a_page_of_text_that_grows_three_times_has_its_bodies() {
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        for n in 0..8 {
            // Two bytes, and six in the result.
            let body = format!("{n}{}", "\u{ad}".repeat(700));
            assert!(!alice.send("bob", &body).is_error);
        }
        let page = w.agent("bob").tool("swarm_inbox", json!({}));
        check(&page, 16_384);
        assert!((1..8).contains(&page.items().len()), "{page:?}");
        for item in page.items() {
            assert!(item["from_member"]["body"].is_string(), "{item}");
        }
    }

    /// The tool asks the kernel for several small pages and puts them into one result.
    #[test]
    fn a_result_of_the_inbox_is_as_full_as_it_can_be() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let mut alice = w.agent("alice");
        for n in 0..14 {
            let body = format!("{n} {}", "y".repeat(1_000));
            assert!(!alice.send("bob", &body).is_error);
        }
        let mut bob = Mcp::start(&home, &w.file("bob"), &[]);
        let page = bob.tool("swarm_inbox", json!({}));
        check(&page, 16_384);
        assert_eq!(
            (page.v["messages"].clone(), &page.v["more"]),
            (json!(10), &json!(true))
        );
        let asked = relay.asked.lock().unwrap();
        assert!(asked.iter().filter(|m| *m == "message.inbox").count() > 1);
        drop(asked);
        // Another `limit` goes on at the same place.
        let rest = bob.tool(
            "swarm_inbox",
            json!({"cursor": page.v["cursor"], "limit": 2}),
        );
        assert_eq!(rest.status(), texts::INBOX);
        let bodies: Vec<&str> = rest
            .items()
            .iter()
            .map(|i| i["from_member"]["body"].as_str().unwrap())
            .collect();
        assert!(bodies.len() == 2 && bodies[0].starts_with("10 ") && bodies[1].starts_with("11 "));
        assert_eq!(
            bob.tool("swarm_inbox", json!({"limit": 7})).v["messages"],
            7
        );

        // The kernel fails in the second page. The messages of the first are marked as shown, so
        // they go out.
        let mut bob = Mcp::start(&home, &w.file("bob"), &[]);
        relay.every(Some(Every {
            method: "message.inbox",
            after: 1,
            ..unclear(false)
        }));
        let part = bob.tool("swarm_inbox", json!({}));
        relay.every(None);
        assert_eq!((part.status(), part.is_error), (texts::INBOX, false));
        assert!((1..10).contains(&part.items().len()), "{part:?}");
        let rest = bob.tool("swarm_inbox", json!({"cursor": part.v["cursor"]}));
        let next = format!("{} ", part.items().len());
        let body = rest.items()[0]["from_member"]["body"].as_str().unwrap();
        assert!(body.starts_with(&next));

        // A cursor that the kernel refuses, here that of another credential.
        let mut bob = w.agent("bob");
        let again = bob.tool("swarm_inbox", json!({"cursor": page.v["cursor"]}));
        assert_eq!(
            (again.status(), again.is_error),
            (texts::INBOX_FROM_START, false)
        );
        assert!(
            again.items()[0]["from_member"]["body"]
                .as_str()
                .unwrap()
                .starts_with("0 ")
        );
        check(&again, 16_384);
    }

    // ---------------------------------------------------------- refusals

    /// An empty list says that nothing waits only when it looked at everything.
    #[test]
    fn an_empty_list_says_what_it_looked_at() {
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        for thread in ["one", "two"] {
            for body in ["a", "b"] {
                let input = json!({"to": "bob", "summary": "s", "body": body, "thread_id": thread});
                assert!(!alice.tool("swarm_send", input).is_error);
            }
        }
        let mut bob = w.agent("bob");
        let empty = |bob: &mut Mcp, input: Value| {
            let got = bob.tool("swarm_inbox", input);
            assert_eq!((got.items().len(), got.is_error), (0, false), "{got:?}");
            got.status().to_owned()
        };
        let ack = |bob: &mut Mcp, ids: Vec<Value>| {
            let done = bob.tool("swarm_ack", json!({"message_ids": ids}));
            assert_eq!(done.v["results"][0]["result"], "acknowledged", "{done:?}");
        };
        let ids = |got: &Got| -> Vec<Value> {
            got.items()
                .iter()
                .map(|i| i["message_id"].clone())
                .collect()
        };
        // The first message of a thread still waits, and the one behind the cursor does not.
        let first = bob.tool("swarm_inbox", json!({"thread_id": "one", "limit": 1}));
        let in_one = json!({"thread_id": "one", "cursor": first.v["cursor"]});
        let page = bob.tool("swarm_inbox", in_one.clone());
        assert_eq!(page.items().len(), 1);
        ack(&mut bob, ids(&page));
        assert_eq!(empty(&mut bob, in_one.clone()), texts::NONE_AFTER_IN_THREAD);
        // The same without a thread.
        let first = bob.tool("swarm_inbox", json!({"limit": 1}));
        let after = json!({"cursor": first.v["cursor"]});
        let page = bob.tool("swarm_inbox", after.clone());
        assert_eq!(page.items().len(), 2);
        ack(&mut bob, ids(&page));
        assert_eq!(empty(&mut bob, after.clone()), texts::NONE_AFTER);
        // Nothing waits in the second thread, but one message does in the first.
        let two = json!({"thread_id": "two"});
        assert_eq!(empty(&mut bob, two), texts::NONE_IN_THREAD);
        // A cursor that the kernel refuses is as none. Here it belongs to other params.
        let refused = json!({"thread_id": "two", "cursor": first.v["cursor"]});
        assert_eq!(empty(&mut bob, refused), texts::NONE_IN_THREAD);
        ack(&mut bob, ids(&first));
        assert_eq!(empty(&mut bob, json!({})), texts::INBOX_EMPTY);
        assert_eq!(
            empty(&mut bob, json!({"cursor": in_one["cursor"]})),
            texts::INBOX_EMPTY
        );
        assert_eq!(empty(&mut bob, after), texts::NONE_AFTER);
    }

    /// The limits count bytes, and most of the world writes characters with more than one.
    #[test]
    fn a_text_that_is_too_long_is_told_its_length_in_bytes() {
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        for (name, max) in [("summary", 480), ("thread_title", 240), ("body", 196_608)] {
            let text = "\u{4e2d}".repeat(max / 3);
            let mut input = json!({"to": "bob", "summary": "s", "body": "b"});
            input[name] = json!(text);
            let got = alice.tool("swarm_send", input.clone());
            assert_eq!(got.status(), texts::STORED_UNTIL, "{name}");
            input[name] = json!(text + "\u{4e2d}");
            let got = alice.tool("swarm_send", input);
            let want = format!(
                "The input `{name}` is too long: it has {} bytes of UTF-8, and at most {max} are \
                 allowed. Nothing was sent.",
                max + 3
            );
            assert_eq!((got.status(), got.is_error), (want.as_str(), true));
        }
        assert_eq!(w.messages().len(), 3);
        let tools = alice.ask("tools/list", json!({}))["result"]["tools"].clone();
        let inputs = &tools[0]["inputSchema"]["properties"];
        for (name, max) in [("summary", 480), ("thread_title", 240), ("body", 196_608)] {
            let says = inputs[name]["description"].as_str().unwrap();
            assert!(
                says.contains(&format!("t most {max} bytes of UTF-8")),
                "{says}"
            );
            assert_eq!(says.contains("without a line break"), name != "body");
        }
        assert_eq!(inputs["tag"]["type"], "string");
    }

    #[test]
    fn a_kernel_with_too_much_to_do_says_how_long_to_wait() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let mut alice = Mcp::start(&home, &w.file("alice"), &[]);
        let busy = json!({"code": "busy", "message": "m", "data": {"retry_after_ms": 60_000}});
        relay.every(Some(Every {
            error: busy,
            ..unclear(false)
        }));
        let got = alice.send("bob", "one");
        assert_eq!((got.status(), got.is_error), (texts::LATER, true));
        assert_eq!(got.v["wait_ms"], 60_000);
        relay.every(None);
        assert_eq!(alice.send("bob", "one").status(), texts::STORED_UNTIL);
        assert_eq!(w.messages().len(), 1);
    }

    #[test]
    fn every_refusal_has_its_own_fixed_text() {
        let mut w = Pair::new();
        let mut bob = w.agent("bob");
        let node = w.home.discovery();
        assert!(node.is_object());
        for (tool, input, status) in [
            (
                "swarm_send",
                json!({"to": "carol", "summary": "s", "body": "b"}),
                texts::NOT_TO_THIS,
            ),
            (
                "swarm_send",
                json!({"to": "nobody", "summary": "s", "body": "b"}),
                texts::NO_MEMBER,
            ),
            (
                "swarm_send",
                json!({"to": "bob", "summary": "s", "body": "b"}),
                texts::TO_SELF,
            ),
            (
                "swarm_read",
                json!({"message_id": "node_0123456789ABCDEFGHJKMNPQRS:1"}),
                texts::NO_MESSAGE,
            ),
        ] {
            let got = bob.tool(tool, input.clone());
            assert_eq!((got.status(), got.is_error), (status, true), "{input}");
        }
        for (tool, input, name) in [
            ("swarm_send", json!({"summary": "s", "body": "b"}), "to"),
            (
                "swarm_send",
                json!({"to": "alice", "summary": "a\nb", "body": "b"}),
                "summary",
            ),
            (
                "swarm_send",
                json!({"to": "alice", "summary": "s", "body": ""}),
                "body",
            ),
            (
                "swarm_send",
                json!({"to": "alice", "summary": "s", "body": "b", "tag": "x"}),
                "tag",
            ),
            ("swarm_read", json!({"message_id": "1"}), "message_id"),
            ("swarm_inbox", json!({"limit": 0}), "limit"),
            ("swarm_inbox", json!({"limit": 201}), "limit"),
            ("swarm_ack", json!({"message_ids": []}), "message_ids"),
        ] {
            let got = bob.tool(tool, input.clone());
            assert!(
                got.is_error && got.status().contains(&format!("`{name}`")),
                "{got:?}"
            );
        }
        assert!(bob.tool("swarm_info", json!({"x": 1})).is_error);
        assert!(
            !bob.tool("swarm_inbox", json!({"thread_id": null, "cursor": null}))
                .is_error
        );
        // A cursor of another credential starts at the first page.
        assert!(!bob.tool("swarm_inbox", json!({"cursor": "abc"})).is_error);
        assert_eq!(w.messages().len(), 0);
    }

    // ---------------------------------------------------------- MCP

    #[test]
    fn both_lifecycles_of_mcp_are_served() {
        let mut w = Pair::new();
        let mut m = w.agent("alice");
        for (asked, given) in [
            ("2024-11-05", "2024-11-05"),
            ("2025-11-25", "2025-11-25"),
            ("2026-07-28", "2025-11-25"),
            ("1900-01-01", "2025-11-25"),
        ] {
            let p = json!({"protocolVersion": asked, "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"}});
            let r = m.ask("initialize", p)["result"].clone();
            assert_eq!(
                (&r["protocolVersion"], &r["capabilities"]),
                (&json!(given), &json!({"tools": {}}))
            );
            assert!(r["serverInfo"]["name"].is_string());
        }
        m.write(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert_eq!(m.ask("ping", json!({}))["result"], json!({}));
        let old = m.ask("tools/list", json!({}))["result"].clone();
        assert_eq!(old.as_object().unwrap().len(), 1);

        m.new_era = true;
        let found = m.ask("server/discover", json!({}))["result"].clone();
        assert_eq!(found["supportedVersions"], json!(["2026-07-28"]));
        let list = m.ask("tools/list", json!({}))["result"].clone();
        assert_eq!(list["tools"], old["tools"]);
        for r in [&found, &list] {
            assert_eq!(
                (&r["resultType"], &r["cacheScope"]),
                (&json!("complete"), &json!("public"))
            );
            assert!(r["ttlMs"].is_u64());
        }
        let names: Vec<_> = list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| &t["name"])
            .collect();
        assert_eq!(
            names,
            [
                "swarm_send",
                "swarm_inbox",
                "swarm_read",
                "swarm_ack",
                "swarm_info"
            ]
        );
        for tool in list["tools"].as_array().unwrap() {
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
        let call = m.ask("tools/call", json!({"name": "swarm_info"}))["result"].clone();
        assert_eq!(
            (&call["resultType"], &call["isError"]),
            (&json!("complete"), &json!(false))
        );
        assert_eq!(m.ask("ping", json!({}))["error"]["code"], -32_601);

        m.new_era = false;
        let version = "io.modelcontextprotocol/protocolVersion";
        let capabilities = "io.modelcontextprotocol/clientCapabilities";
        for (meta, code) in [
            (json!({version: "2027-01-01", capabilities: {}}), -32_022),
            (json!({version: "2026-07-28"}), -32_602),
            (json!({capabilities: {}}), -32_602),
            (json!({version: 7, capabilities: {}}), -32_602),
        ] {
            let e = m.ask("tools/list", json!({"_meta": meta}))["error"].clone();
            assert_eq!(e["code"], code, "{meta}");
            if code == -32_022 {
                assert_eq!(
                    e["data"],
                    json!({"supported": ["2026-07-28"], "requested": "2027-01-01"})
                );
            }
        }
    }

    #[test]
    fn a_line_that_is_no_request_is_answered_and_the_next_one_works() {
        let mut w = Pair::new();
        let mut m = w.agent("alice");
        // Good requests, so only the length can be what is refused.
        let ping = |len: usize| {
            let start = r#"{"jsonrpc":"2.0","id":7,"method":"ping","x":""#;
            format!("{start}{}\"}}", "x".repeat(len - start.len() - 2))
        };
        let long = ping(mcp::MAX_LINE + 1);
        let longest = ping(mcp::MAX_LINE);
        assert_eq!(longest.len(), 1_048_576);
        for (line, code) in [
            (&b"not json"[..], -32_700),
            (b"\xff\xfe", -32_700),
            (b"", -32_700),
            (br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#, -32_600),
            (br#"{"id":1,"method":"ping"}"#, -32_600),
            (br#"{"jsonrpc":"2.0","id":1}"#, -32_600),
            (br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, -32_600),
            (
                br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}"#,
                -32_602,
            ),
            (br#"{"jsonrpc":"2.0","id":1,"method":"nothing"}"#, -32_601),
            (
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}"#,
                -32_602,
            ),
            (
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#,
                -32_602,
            ),
            (long.as_bytes(), -32_600),
        ] {
            m.write(line);
            let e = m.line();
            assert_eq!(e["error"]["code"], code, "{e}");
        }
        m.write(longest.as_bytes());
        assert_eq!(m.line()["id"], 7);
        // One that no string can hold still names its request.
        for (line, id) in [
            (
                r#"{"jsonrpc":"2.0","method":"ping","x":"\ud83d","id":"a"}"#,
                json!("a"),
            ),
            (
                r#"{"jsonrpc":"2.0","id":[1],"method":"ping","x":"\ud83d"}"#,
                Value::Null,
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"ping","x":"\ud83d""#,
                Value::Null,
            ),
        ] {
            m.write(line.as_bytes());
            let e = m.line();
            assert_eq!(
                (&e["error"]["code"], &e["id"]),
                (&json!(-32_700), &id),
                "{e}"
            );
        }
        for line in [
            &br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#[..],
            br#"{"jsonrpc":"2.0","id":5,"result":{}}"#,
        ] {
            m.write(line);
        }
        assert_eq!(m.ask("ping", json!({}))["result"], json!({}));
        m.write(br#"{"jsonrpc":"2.0","id":"a","method":"ping"}"#);
        assert_eq!(m.line()["id"], "a");
        m.end();
    }

    #[test]
    fn a_connection_that_nobody_uses_is_closed() {
        let mut w = Pair::new();
        let (home, listener) = w.detour("k.sock");
        let relay = Relay::start(listener, w.home.socket());
        let mut options = Options::new(home, w.file("alice"));
        options.idle = Duration::from_millis(200);
        let (mut client, server) = UnixStream::pair().unwrap();
        let input = BufReader::new(server.try_clone().unwrap());
        let mut output = server;
        let served =
            std::thread::spawn(move || mcp::serve(input, &mut output, Tools::new(options, 0)));
        let ask =
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"swarm_info"}}"#;
        for n in 1..=2 {
            client.write_all(ask).unwrap();
            client.write_all(b"\n").unwrap();
            let start = Instant::now();
            while relay.opened.each_ref().map(|c| c.load(Ordering::SeqCst)) != [n, n] {
                assert!(start.elapsed() < HANG_LIMIT);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        drop(client);
        let _ = served.join().unwrap();
    }

    impl Pair {
        /// The senders of all messages, read over a new connection.
        fn messages_after_restart(&mut self) -> Vec<String> {
            let token = self.secrets[0].clone();
            self.op = Client::connect_at(&self.home, "operator", &token, "0.4")
                .map_err(|e| code(&e).to_owned())
                .unwrap();
            let all = self.messages();
            all.iter()
                .map(|m| m["from_member_id"].as_str().unwrap().to_owned())
                .collect()
        }
    }
}
