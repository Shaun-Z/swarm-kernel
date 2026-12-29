//! `swarm-kernel agent` (SPEC §12.8): the real program, run as an agent runs it, with a real
//! kernel and without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};

    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use serde_json::{Value, json};
    use swarm_kernel_client::key;
    use swarm_kernel_client::texts::{self, Caller};
    use swarm_kernel_core::ErrorCode;

    use super::common::mcp::{Every, Got, Mcp, Pair, Relay, mode, private};
    use super::common::{BIN, Client, HANG_LIMIT};

    const FILE: &str = "SWARM_KERNEL_CREDENTIAL_FILE";
    const SPEC: &str = include_str!("../../../protocol/SPEC.md");
    const ERRORS: &str = include_str!("../../../protocol/schema/error.json");

    /// An agent that can run commands.
    #[derive(Clone)]
    struct Shell {
        home: PathBuf,
        file: PathBuf,
    }

    /// What one command left.
    #[derive(Debug)]
    struct Ran {
        code: i32,
        out: String,
        err: String,
        v: Value,
    }

    impl Ran {
        fn of(done: Output) -> Self {
            let [out, err] = [done.stdout, done.stderr].map(|b| String::from_utf8(b).unwrap());
            Self {
                code: done.status.code().unwrap(),
                v: serde_json::from_str(&out).unwrap_or_default(),
                out,
                err,
            }
        }
        fn status(&self) -> &str {
            self.v["status"].as_str().unwrap()
        }
        fn id(&self) -> &str {
            self.v["message_id"].as_str().unwrap()
        }
        fn key(&self) -> &str {
            self.v["retry_key"].as_str().unwrap()
        }
    }

    impl Shell {
        fn new(w: &mut Pair, member: &str) -> Self {
            let file = w.file(member);
            Self {
                home: w.home.path.clone(),
                file,
            }
        }

        /// The same agent, whose calls go through a relay.
        fn through(&self, home: &Path) -> Self {
            Self {
                home: home.to_owned(),
                file: self.file.clone(),
            }
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut c = Command::new(BIN);
            c.arg("--home").arg(&self.home).arg("agent").args(args);
            c.env_remove("SWARM_KERNEL_HOME").env(FILE, &self.file);
            c.stdin(Stdio::null());
            c.stdout(Stdio::piped()).stderr(Stdio::piped());
            c
        }

        fn run(&self, args: &[&str]) -> Ran {
            Ran::of(self.command(args).output().unwrap())
        }

        fn begin(&self, input: &[u8]) -> Child {
            let mut child = self
                .command(&["send"])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            // A program that has refused its input early no longer reads it.
            let _ = child.stdin.take().unwrap().write_all(input);
            child
        }

        fn send(&self, input: &Value) -> Ran {
            let child = self.begin(input.to_string().as_bytes());
            Ran::of(child.wait_with_output().unwrap())
        }
    }

    fn note(to: &str, body: &str) -> Value {
        json!({"to": to, "summary": "a summary", "body": body})
    }

    fn with(mut input: Value, name: &str, value: impl Into<Value>) -> Value {
        input[name] = value.into();
        input
    }

    fn relay(w: &Pair) -> (PathBuf, Relay) {
        let (home, listener) = w.detour("k.sock");
        (home, Relay::start(listener, w.home.socket()))
    }

    fn every(method: &'static str, error: Value) -> Option<Every> {
        Some(Every {
            method,
            after: 0,
            carry: false,
            error,
        })
    }

    #[test]
    fn two_agents_work_together_through_commands() {
        let mut w = Pair::new();
        let (alice, bob) = (Shell::new(&mut w, "alice"), Shell::new(&mut w, "bob"));
        let mut printed = String::new();
        let mut good = |ran: Ran| {
            assert_eq!((ran.code, ran.err.as_str()), (0, ""), "{ran:?}");
            printed.push_str(&ran.out);
            ran
        };
        let question = json!({"to": "bob", "summary": "a question", "body": "How far\nare you?",
            "thread_id": "work", "thread_title": "The work", "tag": "question"});
        let sent = good(alice.send(&question));
        assert_eq!(sent.status(), texts::STORED_UNTIL);
        let id = sent.id();

        let inbox = good(bob.run(&["inbox"]));
        let item = &inbox.v["items"][0];
        assert_eq!(
            (&item["message_id"], &item["from"]),
            (&json!(id), &json!("alice"))
        );
        assert_eq!(item["from_member"]["body"], "How far\nare you?");
        let read = good(bob.run(&["read", "--message-id", id]));
        assert_eq!(read.v["from_member"]["body"], "How far\nare you?");
        let reply = good(bob.send(&with(note("alice", "Done."), "reply_to", id)));
        let acked = good(bob.run(&["ack", "--message-id", id]));
        assert_eq!(acked.v["results"][0]["result"], "acknowledged");
        assert_eq!(good(bob.run(&["inbox"])).status(), texts::INBOX_EMPTY);

        let own = good(alice.run(&["read", "--message-id", id]));
        assert_eq!(own.v["outcome"], texts::OUT_READ);
        let inbox = good(alice.run(&["inbox", "--thread-id", "work"]));
        assert_eq!(inbox.v["items"][0]["reply_to"], *id);
        good(alice.run(&["ack", "--message-id", reply.id()]));
        for m in w.messages() {
            assert_eq!(m["delivery"]["state"], "consumed", "{m}");
        }
        let info = good(alice.run(&["info"]));
        assert_eq!(
            (&info.v["you"], &info.v["swarm_id"]),
            (&json!("alice"), &json!(w.swarm))
        );
        for secret in &w.secrets {
            assert!(!printed.contains(secret.as_str()));
        }
    }

    #[test]
    fn a_command_and_an_mcp_server_work_together() {
        let mut w = Pair::new();
        let (alice, mut bob) = (Shell::new(&mut w, "alice"), w.agent("bob"));
        let sent = alice.send(&note("bob", "one"));
        assert_eq!(
            bob.tool("swarm_inbox", json!({})).items()[0]["message_id"],
            *sent.id()
        );
        let reply = bob.tool(
            "swarm_send",
            with(note("alice", "two"), "reply_to", sent.id()),
        );
        let ack = bob.tool("swarm_ack", json!({"message_ids": [sent.id()]}));
        assert_eq!(ack.v["results"][0]["result"], "acknowledged");
        let inbox = alice.run(&["inbox"]);
        assert_eq!(inbox.v["items"][0]["message_id"], *reply.id());
        assert_eq!(alice.run(&["ack", "--message-id", reply.id()]).code, 0);
        for m in w.messages() {
            assert_eq!(m["delivery"]["state"], "consumed", "{m}");
        }
    }

    /// The sentences of a command as those of a tool, and without what each send has anew.
    fn alike(result: &Value, tool: &str) -> Value {
        let mut text = result.to_string();
        let quoted = |t: &str| {
            serde_json::to_string(t)
                .unwrap()
                .trim_matches('"')
                .to_owned()
        };
        let (ours, theirs) = (Caller::Command.words().all(), Caller::Tool.words().all());
        for (own, other) in ours.iter().zip(&theirs) {
            text = text.replace(&quoted(own), &quoted(other));
        }
        if tool == "swarm_ack" {
            text = text.replace("`--message-id`", "`message_ids`");
        }
        for name in [
            "message-id",
            "thread-id",
            "cursor",
            "limit",
            "offset",
            "after",
        ] {
            text = text.replace(
                &format!("`--{name}`"),
                &format!("`{}`", name.replace('-', "_")),
            );
        }
        // Only a command names the input that it does not have.
        text = text.replace("There is no input `member`. ", "");
        let mut v: Value = serde_json::from_str(&text).unwrap();
        if tool == "swarm_send" {
            for name in ["message_id", "waits_until"] {
                if let Some(value) = v.get_mut(name) {
                    *value = json!("new");
                }
            }
        }
        v
    }

    /// One table of calls. Each goes to the MCP server and to the command, and both answers are
    /// the same object. The number is the exit code.
    #[test]
    fn a_command_answers_what_the_tool_answers() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let mut server = Mcp::start(&w.home.path, &alice.file, &[]);
        let mut bob = w.agent("bob");
        let long = bob
            .send("alice", &"é\u{202e}".repeat(20_000))
            .id()
            .to_owned();
        let two = bob.tool(
            "swarm_send",
            with(note("alice", "two"), "thread_id", "other"),
        );
        let two = two.id().to_owned();
        let old = bob.send("alice", "over").id().to_owned();
        server.tool("swarm_inbox", json!({}));
        server.tool(
            "swarm_ack",
            json!({"message_ids": [old], "unread_ok": true}),
        );
        let cursor = server.tool("swarm_inbox", json!({"limit": 1})).v["cursor"].clone();
        let cursor = cursor.as_str().unwrap().to_owned();
        let none = "node_0123456789ABCDEFGHJKMNPQRS:1";
        let foreign = "rk1_AAAA";
        let full = json!({"to": "bob", "summary": "all", "body": "b", "thread_id": "t",
            "thread_title": "T", "tag": "report", "reply_to": two, "retry_key": null});
        let sends = [
            (0, note("bob", "plain")),
            (0, full),
            (
                0,
                with(note("bob", "in its thread"), "reply_to", two.as_str()),
            ),
            (2, json!({})),
            (2, json!({"summary": "s", "body": "b"})),
            (2, with(note("bob", "x"), "summary", "a\nb")),
            (2, with(note("bob", "x"), "summary", "é".repeat(241))),
            (2, note("bob", "")),
            (2, note("bob", &"x".repeat(196_609))),
            (2, with(note("bob", "x"), "tag", "x")),
            (2, with(note("bob", "x"), "reply_to", "1")),
            (2, with(note("bob", "x"), "retry_key", foreign)),
            (2, with(note("bob", "x"), "member", "bob")),
            (2, note("alice", "to myself")),
            (3, note("nobody", "x")),
            (3, with(note("bob", "x"), "reply_to", none)),
        ];
        let many: Vec<&str> = ["--message-id", none].repeat(65);
        let ids = vec![none; 65];
        let others: [(i32, &str, Value, Vec<&str>); 22] = [
            (0, "info", json!({}), vec![]),
            (0, "info", json!({"after": "bob"}), vec!["--after", "bob"]),
            (0, "info", json!({"after": "zoe"}), vec!["--after", "zoe"]),
            (2, "info", json!({"after": "a b"}), vec!["--after", "a b"]),
            (0, "inbox", json!({}), vec![]),
            (0, "inbox", json!({"limit": 1}), vec!["--limit", "1"]),
            (
                0,
                "inbox",
                json!({"thread_id": "other"}),
                vec!["--thread-id", "other"],
            ),
            (
                0,
                "inbox",
                json!({"thread_id": "empty"}),
                vec!["--thread-id", "empty"],
            ),
            (
                0,
                "inbox",
                json!({"cursor": cursor}),
                vec!["--cursor", &cursor],
            ),
            (
                0,
                "inbox",
                json!({"cursor": cursor, "thread_id": "empty"}),
                vec!["--cursor", &cursor, "--thread-id", "empty"],
            ),
            (
                0,
                "inbox",
                json!({"cursor": "abc"}),
                vec!["--cursor", "abc"],
            ),
            (2, "inbox", json!({"limit": 0}), vec!["--limit", "0"]),
            (2, "inbox", json!({"limit": "x"}), vec!["--limit", "x"]),
            (
                2,
                "inbox",
                json!({"thread_id": "a b"}),
                vec!["--thread-id", "a b"],
            ),
            (
                0,
                "read",
                json!({"message_id": long}),
                vec!["--message-id", &long],
            ),
            (
                0,
                "read",
                json!({"message_id": long, "offset": 90}),
                vec!["--message-id", &long, "--offset", "90"],
            ),
            (
                2,
                "read",
                json!({"message_id": long, "offset": 1}),
                vec!["--message-id", &long, "--offset", "1"],
            ),
            (2, "read", json!({}), vec![]),
            (
                3,
                "read",
                json!({"message_id": none}),
                vec!["--message-id", none],
            ),
            (2, "ack", json!({"message_ids": []}), vec![]),
            (2, "ack", json!({"message_ids": ids}), many),
            // `unread_ok` is what a command always does.
            (
                0,
                "ack",
                json!({"message_ids": [old, none, old], "unread_ok": true}),
                vec![
                    "--message-id",
                    &old,
                    "--message-id",
                    none,
                    "--message-id",
                    &old,
                ],
            ),
        ];
        let same = |code: i32, tool: &str, input: &Value, got: Got, ran: Ran| {
            assert_eq!((ran.code, ran.err.as_str()), (code, ""), "{input}: {ran:?}");
            assert_eq!(alike(&ran.v, tool), alike(&got.v, tool), "{input}");
            assert_eq!(got.is_error, code != 0, "{input}");
            // The order of the fields is the same too, and nothing invisible gets out.
            let first = |raw: &str| raw.chars().take(10).collect::<String>();
            assert_eq!(first(&ran.out), first(&got.raw));
            assert!(
                ran.out.ends_with("}\n") && ran.out.len() <= 16_385,
                "{input}"
            );
        };
        for (code, input) in sends {
            let got = server.tool("swarm_send", input.clone());
            same(code, "swarm_send", &input, got, alice.send(&input));
        }
        for (code, name, input, args) in others {
            let tool = format!("swarm_{name}");
            let got = server.tool(&tool, input.clone());
            same(
                code,
                &tool,
                &input,
                got,
                alice.run(&[&[name], &args[..]].concat()),
            );
        }

        let refused = alice.send(&with(note("bob", "x"), "member", "bob"));
        assert!(refused.status().starts_with("There is no input `member`. "));

        // The two inputs that a command does not have.
        let again = with(note("bob", "plain"), "again", true);
        assert!(!server.tool("swarm_send", again.clone()).is_error);
        let refused = alice.send(&with(note("bob", "plain"), "again", false));
        assert_eq!(refused.code, 2);
        let refused = alice.send(&again);
        assert_eq!(refused.code, 2);
        assert!(refused.status().contains("`again`"), "{refused:?}");
        let refused = alice.send(&with(note("bob", "plain"), "two\nlines", true));
        assert!(!refused.out.contains("lines"), "{refused:?}");
        assert_eq!(refused.code, 2);
        // The text of a message is no argument, and the error does not repeat it.
        for args in [
            &["send", "words"][..],
            &["send", "--body", "words"],
            &["words"],
        ] {
            let refused = alice.run(args);
            assert_eq!((refused.code, refused.out.as_str()), (2, ""));
            assert!(!refused.err.contains("words"), "{refused:?}");
        }
        let refused = alice.run(&["ack", "--message-id", &two, "--unread-ok", "true"]);
        assert_eq!((refused.code, refused.out.as_str()), (2, ""));
        assert!(refused.err.contains("--unread-ok"), "{refused:?}");
        // Three good sends of each, and one with `again`.
        let own = w
            .messages()
            .iter()
            .filter(|m| m["to_member_id"] == "bob")
            .count();
        assert_eq!(own, 7);
    }

    /// The table of SPEC §12.8 that gives each error code its exit code.
    fn table() -> Vec<(String, [i32; 3])> {
        let (_, rest) = SPEC.split_once("| Error code | `send` | `ack` |").unwrap();
        let rows = rest.lines().skip(2).take_while(|l| l.starts_with('|'));
        rows.map(|row| {
            let cells: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
            let [code, send, ack, reads] = cells[..] else {
                panic!("{row}")
            };
            let code = code.trim_matches('`').to_owned();
            (code, [send, ack, reads].map(|n| n.parse().unwrap()))
        })
        .collect()
    }

    /// One call of each command, and the method that it makes.
    fn calls(id: &str) -> [(&'static str, &'static str, Vec<String>); 4] {
        let id = || vec!["--message-id".to_owned(), id.to_owned()];
        [
            ("ack", "message.ack", id()),
            ("inbox", "message.inbox", vec![]),
            ("read", "message.get", id()),
            ("info", "session.info", vec![]),
        ]
    }

    #[test]
    fn every_error_code_has_the_exit_code_of_the_specification() {
        let mut w = Pair::new();
        let id = w.agent("bob").send("alice", "one").id().to_owned();
        let alice = Shell::new(&mut w, "alice");
        let table = table();
        let known: Vec<&str> = table.iter().map(|(code, _)| code.as_str()).collect();
        let want: Vec<&str> = ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .chain(["any other"])
            .collect();
        assert_eq!(known, want);
        std::thread::scope(|s| {
            for (code, [send, ack, reads]) in &table {
                let (home, relay) = relay(&w);
                let (alice, id) = (alice.through(&home), &id);
                s.spawn(move || {
                    let code = match code.as_str() {
                        "any other" => "later_code",
                        code => code,
                    };
                    let error = json!({"code": code, "message": "secret words"});
                    relay.every(every("message.send", error.clone()));
                    let ran = alice.send(&note("bob", "one"));
                    assert_eq!(ran.code, *send, "send {code}: {ran:?}");
                    // Only an unknown end gives a key, and says what the call got.
                    let this_call = match code {
                        "later_code" => "unknown_code",
                        "unauthenticated" => "access_ended",
                        code => code,
                    };
                    assert_eq!(ran.v.get("retry_key").is_some(), ran.code == 5, "{ran:?}");
                    if ran.code == 5 {
                        assert_eq!(ran.v["this_call"], this_call);
                    }
                    let key = key::new().unwrap();
                    let ran = alice.send(&with(note("bob", "one"), "retry_key", key.as_str()));
                    if code == "conflict" {
                        assert_eq!((ran.code, ran.v.get("retry_key")), (3, None));
                    } else {
                        assert_eq!((ran.code, ran.key()), (5, key.as_str()), "{code}");
                        assert_eq!(ran.v["this_call"], this_call);
                    }
                    assert!(!ran.out.contains("secret"), "{ran:?}");

                    for (name, method, args) in calls(id) {
                        // The kernel says who the member is before the acknowledgement.
                        let args: Vec<&str> = args.iter().map(String::as_str).collect();
                        relay.every(every(method, error.clone()));
                        let ran = alice.run(&[&[name], &args[..]].concat());
                        let want = if name == "ack" { ack } else { reads };
                        assert_eq!(ran.code, *want, "{name} {code}: {ran:?}");
                        if ran.code == 5 {
                            assert_eq!(ran.v["this_call"], this_call);
                        }
                    }
                });
            }
        });
        assert_eq!(w.messages().len(), 1);
    }

    #[test]
    fn a_conflict_with_a_reason_passes_only_when_it_can() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let (home, relay) = relay(&w);
        let alice = alice.through(&home);
        for (reason, send, inbox) in [
            ("transition_in_progress", 4, 4),
            ("not_kernel_authority", 3, 3),
            ("capability_required", 3, 3),
            ("a_later_reason", 3, 3),
            ("already_committed", 0, 3),
        ] {
            let error = json!({"code": "conflict", "message": "m", "data": {"reason": reason}});
            relay.every(every("message.send", error.clone()));
            assert_eq!(alice.send(&note("bob", "x")).code, send, "{reason}");
            relay.every(every("message.inbox", error));
            assert_eq!(alice.run(&["inbox"]).code, inbox, "{reason}");
        }
    }

    /// Every reason that the schema has for a `conflict`, also those of the extension.
    fn conflict_reasons() -> Vec<String> {
        let schema: Value = serde_json::from_str(ERRORS).unwrap();
        let mut found = Vec::new();
        for one in schema["$defs"]["conflict_data"]["oneOf"]
            .as_array()
            .unwrap()
        {
            let reason = &one["properties"]["reason"];
            let list = reason["enum"].as_array().cloned();
            for name in list.unwrap_or_else(|| vec![reason["const"].clone()]) {
                found.push(name.as_str().unwrap().to_owned());
            }
        }
        assert!(found.len() > 30, "{found:?}");
        found
    }

    /// What the result of a send says when the kernel answered it with a `conflict`. With a key
    /// the end is unknown, and a repeat is advised only for what passes by itself.
    fn check_conflict(reason: &Value, key: Option<&str>, v: &Value, end: Option<i32>) {
        let at = format!("{reason} {key:?} {v} {end:?}");
        let name = reason.as_str().unwrap_or("not a text");
        let alone = match name {
            "transition_in_progress" => (texts::NOT_NOW, 4),
            "capability_required" => (texts::TOO_OLD, 3),
            "already_committed" => (texts::STORED_SOMEHOW, 0),
            _ => (texts::NOT_NOW, 3),
        };
        let Some(key) = key.filter(|_| name != "already_committed") else {
            assert_eq!(v["status"], alone.0, "{at}");
            assert!(end.is_none_or(|end| end == alone.1), "{at}");
            assert_eq!(v.get("this_call"), None, "{at}");
            return;
        };
        assert!(end.is_none_or(|end| end == 5), "{at}");
        assert_eq!(v["retry_key"], json!(key), "{at}");
        if name == "transition_in_progress" {
            assert_eq!(v["this_call"], "conflict", "{at}");
        } else {
            assert_eq!(v["this_call"], "lasting_conflict", "{at}");
            assert_eq!(v["reason"], alone.0, "{at}");
        }
    }

    #[test]
    fn only_a_conflict_that_can_pass_is_told_as_one_to_repeat() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let mut reasons: Vec<Value> = conflict_reasons().into_iter().map(Value::from).collect();
        reasons.extend([json!("a_later_reason"), json!(""), json!(5), json!(["x"])]);
        std::thread::scope(|s| {
            // Two parts: the kernel limits the connections of one credential.
            for part in reasons.chunks(reasons.len().div_ceil(2)) {
                let (home, relay) = relay(&w);
                let alice = alice.through(&home);
                s.spawn(move || {
                    let mut mcp = Mcp::start(&home, &alice.file, &[]);
                    for reason in part {
                        let error =
                            json!({"code": "conflict", "message": "m", "data": {"reason": reason}});
                        relay.every(every("message.send", error));
                        for key in [None, Some(key::new().unwrap())] {
                            let key = key.as_deref();
                            let mut call = note("bob", &format!("{reason}{key:?}"));
                            if let Some(key) = key {
                                call["retry_key"] = json!(key);
                            }
                            let ran = alice.send(&call);
                            check_conflict(reason, key, &ran.v, Some(ran.code));
                            let got = mcp.tool("swarm_send", call);
                            check_conflict(reason, key, &got.v, None);
                        }
                    }
                });
            }
        });
        assert_eq!(w.messages().len(), 0);
    }

    /// The first answer is lost and the repeat of the same call meets a lasting `conflict`.
    #[test]
    fn a_lasting_conflict_after_a_lost_answer_is_not_told_as_one_to_repeat() {
        let mut w = Pair::new();
        let id = w.agent("bob").send("alice", "one").id().to_owned();
        let alice = Shell::new(&mut w, "alice");
        for (reason, this_call, said) in [
            ("a_later_reason", "lasting_conflict", json!(texts::NOT_NOW)),
            ("transition_in_progress", "conflict", Value::Null),
        ] {
            for method in ["message.send", "message.ack"] {
                let (home, relay) = relay(&w);
                let through = alice.through(&home);
                let error = json!({"code": "conflict", "message": "m", "data": {"reason": reason}});
                let next = relay.clone();
                relay.lose(method, move || next.every(every(method, error)));
                let ran = if method == "message.send" {
                    through.send(&note("bob", reason))
                } else {
                    through.run(&["ack", "--message-id", &id])
                };
                assert_eq!(ran.code, 5, "{ran:?}");
                assert_eq!(ran.v["this_call"], this_call, "{ran:?}");
                assert_eq!(ran.v["reason"], said, "{ran:?}");
            }
        }
    }

    #[test]
    fn an_acknowledgement_is_done_only_when_the_kernel_answered_for_every_message() {
        let mut w = Pair::new();
        let mut bob = w.agent("bob");
        let ids = ["one", "two"].map(|body| bob.send("alice", body).id().to_owned());
        let alice = Shell::new(&mut w, "alice");
        let (home, relay) = relay(&w);
        let through = alice.through(&home);
        let [a, b] = ids.each_ref().map(|id| {
            let (node, seq) = id.split_once(':').unwrap();
            json!({"swarm_id": w.swarm, "origin_node": node,
                "origin_seq": seq.parse::<u64>().unwrap()})
        });
        let one = |id: &Value, result: &str| json!({"message_id": id, "result": result});
        let args = ["ack", "--message-id", &ids[0], "--message-id", &ids[1]];
        for (results, code) in [
            (json!([one(&a, "consumed"), one(&b, "closed")]), 0),
            (
                json!([one(&a, "not_found"), one(&b, "already_consumed")]),
                0,
            ),
            (json!([one(&a, "consumed"), one(&b, "a_later_word")]), 5),
            (json!([one(&a, "consumed")]), 5),
            (json!("no list"), 5),
        ] {
            let answer = json!({"result": {"results": results}});
            relay.every(every("message.ack", answer));
            let ran = through.run(&args);
            assert_eq!(ran.code, code, "{results}: {ran:?}");
            // An answer that says too little is told for each message, an unreadable one for all.
            let whole = ran.v.get("results").is_some();
            assert_eq!(whole, results.is_array(), "{ran:?}");
            let this_call = (code == 5).then(|| json!("unreadable_answer"));
            assert_eq!(ran.v.get("this_call"), this_call.as_ref(), "{ran:?}");
            let input = json!({"message_ids": ids, "unread_ok": true});
            let got = Mcp::start(&home, &alice.file, &[]).tool("swarm_ack", input);
            assert_eq!(got.v.get("this_call"), this_call.as_ref(), "{got:?}");
        }
        assert_eq!(alice.run(&args).code, 0);
    }

    // ------------------------------------------------------------ unknown ends

    /// A call goes on for 10 s and then ends. `before` was taken before the program started, so it
    /// proves that the call did not give up early. `reached` was taken when the program had just
    /// reached the other side, so its own time was running by then: the start of the program, which
    /// can take seconds on a loaded machine, is no part of the upper bound.
    fn took_its_time(what: &str, before: Instant, reached: Instant, end: Instant) {
        let (whole, own) = (end.duration_since(before), end.duration_since(reached));
        assert!(
            whole >= Duration::from_millis(9_500),
            "{what}: gave up {whole:?} after its start"
        );
        assert!(
            own < Duration::from_secs(13),
            "{what}: ended {own:?} after its first try, {whole:?} after its start"
        );
    }

    /// A kernel that closes the first connection and is gone from then on. The second value says
    /// when that connection came.
    fn vanishing(w: &Pair) -> (PathBuf, Receiver<Instant>) {
        let (home, listener) = w.detour("k.sock");
        let (tell, first) = channel();
        let found = home.join("discovery.json");
        std::thread::spawn(move || {
            let connection = listener.accept().unwrap();
            tell.send(Instant::now()).unwrap();
            std::fs::remove_file(found).unwrap();
            drop(connection);
        });
        (home, first)
    }

    /// The answer to a `send` is lost, or the credential ends before it. Then the program says
    /// what this call got, and the key makes one message of all tries.
    #[test]
    fn an_unknown_end_gives_the_key_that_makes_one_message() {
        let mut w = Pair::new();
        let (token, credential) = w.token("alice");
        let file = w.dir().join("credential");
        private(&file, token.as_bytes());
        let alice = Shell {
            home: w.home.path.clone(),
            file,
        };
        let (home, relay) = relay(&w);
        let through = alice.through(&home);
        // The answer is lost, and the kernel is not to be found any more.
        let found = home.join("discovery.json");
        let (hidden, away) = (found.clone(), home.join("away"));
        let (tell, arrived) = channel();
        relay.lose("message.send", move || {
            tell.send(Instant::now()).unwrap();
            std::fs::rename(hidden, away).unwrap()
        });
        let before = Instant::now();
        let lost = through.send(&note("bob", "one"));
        let end = Instant::now();
        took_its_time("lost", before, arrived.recv().unwrap(), end);
        assert_eq!(
            (lost.code, lost.status()),
            (5, Caller::Command.words().send_unknown)
        );
        assert_eq!(lost.v["this_call"], "no_answer");
        let input = with(note("bob", "one"), "retry_key", lost.key());
        // Each of these waits for the kernel until its time is up.
        type Call<'a> = &'a dyn Fn(&Shell) -> Ran;
        let waits = |what: &str, (home, first): (PathBuf, Receiver<Instant>), call: Call| {
            let before = Instant::now();
            let ran = call(&alice.through(&home));
            let end = Instant::now();
            let reached = first.recv_timeout(HANG_LIMIT).expect(what);
            took_its_time(what, before, reached, end);
            ran
        };
        let [one, other, third] = [(); 3].map(|()| vanishing(&w));
        let [away, two, inbox] = std::thread::scope(|s| {
            let (waits, input) = (&waits, &input);
            [
                s.spawn(move || waits("with a key", one, &|a| a.send(input))),
                s.spawn(move || waits("no key", other, &|a| a.send(&note("bob", "two")))),
                s.spawn(move || waits("inbox", third, &|a| a.run(&["inbox"]))),
            ]
            .map(|t| t.join().unwrap())
        });
        assert_eq!((away.code, away.key()), (5, lost.key()));
        assert_eq!(away.v["this_call"], "not_reached");
        // Without a key nothing was sent, and that is another code.
        assert_eq!((two.code, two.status()), (4, texts::UNREACHABLE));
        assert_eq!((inbox.code, inbox.status()), (4, texts::UNREACHABLE));
        std::fs::rename(home.join("away"), &found).unwrap();

        // What the program refuses itself says nothing about the earlier send.
        let bad = through.send(&with(input.clone(), "tag", "x"));
        assert_eq!((bad.code, bad.v.get("retry_key")), (2, None));
        assert!(
            bad.status().ends_with(" This command sent nothing."),
            "{bad:?}"
        );

        let again = through.send(&input);
        assert_eq!((again.code, again.status()), (0, texts::STORED_EARLIER));
        assert_eq!(w.messages().len(), 1);
        let used = through.send(&with(note("bob", "other"), "retry_key", lost.key()));
        assert_eq!(
            (used.code, used.status()),
            (3, Caller::Command.words().key_used)
        );

        // Without a key the program knows of nothing.
        assert_eq!(
            through.send(&note("bob", "one")).status(),
            texts::STORED_UNTIL
        );
        assert_eq!(w.messages().len(), 2);

        // Without access nothing goes out.
        w.revoke(&credential);
        let ended = alice.send(&note("bob", "three"));
        assert_eq!((ended.code, ended.status()), (6, texts::ENDED));
        assert_eq!(w.messages().len(), 2);
    }

    #[test]
    fn an_access_that_ends_during_a_send_leaves_an_unknown_end() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let (home, relay) = relay(&w);
        let through = alice.through(&home);
        let file = alice.file.clone();
        relay.fence("message.send", move || {
            let unknown = swarm_kernel_proto::b64::encode(&[7; 32]);
            private(&file, unknown.as_bytes());
        });
        let ran = through.send(&note("bob", "one"));
        assert_eq!(
            (ran.code, ran.v["this_call"].as_str()),
            (5, Some("access_ended"))
        );
        assert_eq!(ran.v["reason"], texts::ENDED);
        assert!(key::is_ours(ran.key()));
        assert_eq!(w.messages().len(), 1);
    }

    #[test]
    fn a_key_works_in_a_command_and_in_an_mcp_server() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let mut server = Mcp::start(&w.home.path, &alice.file, &[]);
        // `agent key` needs nothing.
        let made = Command::new(BIN)
            .args(["agent", "key"])
            .env_clear()
            .output();
        let made = Ran::of(made.unwrap());
        assert_eq!((made.code, made.v.as_object().unwrap().len()), (0, 1));
        assert!(key::is_ours(made.key()));
        assert_ne!(alice.run(&["key"]).key(), made.key());

        let one = with(note("bob", "one"), "retry_key", made.key());
        assert_eq!(
            server.tool("swarm_send", one.clone()).status(),
            texts::STORED_UNTIL
        );
        assert_eq!(alice.send(&one).status(), texts::STORED_EARLIER);

        let two = with(note("bob", "two"), "retry_key", alice.run(&["key"]).key());
        assert_eq!(alice.send(&two).status(), texts::STORED_UNTIL);
        assert_eq!(
            server.tool("swarm_send", two.clone()).status(),
            texts::STORED_EARLIER
        );

        // An input that the program refuses: the server gives the key back, the command speaks
        // only of itself. A call that never began has an unknown end for both.
        let bad = with(two.clone(), "tag", "x");
        let got = server.tool("swarm_send", bad.clone());
        assert_eq!(got.v["this_call"], "invalid_input");
        assert_eq!(got.v["retry_key"], two["retry_key"]);
        assert_eq!(alice.send(&bad).code, 2);
        let nobody = Shell {
            file: w.dir().join("credential"),
            ..alice.clone()
        };
        let got = nobody.send(&two);
        assert_eq!(
            (got.code, &got.v["this_call"]),
            (5, &json!("no_credential"))
        );

        // A key that the MCP server gave out.
        let (home, relay) = relay(&w);
        let mut server = Mcp::start(&home, &alice.file, &[]);
        relay.every(Some(Every {
            method: "message.send",
            after: 0,
            carry: true,
            error: json!({"code": "internal", "message": "m"}),
        }));
        let lost = server.tool("swarm_send", note("bob", "three"));
        assert_eq!(lost.v["this_call"], "internal");
        let three = with(
            note("bob", "three"),
            "retry_key",
            lost.v["retry_key"].clone(),
        );
        assert_eq!(alice.send(&three).status(), texts::STORED_EARLIER);
        assert_eq!(w.messages().len(), 3);
    }

    #[test]
    fn a_command_that_is_killed_can_be_run_again_with_its_own_key() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let (home, relay) = relay(&w);
        let through = alice.through(&home);
        let input = with(note("bob", "one"), "retry_key", alice.run(&["key"]).key());
        let ((stored, is_stored), (killed, is_killed)) = (channel(), channel::<()>());
        relay.lose("message.send", move || {
            stored.send(()).unwrap();
            let _ = is_killed.recv_timeout(HANG_LIMIT);
        });
        let mut child = through.begin(input.to_string().as_bytes());
        is_stored.recv_timeout(HANG_LIMIT).unwrap();
        child.kill().unwrap();
        let done = child.wait_with_output().unwrap();
        assert!(done.stdout.is_empty() && done.status.code().is_none());
        killed.send(()).unwrap();
        assert_eq!(alice.send(&input).status(), texts::STORED_EARLIER);
        assert_eq!(w.messages().len(), 1);
    }

    // ------------------------------------------------------------ credential

    #[test]
    fn the_credential_comes_from_one_file_with_the_token_of_a_session() {
        let mut w = Pair::new();
        let (alice, bob) = (Shell::new(&mut w, "alice"), Shell::new(&mut w, "bob"));
        let [a, b] = [&alice, &bob].map(|s| s.file.to_str().unwrap().to_owned());
        let you = |c: &mut Command| {
            let ran = Ran::of(c.output().unwrap());
            (ran.code, ran.v["you"].as_str().map(str::to_owned))
        };
        let named = |member: &str| (0, Some(member.to_owned()));
        let info = |file: &str| alice.command(&["info", "--credential-file", file]);
        assert_eq!(you(&mut alice.command(&["info"])), named("alice"));
        assert_eq!(you(info(&b).env_remove(FILE)), named("bob"));
        assert_eq!(you(info(&b).env(FILE, "")), named("bob"));
        assert_eq!(you(&mut info(&a)), named("alice"));

        // Two files, none, or a path that is not absolute: nothing is even read.
        for (c, what) in [
            (&mut info(&b), "two"),
            (alice.command(&["info"]).env_remove(FILE), "none"),
            (alice.command(&["info"]).env(FILE, ""), "empty"),
            (alice.command(&["info"]).env(FILE, "credential"), "relative"),
            (info("credential").env_remove(FILE), "relative option"),
        ] {
            let ran = Ran::of(c.output().unwrap());
            assert_eq!((ran.code, ran.out.as_str()), (2, ""), "{what}");
            assert!(ran.err.contains(FILE), "{what}: {ran:?}");
        }

        // What is no credential of a session.
        let good = std::fs::read(&alice.file).unwrap();
        let place = |w: &Pair, bytes: &[u8]| {
            let file = w.dir().join("credential");
            private(&file, bytes);
            file
        };
        let open = place(&w, &good);
        mode(&open, 0o640);
        let [operator, driver] = [0, 1].map(|n: usize| w.secrets[n].clone());
        let unknown = swarm_kernel_proto::b64::encode(&[7; 32]);
        for (file, status) in [
            (w.dir().join("credential"), texts::NO_CREDENTIAL),
            (open, texts::NO_CREDENTIAL),
            (place(&w, b"abc"), texts::NO_CREDENTIAL),
            (place(&w, operator.as_bytes()), texts::ENDED),
            (place(&w, driver.as_bytes()), texts::ENDED),
            (place(&w, unknown.as_bytes()), texts::ENDED),
        ] {
            let other = Shell {
                file,
                ..alice.clone()
            };
            for ran in [other.run(&["inbox"]), other.send(&note("bob", "x"))] {
                assert_eq!((ran.code, ran.status()), (6, status), "{ran:?}");
            }
        }
        assert_eq!(w.messages().len(), 0);

        // The variable of the operator commands has no effect. Whoever opens this pipe waits.
        let fifo = w.dir().join("token");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let token_file = "SWARM_KERNEL_TOKEN_FILE";
        assert_eq!(
            you(alice.command(&["info"]).env(token_file, &fifo)),
            named("alice")
        );
        let alone = Ran::of(
            alice
                .command(&["info"])
                .env_remove(FILE)
                .env(token_file, place(&w, &good))
                .output()
                .unwrap(),
        );
        assert_eq!(alone.code, 2);
    }

    // ------------------------------------------------------------ input and output

    #[test]
    fn only_a_whole_object_in_time_is_an_input() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let refused = |ran: &Ran, status: &str| {
            assert_eq!(
                (ran.code, ran.status(), &*ran.err),
                (2, status, ""),
                "{ran:?}"
            );
        };
        let raw = |bytes: &[u8]| Ran::of(alice.begin(bytes).wait_with_output().unwrap());
        for bad in [&b""[..], b"\"text\"", b"[]", b"{\"to\":\"bob\"", b"\xff"] {
            refused(&raw(bad), texts::NO_OBJECT);
        }
        // At the limit and one byte above it.
        let mut most = note("bob", "one").to_string().into_bytes();
        most.resize(1_048_576, b' ');
        assert_eq!(raw(&most).code, 0);
        most.push(b' ');
        refused(&raw(&most), texts::INPUT_TOO_LARGE);

        let file = w.dir().join("message");
        let name = file.to_str().unwrap();
        refused(
            &alice.run(&["send", "--file", name]),
            texts::INPUT_UNREADABLE,
        );
        std::fs::write(&file, note("bob", "two").to_string()).unwrap();
        assert_eq!(alice.run(&["send", "--file", name]).code, 0);
        assert_eq!(w.messages().len(), 2);

        // At a terminal nobody has to wait.
        let person = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&person).unwrap();
        unlockpt(&person).unwrap();
        let path = ptsname(&person, Vec::new()).unwrap();
        let flags = rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY;
        let tty = rustix::fs::open(&path, flags, rustix::fs::Mode::empty()).unwrap();
        let start = Instant::now();
        let ran = alice.command(&["send"]).stdin(tty).output().unwrap();
        refused(&Ran::of(ran), texts::INPUT_TERMINAL);
        let took = start.elapsed();
        assert!(took < Duration::from_secs(20), "{took:?}");

        // The other commands do not touch the input: an open pipe holds none of them up.
        let mut open = alice
            .command(&["inbox"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let input = open.stdin.take();
        assert!(open.wait().unwrap().success());
        drop(input);
    }

    /// A pipe that nobody writes to, once as stdin and once as the file.
    #[test]
    fn an_input_that_does_not_end_is_given_up_after_thirty_seconds() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let fifo = w.dir().join("message");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let start = Instant::now();
        let mut on_stdin = alice
            .command(&["send"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut held = on_stdin.stdin.take().unwrap();
        // A whole object is not the end of the input.
        held.write_all(note("bob", "one").to_string().as_bytes())
            .unwrap();
        let args = ["send", "--file", fifo.to_str().unwrap()];
        let in_file = alice.command(&args).spawn().unwrap();
        for mut child in [on_stdin, in_file] {
            // A command without this limit would wait for ever, and the test with it.
            while child.try_wait().unwrap().is_none() {
                if start.elapsed() > Duration::from_secs(45) {
                    child.kill().unwrap();
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let ran = Ran::of(child.wait_with_output().unwrap());
            assert_eq!((ran.code, ran.status()), (2, texts::INPUT_LATE));
            let took = start.elapsed();
            assert!((29..45).contains(&took.as_secs()), "{took:?}");
        }
        drop(held);
        assert_eq!(w.messages().len(), 0);
    }

    #[test]
    fn a_result_that_cannot_be_written_is_not_called_done() {
        for unwritable in super::common::unwritable() {
            let mut w = Pair::new();
            let alice = Shell::new(&mut w, "alice");
            let id = w.agent("bob").send("alice", "one").id().to_owned();
            let file = w.dir().join("message");
            let name = file.to_str().unwrap();
            let send = |to: &str| {
                std::fs::write(&file, note(to, "one").to_string()).unwrap();
                let ran = alice
                    .command(&["send", "--file", name])
                    .stdout(unwritable())
                    .output();
                ran.unwrap()
            };
            let lost = |done: Output, code: i32| {
                let ran = Ran::of(done);
                assert_eq!(ran.code, code, "{ran:?}");
                assert!(ran.err.contains("cannot write to stdout"), "{ran:?}");
            };
            let to_nobody =
                |args: &[&str]| alice.command(args).stdout(unwritable()).output().unwrap();
            lost(to_nobody(&["inbox"]), 1);
            lost(to_nobody(&["read", "--message-id", &id]), 1);
            lost(to_nobody(&["info"]), 1);
            lost(to_nobody(&["key"]), 1);
            assert_eq!(alice.run(&["inbox"]).v["messages"], 1, "it is still there");
            lost(to_nobody(&["ack", "--message-id", &id]), 5);
            lost(send("bob"), 5);
            // Here nothing was done, and the code still says so.
            lost(send("nobody"), 3);
            lost(send("a b"), 2);
            assert_eq!(w.messages().len(), 2);
        }
    }

    #[test]
    fn a_human_sees_what_a_member_wrote_and_nothing_hidden() {
        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let body = "first\nstatus: No messages wait for you.\n\u{1b}[2Jend\u{202e}";
        let id = w.agent("bob").send("alice", body).id().to_owned();
        let ran = alice.run(&["inbox", "--text"]);
        assert_eq!((ran.code, &*ran.err), (0, ""));
        let command = Caller::Command.words().inbox;
        assert!(
            ran.out.starts_with("status: ") && !ran.out.contains('\u{1b}'),
            "{}",
            ran.out
        );
        assert!(ran.out.replace('\n', " ").contains(command), "{}", ran.out);
        assert!(
            ran.out.contains(&format!("message_id: {id}\n")),
            "{}",
            ran.out
        );
        for line in [
            "first",
            "status: No messages wait for you.",
            "\\u001b[2Jend\\u202e",
        ] {
            assert!(
                ran.out.contains(&format!("\n    | {line}\n")),
                "{}",
                ran.out
            );
        }
        let ran = alice.run(&["read", "--text", "--message-id", "x"]);
        assert_eq!(ran.code, 2);
        assert!(
            ran.out.starts_with("status: The input `--message-id` is"),
            "{ran:?}"
        );

        // The bound is that of the JSON, and the smallest one holds a page.
        w.agent("bob").send("alice", &"x".repeat(9_000));
        let small = alice.run(&["inbox", "--result-bytes", "8192"]);
        assert!(
            small.out.len() <= 8_193 && small.v["messages"] == 2,
            "{small:?}"
        );
        assert_eq!(small.v["items"][1]["from_member"]["body"], Value::Null);
    }

    #[test]
    fn the_help_needs_nothing_and_names_every_command() {
        let help = |args: &[&str]| {
            let done = Command::new(BIN).args(args).env_clear().output().unwrap();
            let ran = Ran::of(done);
            assert_eq!((ran.code, &*ran.err), (0, ""), "{args:?}");
            ran.out
        };
        let all = help(&["agent", "--help"]);
        for name in ["send", "inbox", "read", "ack", "info", "key"] {
            assert!(all.contains(&format!("\n  {name} ")), "{name}");
            let own = help(&["agent", name, "--help"]);
            assert!(
                own.starts_with(&format!("swarm-kernel agent {name}")),
                "{own}"
            );
        }
        let bare = Command::new(BIN).arg("agent").output().unwrap();
        assert_eq!(bare.status.code(), Some(2));
    }

    // ------------------------------------------------------------ many at once

    #[test]
    fn ten_commands_at_once_all_get_an_answer() {
        let mut w = Pair::new();
        let (token, _) = w.token("alice");
        let file = w.dir().join("credential");
        private(&file, token.as_bytes());
        let alice = Shell {
            home: w.home.path.clone(),
            file,
        };
        let ten = |round: &str| {
            let start = Instant::now();
            let sends: Vec<Child> = (0..10)
                .map(|n| {
                    let input = note("bob", &format!("{round} {n}"));
                    alice.begin(input.to_string().as_bytes())
                })
                .collect();
            let ran: Vec<Ran> = sends
                .into_iter()
                .map(|c| Ran::of(c.wait_with_output().unwrap()))
                .collect();
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "{:?}",
                start.elapsed()
            );
            for one in &ran {
                match one.code {
                    0 => assert_eq!(one.status(), texts::STORED_UNTIL),
                    4 => assert_eq!(one.status(), texts::LATER),
                    code => panic!("{code}: {one:?}"),
                }
            }
            ran.iter().filter(|r| r.code == 0).count()
        };
        // The kernel allows four connections with one credential.
        let done = ten("free");
        assert_eq!((done, w.messages().len()), (10, 10));

        let connect = || Client::connect_at(&w.home, "session", &token, "0.4").unwrap();
        let held: Vec<Client> = (0..4).map(|_| connect()).collect();
        assert_eq!(ten("full"), 0);
        drop(held);
        assert_eq!(w.messages().len(), 10);
        assert_eq!(ten("free again"), 10);
    }

    /// Nothing of a token stands where another process sees it, also while a command runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_command_shows_no_token() {
        use std::io::Read as _;

        let mut w = Pair::new();
        let alice = Shell::new(&mut w, "alice");
        let (home, relay) = relay(&w);
        let (at, is_at) = channel();
        relay.lose("message.send", move || {
            at.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(500));
        });
        let child = alice
            .through(&home)
            .begin(note("bob", "words").to_string().as_bytes());
        is_at.recv_timeout(HANG_LIMIT).unwrap();
        for name in ["cmdline", "environ"] {
            let mut shown = Vec::new();
            let file = std::fs::File::open(format!("/proc/{}/{name}", child.id()));
            file.unwrap().read_to_end(&mut shown).unwrap();
            let shown = String::from_utf8_lossy(&shown);
            assert!(!shown.is_empty() && !shown.contains("words"), "{name}");
            for secret in &w.secrets {
                assert!(!shown.contains(secret.as_str()), "{name}");
            }
        }
        // The first answer was lost, and the program repeated the call.
        let ran = Ran::of(child.wait_with_output().unwrap());
        assert_eq!((ran.code, ran.status()), (0, texts::STORED_UNTIL));
        assert_eq!(w.messages().len(), 1);
    }
}
