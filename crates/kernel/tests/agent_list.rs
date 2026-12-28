//! Whom an agent may write to: the list in `swarm_info` and `swarm-kernel agent info`
//! (SPEC §12.7, §12.8), with real programs, a real kernel and without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel_client::texts::{self, Caller, Words};

    use super::common::BIN;
    use super::common::mcp::{Every, Mcp, Pair, Relay, private};

    /// The answer of `agent <args>`, and its exit code.
    fn command(home: &Path, file: &Path, args: &[&str], input: &Value) -> (Value, i32) {
        let stdin = file.parent().unwrap().join("input");
        let _ = std::fs::remove_file(&stdin);
        private(&stdin, input.to_string().as_bytes());
        let done = Command::new(BIN)
            .arg("--home")
            .arg(home)
            .arg("agent")
            .args(args)
            .arg("--credential-file")
            .arg(file)
            .stdin(std::fs::File::open(&stdin).unwrap())
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        assert!(done.stdout.len() <= 16_385, "{}", done.stdout.len());
        let v = serde_json::from_slice(&done.stdout).unwrap();
        (v, done.status.code().unwrap())
    }

    fn names(v: &Value) -> Vec<&str> {
        let list = v["you_may_write_to"].as_array();
        let list = list.unwrap_or_else(|| panic!("no list: {v}"));
        list.iter().map(|n| n.as_str().unwrap()).collect()
    }

    /// One member, as an MCP server and as commands.
    struct Both {
        home: PathBuf,
        file: PathBuf,
        server: Mcp,
    }

    impl Both {
        fn new(w: &mut Pair, member: &str, home: &Path) -> Self {
            let file = w.file(member);
            Self {
                home: home.to_owned(),
                server: Mcp::start(home, &file, &[]),
                file,
            }
        }

        /// The result of each, which must be the same but for the words; `said` names the
        /// sentence about the list.
        fn info(&mut self, after: Option<&str>, said: fn(&Words) -> &'static str) -> Value {
            let got = self.server.tool("swarm_info", json!({"after": after}));
            assert!(!got.is_error && got.raw.len() <= 16_384, "{}", got.raw);
            let args = after.map_or(vec!["info"], |a| vec!["info", "--after", a]);
            let (mut v, code) = command(&self.home, &self.file, &args, &json!({}));
            assert_eq!(code, 0, "{v}");
            assert_eq!(got.status(), texts::INFO);
            assert_eq!(got.v["about_the_list"], said(Caller::Tool.words()));
            assert_eq!(v["about_the_list"], said(Caller::Command.words()));
            v["about_the_list"] = got.v["about_the_list"].clone();
            assert_eq!(v, got.v);
            v
        }
    }

    /// Nobody tells the two a name: each finds the other in its list. Alice has an MCP server,
    /// bob runs commands.
    #[test]
    fn two_agents_find_each_other_by_the_list() {
        let mut w = Pair::new();
        let mut alice = w.agent("alice");
        let (home, bob) = (w.home.path.clone(), w.file("bob"));
        let info = alice.tool("swarm_info", json!({}));
        assert_eq!(info.v["about_the_list"], texts::LIST);
        assert_eq!(names(&info.v), ["bob", "carol"], "carol has no session yet");
        for name in names(&info.v) {
            assert!(!alice.send(name, "Who is there?").is_error, "{name}");
        }

        let run = |args: &[&str], input: Value| command(&home, &bob, args, &input);
        let (inbox, _) = run(&["inbox"], json!({}));
        assert_eq!(inbox["items"][0]["from_member"]["body"], "Who is there?");
        let (info, code) = run(&["info"], json!({}));
        assert_eq!((names(&info), code), (vec!["alice"], 0), "not carol");
        let to = names(&info)[0];
        let (sent, code) = run(
            &["send"],
            json!({"to": to, "summary": "s", "body": "Bob is."}),
        );
        assert_eq!(code, 0, "{sent}");
        let inbox = alice.tool("swarm_inbox", json!({}));
        assert_eq!(inbox.items().len(), 1);
        assert_eq!(inbox.items()[0]["from"], "bob");
        assert_eq!(inbox.items()[0]["from_member"]["body"], "Bob is.");
    }

    #[test]
    fn the_list_goes_on_after_a_name() {
        let mut w = Pair::new();
        let home = w.home.path.clone();
        let mut alice = Both::new(&mut w, "alice", &home);
        assert_eq!(
            names(&alice.info(Some("b"), |_| texts::LIST)),
            ["bob", "carol"]
        );
        assert_eq!(names(&alice.info(Some("bob"), |_| texts::LIST)), ["carol"]);
        let none = alice.info(Some("carol"), |w| w.list_end);
        assert!(names(&none).is_empty() && none.get("more_after").is_none());

        let bad = alice.server.tool("swarm_info", json!({"after": "a b"}));
        assert!(
            bad.is_error && bad.status().contains("`after`"),
            "{}",
            bad.raw
        );
        let (v, code) = command(&home, &alice.file, &["info", "--after", "a b"], &json!({}));
        assert!(
            code == 2 && v["status"].as_str().unwrap().contains("`--after`"),
            "{v}"
        );
    }

    /// Whoever writes to a name that is not there, or not allowed, hears where the names are.
    #[test]
    fn a_refused_send_names_the_list() {
        let mut w = Pair::new();
        let home = w.home.path.clone();
        let mut bob = Both::new(&mut w, "bob", &home);
        let (tool, shell) = (Caller::Tool.words(), Caller::Command.words());
        for (to, said, printed) in [
            ("carol", tool.not_to_this, shell.not_to_this),
            ("nobody", tool.no_member, shell.no_member),
        ] {
            assert!(said.contains("`swarm_info`"));
            assert!(printed.contains("`swarm-kernel agent info`"));
            let got = bob.server.send(to, "text");
            assert_eq!((got.status(), got.is_error), (said, true));
            let input = json!({"to": to, "summary": "s", "body": "b"});
            let (v, code) = command(&home, &bob.file, &["send"], &input);
            assert_eq!((v["status"].as_str(), code), (Some(printed), 3));
        }
        assert_eq!(w.messages().len(), 0);
    }

    fn relay(w: &Pair) -> (PathBuf, Relay) {
        let (home, listener) = w.detour("k.sock");
        (home, Relay::start(listener, w.home.socket()))
    }

    fn instead(answer: Value) -> Option<Every> {
        Some(Every {
            method: "session.members",
            after: 0,
            carry: false,
            error: answer,
        })
    }

    #[test]
    fn an_empty_list_says_why() {
        let mut w = Pair::new();
        let (home, relay) = relay(&w);
        let mut alice = Both::new(&mut w, "alice", &home);
        let mut check = |why: Value, said: fn(&Words) -> &'static str| {
            relay.every(instead(
                json!({"result": {"members": [], "none_because": why}}),
            ));
            for after in [None, Some("bob")] {
                assert!(names(&alice.info(after, said)).is_empty());
            }
        };
        check(json!("above_not_live"), |_| texts::NONE_ABOVE);
        check(json!("not_granted"), |_| texts::NONE_GRANTED);
        check(json!("no_recipient"), |_| texts::NONE_THERE);
        // A later kernel may have another reason. Then only what is certain is said.
        check(json!("a_later_reason"), |_| texts::NONE_NOW);
        check(json!({"later": 1}), |_| texts::NONE_NOW);
    }

    /// A Swarm larger than a result: every name comes once, and no result is too long.
    #[test]
    fn a_list_that_does_not_fit_is_cut_and_goes_on() {
        let mut w = Pair::new();
        let (home, relay) = relay(&w);
        let mut alice = Both::new(&mut w, "alice", &home);
        let all: Vec<String> = (0..511).map(|n| format!("{n:04}{:060}", 0)).collect();
        let mut seen: Vec<String> = Vec::new();
        while seen.len() < all.len() {
            let rest = &all[seen.len()..];
            relay.every(instead(json!({"result": {"members": rest}})));
            let after = seen.last().cloned();
            // 16,384 bytes hold 230 to 245 names of 64 bytes.
            let v = if rest.len() > 245 {
                let v = alice.info(after.as_deref(), |w| w.list_cut);
                let shown = names(&v);
                assert!((230..=245).contains(&shown.len()), "{}", shown.len());
                assert_eq!(v["more_after"], *shown.last().unwrap());
                v
            } else {
                let v = alice.info(after.as_deref(), |_| texts::LIST);
                assert!(v.get("more_after").is_none());
                v
            };
            seen.extend(names(&v).iter().map(|n| (*n).to_owned()));
        }
        assert_eq!(seen, all);

        // The kernel cut the page itself.
        relay.every(instead(
            json!({"result": {"members": ["bob"], "next_cursor": "bob"}}),
        ));
        let v = alice.info(None, |w| w.list_cut);
        assert_eq!((names(&v), &v["more_after"]), (vec!["bob"], &json!("bob")));
    }

    /// When the kernel gives no list, everything else is there, and nothing says "nobody".
    #[test]
    fn without_a_list_the_rest_is_there_and_soon() {
        let mut w = Pair::new();
        let (home, relay) = relay(&w);
        let mut alice = Both::new(&mut w, "alice", &home);
        let busy = json!({"code": "busy", "message": "m", "data": {"retry_after_ms": 6_000}});
        for answer in [
            busy,
            json!({"code": "internal", "message": "m"}),
            json!({"code": "a_later_code", "message": "m"}),
            json!({"result": {}}),
            json!({"result": {"members": ["no name"]}}),
            json!({"result": {"members": []}}),
            json!({"result": {"members": [], "next_cursor": "bob"}}),
        ] {
            relay.every(instead(answer.clone()));
            let start = Instant::now();
            let v = alice.info(None, |_| texts::LIST_LATER);
            assert!(start.elapsed() < Duration::from_secs(5), "{answer}");
            assert!(v.get("you_may_write_to").is_none() && v.get("more_after").is_none());
            assert_eq!(
                (&v["you"], &v["swarm_id"]),
                (&json!("alice"), &json!(w.swarm))
            );
        }
        relay.every(None);
        assert_eq!(names(&alice.info(None, |_| texts::LIST)), ["bob", "carol"]);
    }

    /// A kernel from before `session.members` refuses it as unknown and closes the connection.
    #[test]
    fn a_kernel_without_the_method_is_asked_once() {
        let mut w = Pair::new();
        let (home, relay) = relay(&w);
        let mut alice = Both::new(&mut w, "alice", &home);
        relay.every(instead(json!({"code": "protocol_error", "message": "m"})));
        let asked = |method: &str| {
            let asked = relay.asked.lock().unwrap();
            asked.iter().filter(|m| *m == method).count()
        };
        for n in 0..3 {
            let got = alice.server.tool("swarm_info", json!({}));
            assert!(!got.is_error, "{}", got.raw);
            assert_eq!(got.v["about_the_list"], texts::LIST_NEVER);
            assert_eq!(got.v["you"], "alice");
            assert!(got.v.get("you_may_write_to").is_none());
            assert!(!alice.server.send("bob", &format!("text {n}")).is_error);
        }
        assert_eq!(asked("session.members"), 1);
        assert_eq!(asked("auth"), 2, "one more connection, and only one");
        assert_eq!(w.messages().len(), 3);
        // A command remembers nothing, and says the same.
        alice.info(None, |_| texts::LIST_NEVER);

        // A newer kernel starts in its place, and the server still runs.
        w.killed();
        let mut found = w.home.discovery();
        found["endpoint"]["path"] = json!(home.join("k.sock").to_str().unwrap());
        private(&home.join("new"), found.to_string().as_bytes());
        std::fs::rename(home.join("new"), home.join("discovery.json")).unwrap();
        relay.every(None);
        let got = alice.server.tool("swarm_info", json!({}));
        assert_eq!(names(&got.v), ["bob", "carol"], "{}", got.raw);
    }

    /// The access ends between the two calls: then nothing of the first one is told.
    #[test]
    fn an_access_that_ends_before_the_list_has_ended() {
        let mut w = Pair::new();
        let (home, relay) = relay(&w);
        let mut alice = Mcp::start(&home, &w.file("alice"), &[]);
        relay.every(instead(json!({"code": "unauthenticated", "message": "m"})));
        let got = alice.tool("swarm_info", json!({}));
        assert_eq!((got.status(), got.is_error), (texts::ENDED, true));
        assert!(got.v.get("you").is_none());
    }
}
