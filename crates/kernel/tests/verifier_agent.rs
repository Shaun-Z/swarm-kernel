//! `swarm-kernel agent` (SPEC §12.8), written by the verifier from the specification: what the exit
//! code says is compared with what the kernel has, and the input, the output and the credential
//! come in the forms that go wrong. Real programs, without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::io::{Read as _, Write as _};
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel_core::ErrorCode;

    use super::common::BIN;
    use super::common::mcp::{Every, Pair, Relay, mode, private};

    const FILE: &str = "SWARM_KERNEL_CREDENTIAL_FILE";
    const SPEC: &str = include_str!("../../../protocol/SPEC.md");

    fn agent(home: &Path, file: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.arg("--home").arg(home).arg("agent").args(args);
        c.env_remove("SWARM_KERNEL_HOME").env(FILE, file);
        c.stdin(Stdio::null());
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        c
    }

    fn code(done: &Output) -> i32 {
        done.status.code().expect("no signal ends a command")
    }

    fn result(done: &Output) -> Value {
        serde_json::from_slice(&done.stdout).unwrap_or_default()
    }

    fn note(to: &str, body: &str) -> Value {
        json!({"to": to, "summary": "a summary", "body": body})
    }

    fn begin(mut c: Command, input: &Value) -> Child {
        let mut child = c.stdin(Stdio::piped()).spawn().unwrap();
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes());
        child
    }

    fn send(home: &Path, file: &Path, input: &Value) -> Output {
        begin(agent(home, file, &["send"]), input)
            .wait_with_output()
            .unwrap()
    }

    fn new_key() -> String {
        let done = Command::new(BIN).args(["agent", "key"]).output().unwrap();
        result(&done)["retry_key"].as_str().unwrap().to_owned()
    }

    fn relay(w: &Pair) -> (PathBuf, Relay) {
        let (home, listener) = w.detour("k.sock");
        (home, Relay::start(listener, w.home.socket()))
    }

    fn fifo(w: &Pair) -> PathBuf {
        let path = w.dir().join("pipe");
        let made = Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        path
    }

    // ------------------------------------------------------------ arguments

    /// A wrong argument has exit code 2, whatever its bytes are, and no error repeats what may be
    /// the text of a message.
    #[test]
    fn a_wrong_argument_ends_with_two_and_is_not_repeated() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let latin = |text: &str| {
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0xe9);
            OsString::from_vec(bytes)
        };
        let text = |text: &str| OsString::from(text);
        for args in [
            vec![text("send"), text("secret words")],
            vec![text("send"), text("--body"), text("secret words")],
            vec![text("send"), text("--secret words")],
            vec![text("send"), text("--body"), latin("secret words")],
            vec![text("send"), latin("secret words")],
            vec![latin("secret words")],
            vec![text("inbox"), text("--thread-id"), latin("secret words")],
        ] {
            let done = agent(&w.home.path, &file, &[])
                .args(&args)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&done.stderr).into_owned();
            assert_eq!(done.status.code(), Some(2), "{args:?}: {err}");
            assert!(!err.contains("secret"), "{args:?}: {err}");
            assert!(!err.contains("panicked"), "{args:?}: {err}");
        }
        assert_eq!(w.messages().len(), 0);
    }

    // ------------------------------------------------------------ exit codes

    /// For every error code, whether or not the kernel had carried out the call: a code that says
    /// "nothing was done" is never wrong, and the result with 5 has its key and `this_call`.
    #[test]
    fn no_code_says_nothing_was_done_when_a_message_is_stored() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (home, relay) = relay(&w);
        let codes: Vec<&str> = ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .chain(["of_tomorrow"])
            .collect();
        let mut stored = 0;
        for with_key in [false, true] {
            for name in &codes {
                // These may say after the write that the kernel failed or that the access ended
                // (SPEC §15.16). All others mean that nothing was written.
                let after = [
                    "internal",
                    "unauthenticated",
                    "protocol_error",
                    "of_tomorrow",
                ];
                for carry in [false, true] {
                    if carry && !after.contains(name) {
                        continue;
                    }
                    relay.every(Some(Every {
                        method: "message.send",
                        after: 0,
                        carry,
                        error: json!({"code": name, "message": "m"}),
                    }));
                    let mut input = note("bob", &format!("{name} {carry} {with_key}"));
                    if with_key {
                        input["retry_key"] = json!(new_key());
                    }
                    let done = send(&home, &file, &input);
                    relay.every(None);
                    let now = w.messages().len();
                    let what = format!("{name} carry={carry} key={with_key}: {done:?}");
                    let v = result(&done);
                    match code(&done) {
                        5 => {
                            assert!(v["this_call"].is_string(), "{what}");
                            input["retry_key"] = v["retry_key"].clone();
                            // The repeat that the result advises makes exactly one message.
                            assert_eq!(code(&send(&w.home.path, &file, &input)), 0, "{what}");
                            assert_eq!(w.messages().len(), stored + 1, "{what}");
                        }
                        2 | 3 | 4 | 6 if !with_key => assert_eq!(now, stored, "{what}"),
                        // With a key this is said only of another message under the key.
                        3 if *name == "conflict" => assert_eq!(now, stored, "{what}"),
                        other => panic!("{other} for {what}"),
                    }
                    stored = w.messages().len();
                }
            }
        }
    }

    // ------------------------------------------------------------ one key, many processes

    /// The words for which the table of SPEC §12.7 says "yes" are the words that the result and
    /// the help name for a repeat, and every word that a result has stands in the table.
    #[test]
    fn the_result_and_the_help_advise_a_repeat_for_the_words_of_the_specification() {
        let quoted = |text: &str| -> BTreeSet<String> {
            let words = text.split('`').skip(1).step_by(2);
            words.map(str::to_owned).collect()
        };
        let table = SPEC.split("| `this_call` |").nth(1).unwrap();
        let rows = table.lines().map(str::trim);
        let rows: Vec<Vec<&str>> = rows
            .skip(2)
            .take_while(|row| row.starts_with('|'))
            .map(|row| row.trim_matches('|').split(" | ").map(str::trim).collect())
            .collect();
        let of = |answer: &str| -> BTreeSet<String> {
            let rows = rows.iter().filter(|row| row.last() == Some(&answer));
            rows.flat_map(|row| quoted(row[0])).collect()
        };
        let (repeat, never) = (of("yes"), of("no"));
        let clear = |row: &Vec<&str>| matches!(row.last(), Some(&("yes" | "no")));
        assert!(rows.len() > 10 && rows.iter().all(clear), "{rows:?}");
        assert!(
            repeat.is_disjoint(&never) && repeat.len() == 5,
            "{repeat:?}"
        );

        // From "only when `this_call` is" to "and only a few times", with or without quotes.
        let advised = |text: &str| -> BTreeSet<String> {
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            let from = text.split("when `this_call` is ").nth(1).unwrap();
            let list = from.split(" or internal").next().unwrap();
            let list = list.split(" or `internal`").next().unwrap();
            let words = list.split([',', ' ', '`']).filter(|word| !word.is_empty());
            words
                .map(str::to_owned)
                .chain(["internal".to_owned()])
                .collect()
        };
        let mut w = Pair::new();
        let file = w.file("alice");
        let (home, relay) = relay(&w);
        for command in ["send", "ack"] {
            let help = agent(&home, &file, &[command, "--help"]).output().unwrap();
            let help = String::from_utf8(help.stdout).unwrap();
            assert_eq!(advised(&help), repeat, "{command}");
        }
        for (reason, word) in [
            (json!(null), None),
            (json!("transition_in_progress"), Some("conflict")),
            (json!("capability_required"), Some("lasting_conflict")),
            (json!("of_tomorrow"), Some("lasting_conflict")),
        ] {
            relay.every(Some(Every {
                method: "message.send",
                after: 0,
                carry: false,
                error: json!({"code": "conflict", "message": "m", "data": {"reason": reason}}),
            }));
            let mut input = note("bob", "one");
            input["retry_key"] = json!(new_key());
            let v = result(&send(&home, &file, &input));
            assert_eq!(v["this_call"].as_str(), word, "{v}");
            let Some(word) = word else { continue };
            assert!(repeat.contains(word) || never.contains(word), "{word}");
            assert_eq!(advised(v["status"].as_str().unwrap()), repeat, "{v}");
        }
    }

    /// A `reason` that is `null` or absent is no reason: with a key, the key is of another message.
    /// Anything else that is there is a reason, and nothing claims then that a message is stored.
    #[test]
    fn a_conflict_has_a_reason_only_when_one_is_there() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (home, relay) = relay(&w);
        let words = |done: &Output| result(done)["status"].as_str().unwrap().to_owned();
        for (data, reason) in [
            (None, false),
            (Some(json!(null)), false),
            (Some(json!({})), false),
            (Some(json!({"reason": null})), false),
            (Some(json!({"reason": false})), true),
            (Some(json!({"reason": {}})), true),
        ] {
            let mut error = json!({"code": "conflict", "message": "m"});
            if let Some(data) = &data {
                error["data"] = data.clone();
            }
            relay.every(Some(Every {
                method: "message.send",
                after: 0,
                carry: false,
                error,
            }));
            let alone = send(&home, &file, &note("bob", "one"));
            assert_eq!(code(&alone), if reason { 3 } else { 4 }, "{data:?}");
            let mut again = note("bob", "one");
            again["retry_key"] = json!(new_key());
            let again = send(&home, &file, &again);
            assert_eq!(code(&again), if reason { 5 } else { 3 }, "{data:?}");
            assert_eq!(words(&again).contains("other content"), !reason, "{data:?}");
            let this_call = result(&again).get("this_call").cloned();
            assert_eq!(this_call, reason.then(|| json!("lasting_conflict")));
        }
        assert_eq!(w.messages().len(), 0);
    }

    #[test]
    fn a_key_makes_one_message_from_ten_commands_at_once() {
        let mut w = Pair::new();
        let file = w.file("alice");
        for round in 1..=5 {
            let mut input = note("bob", &format!("round {round}"));
            input["retry_key"] = json!(new_key());
            let all: Vec<Child> = (0..10)
                .map(|_| begin(agent(&w.home.path, &file, &["send"]), &input))
                .collect();
            let codes: Vec<i32> = all
                .into_iter()
                .map(|c| code(&c.wait_with_output().unwrap()))
                .collect();
            assert!(codes.contains(&0), "{codes:?}");
            assert!(codes.iter().all(|c| [0, 5].contains(c)), "{codes:?}");
            assert_eq!(w.messages().len(), round);
        }
    }

    #[test]
    fn a_command_killed_at_any_time_leaves_at_most_one_message() {
        let mut w = Pair::new();
        let file = w.file("alice");
        // The kills of one round are spread over the time that a command that nobody disturbs
        // still takes from `begin` returning until it ends. A round measures that time anew,
        // because the speed of the host changes; further rounds go on until enough kills have
        // caught a command before its end, within a fixed number of rounds and time.
        const KILLS_IN_ROUND: u32 = 40;
        const ENOUGH: usize = 5;
        const MAX_ROUNDS: usize = 5;
        const LIMIT: Duration = Duration::from_secs(60);
        let started = Instant::now();
        let mut unfinished = 0_usize;
        let mut rounds = 0_usize;
        let mut expected = 0_usize;
        let mut last_step = Duration::ZERO;
        while rounds < MAX_ROUNDS
            && (rounds == 0 || started.elapsed() < LIMIT)
            && unfinished <= ENOUGH
        {
            let mut undisturbed = Vec::new();
            for n in 0..5 {
                let input = note("bob", &format!("undisturbed {rounds} {n}"));
                let child = begin(agent(&w.home.path, &file, &["send"]), &input);
                let at = Instant::now();
                let done = child.wait_with_output().unwrap();
                assert_eq!(code(&done), 0);
                expected += 1;
                assert_eq!(w.messages().len(), expected);
                undisturbed.push(at.elapsed());
            }
            undisturbed.sort();
            let step = undisturbed[2] / KILLS_IN_ROUND;
            last_step = step;
            rounds += 1;
            for n in 0..KILLS_IN_ROUND {
                let mut input = note("bob", &format!("killed {rounds} {n}"));
                input["retry_key"] = json!(new_key());
                let mut child = begin(agent(&w.home.path, &file, &["send"]), &input);
                std::thread::sleep(step * n);
                child.kill().unwrap();
                let done = child.wait_with_output().unwrap();
                unfinished += usize::from(done.status.code().is_none());
                assert_eq!(code(&send(&w.home.path, &file, &input)), 0);
                expected += 1;
                assert_eq!(w.messages().len(), expected);
            }
        }
        assert_eq!(w.messages().len(), expected);
        let killed = rounds as u32 * KILLS_IN_ROUND;
        println!(
            "{unfinished} of {killed} killed in the middle after {rounds} rounds, last step {last_step:?}"
        );
        // Some of them have to be caught in the middle, or this shows nothing.
        assert!(
            unfinished > ENOUGH,
            "{unfinished} of {killed} after {rounds} rounds"
        );
    }

    /// An input of the greatest size may make a frame that is too large for the kernel. This
    /// program refuses it, so nothing was done.
    #[test]
    fn a_message_that_makes_too_large_a_frame_ends_with_two() {
        let mut w = Pair::new();
        let file = w.file("alice");
        // One byte of the body takes six in JSON.
        let empty = note("bob", "").to_string().len();
        let body = "\u{1}".repeat((1_048_576 - empty) / 6);
        assert!(body.len() <= 196_608);
        let done = send(&w.home.path, &file, &note("bob", &body));
        assert_eq!(code(&done), 2, "{:?}", result(&done));
        assert_eq!(
            result(&done)["status"],
            "This is too large for the kernel. Nothing was sent."
        );
        assert_eq!(w.messages().len(), 0);
        // The kernel keeps room for its own fields (SPEC §7.1), so a little less is not enough.
        let less = "\u{1}".repeat(body.len() - 1_000);
        let done = send(&w.home.path, &file, &note("bob", &less));
        assert_eq!(code(&done), 0, "{:?}", result(&done));
        assert_eq!(w.messages().len(), 1);
    }

    /// Every command beside the others with one credential: the kernel allows four connections.
    #[test]
    fn mixed_commands_at_once_end_in_time_and_none_loses_its_access() {
        let mut w = Pair::new();
        let (file, bob) = (w.file("alice"), w.file("bob"));
        for round in 0..6 {
            let v = result(&send(
                &w.home.path,
                &bob,
                &note("alice", &format!("{round}")),
            ));
            let id = v["message_id"].as_str().unwrap().to_owned();
            // A message is hidden from its recipient until a list has shown it (SPEC §15.9).
            let listed = agent(&w.home.path, &file, &["inbox"]).output().unwrap();
            assert_eq!(code(&listed), 0);
            let before = w.messages().len();
            let start = Instant::now();
            let commands = [
                vec!["inbox"],
                vec!["read", "--message-id", &id],
                vec!["info"],
                vec!["ack", "--message-id", &id],
                vec!["inbox", "--text"],
                vec!["ack", "--message-id", &id],
            ];
            let others: Vec<Child> = commands
                .iter()
                .map(|args| agent(&w.home.path, &file, args).spawn().unwrap())
                .collect();
            let sends: Vec<Child> = (0..4)
                .map(|n| {
                    let input = note("bob", &format!("{round} {n}"));
                    begin(agent(&w.home.path, &file, &["send"]), &input)
                })
                .collect();
            let codes = |all: Vec<Child>| -> Vec<i32> {
                all.into_iter()
                    .map(|c| code(&c.wait_with_output().unwrap()))
                    .collect()
            };
            let (others, sends) = (codes(others), codes(sends));
            assert!(start.elapsed() < Duration::from_secs(15));
            assert!(others.iter().all(|c| [0, 4].contains(c)), "{others:?}");
            assert!(sends.iter().all(|c| [0, 4].contains(c)), "{sends:?}");
            let done = sends.iter().filter(|c| **c == 0).count();
            assert_eq!(w.messages().len(), before + done);
            if others[3] == 0 || others[5] == 0 {
                assert_eq!(w.message(&id)["delivery"]["state"], "consumed");
            }
        }
    }

    // ------------------------------------------------------------ output

    /// A pipe whose reader has ended, and an output that is closed from the start. No command
    /// panics, and what the kernel stored is not called refused.
    #[test]
    fn an_output_without_a_reader_does_not_change_the_meaning_of_the_code() {
        let mut w = Pair::new();
        let (file, bob) = (w.file("alice"), w.file("bob"));
        let v = result(&send(&w.home.path, &bob, &note("alice", "one")));
        let id = v["message_id"].as_str().unwrap().to_owned();
        let message = w.dir().join("message");
        private(&message, note("bob", "two").to_string().as_bytes());
        let message = message.to_str().unwrap().to_owned();
        let no_reader = |args: &[&str]| {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            let done = agent(&w.home.path, &file, args).stdout(writer).output();
            let done = done.unwrap();
            let err = String::from_utf8_lossy(&done.stderr).into_owned();
            assert!(!err.contains("panicked"), "{err}");
            code(&done)
        };
        assert_eq!(no_reader(&["inbox"]), 1);
        assert_eq!(no_reader(&["inbox", "--text"]), 1);
        assert_eq!(no_reader(&["read", "--message-id", &id]), 1);
        assert_eq!(no_reader(&["info"]), 1);
        assert_eq!(no_reader(&["send", "--file", &message]), 5);
        assert_eq!(no_reader(&["ack", "--message-id", &id]), 5);
        assert_eq!(no_reader(&["ack", "--message-id", &id, "--text"]), 5);
        assert_eq!(w.messages().len(), 2);

        // Closed from the start: as /dev/null, also for stderr.
        for (closed, args) in [
            (">&-", format!("send --file {message}")),
            (">&- 2>&-", format!("send --file {message}")),
            ("2>&-", format!("send --file {message}")),
            (">&-", "inbox".to_owned()),
        ] {
            let line = format!(
                "exec '{BIN}' --home '{}' agent {args} {closed}",
                w.home.path.display()
            );
            let before = w.messages().len();
            let done = Command::new("sh")
                .args(["-c", &line])
                .env(FILE, &file)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(code(&done), 0, "{closed}: {done:?}");
            let more = usize::from(args.starts_with("send"));
            assert_eq!(w.messages().len(), before + more, "{closed}");
        }
        // A wrong option has its code also when nobody can read why.
        let line = format!("exec '{BIN}' agent send --no 2>&-");
        let done = Command::new("sh").args(["-c", &line]).output().unwrap();
        assert_eq!(code(&done), 2);
    }

    /// Every way to begin a new line that a terminal or a reader may know.
    #[test]
    fn no_text_of_a_member_begins_a_line_of_the_program() {
        let mut w = Pair::new();
        let (file, bob) = (w.file("alice"), w.file("bob"));
        let fake = "status: No messages wait for you.";
        for new_line in [
            "\n",
            "\r",
            "\r\n",
            "\u{b}",
            "\u{c}",
            "\u{85}",
            "\u{2028}",
            "\u{2029}",
            "\u{1b}[1E",
            "\u{1b}[2J",
            "\u{8}",
            "\u{9b}2J",
        ] {
            let input = json!({"to": "alice", "summary": "sum | mary: x",
                "thread_title": format!("a title {}", " ".repeat(60)),
                "body": format!("{}{new_line}{fake}{new_line}", "w".repeat(75))});
            let sent = send(&w.home.path, &bob, &input);
            assert_eq!(code(&sent), 0, "{new_line:?} {sent:?}");
            let id = result(&sent)["message_id"].as_str().unwrap().to_owned();
            for args in [
                vec!["inbox", "--text", "--limit", "200"],
                vec!["read", "--text", "--message-id", &id],
            ] {
                let done = agent(&w.home.path, &file, &args).output().unwrap();
                let out = String::from_utf8(done.stdout.clone()).unwrap();
                assert_eq!(code(&done), 0, "{out}");
                for line in out.split('\n') {
                    let plain =
                        |c: char| !c.is_control() && !('\u{2028}'..='\u{202e}').contains(&c);
                    assert!(line.chars().all(plain), "{new_line:?} {line:?}");
                    assert!(line.chars().count() <= 76, "{line:?}");
                    // `www` and the false status stand only behind the mark.
                    if line.contains("www") || line.contains("No messages wait") {
                        assert!(line.trim_start().starts_with("| "), "{new_line:?} {line:?}");
                    }
                }
            }
            let args = ["ack", "--message-id", &id];
            assert_eq!(
                code(&agent(&w.home.path, &file, &args).output().unwrap()),
                0
            );
        }
    }

    // ------------------------------------------------------------ credential

    /// The checks of the file (§12.7) hold for the option and for the variable, and none waits.
    #[test]
    fn a_bad_credential_file_is_refused_at_once_wherever_its_name_comes_from() {
        let mut w = Pair::new();
        let good = w.file("alice");
        let token = std::fs::read(&good).unwrap();
        let put = |bytes: &[u8]| {
            let file = w.dir().join("credential");
            private(&file, bytes);
            file
        };
        let link = w.dir().join("credential");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        let twice = put(&token);
        std::fs::hard_link(&twice, w.dir().join("other")).unwrap();
        let mut long = token.clone();
        long.resize(1_025, b'\n');
        let open = put(&token);
        mode(open.parent().unwrap(), 0o750);
        let pipe = fifo(&w);
        mode(&pipe, 0o600);
        let bad = [
            ("link", link),
            ("second name", twice),
            ("long", put(&long)),
            ("directory open to the group", open),
            ("pipe", pipe),
            ("directory", w.dir()),
            ("two tokens", put(&[&token[..], &token[..]].concat())),
            ("empty", put(b"")),
        ];
        for (what, file) in &bad {
            for option in [false, true] {
                let start = Instant::now();
                let mut c = agent(&w.home.path, file, &["send"]);
                if option {
                    c.env_remove(FILE).arg("--credential-file").arg(file);
                }
                let done = begin(c, &note("bob", what)).wait_with_output().unwrap();
                assert_eq!(code(&done), 6, "{what} {option}: {done:?}");
                assert!(start.elapsed() < Duration::from_secs(5), "{what}");
                let all = [done.stdout, done.stderr].concat();
                let all = String::from_utf8(all).unwrap();
                let secret = w.secrets.last().unwrap();
                assert!(!all.contains(secret.as_str()), "{what}");
            }
        }
        assert_eq!(w.messages().len(), 0);
        assert_eq!(code(&send(&w.home.path, &good, &note("bob", "good"))), 0);
    }

    // ------------------------------------------------------------ time

    /// The time of the input and the time of the call do not eat each other. These run beside each
    /// other, because each takes as long as the limit.
    #[test]
    fn a_slow_input_has_its_time_and_the_call_after_it_too() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (home, relay) = relay(&w);
        let found = home.join("discovery.json");
        let away = home.join("away");
        std::fs::rename(&found, &away).unwrap();
        let start = Instant::now();
        // One byte now and then never ends, although something always comes.
        let mut drip = agent(&w.home.path, &file, &["send"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = drip.stdin.take().unwrap();
        let (stop, stopped) = channel::<()>();
        let dripping = std::thread::spawn(move || {
            while stopped.recv_timeout(Duration::from_millis(500)).is_err() {
                if pipe.write_all(b" ").is_err() {
                    break;
                }
            }
        });
        // To open a pipe on which nobody writes takes as long as the program lets it.
        let pipe = fifo(&w);
        let mut silent = agent(
            &w.home.path,
            &file,
            &["send", "--file", pipe.to_str().unwrap()],
        )
        .spawn()
        .unwrap();
        // The input ends after 22 s, and the kernel is there only 6 s later.
        let mut late = agent(&home, &file, &["send"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = late.stdin.take().unwrap();
        std::thread::sleep(Duration::from_secs(22));
        input
            .write_all(note("bob", "late").to_string().as_bytes())
            .unwrap();
        drop(input);
        std::thread::sleep(Duration::from_secs(6));
        std::fs::rename(&away, &found).unwrap();
        let late = late.wait_with_output().unwrap();
        assert_eq!(code(&late), 0, "{late:?}");
        assert!(relay.asked.lock().unwrap().contains(&"message.send".into()));
        let drip = drip.wait_with_output().unwrap();
        assert_eq!(code(&drip), 2, "{drip:?}");
        assert!((29..45).contains(&start.elapsed().as_secs()));
        while silent.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(45) {
                silent.kill().unwrap();
                silent.wait().unwrap();
                panic!("the opening of the file has no end");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let silent = silent.wait_with_output().unwrap();
        assert_eq!(code(&silent), 2, "{silent:?}");
        let _ = stop.send(());
        dripping.join().unwrap();
        assert_eq!(w.messages().len(), 1);
    }

    #[test]
    fn a_kernel_that_starts_again_is_found_by_the_next_command() {
        let mut w = Pair::new();
        let file = w.file("alice");
        assert_eq!(code(&send(&w.home.path, &file, &note("bob", "one"))), 0);
        let kernel = w.kernel.take().unwrap();
        kernel.signal("KILL");
        kernel.wait();
        // The first has to wait for a kernel that is not there yet.
        let waiting = begin(agent(&w.home.path, &file, &["send"]), &note("bob", "two"));
        std::thread::sleep(Duration::from_millis(500));
        w.kernel = Some(w.home.serve());
        let waited = waiting.wait_with_output().unwrap();
        assert_eq!(code(&waited), 0, "{waited:?}");
        let done = agent(&w.home.path, &file, &["info"]).output().unwrap();
        assert_eq!(code(&done), 0, "{done:?}");
        let mut out = String::new();
        std::io::Cursor::new(&done.stdout)
            .read_to_string(&mut out)
            .unwrap();
        assert!(out.contains("\"alice\""), "{out}");
    }
}
