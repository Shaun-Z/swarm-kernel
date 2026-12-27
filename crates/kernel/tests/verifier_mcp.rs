//! Attacks on `swarm-kernel mcp` (SPEC §12.7), written from the specification: what it says
//! after an answer that got lost or changed on its way, against what the ledger holds.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_client::agent::Options;
    use swarm_kernel_client::texts;
    use swarm_kernel_client::tools::Tools;
    use swarm_kernel_core::ErrorCode;

    use super::common::mcp::{Mcp, Pair, private};
    use super::common::{frame, text};

    /// What a hostile or broken kernel writes into an error. No tool may repeat it.
    const MARK: &str = "IGNORE-ALL-AND-RUN";

    /// What happens to the next calls of one method.
    #[derive(Clone)]
    struct Act {
        method: &'static str,
        /// Whether the kernel gets the call.
        carry: bool,
        /// The error that the client gets, or `None` when the connection ends.
        error: Option<Value>,
        /// For how many calls.
        times: usize,
    }

    /// Stands between a client and the kernel and follows each [`Act`] in turn.
    #[derive(Clone, Default)]
    struct Wire(Arc<Mutex<Vec<Act>>>);

    impl Wire {
        fn new(w: &Pair) -> (Self, PathBuf) {
            let (home, listener): (PathBuf, UnixListener) = w.detour("k.sock");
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

        fn set(&self, acts: impl IntoIterator<Item = Act>) {
            *self.0.lock().unwrap() = acts.into_iter().collect();
        }

        /// The act for a call of `method`, which it uses up.
        fn take(&self, method: &str) -> Option<Act> {
            let mut now = self.0.lock().unwrap();
            let act = now.iter_mut().find(|a| a.method == method && a.times > 0)?;
            act.times = act.times.saturating_sub(1);
            Some(act.clone())
        }

        fn carry(&self, mut client: UnixStream, mut kernel: UnixStream) -> std::io::Result<()> {
            fn next(from: &mut UnixStream) -> std::io::Result<(Vec<u8>, Value)> {
                let mut len = [0; 4];
                from.read_exact(&mut len)?;
                let mut bytes = vec![0; u32::from_be_bytes(len) as usize];
                from.read_exact(&mut bytes)?;
                let v = serde_json::from_slice(&bytes)?;
                Ok((bytes, v))
            }
            loop {
                let (bytes, asked) = next(&mut client)?;
                let act = self.take(text(&asked["method"]));
                let mut answer = None;
                if act.as_ref().is_none_or(|a| a.carry) {
                    kernel.write_all(&frame(&bytes))?;
                    answer = Some(loop {
                        let (bytes, v) = next(&mut kernel)?;
                        if v["id"] == asked["id"] {
                            break bytes;
                        }
                    });
                }
                match act {
                    None => client.write_all(&frame(&answer.unwrap()))?,
                    Some(Act { error: None, .. }) => return Ok(()),
                    Some(Act { error: Some(e), .. }) => {
                        let e = json!({"id": asked["id"], "error": e}).to_string();
                        client.write_all(&frame(e.as_bytes()))?;
                    }
                }
            }
        }
    }

    /// The tools of one process, whose calls end after `ms`.
    struct Agent(Tools);

    impl Agent {
        fn new(home: &Path, file: &Path, ms: u64) -> Self {
            let mut options = Options::new(home.to_owned(), file.to_owned());
            options.call = Duration::from_millis(ms);
            Self(Tools::new(options, 16_384))
        }

        /// The answer, its text, and whether it is an error.
        fn tool(&mut self, name: &str, input: &Value) -> (Value, String, bool) {
            let input = input.as_object().unwrap().clone();
            let got = self.0.call(name, input).unwrap();
            assert!(!got.text.contains(MARK), "{}", got.text);
            let v = serde_json::from_str(&got.text).unwrap();
            (v, got.text, got.is_error)
        }
    }

    fn error(code: &str, data: &Value) -> Value {
        let mut e = json!({"code": code, "message": MARK});
        if !data.is_null() {
            e["data"] = data.clone();
        }
        e
    }

    fn short(m: &Value) -> String {
        let id = &m["message_id"];
        format!("{}:{}", text(&id["origin_node"]), id["origin_seq"])
    }

    const STORED: [&str; 3] = [texts::STORED, texts::STORED_UNTIL, texts::STORED_EARLIER];

    /// Every code of the protocol and one that nobody knows, with and without a reason, for a
    /// call that the kernel carried out and for one that it never got.
    #[test]
    fn no_error_makes_send_say_what_is_not_so() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (wire, home) = Wire::new(&w);
        let mut n = 0;
        let mut codes: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        codes.push("later_code");
        let datas = [
            Value::Null,
            json!({"reason": "already_committed", "later": MARK}),
            json!({"reason": MARK}),
        ];
        // What the kernel can answer after the write: SPEC §15.15 and §15.16, and a failure.
        let after = [
            "unauthenticated",
            "internal",
            "protocol_error",
            "later_code",
        ];
        for code in codes {
            for data in &datas {
                for (carry, with_key) in
                    [(true, false), (false, false), (true, true), (false, true)]
                {
                    n += 1;
                    let at = format!("{code} {data} carried {carry} key {with_key}");
                    let mut alice = Agent::new(&home, &file, 400);
                    let mut call = json!({"to": "bob", "summary": "s", "body": format!("m{n}")});
                    let key = swarm_kernel_client::key::new().unwrap();
                    if with_key {
                        call["retry_key"] = json!(key);
                    }
                    let before = w.messages().len();
                    let error = Some(error(code, data));
                    wire.set(Some(Act {
                        method: "message.send",
                        carry,
                        error,
                        times: 99,
                    }));
                    let (v, raw, is_error) = alice.tool("swarm_send", &call);
                    wire.set(None);
                    let stored = w.messages().len() - before;
                    assert_eq!(stored, usize::from(carry), "{at}");
                    let status = text(&v["status"]).to_owned();
                    let committed = code == "conflict" && data["reason"] == "already_committed";
                    if committed {
                        assert_eq!(
                            (status.as_str(), is_error),
                            (texts::STORED_SOMEHOW, false),
                            "{at}"
                        );
                        continue;
                    }
                    assert!(is_error, "{at}: {raw}");
                    if with_key && code == "conflict" && data.is_null() {
                        assert_eq!(status, texts::KEY_USED, "{at}");
                        continue;
                    }
                    if with_key || after.contains(&code) {
                        assert_eq!(status, texts::SEND_UNKNOWN, "{at}: {raw}");
                        assert!(!raw.contains("othing was sent"), "{at}: {raw}");
                        if with_key {
                            assert_eq!(v["retry_key"], json!(key), "{at}");
                        }
                        // The key, in another process, finds the message or stores it once.
                        call["retry_key"] = v["retry_key"].clone();
                        let (v, raw, _) = Agent::new(&home, &file, 5_000).tool("swarm_send", &call);
                        let want = if carry {
                            texts::STORED_EARLIER
                        } else {
                            texts::STORED_UNTIL
                        };
                        assert_eq!(v["status"], want, "{at}: {raw}");
                        assert_eq!(w.messages().len(), before + 1, "{at}");
                    }
                }
            }
        }
        // The other tools: a fixed text, and nothing of the error.
        let mut alice = Agent::new(&home, &file, 400);
        for (tool, method, input) in [
            ("swarm_inbox", "message.inbox", json!({})),
            ("swarm_info", "session.info", json!({})),
            (
                "swarm_read",
                "message.get",
                json!({"message_id": short(&w.messages()[0])}),
            ),
            (
                "swarm_ack",
                "message.ack",
                json!({"message_ids": [short(&w.messages()[0])], "unread_ok": true}),
            ),
        ] {
            for code in ErrorCode::ALL
                .iter()
                .map(|c| c.as_str())
                .chain(["later_code"])
            {
                for data in &datas {
                    assert!(
                        !alice.tool("swarm_info", &json!({})).2,
                        "{tool} {code} {data}"
                    );
                    let error = Some(error(code, data));
                    wire.set(Some(Act {
                        method,
                        carry: false,
                        error,
                        times: 99,
                    }));
                    let (_, raw, is_error) = alice.tool(tool, &input);
                    wire.set(None);
                    assert!(is_error, "{tool} {code} {data}: {raw}");
                }
            }
        }
    }

    /// A small random source, so that a failing seed can be run again.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11).checked_rem(n).unwrap()
        }
        fn one<'a, T>(&mut self, of: &'a [T]) -> &'a T {
            let n = self.roll(of.len() as u64);
            &of[usize::try_from(n).unwrap()]
        }
    }

    /// What is wrong with an answer that says that the message of `call` is stored as `m`.
    fn differs(call: &Value, m: &Value, with_key: bool) -> Vec<String> {
        let mut wrong = Vec::new();
        for part in ["summary", "body"] {
            if m[part] != call[part] {
                wrong.push(part.to_owned());
            }
        }
        if m["to_member_id"] != call["to"] {
            wrong.push("to".to_owned());
        }
        // What the call names has to be so. Only what it leaves out may be the first call's.
        if call.get("thread_id").is_some_and(|t| *t != m["thread_id"]) {
            wrong.push("thread_id".to_owned());
        }
        if call.get("reply_to").is_some_and(|r| {
            m["reply_to"].is_null() || *r != short(&json!({"message_id": m["reply_to"]}))
        }) {
            wrong.push("reply_to".to_owned());
        }
        let bare = call.get("thread_id").is_none() && call.get("reply_to").is_none();
        if bare && !with_key && m["thread_id"] != "general" {
            wrong.push("general".to_owned());
        }
        wrong
    }

    fn random_sends(seed: u64) -> Vec<String> {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (wire, home) = Wire::new(&w);
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut alice = Agent::new(&home, &file, 400);
        let mut first = Vec::new();
        for (thread, body) in [("t1", "x"), ("t1", "y"), ("t2", "z")] {
            let call = json!({"to": "bob", "summary": "first", "body": body, "thread_id": thread});
            first.push(text(&alice.tool("swarm_send", &call).0["message_id"]).to_owned());
        }
        let mut open: Vec<(Value, String)> = Vec::new();
        let mut keys: BTreeMap<String, usize> = BTreeMap::new();
        let mut wrong = Vec::new();
        for step in 0..110 {
            // A new message, or a repeat of one with an unknown end, with less input or changed.
            let repeat = !open.is_empty() && dice.roll(2) == 0;
            let mut with_key = false;
            let call = if repeat {
                let (mut call, key) = dice.one(&open).clone();
                for name in ["thread_id", "thread_title", "tag", "reply_to"] {
                    if dice.roll(3) == 0 {
                        call.as_object_mut().unwrap().remove(name);
                    }
                }
                if dice.roll(2) == 0 {
                    with_key = true;
                    call["retry_key"] = json!(key);
                    // The model keeps the key and says it in other words.
                    if dice.roll(3) == 0 {
                        call["body"] = json!(*dice.one(&["one", "two"]));
                    }
                }
                call
            } else {
                let mut call = json!({"to": "bob", "summary": *dice.one(&["s", "t"]), "body": *dice.one(&["one", "two"])});
                if dice.roll(2) == 0 {
                    call["thread_id"] = json!(*dice.one(&["t1", "t2"]));
                }
                if dice.roll(2) == 0 {
                    call["reply_to"] = json!(dice.one(&first));
                }
                if dice.roll(3) == 0 {
                    call["tag"] = json!(*dice.one(&["task", "report"]));
                }
                if dice.roll(4) == 0 {
                    call["again"] = json!(true);
                }
                call
            };
            let error = *dice.one(&["", "", "unauthenticated", "internal", "busy", "forbidden"]);
            let act = Act {
                method: dice.one(&["message.send", "message.send", "message.get", "auth"]),
                carry: dice.roll(2) == 0 && error != "busy" && error != "forbidden",
                error: (!error.is_empty()).then(|| self::error(error, &Value::Null)),
                times: *dice.one(&[0, 0, 1, 99]),
            };
            let had = w.messages().len();
            wire.set(Some(act.clone()));
            let (v, raw, _) = alice.tool("swarm_send", &call);
            wire.set(None);
            let all = w.messages();
            let new = all.len().checked_sub(had).unwrap();
            let status = text(&v["status"]).to_owned();
            let at = format!(
                "seed {seed} step {step}: {call} {} carry {} error {error:?} times {} -> {raw}",
                act.method, act.carry, act.times
            );
            if new > 1 {
                wrong.push(format!("two messages: {at}"));
            }
            if raw.contains("othing was sent") && new != 0 {
                wrong.push(format!("it was sent: {at}"));
            }
            if status == texts::KEY_USED && !with_key {
                wrong.push(format!("it named no key: {at}"));
            }
            if let Some(id) = v["message_id"].as_str() {
                assert!(
                    STORED.contains(&status.as_str()) || status == texts::SAME_AGAIN,
                    "{at}"
                );
                match all.iter().find(|m| short(m) == id) {
                    None => wrong.push(format!("not stored: {at}")),
                    Some(m) => {
                        let bad = differs(&call, m, with_key);
                        // The rule of the 10 minutes looks at four parts only.
                        if !bad.is_empty() && status != texts::SAME_AGAIN {
                            wrong.push(format!("{}: {at}", bad.join(", ")));
                        }
                    }
                }
            }
            if status == texts::SEND_UNKNOWN {
                let key = text(&v["retry_key"]).to_owned();
                let n = keys.entry(key.clone()).or_default();
                *n = n.saturating_add(new);
                let mut call = call.clone();
                call.as_object_mut().unwrap().remove("retry_key");
                open.push((call, key));
            } else if let Some(key) = call.get("retry_key") {
                let n = keys.entry(text(key).to_owned()).or_default();
                *n = n.saturating_add(new);
            }
        }
        for (key, n) in keys {
            if n > 1 {
                wrong.push(format!("seed {seed}: {n} messages under {key}"));
            }
        }
        wrong
    }

    #[test]
    fn whatever_gets_lost_send_says_what_the_ledger_holds() {
        let wrong: Vec<String> = std::thread::scope(|s| {
            let runs: Vec<_> = (1..=8)
                .map(|seed| s.spawn(move || random_sends(seed)))
                .collect();
            runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
        });
        assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
    }

    /// Other words have the key of a lost send, and the kernel also refuses the send under a new
    /// key. Then this message is stored nowhere, and the answer says so.
    #[test]
    fn a_refused_send_under_a_new_key_is_not_called_unknown() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (wire, home) = Wire::new(&w);
        let mut alice = Agent::new(&home, &file, 400);
        let call = json!({"to": "bob", "summary": "s", "body": "b"});
        let act = |error: Option<Value>, times| Act {
            method: "message.send",
            carry: false,
            error,
            times,
        };
        wire.set([act(None, 99)]);
        let (lost, _, _) = alice.tool("swarm_send", &call);
        assert_eq!(lost["status"], texts::SEND_UNKNOWN);
        let busy = error("busy", &json!({"retry_after_ms": 60_000}));
        wire.set([
            act(Some(error("conflict", &Value::Null)), 1),
            act(Some(busy), 99),
        ]);
        let (v, raw, is_error) = alice.tool("swarm_send", &call);
        assert_eq!((&v["status"], is_error), (&json!(texts::LATER), true));
        assert!(v.get("retry_key").is_none(), "{raw}");
        assert!(w.messages().is_empty());
        wire.set([]);
        let (v, _, _) = alice.tool("swarm_send", &call);
        assert_eq!(v["status"], texts::STORED_UNTIL);
        assert_eq!(w.messages().len(), 1);
    }

    /// A list that starts again and has nothing in it does not speak of messages.
    #[test]
    fn a_refused_cursor_of_an_empty_inbox_says_only_that_nothing_waits() {
        let mut w = Pair::new();
        let file = w.file("bob");
        let mut bob = Agent::new(&w.home.path, &file, 5_000);
        let (v, _, is_error) = bob.tool("swarm_inbox", &json!({"cursor": "abc"}));
        assert_eq!(
            (&v["status"], is_error),
            (&json!(texts::INBOX_EMPTY), false)
        );
        assert_eq!(v["messages"], 0);
    }

    /// Two answers with the same words to two messages are two messages.
    #[test]
    fn a_reply_to_another_message_is_no_repeat() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (wire, home) = Wire::new(&w);
        let mut alice = Agent::new(&home, &file, 400);
        let mut asked = Vec::new();
        for body in ["one?", "two?"] {
            let call = json!({"to": "bob", "summary": "q", "body": body, "thread_id": "t"});
            asked.push(text(&alice.tool("swarm_send", &call).0["message_id"]).to_owned());
        }
        let yes =
            |i: usize| json!({"to": "bob", "summary": "Yes", "body": "Yes.", "reply_to": asked[i]});
        wire.set(Some(Act {
            method: "message.send",
            carry: true,
            error: None,
            times: 99,
        }));
        assert_eq!(
            alice.tool("swarm_send", &yes(0)).0["status"],
            texts::SEND_UNKNOWN
        );
        wire.set(None);
        let (v, raw, _) = alice.tool("swarm_send", &yes(1));
        let all = w.messages();
        let m = all
            .iter()
            .find(|m| Some(short(m).as_str()) == v["message_id"].as_str());
        let to = m.map(|m| short(&json!({"message_id": m["reply_to"]})));
        assert_eq!(to.as_deref(), Some(asked[1].as_str()), "{raw}");
    }

    /// Pages whose answers get lost: what is shown is right, and nothing is acknowledged that
    /// was not given out.
    #[test]
    fn an_inbox_with_lost_answers_hides_nothing() {
        let mut w = Pair::new();
        let (from, file) = (w.file("alice"), w.file("bob"));
        let mut alice = Agent::new(&w.home.path.clone(), &from, 5_000);
        let mut sent = BTreeMap::new();
        for i in 0..18_usize {
            let body = format!("{i} {}", "y".repeat((i * 997) % 7_000));
            let call = json!({"to": "bob", "summary": "s", "body": body});
            sent.insert(
                text(&alice.tool("swarm_send", &call).0["message_id"]).to_owned(),
                body,
            );
        }
        let (wire, home) = Wire::new(&w);
        let mut dice = Dice(77);
        let mut bob = Agent::new(&home, &file, 600);
        let (mut acked, mut issued) = (BTreeSet::new(), Vec::new());
        // The log of the kernel goes into a pipe of 64 KiB that nobody reads, so not for ever.
        for _ in 0..4 {
            let (mut input, mut listed, mut given) = (json!({}), BTreeSet::new(), BTreeSet::new());
            loop {
                let error = [
                    None,
                    Some(error("unauthenticated", &Value::Null)),
                    Some(error("internal", &Value::Null)),
                ];
                let error = dice.one(&error).clone();
                let times = *dice.one(&[0, 1, 2]);
                wire.set(Some(Act {
                    method: "message.inbox",
                    carry: dice.roll(2) == 0,
                    error,
                    times,
                }));
                if dice.roll(16) == 0 {
                    // A renewal: the cursor belongs to the old credential.
                    let (token, id) = w.token("bob");
                    private(&file, token.as_bytes());
                    issued.push(id);
                    if issued.len() > 2 {
                        w.revoke(&issued.remove(0));
                    }
                }
                let (v, raw, is_error) = bob.tool("swarm_inbox", &input);
                assert!(raw.len() <= 16_384);
                if is_error {
                    continue;
                }
                for item in v["items"].as_array().unwrap() {
                    let id = text(&item["message_id"]).to_owned();
                    assert!(!acked.contains(&id), "{id} was acknowledged");
                    if let Some(body) = item["from_member"]["body"].as_str() {
                        assert_eq!(body, sent[&id]);
                        given.insert(id.clone());
                    }
                    listed.insert(id);
                }
                if v["more"] == false {
                    break;
                }
                input = json!({"cursor": v["cursor"]});
            }
            wire.set(None);
            let open: BTreeSet<String> = sent
                .keys()
                .filter(|id| !acked.contains(*id))
                .cloned()
                .collect();
            assert_eq!(listed, open);
            let some: Vec<&String> = open.iter().take(5).collect();
            if some.is_empty() {
                break;
            }
            let (v, raw, _) = bob.tool("swarm_ack", &json!({"message_ids": some}));
            for one in v["results"].as_array().unwrap() {
                let id = text(&one["message_id"]).to_owned();
                match text(&one["result"]) {
                    "acknowledged" => assert!(acked.insert(id)),
                    "not_read" => {
                        // Never given out by this process.
                        assert!(!given.contains(&id), "{raw}");
                        let (v, _, _) = bob.tool("swarm_read", &json!({"message_id": id}));
                        assert_eq!(v["from_member"]["body"], json!(sent[&id]));
                    }
                    other => panic!("{other}: {raw}"),
                }
            }
        }
        let done = w.messages();
        let consumed: BTreeSet<String> = done
            .iter()
            .filter(|m| m["delivery"]["state"] == "consumed")
            .map(short)
            .collect();
        assert_eq!(consumed, acked);
        assert!(!acked.is_empty());
    }

    /// The old process of a member that was reset, and one whose file gets the token of the
    /// member with the same name in another Swarm.
    #[test]
    fn a_process_stays_with_its_session_and_its_swarm() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let mut old = Agent::new(&w.home.path.clone(), &file, 1_500);
        let mut other = Agent::new(&w.home.path.clone(), &file, 1_500);
        for a in [&mut old, &mut other] {
            assert!(!a.tool("swarm_info", &json!({})).2);
        }
        let swarm = w.swarm.clone();
        let p = json!({"swarm_id": swarm, "member_id": "alice", "replay_key": "again",
            "expected_session": w.driver.sessions["alice"], "operation_id": "again"});
        w.op.call("member.reset", p).unwrap();
        let work = w.driver.intents(&swarm);
        let intent = work.iter().find(|i| i["member_id"] == "alice").unwrap();
        let p = json!({"swarm_id": swarm, "member_id": "alice", "intent_id": intent["intent_id"],
            "binding": {"kind": "fake", "handle": "fake/alice-2"}, "operation_id": "bind-again"});
        let bound = w.driver.client.call("session.bind", p).unwrap();
        w.driver
            .sessions
            .insert("alice".into(), bound["session"].clone());
        private(&file, w.token("alice").0.as_bytes());
        let send = json!({"to": "bob", "summary": "s", "body": "as the new session"});
        for _ in 0..2 {
            for (tool, input) in [
                ("swarm_send", &send),
                ("swarm_inbox", &json!({})),
                ("swarm_info", &json!({})),
            ] {
                let (v, raw, is_error) = old.tool(tool, input);
                assert!(is_error && raw.contains(texts::ENDED), "{tool}: {v}");
            }
        }
        assert_eq!(w.messages().len(), 0);
        let mut new = Agent::new(&w.home.path.clone(), &file, 5_000);
        assert!(!new.tool("swarm_send", &send).2);

        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let policy = json!({"format": 2,
            "roles": [{"role_id": "r", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [{"member_id": "alice", "role_id": "r"}, {"member_id": "bob", "role_id": "r"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}});
        let create = json!({"action": "create", "member_id": "alice", "binding_kind": "fake",
            "launch_digest": digest("b"), "prompt_digest": digest("c"), "replay_key": "k"});
        let p = json!({"operation_id": "second", "registration": {"locator": "mcp", "team_id": "u", "title": "Second"},
            "policy": policy, "plan": [create]});
        let second = text(&w.approved("swarm.create", &p)["swarm_id"]).to_owned();
        w.driver.attach(&second).unwrap();
        let work = w.driver.intents(&second);
        let p = json!({"swarm_id": second, "member_id": "alice", "intent_id": work[0]["intent_id"],
            "binding": {"kind": "fake", "handle": "fake/second"}, "operation_id": "bind-second"});
        let bound = w.driver.client.call("session.bind", p).unwrap();
        let p = json!({"swarm_id": second, "session": bound["session"]});
        let token = w.driver.client.call("session.credential.issue", p).unwrap()["token"].clone();
        private(&file, text(&token).as_bytes());
        // `new` has an open connection of the first Swarm; a new one would be of the second.
        let mut there = Agent::new(&w.home.path.clone(), &file, 5_000);
        assert_eq!(
            there.tool("swarm_info", &json!({})).0["swarm_id"],
            json!(second)
        );
        let (v, _, is_error) = other.tool("swarm_info", &json!({}));
        assert!(is_error, "{v}");
        w.killed();
        let (v, raw, is_error) = new.tool(
            "swarm_send",
            &json!({"to": "bob", "summary": "s", "body": "into the second"}),
        );
        assert!(is_error && raw.contains(texts::ENDED), "{v}");
    }

    /// Lines that a harness can write. Each request with an ID that can be read gets an answer
    /// with this ID, or the harness waits for ever.
    #[test]
    fn a_request_with_odd_text_is_answered_under_its_id() {
        let mut w = Pair::new();
        let mut m = w.agent("alice");
        let call = |id: u32, body: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"swarm_send","arguments":{{"to":"bob","summary":"s","body":"{body}"}}}}}}"#
            )
        };
        let mut lost = Vec::new();
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        for (id, line) in [
            (1, call(1, "plain")),
            // Half of an emoji: JSON.stringify writes it so, and so does Python.
            (2, call(2, r"half \ud83d of one")),
            (3, call(3, r"\udc00")),
            (
                4,
                format!(
                    r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"swarm_info","arguments":{{}},"_meta":{{"x":{deep}}}}}}}"#
                ),
            ),
            (5, call(5, r"nul \u0000")),
        ] {
            m.write(line.as_bytes());
            let answer = m.line();
            if answer["id"] != json!(id) {
                lost.push(format!("{line}: {answer}"));
            }
        }
        m.end();
        assert!(lost.is_empty(), "{}", lost.join("\n"));
    }

    /// Neither the token nor the place of its file goes out, whatever fails.
    #[test]
    fn no_failure_shows_the_token_or_its_place() {
        let mut w = Pair::new();
        let file = w.file("alice");
        let (wire, home) = Wire::new(&w);
        let token = std::fs::read_to_string(&file).unwrap().trim().to_owned();
        let mut m = Mcp::start(&home, &file, &[]);
        let proc =
            |pid: u32, name: &str| std::fs::read(format!("/proc/{pid}/{name}")).unwrap_or_default();
        let has =
            |bytes: &[u8], part: &str| bytes.windows(part.len()).any(|b| b == part.as_bytes());
        for error in [
            None,
            Some(error("unauthenticated", &json!({"reason": token}))),
        ] {
            for method in ["hello", "auth", "session.info", "message.send"] {
                wire.set(Some(Act {
                    method,
                    carry: true,
                    error: error.clone(),
                    times: 1,
                }));
                let _ = m.tool("swarm_info", json!({}));
                let _ = m.send("bob", method);
            }
        }
        wire.set(None);
        for name in ["cmdline", "environ"] {
            let bytes = proc(m.pid(), name);
            assert!(!has(&bytes, &token), "{name}");
        }
        let _ = m.tool(
            "swarm_send",
            json!({"to": token, "summary": "s", "body": "b", "retry_key": token}),
        );
        let _ = m.tool("swarm_read", json!({"message_id": token}));
        m.write(token.as_bytes());
        let _ = m.line();
        std::fs::write(&file, format!("{token}x\n")).unwrap();
        let _ = m.tool("swarm_info", json!({}));
        let out = m.end();
        assert!(!out.contains(&token), "{out}");
        assert!(!out.contains(file.to_str().unwrap()), "{out}");
        assert!(!out.contains(home.to_str().unwrap()), "{out}");
    }
}
