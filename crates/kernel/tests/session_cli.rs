//! `session list` and `session accept` (SPEC §12.3): what a human sees, that exactly what was
//! shown is accepted, and what refuses. Without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::fs::DirBuilderExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel::leaked;
    use swarm_kernel::operator;
    use swarm_kernel::os::{self, OsRandom};
    use swarm_kernel::sessions::{self, Which};
    use swarm_kernel::summary;
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError, read_line};
    use swarm_kernel_core::credential::{Ended, Leaked};
    use swarm_kernel_core::ids::OperatorId;
    use swarm_kernel_core::operator::OperatorStore as _;
    use swarm_kernel_core::traits::{ControlStore as _, PrincipalRef, PrincipalStore as _, WallMs};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{DB_FILE, SqliteStore};
    use swarm_kernel_testkit::fakes::forms;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const STRANGER: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const PASSPHRASE: &str = "correct horse battery staple";
    const NOW: u64 = 1_700_000_000_000;
    /// Looks like the next line. A handle has only printable ASCII and no space.
    const HOSTILE: &str = r#"a"\nmember:"bob"#;
    /// What a damaged row may hold: it clears the screen, makes lines and turns the text around.
    const DAMAGED: &str = "a\u{1b}[2J\n  member:  \"bob\"\u{9b}\u{202e}z";

    /// Types `typed` after `meanwhile` has run.
    struct Human<'a> {
        saw: &'a mut String,
        typed: &'a str,
        meanwhile: Box<dyn FnMut() + 'a>,
    }

    impl Terminal for Human<'_> {
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            self.saw.push_str(text);
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            (self.meanwhile)();
            let mut typed = self.typed.bytes().chain(*b"\n");
            read_line(|| Ok(typed.next()))
        }
    }

    fn rotate(store: &mut SqliteStore) {
        let id = PrincipalRef::Driver(DRV.parse().unwrap());
        let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms());
        assert!(done.unwrap().is_some());
    }

    /// lead and alice are suspended, bob has no session.
    fn harness() -> Harness<SqliteStore> {
        let session = |id: &str, member: &str, handle: &str| {
            json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "acme.chat", "handle": handle}})
        };
        let members = ["lead", "alice", "bob"].map(|m| json!({"member_id": m, "role_id": "r"}));
        let mut h: Harness<SqliteStore> = authority_harness(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "roles": [{"role_id": "r"}], "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "stranger": {"kind": "operator", "id": STRANGER, "scopes": []},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [session(LEAD, "lead", "chat-1"), session(ALICE, "alice", HOSTILE)]
        }))
        .unwrap();
        let mut typed = Human {
            saw: &mut String::new(),
            typed: PASSPHRASE,
            meanwhile: Box::new(|| {}),
        };
        let store = h.service.store_mut();
        let op = OP.parse().unwrap();
        operator::set(store, &mut typed, &OsRandom, &op, WallMs(NOW)).unwrap();
        rotate(store);
        h
    }

    fn members(names: &[&str]) -> Which {
        Which::Members(
            names
                .iter()
                .map(|m| m.parse().unwrap())
                .collect::<BTreeSet<_>>(),
        )
    }

    /// The result, and what the human saw.
    fn accept(
        h: &mut Harness<SqliteStore>,
        who: &str,
        which: &Which,
        typed: &str,
        meanwhile: impl FnMut(),
    ) -> (Result<Value, String>, String) {
        let mut saw = String::new();
        let human = Human {
            saw: &mut saw,
            typed,
            meanwhile: Box::new(meanwhile),
        };
        let done = sessions::accept(
            &mut h.service,
            || Ok(human),
            who.parse().unwrap(),
            &SWARM.parse().unwrap(),
            which,
            &|| WallMs(NOW + 2),
        );
        (done, saw)
    }

    fn suspended(h: &Harness<SqliteStore>) -> Vec<bool> {
        let row = |s: &str| h.service.store().session(&s.parse().unwrap()).unwrap();
        [LEAD, ALICE]
            .map(|s| row(s).unwrap().suspended.is_some())
            .to_vec()
    }

    #[test]
    fn a_human_sees_whom_and_accepts_exactly_those() {
        let mut h = harness();
        let (done, saw) = accept(&mut h, OP, &members(&["lead"]), PASSPHRASE, || {});
        let one = json!({"member_id": "lead", "session_id": LEAD, "epoch": 1});
        assert_eq!(
            done.unwrap(),
            json!({"swarm_id": SWARM, "accepted": [one], "still_suspended": 1})
        );
        for line in [
            format!("  swarm_id: {SWARM}"),
            "  member:  \"lead\"".to_owned(),
            format!("  session: {LEAD} epoch 1"),
            format!("  owner:   {DRV}"),
            "  kind:    \"acme.chat\"".to_owned(),
            "  handle:  \"chat-1\"".to_owned(),
        ] {
            assert!(saw.lines().any(|l| l == line), "{line}\n{saw}");
        }
        assert!(!saw.contains("alice"), "{saw}");
        assert_eq!(suspended(&h), [false, true]);

        let (done, saw) = accept(&mut h, OP, &Which::All, PASSPHRASE, || {});
        let done = done.unwrap();
        assert_eq!(done["accepted"][0]["member_id"], "alice");
        assert_eq!(done["still_suspended"], 0);
        assert_eq!(suspended(&h), [false, false]);
        // The handle stays on its line and acts on nothing.
        let of = |name: &str| saw.lines().filter(|l| l.starts_with(name)).count();
        assert_eq!((of("  member:"), of("  handle:")), (1, 1), "{saw}");
        assert!(saw.contains(r#"  handle:  "a\"\\nmember:\"bob""#), "{saw}");

        // Nobody is asked when there is nothing to accept.
        let (done, saw) = accept(&mut h, OP, &Which::All, "", || panic!("asked"));
        let nothing = json!({"swarm_id": SWARM, "accepted": [], "still_suspended": 0});
        assert_eq!((done, saw), (Ok(nothing), String::new()));
    }

    #[test]
    fn a_refusal_accepts_nobody_and_says_why() {
        let mut h = harness();
        let both = [true, true];
        // Before anything is shown.
        for (who, which, why) in [
            (
                OP,
                members(&["bob", "lead"]),
                "no suspended session: bob. None is accepted",
            ),
            (STRANGER, Which::All, "not_found: "),
        ] {
            let (done, saw) = accept(&mut h, who, &which, "", || panic!("asked"));
            let e = done.unwrap_err();
            assert!(e.starts_with(why), "{e}");
            assert_eq!((saw.as_str(), suspended(&h).as_slice()), ("", &both[..]));
        }
        // It has no terminal.
        let no = || Err::<Human<'_>, _>("no terminal".to_owned());
        let (op, swarm) = (OP.parse().unwrap(), SWARM.parse().unwrap());
        let now = || WallMs(NOW + 2);
        let done = sessions::accept(&mut h.service, no, op, &swarm, &Which::All, &now);
        assert_eq!(done, Err("no terminal".to_owned()));
        // The passphrase is wrong, which counts.
        let (done, _) = accept(&mut h, OP, &Which::All, "not the passphrase", || {});
        assert!(done.is_err());
        assert_eq!(
            h.service
                .store()
                .attempts(&OP.parse().unwrap())
                .unwrap()
                .unwrap()
                .failures,
            1
        );
        assert_eq!(suspended(&h), both);
        // Others guess while the human types the right one: it is not compared.
        let op: OperatorId = OP.parse().unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        let guesses = || {
            let none = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            let mut other = SqliteStore::open(&dir, none).unwrap();
            for _ in 0..3 {
                other
                    .book_attempt(
                        &op,
                        swarm_kernel_core::operator::Secret::Passphrase,
                        "test",
                        &|| WallMs(NOW),
                    )
                    .unwrap();
            }
        };
        let (done, _) = accept(&mut h, OP, &Which::All, PASSPHRASE, guesses);
        assert!(done.unwrap_err().starts_with("backoff: "));
        assert_eq!(
            h.service
                .store()
                .attempts(&OP.parse().unwrap())
                .unwrap()
                .unwrap()
                .failures,
            4
        );
        assert_eq!(suspended(&h), both);
        // The human changes the passphrase between the right answer and the acceptance. The
        // clock is first read with the count at 0 and an attempt booked just there.
        let mut h2 = harness();
        let dir = h2.service.store().dir().unwrap().to_owned();
        let changed = std::cell::Cell::new(false);
        let clock = || {
            let none = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            let mut other = SqliteStore::open(&dir, none).unwrap();
            let count = other.attempts(&op).unwrap().unwrap();
            if (count.failures, count.booked) == (0, 1) && !changed.replace(true) {
                let mut human = Human {
                    saw: &mut String::new(),
                    typed: PASSPHRASE,
                    meanwhile: Box::new(|| {}),
                };
                let now = || WallMs(NOW + 2);
                operator::change(&mut other, &mut human, &OsRandom, &op, false, &now).unwrap();
            }
            WallMs(NOW + 2)
        };
        let human = Human {
            saw: &mut String::new(),
            typed: PASSPHRASE,
            meanwhile: Box::new(|| {}),
        };
        let open = || Ok(human);
        let done = sessions::accept(&mut h2.service, open, op, &swarm, &Which::All, &clock);
        assert!(changed.get());
        assert_eq!(
            done.unwrap_err(),
            "conflict: the passphrase was changed meanwhile; nothing was done"
        );
        assert_eq!(suspended(&h2), both);
        // Suspended again while the human compares: the number differs.
        let dir = h.service.store().dir().unwrap().to_owned();
        let again = || {
            let none = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            rotate(&mut SqliteStore::open(&dir, none).unwrap());
        };
        h.clock.advance(3_600_000);
        let (done, saw) = {
            let mut saw = String::new();
            let human = Human {
                saw: &mut saw,
                typed: PASSPHRASE,
                meanwhile: Box::new(again),
            };
            let later = || WallMs(NOW + 3_600_000);
            let open = || Ok(human);
            let done = sessions::accept(&mut h.service, open, op, &swarm, &Which::All, &later);
            (done, saw)
        };
        assert!(saw.contains("chat-1"));
        let e = done.unwrap_err();
        assert!(e.contains("no session is accepted: "), "{e}");
        assert!(e.contains("alice") && e.contains("lead"), "{e}");
        assert_eq!(suspended(&h), both);
    }

    /// A session that is damaged while the human compares is not the one that they saw. In a
    /// Swarm with damage anywhere, nothing is shown at all.
    #[test]
    fn a_damaged_swarm_accepts_nobody() {
        let mut h = harness();
        let file = h.service.store().dir().unwrap().join(DB_FILE);
        let sql = |sql: &str| {
            let db = rusqlite::Connection::open(&file).unwrap();
            assert_eq!(db.execute(sql, []), Ok(1), "{sql}");
        };
        let marks = || {
            let db = rusqlite::Connection::open(&file).unwrap();
            let marks = "SELECT count(suspended) FROM sessions";
            db.query_row(marks, [], |r| r.get::<_, i64>(0)).unwrap()
        };
        let (done, saw) = accept(&mut h, OP, &Which::All, PASSPHRASE, || {
            sql("UPDATE sessions SET binding = x'7b' WHERE member = 'alice'");
        });
        let e = done.unwrap_err();
        assert!(
            e.starts_with("no session is accepted: alice changed"),
            "{e}"
        );
        assert!(saw.contains("chat-1"));
        assert_eq!(marks(), 2);

        // As a command finds it that opens the ledger.
        let mut h = h.restart().unwrap();
        h.service.mark_damaged().unwrap();
        let (done, saw) = accept(&mut h, OP, &members(&["lead"]), "", || panic!("asked"));
        let e = done.unwrap_err();
        assert!(e.starts_with("corrupt_store: "), "{e}");
        assert_eq!((saw.as_str(), marks()), ("", 2));
    }

    /// The words on stderr have the numbers of the output, and name each list that a human
    /// has to look at.
    #[test]
    fn the_advice_after_a_rotation_has_the_numbers_of_the_output() {
        let total = Ended {
            messages_ended: 11,
            messages_withdrawn: 12,
            sessions_suspended: 13,
            work_ended: 15,
            members_terminated: 16,
            proposals_rejected: 17,
        };
        let swarm = SWARM.parse().unwrap();
        let done = Leaked {
            issued: 18,
            for_sessions: 19,
            mail_of_count: 23,
            spawned_count: 20,
            spawned_adopted: 21,
            open_archives: vec![(Some(swarm), 22), (None, 1)],
            placements: vec![swarm],
            native_suspended: [swarm].into(),
            spawn_again: vec![(swarm, "lost".parse().unwrap())],
            total,
            ..Leaked::default()
        };
        let id = PrincipalRef::Driver(DRV.parse().unwrap());
        let fields = leaked::fields(&id, &done);
        let text = leaked::advice(&id, &done).join("\n");
        for (name, n) in [
            ("messages_ended", 11),
            ("messages_withdrawn", 12),
            ("sessions_suspended", 13),
            ("work_ended", 15),
            ("members_terminated", 16),
            ("proposals_rejected", 17),
            ("credentials_ended", 18),
            ("session_credentials_ended", 19),
            ("spawned_count", 20),
            ("messages_of_count", 23),
        ] {
            assert_eq!(fields[name], n, "{name}");
            assert!(text.contains(&n.to_string()), "{name}: {text}");
        }
        for list in [
            "messages_of",
            "spawned",
            "adopted_ended",
            "open_archives",
            "placement_to_check",
            "native_suspended",
            "spawn_again",
        ] {
            assert!(fields[list].is_array(), "{list}");
            assert!(text.contains(&format!("\"{list}\"")), "{list}: {text}");
        }
        assert_eq!(
            fields["open_archives"],
            json!([{"swarm_id": SWARM, "count": 22}, {"swarm_id": null, "count": 1}])
        );
        assert_eq!(fields["placement_to_check"], json!([SWARM]));
        assert_eq!(fields["native_suspended"], json!([SWARM]));
        assert_eq!(
            fields["spawn_again"],
            json!([{"swarm_id": SWARM, "member_id": "lost"}])
        );
        // The driver acts on what is open as soon as it has its token, and a member acts as
        // soon as its session and those above it do.
        let mut rest = text.as_str();
        for step in [
            "it will be offered 23 open archive(s)",
            "\"placement_to_check\"",
            "Give the driver its new token",
            "End each one that you do not know: member.terminate",
            "21 of them are in the policy too",
            "Accept those that you know: swarm-kernel session accept",
            "Accept none of these sessions",
            "\"adopted_ended\"",
            "Spawn each one again under another ID",
        ] {
            let at = rest.find(step).unwrap_or_else(|| panic!("{step}: {text}"));
            rest = &rest[at..];
        }
        // A revoked driver gets no token, and nobody is offered its work.
        let revoked = leaked::advice_revoked(&id, &done).join("\n");
        let mut rest = revoked.as_str();
        for step in [
            "1. 23 open archive(s) (\"open_archives\") are offered to nobody any more",
            "\"placement_to_check\"",
            "2. This driver gets no new token",
            "3. 20 generated member(s)",
            "4. 13 session(s) are suspended",
            "5. A member of the policy",
            "A cleanup of this driver is offered to nobody",
            "Spawn each one again under another ID",
        ] {
            let at = rest
                .find(step)
                .unwrap_or_else(|| panic!("{step}: {revoked}"));
            rest = &rest[at..];
        }
        assert!(!revoked.contains("its new token"), "{revoked}");
        // Nothing of it for another principal, whose rotation ends none of that.
        let other = PrincipalRef::Operator(OP.parse().unwrap());
        assert!(!leaked::fields(&other, &done).contains_key("messages_ended"));
    }

    /// kid was asked for by the stolen token and runs at another driver, which then asked for
    /// grandkid below it. Both commands say so of every one of them, and of lead that it is
    /// not one.
    #[test]
    fn a_generated_member_is_shown_as_one() {
        let mut h = with_generated();
        let shown = sessions::list(h.service.store(), &SWARM.parse().unwrap()).unwrap();
        let shown: Vec<_> = shown["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["member_id"].clone(),
                    s["generated"].clone(),
                    s["suspended"].clone(),
                )
            })
            .collect();
        let from = |parent: &str, by: &[&str]| json!({"parent_member_id": parent, "asked_by": by, "imported": false, "new_agent": false, "ends_with_parent": false});
        assert_eq!(
            shown,
            [
                (json!("grandkid"), from("kid", &[DRV, OTHER]), json!(true)),
                (json!("kid"), from("lead", &[DRV]), json!(true)),
                (json!("lead"), Value::Null, json!(true)),
            ]
        );
        let (done, saw) = accept(&mut h, OP, &Which::All, PASSPHRASE, || {});
        assert_eq!(done.unwrap()["still_suspended"], 0);
        let words = ["  member:", "  generated:", "  asked by:", "  above it:"];
        let lines: Vec<&str> = saw
            .lines()
            .filter(|l| words.iter().any(|w| l.starts_with(w)))
            .collect();
        let (stolen, other) = (asked(DRV), asked(OTHER));
        let kid = ["  generated: below \"lead\"", stolen.as_str()];
        let mut want = vec![
            "  member:  \"grandkid\"",
            "  generated: below \"kid\"",
            &stolen,
            &other,
        ];
        want.push("  above it:  \"kid\"");
        want.extend(kid);
        want.push("  member:  \"kid\"");
        want.extend(kid);
        want.push("  member:  \"lead\"");
        assert_eq!(lines, want);
    }

    /// A human decides by this text, so it says what the ledger says: who asked, that nobody
    /// did or can say, and that an operator has started a new agent since.
    #[test]
    fn the_human_reads_what_the_ledger_says_of_who_asked() {
        let since = "  new agent: an operator has started one for it since".to_owned();
        for (list, by) in [
            (json!([DRV]), vec![asked(DRV)]),
            (json!([DRV, OTHER]), vec![asked(DRV), asked(OTHER)]),
            (
                json!([]),
                vec!["  asked by:  no driver, imported by a switch".to_owned()],
            ),
            (Value::Null, vec!["  asked by:  nobody can say".to_owned()]),
        ] {
            for restored in [None, Some(7)] {
                let mut h = with_generated();
                let dir = h.service.store().dir().unwrap().to_owned();
                let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
                // A list that is lost is damage, and a running kernel may not have seen it.
                let stored = if list.is_null() {
                    String::new()
                } else {
                    list.to_string()
                };
                let sql = "UPDATE used_members SET asked_by = ?1, restored = ?2
                           WHERE member_id = 'grandkid'";
                assert_eq!(db.execute(sql, (&stored, restored)), Ok(1));
                let shown = sessions::list(h.service.store(), &SWARM.parse().unwrap()).unwrap();
                let imported = list.as_array().is_some_and(Vec::is_empty);
                assert_eq!(
                    shown["sessions"][0]["generated"],
                    json!({"parent_member_id": "kid", "asked_by": list, "imported": imported,
                        "new_agent": restored.is_some(), "ends_with_parent": false})
                );
                let which = members(&["grandkid"]);
                let (done, saw) = accept(&mut h, OP, &which, PASSPHRASE, || {});
                done.unwrap();
                let lines = saw
                    .lines()
                    .skip_while(|l| !l.starts_with("  generated:"))
                    .skip(1);
                let lines: Vec<&str> = lines
                    .take_while(|l| !l.starts_with("  above it:"))
                    .collect();
                let mut want = by.clone();
                want.extend(restored.map(|_| since.clone()));
                assert_eq!(lines, want, "{list} {restored:?}");
            }
        }
    }

    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

    fn asked(by: &str) -> String {
        format!("  asked by:  {by} (for it or for a member above it)")
    }

    /// kid below lead, asked for by the leaked driver, and grandkid below it by the other one.
    /// All three are suspended.
    fn with_generated() -> Harness<SqliteStore> {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["lifecycle"]})
        };
        let mut h: Harness<SqliteStore> = authority_harness(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "members": [{"member_id": "lead", "role_id": "r"}],
                "roles": [{"role_id": "r", "grants": [{"capability": "swarm.spawn"}]}],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 8,
                    "max_depth": 3, "allowed_pools": ["p"]},
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": driver(DRV), "other": driver(OTHER)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "acme.chat", "handle": "chat-1"}}]
        }))
        .unwrap();
        let mut call = |n: u64, method: &str, p: &Value| {
            let who = if n == 1 { "driver" } else { "other" };
            let caller = h.caller(who).unwrap().on(ConnectionId(n));
            let r = h.call(&caller, method, p);
            let raw = String::from_utf8_lossy(&r.raw).into_owned();
            json!(r.ok().unwrap_or_else(|| panic!("{method}: {raw}")))
        };
        for (n, kind) in [(1, "acme.chat"), (2, "paseo")] {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": [kind],
                "operation_id": "attach"});
            call(n, "driver.attach", &p);
        }
        let digest = |b: &str| format!("sha256:{}", b.repeat(32));
        let mut parent = json!({"session_id": LEAD, "epoch": 1});
        for (n, name) in [(1, "kid"), (2, "grandkid")] {
            let p = json!({"swarm_id": SWARM, "parent": parent, "member_id": name, "binding_kind": "paseo", "pool": "p",
                "grants": [{"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": name, "operation_id": name});
            call(n, "member.spawn", &p);
            let work = call(2, "driver.intents", &json!({"swarm_id": SWARM}));
            let p = json!({"swarm_id": SWARM, "member_id": name,
                "intent_id": work["intents"][0]["intent_id"],
                "binding": {"kind": "paseo", "handle": name}, "operation_id": name});
            parent = call(2, "session.bind", &p)["session"].clone();
        }
        let mut typed = Human {
            saw: &mut String::new(),
            typed: PASSPHRASE,
            meanwhile: Box::new(|| {}),
        };
        let store = h.service.store_mut();
        let op = OP.parse().unwrap();
        operator::set(store, &mut typed, &OsRandom, &op, WallMs(NOW)).unwrap();
        rotate(store);

        h
    }

    /// `up` below lead has no session, `down` below it runs at the other driver, and `sub`
    /// stands below that. The clock says the time of this moment.
    fn with_one_unbound() -> (Harness<SqliteStore>, WallMs) {
        let now = os::now();
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["lifecycle"]})
        };
        let row = |name: &str, parent: &str, depth: u32, state: &str| {
            let mut m = json!({"member_id": name, "parent_member_id": parent, "pool": "p",
                "depth": depth, "state": state, "grants": []});
            if state == "active" {
                m["activated_epoch"] = json!(1);
            }
            m
        };
        let session = |id: &str, member: &str, driver: &str| {
            json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1,
                "binding": {"kind": "acme.chat", "handle": member}})
        };
        let mut h: Harness<SqliteStore> = authority_harness(&json!({
            "clock": {"now_utc_ms": now.0},
            "policy": {"format": 2, "members": [{"member_id": "lead", "role_id": "r"}],
                "roles": [{"role_id": "r", "grants": [{"capability": "swarm.spawn"}]}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": driver(DRV), "other": driver(OTHER)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
        "origin": "created", "lineage_revision": 1}},
            "lineage": [row("up", "lead", 1, "admitted"), row("down", "up", 2, "active"),
                row("sub", "down", 3, "active")],
            "sessions": [session(LEAD, "lead", DRV), session(ALICE, "down", OTHER),
                session("sess_2123456789ABCDEFGHJKMNPQRS", "sub", OTHER)]
        }))
        .unwrap();
        let mut typed = Human {
            saw: &mut String::new(),
            typed: PASSPHRASE,
            meanwhile: Box::new(|| {}),
        };
        let store = h.service.store_mut();
        operator::set(store, &mut typed, &OsRandom, &OP.parse().unwrap(), now).unwrap();
        (h, now)
    }

    /// Nobody is asked to accept a member that the kernel is about to end. The list says it,
    /// and `--all` leaves it out.
    #[test]
    fn a_member_that_is_about_to_end_is_not_accepted() {
        let (mut h, now) = with_one_unbound();
        let id = PrincipalRef::Driver(DRV.parse().unwrap());
        let store = h.service.store_mut();
        store.rotate_leaked(&id, [9; 32], now, &forms()).unwrap();
        let swarm = SWARM.parse().unwrap();
        let shown = sessions::list(h.service.store(), &swarm).unwrap();
        let ends: Vec<_> = shown["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["member_id"].clone(),
                    s["generated"]["ends_with_parent"].clone(),
                )
            })
            .collect();
        assert_eq!(
            json!(ends),
            json!([["down", true], ["lead", null], ["sub", true]])
        );
        for names in [&["down"][..], &["lead", "sub"]] {
            let (done, saw) = accept(&mut h, OP, &members(names), PASSPHRASE, || {});
            let last = names.last().unwrap();
            let want = format!("a member above it has ended: {last}. None is accepted.");
            assert!(done.unwrap_err().starts_with(&want));
            assert_eq!(saw, "");
        }
        let (done, saw) = accept(&mut h, OP, &Which::All, PASSPHRASE, || {});
        let done = done.unwrap();
        assert_eq!(done["accepted"].as_array().unwrap().len(), 1);
        assert_eq!(done["still_suspended"], 2);
        assert!(saw.contains("\"lead\"") && !saw.contains("\"down\""));
    }

    /// The program rotates beside a running one, which then ends whom the output names.
    #[test]
    fn a_running_kernel_ends_whoever_stands_below() {
        struct Running(std::process::Child);
        impl Drop for Running {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let (h, _) = with_one_unbound();
        let home = Home::of(&h);
        drop(h);
        let json = |o: Output| -> Value {
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            serde_json::from_slice(&o.stdout).unwrap()
        };
        let mut serve = Command::new(env!("CARGO_BIN_EXE_swarm-kernel"));
        serve.arg("--home").arg(&home.0).arg("serve");
        serve.env("XDG_RUNTIME_DIR", &home.0);
        serve.stdout(Stdio::null()).stderr(Stdio::null());
        let _kernel = Running(serve.spawn().unwrap());
        let until = |what: &str, done: &dyn Fn() -> bool| {
            let started = Instant::now();
            while !done() {
                assert!(started.elapsed() < Duration::from_secs(60), "{what}");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        until("the kernel runs", &|| {
            json(home.run(&["status"]))["kernel_instance_id"].is_string()
        });
        let there = || -> Vec<Value> {
            let shown = json(home.run(&["session", "list", "--swarm", SWARM]));
            let all = shown["sessions"].as_array().unwrap().iter();
            all.map(|s| s["member_id"].clone()).collect()
        };
        assert_eq!(there(), ["down", "lead", "sub"]);
        let o = home.run(&["principal", "rotate", "--leaked", "--id", DRV]);
        let text = String::from_utf8_lossy(&o.stderr).into_owned();
        let out = json(o);
        assert!(
            text.contains("2 generated member(s) stand below one that has ended"),
            "{text}"
        );
        let named = |m: &str| json!({"swarm_id": SWARM, "member_id": m});
        assert_eq!(
            out["ends_with_parent"],
            json!([named("down"), named("sub")])
        );
        assert_eq!(out["members_terminated"], 1);
        until("the kernel ends both", &|| there() == ["lead"]);
    }

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        fn of(h: &Harness<SqliteStore>) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let base = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
            let root = PathBuf::from(base).join(format!("ses{}-{n}", std::process::id()));
            let mut dir = std::fs::DirBuilder::new();
            dir.mode(0o700).create(&root).unwrap();
            let home = Self(root);
            for file in std::fs::read_dir(h.service.store().dir().unwrap()).unwrap() {
                let file = file.unwrap();
                std::fs::copy(file.path(), home.0.join(file.file_name())).unwrap();
            }
            drop(SqliteStore::open(
                &home.0,
                std::sync::Arc::new(swarm_kernel_core::traits::NoFaults),
            ));
            home
        }

        fn run(&self, args: &[&str]) -> Output {
            let mut c = Command::new(env!("CARGO_BIN_EXE_swarm-kernel"));
            c.arg("--home").arg(&self.0).args(args);
            c.env("XDG_RUNTIME_DIR", &self.0).output().unwrap()
        }
    }

    fn bytes(home: &Path) -> Vec<u8> {
        std::fs::read(home.join(DB_FILE)).unwrap()
    }

    /// The program: the text of the holder is escaped, the JSON stays the same, and no byte of
    /// the ledger changes.
    #[test]
    fn the_program_lists_every_session_and_changes_nothing() {
        let h = harness();
        let file = h.service.store().dir().unwrap().join(DB_FILE);
        let db = rusqlite::Connection::open(file).unwrap();
        let binding = json!({"kind": "acme.chat", "handle": DAMAGED}).to_string();
        let sql = "UPDATE sessions SET binding = ?1 WHERE member = 'alice'";
        assert_eq!(db.execute(sql, [binding.into_bytes()]), Ok(1));
        let home = Home::of(&h);
        let before = bytes(&home.0);
        let out = home.run(&["session", "list", "--swarm", SWARM]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(bytes(&home.0), before);
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(
            !text
                .trim_end()
                .contains(|c: char| c.is_control() || c == '\u{202e}'),
            "{text}"
        );
        let shown: Value = serde_json::from_str(&text).unwrap();
        let entry = |member: &str, session: &str, handle: &str| {
            json!({"swarm_id": SWARM, "member_id": member, "session_id": session, "epoch": 1,
                "owner": DRV, "kind": "acme.chat", "handle": handle, "suspended": true})
        };
        let mut alice = entry("alice", ALICE, DAMAGED);
        alice["damaged"] = json!(["session"]);
        let want = json!({"sessions": [alice, entry("lead", LEAD, "chat-1")]});
        assert_eq!(shown, want);
        assert_eq!(text.trim_end(), summary::escaped(&want));

        let other = "swarm_7123456789ABCDEFGHJKMNPQRS";
        let out = home.run(&["session", "list", "--swarm", other]);
        assert!(!out.status.success() && out.stdout.is_empty());
        let e = String::from_utf8(out.stderr).unwrap();
        assert!(e.contains("not_found"), "{e}");
    }
}
