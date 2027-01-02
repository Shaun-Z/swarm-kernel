//! K-FAILED-READ: a read of the ledger that fails for another reason than damage says nothing
//! about who is calling (SPEC §15.3). At `auth` and at the check before each request everybody
//! then hears `busy`, whatever his token is, nothing is ended by it, and the same credential
//! works when it is over.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::KernelError;
    use swarm_kernel_core::operator::{Booking, OperatorStore as _, Secret};
    use swarm_kernel_core::traits::{PrincipalStore as _, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::preauth::TokenVerifier as _;
    use swarm_kernel_server::auth::{PrincipalVerifier, revoke_principal, rotate_principal};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const GONE: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;

    fn world() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let session = |id: &str, member: &str| {
            json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "paseo", "handle": member}})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "passphrases": ["operator"],
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "w"},
                    {"member_id": "bob", "role_id": "w"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": driver(DRV), "gone": driver(GONE),
                "observer": {"kind": "observer", "id": OBS, "operator": OP, "scopes": [SWARM]}},
            "sessions": [session(LEAD, "lead"), session(BOB, "bob")],
        }))
        .expect("harness");
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        ask(&mut h, "driver", "driver.attach", &p).expect("attach");
        h
    }

    fn who(h: &H, name: &str) -> Caller {
        let mut c = match name.parse() {
            Ok(id) => Caller::session(id, SWARM.parse().expect("id")),
            Err(_) => h.caller(name).expect("caller"),
        };
        c.credential_epoch = Some(1);
        c.on(ConnectionId(if name == "driver" { 1 } else { 2 }))
    }

    fn ask(h: &mut H, name: &str, method: &str, p: &Value) -> Result<Value, KernelError> {
        let caller = who(h, name);
        let r = h.call(&caller, method, p);
        let ok = r.ok().cloned().map(Value::Object);
        ok.ok_or_else(|| {
            let e: Value = serde_json::from_slice(&r.raw).expect("json");
            match (r.code(), e["error"]["data"]["retry_after_ms"].as_u64()) {
                (Some("busy"), Some(retry_after_ms)) => KernelError::Busy { retry_after_ms },
                (Some("unauthenticated"), _) => KernelError::Unauthenticated,
                (code, _) => panic!("{method} by {name}: {code:?}"),
            }
        })
    }

    fn issue(h: &mut H, session: &str, ttl_ms: u64) -> (String, [u8; 32]) {
        let p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1},
            "ttl_ms": ttl_ms});
        let got = ask(h, "driver", "session.credential.issue", &p).expect("issue");
        (
            got["credential_id"].as_str().expect("id").to_owned(),
            b64::decode_32(got["token"].as_str().expect("token")).expect("token"),
        )
    }

    /// The two reads of a login: whose the token is, and whether a session may still come in.
    fn login(h: &mut H, token: &[u8; 32]) -> Result<String, KernelError> {
        let now = h.service.observe_wall();
        let (id, epoch) = {
            let v = PrincipalVerifier::new(h.service.store()).at(now);
            let login = v.verify(token).ok_or_else(|| v.refusal())?;
            (login.principal.id, v.epoch())
        };
        if let Ok(credential) = id.parse() {
            let mut c = Caller::session(credential, SWARM.parse().expect("id"));
            c.credential_epoch = epoch;
            h.service.login_check(&c)?;
        }
        Ok(id)
    }

    /// Steps of the database fail from the first number on and before the second one.
    #[derive(Clone)]
    struct Failing(Arc<[AtomicU64; 3]>);

    impl Failing {
        fn new(h: &mut H) -> Self {
            let these = Self(Arc::new([0, u64::MAX, u64::MAX].map(AtomicU64::new)));
            let of = these.0.clone();
            let stops = move || {
                let [count, from, to] = &*of;
                let n = count.fetch_add(1, Relaxed) + 1;
                (from.load(Relaxed)..to.load(Relaxed)).contains(&n)
            };
            h.service.store_mut().at_each_step(stops).expect("steps");
            these
        }

        fn steps(&self, from: u64, to: u64) {
            for (at, n) in self.0.iter().zip([0, from, to]) {
                at.store(n, Relaxed);
            }
        }

        fn over(&self) -> u64 {
            let steps = self.0[0].load(Relaxed);
            self.steps(u64::MAX, u64::MAX);
            steps
        }
    }

    /// Everything that the ledger holds.
    fn ledger(h: &H) -> Vec<String> {
        let dir = h.service.store().dir().expect("dir");
        let db = Connection::open(dir.join("ledger.sqlite3")).expect("open");
        let lines = |sql: &str| {
            let mut stmt = db.prepare(sql).expect("sql");
            let width = stmt.column_count();
            stmt.query_map([], |r| {
                (0..width)
                    .map(|i| {
                        r.get::<_, rusqlite::types::Value>(i)
                            .map(|v| format!("{v:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map(|v| v.join("|"))
            })
            .expect("rows")
            .collect::<Result<Vec<_>, _>>()
            .expect("row")
        };
        let tables = "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY 1";
        let mut stmt = db.prepare(tables).expect("sql");
        let names = stmt.query_map([], |r| r.get::<_, String>(0)).expect("rows");
        names
            .flat_map(|name| {
                let name = name.expect("name");
                let all = lines(&format!("SELECT * FROM {name}"));
                all.into_iter().map(move |l| format!("{name} {l}"))
            })
            .collect()
    }

    /// A token of each kind, and whether it lets its holder in.
    fn tokens(h: &mut H) -> Vec<(&'static str, [u8; 32], bool)> {
        let at = WallMs(NOW);
        let mut out = Vec::new();
        for (n, name) in ["operator", "driver", "observer", "gone"]
            .iter()
            .enumerate()
        {
            let id = h.caller(name).expect("caller").principal;
            let random = SeededRandom::new(100 + u64::try_from(n).expect("small"));
            let issued = rotate_principal(h.service.store_mut(), &random, &id, at).expect("token");
            let token = b64::decode_32(&issued.token).expect("token");
            out.push((*name, token, *name != "gone"));
        }
        // The tests act for them with the first epoch.
        let gone = h.caller("gone").expect("caller").principal;
        revoke_principal(h.service.store_mut(), &gone, at).expect("revoke");
        out
    }

    #[test]
    fn every_token_gets_the_same_answer_while_nobody_can_read() {
        let mut h = world();
        let (_, live) = issue(&mut h, BOB, 60 * MINUTE);
        let (_, expired) = issue(&mut h, LEAD, MINUTE);
        let (id, revoked) = issue(&mut h, LEAD, 60 * MINUTE);
        let p = json!({"swarm_id": SWARM, "credential_id": id});
        ask(&mut h, "driver", "session.credential.revoke", &p).expect("revoke");
        h.clock.advance(2 * MINUTE);
        let mut tokens = tokens(&mut h);
        tokens.extend([
            ("session", live, true),
            ("expired", expired, false),
            ("revoked", revoked, false),
            ("invented", [0x5a; 32], false),
        ]);
        let usual = |h: &mut H, token: &[u8; 32], in_: bool, at: &str| {
            let got = login(h, token);
            assert_eq!(got.is_ok(), in_, "{at}: {got:?}");
            assert!(in_ || got == Err(KernelError::Unauthenticated), "{at}");
        };
        for (name, token, in_) in &tokens {
            usual(&mut h, token, *in_, name);
        }
        let failing = Failing::new(&mut h);
        let before = ledger(&h);
        for (name, token, in_) in &tokens {
            failing.steps(u64::MAX, u64::MAX);
            usual(&mut h, token, *in_, name);
            let steps = failing.over();
            assert!(steps > 10, "{name}: {steps}");
            for further in [false, true] {
                for from in 1..=steps {
                    let at = format!("{name}, step {from} of {steps}, {further}");
                    failing.steps(from, if further { u64::MAX } else { from + 1 });
                    let got = login(&mut h, token);
                    failing.over();
                    // A single failure may meet a read that nobody needs. One that lasts is never
                    // an end of the credential, and no word about the token.
                    let as_usual = got.is_ok() == *in_ && got != Err(KernelError::NOT_READ);
                    let quiet = got == Err(KernelError::NOT_READ);
                    assert!(quiet || !further && as_usual, "{at}: {got:?}");
                }
                usual(&mut h, token, *in_, name);
            }
        }
        assert_eq!(ledger(&h), before);
    }

    /// The same for a failure that lies behind the first lookup: a token that is found needs more
    /// reads than one that is not, and the answer must not tell the two apart.
    #[test]
    fn a_later_read_of_a_login_says_nothing_about_the_token() {
        let mut h = world();
        let (_, live) = issue(&mut h, BOB, 60 * MINUTE);
        let mut tokens = tokens(&mut h);
        tokens.extend([("session", live, true), ("invented", [0x5a; 32], false)]);
        let now = h.service.observe_wall();
        let store = h.service.store();
        // One verifier for all of them: what it met for one token is not said of the next one.
        let verifier = PrincipalVerifier::new(store).at(now);
        let refused =
            |token: &[u8; 32]| (verifier.verify(token).is_none()).then(|| verifier.refusal());
        let reads = |token: &[u8; 32]| {
            let before = h.faults.hits(points::READ);
            refused(token);
            h.faults.hits(points::READ) - before
        };
        // Its two lookups, and the look at everything that a login needs.
        let of_refused = tokens.iter().filter(|(_, _, works)| !works);
        let least = of_refused.map(|(_, t, _)| reads(t)).min();
        assert_eq!(least, Some(3));
        for nth in 1..=3 {
            for (name, token, works) in &tokens {
                h.faults.arm_at(points::READ, nth);
                let got = refused(token);
                h.faults.disarm(points::READ);
                // Who is in already met no failure.
                let quiet = got == Some(KernelError::NOT_READ) || *works && got.is_none();
                assert!(quiet, "{name}, read {nth}: {got:?}");
                let usual = (!works).then_some(KernelError::Unauthenticated);
                assert_eq!(refused(token), usual, "{name}");
            }
        }
    }

    /// So a token that is refused looks at every table that the login of another one needs.
    /// Otherwise a failure of that table alone would tell the two apart.
    #[test]
    fn a_refused_token_needs_the_tables_of_every_login() {
        let mut h = world();
        let (_, live) = issue(&mut h, BOB, 60 * MINUTE);
        let mut tokens = tokens(&mut h);
        tokens.push(("session", live, true));
        tokens.retain(|(_, _, works)| *works);
        let ready = h.prepared().expect("ready");
        let sql = "SELECT name, rootpage FROM sqlite_schema WHERE type = 'table'";
        let mut needed = BTreeMap::new();
        for at in 0.. {
            let mut h = ready.copy().expect("copy");
            for (name, token, _) in &tokens {
                assert!(login(&mut h, token).is_ok(), "{name}");
            }
            let file = h.service.store().dir().expect("dir").join("ledger.sqlite3");
            let db = Connection::open(&file).expect("open");
            let size: u32 = db
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .expect("size");
            let mut stmt = db.prepare(sql).expect("sql");
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)));
            let Some(row) = rows.expect("rows").nth(at) else {
                break;
            };
            let (table, page) = row.expect("row");
            // The first page of the table is no page any more, and a commit makes everybody look.
            let truncate = "PRAGMA wal_checkpoint(TRUNCATE)";
            let busy: u32 = db.query_row(truncate, [], |r| r.get(0)).expect("wal");
            assert_eq!(busy, 0);
            let mut bytes = std::fs::OpenOptions::new()
                .write(true)
                .open(&file)
                .expect("file");
            bytes
                .seek(SeekFrom::Start(u64::from(page - 1) * u64::from(size)))
                .expect("seek");
            bytes.write_all(&[0xff; 512]).expect("write");
            db.pragma_update(None, "user_version", 1_000)
                .expect("version");
            let looked = h.service.store().callers_readable().is_err();
            assert!(looked, "{table}");
            let all = tokens
                .iter()
                .all(|(_, token, _)| login(&mut h, token).is_ok());
            if !all {
                needed.insert(table, page);
            }
        }
        assert!(needed.len() >= 4, "{needed:?}");
    }

    /// An error that nobody can place may be damage. Then the caller is refused as today, and
    /// nothing is ended by it.
    #[test]
    fn an_error_that_nobody_can_place_refuses() {
        let mut h = world();
        let status = json!({"swarm_id": SWARM});
        let rename = |h: &mut H, from: &str, to: &str| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            h.service.store_mut().change_silently(&sql).expect("rename");
        };
        for role in ["operator", "driver"] {
            assert!(ask(&mut h, role, "swarm.status", &status).is_ok());
            rename(&mut h, "principals", "elsewhere");
            let got = ask(&mut h, role, "swarm.status", &status);
            assert_eq!(got, Err(KernelError::Unauthenticated), "{role}");
            rename(&mut h, "elsewhere", "principals");
            assert!(ask(&mut h, role, "swarm.status", &status).is_ok());
        }
        let tokens = tokens(&mut h);
        rename(&mut h, "principals", "elsewhere");
        for (name, token, _) in &tokens {
            let got = login(&mut h, token);
            assert_eq!(got, Err(KernelError::Unauthenticated), "{name}");
        }
        rename(&mut h, "elsewhere", "principals");
        for (name, token, works) in &tokens {
            assert_eq!(login(&mut h, token).is_ok(), *works, "{name}");
        }
    }

    /// Who may read what: one request of each role, which changes nothing.
    fn requests(credential: &str) -> Vec<(String, &'static str, Value)> {
        let of = json!({"swarm_id": SWARM});
        vec![
            ("operator".to_owned(), "swarm.status", of.clone()),
            ("driver".to_owned(), "driver.intents", of),
            ("observer".to_owned(), "swarm.list", json!({})),
            (credential.to_owned(), "session.info", json!({})),
            (credential.to_owned(), "message.inbox", json!({})),
        ]
    }

    /// The check before a request fails: the caller hears `busy`, keeps his connection and his
    /// credential, and the same request works as soon as the ledger can be read.
    #[test]
    fn a_request_whose_caller_cannot_be_checked_comes_later() {
        let mut h = world();
        let (credential, _) = issue(&mut h, BOB, 60 * MINUTE);
        let failing = Failing::new(&mut h);
        for (name, method, p) in requests(&credential) {
            let caller = who(&h, &name);
            let whole = ask(&mut h, &name, method, &p).expect(method);
            let before = ledger(&h);
            failing.steps(u64::MAX, u64::MAX);
            assert_eq!(h.service.credential_current(&caller), Ok(true));
            let check = failing.over();
            assert!(check > 5, "{method}: {check}");
            for further in [false, true] {
                for from in 1..=check {
                    let at = format!("{method} by {name}, step {from} of {check}, {further}");
                    failing.steps(from, if further { u64::MAX } else { from + 1 });
                    let got = ask(&mut h, &name, method, &p);
                    failing.over();
                    match got {
                        Err(e) => assert_eq!(e, KernelError::NOT_READ, "{at}"),
                        Ok(got) => assert!(!further && got == whole, "{at}"),
                    }
                    assert_eq!(ask(&mut h, &name, method, &p), Ok(whole.clone()), "{at}");
                }
            }
            assert_eq!(ledger(&h), before, "{method}");
        }
    }

    /// Behind the check a failed read is `internal`: nobody can promise in general that nothing
    /// was stored. It never says that the access has ended either.
    #[test]
    fn a_read_that_fails_later_ends_no_access() {
        let mut h = world();
        let (credential, _) = issue(&mut h, BOB, 60 * MINUTE);
        let failing = Failing::new(&mut h);
        let send = json!({"swarm_id": SWARM, "from": {"session_id": BOB, "epoch": 1}, "to": "lead",
            "thread_id": "t", "summary": "s", "body": "b"});
        let mut all = requests(&credential);
        all.push(("driver".to_owned(), "message.send", send));
        let mut later = 0;
        for (n, (name, method, p)) in all.iter().enumerate() {
            let caller = who(&h, name);
            let mut p = p.clone();
            // Each try of a message is one of its own.
            let mut key = 0;
            let mut call = |h: &mut H| {
                if *method == "message.send" {
                    key += 1;
                    p["idempotency_key"] = json!(format!("k{n}-{key}"));
                }
                let r = h.call(&caller, method, &p);
                r.code().map(str::to_owned)
            };
            failing.steps(u64::MAX, u64::MAX);
            assert_eq!(call(&mut h), None, "{method}");
            let steps = failing.over();
            // Each step for the short ones, and that many places in the long ones. A pair of members
            // has room for 256 messages.
            let places = if *method == "message.send" { 60 } else { 300 };
            for from in (1..=steps).step_by(usize::try_from(steps / places + 1).expect("small")) {
                for to in [from + 1, u64::MAX] {
                    failing.steps(from, to);
                    let code = call(&mut h);
                    failing.over();
                    let at = format!("{method} by {name}, step {from} of {steps}: {code:?}");
                    let code = code.as_deref();
                    assert!(matches!(code, None | Some("busy" | "internal")), "{at}");
                    later += usize::from(code == Some("internal"));
                }
                assert_eq!(call(&mut h), None, "{method}, {from}");
            }
        }
        assert!(later > 100, "{later}");
    }

    /// `busy` promises that nothing of the request has begun, so its approval is not used up.
    #[test]
    fn an_approval_outlives_a_check_that_failed() {
        let mut h = world();
        let gated = json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1},
            "operation_id": "for-bob"});
        h.approve("operator", "session.credential.issue", &gated)
            .expect("approval");
        let failing = Failing::new(&mut h);
        let caller = who(&h, "operator");
        failing.steps(u64::MAX, u64::MAX);
        assert_eq!(h.service.credential_current(&caller), Ok(true));
        let check = failing.over();
        assert!(check > 5, "{check}");
        let before = ledger(&h);
        for from in 1..=check {
            failing.steps(from, u64::MAX);
            let got = ask(&mut h, "operator", "session.credential.issue", &gated);
            failing.over();
            assert_eq!(got, Err(KernelError::NOT_READ), "step {from}");
        }
        assert_eq!(ledger(&h), before);
        assert!(ask(&mut h, "operator", "session.credential.issue", &gated).is_ok());
    }

    /// A passphrase is only counted as tried when it can be compared.
    #[test]
    fn a_try_whose_hash_cannot_be_read_is_not_counted() {
        let mut h = world();
        let failing = Failing::new(&mut h);
        let op = OP.parse().expect("id");
        let mut day = 0;
        let mut book = |from: u64, to: u64| {
            day += 1;
            let at = WallMs(NOW + day * 24 * 60 * MINUTE);
            let store = h.service.store_mut();
            let before = store.attempts(&op);
            failing.steps(from, to);
            let got = store.book_attempt(&op, Secret::Passphrase, "test", &|| at);
            let steps = failing.over();
            let same = before == store.attempts(&op);
            (got, same, steps)
        };
        let (first, _, steps) = book(u64::MAX, u64::MAX);
        assert!(
            matches!(first, Ok(Booking::Booked(_, Some(_)))),
            "{first:?}"
        );
        for further in [false, true] {
            for from in 1..=steps {
                let to = if further { u64::MAX } else { from + 1 };
                let (got, same, _) = book(from, to);
                let at = format!("step {from} of {steps}, {further}: {got:?}");
                match got {
                    Ok(Booking::Booked(_, hash)) => assert!(hash.is_some() && !same, "{at}"),
                    // Right behind the COMMIT an error can come although all was saved. Then a
                    // try too many counts, never one too few.
                    Err(e) => assert!(e.is_passing() && (same || from == steps), "{at}"),
                    Ok(_) => panic!("{at}"),
                }
            }
        }
    }

    /// The callers only hear that they shall come later, so the log names the cause: one line
    /// when it begins and one when it is over.
    #[test]
    fn the_log_says_once_that_nobody_can_be_checked() {
        let mut h = world();
        let failing = Failing::new(&mut h);
        let of = json!({"swarm_id": SWARM});
        let status = |h: &mut H| ask(h, "operator", "swarm.status", &of).is_ok();
        assert!(status(&mut h));
        h.take_notes();
        for _ in 0..2 {
            for _ in 0..3 {
                failing.steps(1, u64::MAX);
                for name in ["operator", "driver", "observer"] {
                    assert!(ask(&mut h, name, "swarm.list", &json!({})).is_err());
                }
                failing.over();
                // It comes and goes: no line each time.
                h.clock.advance(5_000);
                assert!(status(&mut h));
            }
            let begins = h.take_notes();
            assert_eq!(begins.len(), 1, "{begins:?}");
            assert!(begins[0].contains("SQLite error 9)"), "{begins:?}");
            h.clock.advance(5_000);
            assert!(status(&mut h) && status(&mut h));
            let ends = h.take_notes();
            assert_eq!(ends.len(), 1, "{ends:?}");
            assert!(ends[0].contains("can be read again"), "{ends:?}");
        }
    }
}
