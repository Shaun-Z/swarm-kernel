//! K-FAILED-READ, by the verifier: while the ledger cannot be read, the answer to a login says
//! nothing about the token, whatever role the client gives.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::KernelError;
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::preauth::{KernelHello, PreAuth, PreAuthStep};
    use swarm_kernel_server::auth::{PrincipalVerifier, revoke_principal, rotate_principal};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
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

    /// What a client hears that logs in with this role: `in`, or the code of the refusal.
    fn enters(h: &H, role: &str, token: &[u8; 32]) -> String {
        let kernel = KernelHello {
            instance: "inst_0123456789ABCDEFGHJKMNPQRS".parse().expect("id"),
            node: "node_0123456789ABCDEFGHJKMNPQRS".parse().expect("id"),
            secret: [7; 32],
            versions: vec!["0.4".parse().expect("version")],
            max_frame: 65_536,
        };
        let mut pre = PreAuth::new(kernel).expect("pre");
        let random = SeededRandom::new(1);
        let tokens = PrincipalVerifier::new(h.service.store()).at(WallMs(NOW + 2 * MINUTE));
        let capabilities = if role == "observer" {
            json!(["ext.paseo"])
        } else {
            json!([])
        };
        let hello = json!({"id": 1, "method": "hello", "params": {"versions": ["0.4"],
            "role": role, "capabilities": capabilities, "client_nonce": b64::encode(&[0x11; 32])}});
        let step = pre.on_payload(hello.to_string().as_bytes(), &random, &tokens);
        assert!(
            matches!(step, PreAuthStep::Continue { .. }),
            "{role}: {step:?}"
        );
        let auth = json!({"id": 2, "method": "auth", "params": {"token": b64::encode(token)}});
        match pre.on_payload(auth.to_string().as_bytes(), &random, &tokens) {
            PreAuthStep::Authenticated { .. } => "in".to_owned(),
            PreAuthStep::Close { reply } => {
                let e: Value = serde_json::from_slice(&reply.expect("reply")).expect("json");
                e["error"].to_string()
            }
            other => panic!("{other:?}"),
        }
    }

    /// A valid token with the wrong role is refused like an invented one, also while the ledger
    /// fails behind the first lookup. Otherwise `unauthenticated` beside `busy` for everybody else
    /// tells its holder that the token is one (SPEC §6 "Unread caller").
    #[test]
    fn nobody_learns_that_a_token_has_another_role() {
        let mut h = world();
        let (_, live) = issue(&mut h, BOB, 60 * MINUTE);
        // The logins come two minutes later.
        let (_, late) = issue(&mut h, LEAD, MINUTE);
        let mut tokens = tokens(&mut h);
        tokens.extend([
            ("session", live, true),
            ("expired", late, false),
            ("invented", [0x5a; 32], false),
        ]);
        let failing = Failing::new(&mut h);
        for role in ["operator", "driver", "observer", "session"] {
            let mut steps = 0;
            for (name, token, _) in &tokens {
                failing.steps(u64::MAX, u64::MAX);
                let got = enters(&h, role, token);
                // The invented one is the last.
                steps = failing.over();
                assert_eq!(got == "in", *name == role, "{name} as {role}: {got}");
                assert!(got == "in" || got.contains("unauthenticated"), "{got}");
            }
            assert!(steps > 200, "{role}: {steps}");
            // The lookups before the second look differ by a few steps, so the last ones are left out.
            for from in 1..=steps - 100 {
                let mut said = None;
                for (name, token, _) in &tokens {
                    failing.steps(from, u64::MAX);
                    let got = enters(&h, role, token);
                    failing.over();
                    let quiet = *name == role && got == "in" || got.contains("\"busy\"");
                    assert!(quiet, "{name} as {role}, step {from} of {steps}: {got}");
                    if got != "in" {
                        assert_eq!(said.get_or_insert(got.clone()), &got, "{name}: {role}");
                    }
                }
            }
        }
    }

    /// The first page of the table with this number is no page any more. False: there is none.
    fn damage(h: &H, at: usize) -> bool {
        let file = h.service.store().dir().expect("dir").join("ledger.sqlite3");
        let db = Connection::open(&file).expect("open");
        let size: u32 = db
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .expect("size");
        let sql = "SELECT rootpage FROM sqlite_schema WHERE type = 'table' ORDER BY name";
        let mut stmt = db.prepare(sql).expect("sql");
        let pages: Result<Vec<u32>, _> = stmt.query_map([], |r| r.get(0)).expect("rows").collect();
        drop(stmt);
        let Some(page) = pages.expect("pages").get(at).copied() else {
            return false;
        };
        let truncate = "PRAGMA wal_checkpoint(TRUNCATE)";
        let busy: u32 = db.query_row(truncate, [], |r| r.get(0)).expect("wal");
        assert_eq!(busy, 0);
        let mut bytes = std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .expect("file");
        let start = u64::from(page - 1) * u64::from(size);
        bytes.seek(SeekFrom::Start(start)).expect("seek");
        bytes.write_all(&[0xff; 512]).expect("write");
        // A commit makes every reader look again.
        db.pragma_update(None, "user_version", 1_000)
            .expect("version");
        true
    }

    /// The second look reads tables that the login of a stranger did not touch before. Whatever it
    /// meets there, it decides nothing for the others: what works beside this damage works after
    /// any number of invented tokens too, no Swarm is marked, and the log does not grow with them.
    #[test]
    fn a_stranger_who_meets_damage_marks_nothing() {
        let mut h = world();
        let (credential, _) = issue(&mut h, BOB, 60 * MINUTE);
        let ready = h.prepared().expect("ready");
        let of = json!({"swarm_id": SWARM});
        let mut lines = 0;
        for at in 0.. {
            let mut seen = Vec::new();
            for strangers in [0, 1, 20] {
                let mut h = ready.copy().expect("copy");
                if !damage(&h, at) {
                    assert!(at > 20, "{at}");
                    assert!(lines > 0, "no stranger met any damage");
                    return;
                }
                h.take_notes();
                for _ in 0..strangers {
                    let got = enters(&h, "driver", &[0x5a; 32]);
                    assert!(got.contains("unauthenticated"), "table {at}: {got}");
                }
                let served = h.service.is_served(&SWARM.parse().expect("id"));
                let mut answers = vec![served.to_string()];
                for (who_asks, method, p) in [
                    ("operator", "swarm.list", &json!({})),
                    ("operator", "swarm.status", &of),
                    ("driver", "driver.intents", &of),
                    (credential.as_str(), "session.info", &json!({})),
                ] {
                    let caller = who(&h, who_asks);
                    let r = h.call(&caller, method, p);
                    answers.push(format!("{method}: {:?}", r.code()));
                }
                answers.push(h.service.is_served(&SWARM.parse().expect("id")).to_string());
                seen.push((answers, h.take_notes().len()));
            }
            assert_eq!(seen[0].0, seen[1].0, "table {at}");
            assert_eq!(seen[1], seen[2], "table {at}");
            assert!(seen[1].1 <= seen[0].1 + 1, "table {at}: {seen:?}");
            lines += seen[1].1 - seen[0].1;
        }
    }
}
