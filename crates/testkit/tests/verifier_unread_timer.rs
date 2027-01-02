//! K-FAILED-READ, by the verifier: a timer pass that cannot read the ledger ends nobody's access,
//! and what is due ends once, in a later pass.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::KernelError;
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::preauth::TokenVerifier as _;
    use swarm_kernel_server::auth::PrincipalVerifier;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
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

    /// One whole pass of the timer. An error of it is no more than a pass that ended early.
    fn pass(h: &mut H) {
        let _ = h.service.tick();
        h.take_notes();
    }

    /// Nothing is due. Whatever read of the pass fails, once or from there on, everybody keeps
    /// what he has: the driver its attachment and its lease, the sessions their credentials.
    #[test]
    fn a_timer_that_cannot_read_ends_nothing() {
        let mut h = world();
        let (credential, token) = issue(&mut h, BOB, 60 * MINUTE);
        let of = json!({"swarm_id": SWARM});
        let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1}, "to": "bob",
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "one"});
        ask(&mut h, "driver", "message.send", &p).expect("send");
        let got = ask(&mut h, "driver", "driver.lease", &json!({"max": 1})).expect("lease");
        let lease = got["leases"][0].clone();
        assert!(lease["delivery_id"].is_string(), "{got}");
        pass(&mut h);
        let failing = Failing::new(&mut h);
        let before = ledger(&h);
        failing.steps(u64::MAX, u64::MAX);
        pass(&mut h);
        let steps = failing.over();
        assert!(steps > 20, "{steps}");
        assert_eq!(ledger(&h), before, "nothing is due");
        for from in 1..=steps {
            for to in [from + 1, u64::MAX] {
                failing.steps(from, to);
                pass(&mut h);
                failing.over();
                let at = format!("step {from} of {steps}, to {to}");
                assert_eq!(ledger(&h), before, "{at}");
                for (name, method, p) in [
                    ("driver", "driver.intents", of.clone()),
                    (credential.as_str(), "session.info", json!({})),
                ] {
                    let got = ask(&mut h, name, method, &p);
                    assert!(got.is_ok(), "{at}, {method}: {got:?}");
                }
            }
        }
        pass(&mut h);
        let v = PrincipalVerifier::new(h.service.store()).at(WallMs(NOW));
        assert!(v.verify(&token).is_some());
        let report = json!({"delivery_id": lease["delivery_id"], "lease_epoch": lease["lease_epoch"],
            "outcome": {"kind": "handed_off"}});
        let got = ask(&mut h, "driver", "driver.report", &report);
        assert!(got.is_ok(), "{got:?}");
    }

    /// A credential has run out and a lease too. A pass that stops at any step leaves both for the
    /// next one, which ends each of them once.
    #[test]
    fn a_timer_that_stopped_ends_what_is_due_once() {
        let mut h = world();
        let (credential, _) = issue(&mut h, BOB, MINUTE);
        let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1}, "to": "bob",
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "one"});
        ask(&mut h, "driver", "message.send", &p).expect("send");
        ask(&mut h, "driver", "driver.lease", &json!({"max": 1})).expect("lease");
        h.clock.advance(10 * MINUTE);
        let ready = h.prepared().expect("ready");
        let world = |from: u64, to: u64| {
            let mut h = ready.copy().expect("copy");
            let failing = Failing::new(&mut h);
            failing.steps(from, to);
            pass(&mut h);
            let steps = failing.over();
            pass(&mut h);
            pass(&mut h);
            let all = ledger(&h).into_iter();
            // The IDs and times of what happened may differ, their number not.
            let mut kinds = BTreeMap::new();
            for line in all {
                let table = line.split(' ').next().expect("table").to_owned();
                *kinds.entry(table).or_insert(0) += 1;
            }
            let of = |sql: &str| {
                let dir = h.service.store().dir().expect("dir");
                let db = Connection::open(dir.join("ledger.sqlite3")).expect("open");
                db.query_row(sql, [], |r| r.get::<_, String>(0)).expect(sql)
            };
            let credential = of(&format!(
                "SELECT state || '' FROM credentials WHERE credential_id = '{credential}'"
            ));
            (
                steps,
                (kinds, credential, of("SELECT state || '' FROM deliveries")),
            )
        };
        let (steps, whole) = world(u64::MAX, u64::MAX);
        assert!(steps > 20, "{steps}");
        for from in (1..=steps).step_by(usize::try_from(steps / 150 + 1).expect("small")) {
            for to in [from + 1, u64::MAX] {
                assert_eq!(world(from, to).1, whole, "step {from} of {steps}, to {to}");
            }
        }
    }
}
