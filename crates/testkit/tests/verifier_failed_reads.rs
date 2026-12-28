//! K-GUARD-2 and H1-MODE-DRIVERS, by the verifier: a read of the ledger that fails for another
//! reason than damage never makes an answer that says less. Each read of a request, and in
//! `paseo.swarm.mode.get` each step of SQLite, fails once in a sound ledger: the answer is the
//! whole one or an error.

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::Relaxed;

    use serde_json::{Value, json};
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore as _, WallMs};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::forms;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN: u64 = 60_000;
    const MODE: &str = "paseo.swarm.mode.get";

    /// `a` runs `lead` and `b` runs `bob`. `who` can also be the ID of a credential.
    fn ask(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, String> {
        let caller = match who.parse::<CredentialId>() {
            Ok(id) => {
                let mut c = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
                c.credential_epoch = Some(1);
                c
            }
            Err(_) => {
                let n = if who == "a" { 1 } else { 2 };
                h.caller(who).unwrap().on(ConnectionId(n))
            }
        };
        let r = h.call(&caller, method, p);
        let refused = r.code().unwrap_or_default().to_owned();
        r.ok().cloned().map(Value::Object).ok_or(refused)
    }

    fn must(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        ask(h, who, method, p).unwrap_or_else(|e| panic!("{method} by {who}: {e}"))
    }

    fn send(h: &mut H, to: &str, key: &str) {
        let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1}, "to": to,
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
        must(h, "a", "message.send", &p);
    }

    fn start() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]})
        };
        let session = |id: &str, member: &str, driver: &str| json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1});
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "p"});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "passphrases": ["operator"],
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [member("lead"), member("bob")],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["availability", "ext.paseo"]},
                "a": driver(DRV_A), "b": driver(DRV_B)},
            "sessions": [session(LEAD, "lead", DRV_A), session(BOB, "bob", DRV_B)],
        }))
        .unwrap();
        for (who, worker) in [("a", 5), ("b", 9)] {
            let p = json!({"swarm_id": SWARM, "worker_generation": worker,
                "binding_kinds": ["paseo"], "operation_id": "attach"});
            must(&mut h, who, "driver.attach", &p);
        }
        h
    }

    /// `bob` has read one message and another one waits. With it, the credential of `bob`.
    fn at_work() -> (Prepared, String) {
        let mut h = start();
        send(&mut h, "bob", "1");
        let lease = must(&mut h, "b", "driver.lease", &json!({"max": 1}))["leases"][0].clone();
        let p = json!({"delivery_id": lease["delivery_id"], "lease_epoch": lease["lease_epoch"],
            "outcome": {"kind": "handed_off"}});
        must(&mut h, "b", "driver.report", &p);
        let bob = json!({"session_id": BOB, "epoch": 1});
        let p = json!({"sessions": [{"session": bob, "state": "idle"}]});
        must(&mut h, "b", "driver.occupancy", &p);
        send(&mut h, "bob", "2");
        let p = json!({"swarm_id": SWARM, "session": bob});
        let issued = must(&mut h, "b", "session.credential.issue", &p);
        let credential = issued["credential_id"].as_str().unwrap().to_owned();
        (h.prepared().unwrap(), credential)
    }

    /// Whoever reads "no leases", "no members" or "you may not" acts on it, so none of them may
    /// come from a read that failed.
    #[test]
    fn a_failed_read_gives_the_whole_answer_or_an_error() {
        let (ready, bob) = at_work();
        let of = json!({"swarm_id": SWARM});
        let check = json!({"capability": "team.message", "scope": "lead", "purpose": "p"});
        let mut wrong = Vec::new();
        let mut failed = 0_u32;
        for (who, method, p) in [
            ("b", "driver.lease", json!({"max": 8})),
            ("b", "driver.intents", of.clone()),
            ("operator", "swarm.status", of.clone()),
            ("b", "swarm.status", of.clone()),
            ("operator", MODE, of.clone()),
            ("b", MODE, of.clone()),
            ("operator", "swarm.list", json!({})),
            ("b", "swarm.list", json!({})),
            ("operator", "message.list", of.clone()),
            ("operator", "lineage.get", of.clone()),
            ("operator", "intent.list", of.clone()),
            ("operator", "policy.get", of.clone()),
            (&bob, "session.info", json!({})),
            (&bob, "session.members", json!({})),
            (&bob, "message.inbox", json!({})),
            (&bob, "capability.check", check),
        ] {
            let run = |nth: u64| {
                let mut h = ready.copy().unwrap();
                h.faults.arm_at(points::READ, nth);
                let before = h.faults.hits(points::READ);
                let got = ask(&mut h, who, method, &p);
                (
                    got,
                    h.faults.hits(points::READ).checked_sub(before).unwrap(),
                )
            };
            let (whole, _) = run(u64::MAX);
            let whole = whole.unwrap_or_else(|e| panic!("{method}: {e}"));
            for nth in 1.. {
                let (got, reads) = run(nth);
                match got {
                    Ok(got) if got == whole => {}
                    Ok(got) => wrong.push(format!("{method} by {who}, read {nth}: {got}")),
                    Err(_) => failed = failed.checked_add(1).unwrap(),
                }
                if reads < nth {
                    break;
                }
            }
        }
        assert!(failed > 80, "{failed}");
        assert_eq!(wrong, Vec::<String>::new());
    }

    /// `a` is attached, `b` is not, and its number was set back.
    fn with_rows() -> H {
        let mut h = start();
        let p = json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "detach"});
        must(&mut h, "b", "driver.detach", &p);
        let b = PrincipalRef::Driver(DRV_B.parse().unwrap());
        let at = WallMs(NOW.checked_add(1).unwrap());
        let done = h
            .service
            .store_mut()
            .rotate_leaked(&b, [9; 32], at, &forms());
        done.unwrap().expect("stored");
        h
    }

    /// A switch to `native`, open or done.
    fn away(h: &mut H, commit: bool) {
        let p = json!({"swarm_id": SWARM, "operation_id": "away", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": DRAIN,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        h.approve("operator", "paseo.swarm.mode.begin", &p).unwrap();
        let begun = must(h, "operator", "paseo.swarm.mode.begin", &p);
        if commit {
            h.clock.advance(DRAIN.checked_add(1).unwrap());
            let p = json!({"operation_id": "away-2", "transition_id": begun["transition_id"]});
            must(h, "operator", "paseo.swarm.mode.commit", &p);
        }
    }

    /// The worker number that a host takes from `drivers` is the stored one or none. A sound
    /// record is not called damaged either, at whichever step SQLite stops.
    #[test]
    fn at_each_step_the_rows_of_the_drivers_are_whole_or_not_there() {
        for state in ["kernel", "draining", "native"] {
            let mut h = with_rows();
            if state != "kernel" {
                away(&mut h, state == "native");
            }
            let of = json!({"swarm_id": SWARM});
            let whole = must(&mut h, "operator", MODE, &of);
            let short: Vec<Value> = whole["drivers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| json!([r["driver_id"], r["attached"], r["worker_generation"]]))
                .collect();
            let expected = [
                json!([DRV_A, state != "native", 5]),
                json!([DRV_B, false, 0]),
            ];
            assert_eq!(short, expected, "{state}: {whole}");
            assert!(whole.get("handback_damaged").is_none(), "{whole}");

            let left = h.service.store_mut().stop_at_step().unwrap();
            let mut failed = 0_u32;
            for at in 1.. {
                left.store(at, Relaxed);
                let got = ask(&mut h, "operator", MODE, &of);
                let done = left.swap(0, Relaxed) > 0;
                match got {
                    Ok(got) => assert_eq!(got, whole, "{state}, step {at}"),
                    Err(code) => {
                        assert_ne!(code, "corrupt_store", "{state}, step {at}");
                        failed = failed.checked_add(1).unwrap();
                    }
                }
                if done {
                    break;
                }
            }
            assert!(failed > 20, "{state}: {failed}");
            assert_eq!(must(&mut h, "operator", MODE, &of), whole, "{state}");
        }
    }
}
