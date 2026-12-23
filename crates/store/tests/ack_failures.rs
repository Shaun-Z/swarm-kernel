//! `message.ack` (SPEC §15.9) when a write fails and when another process changes the
//! store between the decision and the transaction. SQLite, without Paseo; what the method
//! answers otherwise is in the testkit's `ack.rs`.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
    use swarm_kernel_core::traits::{DeliveryRecord, OutboxStore};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::service::AFTER_COMMIT;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::Failpoints;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const MEMBERS: [&str; 3] = ["alice", "bob", "carol"];
    const NOW: u64 = 1_700_000_000_000;
    const HOUR: u64 = 3_600_000;

    fn seq(n: u64) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n})
    }

    fn dlv(n: u64) -> String {
        format!("dlv_0{n}23456789ABCDEFGHJKMNPQRS")
    }

    fn sess(member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// Message `n` from alice to `to`, and its delivery in `state` with `extra` fields;
    /// it was leased when its state needs that.
    fn add(f: &mut Value, n: u64, to: &str, state: &str, extra: &Value) {
        let leased = u64::from(state != "queued");
        let mut d = json!({"message_id": seq(n), "delivery_id": dlv(n), "state": state,
            "lease_epoch": leased, "lease_open": leased == 1 && state != "consumed",
            "expires_at_utc_ms": NOW + HOUR});
        if leased == 1 {
            d["lease_holder"] = json!("driver");
        }
        for (k, v) in extra.as_object().unwrap() {
            d[k] = v.clone();
        }
        let from = if to == "alice" { "carol" } else { "alice" };
        f["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"message_id": seq(n),
            "from_member_id": from, "to_member_id": to, "thread_id": "t",
            "summary": "s", "body": "b", "admitted_at_utc_ms": NOW}));
        f["deliveries"].as_array_mut().unwrap().push(d);
    }

    fn fixture() -> Value {
        let sessions: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                json!({"session_id": sess(m), "member_id": m, "driver_id": DRV,
                "epoch": 1})
            })
            .collect();
        let members: Vec<Value> = MEMBERS
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "w", "provider": "codex"}))
            .collect();
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(&members),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": sessions, "messages": [], "deliveries": [], "grants": []
        })
    }

    fn policy(members: &[Value]) -> Value {
        json!({"format": 1, "orchestrator_member_id": "carol",
            "roles": [{"role_id": "w",
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}})
    }

    fn harness(f: &Value) -> H {
        let mut h = authority_harness(f).unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        h
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
        let c = h
            .caller(who)
            .unwrap()
            .on(ConnectionId(u64::from(who == "driver")));
        h.call_at(&c, "0.4".parse().unwrap(), method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    /// A new credential of bob, with the ceiling that allows nothing it could do.
    fn bob(h: &mut H) -> Caller {
        let p = json!({"swarm_id": SWARM, "ceiling": [],
            "session": {"session_id": sess("bob"), "epoch": 1}});
        let issued = ok(&call(h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut bob = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        bob.credential_epoch = Some(1);
        bob
    }

    fn try_ack(h: &mut H, who: &Caller, ids: &[Value]) -> Response {
        let p = json!({"message_ids": ids});
        h.call_at(who, "0.4".parse().unwrap(), "message.ack", &p)
    }

    /// The results of `message.ack` for messages `ns`, which it names in their order.
    #[track_caller]
    fn ack(h: &mut H, who: &Caller, ns: &[u64]) -> Vec<String> {
        let ids: Vec<Value> = ns.iter().map(|n| seq(*n)).collect();
        let r = ok(&try_ack(h, who, &ids));
        let results = r["results"].as_array().unwrap();
        let named: Vec<Value> = results.iter().map(|r| r["message_id"].clone()).collect();
        assert_eq!(named, ids);
        results
            .iter()
            .map(|r| r["result"].as_str().unwrap().to_owned())
            .collect()
    }

    fn stored(h: &H, n: u64) -> DeliveryRecord {
        let id = dlv(n).parse().unwrap();
        h.service.store().delivery(&id).unwrap().unwrap()
    }

    fn state(h: &H, n: u64) -> (DeliveryState, bool) {
        let DeliveryStatus {
            state,
            outcome_unknown,
        } = stored(h, n).status;
        (state, outcome_unknown)
    }

    /// The audit events of delivery `n` of these kinds.
    fn audits(h: &H, n: u64) -> Vec<String> {
        let id = Some(dlv(n).parse().unwrap());
        let all = h.service.store().audit_view();
        all.into_iter()
            .filter(|a| a.2 == id)
            .map(|a| a.3.to_owned())
            .collect()
    }

    fn three() -> (H, Caller) {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "dispatching", &json!({}));
        let past = json!({"expires_at_utc_ms": NOW});
        add(&mut f, 3, "bob", "queued", &past);
        let mut h = harness(&f);
        let who = bob(&mut h);
        (h, who)
    }

    fn all(h: &H) -> Vec<DeliveryRecord> {
        [1, 2, 3].map(|n| stored(h, n)).to_vec()
    }

    fn all_audits(h: &H) -> Vec<Vec<String>> {
        [1, 2, 3].map(|n| audits(h, n)).to_vec()
    }

    /// One transaction: a crash at any point of it leaves every row as it was, also
    /// after a restart; a lost answer is repeated without a second change.
    #[test]
    fn a_failure_leaves_all_or_nothing() {
        for point in [
            points::APPLY,
            points::APPLY_AFTER_CAS,
            points::APPLY_AFTER_AUDIT,
            points::APPLY_COMMIT,
        ] {
            for nth in 0..3 {
                let (mut h, who) = three();
                let before = (all(&h), all_audits(&h));
                let faults = h.faults.clone();
                let hits = faults.hits(point);
                fail_nth(&faults, point, nth);
                let r = try_ack(&mut h, &who, &[seq(1), seq(2), seq(3)]);
                if h.faults.hits(point) <= hits + nth {
                    // This point is not passed that often.
                    assert!(nth > 0, "{point}");
                    continue;
                }
                assert_eq!(r.code(), Some("internal"), "{point} {nth}");
                assert!(r.events.is_empty(), "{point} {nth}");
                let mut h = h.restart().unwrap();
                let after = (all(&h), all_audits(&h));
                assert_eq!(after, before, "{point} {nth}");
                let answers = ack(&mut h, &who, &[1, 2, 3]);
                assert_eq!(answers, ["consumed", "consumed", "closed"]);
            }
        }
        let (mut h, who) = three();
        h.faults.arm(AFTER_COMMIT, 1);
        let r = try_ack(&mut h, &who, &[seq(1), seq(2), seq(3)]);
        assert_eq!(r.code(), Some("internal"));
        let mut h = h.restart().unwrap();
        let rows = (all(&h), all_audits(&h));
        let answers = ack(&mut h, &who, &[1, 2, 3]);
        assert_eq!(answers, ["already_consumed", "already_consumed", "closed"]);
        assert_eq!((all(&h), all_audits(&h)), rows);
    }

    /// The `n`th check of `point` from now on fails, and no other.
    fn fail_nth(faults: &Arc<Failpoints>, point: &'static str, n: u64) {
        let f = faults.clone();
        faults.hook(point, move || match n.checked_sub(1) {
            None => f.arm(point, 1),
            Some(left) => fail_nth(&f, point, left),
        });
    }

    /// Runs `sql` on another connection right before the next `times` transactions that
    /// change deliveries.
    fn meddle(h: &H, times: u64, sql: &'static str) {
        let db = h.service.store().dir().unwrap().join("ledger.sqlite3");
        arm(&h.faults, db, times, sql);
    }

    fn arm(faults: &Arc<Failpoints>, db: PathBuf, times: u64, sql: &'static str) {
        let Some(left) = times.checked_sub(1) else {
            return;
        };
        let again = faults.clone();
        faults.hook(points::APPLY, move || {
            Connection::open(&db).unwrap().execute_batch(sql).unwrap();
            arm(&again, db, left, sql);
        });
    }

    /// Everything is decided again on the new state, not only the ID that changed.
    #[test]
    fn a_state_that_changed_is_decided_again() {
        let (mut h, who) = three();
        meddle(
            &h,
            1,
            "UPDATE deliveries SET state = 'failed', terminal_at = 1, lease_open = 0 WHERE seq = 2",
        );
        let answers = ack(&mut h, &who, &[1, 2, 3]);
        assert_eq!(answers, ["consumed", "closed", "closed"]);
        assert_eq!(state(&h, 2).0, DeliveryState::Failed);
        assert_eq!(audits(&h, 1), ["message.consumed"]);
    }

    #[test]
    fn a_state_that_keeps_changing_ends_the_call() {
        let bump = "UPDATE deliveries SET lease_epoch = lease_epoch + 1 WHERE seq = 2";
        let (mut h, who) = three();
        meddle(&h, 3, bump);
        assert_eq!(ack(&mut h, &who, &[1, 2])[..], ["consumed", "consumed"]);
        let (mut h, who) = three();
        meddle(&h, 100, bump);
        let r = try_ack(&mut h, &who, &[seq(1), seq(2)]);
        assert_eq!(r.code(), Some("conflict"));
        assert_eq!(state(&h, 1).0, DeliveryState::Queued);
        assert_eq!(state(&h, 2).0, DeliveryState::Dispatching);
        assert_eq!(audits(&h, 1), [""; 0]);
    }

    /// A credential that ends after the check acknowledges nothing.
    #[test]
    fn a_credential_that_ends_in_between_changes_nothing() {
        let (mut h, who) = three();
        let before = all(&h);
        meddle(
            &h,
            1,
            "UPDATE credentials SET state = 'revoked', state_at = 1, end_cause = 'revoked'",
        );
        let r = try_ack(&mut h, &who, &[seq(1), seq(2), seq(3)]);
        assert_eq!(r.code(), Some("unauthenticated"));
        assert_eq!(all(&h), before);
    }
}
