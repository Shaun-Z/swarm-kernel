//! `message.inbox` (SPEC §15.9) when a write fails and when another process changes the
//! store between the decision and the transaction. SQLite, without Paseo; what the method
//! answers otherwise is in the testkit's `inbox.rs`.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
    use swarm_kernel_core::traits::{DeliveryRecord, OutboxStore};
    use swarm_kernel_proto::envelope::{Method, Params};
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
            .map(|m| json!({"member_id": m, "role_id": "w", "pool": "codex"}))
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
        json!({"format": 2, "orchestrator_member_id": "carol",
            "roles": [{"role_id": "w",
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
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
        h.call(&c, method, p)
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

    fn try_inbox(h: &mut H, who: &Caller) -> Response {
        h.call(who, "message.inbox", &json!({}))
    }

    /// The sequence numbers `message.inbox` lists.
    #[track_caller]
    fn inbox(h: &mut H, who: &Caller) -> Vec<u64> {
        let r = ok(&try_inbox(h, who));
        let items = r["items"].as_array().unwrap();
        items
            .iter()
            .map(|i| i["message"]["message_id"]["origin_seq"].as_u64().unwrap())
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

    /// Two to mark and one that expires, because dave may not write any more.
    fn three() -> (H, Caller) {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "queued", &json!({}));
        add(&mut f, 3, "bob", "queued", &json!({}));
        f["messages"][2]["from_member_id"] = json!("dave");
        let mute = json!({"role_id": "mute", "grants": []});
        f["policy"]["roles"].as_array_mut().unwrap().push(mute);
        let dave = json!({"member_id": "dave", "role_id": "mute", "pool": "codex"});
        f["policy"]["members"].as_array_mut().unwrap().push(dave);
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
        let done = [
            vec!["message.exposed".to_owned()],
            vec!["message.exposed".to_owned()],
            vec!["delivery.authorization_lost".to_owned()],
        ];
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
                let r = try_inbox(&mut h, &who);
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
                assert_eq!(inbox(&mut h, &who), [1, 2]);
                assert_eq!(all_audits(&h), done);
            }
        }
        let (mut h, who) = three();
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(try_inbox(&mut h, &who).code(), Some("internal"));
        let mut h = h.restart().unwrap();
        let rows = (all(&h), all_audits(&h));
        assert_eq!(inbox(&mut h, &who), [1, 2]);
        assert_eq!((all(&h), all_audits(&h)), rows);
        assert_eq!(rows.1, done);
    }

    /// Messages 1 and 2 are in bob's history, because a driver leased them and gave them back.
    /// The kernel itself has not given them to him yet.
    fn given_back() -> (H, Caller) {
        let mut f = fixture();
        for n in [1, 2, 3] {
            add(
                &mut f,
                n,
                "bob",
                "queued",
                &json!({"in_history": n < 3, "lease_epoch": 1}),
            );
        }
        f["deliveries"][2]["lease_epoch"] = json!(0);
        let mut h = harness(&f);
        let who = bob(&mut h);
        (h, who)
    }

    /// `message.get` and `message.list` commit the mark of a first reading before they answer:
    /// when that fails, they give out nothing, and nothing is half written.
    #[test]
    fn a_read_that_cannot_write_its_mark_gives_out_nothing() {
        let list = json!({"swarm_id": SWARM});
        let one = json!({"message_id": seq(1)});
        for (method, p, marked) in [("message.get", &one, 1), ("message.list", &list, 2)] {
            for point in [
                points::APPLY,
                points::APPLY_AFTER_CAS,
                points::APPLY_AFTER_AUDIT,
                points::APPLY_COMMIT,
            ] {
                for nth in 0..marked {
                    let (mut h, who) = given_back();
                    let before = (all(&h), all_audits(&h));
                    let hits = h.faults.hits(point);
                    fail_nth(&h.faults, point, nth);
                    let r = h.call(&who, method, p);
                    if h.faults.hits(point) <= hits + nth {
                        assert!(nth > 0, "{point}");
                        continue;
                    }
                    assert_eq!(r.code(), Some("internal"), "{method} {point} {nth}");
                    assert!(
                        !String::from_utf8_lossy(&r.raw).contains("body"),
                        "{method}"
                    );
                    let mut h = h.restart().unwrap();
                    let after = (all(&h), all_audits(&h));
                    assert_eq!(after, before, "{method} {point} {nth}");
                    ok(&h.call(&who, method, p));
                    for n in 1..=3 {
                        assert_eq!(stored(&h, n).exposed, n <= marked, "{method} {n}");
                    }
                }
            }
            // The mark is there and the answer is lost: "may have read" stays true, and the
            // next reading writes nothing.
            let (mut h, who) = given_back();
            h.faults.arm(AFTER_COMMIT, 1);
            assert_eq!(h.call(&who, method, p).code(), Some("internal"), "{method}");
            let mut h = h.restart().unwrap();
            let rows = (all(&h), all_audits(&h));
            assert!(stored(&h, 1).exposed, "{method}");
            ok(&h.call(&who, method, p));
            assert_eq!((all(&h), all_audits(&h)), rows, "{method}");
        }
    }

    /// A state that changed right before the mark is read again, a few times at most.
    #[test]
    fn a_read_beside_another_change_reads_again() {
        let list = json!({"swarm_id": SWARM});
        let one = json!({"message_id": seq(1)});
        let settle = "UPDATE deliveries SET state = 'failed', terminal_at = 1 WHERE seq = 1";
        for (method, p) in [("message.get", &one), ("message.list", &list)] {
            let (mut h, who) = given_back();
            meddle(&h, 1, settle);
            let r = ok(&h.call(&who, method, p));
            let first = r.get("message").unwrap_or_else(|| &r["messages"][0]);
            assert_eq!(first["delivery"]["state"], "failed", "{method} {r}");
            assert!(stored(&h, 1).exposed, "{method}");
            assert_eq!(audits(&h, 1), ["message.exposed"], "{method}");
            // It changes before every try.
            let (mut h, who) = given_back();
            let flip = "UPDATE deliveries SET outcome_unknown = 1 - outcome_unknown WHERE seq = 1";
            meddle(&h, 100, flip);
            let r = h.call(&who, method, p);
            assert_eq!(r.code(), Some("conflict"), "{method}");
            assert!(!stored(&h, 1).exposed, "{method}");
        }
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

    /// A page never shows a state that its transaction did not meet.
    #[test]
    fn a_state_that_changed_is_listed_again() {
        let (mut h, who) = three();
        meddle(
            &h,
            1,
            "UPDATE deliveries SET state = 'failed', terminal_at = 1, lease_open = 0 WHERE seq = 2",
        );
        assert_eq!(inbox(&mut h, &who), [1]);
        assert_eq!(state(&h, 2).0, DeliveryState::Failed);
        assert!(!stored(&h, 2).exposed);
        assert_eq!(audits(&h, 1), ["message.exposed"]);

        assert_eq!(audits(&h, 2), [""; 0]);
    }

    /// Every try meets another message that somebody else settled.
    #[test]
    fn a_state_that_keeps_changing_ends_the_call() {
        let six = || {
            let mut f = fixture();
            for n in 1..=6 {
                add(&mut f, n, "bob", "queued", &json!({}));
            }
            let mut h = harness(&f);
            let who = bob(&mut h);
            (h, who)
        };
        let next = "UPDATE deliveries SET state = 'failed', terminal_at = 1
            WHERE seq = (SELECT min(seq) FROM deliveries WHERE state = 'queued')";
        let (mut h, who) = six();
        meddle(&h, 3, next);
        assert_eq!(inbox(&mut h, &who), [4, 5, 6]);
        let (mut h, who) = six();
        meddle(&h, 100, next);
        assert_eq!(try_inbox(&mut h, &who).code(), Some("conflict"));
        for n in [5, 6] {
            assert_eq!(state(&h, n).0, DeliveryState::Queued);
            assert!(!stored(&h, n).exposed && audits(&h, n).is_empty());
        }
    }

    /// A credential that ends after the check sees nothing.
    #[test]
    fn a_credential_that_ends_in_between_changes_nothing() {
        let (mut h, who) = three();
        let before = all(&h);
        meddle(
            &h,
            1,
            "UPDATE credentials SET state = 'revoked', state_at = 1, end_cause = 'revoked'",
        );
        let r = try_inbox(&mut h, &who);
        assert_eq!(r.code(), Some("unauthenticated"));
        assert_eq!(all(&h), before);
    }

    #[test]
    fn a_page_without_news_writes_nothing() {
        let (mut h, who) = three();
        assert_eq!(inbox(&mut h, &who), [1, 2]);
        let hits = h.faults.hits(points::APPLY);
        assert_eq!(inbox(&mut h, &who), [1, 2]);
        assert_eq!(h.faults.hits(points::APPLY), hits);
    }

    /// What a listing passes over is logged once, however often it starts again.
    #[test]
    fn a_listing_that_starts_again_logs_once() {
        let mut f = fixture();
        for n in 1..=3 {
            add(&mut f, n, "bob", "queued", &json!({}));
        }
        f["messages"][0]["body"] = json!("x".repeat(17_000));
        f["config"] = json!({"max_frame": 16_384});
        let mut h = harness(&f);
        let who = bob(&mut h);
        let next = "UPDATE deliveries SET state = 'failed', terminal_at = 1 WHERE seq = 2";
        meddle(&h, 1, next);
        let p = serde_json::from_value(json!({})).unwrap();
        let r = h
            .service
            .handle(&who, Method::MessageInbox, Params::MessageInbox(p));
        assert_eq!(r.result.unwrap()["items"].as_array().unwrap().len(), 1);
        assert_eq!(state(&h, 2).0, DeliveryState::Failed);
        assert_eq!(r.notes.len(), 1, "{:?}", r.notes);
    }
}
