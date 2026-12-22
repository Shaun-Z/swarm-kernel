//! H1-4, verifier (Lead #365, #373): `principal revoke` in another process ends the
//! session of an actor's ancestor after a request's check and before its write.
//! `driver.lease` then leaves out exactly the deliveries that relied on it, and
//! `capability.check` answers and records what holds at its write. The revocation runs
//! whole, on a second connection, at the last point before the write transaction, so
//! nothing here waits or sleeps. SQLite, without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use serde_json::{Value, json};
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_core::traits::{DeliveryRecord, NoFaults, PrincipalRef};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    /// Leases; owns the sessions of grandkid and of every recipient.
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    /// Owns lead's session, the far end of the chain lead → kid → grandkid.
    const DRV_FAR: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    /// Owns kid's session, the middle link.
    const DRV_MID: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    /// Owns the session of sibling, another child of lead.
    const DRV_SIB: &str = "drv_3123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const GRANDKID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const SIBLING: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const DAN: &str = "sess_5123456789ABCDEFGHJKMNPQRS";
    const ERIN: &str = "sess_6123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// bob and erin share the pool `one`, which has a single slot; dan has none.
    fn build() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let grants = json!([{"capability": "team.message", "scope": "*"},
            {"capability": "swarm.spawn"}, {"capability": "web.search"}]);
        let session = |id: &str, member: &str, driver: &str| json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1});
        let child = |id: &str, parent: &str, depth: u8| {
            json!({"member_id": id, "parent_member_id": parent, "provider": "codex",
                "depth": depth, "state": "active", "activated_epoch": 1, "grants": grants})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "boss", "grants": grants}],
                "members": [{"member_id": "lead", "role_id": "boss"},
                    {"member_id": "bob", "role_id": "boss", "pool": "one"},
                    {"member_id": "dan", "role_id": "boss"},
                    {"member_id": "erin", "role_id": "boss", "pool": "one"}],
                "concurrency": {"pools": {"one": 1}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 3, "allowed_pools": ["codex"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_far": driver(DRV_FAR),
                "driver_mid": driver(DRV_MID), "driver_sib": driver(DRV_SIB)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "lineage": [child("kid", "lead", 1), child("sibling", "lead", 1),
                child("grandkid", "kid", 2)],
            "sessions": [session(LEAD, "lead", DRV_FAR), session(KID, "kid", DRV_MID),
                session(GRANDKID, "grandkid", DRV_A), session(SIBLING, "sibling", DRV_SIB),
                session(BOB, "bob", DRV_A), session(DAN, "dan", DRV_A),
                session(ERIN, "erin", DRV_A)],
            "grants": []
        }))
        .unwrap();
        call(
            &mut h,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "a"}),
        );
        h
    }

    fn raw(h: &mut H, method: &str, p: &Value) -> Response {
        let c = h.caller("driver_a").unwrap().on(ConnectionId(1));
        h.call_at(&c, Version::V0_3, method, p)
    }

    fn call(h: &mut H, method: &str, p: &Value) -> Value {
        ok(&raw(h, method, p))
    }

    fn ok(r: &Response) -> Value {
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    fn send(h: &mut H, from: &str, to: &str) -> (Value, DeliveryId) {
        let r = call(
            h,
            "message.send",
            &json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1}, "to": to,
                "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": format!("{from}-{to}")}),
        );
        let id = r["delivery_id"].as_str().unwrap().parse().unwrap();
        (r["message_id"].clone(), id)
    }

    /// The whole of `principal revoke` for `who`, on a connection of its own.
    fn revocation(h: &H, who: &str) -> impl Fn() + Send + Sync + 'static {
        let dir = h.service.store().dir().unwrap().to_owned();
        let (clock, node) = (h.clock.clone(), h.node);
        let who = PrincipalRef::Driver(who.parse().unwrap());
        move || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            let random = Arc::new(SeededRandom::new(7));
            Service::new(
                store,
                clock.clone(),
                random,
                Arc::new(NoFaults),
                Config::new(node),
            )
            .unwrap()
            .revoke_principal(&who)
            .unwrap();
        }
    }

    /// Runs `revocation` once, at the first time the next request reaches `point`.
    /// The counter tells how often the point was reached.
    fn at_the_write(h: &H, point: &'static str, who: &str) -> Arc<AtomicU32> {
        let revoke = revocation(h, who);
        let reached = Arc::new(AtomicU32::new(0));
        let count = reached.clone();
        h.faults.hook(point, move || {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                revoke();
            }
        });
        reached
    }

    /// The recipients of the deliveries leased, and whether the kernel told the driver
    /// in the same step that there is more.
    fn lease_and_hint(h: &mut H) -> (Vec<String>, bool) {
        let r = raw(h, "driver.lease", &json!({"max": 8}));
        let mut to: Vec<String> = ok(&r)["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["recipient"]["member_id"].as_str().unwrap().to_owned())
            .collect();
        to.sort();
        (to, available(&r.events))
    }

    fn lease(h: &mut H) -> Vec<String> {
        lease_and_hint(h).0
    }

    fn available(events: &[Event]) -> bool {
        let who = DRV_A.parse().unwrap();
        events
            .iter()
            .any(|e| matches!(e, Event::DeliveryAvailable { driver, .. } if *driver == who))
    }

    fn record(h: &H, id: &DeliveryId) -> DeliveryRecord {
        h.record(id).unwrap()
    }

    fn audit_of(h: &H, kind: &str) -> Vec<String> {
        let all = h.service.store().audit_details().unwrap();
        all.into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, detail)| detail)
            .collect()
    }

    /// Whether `driver_a` is told of deliveries to lease now; empties what is pending.
    fn hinted(h: &mut H) -> bool {
        h.clock.advance(10_000);
        available(&h.tick().unwrap())
    }

    // -------------------------------------------------------------- driver.lease

    /// One affected and one unaffected delivery in a batch: the second is leased, the
    /// first is left exactly as it was, hidden from its recipient and without a pool
    /// slot; the driver is told to come again, and that lease settles it as lost, as
    /// if the revocation had come before the first.
    fn batch(ends: &str) {
        let mut h = build();
        let (message, affected) = send(&mut h, GRANDKID, "bob");
        let (_, other) = send(&mut h, BOB, "dan");
        let issued = call(
            &mut h,
            "session.credential.issue",
            &json!({"swarm_id": SWARM, "session": {"session_id": BOB, "epoch": 1}}),
        );
        while hinted(&mut h) {}
        let before = record(&h, &affected);

        let reached = at_the_write(&h, points::APPLY, ends);
        let (leased, told) = lease_and_hint(&mut h);
        assert_eq!(leased, ["dan"], "{ends}");
        assert!(reached.load(Ordering::SeqCst) > 0, "the write ran");
        assert_eq!(record(&h, &affected), before, "{ends}");
        assert_eq!(record(&h, &other).lease_epoch, 1);
        assert_eq!(audit_of(&h, "delivery.leased").len(), 1);
        assert!(audit_of(&h, "delivery.authorization_lost").is_empty());

        // Not exposed: bob, who was sent it, does not see it.
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut bob = Caller::session(id, SWARM.parse().unwrap());
        bob.credential_epoch = Some(1);
        let p = json!({"message_id": message});
        let r = h.call_at(&bob, Version::V0_3, "message.get", &p);
        assert_eq!(r.code(), Some("not_found"), "{r:?}");

        // The driver hears of it again without any new message.
        assert!(
            told || hinted(&mut h),
            "{ends}: no hint for the delivery left behind"
        );

        // The pool's only slot is free, and this lease settles the affected one.
        send(&mut h, DAN, "erin");
        assert_eq!(lease(&mut h), ["erin"], "{ends}");
        assert_eq!(audit_of(&h, "delivery.authorization_lost").len(), 1);

        let mut early = build();
        let (_, same) = send(&mut early, GRANDKID, "bob");
        revocation(&early, ends)();
        assert!(lease(&mut early).is_empty());
        let (late, early) = (record(&h, &affected), record(&early, &same));
        assert_eq!(late.status, early.status, "{ends}");
        assert_eq!(late.lease_epoch, early.lease_epoch, "{ends}");
    }

    #[test]
    fn a_lease_batch_leaves_out_only_what_relied_on_the_ended_parent() {
        batch(DRV_MID);
    }

    #[test]
    fn a_lease_batch_leaves_out_only_what_relied_on_the_ended_grandparent() {
        batch(DRV_FAR);
    }

    /// Nothing else in the batch: an empty result, not an error.
    #[test]
    fn a_lease_of_only_an_affected_delivery_succeeds_with_none() {
        let mut h = build();
        let (_, affected) = send(&mut h, GRANDKID, "bob");
        while hinted(&mut h) {}
        let before = record(&h, &affected);
        at_the_write(&h, points::APPLY, DRV_FAR);
        let (leased, told) = lease_and_hint(&mut h);
        assert!(leased.is_empty());
        assert_eq!(record(&h, &affected), before);
        assert!(told || hinted(&mut h));
        assert!(lease(&mut h).is_empty());
        assert_eq!(audit_of(&h, "delivery.authorization_lost").len(), 1);
    }

    /// The end of a session no sender relied on changes nothing, and nothing is left
    /// to hint at.
    #[test]
    fn an_unrelated_end_does_not_touch_a_lease() {
        let mut h = build();
        send(&mut h, GRANDKID, "bob");
        send(&mut h, BOB, "dan");
        while hinted(&mut h) {}
        let reached = at_the_write(&h, points::APPLY, DRV_SIB);
        let (leased, told) = lease_and_hint(&mut h);
        assert_eq!(leased, ["bob", "dan"]);
        assert_eq!(reached.load(Ordering::SeqCst), 1, "one selection is enough");
        assert!(!told && !hinted(&mut h));
    }

    // ---------------------------------------------------------- capability.check

    #[derive(Clone, Copy, Debug)]
    enum When {
        Before,
        AtTheWrite,
    }

    /// The answer to grandkid's question and the audit rows it left. `credential`:
    /// asked by grandkid itself, otherwise by its driver.
    fn check(credential: bool, ends: &str, when: When) -> (Value, Vec<String>) {
        let mut h = build();
        let c = if credential {
            let issued = call(
                &mut h,
                "session.credential.issue",
                &json!({"swarm_id": SWARM, "session": {"session_id": GRANDKID, "epoch": 1}}),
            );
            let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
            let mut c = Caller::session(id, SWARM.parse().unwrap());
            c.credential_epoch = Some(1);
            c
        } else {
            h.caller("driver_a").unwrap().on(ConnectionId(1))
        };
        let reached = match when {
            When::Before => {
                revocation(&h, ends)();
                None
            }
            When::AtTheWrite => Some(at_the_write(&h, points::AUTHORITY_AUDIT, ends)),
        };
        let mut p = json!({"capability": "web.search", "purpose": "p"});
        if !credential {
            p["swarm_id"] = json!(SWARM);
            p["actor"] = json!({"session_id": GRANDKID, "epoch": 1});
        }
        let answer = ok(&h.call_at(&c, Version::V0_3, "capability.check", &p));
        if let Some(reached) = reached {
            assert!(reached.load(Ordering::SeqCst) > 0, "the write ran");
        }
        let id = p["actor"]["session_id"]
            .as_str()
            .map_or_else(|| c.credential_id().map(|i| i.to_string()), |_| None);
        let rows = audit_of(&h, "capability.checked")
            .into_iter()
            .map(|r| id.as_ref().map_or(r.clone(), |i| r.replace(i, "cred")))
            .collect();
        (answer, rows)
    }

    /// A normal answer that says no, one audit row that says the same, both as when the
    /// revocation came first.
    #[test]
    fn a_check_answers_and_records_what_holds_at_its_write() {
        for credential in [false, true] {
            for ends in [DRV_MID, DRV_FAR] {
                let (early, early_rows) = check(credential, ends, When::Before);
                let (late, late_rows) = check(credential, ends, When::AtTheWrite);
                assert_eq!(late["allowed"], json!(false), "{credential} {ends} {late}");
                assert_eq!(late, early);
                assert_eq!(late_rows.len(), 1, "{late_rows:?}");
                let no = late_rows[0].ends_with("allowed false reason not_live");
                assert!(no, "{late_rows:?}");
                assert_eq!(late_rows, early_rows);
            }
            let (answer, rows) = check(credential, DRV_SIB, When::AtTheWrite);
            assert_eq!(answer["allowed"], json!(true), "{credential} {answer}");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert!(rows[0].ends_with("allowed true reason -"), "{rows:?}");
        }
    }
}
