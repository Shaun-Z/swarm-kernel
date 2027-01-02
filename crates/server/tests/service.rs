//! Service behaviour beyond the conformance vectors: failure atomicity at every store
//! failpoint (P1-6 AC6), loss of a response after commit, timers, restart and
//! connection rules. Uses the testkit harness over the in-memory store.

/// The same tests on each store backend.
macro_rules! service_tests {
    ($store:ty) => {
    use serde_json::{Value, json};
    use swarm_kernel_core::authority::Authority;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::AuthorityStore as _;
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_server::Event;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_server::service::AFTER_COMMIT;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NoTokens, SWARM};
    use swarm_kernel_testkit::store::points;

    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}, {"role_id": "worker"}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
                {"member_id": "alice", "role_id": "worker", "pool": "codex"},
                {"member_id": "bob", "role_id": "worker", "pool": "codex"},
                {"member_id": "carol", "role_id": "worker", "pool": "codex"}],
            "concurrency": {"pools": {"codex": 8}, "expiry_minutes": 30}})
    }

    fn msg(seq: u64, from: &str, to: &str) -> Value {
        json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "from_member_id": from, "to_member_id": to, "thread_id": "t", "summary": "s",
            "body": "b", "admitted_at_utc_ms": NOW})
    }

    fn dlv(id: &str, seq: u64, state: &str, epoch: u64, unknown: bool) -> Value {
        json!({"delivery_id": id, "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "state": state, "outcome_unknown": unknown, "lease_epoch": epoch,
            "lease_open": epoch > 0 && state != "queued",
            "lease_holder": if epoch > 0 { json!("driver") } else { Value::Null },
            "expires_at_utc_ms": NOW + 1_800_000})
    }

    const D1: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const D2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const D3: &str = "dlv_2123456789ABCDEFGHJKMNPQRS";

    /// alice, bob and carol bound through `driver`; D1 alice→bob and D2 carol→bob queued.
    fn fixture(idempotent: bool) -> Value {
        let caps = if idempotent {
            json!(["ack", "lifecycle", "idempotent_deliver"])
        } else {
            json!(["ack", "lifecycle"])
        };
        json!({
            "attached": true, "policy": policy(), "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "capabilities": caps}},
            "sessions": [
                {"member_id": "alice", "session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV},
                {"member_id": "bob", "session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV},
                {"member_id": "carol", "session_id": "sess_2123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV}],
            "messages": [msg(1, "alice", "bob"), msg(2, "carol", "bob"), msg(3, "alice", "carol")],
            "deliveries": [dlv(D1, 1, "queued", 0, false), dlv(D2, 2, "queued", 0, false),
                dlv(D3, 3, "handed_off", 1, false)],
            "clock": {"now_utc_ms": NOW, "monotonic_ms": 0}
        })
    }

    fn harness() -> Harness<S> {
        Harness::<S>::from_fixture(&fixture(false)).unwrap()
    }

    /// The driver leases an intent to bind `member`, whose session it is to replace if there is
    /// one, and gets the params of that bind.
    fn to_bind(h: &mut Harness<S>, member: &str) -> Value {
        let intent = "int_0123456789ABCDEFGHJKMNPQRS";
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut i = json!({"intent_id": intent, "kind": "create", "member_id": member,
            "origin": "apply", "replay_key": "rk", "launch_digest": digest,
            "prompt_digest": digest});
        if let Ok(session) = h.session_of(member) {
            i["kind"] = json!("reset");
            i["expected_session"] = session;
        }
        h.seed_intents(&json!({"intents": [i]})).unwrap();
        let d = h.caller("driver").unwrap();
        let work = h.call(&d, "driver.intents", &json!({"swarm_id": SWARM}));
        assert_eq!(work.result.unwrap()["intents"][0]["intent_id"], json!(intent));
        json!({"swarm_id": SWARM, "member_id": member, "intent_id": intent,
            "binding": {"kind": "paseo", "handle": "new"}, "operation_id": "bind"})
    }

    /// The host of this Swarm still has it, so a policy needs no approval.
    fn native() -> Harness<S> {
        let mut f = fixture(false);
        f["attached"] = json!(false);
        Harness::<S>::from_fixture(&f).unwrap()
    }

    fn send(
        h: &mut Harness<S>,
        from: &str,
        to: &str,
        key: &str,
    ) -> swarm_kernel_testkit::harness::Response {
        let params = json!({"swarm_id": SWARM, "from": h.session_of(from).unwrap(), "to": to,
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
        let d = h.caller("driver").unwrap();
        h.call(&d, "message.send", &params)
    }

    fn commit(h: &mut Harness<S>, revision: u64, op: &str) -> swarm_kernel_testkit::harness::Response {
        let params = json!({"swarm_id": SWARM, "expected_revision": revision,
            "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy(), "operation_id": op});
        let o = h.caller("operator").unwrap();
        h.call(&o, "policy.commit", &params)
    }

    fn id(s: &str) -> DeliveryId {
        s.parse().unwrap()
    }

    /// Arms `point`, runs `op`, and checks the call failed with `internal` and changed
    /// nothing; then disarms and checks the same call succeeds.
    fn atomic(
        point: &'static str,
        op: impl Fn(&mut Harness<S>) -> swarm_kernel_testkit::harness::Response,
    ) {
        atomic_on(harness(), point, op);
    }

    fn atomic_on(
        mut h: Harness<S>,
        point: &'static str,
        op: impl Fn(&mut Harness<S>) -> swarm_kernel_testkit::harness::Response,
    ) {
        let before = h.service.store().snapshot_text();
        h.faults.arm(point, 1);
        let r = op(&mut h);
        assert_eq!(r.code(), Some("internal"), "{point}");
        assert_eq!(
            h.service.store().snapshot_text(),
            before,
            "{point} left partial state"
        );
        let again = op(&mut h);
        assert!(
            again.ok().is_some(),
            "{point}: retry refused with {:?}",
            again.code()
        );
    }

    /// The connection refuses a method of the extension without the echo as well. This is the
    /// check of the service alone, for a caller that comes another way.
    #[test]
    fn the_service_refuses_the_extension_to_who_has_no_echo() {
        let mut h = harness();
        let caller = h.caller("operator").unwrap();
        let list = json!({"locator": "loc", "team_id": "t", "operation_id": "r"});
        let frame = json!({"id": 1, "method": "paseo.swarm.register", "params": list}).to_string();
        let mut with = Connection::authenticated(caller.clone().with_extension(true));
        let step = with.on_payload(frame.as_bytes(), &SeededRandom::new(1), &NoTokens);
        let Step::Execute { method, params, .. } = step else { panic!("{step:?}") };
        let mut ask = |echo| {
            let who = caller.clone().with_extension(echo);
            let reply = h.service.handle(&who, method, params.clone());
            reply.result.err().map(|e| e.code().as_str())
        };
        assert_eq!(ask(false), Some("forbidden"));
        assert_ne!(ask(true), Some("forbidden"));
    }

    #[test]
    fn every_store_failpoint_leaves_no_partial_state() {
        atomic(points::ADMIT, |h| send(h, "alice", "bob", "k1"));
        atomic(points::REGISTER_SWARM, |h| {
            let o = h.caller("operator").unwrap();
            h.call(
                &o,
                "paseo.swarm.register",
                &json!({"locator": "loc", "team_id": "t", "operation_id": "r1"}),
            )
        });
        atomic_on(native(), points::LIFECYCLE, |h| commit(h, 1, "op-1"));
        let mut to = harness();
        to_bind(&mut to, "lead");
        atomic_on(to, points::LIFECYCLE, |h| {
            let d = h.caller("driver").unwrap();
            h.call(
                &d,
                "session.bind",
                &json!({"swarm_id": SWARM, "member_id": "lead",
                "intent_id": "int_0123456789ABCDEFGHJKMNPQRS",
                "binding": {"kind": "paseo", "handle": "a"}, "operation_id": "b1"}),
            )
        });
        // One lease call moves two deliveries in one transaction.
        atomic(points::APPLY, |h| {
            let d = h.caller("driver").unwrap();
            h.call(&d, "driver.lease", &json!({"max": 16}))
        });
        // The audit of a conflicting report on a terminal delivery.
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let report = json!({"delivery_id": D3, "lease_epoch": 1, "outcome": {"kind": "refused", "retryable": false}});
        let before = h.service.store().snapshot_text();
        let audits = h.service.store().audit_len();
        h.faults.arm(points::AUDIT, 1);
        assert_eq!(
            h.call(&d, "driver.report", &report).code(),
            Some("internal")
        );
        assert_eq!(h.service.store().snapshot_text(), before);
        assert_eq!(
            h.call(&d, "driver.report", &report).code(),
            Some("conflict")
        );
        assert_eq!(h.service.store().audit_len(), audits + 1);
    }

    #[test]
    fn a_fault_after_commit_loses_only_the_response() {
        let mut h = native();
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(commit(&mut h, 1, "op-1").code(), Some("internal"));
        // The change is durable, and the retry returns the original result.
        let retry = commit(&mut h, 1, "op-1");
        assert_eq!(retry.ok().unwrap()["revision"], json!(2));
        assert_eq!(commit(&mut h, 1, "op-2").code(), Some("conflict"));
    }

    #[test]
    fn a_failed_send_uses_no_sequence_number() {
        let mut h = harness();
        h.faults.arm(points::ADMIT, 1);
        assert_eq!(send(&mut h, "alice", "bob", "k").code(), Some("internal"));
        let r = send(&mut h, "alice", "bob", "k");
        assert_eq!(r.ok().unwrap()["message_id"]["origin_seq"], json!(4));
    }

    #[test]
    fn deadlines_expire_queued_work_and_respect_outcome_unknown() {
        let mut fx = fixture(false);
        fx["deliveries"][1] = dlv(D2, 2, "queued", 1, true);
        let mut h = Harness::<S>::from_fixture(&fx).unwrap();
        h.clock.advance(1_800_000 - 1);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Queued);
        h.clock.advance(1);
        let events = h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Expired);
        assert_eq!(h.status(&id(D2)).unwrap().state, DeliveryState::Uncertain);
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::MessageState { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn a_wall_clock_rollback_does_not_extend_a_deadline() {
        let mut h = harness();
        h.clock
            .set_wall(swarm_kernel_core::traits::WallMs(NOW - 3_600_000));
        h.clock.advance_monotonic(1_800_000);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Expired);
    }

    /// Responses never exceed `max_frame` (SPEC §7.1, b8d2a19): lists and leases
    /// return fewer items (at least one), and a message that could not be leased
    /// alone is refused at admission.
    #[test]
    fn responses_fit_in_max_frame() {
        let mut h = Harness::<S>::from_fixture_with(&fixture(false), |c| c.max_frame = 6_000).unwrap();
        let d = h.caller("driver").unwrap();
        let body = |n: usize| "x".repeat(n);
        let send_body = |h: &mut Harness<S>, key: &str, b: String| {
            let params = json!({"swarm_id": SWARM, "from": h.session_of("alice").unwrap(),
                "to": "carol", "thread_id": "big", "summary": "s", "body": b,
                "idempotency_key": key});
            h.call(&d, "message.send", &params)
        };
        // Too large to ever be leased alone: refused, no sequence number used.
        assert_eq!(send_body(&mut h, "huge", body(5_000)).code(), Some("invalid_params"));
        for i in 0..3 {
            send_body(&mut h, &format!("k{i}"), body(1_500)).ok().unwrap();
        }
        // Three 1.5 KB messages do not fit in one 6 KB list page with the envelope.
        let o = h.caller("operator").unwrap();
        let page = h.call(&o, "message.list", &json!({"swarm_id": SWARM, "thread_id": "big"}));
        let page = page.ok().unwrap();
        let n = page["messages"].as_array().unwrap().len();
        assert!((1..3).contains(&n), "{n} messages");
        assert!(page.get("next_cursor").is_some());
        assert!(serde_json::to_vec(&page).unwrap().len() <= 6_000);
        // Leases too: fewer than eligible, never more than the frame.
        let leased = h.call(&d, "driver.lease", &json!({"max": 16}));
        let raw = leased.raw.len();
        let n = leased.ok().unwrap()["leases"].as_array().unwrap().len();
        assert!(n >= 1 && raw <= 6_000, "{n} leases in {raw} bytes");
    }

    /// A stored message that no longer fits after `max_frame` was lowered (SPEC §7,
    /// 865d532): get answers `internal`, list and lease skip it and return the others,
    /// it stays queued until its deadline, and the reply carries a note for the log.
    #[test]
    fn a_stored_message_that_no_longer_fits_is_skipped() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let params = json!({"swarm_id": SWARM, "from": h.session_of("alice").unwrap(),
            "to": "carol", "thread_id": "t", "summary": "s", "body": "x".repeat(20_000),
            "idempotency_key": "big"});
        let big = h.call(&d, "message.send", &params);
        let big_id = big.ok().unwrap()["message_id"].clone();
        let big_dlv: DeliveryId = big.ok().unwrap()["delivery_id"].as_str().unwrap().parse().unwrap();
        let mut h = h.restart_with(|c| c.max_frame = 16_384).unwrap();
        h.attach().unwrap();
        let d = h.caller("driver").unwrap();
        let o = h.caller("operator").unwrap();
        let get = h.call(&o, "message.get", &json!({"message_id": big_id}));
        assert_eq!(get.code(), Some("internal"));
        let list = h.call(&o, "message.list", &json!({"swarm_id": SWARM}));
        let seqs: Vec<Value> = list.ok().unwrap()["messages"].as_array().unwrap().iter()
            .map(|m| m["message_id"]["origin_seq"].clone()).collect();
        assert_eq!(seqs, vec![json!(1), json!(2), json!(3)]);
        let leased = h.call(&d, "driver.lease", &json!({"max": 16}));
        let ids: Vec<Value> = leased.ok().unwrap()["leases"].as_array().unwrap().iter()
            .map(|l| l["delivery_id"].clone()).collect();
        assert_eq!(ids, vec![json!(D1), json!(D2)]);
        assert_eq!(h.status(&big_dlv).unwrap().state, DeliveryState::Queued);
        // The connection is not closed by any of this; the item expires at its deadline.
        h.clock.advance(1_800_000);
        h.tick().unwrap();
        assert_eq!(h.status(&big_dlv).unwrap().state, DeliveryState::Expired);
        // The skip is noted for the log with identifiers and sizes only.
        let reply = h.service.handle(
            &o,
            swarm_kernel_proto::envelope::Method::MessageGet,
            swarm_kernel_proto::envelope::parse_params(
                swarm_kernel_proto::envelope::Method::MessageGet,
                json!({"message_id": big_id}).as_object().unwrap().clone(),
            )
            .unwrap(),
        );
        assert!(reply.notes.iter().any(|n| n.contains("above max_frame") && !n.contains("xxxx")));
    }

    /// F3 (SPEC f416c6e): oversized items are skipped without counting against
    /// `max`, and a skipped head still blocks the later messages of its own pair.
    #[test]
    fn oversized_heads_do_not_use_up_max_and_keep_their_pair_fifo() {
        // Fixture: D1 alice→bob and D2 carol→bob queued (small). Admit two large
        // messages first under the full frame: big1 alice→carol, big2 bob→carol.
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let big = |h: &mut Harness<S>, from: &str, key: &str| {
            let params = json!({"swarm_id": SWARM, "from": h.session_of(from).unwrap(),
                "to": "carol", "thread_id": "t", "summary": "s", "body": "x".repeat(20_000),
                "idempotency_key": key});
            h.call(&d, "message.send", &params).ok().unwrap()["delivery_id"].clone()
        };
        let big1 = big(&mut h, "alice", "b1");
        let big2 = big(&mut h, "bob", "b2");
        // A small message behind big1 in the same pair (alice→carol), admitted ten
        // minutes later so it outlives big1's deadline.
        h.clock.advance(600_000);
        let behind = send(&mut h, "alice", "carol", "behind").ok().unwrap()["delivery_id"].clone();
        let mut h = h.restart_with(|c| c.max_frame = 16_384).unwrap();
        h.attach().unwrap();
        let d = h.caller("driver").unwrap();
        let lease = |h: &mut Harness<S>, max: u64| -> Vec<Value> {
            h.call(&d, "driver.lease", &json!({"max": max})).ok().unwrap()["leases"]
                .as_array().unwrap().iter().map(|l| l["delivery_id"].clone()).collect()
        };
        // Oldest candidates are big1 and big2 (carol's lane) and D1/D2 (bob's lane);
        // max 1 skips the oversized ones and still leases one that fits.
        let first = lease(&mut h, 1);
        assert_eq!(first.len(), 1, "max 1 must not be used up by an oversized head");
        assert!(first[0] == json!(D1) || first[0] == json!(D2));
        // max 2 behind two oversized heads: the remaining small delivery.
        let second = lease(&mut h, 2);
        assert_eq!(second.len(), 1);
        assert!(!second.contains(&behind), "a skipped head must keep its pair's FIFO");
        // Nothing else is leasable: the pair alice→carol stays behind big1.
        assert!(lease(&mut h, 16).is_empty());
        for dl in [&big1, &big2, &behind] {
            let id: DeliveryId = dl.as_str().unwrap().parse().unwrap();
            assert_eq!(h.status(&id).unwrap().state, DeliveryState::Queued);
        }
        // message.list with limit 1: the oversized messages are skipped without
        // counting, and the page holds the next one that fits.
        let o = h.caller("operator").unwrap();
        let page = h.call(&o, "message.list", &json!({"swarm_id": SWARM, "limit": 1}));
        let page = page.ok().unwrap();
        assert_eq!(page["messages"].as_array().unwrap().len(), 1);
        let mut seen = vec![page["messages"][0]["message_id"]["origin_seq"].clone()];
        let mut cursor = page.get("next_cursor").cloned();
        while let Some(c) = cursor {
            let next = h.call(&o, "message.list",
                &json!({"swarm_id": SWARM, "limit": 1, "cursor": c}));
            let next = next.ok().unwrap();
            for m in next["messages"].as_array().unwrap() {
                seen.push(m["message_id"]["origin_seq"].clone());
            }
            cursor = next.get("next_cursor").cloned();
        }
        // seq 4 and 5 are big1 and big2; every other message is listed once.
        assert_eq!(seen, vec![json!(1), json!(2), json!(3), json!(6)]);
        // Once big1 expires at its deadline, the next message of its pair leases.
        h.clock.advance(1_200_000);
        h.tick().unwrap();
        let big1_id: DeliveryId = big1.as_str().unwrap().parse().unwrap();
        assert_eq!(h.status(&big1_id).unwrap().state, DeliveryState::Expired);
        let after = lease(&mut h, 16);
        assert_eq!(after, vec![behind.clone()]);
    }

    /// Principals (SPEC §12.2) on every backend: a driver inherits its operator's
    /// scopes, swarm.register fans out to the operator's drivers, tokens verify only
    /// while current, and rotation or revocation ends a live connection.
    #[test]
    fn principals_scopes_tokens_rotation_and_revocation() {
        use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore, WallMs};
        use swarm_kernel_proto::b64;
        use swarm_kernel_proto::preauth::TokenVerifier;
        use swarm_kernel_proto::handshake::PrincipalKind;
        use swarm_kernel_server::auth::{
            PrincipalVerifier, create_principal, revoke_principal, rotate_principal,
        };
        let mut h = harness();
        let fixture_operator = h.caller("operator").unwrap().principal;
        let fixture_driver = h.caller("driver").unwrap().principal;
        let rng = SeededRandom::new(77);
        let at = WallMs(NOW);
        let store = h.service.store_mut();
        let op = create_principal(store, &rng, None, PrincipalKind::Operator, at).unwrap();
        let PrincipalRef::Operator(op_id) = op.principal else { panic!() };
        let early = create_principal(store, &rng, Some(op_id), PrincipalKind::Driver, at).unwrap();
        // A driver needs a live operator.
        let ghost = "op_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        assert!(create_principal(store, &rng, Some(ghost), PrincipalKind::Driver, at).is_err());

        // The operator registers a swarm: it and its driver gain it.
        let mut operator = swarm_kernel_server::Caller::operator(op_id, [])
            .with_extension(true);
        operator.credential_epoch = Some(1);
        let reg = h.call(&operator, "paseo.swarm.register",
            &json!({"locator": "loc", "team_id": "t", "operation_id": "r"}));
        let swarm: swarm_kernel_core::ids::SwarmId =
            reg.ok().unwrap()["swarm_id"].as_str().unwrap().parse().unwrap();
        let scopes = |h: &Harness<S>, id: &PrincipalRef| {
            h.service.store().principal(id).unwrap().unwrap().scopes
        };
        assert!(scopes(&h, &op.principal).contains(&swarm));
        assert!(scopes(&h, &early.principal).contains(&swarm));
        // A driver created later starts with the operator's current scopes.
        let late = create_principal(h.service.store_mut(), &rng, Some(op_id), PrincipalKind::Driver, at).unwrap();
        assert!(scopes(&h, &late.principal).contains(&swarm));

        // Tokens verify only as issued; rotation replaces the token and the epoch.
        let token = |t: &str| -> [u8; 32] { b64::decode_32(t).unwrap() };
        let verify = |h: &Harness<S>, t: &[u8; 32]| {
            let v = PrincipalVerifier::new(h.service.store());
            v.verify(t).map(|r| (r.principal.id, v.epoch()))
        };
        assert_eq!(verify(&h, &token(&late.token)).unwrap().1, Some(1));
        assert!(verify(&h, &[7u8; 32]).is_none());
        let rotated = rotate_principal(h.service.store_mut(), &rng, &late.principal, at).unwrap();
        assert!(verify(&h, &token(&late.token)).is_none());
        assert_eq!(verify(&h, &token(&rotated.token)).unwrap().1, Some(2));

        // A live connection authenticated before the rotation is closed.
        let PrincipalRef::Driver(late_id) = late.principal else { panic!() };
        let mut driver = swarm_kernel_server::Caller::driver(late_id, [swarm], false);
        driver.credential_epoch = Some(1);
        let r = h.call(&driver, "driver.lease", &json!({}));
        assert_eq!(r.code(), Some("unauthenticated"));
        let mut conn = Connection::authenticated(driver.clone());
        let step = conn.on_payload(br#"{"id":1,"method":"driver.lease","params":{}}"#,
            &SeededRandom::new(1), &NoTokens);
        let Step::Execute { id, method, params } = step else { panic!("{step:?}") };
        let reply = h.service.handle(&driver, method, params);
        conn.complete(id, &reply).unwrap();
        assert!(conn.is_closed());
        driver.credential_epoch = Some(2);
        assert!(h.call(&driver, "driver.lease", &json!({})).ok().is_some());

        // Revoking the operator revokes its drivers: tokens dead, scopes emptied.
        revoke_principal(h.service.store_mut(), &op.principal, at).unwrap();
        for id in [&op.principal, &early.principal, &late.principal] {
            let p = h.service.store().principal(id).unwrap().unwrap();
            assert!(p.revoked && p.scopes.is_empty() && p.token_hash.is_none());
        }
        assert!(verify(&h, &token(&rotated.token)).is_none());
        assert_eq!(h.call(&driver, "driver.lease", &json!({})).code(), Some("unauthenticated"));
        assert!(rotate_principal(h.service.store_mut(), &rng, &late.principal, at).is_err());
        // Audit events name principals, never tokens.
        let view = h.service.store().audit_view();
        assert!(view.iter().any(|(.., k)| k == "principal.revoked"));
        // Revocation is idempotent: a second one succeeds and writes nothing.
        let audits = h.service.store().audit_len();
        revoke_principal(h.service.store_mut(), &late.principal, at).unwrap();
        assert_eq!(h.service.store().audit_len(), audits);
        // Unknown principals are an error; the list is in creation order.
        let unknown = PrincipalRef::Driver("drv_7123456789ABCDEFGHJKMNPQRS".parse().unwrap());
        assert!(revoke_principal(h.service.store_mut(), &unknown, at).is_err());
        let ids: Vec<_> = h
            .service
            .store()
            .principals()
            .unwrap()
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(ids, vec![fixture_operator, fixture_driver, op.principal, early.principal, late.principal]);
    }

    /// Revoking an operator returns the Swarms it leaves without a live operator
    /// (SPEC §12.2): the count is complete, the names are capped and in ID order.
    #[test]
    fn revoking_an_operator_lists_the_swarms_it_orphans() {
        use swarm_kernel_core::ids::{ProjectId, SwarmId};
        use swarm_kernel_core::traits::{
            ORPHANED_SWARMS_LISTED, PrincipalRef, PrincipalStore, Revocation, SwarmRecord, WallMs,
        };
        use swarm_kernel_proto::handshake::PrincipalKind;
        use swarm_kernel_server::auth::{create_principal, revoke_principal};
        let mut h = harness();
        let rng = SeededRandom::new(78);
        let at = WallMs(NOW);
        let store = h.service.store_mut();
        let none = Revocation::default();
        // Swarm `n` of the test, apart from the fixture's own.
        let swarm = |n: usize| SwarmId::from_u128(1_000_000 + n as u128);
        let seed = |store: &mut S, n: usize| {
            let record = SwarmRecord {
                swarm_id: swarm(n),
                project_id: ProjectId::from_u128(1_000_000 + n as u128),
                locator: format!("orphan-{n}"),
                team_id: "t".parse().unwrap(),
            };
            FixtureStore::seed_swarm(store, record).unwrap();
        };
        let scope = |store: &mut S, who: PrincipalRef, n: usize| {
            FixtureStore::seed_scope(store, who, swarm(n)).unwrap();
        };
        let operator = |store: &mut S| {
            create_principal(store, &rng, None, PrincipalKind::Operator, at).unwrap().principal
        };

        // No Swarm: none. A second revocation: none either.
        let empty = operator(store);
        assert_eq!(revoke_principal(store, &empty, at).unwrap(), none);
        assert_eq!(revoke_principal(store, &empty, at).unwrap(), none);

        // One more Swarm than the cap, seeded in descending order.
        let total = ORPHANED_SWARMS_LISTED + 1;
        let full = operator(store);
        for n in (0..total).rev() {
            seed(store, n);
            scope(store, full, n);
        }
        let PrincipalRef::Operator(full_id) = full else { panic!() };
        for kind in [PrincipalKind::Driver, PrincipalKind::Observer] {
            // Its drivers and observers share the scopes but orphan nothing.
            let child = create_principal(store, &rng, Some(full_id), kind, at).unwrap().principal;
            assert_eq!(store.principal(&child).unwrap().unwrap().scopes.len(), total);
            assert_eq!(revoke_principal(store, &child, at).unwrap(), none);
        }
        let done = revoke_principal(store, &full, at).unwrap();
        assert_eq!(done.orphaned_count, total as u64);
        let first: Vec<_> = (0..ORPHANED_SWARMS_LISTED).map(swarm).collect();
        assert_eq!(done.orphaned, first);
        assert_eq!(revoke_principal(store, &full, at).unwrap(), none);

        // A Swarm another live operator also has is not orphaned until that one goes.
        let (a, b) = (operator(store), operator(store));
        seed(store, total);
        scope(store, a, total);
        scope(store, b, total);
        assert_eq!(revoke_principal(store, &a, at).unwrap(), none);
        let last = Revocation { orphaned_count: 1, orphaned: vec![swarm(total)], ..Revocation::default() };
        assert_eq!(revoke_principal(store, &b, at).unwrap(), last);
    }

    /// Revoking an operator raises its credential epoch and those of its live drivers
    /// and observers by one (SPEC §12.3), and nobody else's; a second revocation raises
    /// none.
    #[test]
    fn revoking_an_operator_raises_the_epoch_of_every_live_principal_under_it() {
        use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore as _, WallMs};
        use swarm_kernel_proto::handshake::PrincipalKind;
        use swarm_kernel_server::auth::{
            create_principal, revoke_principal, rotate_principal,
        };
        let mut h = harness();
        let rng = SeededRandom::new(80);
        let at = WallMs(NOW);
        let store = h.service.store_mut();
        let create = |store: &mut S, parent: Option<PrincipalRef>, kind| {
            let parent = parent.map(|p| {
                let PrincipalRef::Operator(id) = p else { panic!() };
                id
            });
            create_principal(store, &rng, parent, kind, at).unwrap().principal
        };
        let op = create(store, None, PrincipalKind::Operator);
        let driver = create(store, Some(op), PrincipalKind::Driver);
        let observer = create(store, Some(op), PrincipalKind::Observer);
        let gone = create(store, Some(op), PrincipalKind::Driver);
        let other = create(store, None, PrincipalKind::Operator);
        let others_driver = create(store, Some(other), PrincipalKind::Driver);
        // A rotated observer and an already revoked driver both start at 2.
        rotate_principal(store, &rng, &observer, at).unwrap();
        revoke_principal(store, &gone, at).unwrap();
        let all = [op, driver, observer, gone, other, others_driver];
        let view = |store: &S| -> Vec<(u64, bool)> {
            let list = store.principals().unwrap();
            all.iter()
                .map(|id| {
                    let p = list.iter().find(|p| p.id == *id).unwrap();
                    (p.epoch, p.revoked)
                })
                .collect()
        };
        let before = [(1, false), (1, false), (2, false), (2, true), (1, false), (1, false)];
        assert_eq!(view(store), before);
        let after = [(2, true), (2, true), (3, true), (2, true), (1, false), (1, false)];
        for _ in 0..2 {
            revoke_principal(store, &op, at).unwrap();
            assert_eq!(view(store), after);
        }
    }

    /// `paseo.swarm.register` refuses, inside its own transaction, an operator revoked after
    /// the request's credential was checked (SPEC §12.2). A caller without a credential
    /// epoch skips that check, which puts the test in the same position. A rotation in
    /// between does not matter: the operator and its Swarms survive it. An operator the
    /// store does not know is refused too.
    #[test]
    fn swarm_register_refuses_an_operator_revoked_meanwhile() {
        use swarm_kernel_core::ids::OperationId;
        use swarm_kernel_core::traits::{
            ControlStore, OperationKey, PrincipalRef, WallMs,
        };
        use swarm_kernel_proto::handshake::PrincipalKind;
        use swarm_kernel_server::auth::{create_principal, revoke_principal, rotate_principal};
        let mut h = harness();
        let rng = SeededRandom::new(79);
        let at = WallMs(NOW);
        let op = create_principal(h.service.store_mut(), &rng, None, PrincipalKind::Operator, at)
            .unwrap()
            .principal;
        let PrincipalRef::Operator(op_id) = op else { panic!() };
        let mut operator = swarm_kernel_server::Caller::operator(op_id, [])
            .with_extension(true);
        assert_eq!(operator.credential_epoch, None);
        let reg = |team: &str, id: &str| json!({"locator": "loc", "team_id": team, "operation_id": id});

        rotate_principal(h.service.store_mut(), &rng, &op, at).unwrap();
        let first = h.call(&operator, "paseo.swarm.register", &reg("a", "r1"));
        assert_eq!(first.ok().unwrap()["created"], json!(true));

        let done = revoke_principal(h.service.store_mut(), &op, at).unwrap();
        assert_eq!(done.orphaned_count, 1);

        // An operator without a stored row is refused as well: its identity is uncertain.
        let ghost_id = "op_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let ghost = swarm_kernel_server::Caller::operator(ghost_id, [])
            .with_extension(true);
        let swarms = h.service.store().swarms().unwrap().len();
        let unknown = h.call(&ghost, "paseo.swarm.register", &reg("c", "r3"));
        assert_eq!(unknown.code(), Some("unauthenticated"));
        assert_eq!(h.service.store().swarms().unwrap().len(), swarms);

        let state = |h: &Harness<S>| {
            let s = h.service.store();
            (s.swarms().unwrap().len(), s.granted_swarms(op).unwrap(), s.audit_len())
        };
        let before = state(&h);
        assert!(before.1.is_empty());
        let late = reg("b", "r2");
        assert_eq!(h.call(&operator, "paseo.swarm.register", &late).code(), Some("unauthenticated"));
        assert_eq!(state(&h), before, "nothing was written");
        let key = OperationKey {
            principal: op,
            method: "paseo.swarm.register",
            operation_id: OperationId::parse("r2").unwrap(),
        };
        assert!(h.service.store().operation(&key).unwrap().is_none());

        // The connection then closes, as for any request of a revoked principal.
        let mut conn = Connection::authenticated(operator.clone());
        let frame = json!({"id": 1, "method": "paseo.swarm.register", "params": late}).to_string();
        let step = conn.on_payload(frame.as_bytes(), &SeededRandom::new(1), &NoTokens);
        let Step::Execute { id, method, params } = step else { panic!("{step:?}") };
        let reply = h.service.handle(&operator, method, params);
        conn.complete(id, &reply).unwrap();
        assert!(conn.is_closed());

        // A real connection carries its epoch: the stored result of an operation that
        // committed before the revocation is not returned either.
        operator.credential_epoch = Some(2);
        let again = h.call(&operator, "paseo.swarm.register", &reg("a", "r1"));
        assert_eq!(again.code(), Some("unauthenticated"));
    }

    /// Retention (SPEC §8, 20fa43a) on every backend: only messages terminal for the
    /// period AND admitted before the idempotency window are pruned, in bounded passes;
    /// audit events and sequence numbers survive.
    #[test]
    fn retention_is_window_gated_bounded_and_keeps_audit() {
        let day = 86_400_000;
        let mut h = Harness::<S>::from_fixture_with(&fixture(false), |c| {
            c.retention_ms = Some(day);
            c.retention_batch = 1;
        })
        .unwrap();
        let o = h.caller("operator").unwrap();
        let get = |h: &mut Harness<S>, seq: u64| {
            let m = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq});
            h.call(&o, "message.get", &json!({"message_id": m})).code()
        };
        let pruned_events = |h: &Harness<S>| {
            h.service
                .store()
                .audit_view()
                .into_iter()
                .filter(|(.., k)| k == "retention.pruned")
                .count()
        };
        let audits = h.service.store().audit_len();
        // Message 4 is admitted on day 0; every queued delivery is leased and handed
        // off, so messages 1-4 are terminal from day 0 (D3 already is).
        let first = send(&mut h, "alice", "carol", "k");
        let dl = first.ok().unwrap()["delivery_id"].clone();
        let d = h.caller("driver").unwrap();
        let leased = h.call(&d, "driver.lease", &json!({"max": 16}));
        for l in leased.ok().unwrap()["leases"].as_array().unwrap() {
            h.call(&d, "driver.report", &json!({"delivery_id": l["delivery_id"],
                "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}}))
                .ok()
                .unwrap();
        }
        // Day 3: retention (1 day) is shorter than the 7-day window. All four have
        // been terminal longer than the period but are inside the window, so nothing
        // is pruned and a duplicate retry still resolves.
        h.clock.advance(3 * day);
        h.tick().unwrap();
        for seq in 1..=4 {
            assert_eq!(get(&mut h, seq), None, "seq {seq} at day 3");
        }
        assert_eq!(send(&mut h, "alice", "carol", "k").ok().unwrap()["duplicate"], json!(true));
        // A pass that removed nothing wrote no audit event (b7513bd).
        assert_eq!(pruned_events(&h), 0);
        // Day 8: past the window. One message per pass (batch 1), oldest terminal
        // first; a full batch makes the next tick run another pass at once.
        h.clock.advance(5 * day);
        h.tick().unwrap();
        // All four became terminal at day 0; ties go by local admission order.
        assert_eq!(get(&mut h, 1), Some("not_found"));
        assert_eq!(get(&mut h, 2), None);
        assert_eq!(pruned_events(&h), 1);
        for _ in 0..3 {
            h.tick().unwrap();
        }
        for seq in 1..=4 {
            assert_eq!(get(&mut h, seq), Some("not_found"), "seq {seq} at day 8");
        }
        assert_eq!(pruned_events(&h), 4);
        // Audit events, including those about pruned messages, remain; each carries
        // the transaction's time and its swarm.
        let view = h.service.store().audit_view();
        assert!(view.len() > audits);
        let dl = dl.as_str().unwrap();
        assert!(view.iter().any(|(at, swarm, d, k)| d.as_deref() == Some(dl)
            && k == "message.admitted"
            && swarm.as_deref() == Some(SWARM)
            && *at == NOW));
        // The idempotency row went with its message; the key admits anew, and the
        // sequence number is not reused.
        let next = send(&mut h, "alice", "carol", "k");
        assert_eq!(next.ok().unwrap()["duplicate"], json!(false));
        assert_eq!(next.ok().unwrap()["message_id"]["origin_seq"], json!(5));
    }

    #[test]
    fn idempotency_keys_are_forgotten_after_the_window() {
        let mut h = harness();
        let first = send(&mut h, "alice", "carol", "k");
        let seq = first.ok().unwrap()["message_id"]["origin_seq"].clone();
        assert_eq!(
            send(&mut h, "alice", "carol", "k").ok().unwrap()["duplicate"],
            json!(true)
        );
        h.clock.advance(7 * 86_400_000 + 1);
        let later = send(&mut h, "alice", "carol", "k");
        assert_eq!(later.ok().unwrap()["duplicate"], json!(false));
        assert_ne!(later.ok().unwrap()["message_id"]["origin_seq"], seq);
    }

    #[test]
    fn lease_fairness_survives_a_restart() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        // Both heads were never leased: the lower head (alice's D1) goes first.
        let first = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(first.ok().unwrap()["leases"][0]["delivery_id"], json!(D1));
        h.call(
            &d,
            "driver.report",
            &json!({"delivery_id": D1, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}),
        );
        // A newer alice → bob message is queued behind; carol was served least recently.
        send(&mut h, "alice", "bob", "again").ok().unwrap();
        let mut h = h.restart().unwrap();
        h.attach().unwrap();
        let d = h.caller("driver").unwrap();
        let next = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(next.ok().unwrap()["leases"][0]["delivery_id"], json!(D2));
    }

    /// Two leases from before a restart: D1 of `driver`, which declared no
    /// `idempotent_deliver`, and D3 of `sure`, which did.
    fn leased_by_two() -> Harness<S> {
        let mut f = fixture(false);
        f["principals"]["sure"] = json!({"kind": "driver", "id": SURE, "scopes": [SWARM],
            "capabilities": ["ack", "lifecycle", "idempotent_deliver"]});
        f["sessions"][2]["driver_id"] = json!(SURE);
        f["deliveries"][0] = dlv(D1, 1, "dispatching", 1, false);
        f["deliveries"][2] = dlv(D3, 3, "dispatching", 1, false);
        f["deliveries"][2]["lease_holder"] = json!("sure");
        let mut h = Harness::<S>::from_fixture(&f).unwrap();
        h.tick().unwrap();
        for d in [D1, D3] {
            assert_eq!(h.status(&id(d)).unwrap().state, DeliveryState::Dispatching);
        }
        h.restart().unwrap()
    }

    const SURE: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

    fn is(h: &Harness<S>, d: &str, state: DeliveryState, unknown: bool) {
        let s = h.status(&id(d)).unwrap();
        assert_eq!((s.state, s.outcome_unknown), (state, unknown), "{d}");
    }

    /// SPEC §14.2: a restart ends every attachment, so every lease from before it
    /// lapses by its recorded capability, at the latest with the first timer pass.
    #[test]
    fn the_first_timer_pass_after_a_restart_lapses_every_lease() {
        let mut h = leased_by_two();
        h.tick().unwrap();
        is(&h, D1, DeliveryState::Uncertain, true);
        is(&h, D3, DeliveryState::Queued, true);
    }

    /// A driver may be back before the first timer pass. Its attach does the same, and
    /// what it leases again is the same delivery.
    #[test]
    fn an_attach_before_the_first_timer_pass_lapses_every_lease() {
        let mut h = leased_by_two();
        h.attach().unwrap();
        is(&h, D1, DeliveryState::Uncertain, true);
        is(&h, D3, DeliveryState::Queued, true);
        let d = h.caller("sure").unwrap();
        let again = h.call(&d, "driver.lease", &json!({"max": 16})).result.unwrap();
        assert_eq!(again["leases"][0]["delivery_id"], json!(D3), "{again:?}");
        assert_eq!(again["leases"][0]["lease_epoch"], json!(2));
        is(&h, D3, DeliveryState::Dispatching, true);
        assert_eq!(again["leases"].as_array().unwrap().len(), 1);
    }

    /// After a restart only `driver.reconcile` brings late evidence.
    #[test]
    fn late_evidence_after_a_restart_comes_by_reconcile_only() {
        for (evidence, state, unknown) in [
            ("handed_off", DeliveryState::HandedOff, true),
            ("not_attempted", DeliveryState::Uncertain, true),
            ("unknown", DeliveryState::Uncertain, true),
        ] {
            let mut h = leased_by_two();
            h.attach().unwrap();
            let d = h.caller("driver").unwrap();
            let report = json!({"delivery_id": D1, "lease_epoch": 1,
                "outcome": {"kind": "handed_off"}});
            let r = h.call(&d, "driver.report", &report);
            assert_eq!(r.code(), Some("conflict"));
            let body: Value = serde_json::from_slice(&r.raw).unwrap();
            assert_eq!(body["error"]["data"]["reason"], json!("epoch_advanced"));
            is(&h, D1, DeliveryState::Uncertain, true);
            let entry = json!({"delivery_id": D1, "lease_epoch": 1, "evidence": evidence});
            let r = h.call(&d, "driver.reconcile", &json!({"sessions": [], "deliveries": [entry]}));
            assert!(r.ok().is_some(), "{evidence}: {:?}", r.code());
            is(&h, D1, state, unknown);
        }
    }

    /// The revocation asks for no authority: nothing else would end such a lease.
    #[test]
    fn a_lease_of_a_swarm_that_is_not_of_the_kernel_lapses_too() {
        let mut f = fixture(true);
        f["deliveries"][0] = dlv(D1, 1, "dispatching", 1, false);
        let mut h = Harness::<S>::from_fixture(&f).unwrap();
        let mut native = h.service.store().authority(&h.swarm).unwrap().unwrap();
        native.authority = Authority::Native;
        FixtureStore::seed_authority(h.service.store_mut(), native).unwrap();
        let mut h = h.restart().unwrap();
        h.tick().unwrap();
        is(&h, D1, DeliveryState::Queued, true);
    }

    #[test]
    fn delivery_available_is_paced_per_driver() {
        let mut h = harness();
        let available = |events: &[Event]| {
            events
                .iter()
                .filter(|e| matches!(e, Event::DeliveryAvailable { .. }))
                .count()
        };
        assert_eq!(available(&send(&mut h, "alice", "carol", "a").events), 1);
        assert_eq!(available(&send(&mut h, "bob", "carol", "b").events), 0);
        h.clock.advance_monotonic(100);
        assert_eq!(available(&h.tick().unwrap()), 1);
        assert_eq!(available(&h.tick().unwrap()), 0);
    }

    #[test]
    fn connection_keeps_forbidden_open_and_closes_on_unknown_methods() {
        let h = harness();
        let mut conn = Connection::authenticated(h.caller("driver").unwrap());
        let r = SeededRandom::new(1);
        let forbidden = br#"{"id":1,"method":"policy.get","params":{"swarm_id":"swarm_0123456789ABCDEFGHJKMNPQRS"}}"#;
        match conn.on_payload(forbidden, &r, &NoTokens) {
            Step::Respond {
                reply: Some(reply),
                close: false,
            } => {
                assert!(String::from_utf8(reply).unwrap().contains("forbidden"));
            }
            other => panic!("{other:?}"),
        }
        let invalid = br#"{"id":2,"method":"driver.lease","params":{"max":0}}"#;
        assert!(matches!(
            conn.on_payload(invalid, &r, &NoTokens),
            Step::Respond { close: false, .. }
        ));
        let unknown = br#"{"id":3,"method":"message.delete","params":{}}"#;
        assert!(matches!(
            conn.on_payload(unknown, &r, &NoTokens),
            Step::Respond {
                reply: Some(_),
                close: true
            }
        ));
        assert!(conn.is_closed());
    }

    #[test]
    fn corrupt_store_is_reported_and_nothing_is_skipped() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let params = json!({"swarm_id": SWARM, "from": h.session_of("alice").unwrap(), "to": "bob",
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k"});
        h.set_corrupt(true);
        assert_eq!(
            h.call(&d, "driver.lease", &json!({})).code(),
            Some("corrupt_store")
        );
        assert_eq!(
            h.call(&d, "message.send", &params).code(),
            Some("corrupt_store")
        );
        h.set_corrupt(false);
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Queued);
    }

    #[test]
    fn a_delivery_still_leases_after_its_sender_rebinds() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        // alice rebinds (epoch 2) after D1 was admitted.
        let bind = to_bind(&mut h, "alice");
        assert_eq!(
            h.call(&d, "session.bind", &bind).result.unwrap()["session"]["epoch"],
            json!(2)
        );
        let lease = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(lease.ok().unwrap()["leases"][0]["delivery_id"], json!(D1));
    }

    #[test]
    fn a_handoff_holds_the_slot_until_the_next_occupancy_report() {
        let mut fx = fixture(false);
        fx["policy"]["concurrency"]["pools"]["codex"] = json!(1);
        // D1 alice→bob and D2 alice→carol: different recipients, one codex slot.
        fx["messages"][1] = msg(2, "alice", "carol");
        let mut h = Harness::<S>::from_fixture(&fx).unwrap();
        let d = h.caller("driver").unwrap();
        let first = h.call(&d, "driver.lease", &json!({"max": 16}));
        assert_eq!(first.ok().unwrap()["leases"].as_array().unwrap().len(), 1);
        h.call(
            &d,
            "driver.report",
            &json!({"delivery_id": D1, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}),
        )
        .ok()
        .unwrap();
        // Bob counts as running until the driver reports otherwise.
        let held = h.call(&d, "driver.lease", &json!({"max": 16}));
        assert_eq!(held.ok().unwrap()["leases"], json!([]));
        let idle =
            json!({"sessions": [{"session": h.session_of("bob").unwrap(), "state": "idle"}]});
        h.call(&d, "driver.occupancy", &idle).ok().unwrap();
        let next = h.call(&d, "driver.lease", &json!({"max": 16}));
        assert_eq!(next.ok().unwrap()["leases"][0]["delivery_id"], json!(D2));
    }

    /// D1 alice→bob and D2 carol→bob queued, one codex slot.
    fn capped_at_one() -> Harness<S> {
        let mut fx = fixture(false);
        fx["policy"]["concurrency"]["pools"]["codex"] = json!(1);
        Harness::<S>::from_fixture(&fx).unwrap()
    }

    fn leased(h: &mut Harness<S>) -> Vec<Value> {
        let d = h.caller("driver").unwrap();
        let r = h.call(&d, "driver.lease", &json!({"max": 16}));
        r.ok().unwrap()["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["delivery_id"].clone())
            .collect()
    }

    fn report_occupancy(h: &mut Harness<S>, member: &str, state: &str) {
        let d = h.caller("driver").unwrap();
        let o = json!({"sessions": [{"session": h.session_of(member).unwrap(), "state": state}]});
        h.call(&d, "driver.occupancy", &o).ok().unwrap();
    }

    #[test]
    fn only_a_recipient_reported_in_a_run_bypasses_the_cap() {
        // SPEC §7.1, f5aedfd: running and awaiting_permission join the run.
        for state in ["running", "awaiting_permission"] {
            let mut h = capped_at_one();
            report_occupancy(&mut h, "bob", state);
            assert_eq!(leased(&mut h), vec![json!(D1), json!(D2)], "{state}");
        }
        // initializing counts itself toward the cap and does not bypass it.
        let mut h = capped_at_one();
        report_occupancy(&mut h, "bob", "initializing");
        assert_eq!(leased(&mut h), Vec::<Value>::new());
        report_occupancy(&mut h, "bob", "idle");
        assert_eq!(leased(&mut h), vec![json!(D1)]);
    }

    #[test]
    fn a_handoff_hold_counts_toward_the_cap_without_bypassing_it() {
        let mut h = capped_at_one();
        // bob is idle: D1 takes the slot; D2, to the same recipient, waits for it.
        assert_eq!(leased(&mut h), vec![json!(D1)]);
        let d = h.caller("driver").unwrap();
        h.call(
            &d,
            "driver.report",
            &json!({"delivery_id": D1, "lease_epoch": 1, "outcome": {"kind": "handed_off"}}),
        )
        .ok()
        .unwrap();
        // Handed off but not yet reported running: held, so D2 stays blocked.
        assert_eq!(leased(&mut h), Vec::<Value>::new());
        // The driver reports the run: D2 joins it.
        report_occupancy(&mut h, "bob", "running");
        assert_eq!(leased(&mut h), vec![json!(D2)]);
    }

    #[test]
    fn leases_are_listed_in_selection_order() {
        // Within one recipient lane with both senders never served, the earliest
        // admission wins; the result lists deliveries in selection order.
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        let lease = h.call(&d, "driver.lease", &json!({"max": 16}));
        let ids: Vec<Value> = lease.ok().unwrap()["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["delivery_id"].clone())
            .collect();
        assert_eq!(ids, vec![json!(D1), json!(D2)]);
    }

    #[test]
    fn a_lost_lease_response_still_lapses_after_the_ttl() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(
            h.call(&d, "driver.lease", &json!({"max": 1})).code(),
            Some("internal")
        );
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Dispatching);
        h.clock.advance_monotonic(120_000);
        h.tick().unwrap();
        let s = h.status(&id(D1)).unwrap();
        assert_eq!(
            (s.state, s.outcome_unknown),
            (DeliveryState::Uncertain, true)
        );
    }

    #[test]
    fn a_failed_lapse_write_is_retried_on_the_next_tick() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap();
        h.clock.advance_monotonic(120_000);
        h.faults.arm(points::APPLY, 1);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Dispatching);
        h.tick().unwrap();
        assert_eq!(h.status(&id(D1)).unwrap().state, DeliveryState::Uncertain);
    }

    #[test]
    fn a_failed_revocation_is_retried_and_keeps_the_others() {
        let mut h = harness();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 16}))
            .ok()
            .unwrap();
        let mut h = h.restart().unwrap();
        // The write of both fails, and then the one of the first alone.
        h.faults.arm(points::APPLY, 2);
        h.tick().unwrap();
        is(&h, D1, DeliveryState::Dispatching, false);
        is(&h, D2, DeliveryState::Uncertain, true);
        h.tick().unwrap();
        is(&h, D1, DeliveryState::Uncertain, true);
    }

    #[test]
    fn requests_beyond_the_in_flight_cap_get_busy_and_the_connection_stays_open() {
        let h = harness();
        let mut conn =
            Connection::authenticated(h.caller("operator").unwrap()).with_in_flight_limit(2, 500);
        let r = SeededRandom::new(1);
        let req = |id: u64| {
            format!(r#"{{"id":{id},"method":"policy.get","params":{{"swarm_id":"{SWARM}"}}}}"#)
        };
        for id in 1..=2 {
            assert!(matches!(
                conn.on_payload(req(id).as_bytes(), &r, &NoTokens),
                Step::Execute { .. }
            ));
        }
        match conn.on_payload(req(3).as_bytes(), &r, &NoTokens) {
            Step::Respond {
                reply: Some(reply),
                close: false,
            } => {
                let v: Value = serde_json::from_slice(&reply).unwrap();
                assert_eq!(v["error"]["code"], json!("busy"));
                assert_eq!(v["error"]["data"]["retry_after_ms"], json!(500));
            }
            other => panic!("{other:?}"),
        }
        assert!(!conn.is_closed());
        conn.complete(
            1,
            &swarm_kernel_server::Reply::error(swarm_kernel_core::KernelError::NotFound),
        )
        .unwrap();
        assert!(matches!(
            conn.on_payload(req(3).as_bytes(), &r, &NoTokens),
            Step::Execute { .. }
        ));
    }

    #[test]
    fn a_failed_reconcile_leaves_occupancy_unchanged() {
        let mut fx = fixture(false);
        fx["policy"]["concurrency"]["pools"]["codex"] = json!(1);
        fx["messages"][1] = msg(2, "alice", "carol");
        let mut h = Harness::<S>::from_fixture(&fx).unwrap();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap(); // D1 to bob
        // The reconcile reports alice (codex) running, but its write fails: nothing may
        // change, so alice must not take the only codex slot.
        let rec = json!({"sessions": [{"session": h.session_of("alice").unwrap(), "state": "running"}],
            "deliveries": [{"delivery_id": D1, "lease_epoch": 1, "evidence": "handed_off"}]});
        h.faults.arm(points::APPLY, 1);
        assert_eq!(
            h.call(&d, "driver.reconcile", &rec).code(),
            Some("internal")
        );
        // Once D1 is resolved, idle carol's delivery needs the free codex slot.
        h.call(&d, "driver.report", &json!({"delivery_id": D1, "lease_epoch": 1, "outcome": {"kind": "refused", "retryable": false}}))
            .ok()
            .unwrap();
        let next = h.call(&d, "driver.lease", &json!({"max": 1}));
        assert_eq!(next.ok().unwrap()["leases"][0]["delivery_id"], json!(D2));
    }

    #[test]
    fn the_capability_recorded_with_a_lease_governs_its_transitions() {
        // Leased by a driver without idempotent_deliver...
        let mut f = fixture(false);
        f["passphrases"] = json!(["operator"]);
        let mut h = Harness::<S>::from_fixture(&f).unwrap();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap();
        h.clock.advance_monotonic(120_000);
        h.tick().unwrap(); // lapse: uncertain, outcome_unknown
        let resolve = json!({"swarm_id": SWARM, "delivery_id": D1, "action": "requeue",
            "accept_duplicate": true, "operation_id": "rq"});
        let op = h.caller("operator").unwrap();
        h.approve("operator", "delivery.resolve", &resolve).unwrap();
        h.call(&op, "delivery.resolve", &resolve).ok().unwrap();
        h.call(&d, "driver.lease", &json!({"max": 16}))
            .ok()
            .unwrap(); // D1 epoch 2, non-idempotent
        // ...which reconnects declaring it: a retryable refusal must not clear the flag.
        let mut again = d.clone();
        again.idempotent_deliver = true;
        let refuse = json!({"delivery_id": D1, "lease_epoch": 2,
            "outcome": {"kind": "refused", "retryable": true}});
        h.call(&again, "driver.report", &refuse).ok().unwrap();
        let s = h.status(&id(D1)).unwrap();
        assert_eq!((s.state, s.outcome_unknown), (DeliveryState::Queued, true));
    }
    };
}

#[cfg(test)]
mod memory {
    type S = swarm_kernel_testkit::store::MemoryStore;
    service_tests!(S);
}

#[cfg(test)]
mod sqlite {
    type S = swarm_kernel_store::SqliteStore;
    service_tests!(S);
}
