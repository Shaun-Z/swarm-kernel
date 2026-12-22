//! H1-4, verifier (Lead #364, #365): every write that rests on a chain of ancestors
//! requires the whole chain at the write, not only the actor's parent. The chain is
//! lead → kid → grandkid (the actor) → last. `principal revoke` ends kid's session or
//! lead's on a second connection, at the last point before the write transaction; the
//! answer and the stored state are then those of a revocation before the request. The
//! end of a sibling's session changes nothing. SQLite, without Paseo, no sleeps.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::{NoFaults, OutboxStore, PrincipalRef};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_LEAD: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const DRV_KID: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const DRV_SIB: &str = "drv_3123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const GRANDKID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const SIBLING: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const LAST: &str = "sess_5123456789ABCDEFGHJKMNPQRS";
    const PROP: &str = "prop_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn build(grants: &Value) -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let all = json!([{"capability": "team.message", "scope": "*"},
            {"capability": "swarm.spawn"}, {"capability": "swarm.terminate"}]);
        let session = |id: &str, member: &str, driver: &str| json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1});
        let child = |id: &str, parent: &str, depth: u8| {
            json!({"member_id": id, "parent_member_id": parent, "provider": "codex",
                "depth": depth, "state": "active", "activated_epoch": 1, "grants": all})
        };
        authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "roles": [{"role_id": "boss", "grants": all}],
                "members": [{"member_id": "lead", "role_id": "boss"},
                    {"member_id": "bob", "role_id": "boss"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 9,
                    "max_depth": 4, "allowed_pools": ["codex"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_lead": driver(DRV_LEAD),
                "driver_kid": driver(DRV_KID), "driver_sib": driver(DRV_SIB)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "lineage": [child("kid", "lead", 1), child("sibling", "lead", 1),
                child("grandkid", "kid", 2), child("last", "grandkid", 3)],
            "sessions": [session(LEAD, "lead", DRV_LEAD), session(KID, "kid", DRV_KID),
                session(GRANDKID, "grandkid", DRV_A), session(LAST, "last", DRV_A),
                session(SIBLING, "sibling", DRV_SIB), session(BOB, "bob", DRV_A)],
            "proposals": [{"proposal_id": PROP, "parent_member_id": "grandkid",
                "member_id": "p1", "provider": "claude", "grants": [], "depth": 3,
                "request_digest": d("aa"), "launch_digest": d("bb"), "prompt_digest": d("cc"),
                "replay_key": "rk-p1", "reasons": ["provider"], "state": "pending",
                "created_at_ms": NOW}],
            "passphrases": ["operator"],
            "grants": grants
        }))
        .unwrap()
    }

    fn by(h: &H, who: &str) -> Caller {
        h.caller(who).unwrap().on(ConnectionId(1))
    }

    fn call(h: &mut H, c: &Caller, method: &str, p: &Value) -> Result<Value, Value> {
        let r = h.call_at(c, Version::V0_3, method, p);
        r.ok()
            .map(|m| Value::Object(m.clone()))
            .ok_or_else(|| serde_json::from_slice::<Value>(&r.raw).unwrap()["error"].clone())
    }

    fn revocation(h: &H, who: &str) -> impl Fn() + Send + Sync + 'static {
        let dir = h.service.store().dir().unwrap().to_owned();
        let (clock, node) = (h.clock.clone(), h.node);
        let who = PrincipalRef::Driver(who.parse().unwrap());
        move || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            let random = Arc::new(SeededRandom::new(7));
            let config = Config::new(node);
            Service::new(store, clock.clone(), random, Arc::new(NoFaults), config)
                .unwrap()
                .revoke_principal(&who)
                .unwrap();
        }
    }

    /// Everything a refused write must not have touched; audit rows without their order.
    fn state(h: &H) -> String {
        let s = h.service.store();
        let mut audit = s.audit_details().unwrap();
        audit.sort();
        let open = [DeliveryState::Queued, DeliveryState::Dispatching];
        let mut out = format!(
            "{audit:?}{:?}{:?}{:?}{:?}",
            s.all_lineage(&h.swarm).unwrap(),
            s.all_proposals(&h.swarm).unwrap(),
            s.all_intents(&h.swarm).unwrap(),
            s.deliveries_in(&h.swarm, &open).unwrap(),
        );
        // The one ID a preparation step generates.
        if let Some(at) = out.find("cred_") {
            let id: String = out[at..].chars().take(31).collect();
            out = out.replace(&id, "cred");
        }
        out
    }

    struct Case {
        method: &'static str,
        /// Asked by grandkid's own credential, else by its driver or the operator.
        credential: bool,
        point: &'static str,
        params: Value,
        refusal: (&'static str, Option<&'static str>),
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum When {
        Before,
        AtTheWrite,
    }

    fn run(case: &Case, ends: &str, when: When) -> (Result<Value, Value>, String) {
        let approve = case.method == "member.approve";
        let grants = if approve {
            json!([{"operator": "operator", "kind": "operation", "method": case.method,
                "swarm_id": SWARM, "operation_id": case.params["operation_id"],
                "request": {"method": case.method, "params": case.params}}])
        } else {
            json!([])
        };
        let mut h = build(&grants);
        let driver = by(&h, "driver_a");
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "a"});
        call(&mut h, &driver, "driver.attach", &attach).unwrap();
        let caller = if approve {
            by(&h, "operator")
        } else if case.credential {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": GRANDKID, "epoch": 1}});
            let issued = call(&mut h, &driver, "session.credential.issue", &p).unwrap();
            let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
            let mut c = Caller::session(id, SWARM.parse().unwrap());
            c.credential_epoch = Some(1);
            c
        } else {
            driver
        };
        let revoke = revocation(&h, ends);
        if when == When::Before {
            revoke();
        } else {
            h.faults.hook(case.point, revoke);
        }
        let before = h.faults.hits(case.point);
        let answer = call(&mut h, &caller, case.method, &case.params);
        if when == When::AtTheWrite {
            assert_eq!(
                h.faults.hits(case.point).saturating_sub(before),
                1,
                "one write"
            );
        }
        (answer, state(&h))
    }

    fn cases() -> Vec<Case> {
        let actor = json!({"session_id": GRANDKID, "epoch": 1});
        let message = json!({"to": "bob", "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": "k"});
        let mut from_driver = message.clone();
        from_driver["swarm_id"] = json!(SWARM);
        from_driver["from"] = actor.clone();
        let mut h = build(&json!([]));
        let operator = by(&h, "operator");
        let list = json!({"swarm_id": SWARM});
        let pending = call(&mut h, &operator, "member.proposals", &list).unwrap();
        let case = |method, credential, point, params, refusal| Case {
            method,
            credential,
            point,
            params,
            refusal,
        };
        let not_live = ("forbidden", Some("not_live"));
        vec![
            case(
                "message.send",
                false,
                points::ADMIT,
                from_driver,
                ("forbidden", None),
            ),
            case(
                "message.send",
                true,
                points::ADMIT,
                message,
                ("forbidden", None),
            ),
            case(
                "member.spawn",
                false,
                points::LIFECYCLE,
                json!({"swarm_id": SWARM, "parent": actor, "member_id": "new",
                    "provider": "codex", "grants": [], "request_digest": d("aa"),
                    "launch_digest": d("bb"), "prompt_digest": d("cc"),
                    "replay_key": "rk-new", "operation_id": "op-s"}),
                not_live,
            ),
            case(
                "member.approve",
                false,
                points::LIFECYCLE,
                json!({"swarm_id": SWARM, "proposal_id": PROP, "operation_id": "op-a",
                    "proposal_digest": pending["proposals"][0]["proposal_digest"]}),
                not_live,
            ),
            case(
                "member.terminate",
                false,
                points::LIFECYCLE,
                json!({"swarm_id": SWARM, "scope": "one", "actor": actor,
                    "target_member_id": "last", "operation_id": "op-t"}),
                not_live,
            ),
            case(
                "session.credential.issue",
                false,
                points::CREDENTIAL,
                json!({"swarm_id": SWARM, "session": actor,
                    "ceiling": [{"capability": "team.message", "scope": "*"}]}),
                ("forbidden", Some("ceiling_exceeds")),
            ),
        ]
    }

    #[test]
    fn every_write_requires_the_whole_chain() {
        for case in cases() {
            let name = format!("{} by credential: {}", case.method, case.credential);
            for ends in [DRV_KID, DRV_LEAD] {
                let (early, before) = run(&case, ends, When::Before);
                let (late, after) = run(&case, ends, When::AtTheWrite);
                let e = late.unwrap_err();
                assert_eq!(
                    e["code"].as_str(),
                    Some(case.refusal.0),
                    "{name} {ends} {e}"
                );
                assert_eq!(
                    e["data"]["reason"].as_str(),
                    case.refusal.1,
                    "{name} {ends}"
                );
                assert_eq!(e, early.unwrap_err(), "{name} {ends}");
                assert_eq!(after, before, "{name} {ends}");
            }
        }
    }

    #[test]
    fn a_siblings_end_refuses_nothing() {
        for case in cases() {
            let (answer, _) = run(&case, DRV_SIB, When::AtTheWrite);
            assert!(answer.is_ok(), "{} {answer:?}", case.method);
        }
    }

    /// The requirement ends with its request: when an ancestor's session ends after a
    /// lease, the driver's report of that lease and the timer still write.
    #[test]
    fn a_finished_request_leaves_no_requirement() {
        for by_timer in [false, true] {
            let mut h = build(&json!([]));
            let driver = by(&h, "driver_a");
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "a"});
            call(&mut h, &driver, "driver.attach", &attach).unwrap();
            let message = cases().swap_remove(0).params;
            call(&mut h, &driver, "message.send", &message).unwrap();
            let leased = call(&mut h, &driver, "driver.lease", &json!({"max": 8})).unwrap();
            let lease = &leased["leases"][0];
            let id = lease["delivery_id"].as_str().unwrap().parse().unwrap();
            revocation(&h, DRV_LEAD)();
            if by_timer {
                h.clock.advance(31 * 60_000);
                h.tick().unwrap();
            } else {
                let p = json!({"delivery_id": lease["delivery_id"],
                    "lease_epoch": lease["lease_epoch"], "outcome": {"kind": "handed_off"}});
                call(&mut h, &driver, "driver.report", &p).unwrap();
            }
            let state = h.record(&id).unwrap().status.state;
            assert_ne!(state, DeliveryState::Dispatching, "by timer: {by_timer}");
        }
    }
}
