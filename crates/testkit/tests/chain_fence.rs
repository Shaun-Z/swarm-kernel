//! Lead #364: a write that an authorization decision allowed requires the sessions the
//! decision relied on to be current still, inside its own transaction. `principal
//! revoke` in another process ends the session of the actor's ancestor after every
//! check of the service and before the write; the caller then gets the answer the
//! check would have given, and nothing is stored. An unrelated session that ends in the
//! same place changes nothing. SQLite, two connections, without Paseo.

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{DriverId, NodeId};
    use swarm_kernel_core::traits::{FaultInjector, OutboxStore, PrincipalRef, WallMs};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, Event, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{Failpoints, ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    /// Owns the session of lead, the ancestor.
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    /// Owns the session of bob, who is nobody's ancestor.
    const DRV_C: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const PROP: &str = "prop_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// lead (configured) → kid (generated, a session of `driver_a`) → grandkid, and a
    /// pending proposal of kid.
    fn build(grants: &Value) -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let all = json!([{"capability": "swarm.spawn"}, {"capability": "swarm.terminate"},
            {"capability": "team.message"}]);
        authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "boss", "grants": all}, {"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "boss"},
                    {"member_id": "alice", "role_id": "plain"},
                    {"member_id": "bob", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 3, "allowed_pools": ["codex"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B),
                "driver_c": driver(DRV_C)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_B, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_C, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1}],
            "lineage": [
                {"member_id": "kid", "parent_member_id": "lead", "provider": "codex",
                    "depth": 1, "state": "active", "activated_epoch": 1, "grants": all},
                {"member_id": "grandkid", "parent_member_id": "kid", "provider": "codex",
                    "depth": 2, "state": "admitted", "grants": []}],
            "proposals": [{"proposal_id": PROP, "parent_member_id": "kid", "member_id": "p1",
                "provider": "claude", "grants": [], "depth": 2, "request_digest": d("aa"),
                "launch_digest": d("bb"), "prompt_digest": d("cc"), "replay_key": "rk-p1",
                "reasons": ["provider"], "state": "pending", "created_at_ms": NOW}],
            "passphrases": ["operator"],
            "grants": grants
        }))
        .expect("harness")
    }

    fn driver(h: &H) -> Caller {
        h.caller("driver_a").expect("caller").on(ConnectionId(1))
    }

    fn ok(r: &Response) -> Value {
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum When {
        /// Before the request: what the check itself answers.
        Before,
        /// After every check, before the write.
        Between,
    }

    /// One request, its write point, and the caller that makes it.
    struct Case {
        point: &'static str,
        prepare: fn(&mut H) -> Caller,
        method: &'static str,
        params: Value,
    }

    /// Another process revokes `who`, holding the write lock for a while.
    fn revoke(dir: &Path, who: &str, locked: mpsc::Sender<()>) -> Result<(), String> {
        let faults = Arc::new(Failpoints::new());
        faults.hook(points::REVOKE_AFTER_ATTACHMENTS, move || {
            let _ = locked.send(());
            std::thread::sleep(Duration::from_millis(100));
        });
        let injector: Arc<dyn FaultInjector> = faults;
        let store = SqliteStore::open(dir, injector.clone()).map_err(|e| e.to_string())?;
        Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(NOW))),
            Arc::new(SeededRandom::new(9)),
            injector,
            Config::new(NodeId::from_u128(0)),
        )
        .map_err(|e| e.to_string())?
        .revoke_principal(&PrincipalRef::Driver(who.parse().map_err(|_| "driver")?))
        .map(drop)
        .map_err(|e| e.to_string())
    }

    type Done = Arc<Mutex<Option<JoinHandle<Result<(), String>>>>>;

    fn run(case: &Case, who: &'static str, when: When) -> (H, Response) {
        run_with(case, who, when, None)
    }

    /// The `n`th check of `point` from now on fails, and no other.
    fn fail_nth(faults: &Arc<Failpoints>, point: &'static str, n: u64) {
        let f = faults.clone();
        faults.hook(point, move || match n.checked_sub(1) {
            None => f.arm(point, 1),
            Some(left) => fail_nth(&f, point, left),
        });
    }

    /// With `failed_read` (only with `When::Between`), that read after the revocation
    /// took the write lock fails, counted from 0; the counter gets the reads before it.
    fn run_with(
        case: &Case,
        who: &'static str,
        when: When,
        failed_read: Option<(u64, Arc<AtomicU64>)>,
    ) -> (H, Response) {
        let grants = if case.method == "member.approve" {
            json!([{"operator": "operator", "kind": "operation", "method": case.method,
                "swarm_id": SWARM, "operation_id": case.params["operation_id"],
                "request": {"method": case.method, "params": case.params}}])
        } else {
            json!([])
        };
        let mut h = build(&grants);
        let a = h.call_at(
            &driver(&h),
            Version::V0_3,
            "driver.attach",
            &json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "a"}),
        );
        ok(&a);
        let caller = (case.prepare)(&mut h);
        let dir = h.service.store().dir().expect("sqlite").to_owned();
        let done: Done = Arc::new(Mutex::new(None));
        if when == When::Before {
            let (locked, _held) = mpsc::channel();
            assert_eq!(revoke(&dir, who, locked), Ok(()));
        } else {
            let slot = done.clone();
            let faults = h.faults.clone();
            h.faults.hook(case.point, move || {
                let Ok(mut slot) = slot.lock() else { return };
                if slot.is_some() {
                    return;
                }
                let (locked, held) = mpsc::channel::<()>();
                let dir = dir.clone();
                *slot = Some(std::thread::spawn(move || revoke(&dir, who, locked)));
                held.recv_timeout(Duration::from_secs(10))
                    .expect("the other connection holds the lock");
                if let Some((n, before)) = &failed_read {
                    before.store(faults.hits(points::READ), Ordering::SeqCst);
                    fail_nth(&faults, points::READ, *n);
                }
            });
        }
        let r = h.call_at(&caller, Version::V0_3, case.method, &case.params);
        if when == When::Between {
            let handle = done.lock().expect("lock").take().expect("the write ran");
            assert_eq!(handle.join().expect("thread"), Ok(()));
        }
        (h, r)
    }

    /// The error of the response frame as written.
    fn error(r: &Response) -> Value {
        let raw: Value = serde_json::from_slice(&r.raw).expect("json");
        assert!(raw.get("result").is_none(), "{raw}");
        raw["error"].clone()
    }

    /// `text` with every generated delivery and credential ID masked.
    fn masked(text: &str) -> String {
        let mut out = text.to_owned();
        for prefix in ["dlv_", "cred_"] {
            let parts: Vec<String> = out
                .split(prefix)
                .enumerate()
                .map(|(i, s)| {
                    if i == 0 {
                        s.into()
                    } else {
                        s.chars().skip(26).collect()
                    }
                })
                .collect();
            out = parts.join(prefix);
        }
        out
    }

    /// The state without the order of the audit rows of the two processes.
    fn stored(h: &H) -> String {
        let mut audit = h.service.store().audit_details().expect("audit");
        audit.sort();
        let lineage = h.service.store().all_lineage(&h.swarm).expect("lineage");
        let proposals = h.service.store().all_proposals(&h.swarm);
        let intents = h.service.store().all_intents(&h.swarm).expect("intents");
        let states = [DeliveryState::Queued, DeliveryState::Dispatching];
        let deliveries = h.service.store().deliveries_in(&h.swarm, &states);
        masked(&format!(
            "{audit:?}{lineage:?}{proposals:?}{intents:?}{deliveries:?}"
        ))
    }

    /// The ancestor's end between check and write is answered like one before the
    /// check, and leaves the same state; an unrelated end changes nothing.
    fn case(case: &Case, code: &str, reason: Option<&str>) {
        let (before, first) = run(case, DRV_B, When::Before);
        let (between, second) = run(case, DRV_B, When::Between);
        for r in [&first, &second] {
            let e = error(r);
            assert_eq!(e["code"].as_str(), Some(code), "{e}");
            assert_eq!(e["data"]["reason"].as_str(), reason, "{e}");
            assert!(r.events.is_empty(), "{:?}", r.events);
        }
        assert_eq!(stored(&before), stored(&between));
        // Neither an idempotency key nor an operation was recorded: a driver's same
        // request is evaluated again.
        let mut h = between;
        let caller = driver(&h);
        if case.method != "member.approve" && case.params.get("swarm_id").is_some() {
            let again = h.call_at(&caller, Version::V0_3, case.method, &case.params);
            assert_eq!(error(&again)["code"].as_str(), Some(code), "{again:?}");
        }
        let (_, unrelated) = run(case, DRV_C, When::Between);
        ok(&unrelated);
    }

    fn send(from: Option<&str>) -> Value {
        let mut p = json!({"to": "alice", "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": "k"});
        if let Some(session) = from {
            p["swarm_id"] = json!(SWARM);
            p["from"] = json!({"session_id": session, "epoch": 1});
        }
        p
    }

    #[test]
    fn a_drivers_send_rests_on_the_ancestors() {
        let c = Case {
            point: points::ADMIT,
            prepare: |h| driver(h),
            method: "message.send",
            params: send(Some(KID)),
        };
        case(&c, "forbidden", None);
    }

    /// A session principal with a new credential of `sess`.
    fn session(h: &mut H, sess: &str) -> Caller {
        let d = driver(h);
        let r = h.call_at(
            &d,
            Version::V0_3,
            "session.credential.issue",
            &json!({"swarm_id": SWARM, "session": {"session_id": sess, "epoch": 1}}),
        );
        let id = ok(&r)["credential_id"].as_str().expect("id").to_owned();
        let mut c = Caller::session(id.parse().expect("id"), SWARM.parse().expect("swarm"));
        c.credential_epoch = Some(1);
        c
    }

    #[test]
    fn a_session_principals_send_rests_on_the_ancestors() {
        let c = Case {
            point: points::ADMIT,
            prepare: |h| session(h, KID),
            method: "message.send",
            params: send(None),
        };
        case(&c, "forbidden", None);
    }

    #[test]
    fn a_spawn_rests_on_the_ancestors() {
        let c = Case {
            point: points::LIFECYCLE,
            prepare: |h| driver(h),
            method: "member.spawn",
            params: json!({"swarm_id": SWARM, "parent": {"session_id": KID, "epoch": 1},
                "member_id": "new", "provider": "codex", "grants": [],
                "request_digest": d("aa"), "launch_digest": d("bb"),
                "prompt_digest": d("cc"), "replay_key": "rk-new", "operation_id": "op-s"}),
        };
        case(&c, "forbidden", Some("not_live"));
    }

    #[test]
    fn a_termination_by_an_ancestor_rests_on_its_chain() {
        let c = Case {
            point: points::LIFECYCLE,
            prepare: |h| driver(h),
            method: "member.terminate",
            params: json!({"swarm_id": SWARM, "scope": "one",
                "actor": {"session_id": KID, "epoch": 1}, "target_member_id": "grandkid",
                "operation_id": "op-t"}),
        };
        case(&c, "forbidden", Some("not_live"));
    }

    #[test]
    fn an_approval_rests_on_the_ancestors() {
        let mut h = build(&json!([]));
        let operator = h.caller("operator").expect("operator");
        let list = h.call_at(
            &operator,
            Version::V0_3,
            "member.proposals",
            &json!({"swarm_id": SWARM}),
        );
        let digest = ok(&list)["proposals"][0]["proposal_digest"].clone();
        let c = Case {
            point: points::LIFECYCLE,
            prepare: |h| h.caller("operator").expect("operator"),
            method: "member.approve",
            params: json!({"swarm_id": SWARM, "proposal_id": PROP,
                "proposal_digest": digest, "operation_id": "op-a"}),
        };
        case(&c, "forbidden", Some("not_live"));
    }

    #[test]
    fn a_credential_ceiling_rests_on_the_ancestors() {
        let c = Case {
            point: points::CREDENTIAL,
            prepare: |h| driver(h),
            method: "session.credential.issue",
            params: json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1},
                "ceiling": [{"capability": "team.message"}]}),
        };
        case(&c, "forbidden", Some("ceiling_exceeds"));
    }

    /// `driver.lease` leaves the message out as it was, still `queued` and with a new
    /// hint, and the next lease settles it as if the ancestor had ended before.
    #[test]
    fn a_lease_rests_on_the_senders_ancestors() {
        let c = Case {
            point: points::APPLY,
            prepare: |h| {
                let d = driver(h);
                ok(&h.call_at(&d, Version::V0_3, "message.send", &send(Some(KID))));
                d
            },
            method: "driver.lease",
            params: json!({"max": 8}),
        };
        let (before, first) = run(&c, DRV_B, When::Before);
        let (mut between, second) = run(&c, DRV_B, When::Between);
        for r in [&first, &second] {
            assert_eq!(ok(r)["leases"], json!([]));
        }
        let queued = between
            .service
            .store()
            .deliveries_in(&between.swarm, &[DeliveryState::Queued])
            .expect("read");
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].lease_epoch, 0);
        let d = driver(&between);
        let next = between.call_at(&d, Version::V0_3, c.method, &c.params);
        assert_eq!(ok(&next)["leases"], json!([]));
        assert_eq!(stored(&before), stored(&between));
        let (_, unrelated) = run(&c, DRV_C, When::Between);
        assert_eq!(ok(&unrelated)["leases"].as_array().map(Vec::len), Some(1));
    }

    /// A message of kid that alice was never shown: she can acknowledge it only while
    /// kid's ancestors are active. The call decides again and settles the message.
    #[test]
    fn an_acknowledgement_rests_on_the_senders_ancestors() {
        let c = Case {
            point: points::APPLY,
            prepare: |h| {
                let d = driver(h);
                ok(&h.call_at(&d, Version::V0_3, "message.send", &send(Some(KID))));
                session(h, ALICE)
            },
            method: "message.ack",
            params: json!({"message_ids": [{"swarm_id": SWARM,
                "origin_node": swarm_kernel_testkit::harness::NODE, "origin_seq": 1}]}),
        };
        let (before, first) = run(&c, DRV_B, When::Before);
        let (between, second) = run(&c, DRV_B, When::Between);
        for r in [&first, &second] {
            assert_eq!(ok(r)["results"][0]["result"], "closed", "{r:?}");
        }
        for h in [&before, &between] {
            let expired = h
                .service
                .store()
                .deliveries_in(&h.swarm, &[DeliveryState::Expired]);
            assert_eq!(expired.expect("read").len(), 1);
        }
        assert_eq!(stored(&before), stored(&between));
        let (_, unrelated) = run(&c, DRV_C, When::Between);
        assert_eq!(ok(&unrelated)["results"][0]["result"], "consumed");
    }

    /// The same for `message.inbox`: she is not shown what kid may no longer send.
    #[test]
    fn a_listing_rests_on_the_senders_ancestors() {
        let c = Case {
            point: points::APPLY,
            prepare: |h| {
                let d = driver(h);
                ok(&h.call_at(&d, Version::V0_3, "message.send", &send(Some(KID))));
                session(h, ALICE)
            },
            method: "message.inbox",
            params: json!({}),
        };
        let (before, first) = run(&c, DRV_B, When::Before);
        let (between, second) = run(&c, DRV_B, When::Between);
        for r in [&first, &second] {
            assert_eq!(ok(r)["items"], json!([]), "{r:?}");
        }
        for h in [&before, &between] {
            let expired = h
                .service
                .store()
                .deliveries_in(&h.swarm, &[DeliveryState::Expired])
                .expect("read");
            assert_eq!(expired.len(), 1);
            assert!(!expired[0].exposed);
        }
        assert_eq!(stored(&before), stored(&between));
        let (_, unrelated) = run(&c, DRV_C, When::Between);
        assert_eq!(ok(&unrelated)["items"].as_array().map(Vec::len), Some(1));
    }

    /// Lead #420: a lease that leaves a message out owes its driver one new hint. When
    /// a single read after the refused write fails, the driver still gets exactly one:
    /// with the answer, or from a tick.
    #[test]
    fn a_message_left_out_is_announced_once_whatever_read_fails() {
        let c = Case {
            point: points::APPLY,
            prepare: |h| {
                let d = driver(h);
                ok(&h.call_at(&d, Version::V0_3, "message.send", &send(Some(KID))));
                // The hint of the admission itself is out of the way.
                h.clock
                    .advance(h.service.config().available_interval_ms.saturating_add(1));
                h.tick().expect("tick");
                d
            },
            method: "driver.lease",
            params: json!({"max": 8}),
        };
        let wakes = |events: &[Event]| {
            let a: DriverId = DRV_A.parse().expect("driver");
            events
                .iter()
                .filter(|e| matches!(e, Event::DeliveryAvailable { driver, .. } if *driver == a))
                .count()
        };
        let (mut with_the_answer, mut by_a_tick) = (0, 0);
        for n in 0.. {
            let before = Arc::new(AtomicU64::new(0));
            let failed_read = Some((n, before.clone()));
            let (mut h, r) = run_with(&c, DRV_B, When::Between, failed_read);
            let reads = h.faults.hits(points::READ) - before.load(Ordering::SeqCst);
            // Unused hooks and faults never reach the ticks.
            h.faults.hook(points::READ, || {});
            h.faults.disarm(points::READ);
            if r.ok().is_none() {
                // The read failed before anything was decided: the driver asks again.
                assert_eq!(error(&r)["code"].as_str(), Some("internal"), "read {n}");
                assert_eq!(wakes(&r.events), 0, "read {n}");
                continue;
            }
            assert_eq!(ok(&r)["leases"], json!([]), "read {n}");
            let at_once = wakes(&r.events);
            let later: usize = (0..3)
                .map(|_| {
                    h.clock
                        .advance(h.service.config().available_interval_ms.saturating_add(1));
                    wakes(&h.tick().expect("tick"))
                })
                .sum();
            assert_eq!(at_once.saturating_add(later), 1, "read {n}");
            with_the_answer += at_once;
            by_a_tick += later;
            // Every read had its turn.
            if reads <= n {
                break;
            }
        }
        assert!(with_the_answer > 0 && by_a_tick > 0);
    }
}
