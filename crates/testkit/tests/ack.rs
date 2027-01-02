//! `message.ack` (SPEC §15.9): a session acknowledges the messages of its member, and
//! `delivery.resolve` with `cancel` (§7.1): an operator ends a message that waits. On
//! both stores and without Paseo. Crashes and races with another process are in
//! `chain_fence.rs` and in the store's `ack_failures.rs`.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
    use swarm_kernel_core::traits::DeliveryRecord;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const MEMBERS: [&str; 3] = ["alice", "bob", "carol"];
    const NOW: u64 = 1_700_000_000_000;
    const HOUR: u64 = 3_600_000;

    macro_rules! both {
        ($($name:ident => $run:ident;)*) => {$(
            mod $name {
                #[test]
                fn sqlite() {
                    super::$run::<super::SqliteStore>();
                }

                #[test]
                fn memory() {
                    super::$run::<super::MemoryStore>();
                }
            }
        )*};
    }

    both! {
        every_id_gets_its_result_in_order => results;
        what_is_not_the_members_cannot_be_told_apart => not_found;
        params_outside_the_schema_change_nothing => shapes;
        only_sessions_acknowledge => roles;
        a_passed_deadline_is_settled_first => deadlines;
        a_revocation_before_the_first_look_closes => revoked;
        the_deadline_comes_before_the_authorization => deadline_then_authorization;
        a_stranded_delivery_is_settled_by_the_recipient => stranded;
        the_leased_session_counts_as_running => cap;
        a_session_that_was_replaced_is_not_held => replaced;
        an_acknowledgement_after_the_run_holds_nothing => finished;
        the_driver_hears_that_the_next_message_can_go => wakes;
        a_held_delivery_is_released => held;
        an_operator_cannot_resolve_it => resolve;
        a_drain_accepts_it => drain;
        a_conflict_of_a_send_without_a_reason_means_the_key => conflicts;
        an_operator_cancels_a_message_that_waits => cancel;
        only_a_waiting_message_is_canceled => cancel_refused;
    }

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
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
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

    /// As [`fixture`], and the senders lost the grant to write to bob.
    fn revoking() -> Value {
        let mut f = fixture();
        f["policy"]["roles"][0]["grants"] = json!([{"capability": "swarm.spawn"}]);
        f
    }

    fn harness<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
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
    fn bob<S: FixtureStore>(h: &mut Harness<S>) -> Caller {
        let p = json!({"swarm_id": SWARM, "ceiling": [],
            "session": {"session_id": sess("bob"), "epoch": 1}});
        let issued = ok(&call(h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut bob = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        bob.credential_epoch = Some(1);
        bob
    }

    fn try_ack<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, ids: &[Value]) -> Response {
        let p = json!({"message_ids": ids});
        h.call(who, "message.ack", &p)
    }

    /// The results of `message.ack` for messages `ns`, which it names in their order.
    #[track_caller]
    fn ack<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, ns: &[u64]) -> Vec<String> {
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

    fn stored<S: FixtureStore>(h: &Harness<S>, n: u64) -> DeliveryRecord {
        let id = dlv(n).parse().unwrap();
        h.service.store().delivery(&id).unwrap().unwrap()
    }

    fn state<S: FixtureStore>(h: &Harness<S>, n: u64) -> (DeliveryState, bool) {
        let DeliveryStatus {
            state,
            outcome_unknown,
        } = stored(h, n).status;
        (state, outcome_unknown)
    }

    /// The audit events of delivery `n` of these kinds.
    fn audits<S: FixtureStore>(h: &Harness<S>, n: u64) -> Vec<String> {
        let id = Some(dlv(n).parse().unwrap());
        let all = h.service.store().audit_view();
        all.into_iter()
            .filter(|a| a.2 == id)
            .map(|a| a.3.to_owned())
            .collect()
    }

    fn lease<S: FixtureStore>(h: &mut Harness<S>) -> Vec<String> {
        ok(&call(h, "driver", "driver.lease", &json!({"max": 8})))["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["delivery_id"].as_str().unwrap().to_owned())
            .collect()
    }

    fn report<S: FixtureStore>(h: &mut Harness<S>, n: u64, outcome: &Value) -> Response {
        let p = json!({"delivery_id": dlv(n), "lease_epoch": 1, "outcome": outcome});
        call(h, "driver", "driver.report", &p)
    }

    /// The states that `message.state` events of `events` name.
    fn announced(events: &[Event]) -> Vec<(String, String)> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::MessageState { params, .. } => Some((
                    params.delivery_id.to_string(),
                    format!("{:?}", params.state),
                )),
                _ => None,
            })
            .collect()
    }

    fn results<S: FixtureStore>() {
        let mut f = fixture();
        let states = [
            "queued",
            "dispatching",
            "handed_off",
            "uncertain",
            "failed",
            "expired",
            "consumed",
        ];
        for (n, s) in (1..).zip(states) {
            add(&mut f, n, "bob", s, &json!({}));
        }
        add(&mut f, 8, "alice", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let ids: Vec<Value> = (1..=9).rev().map(seq).collect();
        let r = try_ack(&mut h, &who, &ids);
        let answers = |r: &Response| -> Vec<String> {
            let r = ok(r);
            let list = r["results"].as_array().unwrap();
            assert!(
                list.iter()
                    .zip(&ids)
                    .all(|(r, id)| r["message_id"] == *id && r.as_object().unwrap().len() == 2)
            );
            list.iter()
                .map(|r| r["result"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            answers(&r),
            [
                "not_found",
                "not_found",
                "already_consumed",
                "closed",
                "closed",
                "consumed",
                "consumed",
                "consumed",
                "consumed"
            ]
        );
        let news: Vec<(String, String)> = (1..=4)
            .rev()
            .map(|n| (dlv(n), "Consumed".to_owned()))
            .collect();
        assert_eq!(announced(&r.events), news);
        let detail = format!(
            "{} session {} epoch 1",
            who.credential_id().unwrap(),
            sess("bob")
        );
        for n in 1..=4 {
            let d = stored(&h, n);
            assert_eq!(state(&h, n), (DeliveryState::Consumed, false), "{n}");
            assert!(d.in_history && !d.exposed && !d.lease_open, "{n}");
            assert_eq!(audits(&h, n), ["message.consumed"], "{n}");
        }
        let details = h.service.store().audit_details();
        let consumed = details
            .iter()
            .filter(|a| format!("{a:?}").contains(&detail));
        assert_eq!(consumed.count(), 4, "{details:?}");
        assert_eq!(state(&h, 5).0, DeliveryState::Failed);
        assert_eq!(state(&h, 6).0, DeliveryState::Expired);
        assert_eq!(state(&h, 8).0, DeliveryState::Queued);

        // Again: nothing is left to change.
        let before = h.service.store().audit_view().len();
        let r = try_ack(&mut h, &who, &ids);
        let again = answers(&r);
        assert_eq!(&again[2..5], ["already_consumed", "closed", "closed"]);
        assert_eq!(&again[5..], ["already_consumed"; 4]);
        assert!(r.events.is_empty(), "{:?}", r.events);
        assert_eq!(h.service.store().audit_view().len(), before);
    }

    /// Unknown, to another member, sent by the member itself, or of another Swarm.
    fn not_found<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "carol", "queued", &json!({}));
        add(&mut f, 2, "alice", "handed_off", &json!({}));
        f["messages"][1]["from_member_id"] = json!("bob");
        // To the member with the same name in another Swarm.
        add(&mut f, 3, "bob", "handed_off", &json!({}));
        for rows in ["messages", "deliveries"] {
            f[rows][2]["message_id"]["swarm_id"] = json!(OTHER);
        }
        f["authority"][OTHER] = f["authority"][SWARM].clone();
        f["principals"]["operator"]["scopes"] = json!([SWARM, OTHER]);
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let mut elsewhere = seq(3);
        elsewhere["swarm_id"] = json!(OTHER);
        let mut frames = Vec::new();
        for id in [seq(1), seq(2), seq(9), elsewhere] {
            let r = try_ack(&mut h, &who, std::slice::from_ref(&id));
            assert!(r.events.is_empty());
            frames.push(ok(&r).to_string().replace(&id.to_string(), "ID"));
        }
        assert!(frames[0].contains("not_found"), "{frames:?}");
        assert!(frames.iter().all(|x| *x == frames[0]), "{frames:?}");
        assert_eq!(state(&h, 1).0, DeliveryState::Queued);
        assert_eq!(state(&h, 2).0, DeliveryState::HandedOff);
        assert_eq!(state(&h, 3).0, DeliveryState::HandedOff);
        assert!(!stored(&h, 1).exposed);
    }

    fn shapes<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let many = |n: u64| (1..=n).map(seq).collect::<Vec<_>>();
        for p in [
            json!({}),
            json!({"message_ids": []}),
            json!({"message_ids": many(65)}),
            json!({"message_ids": [seq(1), seq(2), seq(1)]}),
            json!({"message_ids": [seq(1)], "swarm_id": SWARM}),
            json!({"message_ids": [seq(0)]}),
        ] {
            let r = h.call(&who, "message.ack", &p);
            assert_eq!(r.code(), Some("invalid_params"), "{p}");
            assert_eq!(state(&h, 1).0, DeliveryState::Queued, "{p}");
        }
        let results = ack(&mut h, &who, &(1..=64).collect::<Vec<_>>());
        assert_eq!((results.len(), results[0].as_str()), (64, "consumed"));
    }

    fn roles<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        for who in ["driver", "operator"] {
            let p = json!({"message_ids": [seq(1)]});
            let r = call(&mut h, who, "message.ack", &p);
            assert_eq!(r.code(), Some("forbidden"), "{who}");
        }
        assert_eq!(state(&h, 1).0, DeliveryState::Queued);
    }

    /// Before the timer has run. A deadline settles only what waits in the queue and
    /// what is stranded; the rest was handed over and can still be acknowledged.
    fn deadlines<S: FixtureStore>() {
        let mut f = fixture();
        let past = NOW + 1_000;
        let extra = |v: Value| {
            let mut v = v;
            v["expires_at_utc_ms"] = json!(past);
            v
        };
        add(&mut f, 1, "bob", "queued", &extra(json!({})));
        let bound = json!({"lease_epoch": 1, "lease_holder": "driver",
            "outcome_unknown": true});
        add(&mut f, 2, "bob", "queued", &extra(bound));
        add(&mut f, 3, "bob", "dispatching", &extra(json!({})));
        add(&mut f, 4, "bob", "handed_off", &extra(json!({})));
        let unknown = json!({"outcome_unknown": true});
        add(&mut f, 5, "bob", "uncertain", &extra(unknown));
        let mark = json!({"outcome_unknown": true, "stranded": true});
        add(&mut f, 6, "bob", "uncertain", &extra(mark));
        let ids: Vec<u64> = (1..=6).collect();
        for (wait, answers) in [
            (999, ["consumed"; 6]),
            (
                1_000,
                [
                    "closed", "consumed", "consumed", "consumed", "consumed", "closed",
                ],
            ),
        ] {
            let mut h = harness::<S>(&f);
            let who = bob(&mut h);
            h.clock.advance(wait);
            assert_eq!(ack(&mut h, &who, &ids), answers, "{wait}");
            if wait < 1_000 {
                continue;
            }
            assert_eq!(state(&h, 1), (DeliveryState::Expired, false));
            assert!(!stored(&h, 1).exposed);
            assert_eq!(audits(&h, 1), ["delivery.deadline"]);
            assert_eq!(state(&h, 2), (DeliveryState::Consumed, true));
            assert_eq!(audits(&h, 2), ["delivery.deadline", "message.consumed"]);
            assert_eq!(state(&h, 6), (DeliveryState::Expired, true));
            assert_eq!(audits(&h, 6), ["delivery.deadline"]);
            // The timer has nothing left to do.
            assert_eq!(h.tick().unwrap(), []);
        }
    }

    /// Only a `queued` delivery that is not in the member's history is checked. One that a driver
    /// gave back (6) is there, although the kernel showed it to nobody.
    fn revoked<S: FixtureStore>() {
        let mut f = revoking();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "queued", &json!({"exposed": true}));
        for (n, s) in (3..).zip(["dispatching", "handed_off", "uncertain"]) {
            add(&mut f, n, "bob", s, &json!({}));
        }
        let given_back = json!({"in_history": true, "lease_epoch": 1});
        add(&mut f, 6, "bob", "queued", &given_back);
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let answers = ack(&mut h, &who, &[1, 2, 3, 4, 5, 6]);
        assert_eq!(answers[0], "closed");
        assert_eq!(answers[1..], ["consumed"; 5]);
        assert_eq!(state(&h, 1), (DeliveryState::Expired, false));
        assert!(!stored(&h, 1).exposed);
        assert_eq!(audits(&h, 1), ["delivery.authorization_lost"]);
        assert_eq!(ack(&mut h, &who, &[1]), ["closed"]);
    }

    fn deadline_then_authorization<S: FixtureStore>() {
        let mut f = revoking();
        let past = json!({"expires_at_utc_ms": NOW});
        add(&mut f, 1, "bob", "queued", &past);
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        assert_eq!(ack(&mut h, &who, &[1]), ["closed"]);
        assert_eq!(audits(&h, 1), ["delivery.deadline"]);
    }

    /// The mark and the recorded domain stay, and the late report of the old driver
    /// meets the terminal rule.
    fn stranded<S: FixtureStore>() {
        let mut f = fixture();
        let mark = json!({"outcome_unknown": true, "stranded": true, "driver_epoch": 1});
        add(&mut f, 1, "bob", "uncertain", &mark);
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let before = stored(&h, 1);
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        let d = stored(&h, 1);
        assert_eq!(state(&h, 1), (DeliveryState::Consumed, true));
        assert_eq!(d.domain, before.domain);
        h.clock.advance(2 * HOUR);
        assert_eq!(h.tick().unwrap(), []);
        assert_eq!(stored(&h, 1), d);
        let late = report(&mut h, 1, &json!({"kind": "handed_off"}));
        assert_eq!(ok(&late)["state"], "consumed");
    }

    /// Lead #417 item 4, with room for one session: the message may still reach the
    /// harness, so the slot is free only when the driver says so.
    fn cap<S: FixtureStore>() {
        let refused = json!({"kind": "refused", "retryable": false, "reason": "r"});
        for (outcome, code) in [
            (json!({"kind": "handed_off"}), None),
            (refused, Some("conflict")),
        ] {
            let mut f = fixture();
            f["policy"]["concurrency"]["pools"]["codex"] = json!(1);
            add(&mut f, 1, "bob", "queued", &json!({}));
            add(&mut f, 2, "carol", "queued", &json!({}));
            let mut h = harness::<S>(&f);
            let who = bob(&mut h);
            assert_eq!(lease(&mut h), [dlv(1)]);
            assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
            assert_eq!(lease(&mut h), [""; 0]);
            assert_eq!(report(&mut h, 1, &outcome).code(), code);
            assert_eq!(lease(&mut h), [""; 0]);
            idle(&mut h);
            assert_eq!(lease(&mut h), [dlv(2)]);
        }
    }

    /// The hold is the leased session's, never its successor's (Lead #224 B1). Nor is
    /// there one for a message that was not on its way.
    fn replaced<S: FixtureStore>() {
        let mut f = fixture();
        f["policy"]["concurrency"]["pools"]["codex"] = json!(1);
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "carol", "queued", &json!({}));
        let intent = "int_0123456789ABCDEFGHJKMNPQRS";
        let digest = |byte: &str| format!("sha256:{}", byte.repeat(32));
        f["intents"] = json!([{"intent_id": intent, "kind": "reset", "member_id": "bob",
            "origin": "apply", "replay_key": "rk", "state": "dispatching",
            "lease_epoch": 1, "driver_epoch": 1, "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"),
            "expected_session": {"session_id": sess("bob"), "epoch": 1}}]);
        let mut h = harness::<S>(&f);
        assert_eq!(lease(&mut h), [dlv(1)]);
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "intent_id": intent,
            "binding": {"kind": "paseo", "handle": "next"}, "operation_id": "bind"});
        let bound = call(&mut h, "driver", "session.bind", &p);
        let next = ok(&bound)["session"].clone();
        let p = json!({"swarm_id": SWARM, "session": next});
        let issued = ok(&call(&mut h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut who = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        who.credential_epoch = next["epoch"].as_u64();
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        assert_eq!(lease(&mut h), [dlv(2)]);

        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        assert_eq!(lease(&mut h), [dlv(2)]);
    }

    /// The run after a handoff is over when the driver says so, and an acknowledgement
    /// that comes later starts none.
    fn finished<S: FixtureStore>() {
        let mut f = fixture();
        f["policy"]["concurrency"]["pools"]["codex"] = json!(1);
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "carol", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        assert_eq!(lease(&mut h), [dlv(1)]);
        ok(&report(&mut h, 1, &json!({"kind": "handed_off"})));
        idle(&mut h);
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        assert_eq!(lease(&mut h), [dlv(2)]);
    }

    /// The driver reports that bob's session is idle.
    fn idle<S: FixtureStore>(h: &mut Harness<S>) {
        let p = json!({"sessions": [{"state": "idle",
            "session": {"session_id": sess("bob"), "epoch": 1}}]});
        ok(&call(h, "driver", "driver.occupancy", &p));
    }

    /// The driver was told about the second message when it could not lease it yet.
    fn wakes<S: FixtureStore>() {
        for next in ["queued", "failed"] {
            let mut f = fixture();
            add(&mut f, 1, "bob", "queued", &json!({}));
            add(&mut f, 2, "bob", next, &json!({}));
            let mut h = harness::<S>(&f);
            let who = bob(&mut h);
            assert_eq!(lease(&mut h), [dlv(1)]);
            h.clock.advance(1_000);
            h.tick().unwrap();
            h.clock.advance(1_000);
            let r = try_ack(&mut h, &who, &[seq(1)]);
            ok(&r);
            let hints = r
                .events
                .iter()
                .filter(|e| matches!(e, Event::DeliveryAvailable { .. }))
                .count();
            assert_eq!(hints, usize::from(next == "queued"), "{:?}", r.events);
        }
    }

    /// The time of a message to a member that cannot work stands still (SPEC §14.15);
    /// an acknowledged one waits for nothing.
    fn held<S: FixtureStore>() {
        let mut f = fixture();
        let end = NOW + 24 * HOUR;
        let hold = json!({"expires_at_utc_ms": end, "hard_end_ms": end,
            "held_remaining_ms": HOUR});
        add(&mut f, 1, "bob", "queued", &hold);
        add(&mut f, 2, "bob", "queued", &hold);
        f["availability"] = json!({"bob": {"state": "unavailable"}});
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        h.clock.advance(2 * HOUR);
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        let d = stored(&h, 1);
        assert_eq!(d.status.state, DeliveryState::Consumed);
        assert!(!d.deadline().is_held(), "{d:?}");
        // The member still cannot work, and the other message still waits.
        assert!(stored(&h, 2).deadline().is_held());
        assert_eq!(lease(&mut h), [""; 0]);
    }

    fn resolve<S: FixtureStore>() {
        let mut f = fixture();
        add(
            &mut f,
            1,
            "bob",
            "uncertain",
            &json!({"outcome_unknown": true}),
        );
        let resolve = |action: &str| {
            json!({"swarm_id": SWARM, "delivery_id": dlv(1), "action": action,
                "operation_id": action})
        };
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        let d = stored(&h, 1);
        for action in ["abandon", "requeue"] {
            let p = resolve(action);
            h.approve("operator", "delivery.resolve", &p).unwrap();
            let r = call(&mut h, "operator", "delivery.resolve", &p);
            assert_eq!(r.code(), Some("conflict"), "{action}");
        }
        assert_eq!(stored(&h, 1), d);
    }

    /// What the `message.state` events say beside the state: `outcome_unknown`, `exposed`.
    fn marks(events: &[Event]) -> Vec<(bool, bool)> {
        let of = |e: &Event| match e {
            Event::MessageState { params, .. } => Some((params.outcome_unknown, params.exposed)),
            _ => None,
        };
        events.iter().filter_map(of).collect()
    }

    fn canceling(n: u64) -> Value {
        json!({"swarm_id": SWARM, "delivery_id": dlv(n), "action": "cancel",
            "operation_id": format!("cancel-{n}")})
    }

    /// Without an approval, also from an operator with a passphrase, and whatever the policy
    /// says of the members. The answer, the record and the event say when the recipient may
    /// have read it, and that an earlier attempt may have delivered it.
    fn cancel<S: FixtureStore>() {
        let mut f = fixture();
        f["passphrases"] = json!(["operator"]);
        let hold = json!({"exposed": true, "outcome_unknown": true, "lease_epoch": 1});
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "queued", &json!({"exposed": true}));
        add(&mut f, 3, "bob", "queued", &hold);
        add(&mut f, 4, "bob", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        for (n, exposed, unknown) in [(1, false, false), (2, true, false), (3, true, true)] {
            let r = call(&mut h, "operator", "delivery.resolve", &canceling(n));
            let mut answer = json!({"state": "expired"});
            if exposed {
                answer["exposed"] = json!(true);
            }
            if unknown {
                answer["outcome_unknown"] = json!(true);
            }
            assert_eq!(ok(&r), answer, "{n}");
            assert_eq!(announced(&r.events), [(dlv(n), "Expired".to_owned())]);
            assert_eq!(marks(&r.events), [(unknown, exposed)], "{n}");
            assert_eq!(state(&h, n), (DeliveryState::Expired, unknown));
            assert_eq!(audits(&h, n).last().unwrap(), "delivery.resolved");
            let p = json!({"message_id": seq(n)});
            let record = ok(&call(&mut h, "operator", "message.get", &p));
            let d = &record["message"]["delivery"];
            assert_eq!(d["outcome_unknown"], json!(unknown), "{n}");
            assert_eq!(d.get("exposed").is_some(), exposed, "{n}");
            // The same call says the same, and a second one finds nothing that waits.
            let again = call(&mut h, "operator", "delivery.resolve", &canceling(n));
            assert_eq!((ok(&again), again.events.len()), (answer, 0));
            let mut second = canceling(n);
            second["operation_id"] = json!("second");
            let r = call(&mut h, "operator", "delivery.resolve", &second);
            assert_eq!(r.code(), Some("conflict"));
        }
        // The recipient is not told of it any more, and only the last one goes out.
        assert_eq!(
            ack(&mut h, &who, &[1, 2, 3]),
            ["closed", "closed", "closed"]
        );
        assert_eq!(lease(&mut h), [dlv(4)]);
    }

    fn cancel_refused<S: FixtureStore>() {
        let mut f = fixture();
        f["passphrases"] = json!(["operator"]);
        add(
            &mut f,
            1,
            "bob",
            "uncertain",
            &json!({"outcome_unknown": true}),
        );
        add(&mut f, 2, "carol", "queued", &json!({}));
        add(&mut f, 3, "alice", "consumed", &json!({}));
        let mut h = harness::<S>(&f);
        // The driver was faster.
        assert_eq!(lease(&mut h), [dlv(2)]);
        for n in 1..=3 {
            let before = stored(&h, n);
            let r = call(&mut h, "operator", "delivery.resolve", &canceling(n));
            assert_eq!((r.code(), r.events.len()), (Some("conflict"), 0), "{n}");
            assert_eq!(stored(&h, n), before);
        }
        let r = call(&mut h, "operator", "delivery.resolve", &canceling(9));
        assert_eq!(r.code(), Some("not_found"));
        let r = call(&mut h, "driver", "delivery.resolve", &canceling(2));
        assert_eq!(r.code(), Some("forbidden"));
        let mut twice = canceling(2);
        twice["accept_duplicate"] = json!(true);
        let r = call(&mut h, "operator", "delivery.resolve", &twice);
        assert_eq!(r.code(), Some("invalid_params"));
        // The other two actions keep their approval.
        for action in ["abandon", "requeue"] {
            let mut p = canceling(1);
            p["action"] = json!(action);
            let r = call(&mut h, "operator", "delivery.resolve", &p);
            assert!(
                String::from_utf8_lossy(&r.raw).contains("approval_required"),
                "{action}"
            );
        }
        // An abandoned one is `failed`, and the recipient may have read it all the same: the
        // mark of the unknown end says so, and `exposed` is only in the event.
        let mut p = canceling(1);
        p["action"] = json!("abandon");
        h.approve("operator", "delivery.resolve", &p).unwrap();
        let r = call(&mut h, "operator", "delivery.resolve", &p);
        assert_eq!(ok(&r), json!({"state": "failed", "outcome_unknown": true}));
        assert_eq!(announced(&r.events), [(dlv(1), "Failed".to_owned())]);
        assert_eq!(marks(&r.events)[0], (true, false));
        let record = ok(&call(
            &mut h,
            "operator",
            "message.get",
            &json!({"message_id": seq(1)}),
        ));
        let delivery = &record["message"]["delivery"];
        assert_eq!(delivery["outcome_unknown"], json!(true));
        assert_eq!(delivery.get("exposed"), None);
    }

    /// Lead #417 item 5: the frozen manifest keeps what it says, and the commit takes
    /// an acknowledged item as settled, before the drain ends.
    fn drain<S: FixtureStore>() {
        let begin = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": 600_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "queued", &json!({}));
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "paseo.swarm.mode.begin", "swarm_id": SWARM, "operation_id": "begin",
            "request": {"method": "paseo.swarm.mode.begin", "params": begin}}]);
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let begun = ok(&call(&mut h, "operator", "paseo.swarm.mode.begin", &begin));
        assert_eq!(begun["manifest_count"], 2);
        let transition = begun["transition_id"].clone();
        let p = json!({"swarm_id": SWARM, "transition_id": transition});
        // What the switch froze, without the states of now that the items show beside it.
        let frozen = |h: &mut Harness<S>| {
            let mut m = ok(&call(h, "operator", "paseo.swarm.mode.manifest", &p));
            for item in m["items"].as_array_mut().unwrap() {
                let item = item.as_object_mut().unwrap();
                item.retain(|k, _| !["state", "outcome_unknown"].contains(&k.as_str()));
            }
            m
        };
        let before = frozen(&mut h);
        let commit = json!({"operation_id": "commit", "transition_id": transition});
        let early = call(&mut h, "operator", "paseo.swarm.mode.commit", &commit);
        assert!(String::from_utf8_lossy(&early.raw).contains("drain_pending"));

        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        assert_eq!(lease(&mut h), [dlv(2)]);
        assert_eq!(ack(&mut h, &who, &[2]), ["consumed"]);
        assert_eq!(frozen(&mut h), before);
        let done = ok(&call(
            &mut h,
            "operator",
            "paseo.swarm.mode.commit",
            &commit,
        ));
        assert_eq!(done["settled"], json!([]), "{done}");
        for n in [1, 2] {
            assert_eq!(state(&h, n).0, DeliveryState::Consumed);
        }
        // The credential ended with the kernel's authority.
        let r = try_ack(&mut h, &who, &[seq(1)]);
        assert_eq!(r.code(), Some("unauthenticated"));
    }
    /// A client takes a `conflict` without a reason for "this key belongs to another message"
    /// and sends once under a new key (SPEC §15.15). So a session gets one for nothing else.
    fn conflicts<S: FixtureStore>() {
        let begin = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": 600_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let mut f = fixture();
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "paseo.swarm.mode.begin", "swarm_id": SWARM, "operation_id": "begin",
            "request": {"method": "paseo.swarm.mode.begin", "params": begin}}]);
        let mut h = harness::<S>(&f);
        let p = json!({"swarm_id": SWARM, "session": {"session_id": sess("bob"), "epoch": 1}});
        let issued = ok(&call(&mut h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut who = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        who.credential_epoch = Some(1);
        let note = |to: &str, body: &str, key: &str| {
            json!({"to": to, "thread_id": "t", "summary": "s", "body": body,
                "idempotency_key": key})
        };
        // The code and the reason of every call that a kernel can refuse now.
        let every = |h: &mut Harness<S>| -> Vec<(Option<String>, Option<String>)> {
            let mut unknown = note("alice", "x", "reply");
            unknown["reply_to"] = seq(99);
            [
                note("alice", "one", "key"),
                note("alice", "two", "key"),
                note("alice", "three", "other"),
                note("nobody", "x", "nobody"),
                note("bob", "x", "self"),
                unknown,
            ]
            .iter()
            .map(|p| {
                let r = h.call(&who, "message.send", p);
                let r: Value = serde_json::from_slice(&r.raw).unwrap();
                let text = |v: &Value| v.as_str().map(str::to_owned);
                (
                    text(&r["error"]["code"]),
                    text(&r["error"]["data"]["reason"]),
                )
            })
            .collect()
        };
        let own =
            |code: &str, reason: Option<&str>| (Some(code.to_owned()), reason.map(str::to_owned));
        let refused = [
            own("not_found", None),
            own("invalid_params", None),
            own("not_found", None),
        ];
        let served = [(None, None), own("conflict", None), (None, None)];
        assert_eq!(every(&mut h), [&served[..], &refused[..]].concat());
        // While a switch drains, nothing new is taken, and the refusal has its reason.
        let begun = ok(&call(&mut h, "operator", "paseo.swarm.mode.begin", &begin));
        let draining = every(&mut h);
        let reason = own("conflict", Some("transition_in_progress"));
        assert!(draining.contains(&reason), "{draining:?}");
        for got in &draining {
            assert_ne!(*got, own("conflict", None), "{draining:?}");
        }
        // After it the credential is over.
        h.clock.advance(600_000);
        h.tick().unwrap();
        let commit = json!({"operation_id": "commit", "transition_id": begun["transition_id"]});
        ok(&call(
            &mut h,
            "operator",
            "paseo.swarm.mode.commit",
            &commit,
        ));
        assert_eq!(every(&mut h), vec![own("unauthenticated", None); 6]);
    }
}
