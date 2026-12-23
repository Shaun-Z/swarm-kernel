//! H1-5 group D, tests of the verifier (SPEC §15.9 "Events"): random histories over every
//! operation that can make a delivery `queued`, with the ledger as the oracle for
//! `inbox.available`. On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState as S;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock, DeliveryRecord, WallMs};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MEMBERS: [&str; 3] = ["alice", "bob", "carol"];

    /// Numbers that look random and are the same in every run.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0.checked_rem(u64::try_from(sides).unwrap()).unwrap()).unwrap()
        }
    }

    fn session(member: &str) -> Value {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"), "epoch": 1})
    }

    fn harness<St: FixtureStore>() -> Harness<St> {
        let sessions: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                json!({"session_id": session(m)["session_id"], "member_id": m,
                    "driver_id": DRV, "epoch": 1})
            })
            .collect();
        let members: Vec<Value> = MEMBERS
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "w", "provider": "codex"}))
            .collect();
        authority_harness::<St>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 5}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": sessions}))
        .unwrap()
    }

    fn call<St: FixtureStore>(h: &mut Harness<St>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call_at(&c, "0.4".parse().unwrap(), method, p)
    }

    /// `p` by the operator, with the terminal approval that it needs.
    fn approved<St: FixtureStore>(h: &mut Harness<St>, n: u8, method: &str, p: &Value) -> Response {
        let digest =
            swarm_kernel_proto::canonical::request_digest_bytes(method, p.as_object().unwrap())
                .unwrap();
        let at = h.clock.wall();
        let mut id = [0; 32];
        id[0] = n;
        let grant = Grant {
            grant_id: GrantId::from_bytes(id),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.into(),
            swarm: Some(h.swarm),
            operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
            request_digest: Some(digest),
            issued_at: at,
            expires_at: WallMs(at.0.wrapping_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
        call(h, "operator", method, p)
    }

    fn ledger<St: FixtureStore>(h: &Harness<St>) -> BTreeMap<String, DeliveryRecord> {
        let all = h.service.store().deliveries_in(&h.swarm, &S::ALL).unwrap();
        all.into_iter()
            .map(|d| (d.delivery_id.to_string(), d))
            .collect()
    }

    /// The members that got a newly `queued` delivery between two ledgers. A higher lease
    /// epoch says that a delivery was `queued` in between.
    fn queued_again(
        was: &BTreeMap<String, DeliveryRecord>,
        is: &BTreeMap<String, DeliveryRecord>,
    ) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        for (id, d) in is {
            let to = d.recipient.to_string();
            match was.get(id) {
                None => out.push((to, "admitted")),
                Some(w) if w.status.state != S::Queued => {
                    if d.status.state == S::Queued || d.lease_epoch > w.lease_epoch {
                        out.push((to, w.status.state.as_str()));
                    }
                }
                Some(w) if d.status.state == S::Queued && d.lease_epoch > w.lease_epoch => {
                    out.push((to, "leased and back"));
                }
                Some(_) => {}
            }
        }
        out
    }

    fn hints(events: &[Event]) -> Vec<String> {
        let mut all: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                Event::InboxAvailable { swarm, member } => {
                    assert_eq!(swarm.to_string(), SWARM);
                    Some(member.to_string())
                }
                _ => None,
            })
            .collect();
        all.sort();
        all
    }

    /// Exactly the hints that the ledger asks for: one for each member that got a newly
    /// `queued` delivery, now or as soon as 100 ms have passed since its last one.
    fn histories<St: FixtureStore>() {
        let mut met: BTreeMap<String, usize> = BTreeMap::new();
        let mut count = |what: &str| {
            let n = met.entry(what.to_owned()).or_default();
            *n = n.wrapping_add(1);
        };
        for seed in 1..=24_u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut h = harness::<St>();
            let mut generation = 1_u64;
            let mut attach = |h: &mut Harness<St>| {
                let p = json!({"swarm_id": SWARM, "worker_generation": generation,
                    "binding_kinds": ["paseo"], "operation_id": format!("attach{generation}")});
                generation = generation.wrapping_add(1);
                let r = call(h, "driver", "driver.attach", &p);
                assert!(r.ok().is_some(), "{:?}", r.code());
                r.events
            };
            assert!(hints(&attach(&mut h)).is_empty());
            let p = json!({"swarm_id": SWARM, "session": session("bob")});
            let issued = call(&mut h, "driver", "session.credential.issue", &p);
            let id = issued.ok().unwrap()["credential_id"].clone();
            let mut bob = Caller::session(
                id.as_str().unwrap().parse().unwrap(),
                SWARM.parse().unwrap(),
            )
            .on(ConnectionId(9));
            bob.credential_epoch = Some(1);

            let mut was = ledger(&h);
            // Of each member: the time of its last hint, and whether one is due.
            let mut last: BTreeMap<String, u64> = BTreeMap::new();
            let mut due: BTreeMap<String, bool> = BTreeMap::new();
            for step in 0..90_u8 {
                let of = |state: S| -> Vec<Value> {
                    was.values()
                        .filter(|d| d.status.state == state)
                        .map(|d| json!([d.delivery_id.to_string(), d.lease_epoch]))
                        .collect()
                };
                let pick = |dice: &mut Dice, all: &[Value]| {
                    (!all.is_empty()).then(|| all[dice.roll(all.len())].clone())
                };
                let kind = [
                    "send",
                    "send",
                    "lease",
                    "lease",
                    "report",
                    "report",
                    "evidence",
                    "requeue",
                    "attach",
                    "available",
                    "ack",
                    "time",
                    "time",
                    "time",
                ][dice.roll(14)];
                let events = match kind {
                    "send" => {
                        let to = MEMBERS[dice.roll(2).wrapping_add(1)];
                        // Sometimes the key of an earlier message: a duplicate.
                        let key = dice.roll(40);
                        let p = json!({"swarm_id": SWARM, "from": session("alice"), "to": to,
                            "thread_id": "t", "summary": "s", "body": "b",
                            "idempotency_key": format!("{to}{key}")});
                        call(&mut h, "driver", "message.send", &p).events
                    }
                    "lease" => call(&mut h, "driver", "driver.lease", &json!({"max": 3})).events,
                    "report" => {
                        let Some(l) = pick(&mut dice, &of(S::Dispatching)) else {
                            continue;
                        };
                        let outcome = [
                            json!({"kind": "handed_off"}),
                            json!({"kind": "refused", "retryable": true, "reason": "r"}),
                            json!({"kind": "refused", "retryable": true, "reason": "r"}),
                            json!({"kind": "uncertain", "reason": "r"}),
                        ][dice.roll(4)]
                        .clone();
                        let p =
                            json!({"delivery_id": l[0], "lease_epoch": l[1], "outcome": outcome});
                        let mut events = call(&mut h, "driver", "driver.report", &p).events;
                        let idle = |m: &str| json!({"state": "idle", "session": session(m)});
                        let p = json!({"sessions": [idle("bob"), idle("carol")]});
                        events.extend(call(&mut h, "driver", "driver.occupancy", &p).events);
                        events
                    }
                    "evidence" => {
                        let mut open = of(S::Dispatching);
                        open.extend(of(S::Uncertain));
                        let Some(l) = pick(&mut dice, &open) else {
                            continue;
                        };
                        let evidence = ["handed_off", "not_attempted", "not_attempted", "unknown"]
                            [dice.roll(4)];
                        let p = json!({"sessions": [], "deliveries": [{"delivery_id": l[0],
                            "lease_epoch": l[1], "evidence": evidence}]});
                        call(&mut h, "driver", "driver.reconcile", &p).events
                    }
                    "requeue" => {
                        let Some(l) = pick(&mut dice, &of(S::Uncertain)) else {
                            continue;
                        };
                        let p = json!({"swarm_id": SWARM, "delivery_id": l[0],
                            "operation_id": format!("r{step}"), "action": "requeue",
                            "accept_duplicate": true});
                        approved(&mut h, step, "delivery.resolve", &p).events
                    }
                    "attach" => attach(&mut h),
                    "available" => {
                        let state = ["available", "unavailable"][dice.roll(2)];
                        let mut p = json!({"swarm_id": SWARM, "session": session("bob"),
                            "state": state, "report_id": format!("a{step}")});
                        if state == "unavailable" {
                            p["reason"] = json!("usage_limit");
                        }
                        call(&mut h, "driver", "driver.availability", &p).events
                    }
                    "ack" => {
                        let mine: Vec<&DeliveryRecord> = was
                            .values()
                            .filter(|d| d.recipient.to_string() == "bob")
                            .collect();
                        if mine.is_empty() {
                            continue;
                        }
                        let id = mine[dice.roll(mine.len())].message_id;
                        let p = json!({"message_ids": [{"swarm_id": SWARM,
                            "origin_node": id.origin_node.to_string(), "origin_seq": id.origin_seq.get()}]});
                        h.call_at(&bob, "0.4".parse().unwrap(), "message.ack", &p)
                            .events
                    }
                    _ => {
                        h.clock
                            .advance([1, 40, 99, 100, 5_000, 61_000][dice.roll(6)]);
                        h.tick().unwrap()
                    }
                };
                count(kind);
                let is = ledger(&h);
                for (to, from) in queued_again(&was, &is) {
                    count(&format!("queued: {from}"));
                    due.insert(to, true);
                }
                let now = h.clock.wall().0;
                let mut want = Vec::new();
                for (to, due) in &mut due {
                    let free = last.get(to).is_none_or(|l| now >= l.saturating_add(100));
                    if *due && free {
                        *due = false;
                        last.insert(to.clone(), now);
                        want.push(to.clone());
                        count("hint");
                    } else if *due {
                        count("held back");
                    }
                }
                assert_eq!(hints(&events), want, "seed {seed} step {step} {kind}");
                was = is;
            }
        }
        println!("{met:?}");
        for what in ["admitted", "dispatching", "uncertain"] {
            let n = met.get(&format!("queued: {what}")).copied();
            assert!(n > Some(20), "{what}: {met:?}");
        }
        assert!(met["held back"] > 20 && met["hint"] > 100, "{met:?}");
    }

    #[test]
    fn the_ledger_and_the_hints_agree_sqlite() {
        histories::<SqliteStore>();
    }

    #[test]
    fn the_ledger_and_the_hints_agree_memory() {
        histories::<MemoryStore>();
    }
}
