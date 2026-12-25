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

    /// In `quiet`, alice may send nothing: what she has sent and nobody saw loses its
    /// authorization.
    fn policy(created: bool, quiet: bool) -> Value {
        let members: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                let role = if quiet && *m == "alice" { "q" } else { "w" };
                let pool = if created { "pool" } else { "provider" };
                json!({"member_id": m, "role_id": role, pool: "codex"})
            })
            .collect();
        let limits = if created { "pools" } else { "per_provider" };
        json!({"format": if created { 2 } else { 1 }, "orchestrator_member_id": "alice",
            "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]},
                {"role_id": "q", "grants": []}],
            "members": members,
            "concurrency": {limits: {"codex": 4}, "expiry_minutes": 5}})
    }

    /// A Swarm that the kernel `created`, or one that was registered. Only in the first can the
    /// operator open a session.
    fn harness<St: FixtureStore>(created: bool) -> Harness<St> {
        let sessions: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                json!({"session_id": session(m)["session_id"], "member_id": m,
                    "driver_id": DRV, "epoch": 1})
            })
            .collect();
        let mut authority = json!({"authority": "kernel", "native_mode": "off"});
        if created {
            authority["origin"] = json!("created");
        } else {
            authority["mode_revision"] = json!(1);
        }
        authority_harness::<St>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(created, false),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: authority},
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
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: at,
            expires_at: WallMs(at.0.wrapping_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
        call(h, "operator", method, p)
    }

    /// The driver says that the session of `member` has ended.
    fn end<St: FixtureStore>(h: &mut Harness<St>, member: &str) -> Response {
        let p = json!({"swarm_id": SWARM, "session": session(member), "reason": "exited",
            "operation_id": "end"});
        call(h, "driver", "session.end", &p)
    }

    /// The operator replaces the session of `member` with one that only pulls.
    fn open<St: FixtureStore>(h: &mut Harness<St>, n: u8, member: &str) -> Response {
        let p = json!({"swarm_id": SWARM, "member_id": member, "credential": {},
            "expected_session": session(member), "operation_id": "open"});
        approved(h, n, "session.open", &p)
    }

    fn ledger<St: FixtureStore>(h: &Harness<St>) -> BTreeMap<u64, DeliveryRecord> {
        let all = h.service.store().deliveries_in(&h.swarm, &S::ALL).unwrap();
        all.into_iter()
            .map(|d| (d.message_id.origin_seq.get(), d))
            .collect()
    }

    /// The members that got a newly `queued` delivery between two ledgers, or one that went
    /// from `queued` to `uncertain`, whatever caused it. A higher lease epoch says that a
    /// delivery was `queued` in between.
    fn queued_again(
        was: &BTreeMap<u64, DeliveryRecord>,
        is: &BTreeMap<u64, DeliveryRecord>,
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
                // It may have been missing from a listing, and is listed again (H1-5-I1).
                Some(_) if d.status.state == S::Uncertain => out.push((to, "to uncertain")),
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
    /// `queued` delivery or one that went from `queued` to `uncertain`, now or as soon as
    /// 100 ms have passed since its last one.
    fn histories<St: FixtureStore>() {
        let mut met: BTreeMap<String, usize> = BTreeMap::new();
        let mut count = |what: &str| {
            let n = met.entry(what.to_owned()).or_default();
            *n = n.wrapping_add(1);
        };
        for seed in 1..=40_u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let created = seed.is_multiple_of(2);
            let mut h = harness::<St>(created);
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

            let (mut quiet, mut revision, mut next) = (false, 1, None);
            // Carol's session ends once, or the operator replaces it, soon after a requeue.
            let mut stays = true;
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
                let any = [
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
                    "requeue",
                    "inbox",
                    "policy",
                ][dice.roll(17)];
                let planned = next.is_some();
                let kind = next.take().unwrap_or(any);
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
                        let mut all = vec![idle("bob")];
                        all.extend(stays.then(|| idle("carol")));
                        let p = json!({"sessions": all});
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
                        // Often the sender is muted next, and bob looks before anybody else.
                        next = (dice.roll(2) == 0).then_some("policy");
                        let carols = was.values().any(|d| {
                            d.delivery_id.to_string() == l[0] && d.recipient.to_string() == "carol"
                        });
                        if stays && carols && step > 50 {
                            next = Some(if created { "open" } else { "end" });
                        }
                        approved(&mut h, step, "delivery.resolve", &p).events
                    }
                    "inbox" => {
                        let r =
                            h.call_at(&bob, "0.4".parse().unwrap(), "message.inbox", &json!({}));
                        assert!(r.ok().is_some(), "{:?}", r.code());
                        r.events
                    }
                    "policy" => {
                        quiet = planned || (!quiet && dice.roll(2) == 0);
                        next = quiet.then_some("inbox");
                        let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                            "digest": format!("sha256:{}", "ab".repeat(32)), "plan": [],
                            "policy": policy(created, quiet), "operation_id": format!("p{step}")});
                        let r = approved(&mut h, step, "policy.commit", &p);
                        assert!(r.ok().is_some(), "{:?}", r.code());
                        revision = u64::wrapping_add(revision, 1);
                        r.events
                    }
                    "end" => {
                        stays = false;
                        let r = end(&mut h, "carol");
                        assert!(r.ok().is_some(), "{:?}", r.code());
                        r.events
                    }
                    "open" => {
                        stays = false;
                        let r = open(&mut h, step, "carol");
                        assert!(r.ok().is_some(), "{:?}", r.code());
                        r.events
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
                            .advance([1, 40, 99, 100, 5_000, 61_000, 240_000][dice.roll(7)]);
                        h.tick().unwrap()
                    }
                };
                count(kind);
                let is = ledger(&h);
                for (id, d) in &is {
                    let before = was.get(id).map(|w| (w.status.state, w.domain.stranded));
                    if d.domain.stranded && before != Some((d.status.state, true)) {
                        let before = before.map_or("none", |(s, _)| s.as_str());
                        count(&format!(
                            "stranded: {before} to {}",
                            d.status.state.as_str()
                        ));
                    }
                }
                for (to, from) in queued_again(&was, &is) {
                    count(&format!("queued: {from}"));
                    if from == "to uncertain" {
                        count(&format!("to uncertain by {kind}"));
                    }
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
        for way in ["time", "lease", "inbox"] {
            let n = met.get(&format!("to uncertain by {way}")).copied();
            assert!(n > Some(4), "{way}: {met:?}");
        }
        // Changes of a stranded delivery with a hint, and without one.
        let by = |way: &str| met.get(&format!("to uncertain by {way}")).copied();
        assert!(by("end") > Some(2) && by("open") > Some(2), "{met:?}");
        for change in ["queued to uncertain", "uncertain to expired"] {
            let n = met.get(&format!("stranded: {change}")).copied();
            assert!(n > Some(4), "{change}: {met:?}");
        }
        assert!(met["held back"] > 20 && met["hint"] > 100, "{met:?}");
    }

    /// One delivery to bob, in a ledger where nothing else waits. By the timer, a lease, a
    /// listing or a change of bob's session it leaves `queued`: for `uncertain` bob gets a hint
    /// and his driver none, and for `expired` nobody gets one. An acknowledgement after the
    /// deadline makes it `consumed` in one change, without a hint.
    fn leaves_queued<St: FixtureStore>() {
        for (way, unknown) in ["time", "lease", "inbox", "end", "open", "late ack"]
            .into_iter()
            .flat_map(|w| [(w, true), (w, false)])
        {
            let created = way == "open" || way == "lease";
            let mut h = harness::<St>(created);
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach"});
            assert!(call(&mut h, "driver", "driver.attach", &p).ok().is_some());
            let p = json!({"swarm_id": SWARM, "session": session("bob")});
            let issued = call(&mut h, "driver", "session.credential.issue", &p);
            let id = issued.ok().unwrap()["credential_id"].clone();
            let (id, swarm) = (id.as_str().unwrap().parse(), SWARM.parse());
            let mut bob = Caller::session(id.unwrap(), swarm.unwrap()).on(ConnectionId(9));
            bob.credential_epoch = Some(1);
            let p = json!({"swarm_id": SWARM, "from": session("alice"), "to": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k"});
            assert!(call(&mut h, "driver", "message.send", &p).ok().is_some());
            if unknown {
                let r = call(&mut h, "driver", "driver.lease", &json!({"max": 1}));
                let l = r.ok().unwrap()["leases"][0].clone();
                let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                    "outcome": {"kind": "uncertain", "reason": "r"}});
                assert!(call(&mut h, "driver", "driver.report", &p).ok().is_some());
                let p = json!({"swarm_id": SWARM, "delivery_id": l["delivery_id"],
                    "operation_id": "again", "action": "requeue", "accept_duplicate": true});
                let r = approved(&mut h, 1, "delivery.resolve", &p);
                assert!(r.ok().is_some(), "{:?}", r.code());
            }
            if ["lease", "inbox"].contains(&way) {
                let p = json!({"swarm_id": SWARM, "expected_revision": 1, "plan": [],
                    "digest": format!("sha256:{}", "ab".repeat(32)),
                    "policy": policy(created, true), "operation_id": "quiet"});
                assert!(approved(&mut h, 2, "policy.commit", &p).ok().is_some());
            }
            // Every hint so far is sent.
            h.clock.advance(1_000);
            h.tick().unwrap();
            h.clock.advance(1_000);
            assert!(h.tick().unwrap().is_empty());
            let state = |h: &Harness<St>| ledger(h).into_values().next().unwrap().status;
            assert_eq!(
                (state(&h).state, state(&h).outcome_unknown),
                (S::Queued, unknown),
                "{way}"
            );
            let mut events = match way {
                "time" => {
                    h.clock.advance(300_000);
                    h.tick().unwrap()
                }
                "lease" => call(&mut h, "driver", "driver.lease", &json!({"max": 1})).events,
                "end" => end(&mut h, "bob").events,
                "open" => open(&mut h, 3, "bob").events,
                "late ack" => {
                    h.clock.advance(300_000);
                    let id = ledger(&h).into_values().next().unwrap().message_id;
                    let p = json!({"message_ids": [{"swarm_id": SWARM,
                        "origin_node": id.origin_node.to_string(),
                        "origin_seq": id.origin_seq.get()}]});
                    h.call_at(&bob, "0.4".parse().unwrap(), "message.ack", &p)
                        .events
                }
                _ => {
                    let v = "0.4".parse().unwrap();
                    h.call_at(&bob, v, "message.inbox", &json!({})).events
                }
            };
            let after = match (way, unknown) {
                ("late ack", true) => S::Consumed,
                (_, true) => S::Uncertain,
                // Bound to no session, so no change of a session touches it.
                ("end" | "open", false) => S::Queued,
                (_, false) => S::Expired,
            };
            assert_eq!(state(&h).state, after, "{way}");
            // Nothing follows later either.
            h.clock.advance(1_000);
            events.extend(h.tick().unwrap());
            let want: &[&str] = if after == S::Uncertain { &["bob"] } else { &[] };
            assert_eq!(hints(&events), want, "{way} {unknown}");
            let pushed = |e: &Event| matches!(e, Event::DeliveryAvailable { .. });
            assert!(!events.iter().any(pushed), "{way} {unknown}: {events:?}");
            // The deadline ends a stranded delivery, and one that is still `queued`.
            if way == "end" || way == "open" {
                h.clock.advance(300_000);
                assert!(hints(&h.tick().unwrap()).is_empty(), "{way} {unknown}");
                assert_eq!(state(&h).state, S::Expired, "{way} {unknown}");
            }
        }
    }

    /// Changes of a stranded delivery that was not `queued` before: a loss of the session
    /// while the delivery is `uncertain`, the end of a lease after the session is lost, and the
    /// expiry that a late request finds. None of them sends a hint.
    fn silent_strands<St: FixtureStore>() {
        for (leased, way) in [
            (false, "end"),
            (false, "open"),
            (true, "end"),
            (true, "open"),
        ] {
            let mut h = harness::<St>(way == "open");
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach"});
            assert!(call(&mut h, "driver", "driver.attach", &p).ok().is_some());
            let p = json!({"swarm_id": SWARM, "from": session("alice"), "to": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k"});
            assert!(call(&mut h, "driver", "message.send", &p).ok().is_some());
            let lease = |h: &mut Harness<St>| {
                let r = call(h, "driver", "driver.lease", &json!({"max": 1}));
                r.ok().unwrap()["leases"][0].clone()
            };
            let report = |h: &mut Harness<St>, l: &Value, outcome: Value| {
                let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                    "outcome": outcome});
                call(h, "driver", "driver.report", &p)
            };
            let mut l = lease(&mut h);
            let r = report(&mut h, &l, json!({"kind": "uncertain", "reason": "r"}));
            assert!(r.ok().is_some(), "{:?}", r.code());
            if leased {
                let p = json!({"swarm_id": SWARM, "delivery_id": l["delivery_id"],
                    "operation_id": "again", "action": "requeue", "accept_duplicate": true});
                let r = approved(&mut h, 2, "delivery.resolve", &p);
                assert!(r.ok().is_some(), "{:?}", r.code());
                l = lease(&mut h);
            }
            // Every hint so far is sent.
            h.clock.advance(1_000);
            h.tick().unwrap();
            let state = |h: &Harness<St>| {
                let d = ledger(h).into_values().next().unwrap();
                (d.status.state, d.domain.stranded)
            };
            let r = match way {
                "end" => end(&mut h, "bob"),
                _ => open(&mut h, 1, "bob"),
            };
            assert!(r.ok().is_some(), "{:?}", r.code());
            let mut events = r.events;
            if leased {
                // Refused after the loss: it would be `queued` again, and is stranded instead.
                assert_eq!(state(&h), (S::Dispatching, false), "{way}");
                let r = report(
                    &mut h,
                    &l,
                    json!({"kind": "refused", "retryable": true, "reason": "r"}),
                );
                assert!(r.ok().is_some(), "{:?}", r.code());
                events.extend(r.events);
            }
            assert_eq!(state(&h), (S::Uncertain, true), "{leased} {way}");
            h.clock.advance(1_000);
            events.extend(h.tick().unwrap());
            assert!(hints(&events).is_empty(), "{leased} {way}: {events:?}");
            // The report finds the deadline before the timer does.
            h.clock.advance(300_000);
            let mut events = report(&mut h, &l, json!({"kind": "handed_off"})).events;
            assert_eq!(state(&h), (S::Expired, true), "{leased} {way}");
            h.clock.advance(1_000);
            events.extend(h.tick().unwrap());
            assert!(hints(&events).is_empty(), "{leased} {way}: {events:?}");
        }
    }

    #[test]
    fn a_strand_from_another_state_is_silent_sqlite() {
        silent_strands::<SqliteStore>();
    }

    #[test]
    fn a_strand_from_another_state_is_silent_memory() {
        silent_strands::<MemoryStore>();
    }

    #[test]
    fn a_delivery_that_leaves_queued_sqlite() {
        leaves_queued::<SqliteStore>();
    }

    #[test]
    fn a_delivery_that_leaves_queued_memory() {
        leaves_queued::<MemoryStore>();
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
