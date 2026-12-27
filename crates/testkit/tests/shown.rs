//! The two marks of a delivery (SPEC §15.9): `in_history` says that its recipient can read the
//! message in its history, `exposed` that the kernel itself gave it to the recipient. Whoever
//! reads the ledger tells from `exposed` and `outcome_unknown` whether a message that is
//! `queued`, `expired` or `failed` may have arrived (§15.16). Random histories against a small
//! model, on both stores and without Paseo. Failed writes are in the store's
//! `inbox_failures.rs`.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::DeliveryRecord;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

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

    fn policy(members: &[Value]) -> Value {
        json!({"format": 2, "orchestrator_member_id": "carol",
            "roles": [{"role_id": "w",
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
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

    fn stored<S: FixtureStore>(h: &Harness<S>, n: u64) -> DeliveryRecord {
        let id = dlv(n).parse().unwrap();
        h.service.store().delivery(&id).unwrap().unwrap()
    }

    fn audits<S: FixtureStore>(h: &Harness<S>, n: u64) -> Vec<String> {
        let id = Some(dlv(n).parse().unwrap());
        let all = h.service.store().audit_view();
        all.into_iter()
            .filter(|a| a.2 == id)
            .map(|a| a.3.to_owned())
            .collect()
    }

    /// A new credential of `member`.
    fn agent<S: FixtureStore>(h: &mut Harness<S>, member: &str) -> Caller {
        let p = json!({"swarm_id": SWARM, "session": {"session_id": sess(member), "epoch": 1}});
        let issued = ok(&call(h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut who = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        who.credential_epoch = Some(1);
        who
    }

    /// Numbers that look random and are the same in every run.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.checked_rem(sides).unwrap()
        }

        /// From 1 to `sides`.
        fn up_to(&mut self, sides: u64) -> u64 {
            self.roll(sides).saturating_add(1)
        }
    }

    /// What the test knows of one message.
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    struct Known {
        in_history: bool,
        exposed: bool,
        /// The driver said that it arrived or that it may have, or it said nothing in time.
        by_driver: bool,
    }

    /// The numbers of the messages of a list.
    fn listed(list: &Value) -> Vec<u64> {
        let of = |m: &Value| {
            let m = m.get("message").unwrap_or(m);
            m["message_id"]["origin_seq"].as_u64().unwrap()
        };
        list.as_array().unwrap().iter().map(of).collect()
    }

    const MESSAGES: u64 = 6;

    /// How often each state was met with each answer to "may it have arrived?".
    type Met = BTreeMap<(String, bool), u32>;

    /// One history of 40 steps.
    fn history<S: FixtureStore>(seed: u64, met: &mut Met) {
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut f = fixture();
        for n in 1..=MESSAGES {
            add(&mut f, n, "bob", "queued", &json!({}));
        }
        let mut h = harness::<S>(&f);
        let bob = agent(&mut h, "bob");
        let alice = agent(&mut h, "alice");
        let mut known = BTreeMap::from_iter((1..=MESSAGES).map(|n| (n, Known::default())));
        let mut leases: Vec<(u64, u64)> = Vec::new();
        let viewer = |m: &str| json!({"session_id": sess(m), "epoch": 1});
        for step in 2..42 {
            let n = dice.up_to(MESSAGES);
            let limit = dice.up_to(4);
            let one = json!({"message_id": seq(n)});
            let list = json!({"swarm_id": SWARM, "limit": limit});
            let what = dice.roll(14);
            let at = format!("seed {seed} step {step} action {what} message {n}");
            match what {
                0 | 1 => {
                    let p = json!({"max": dice.up_to(2)});
                    let r = ok(&call(&mut h, "driver", "driver.lease", &p));
                    for l in r["leases"].as_array().unwrap() {
                        let n = l["message"]["message_id"]["origin_seq"].as_u64().unwrap();
                        leases.push((n, l["lease_epoch"].as_u64().unwrap()));
                        known.get_mut(&n).unwrap().in_history = true;
                    }
                }
                2..=4 if !leases.is_empty() => {
                    let (n, epoch) = leases.remove(0);
                    let (outcome, arrived) = match dice.roll(5) {
                        0 => (json!({"kind": "handed_off"}), true),
                        1 => (json!({"kind": "uncertain"}), true),
                        2 => (json!({"kind": "refused", "retryable": false}), false),
                        _ => (json!({"kind": "refused", "retryable": true}), false),
                    };
                    let p = json!({"delivery_id": dlv(n), "lease_epoch": epoch,
                        "outcome": outcome});
                    // A late one can be refused.
                    let r = call(&mut h, "driver", "driver.report", &p);
                    known.get_mut(&n).unwrap().by_driver |= arrived && r.code().is_none();
                }
                5 => {
                    let r = ok(&h.call(&bob, "message.inbox", &json!({"limit": limit})));
                    for n in listed(&r["items"]) {
                        let k = known.get_mut(&n).unwrap();
                        (k.in_history, k.exposed) = (true, true);
                    }
                }
                6 => {
                    let r = h.call(&bob, "message.get", &one);
                    let k = known.get_mut(&n).unwrap();
                    assert_eq!(r.code(), (!k.in_history).then_some("not_found"), "{at}");
                    k.exposed |= k.in_history;
                }
                7 => {
                    let r = ok(&h.call(&bob, "message.list", &list));
                    let page = listed(&r["messages"]);
                    let limit = usize::try_from(limit).unwrap();
                    let all = known.iter().filter(|(_, k)| k.in_history).map(|(n, _)| *n);
                    assert_eq!(page, all.take(limit).collect::<Vec<_>>(), "{at}");
                    for n in page {
                        known.get_mut(&n).unwrap().exposed = true;
                    }
                }
                8 => {
                    // Everybody else who reads marks nothing.
                    ok(&h.call(&alice, "message.get", &one));
                    ok(&h.call(&alice, "message.list", &list));
                    ok(&call(&mut h, "operator", "message.get", &one));
                    ok(&call(&mut h, "operator", "message.list", &list));
                    for member in ["alice", "bob"] {
                        for (method, p) in [("message.get", &one), ("message.list", &list)] {
                            let mut p = p.clone();
                            p["viewer"] = viewer(member);
                            ok(&call(&mut h, "driver", method, &p));
                        }
                    }
                }
                9 if dice.roll(3) == 0 => {
                    let p = json!({"message_ids": [seq(n)]});
                    let r = ok(&h.call(&bob, "message.ack", &p));
                    if r["results"][0]["result"] == "consumed" {
                        known.get_mut(&n).unwrap().in_history = true;
                    }
                }
                10 if dice.roll(3) == 0 => {
                    let p = json!({"swarm_id": SWARM, "delivery_id": dlv(n),
                        "action": "cancel", "operation_id": format!("cancel-{step}")});
                    call(&mut h, "operator", "delivery.resolve", &p);
                }
                13 => {
                    // The operator ends or repeats what is `uncertain`.
                    let requeue = dice.roll(2) == 0;
                    let mut p = json!({"swarm_id": SWARM, "delivery_id": dlv(n),
                        "action": if requeue { "requeue" } else { "abandon" },
                        "operation_id": format!("resolve-{step}")});
                    if requeue {
                        p["accept_duplicate"] = json!(true);
                    }
                    if stored(&h, n).status.state == DeliveryState::Uncertain {
                        h.approve("operator", "delivery.resolve", &p).unwrap();
                        call(&mut h, "operator", "delivery.resolve", &p);
                    }
                }
                11 => {
                    h.clock
                        .advance([1_000, 60_000, HOUR / 6][usize::try_from(dice.roll(3)).unwrap()]);
                    h.tick().unwrap();
                }
                12 if dice.roll(8) == 0 => {
                    h = h.restart().unwrap();
                    leases.clear();
                    let p = json!({"swarm_id": SWARM, "worker_generation": step,
                        "binding_kinds": ["paseo"], "operation_id": format!("attach-{step}")});
                    ok(&call(&mut h, "driver", "driver.attach", &p));
                }
                _ => {}
            }
            check(&mut h, &mut known, met, &at);
        }
    }

    /// The marks are those of the model, each was written once, and the rule of §15.16 tells
    /// for every message whether it may have arrived.
    fn check<S: FixtureStore>(
        h: &mut Harness<S>,
        known: &mut BTreeMap<u64, Known>,
        met: &mut Met,
        at: &str,
    ) {
        let all = ok(&call(
            h,
            "operator",
            "message.list",
            &json!({"swarm_id": SWARM}),
        ));
        assert_eq!(listed(&all["messages"]).len(), known.len(), "{at}");
        for m in all["messages"].as_array().unwrap() {
            let n = m["message_id"]["origin_seq"].as_u64().unwrap();
            let k = known.get_mut(&n).unwrap();
            let d = stored(h, n);
            // A lease that ran out without a report.
            k.by_driver |= d.status.state == DeliveryState::Uncertain;
            let marks = (d.in_history, d.exposed);
            assert_eq!(marks, (k.in_history, k.exposed), "{at}: {n} {m}");
            let written = audits(h, n);
            let written = written.iter().filter(|a| *a == "message.exposed").count();
            assert_eq!(written, usize::from(k.exposed), "{at}: {n}");
            let shown = &m["delivery"];
            let state = shown["state"].as_str().unwrap().to_owned();
            let times = met.entry((state, k.exposed || k.by_driver)).or_default();
            *times = times.saturating_add(1);
            if matches!(
                shown["state"].as_str().unwrap(),
                "queued" | "expired" | "failed"
            ) {
                let may = shown["exposed"] == true || shown["outcome_unknown"] == true;
                assert_eq!(may, k.exposed || k.by_driver, "{at}: {n} {m}");
            } else {
                assert_eq!(shown.get("exposed"), None, "{at}: {n} {m}");
            }
        }
    }

    fn histories<S: FixtureStore>(seeds: u64) {
        let mut met = BTreeMap::new();
        for seed in 1..=seeds {
            history::<S>(seed, &mut met);
        }
        for state in ["queued", "expired", "failed"] {
            for may in [false, true] {
                let times = met
                    .get(&(state.to_owned(), may))
                    .copied()
                    .unwrap_or_default();
                assert!(times >= 20, "{state} {may}: {met:?}");
            }
        }
    }

    /// A driver leases a message and never says what became of it. Whatever ends the message or
    /// lets it wait again, `outcome_unknown` says that it may have arrived.
    fn no_report<S: FixtureStore>(actions: &[&str], end: &str) {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        let leased = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 1})));
        assert_eq!(leased["leases"].as_array().unwrap().len(), 1, "{leased}");
        h.clock.advance(HOUR / 4);
        h.tick().unwrap();
        let mut told = vec!["uncertain"];
        told.resize(actions.len(), "queued");
        told.push(end);
        for (i, state) in told.into_iter().enumerate() {
            let p = json!({"message_id": seq(1)});
            let m = ok(&call(&mut h, "operator", "message.get", &p));
            let d = &m["message"]["delivery"];
            let want = (&json!(state), &json!(true), None);
            let got = (&d["state"], &d["outcome_unknown"], d.get("exposed"));
            assert_eq!(got, want, "{actions:?} {i}");
            let Some(action) = actions.get(i) else {
                return;
            };
            if *action == "wait" {
                h.clock.advance(2 * HOUR);
                h.tick().unwrap();
                continue;
            }
            let mut p = json!({"swarm_id": SWARM, "delivery_id": dlv(1), "action": action,
                "operation_id": format!("resolve-{i}")});
            if *action == "requeue" {
                p["accept_duplicate"] = json!(true);
            }
            h.approve("operator", "delivery.resolve", &p).unwrap();
            ok(&call(&mut h, "operator", "delivery.resolve", &p));
        }
    }

    #[test]
    fn a_lease_without_a_report_leaves_the_end_unknown() {
        for (actions, end) in [
            (&["requeue"][..], "queued"),
            (&["abandon"], "failed"),
            (&["requeue", "cancel"], "expired"),
            // A deadline does not end what may have arrived (SPEC §8).
            (&["requeue", "wait"], "uncertain"),
        ] {
            no_report::<MemoryStore>(actions, end);
            no_report::<SqliteStore>(actions, end);
        }
    }

    #[test]
    fn the_marks_say_who_gave_a_message_out_memory() {
        histories::<MemoryStore>(200);
    }

    #[test]
    fn the_marks_say_who_gave_a_message_out_sqlite() {
        histories::<SqliteStore>(60);
    }
}
