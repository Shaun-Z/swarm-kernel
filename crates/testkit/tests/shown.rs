//! The two marks of a delivery (SPEC §15.9): `in_history` says that its recipient can read the
//! message in its history, `exposed` that the kernel itself gave it to the recipient. Whoever
//! reads the ledger tells from `exposed` and `outcome_unknown` whether a message that is
//! `queued`, `expired` or `failed` may have arrived (§15.16). Random histories against a small
//! model, on both stores and without Paseo. Failed writes are in the store's
//! `inbox_failures.rs`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::{Clock as _, DeliveryRecord};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::handback::DOWNGRADE_METHOD;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{OfflineCheck, OfflineRequest};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM, offline_downgrade};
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
    /// lets it wait again, `outcome_unknown` says that it may have arrived: in the message, and
    /// in each answer of `delivery.resolve` (SPEC §7.1), also when the call is repeated or
    /// looked up. `exposed`: the inbox had shown it before. `steps`: what happens then, and the
    /// state after it.
    fn no_report<S: FixtureStore>(idempotent: bool, exposed: bool, steps: &[(&str, &str)]) {
        let mut f = fixture();
        if idempotent {
            let has = &mut f["principals"]["driver"]["capabilities"];
            has.as_array_mut()
                .unwrap()
                .push(json!("idempotent_deliver"));
        }
        add(&mut f, 1, "bob", "queued", &json!({"exposed": exposed}));
        let mut h = harness::<S>(&f);
        let leased = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 1})));
        assert_eq!(leased["leases"].as_array().unwrap().len(), 1, "{leased}");
        h.clock.advance(HOUR / 4);
        h.tick().unwrap();
        let first = if idempotent { "queued" } else { "uncertain" };
        for (i, (step, state)) in [("lapse", first)].iter().chain(steps).enumerate() {
            let at = format!("{idempotent} {exposed} {steps:?} {i}");
            // `uncertain` says enough without it.
            let shown = (exposed && *state != "uncertain").then_some(json!(true));
            match *step {
                "lapse" => {}
                "wait" => {
                    h.clock.advance(2 * HOUR);
                    h.tick().unwrap();
                }
                action => {
                    let operation = format!("resolve-{i}");
                    let mut p = json!({"swarm_id": SWARM, "delivery_id": dlv(1),
                        "action": action, "operation_id": operation});
                    if action == "requeue" && !idempotent {
                        p["accept_duplicate"] = json!(true);
                    }
                    h.approve("operator", "delivery.resolve", &p).unwrap();
                    let mut want = json!({"state": state, "outcome_unknown": true});
                    if let Some(shown) = &shown {
                        want["exposed"] = shown.clone();
                    }
                    for time in ["first", "again"] {
                        let r = ok(&call(&mut h, "operator", "delivery.resolve", &p));
                        assert_eq!(r, want, "{at} {time}");
                    }
                    let p = json!({"method": "delivery.resolve", "operation_id": operation});
                    let r = ok(&call(&mut h, "operator", "operation.lookup", &p));
                    assert_eq!(r["result"], want, "{at} {r}");
                }
            }
            let p = json!({"message_id": seq(1)});
            let m = ok(&call(&mut h, "operator", "message.get", &p));
            let d = &m["message"]["delivery"];
            let want = (&json!(state), &json!(true), shown.as_ref());
            let got = (&d["state"], &d["outcome_unknown"], d.get("exposed"));
            assert_eq!(got, want, "{at}");
        }
    }

    #[test]
    fn a_lease_without_a_report_leaves_the_end_unknown() {
        let (abandon, cancel) = (("abandon", "failed"), ("cancel", "expired"));
        // A deadline does not end what may have arrived (SPEC §8).
        let (requeue, wait) = (("requeue", "queued"), ("wait", "uncertain"));
        for (idempotent, steps) in [
            (false, &[abandon][..]),
            (false, &[requeue, cancel]),
            (false, &[requeue, wait, abandon]),
            (true, &[cancel]),
            (true, &[wait, abandon]),
            (true, &[wait, requeue, cancel]),
        ] {
            for exposed in [false, true] {
                no_report::<MemoryStore>(idempotent, exposed, steps);
                no_report::<SqliteStore>(idempotent, exposed, steps);
            }
        }
    }

    /// What a driver hears of a message says as much as `message.get` (SPEC §15.16): the answer
    /// to a report, also to a repeated one, and to evidence. A lease is `dispatching`, which
    /// says enough without `exposed`.
    fn a_driver_hears_both_marks<S: FixtureStore>() {
        let refused = |retryable: bool| json!({"kind": "refused", "retryable": retryable});
        let reports = [
            (
                json!({"kind": "handed_off"}),
                json!("handed_off"),
                "handed_off",
            ),
            (refused(true), json!("not_attempted"), "queued"),
            (refused(false), json!("refused"), "failed"),
        ];
        for (outcome, evidence, state) in &reports {
            for (exposed, unknown, reconcile) in
                (0..8).map(|i| (i & 1 == 1, i & 2 == 2, i & 4 == 4))
            {
                let mut f = fixture();
                let marks = json!({"exposed": exposed, "outcome_unknown": unknown,
                    "lease_epoch": 1, "lease_holder": "driver"});
                add(&mut f, 1, "bob", "queued", &marks);
                let mut h = harness::<S>(&f);
                let at = format!("{outcome} {exposed} {unknown} {reconcile}");
                let mut leased = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 1})));
                let lease = leased["leases"][0].take();
                let d = &lease["message"]["delivery"];
                let got = (&d["state"], &d["outcome_unknown"], d.get("exposed"));
                let want = (&json!("dispatching"), &json!(unknown), None);
                assert_eq!(got, want, "{at}");

                let mut p = json!({"delivery_id": dlv(1), "lease_epoch": lease["lease_epoch"]});
                let mut want = json!({"state": state});
                if unknown {
                    want["outcome_unknown"] = json!(true);
                }
                if exposed && *state != "handed_off" {
                    want["exposed"] = json!(true);
                }
                if reconcile {
                    p["evidence"] = evidence.clone();
                    let p = json!({"sessions": [], "deliveries": [p]});
                    want["delivery_id"] = json!(dlv(1));
                    let r = ok(&call(&mut h, "driver", "driver.reconcile", &p));
                    assert_eq!(r["resolved"], json!([want]), "{at}");
                } else {
                    p["outcome"] = outcome.clone();
                    // A repeated report of an end gets the same answer.
                    for _ in 0..if *state == "queued" { 1 } else { 2 } {
                        let r = ok(&call(&mut h, "driver", "driver.report", &p));
                        assert_eq!(r, want, "{at}");
                    }
                }
                let p = json!({"message_id": seq(1)});
                let m = ok(&call(&mut h, "operator", "message.get", &p));
                let d = &m["message"]["delivery"];
                assert_eq!(d["outcome_unknown"], unknown, "{at}");
                assert_eq!(d.get("exposed"), want.get("exposed"), "{at}");
            }
        }
    }

    #[test]
    fn a_driver_hears_both_marks_memory() {
        a_driver_hears_both_marks::<MemoryStore>();
    }

    #[test]
    fn a_driver_hears_both_marks_sqlite() {
        a_driver_hears_both_marks::<SqliteStore>();
    }

    /// With both marks the answer to evidence can be longer than the evidence. One that would
    /// not fit the frame is refused before anything changes (SPEC §7.1).
    fn an_answer_to_evidence_fits<S: FixtureStore>() {
        let mut f = fixture();
        f["config"] = json!({"max_frame": 16_384});
        let marks = json!({"exposed": true, "outcome_unknown": true});
        let id = |n: u64| format!("dlv_1{n:025}");
        for n in 1..=170 {
            add(&mut f, n, "bob", "uncertain", &marks);
            f["deliveries"].as_array_mut().unwrap().last_mut().unwrap()["delivery_id"] =
                json!(id(n));
        }
        let mut h = harness::<S>(&f);
        let evidence = |n: u64| {
            let of = |n| json!({"delivery_id": id(n), "lease_epoch": 1, "evidence": "refused"});
            json!({"sessions": [], "deliveries": (1..=n).map(of).collect::<Vec<_>>()})
        };
        let state = |h: &Harness<S>| h.status(&id(1).parse().unwrap()).unwrap().state;
        assert!(evidence(170).to_string().len() < 16_000);
        let r = call(&mut h, "driver", "driver.reconcile", &evidence(170));
        assert_eq!((r.code(), r.events.len()), (Some("invalid_params"), 0));
        assert_eq!(state(&h), DeliveryState::Uncertain);
        let r = call(&mut h, "driver", "driver.reconcile", &evidence(150));
        assert_eq!(ok(&r)["resolved"].as_array().unwrap().len(), 150);
        assert_eq!(state(&h), DeliveryState::Failed);
    }

    #[test]
    fn an_answer_to_evidence_fits_memory() {
        an_answer_to_evidence_fits::<MemoryStore>();
    }

    #[test]
    fn an_answer_to_evidence_fits_sqlite() {
        an_answer_to_evidence_fits::<SqliteStore>();
    }

    /// How the kernel gets a lease back that nobody reported.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Out {
        /// Not at all: the Swarm is handed back while the driver holds the lease.
        Held,
        Lapsed,
        Replaced,
        Revoked,
        /// As [`Self::Held`], and the kernel restarted meanwhile.
        HeldRestarted,
        /// The kernel restarted, and the lease lapsed after it.
        LapsedRestarted,
    }

    impl Out {
        fn held(self) -> bool {
            matches!(self, Self::Held | Self::HeldRestarted)
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Back {
        Online,
        Offline,
    }

    /// Hands the Swarm back and returns what its record says of the deliveries.
    fn hand_back<S: FixtureStore>(h: &mut Harness<S>, how: Back) -> Vec<Value> {
        let admin = |h: &mut Harness<S>, method: &str, p: &Value| {
            let c = h.caller("operator").unwrap().on(ConnectionId(3));
            ok(&h.call(&c.with_extension(true), method, p))
        };
        let swarm = json!({"swarm_id": SWARM});
        let now = admin(h, "paseo.swarm.mode.get", &swarm);
        let mut p = json!({"swarm_id": SWARM, "operation_id": "back", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": now["policy_revision"]});
        match how {
            Back::Online => {
                p["to"] = json!("native");
                p["drain_timeout_ms"] = json!(60_000);
                p["host"] = json!({"control_revision": 1, "worker_ref": "w",
                    "barrier": {"closed_at_ms": h.clock.wall().0, "workers_quiesced": true}});
                h.approve("operator", "paseo.swarm.mode.begin", &p).unwrap();
                let begun = admin(h, "paseo.swarm.mode.begin", &p);
                h.clock.advance(61_000);
                h.tick().unwrap();
                let p = json!({"operation_id": "commit", "transition_id": begun["transition_id"]});
                let done = admin(h, "paseo.swarm.mode.commit", &p);
                let p = json!({"swarm_id": SWARM, "handback_id": done["handback_id"],
                    "part": "deliveries"});
                let r = admin(h, "paseo.swarm.handback.get", &p);
                r["deliveries"].as_array().unwrap().clone()
            }
            Back::Offline => {
                p["expected_lineage_revision"] = now["lineage_revision"].clone();
                p["expected_placement_revision"] = now["record"]["placement_revision"].clone();
                p["expected_driver_epoch"] = now["record"]["driver_epoch"].clone();
                let digest = request_digest_bytes(DOWNGRADE_METHOD, p.as_object().unwrap());
                let request = OfflineRequest {
                    operator: OP.parse().unwrap(),
                    params: serde_json::from_value(p).unwrap(),
                    request_digest: digest.unwrap(),
                };
                let checked = h.service.offline_check(&request).unwrap();
                let OfflineCheck::Proceed { operator_epoch } = checked else {
                    panic!("a replay");
                };
                let done = offline_downgrade(&mut h.service, &request, operator_epoch).unwrap();
                let done = serde_json::to_value(done).unwrap();
                done["handback"]["deliveries"].as_array().unwrap().clone()
            }
        }
    }

    /// What `message.list` says of the only message: that it may have arrived, and that the
    /// kernel gave it to nobody. Returns the state.
    #[track_caller]
    fn may_have_arrived<S: FixtureStore>(h: &mut Harness<S>, at: &str) -> String {
        let p = json!({"swarm_id": SWARM});
        let list = ok(&call(h, "operator", "message.list", &p));
        let d = &list["messages"][0]["delivery"];
        assert_eq!(d["outcome_unknown"], true, "{at}: {d}");
        assert_eq!(d.get("exposed"), None, "{at}: {d}");
        d["state"].as_str().unwrap().to_owned()
    }

    /// A driver leases a message that expires after `left`, and never says what became of it.
    /// The lease ends by `out`, the operator does `action`, and the Swarm is handed back.
    /// Returns the last state before the hand-back and the one after it.
    fn lost_lease<S: FixtureStore>(
        out: Out,
        left: u64,
        action: Option<&str>,
        back: Option<Back>,
    ) -> (String, String) {
        let at = format!("{out:?} {left} {action:?} {back:?}");
        let mut f = fixture();
        let extra = json!({"expires_at_utc_ms": NOW.saturating_add(left)});
        add(&mut f, 1, "bob", "queued", &extra);
        let mut h = harness::<S>(&f);
        let leased = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 1})));
        assert_eq!(leased["leases"].as_array().unwrap().len(), 1, "{at}");
        let again = json!({"swarm_id": SWARM, "worker_generation": 2,
            "binding_kinds": ["paseo"], "operation_id": "again"});
        match out {
            Out::Held => {}
            Out::Lapsed => {
                h.clock.advance(HOUR / 4);
                h.tick().unwrap();
            }
            Out::Replaced => {
                ok(&call(&mut h, "driver", "driver.attach", &again));
            }
            Out::Revoked => {
                let driver = h.principal_ref("driver").unwrap();
                h.service.revoke_principal(&driver).unwrap();
            }
            Out::HeldRestarted => h = h.restart().unwrap(),
            Out::LapsedRestarted => {
                h = h.restart().unwrap();
                h.clock.advance(HOUR / 4);
                h.tick().unwrap();
            }
        }
        if !out.held() {
            assert_eq!(may_have_arrived(&mut h, &at), "uncertain", "{at}");
        }
        if let Some(action) = action {
            let mut p = json!({"swarm_id": SWARM, "delivery_id": dlv(1), "action": action,
                "operation_id": "resolve"});
            if action == "requeue" {
                p["accept_duplicate"] = json!(true);
            }
            h.approve("operator", "delivery.resolve", &p).unwrap();
            let r = call(&mut h, "operator", "delivery.resolve", &p);
            if (out, action) == (Out::Revoked, "requeue") {
                // The session of the recipient ended with its driver (SPEC §15.9).
                assert_eq!(r.code(), Some("conflict"), "{at}");
            } else {
                ok(&r);
            }
        }
        let before = if out.held() {
            "dispatching".to_owned()
        } else {
            may_have_arrived(&mut h, &at)
        };
        let Some(back) = back else {
            return (before.clone(), before);
        };
        let record = hand_back(&mut h, back);
        let after = may_have_arrived(&mut h, &at);
        // The record names what was still open.
        assert_eq!(record.len(), usize::from(before != "failed"), "{at}");
        for d in record {
            assert_eq!(d["state"]["after"], *after, "{at}: {d}");
            assert_eq!(d["outcome_unknown"], true, "{at}: {d}");
            assert_eq!(d.get("exposed"), None, "{at}: {d}");
        }
        (before, after)
    }

    /// Whichever way the kernel gets a lease back without a report, `outcome_unknown` alone says
    /// that the message may have arrived, in `message.list` and in the record of a hand-back.
    fn lost_leases<S: FixtureStore>() {
        let mut met = BTreeSet::new();
        for out in [
            Out::Held,
            Out::Lapsed,
            Out::Replaced,
            Out::Revoked,
            Out::HeldRestarted,
            Out::LapsedRestarted,
        ] {
            let actions = [None, Some("requeue"), Some("abandon")];
            // While the driver holds the lease there is nothing to resolve.
            let actions = if out.held() { &actions[..1] } else { &actions };
            for left in [30_000, HOUR] {
                for action in actions {
                    for back in [None, Some(Back::Online), Some(Back::Offline)] {
                        if out.held() && back.is_none() {
                            continue;
                        }
                        let (before, after) = lost_lease::<S>(out, left, *action, back);
                        met.insert(format!("{back:?}: {before} {after}"));
                    }
                }
            }
        }
        let expected = [
            "None: failed failed",
            "None: queued queued",
            "None: uncertain uncertain",
            "Some(Offline): dispatching uncertain",
            "Some(Offline): failed failed",
            "Some(Offline): queued uncertain",
            "Some(Offline): uncertain uncertain",
            "Some(Online): dispatching uncertain",
            "Some(Online): failed failed",
            "Some(Online): queued uncertain",
            // Its deadline passed, and the session that it was bound to had ended.
            "Some(Online): uncertain expired",
            "Some(Online): uncertain uncertain",
        ];
        assert!(met.iter().eq(expected), "{met:#?}");
    }

    #[test]
    fn a_lost_lease_leaves_the_end_unknown_memory() {
        lost_leases::<MemoryStore>();
    }

    #[test]
    fn a_lost_lease_leaves_the_end_unknown_sqlite() {
        lost_leases::<SqliteStore>();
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
