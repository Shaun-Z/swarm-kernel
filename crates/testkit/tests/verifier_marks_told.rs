//! SPEC §15.16: whoever reads `queued`, `expired` or `failed` without `outcome_unknown` and
//! without `exposed` takes the message for undelivered, and may send it again. So no answer and
//! no event may say less about the two marks than `message.get` says to the operator of the same
//! delivery at the same moment.
//!
//! Random histories on both stores, without Paseo. The test looks at everything that the kernel
//! says, not at a list of methods: an answer that shows the state of a delivery one day is
//! compared from that day on.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::Clock as _;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const MEMBERS: [&str; 2] = ["alice", "bob"];
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    const MESSAGES: u64 = 5;

    /// What says less by a decision, with the mark that it leaves out and the reason.
    const LESS: [(&str, &str, &str); 1] = [(
        "paseo.swarm.mode.manifest",
        "exposed",
        "its entries are hashed, and the record of the hand-back has the mark (EXT-PASEO §14.9)",
    )];

    fn seq(n: u64) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n})
    }

    fn dlv(n: u64) -> String {
        format!("dlv_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn sess(member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn fixture(idempotent: bool) -> Value {
        let member = |m: &&str| json!({"member_id": m, "role_id": "w", "pool": "p"});
        let session = |m: &&str| {
            json!({"session_id": sess(m), "member_id": m, "driver_id": DRV,
            "epoch": 1})
        };
        let mut can = vec!["ack", "lifecycle"];
        can.extend(idempotent.then_some("idempotent_deliver"));
        let message = |n| {
            json!({"message_id": seq(n), "from_member_id": "alice", "to_member_id": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW})
        };
        let delivery = |n: u64| {
            json!({"message_id": seq(n), "delivery_id": dlv(n), "state": "queued",
                "lease_epoch": 0, "lease_open": false,
                "expires_at_utc_ms": NOW.saturating_add(n.saturating_mul(12 * MINUTE))})
        };
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": MEMBERS.iter().map(member).collect::<Vec<_>>(),
                "concurrency": {"pools": {"p": 4}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": can}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": MEMBERS.iter().map(session).collect::<Vec<_>>(),
            "messages": (1..=MESSAGES).map(message).collect::<Vec<_>>(),
            "deliveries": (1..=MESSAGES).map(delivery).collect::<Vec<_>>(), "grants": []
        })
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
    }

    /// What something says of one delivery.
    #[derive(Clone, Debug, PartialEq)]
    struct Said {
        n: u64,
        state: String,
        unknown: bool,
        exposed: bool,
    }

    /// Which delivery `v` is about: its own ID, or that of the message in it.
    fn about(v: &Value) -> Option<u64> {
        let id = v.get("delivery_id").or_else(|| v.get("item_ref"));
        let by_id = id.and_then(Value::as_str);
        let by_id = by_id.and_then(|id| (1..=MESSAGES).find(|n| dlv(*n) == id));
        let message = v.get("message_id");
        let by_message = message.and_then(|m| m["origin_seq"].as_u64());
        by_id.or(by_message)
    }

    /// Everything that `v` says of a delivery, wherever it stands. `of` is the one that the
    /// request or the object around it names.
    fn collect(v: &Value, of: Option<u64>, out: &mut Vec<Said>) {
        match v {
            Value::Array(all) => all.iter().for_each(|v| collect(v, of, out)),
            // How many deliveries ended in a state, and not one of them.
            Value::Object(all) if all.contains_key("count") => {}
            Value::Object(all) => {
                let inner = v.get("message").and_then(about);
                let of = about(v).or(inner).or(of);
                // An item of the inbox repeats the state beside the message, which has the marks.
                let marks = v["message"].get("delivery").unwrap_or(v);
                let state = &v["state"];
                let states = [state, &state["after"], &v["delivery_state"]];
                let states = states.into_iter().filter_map(Value::as_str);
                for state in states.filter(|s| DeliveryState::ALL.iter().any(|d| d.as_str() == *s))
                {
                    let n = of.unwrap_or_else(|| panic!("the state of what? {v}"));
                    out.push(Said {
                        n,
                        state: state.to_owned(),
                        unknown: marks["outcome_unknown"] == true,
                        exposed: marks["exposed"] == true,
                    });
                }
                all.values().for_each(|v| collect(v, of, out));
            }
            _ => {}
        }
    }

    /// How often `where` was compared, by the state and the marks of the delivery.
    type Met = BTreeMap<(String, String, bool, bool), u32>;

    struct Walk<'a, S: FixtureStore> {
        h: Harness<S>,
        met: &'a mut Met,
        /// What said less, once for each place, with the first case.
        less: &'a mut BTreeMap<(String, &'static str), String>,
        at: String,
        /// The last answer in full.
        refusal: String,
    }

    impl<S: FixtureStore> Walk<'_, S> {
        fn caller(&self, who: &str) -> Caller {
            let c = self.h.caller(who).unwrap();
            let c = c.on(ConnectionId(u64::from(who == "driver")));
            if who == "operator" {
                c.with_extension(true)
            } else {
                c
            }
        }

        /// What `message.get` says to the operator now.
        fn truth(&mut self, n: u64) -> Said {
            let c = self.caller("operator");
            let r = self
                .h
                .call(&c, "message.get", &json!({"message_id": seq(n)}));
            let m = &r.ok().expect("the operator reads every message")["message"];
            let mut out = Vec::new();
            collect(m, None, &mut out);
            assert_eq!(out.len(), 1, "{m}");
            out.swap_remove(0)
        }

        /// `before` are the deliveries whose `exposed` was there before the call: a read returns
        /// the delivery as it was before that read (SPEC §15.9).
        fn compare(&mut self, place: &str, said: Said, event: bool, before: &[u64]) {
            let mut truth = self.truth(said.n);
            truth.exposed &= before.contains(&said.n);
            if said.state != truth.state {
                // Two changes in one step give two events, and the first is not of this moment.
                assert!(event, "{}: {place} {said:?}, but {truth:?}", self.at);
                return;
            }
            let key = (
                place.to_owned(),
                truth.state.clone(),
                truth.unknown,
                truth.exposed,
            );
            let times = self.met.entry(key).or_default();
            *times = times.saturating_add(1);
            for (mark, told, is) in [
                ("outcome_unknown", said.unknown, truth.unknown),
                ("exposed", said.exposed, truth.exposed),
            ] {
                if told && !is {
                    let first = format!("{}: {said:?}, but {truth:?}", self.at);
                    self.less
                        .entry((format!("{place} says more"), mark))
                        .or_insert(first);
                }
                if is && !told {
                    let first = format!("{}: {said:?}, but {truth:?}", self.at);
                    self.less.entry((place.to_owned(), mark)).or_insert(first);
                }
            }
        }

        /// The deliveries that the kernel gave to their recipient so far.
        fn exposed(&self) -> Vec<u64> {
            let store = self.h.service.store();
            let is = |n: &u64| {
                let d = store.delivery(&dlv(*n).parse().unwrap()).unwrap();
                d.unwrap().exposed
            };
            (1..=MESSAGES).filter(is).collect()
        }

        fn heard(&mut self, events: &[Event], before: &[u64]) {
            for e in events {
                let frame: Value = serde_json::from_slice(&e.frame().unwrap()).unwrap();
                let mut out = Vec::new();
                collect(&frame, None, &mut out);
                for said in out {
                    self.compare(frame["event"].as_str().unwrap(), said, true, before);
                }
            }
        }

        /// The answer, or nothing for a refusal. Everything in it was compared.
        fn call(&mut self, c: &Caller, method: &str, p: &Value) -> Option<Value> {
            let before = self.exposed();
            let r = self.h.call(c, method, p);
            let answer = r.ok().cloned().map(Value::Object);
            self.refusal = String::from_utf8_lossy(&r.raw).into_owned();
            let mut out = Vec::new();
            collect(answer.as_ref()?, about(p), &mut out);
            for said in out {
                self.compare(method, said, false, &before);
            }
            self.heard(&r.events, &before);
            answer
        }

        /// As [`Self::call`], for a request that nobody refuses.
        #[track_caller]
        fn must(&mut self, c: &Caller, method: &str, p: &Value) -> Value {
            let answer = self.call(c, method, p);
            answer.unwrap_or_else(|| panic!("{}: {method}: {}", self.at, self.refusal))
        }

        fn tick(&mut self, ms: u64) {
            self.h.clock.advance(ms);
            let before = self.exposed();
            let events = self.h.tick().unwrap();
            self.heard(&events, &before);
        }

        fn attach(&mut self, generation: u64) {
            let p = json!({"swarm_id": SWARM, "worker_generation": generation,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{generation}")});
            let c = self.caller("driver");
            self.must(&c, "driver.attach", &p);
        }

        fn agent(&mut self, member: &str) -> Caller {
            let p = json!({"swarm_id": SWARM,
                "session": {"session_id": sess(member), "epoch": 1}});
            let c = self.caller("driver");
            let issued = self.must(&c, "session.credential.issue", &p);
            let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
            let mut who = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
            who.credential_epoch = Some(1);
            who
        }

        /// The Swarm goes back to its host, and the record says how each message ended.
        fn hand_back(&mut self) {
            let c = self.caller("operator");
            let one = json!({"swarm_id": SWARM});
            let now = self.must(&c, "paseo.swarm.mode.get", &one);
            let p = json!({"swarm_id": SWARM, "operation_id": "back", "native_mode": "off",
                "expected_mode_revision": 1, "to": "native", "drain_timeout_ms": MINUTE,
                "expected_policy_revision": now["policy_revision"],
                "host": {"control_revision": 1, "worker_ref": "w",
                    "barrier": {"closed_at_ms": self.h.clock.wall().0,
                        "workers_quiesced": true}}});
            self.h
                .approve("operator", "paseo.swarm.mode.begin", &p)
                .unwrap();
            let begun = self.must(&c, "paseo.swarm.mode.begin", &p);
            let id = begun["transition_id"].clone();
            self.tick(MINUTE.saturating_add(1_000));
            let p = json!({"swarm_id": SWARM, "transition_id": id, "limit": 64});
            self.must(&c, "paseo.swarm.mode.manifest", &p);
            let p = json!({"operation_id": "commit", "transition_id": id});
            let done = self.must(&c, "paseo.swarm.mode.commit", &p);
            let p = json!({"swarm_id": SWARM, "handback_id": done["handback_id"],
                "part": "deliveries"});
            self.must(&c, "paseo.swarm.handback.get", &p);
        }

        /// The answer to an operation of the operator is the same whenever it is asked again.
        fn asked_again(&mut self, p: &Value, first: &Value) {
            let c = self.caller("operator");
            let lookup = json!({"method": "delivery.resolve", "operation_id": p["operation_id"]});
            let again = self.h.call(&c, "delivery.resolve", p);
            assert_eq!(
                again.ok().cloned().map(Value::Object).as_ref(),
                Some(first),
                "{}: {p}",
                self.at
            );
            let r = self.h.call(&c, "operation.lookup", &lookup);
            let r = r.ok().cloned().map(Value::Object).unwrap();
            assert_eq!(&r["result"], first, "{}: {p}", self.at);
        }
    }

    /// One history of 40 steps.
    fn history<S: FixtureStore>(
        seed: u64,
        met: &mut Met,
        less: &mut BTreeMap<(String, &'static str), String>,
    ) {
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let h = authority_harness::<S>(&fixture(dice.roll(2) == 0)).unwrap();
        let mut w = Walk {
            h,
            met,
            less,
            at: format!("seed {seed}"),
            refusal: String::new(),
        };
        w.attach(1);
        let (bob, alice) = (w.agent("bob"), w.agent("alice"));
        let (driver, operator) = (w.caller("driver"), w.caller("operator"));
        let mut leases: Vec<(u64, u64)> = Vec::new();
        let mut done: Vec<(Value, Value)> = Vec::new();
        for step in 2..42 {
            let n = dice.roll(MESSAGES).saturating_add(1);
            let action = dice.roll(14);
            w.at = format!("seed {seed} step {step} action {action} message {n}");
            let list = json!({"swarm_id": SWARM});
            let one = json!({"message_id": seq(n)});
            match action {
                0 | 1 => {
                    let r = w.must(&driver, "driver.lease", &json!({"max": 2}));
                    for l in r["leases"].as_array().unwrap() {
                        leases.push((about(l).unwrap(), l["lease_epoch"].as_u64().unwrap()));
                    }
                }
                2 | 3 if !leases.is_empty() => {
                    let (n, epoch) = leases.remove(0);
                    let outcome = match dice.roll(6) {
                        0 => json!({"kind": "handed_off"}),
                        1 => json!({"kind": "uncertain"}),
                        2 => json!({"kind": "refused", "retryable": false}),
                        _ => json!({"kind": "refused", "retryable": true}),
                    };
                    let p = json!({"delivery_id": dlv(n), "lease_epoch": epoch,
                        "outcome": outcome});
                    // A report can be repeated, also when the delivery is over.
                    for _ in 0..=dice.roll(2) {
                        w.call(&driver, "driver.report", &p);
                    }
                }
                4 if !leases.is_empty() => {
                    let (n, epoch) = leases.remove(0);
                    let all = ["handed_off", "refused", "not_attempted", "unknown"];
                    let evidence = all[usize::try_from(dice.roll(4)).unwrap()];
                    let p = json!({"sessions": [], "deliveries": [{"delivery_id": dlv(n),
                        "lease_epoch": epoch, "evidence": evidence}]});
                    w.must(&driver, "driver.reconcile", &p);
                }
                5 if dice.roll(2) == 0 => {
                    let limit = dice.roll(4).saturating_add(1);
                    w.must(&bob, "message.inbox", &json!({"limit": limit}));
                }
                6 => {
                    // Whoever may read reads in every way.
                    w.must(&alice, "message.get", &one);
                    w.must(&alice, "message.list", &list);
                    w.must(&operator, "message.list", &list);
                    w.call(&bob, "message.get", &one);
                    w.must(&bob, "message.list", &list);
                    for m in MEMBERS {
                        let mut p = list.clone();
                        p["viewer"] = json!({"session_id": sess(m), "epoch": 1});
                        w.must(&driver, "message.list", &p);
                    }
                }
                7 if dice.roll(3) == 0 => {
                    w.must(&bob, "message.ack", &json!({"message_ids": [seq(n)]}));
                }
                8..=10 => {
                    let state = w.truth(n).state;
                    let action = match (state.as_str(), dice.roll(3)) {
                        ("queued", 0) => "cancel",
                        ("uncertain", 0) => "abandon",
                        ("uncertain", _) => "requeue",
                        _ => continue,
                    };
                    let mut p = json!({"swarm_id": SWARM, "delivery_id": dlv(n),
                        "action": action, "operation_id": format!("resolve-{step}")});
                    if action == "requeue" {
                        p["accept_duplicate"] = json!(true);
                    }
                    w.h.approve("operator", "delivery.resolve", &p).unwrap();
                    if let Some(first) = w.call(&operator, "delivery.resolve", &p) {
                        for mark in ["outcome_unknown", "exposed"] {
                            // The answer has a mark only with the value `true`.
                            assert_ne!(first.get(mark), Some(&json!(false)), "{}", w.at);
                        }
                        done.push((p, first));
                    }
                }
                11 | 12 => {
                    w.tick([1_000, 3 * MINUTE, 10 * MINUTE][usize::try_from(dice.roll(3)).unwrap()])
                }
                13 if dice.roll(6) == 0 => {
                    w.h = w.h.restart().unwrap();
                    leases.clear();
                    w.attach(step);
                }
                _ => {}
            }
        }
        for (p, first) in &done {
            w.asked_again(p, first);
        }
        if dice.roll(3) == 0 {
            "the hand-back".clone_into(&mut w.at);
            w.hand_back();
        }
    }

    /// Whether `node` of the schema `name` can hold the state of a delivery: it names the list of
    /// the states, or lists some of them itself.
    fn holds(
        all: &BTreeMap<String, Value>,
        name: &str,
        node: &Value,
        seen: &mut Vec<String>,
    ) -> bool {
        match node {
            Value::Array(list) => list.iter().any(|v| holds(all, name, v, seen)),
            Value::Object(map) => {
                if let Some(r) = node["$ref"].as_str() {
                    let (file, path) = r.split_once("#/$defs/").unwrap();
                    let file = file.rsplit(':').next().filter(|f| !f.is_empty());
                    let file = file.unwrap_or(name).to_owned();
                    if path == "delivery_state" {
                        return true;
                    }
                    let id = format!("{file} {path}");
                    if seen.contains(&id) {
                        return false;
                    }
                    seen.push(id);
                    return holds(all, &file, &all[&file]["$defs"][path], seen);
                }
                // `queued` is a state of nothing else.
                let own = node["enum"].as_array();
                own.is_some_and(|e| e.contains(&json!("queued")))
                    || map.values().any(|v| holds(all, name, v, seen))
            }
            _ => false,
        }
    }

    /// Every result and event whose schema can show the state of a delivery is one that the
    /// histories compare. So a new one fails here until a history has it, or until somebody
    /// decides about it.
    #[test]
    fn the_histories_meet_everything_that_can_show_a_state() {
        let mut met = Met::new();
        for seed in 1..=30 {
            history::<MemoryStore>(seed, &mut met, &mut BTreeMap::new());
        }
        let met: BTreeSet<String> = met.into_keys().map(|k| k.0).collect();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../protocol/schema");
        let mut all = BTreeMap::new();
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
            all.insert(name, serde_json::from_str::<Value>(&text).unwrap());
        }
        let mut can = BTreeSet::new();
        for (name, schema) in &all {
            for (def, node) in schema["$defs"].as_object().into_iter().flatten() {
                let place = def.strip_suffix(".result");
                let place =
                    place.or_else(|| def.strip_suffix(".params").filter(|_| name == "events"));
                if let Some(place) = place
                    && holds(&all, name, node, &mut Vec::new())
                {
                    can.insert(place.to_owned());
                }
            }
        }
        // What an observer reported of a message on the native path, and what the kernel would have
        // decided. There is no delivery of it.
        assert!(can.remove("paseo.shadow.stages"));
        assert_eq!(can, met);
    }

    fn histories<S: FixtureStore>(seeds: std::ops::RangeInclusive<u64>) {
        let (mut met, mut less) = (Met::new(), BTreeMap::new());
        for seed in seeds {
            history::<S>(seed, &mut met, &mut less);
        }
        less.retain(|(place, mark), _| {
            !(LESS.iter()).any(|(p, m, _)| (p, m) == (&place.as_str(), mark))
        });
        // Every action of an operator was compared on a delivery that may have arrived.
        for state in ["expired", "failed", "queued"] {
            for exposed in [false, true] {
                let key = (
                    "delivery.resolve".to_owned(),
                    state.to_owned(),
                    true,
                    exposed,
                );
                assert!(met.contains_key(&key), "{key:?}: {met:#?}");
            }
        }
        assert!(less.is_empty(), "not as `message.get`: {less:#?}");
    }

    #[test]
    fn nothing_says_less_than_message_get_memory() {
        histories::<MemoryStore>(1..=60);
    }

    #[test]
    fn nothing_says_less_than_message_get_sqlite() {
        histories::<SqliteStore>(1_001..=1_060);
    }
}
