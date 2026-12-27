//! H1-6 part 3 (verifier): one step of the migration extension in the middle of core work
//! (SPEC §15.12). Two worlds run the same core script without the `ext.paseo` echo. In one of
//! them the extension does something at one position. From there on every answer and event is
//! compared. Each step says which differences it may cause: a row of the table of named
//! exceptions, or a sentence of the paragraph on core records. Any other difference fails, and
//! so does an entry that no run needs. Both store backends, without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use serde_json::{Map, Value, json};
    use swarm_kernel_core::lineage::Intent;
    use swarm_kernel_core::operator::gate_kind;
    use swarm_kernel_core::traits::Clock;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV2: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const MEMBERS: [&str; 4] = ["lead", "alice", "bob", "rob"];
    const EVERY: [&str; 7] = ["lead", "alice", "bob", "rob", "carol", "kid", "late"];

    /// What the extension does.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Step {
        /// A `rebind` of `rob`: done by his driver or another one, `uncertain`, leased until it
        /// lapses, ended by the operator, or ended under an `operation_id` of the script.
        MoveDone,
        MoveByAnother,
        MoveUncertain,
        MoveLapsed,
        MoveEnded,
        MoveEndedUnderAnId,
        /// A `publish` of its own.
        PublishDone,
        PublishFails,
        PublishWaits,
        /// A `publish` that the `create` of `carol` waits for.
        PlanPublishDone,
        PlanPublishFails,
        PlanPublishWaits,
        /// A switch to `native`: begun, given up, or done and undone.
        Drains,
        Aborted,
        AwayAndBack,
        AwayAndBackWithImport,
    }
    use Step::*;

    /// A sentence of SPEC §15.12, the steps that it speaks of, and the differences that follow:
    /// a field, a missing or an extra row, or an event, and where it stands.
    type Sentence = (
        &'static str,
        &'static [Step],
        &'static [(&'static str, &'static str)],
    );
    const SENTENCES: &[Sentence] = &[
        (
            "an `archive` for the old owner of the session",
            &[MoveByAnother],
            &[
                ("extra archive", "intent.list"),
                ("extra archive", "driver.intents"),
                ("hint", "session.bind"),
            ],
        ),
        (
            "a `cleanup` for a core `reset` that it replaced and that may have run",
            &[MoveDone, MoveByAnother],
            &[
                ("extra cleanup", "intent.list"),
                ("extra cleanup", "driver.intents"),
            ],
        ),
        (
            // The `cleanup` that the end of the session gives in the twin comes here earlier.
            "a `cleanup` for a core `reset` that it replaced and that may have run",
            &[MoveDone],
            &[
                ("issued_at_ms", "intent.list"),
                ("expires_at_ms", "intent.list"),
                ("settled_at_ms", "intent.list"),
                ("hint", "driver.attach"),
                ("hint", "session.end"),
            ],
        ),
        (
            "gets the answers for every ended intent",
            &[MoveDone],
            &[("conflict", "driver.intent_report")],
        ),
        (
            "becomes `uncertain`",
            &[MoveDone],
            &[("leases", "driver.lease")],
        ),
        (
            "It also gives the member another session",
            &[MoveDone],
            &[("handle", "driver.lease")],
        ),
        (
            "No other driver gets the member's deliveries",
            &[MoveByAnother],
            &[("leases", "driver.lease")],
        ),
        (
            "No other driver gets the member's deliveries or its `reset`",
            &[MoveByAnother],
            &[("missing reset", "driver.intents")],
        ),
        (
            "`driver.intents` does not lease it before that has ended",
            &[PlanPublishWaits],
            &[("missing create", "driver.intents")],
        ),
        (
            "The same goes for a core intent that is not leased while a switch drains",
            &[Drains],
            &[("missing archive", "driver.intents")],
        ),
        (
            "`lifecycle.available` is sent only when the driver could lease an intent",
            &[Drains],
            &[("hint", "session.end")],
        ),
        (
            "Each member that the switch back binds has a session",
            &[AwayAndBack],
            &[
                ("session", "swarm.status"),
                ("owner", "swarm.status"),
                ("owner_attached", "swarm.status"),
            ],
        ),
        (
            "what the kernel knew of the availability and occupancy of the members",
            &[AwayAndBack, AwayAndBackWithImport],
            &[("occupancy", "swarm.status")],
        ),
        (
            "The switch back ends each generated member that it does not import",
            &[AwayAndBack, AwayAndBackWithImport],
            &[
                ("missing member", "lineage.get"),
                ("missing member", "swarm.status"),
            ],
        ),
        (
            "One that it imports begins a new generation",
            &[AwayAndBackWithImport],
            &[
                ("grants", "lineage.get"),
                ("pool", "lineage.get"),
                ("admitted_at_ms", "lineage.get"),
                ("activated_at_ms", "lineage.get"),
                ("state", "lineage.get"),
                ("state", "swarm.status"),
                ("session", "swarm.status"),
                ("owner", "swarm.status"),
                ("owner_attached", "swarm.status"),
            ],
        ),
    ];

    type Row = (&'static str, &'static [&'static str]);

    /// The rows of the table that a step needs, with their places.
    fn rows_of(step: Step) -> Vec<Row> {
        let mut all: Vec<Row> = Vec::new();
        let moves = matches!(
            step,
            MoveDone | MoveByAnother | MoveUncertain | MoveLapsed | MoveEnded
        );
        let away = matches!(step, AwayAndBack | AwayAndBackWithImport);
        if moves || away {
            all.push(("placement_revision", &["as_of", "swarm.status"]));
        }
        if moves {
            all.push((
                "placement",
                &["swarm.status", "intent.list", "driver.intents"],
            ));
        }
        match step {
            MoveUncertain | MoveLapsed => all.push(("member_busy", &["policy.commit"])),
            MoveDone | MoveByAnother => all.extend::<[Row; 6]>([
                ("epoch", &["swarm.status", "intent.list"]),
                ("superseded", &["intent.list"]),
                ("owner_changed", &["delivery.resolve"]),
                ("state", &["message.list", "message.state", "swarm.status"]),
                ("stranded", &["message.list"]),
                ("exposed", &["message.list"]),
            ]),
            MoveEndedUnderAnId => all.push(("operation_conflict", &["intent.resolve"])),
            PublishDone | PublishFails | PublishWaits => all.extend::<[Row; 2]>([
                (
                    "policy_revision",
                    &["as_of", "swarm.status", "lineage.get", "member.terminate"],
                ),
                ("revision", &["policy.commit"]),
            ]),
            PlanPublishFails => all.push(("dependency_failed", &["intent.list"])),
            Drains => all.extend::<[Row; 2]>([
                (
                    "transition_in_progress",
                    &[
                        "message.send",
                        "policy.commit",
                        "member.spawn",
                        "member.approve",
                        "member.reset",
                    ],
                ),
                ("state", &["member.proposals"]),
            ]),
            Aborted => all.extend::<[Row; 2]>([
                ("state", &["member.proposals"]),
                ("proposal_closed", &["member.approve"]),
            ]),
            AwayAndBack | AwayAndBackWithImport => all.extend::<[Row; 9]>([
                ("driver_epoch", &["as_of", "swarm.status", "driver.attach"]),
                ("attach_epoch", &["as_of", "swarm.status", "driver.attach"]),
                ("stranded", &["message.list"]),
                ("exposed", &["message.list"]),
                ("epoch", &["swarm.status"]),
                (
                    "lineage_revision",
                    &["as_of", "lineage.get", "swarm.status"],
                ),
                ("policy_revision", &["as_of", "swarm.status", "lineage.get"]),
                ("switch_abandoned", &["intent.list"]),
                (
                    "state",
                    &["message.list", "member.proposals", "swarm.status"],
                ),
            ]),
            MoveEnded | PlanPublishDone | PlanPublishWaits => {}
        }
        match step {
            MoveDone => all.push(("epoch", &["driver.lease", "driver.intents"])),
            MoveByAnother => {
                all.push(("not_found", &["session.end"]));
                all.push(("owner", &["swarm.status"]));
            }
            AwayAndBack => all.push(("state", &["message.state"])),
            AwayAndBackWithImport => all.push(("generation", &["lineage.get", "swarm.status"])),
            _ => {}
        }
        all
    }

    type Name = (String, String);

    /// One of the two worlds.
    struct World<S: FixtureStore> {
        h: Harness<S>,
        /// Whose session an ID is, and the order in which other IDs appeared.
        sessions: BTreeMap<String, String>,
        order: BTreeMap<String, usize>,
        /// The core intents that a driver has leased, by their keys.
        leased: BTreeMap<String, (String, Value)>,
        deliveries: Vec<Value>,
        /// The commit of the script is made with the echo in both worlds, in one of them with
        /// this field. Only its lookup is compared: no core client can repeat such a request.
        planned: Option<Option<Value>>,
        /// What calls without the echo got: the method, the answer, the events.
        log: Vec<(String, Value, Vec<Value>)>,
        repeats: Vec<(&'static str, &'static str, Value)>,
        /// Whether the script itself asks with the echo, and its operations if so.
        echo: bool,
        /// Whether the driver is attached without the echo.
        unaware: bool,
        used: Vec<(String, String, Value)>,
    }

    fn on() -> Value {
        json!({"swarm_id": SWARM})
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy(members: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| {
                let role = if *m == "lead" { "boss" } else { "worker" };
                json!({"member_id": m, "role_id": role, "pool": "p1"})
            })
            .collect();
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "boss", "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}, {"capability": "swarm.terminate"}]},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "spawn_policy": {"auto_approve": true, "out_of_policy": "propose", "max_generated_members": 6, "max_depth": 2,
                "allowed_pools": ["p2"]},
            "concurrency": {"pools": {"p1": 8, "p2": 8}, "expiry_minutes": 30}})
    }

    fn reason(answer: &Value) -> Option<&str> {
        let e = answer.get("error")?;
        e["data"]["reason"].as_str().or(e["code"].as_str())
    }

    fn publication() -> Value {
        json!({"publication_digest": digest("ee"), "binding_kind": "paseo",
            "replay_key": "rk-hidden-publish"})
    }

    impl<S: FixtureStore> World<S> {
        fn new() -> Self {
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]})
            };
            let sessions: Vec<Value> = MEMBERS
                .iter()
                .enumerate()
                .map(|(n, m)| {
                    json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                        "member_id": m, "driver_id": DRV, "epoch": 1})
                })
                .collect();
            let launches: Vec<Value> = MEMBERS
                .iter()
                .map(|m| {
                    json!({"member_id": m, "binding_kind": "paseo", "launch_digest": digest("bb"),
                        "prompt_digest": digest("cc")})
                })
                .collect();
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": policy(&MEMBERS), "sessions": sessions, "launches": launches,
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1, "placement_revision": 1,
                    "placement": {"project_ref": "p", "workspace_ref": "w"}}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo", "availability"]},
                    "driver": driver(DRV), "driver2": driver(DRV2)},
                "passphrases": ["operator"], "grants": []}))
            .unwrap();
            let mut w = Self {
                h,
                sessions: BTreeMap::new(),
                order: BTreeMap::new(),
                leased: BTreeMap::new(),
                deliveries: Vec::new(),
                planned: None,
                log: Vec::new(),
                repeats: Vec::new(),
                echo: false,
                unaware: false,
                used: Vec::new(),
            };
            w.meet();
            w
        }

        /// Remembers whose the current sessions are.
        fn meet(&mut self) {
            for m in EVERY {
                if let Ok(s) = self.h.session_of(m) {
                    let id = s["session_id"].as_str().unwrap().to_owned();
                    self.sessions.insert(id, m.to_owned());
                }
            }
        }

        fn wait(&mut self, ms: u64) -> Vec<Event> {
            self.h.clock.advance(ms);
            self.h.tick().unwrap()
        }

        fn ask(&mut self, who: &str, echo: bool, method: &str, p: &Value) -> (Value, Vec<Event>) {
            if who == "operator" && gate_kind(method).is_some() {
                self.h.approve(who, method, p).unwrap();
            }
            let c = self.h.caller(who).unwrap().on(ConnectionId(1));
            let r = self.h.call(&c.with_extension(echo), method, p);
            let answer = match &r.result {
                Ok(result) => json!({"result": result}),
                Err(_) => {
                    let whole: Value = serde_json::from_slice(&r.raw).unwrap();
                    json!({"error": whole["error"]})
                }
            };
            self.meet();
            let core = !method.starts_with("paseo.") && method != "operation.lookup";
            if self.echo && core && r.result.is_ok() && p.get("operation_id").is_some() {
                self.used
                    .push((who.to_owned(), method.to_owned(), p.clone()));
            }
            (answer, r.events)
        }

        /// A call of the extension, which has to work. A driver without the echo gets no hint
        /// of it, unless there is work that it sees.
        fn ext(&mut self, who: &str, method: &str, p: &Value) -> Value {
            let (answer, events) = self.ask(who, true, method, p);
            assert!(reason(&answer).is_none(), "{method} {p}: {answer}");
            let hint = |e: &Event| matches!(e, Event::LifecycleAvailable { .. });
            if self.unaware && who == "operator" && events.iter().any(hint) {
                let (all, _) = self.ask("operator", false, "intent.list", &on());
                let mut all = all["result"]["intents"].as_array().unwrap().iter();
                assert!(
                    all.any(|i| i["state"] == "pending"),
                    "{method} gives a hint"
                );
            }
            answer["result"].clone()
        }

        /// Neither an answer nor an event names a hidden intent, its kind or its key.
        fn nothing_hidden(&self, method: &str, seen: &str) {
            for (at, _) in seen.match_indices("int_") {
                let id = seen
                    .get(at..at.saturating_add(30))
                    .and_then(|t| t.parse().ok());
                let of = id.and_then(|id| self.h.service.store().intent(&id).unwrap());
                assert!(of.is_none_or(|i| !i.is_extension()), "{method}: {seen}");
            }
            for word in [
                "\"mode_revision\"",
                "\"native_mode\"",
                "\"paseo_placement\"",
                "\"workspace_ref\"",
                "\"transition\"",
                "\"registration",
                "\"publication_digest\"",
                "\"project_ref\"",
                "\"restore\"",
                "\"publish\"",
                "\"workspace\"",
                "\"rebind\"",
                "rk-hidden",
                "\"origin\":\"placement\"",
                "\"ext_paseo\"",
            ] {
                assert!(!seen.contains(word), "{word} in {method}: {seen}");
            }
        }

        /// A call without the echo, written down with its events and those of the next second.
        fn say(&mut self, who: &str, method: &str, p: &Value) -> Value {
            let (answer, mut events) = self.ask(who, self.echo, method, p);
            events.extend(self.wait(1_000));
            if !self.echo {
                self.nothing_hidden(method, &format!("{answer} {events:?}"));
            }
            let mut told: Vec<Value> = events
                .iter()
                .map(|e| match e {
                    Event::MessageState { params, .. } => {
                        let p = json!(params);
                        json!({"message.state": p["state"], "seq": p["message_id"]["origin_seq"]})
                    }
                    Event::DeliveryAvailable { .. } => json!("delivery.available"),
                    Event::LifecycleAvailable { .. } => json!("lifecycle.available"),
                    Event::InboxAvailable { .. } => json!("inbox.available"),
                })
                .collect();
            told.sort_by_key(Value::to_string);
            // A lookup shows the result of the method that it names.
            let of = p["method"].as_str().unwrap_or(method).to_owned();
            let seen = self.named(&answer);
            self.log.push((of, seen, told));
            answer
        }

        /// As [`Self::say`], and the script repeats the call and looks it up.
        fn act(&mut self, who: &'static str, method: &'static str, p: &Value) -> Value {
            self.repeats.push((who, method, p.clone()));
            self.say(who, method, p)
        }

        /// The answer with a name for each ID: the same for the same thing in both worlds, also
        /// when one of them has more rows. Cursors and digests over IDs are left out.
        fn named(&mut self, v: &Value) -> Value {
            let all = self.h.service.store().all_intents(&self.h.swarm).unwrap();
            let keys = all.iter().map(|i| {
                let name = format!("{} {}", i.kind, i.replay_key.as_str());
                (i.intent_id.to_string(), name)
            });
            let keys: BTreeMap<String, String> = keys.collect();
            self.name_in(&keys, v)
        }

        fn name_in(&mut self, keys: &BTreeMap<String, String>, v: &Value) -> Value {
            match v {
                Value::String(s) => json!(self.text(keys, s)),
                Value::Array(a) => a.iter().map(|v| self.name_in(keys, v)).collect(),
                Value::Object(o) => {
                    let fields = o.iter().map(|(k, v)| {
                        let random = ["token", "params_digest", "proposal_digest"];
                        let v = if random.contains(&k.as_str()) || k.ends_with("cursor") {
                            json!("present")
                        } else {
                            self.name_in(keys, v)
                        };
                        (k.clone(), v)
                    });
                    fields.collect()
                }
                other => other.clone(),
            }
        }

        fn text(&mut self, keys: &BTreeMap<String, String>, t: &str) -> String {
            // The key of an archive that the kernel issues ends with the epoch.
            if let Some((session, _)) = t
                .strip_prefix("kernel-archive:")
                .and_then(|r| r.rsplit_once(':'))
            {
                return format!("kernel-archive {}", self.text(keys, session));
            }
            let id = t.split_once('_').filter(|(_, id)| {
                id.len() == 26
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
            });
            let Some((kind, _)) = id else {
                return t.to_owned();
            };
            if let Some(key) = keys.get(t) {
                let (kind, key) = key.split_once(' ').unwrap();
                return format!("<{kind} {}>", self.text(&BTreeMap::new(), key));
            }
            if let Some(member) = self.sessions.get(t) {
                return format!("<session of {member}>");
            }
            let next = self.order.keys().filter(|k| k.starts_with(kind)).count();
            let n = self.order.entry(t.to_owned()).or_insert(next);
            format!("<{kind} {n}>")
        }

        /// The current session of a member, or one that never was.
        fn session(&self, member: &str) -> Value {
            let never = json!({"session_id": "sess_9999999999ABCDEFGHJKMNPQRS", "epoch": 1});
            self.h.session_of(member).unwrap_or(never)
        }

        fn attach(&mut self, who: &'static str, echo: bool, generation: u64) {
            let p = json!({"swarm_id": SWARM, "worker_generation": generation,
                "binding_kinds": ["paseo"], "operation_id": format!("op-attach-{generation}")});
            self.unaware = !echo && !self.echo;
            if echo {
                self.ext(who, "driver.attach", &p);
            } else {
                self.say(who, "driver.attach", &p);
            }
        }

        /// Leases lifecycle work, and gives back what belongs to the extension.
        fn work(&mut self, who: &str, echo: bool) -> Vec<Value> {
            let r = if echo {
                self.ext(who, "driver.intents", &on())
            } else {
                self.say(who, "driver.intents", &on())["result"].clone()
            };
            let all = r["intents"].as_array().cloned().unwrap_or_default();
            let (hidden, core): (Vec<Value>, Vec<Value>) = all
                .into_iter()
                .partition(|i| i["origin"] == "placement" || i["kind"] == "publish");
            for i in core {
                let key = i["replay_key"].as_str().unwrap().to_owned();
                self.leased.insert(key, (who.to_owned(), i));
            }
            hidden
        }

        fn bind(&mut self, key: &str, member: &str) {
            let never = json!({"intent_id": "int_00000000000000000000000001"});
            let i = self.leased.get(key).map_or(never, |(_, i)| i.clone());
            let p = json!({"swarm_id": SWARM, "member_id": member,
                "operation_id": format!("op-bind-{member}"), "intent_id": i["intent_id"],
                "binding": {"kind": "paseo", "handle": format!("agent-{member}")}});
            self.act("driver", "session.bind", &p);
        }

        fn commit(&mut self, members: &[&str], id: &str) -> Value {
            let now = self.ext("operator", "policy.get", &on())["revision"].clone();
            json!({"swarm_id": SWARM, "operation_id": id, "digest": digest("dd"),
                "expected_revision": now, "policy": policy(members), "plan": []})
        }

        fn create(member: &str, key: &str) -> Value {
            json!([{"action": "create", "member_id": member, "binding_kind": "paseo",
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"), "replay_key": key}])
        }

        fn send(&mut self, from: &str, to: &str, key: &str) {
            let p = json!({"swarm_id": SWARM, "from": self.session(from), "to": to,
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
            self.say("driver", "message.send", &p);
        }

        fn delivery(&self, n: usize) -> Value {
            let never = json!({"delivery_id": "dlv_00000000000000000000000001", "lease_epoch": 1});
            self.deliveries.get(n).cloned().unwrap_or(never)
        }

        /// Every read, and the repeat and the lookup of what the script did since the last time.
        fn look(&mut self) {
            for (who, method, p) in std::mem::take(&mut self.repeats) {
                self.say(who, method, &p);
                let p = json!({"method": method, "operation_id": p["operation_id"]});
                self.say(who, "operation.lookup", &p);
            }
            let status = self.say("operator", "swarm.status", &on());
            let list = self.say("operator", "intent.list", &on());
            // The status counts the rows that the same connection sees, and no others.
            let counts = status["result"]["intents"].as_object().unwrap();
            for (state, n) in counts {
                let rows = list["result"]["intents"].as_array().unwrap().iter();
                let rows = rows.filter(|i| i["state"] == **state).count();
                assert_eq!(n, &json!(rows), "{state}: {status} {list}");
            }
            for method in ["message.list", "lineage.get", "member.proposals"] {
                self.say("operator", method, &on());
            }
            self.say("driver", "swarm.status", &on());
        }

        /// The core script. No step needs that an earlier one worked.
        fn script(&mut self, n: usize) {
            match n {
                0 => self.attach("driver", false, 1),
                1 => {
                    for (from, to, key) in [
                        ("lead", "rob", "k1"),
                        ("lead", "alice", "k2"),
                        ("alice", "bob", "k3"),
                        ("lead", "rob", "k4"),
                    ] {
                        self.send(from, to, key);
                    }
                }
                2 => {
                    let r = self.say("driver", "driver.lease", &json!({}));
                    self.deliveries = r["result"]["leases"].as_array().unwrap().clone();
                    self.deliveries
                        .sort_by_key(|l| l["message"]["message_id"]["origin_seq"].as_u64());
                    for (n, outcome) in ["uncertain", "handed_off"].iter().enumerate() {
                        let l = self.delivery(n);
                        let p = json!({"delivery_id": l["delivery_id"],
                            "lease_epoch": l["lease_epoch"], "outcome": {"kind": outcome}});
                        self.say("driver", "driver.report", &p);
                    }
                }
                3 => {
                    // The second one waits for an approval.
                    for (member, pool) in [("kid", "p2"), ("late", "p1")] {
                        let p = json!({"swarm_id": SWARM, "parent": self.session("lead"),
                            "member_id": member, "binding_kind": "paseo", "pool": pool, "grants": [],
                            "request_digest": digest("aa"), "launch_digest": digest("bb"),
                            "prompt_digest": digest("cc"), "replay_key": format!("rk-{member}"),
                            "operation_id": format!("op-spawn-{member}")});
                        self.act("driver", "member.spawn", &p);
                    }
                }
                4 | 12 => {
                    let member = if n == 4 { "rob" } else { "kid" };
                    let p = json!({"swarm_id": SWARM, "member_id": member,
                        "expected_session": self.session(member),
                        "replay_key": format!("rk-reset-{member}"),
                        "operation_id": format!("op-reset-{member}")});
                    self.act("operator", "member.reset", &p);
                }
                5 | 8 => {
                    self.work("driver", false);
                }
                6 => {
                    self.bind("rk-kid", "kid");
                    if let Some((_, i)) = self.leased.get("rk-reset-rob").cloned() {
                        let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                            "outcome": {"kind": "uncertain"}});
                        self.say("driver", "driver.intent_report", &p);
                    }
                }
                7 => {
                    let mut p = self.commit(&["lead", "alice", "bob", "rob", "carol"], "op-carol");
                    p["plan"] = Self::create("carol", "rk-carol");
                    if let Some(publication) = self.planned.take() {
                        if let Some(whole) = publication {
                            p["publication"] = whole;
                        }
                        self.ext("operator", "policy.commit", &p);
                        let p = json!({"method": "policy.commit", "operation_id": "op-carol"});
                        self.say("operator", "operation.lookup", &p);
                    } else {
                        self.act("operator", "policy.commit", &p);
                    }
                }
                9 => self.bind("rk-carol", "carol"),
                10 => {
                    let p = json!({"swarm_id": SWARM, "delivery_id": self.delivery(0)["delivery_id"],
                        "action": "requeue", "accept_duplicate": true, "operation_id": "op-again"});
                    self.act("operator", "delivery.resolve", &p);
                    self.send("lead", "rob", "k5");
                }
                11 => {
                    let (all, _) = self.ask("operator", false, "member.proposals", &on());
                    let all = all["result"]["proposals"].as_array().unwrap().clone();
                    let never = json!({"proposal_id": "prop_00000000000000000000000001",
                        "proposal_digest": digest("aa")});
                    let late = all
                        .iter()
                        .find(|p| p["member_id"] == "late")
                        .unwrap_or(&never);
                    let p = json!({"swarm_id": SWARM, "proposal_id": late["proposal_id"],
                        "proposal_digest": late["proposal_digest"], "operation_id": "op-late"});
                    self.act("operator", "member.approve", &p);
                }
                13 => {
                    let p = json!({"swarm_id": SWARM, "scope": "one", "actor": self.session("lead"),
                        "target_member_id": "kid", "operation_id": "op-end-kid"});
                    self.act("driver", "member.terminate", &p);
                    self.work("driver", false);
                }
                14 => {
                    self.wait(960_000);
                    self.say("driver", "driver.lease", &json!({}));
                }
                15 => {
                    let p = json!({"swarm_id": SWARM, "session": self.session("rob"),
                        "reason": "exited", "operation_id": "op-exit-rob"});
                    self.act("driver", "session.end", &p);
                    self.settle_visible("rob");
                }
                16 => {
                    let mut p = self.commit(&["lead", "alice", "bob", "rob", "carol"], "op-rob");
                    p["plan"] = Self::create("rob", "rk-rob");
                    self.act("operator", "policy.commit", &p);
                }
                _ => {
                    let p = self.commit(&["lead", "alice", "bob", "carol"], "op-less");
                    self.act("operator", "policy.commit", &p);
                }
            }
            self.look();
        }

        /// An operator without the echo ends all open work of a member that it sees.
        fn settle_visible(&mut self, member: &str) {
            for n in 0..4 {
                let (all, _) = self.ask("operator", false, "intent.list", &on());
                self.end_open(&all["result"], member, false, n);
            }
        }

        fn end_open(&mut self, all: &Value, member: &str, echo: bool, round: usize) {
            let open = ["pending", "uncertain"];
            for (n, i) in all["intents"].as_array().unwrap().iter().enumerate() {
                if i["member_id"] == member && open.contains(&i["state"].as_str().unwrap()) {
                    let p = json!({"intent_id": i["intent_id"], "action": "abandon",
                        "operation_id": format!("op-settle-{echo}-{round}-{n}")});
                    let (r, _) = self.ask("operator", echo, "intent.resolve", &p);
                    assert!(reason(&r).is_none(), "{r}");
                }
            }
        }

        fn begin(&mut self, extra: &Value) -> Value {
            let of = self.ext("operator", "paseo.swarm.mode.get", &on())["record"].clone();
            let lineage = self.h.service.store().authority(&self.h.swarm).unwrap();
            let revision = self.ext("operator", "policy.get", &on())["revision"].clone();
            let mut p = json!({"swarm_id": SWARM, "operation_id": format!("op-begin-{}", of["mode_revision"]),
                "expected_mode_revision": of["mode_revision"], "expected_policy_revision": revision,
                "expected_lineage_revision": lineage.unwrap().lineage_revision,
                "expected_placement_revision": of["placement_revision"],
                "expected_driver_epoch": of["driver_epoch"], "drain_timeout_ms": 60_000,
                "host": {"control_revision": 1, "worker_ref": "w", "barrier": {
                    "closed_at_ms": self.h.clock.wall().0, "workers_quiesced": true}}});
            let extra = extra.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(extra);
            if p["to"] == "native" {
                // Members and drivers change both, so the request does not name them.
                let fields = p.as_object_mut().unwrap();
                fields.remove("expected_lineage_revision");
                fields.remove("expected_placement_revision");
                fields.remove("expected_driver_epoch");
            }
            self.ext("operator", "paseo.swarm.mode.begin", &p)["transition_id"].clone()
        }

        fn begin_native(&mut self) -> Value {
            self.begin(&json!({"to": "native", "native_mode": "off"}))
        }

        fn back_to_kernel(&mut self, import: &[&str], driver: &str) {
            let now = self.ext("operator", "policy.get", &on())["policy"].clone();
            let mut members: Vec<Value> = now["members"].as_array().unwrap().clone();
            let mut all: Vec<Value> = members.iter().map(|m| m["member_id"].clone()).collect();
            if !import.is_empty() {
                for member in import {
                    members.push(
                        json!({"member_id": member, "role_id": "worker", "pool": "p1",
                        "parent_member_id": "lead"}),
                    );
                    all.push(json!(member));
                }
                let mut p = self.commit(&MEMBERS, "op-import");
                p.as_object_mut().unwrap().remove("plan");
                p["policy"] = now.clone();
                p["policy"]["members"] = json!(members);
                self.ext("operator", "policy.commit", &p);
            }
            let wire: PolicyWire = serde_json::from_value(now).unwrap();
            let id = self.begin(&json!({"to": "kernel", "import": import,
                "manifest_digest": manifest_digest(std::iter::empty()).unwrap().as_str(),
                "manifest_count": 0, "parentless_generated": [], "confirmed_differences": [],
                "placement": {"project_ref": "p", "workspace_ref": "w"}, "drivers": [driver],
                "resulting_policy_digest": wire.digest().unwrap().as_str(), "last_native_seq": 99}));
            let bindings: Vec<Value> = all
                .iter()
                .map(|m| {
                    json!({"member_id": m, "driver_id": driver,
                        "binding": {"kind": "paseo", "handle": m}})
                })
                .collect();
            let p = json!({"operation_id": "op-back", "transition_id": id, "bindings": bindings});
            self.ext("operator", "paseo.swarm.mode.commit", &p);
        }

        /// The step of the extension at one position of the script. The twin does what a core
        /// client can do too: the same drivers come and go, and the same time passes.
        fn inject(&mut self, step: Step, hidden: bool) {
            match step {
                MoveDone | MoveByAnother | MoveUncertain | MoveLapsed | MoveEnded
                | MoveEndedUnderAnId => self.inject_move(step, hidden),
                PublishDone | PublishFails | PublishWaits => {
                    if hidden {
                        let mut p = self.commit(&MEMBERS, "op-publish");
                        let now = self.ext("operator", "policy.get", &on());
                        p["policy"] = now["policy"].clone();
                        p["publication"] = publication();
                        self.ext("operator", "policy.commit", &p);
                    }
                    self.publish(step, hidden);
                }
                PlanPublishDone | PlanPublishFails | PlanPublishWaits => {
                    self.planned = Some(hidden.then(publication));
                    self.script(7);
                    self.publish(step, hidden);
                }
                Drains => {
                    if hidden {
                        self.begin_native();
                    }
                }
                Aborted => {
                    if hidden {
                        let id = self.begin_native();
                        let p =
                            json!({"transition_id": id, "reason": "r", "operation_id": "op-abort"});
                        self.ext("operator", "paseo.swarm.mode.abort", &p);
                    }
                }
                AwayAndBack | AwayAndBackWithImport => {
                    let id = hidden.then(|| self.begin_native());
                    self.wait(700_000);
                    if let Some(id) = id {
                        let p = json!({"transition_id": id, "operation_id": "op-away"});
                        self.ext("operator", "paseo.swarm.mode.commit", &p);
                        let import: &[&str] = if step == AwayAndBack { &[] } else { &["kid"] };
                        self.back_to_kernel(import, DRV);
                    }
                    self.attach("driver", false, 70);
                }
            }
            self.look();
        }

        fn inject_move(&mut self, step: Step, hidden: bool) {
            if hidden {
                let of = self.ext("operator", "paseo.swarm.mode.get", &on())["record"].clone();
                let p = json!({"swarm_id": SWARM, "operation_id": "op-move",
                    "expected_placement_revision": of["placement_revision"],
                    "placement": {"project_ref": "proj-9", "workspace_ref": "w"},
                    "rebind": [{"member_id": "rob", "expected_session": self.session("rob"),
                        "replay_key": "rk-hidden-move"}]});
                self.ext("operator", "paseo.placement.change", &p);
            }
            if matches!(step, MoveEnded | MoveEndedUnderAnId) {
                if hidden {
                    let all = self.ext("operator", "intent.list", &on());
                    let mut all = all["intents"].as_array().unwrap().iter();
                    let i = all.find(|i| i["kind"] == "rebind").unwrap();
                    let p = json!({"intent_id": i["intent_id"], "action": "abandon",
                        "operation_id": "op-end-move"});
                    self.ext("operator", "intent.resolve", &p);
                }
                if step == MoveEndedUnderAnId {
                    // A core `reset` of `lead`, ended under the same `operation_id`.
                    let p = json!({"swarm_id": SWARM, "member_id": "lead",
                        "expected_session": self.session("lead"), "replay_key": "rk-reset-lead",
                        "operation_id": "op-reset-lead"});
                    let i = self.say("operator", "member.reset", &p)["result"]["intent_id"].clone();
                    let p =
                        json!({"intent_id": i, "action": "abandon", "operation_id": "op-end-move"});
                    let ask = json!({"method": "intent.resolve", "operation_id": "op-end-move"});
                    self.say("operator", "operation.lookup", &ask);
                    self.act("operator", "intent.resolve", &p);
                }
                return;
            }
            let who = if step == MoveByAnother {
                "driver2"
            } else {
                "driver"
            };
            self.attach(who, true, 50);
            let mine = self.work(who, true);
            // While a core intent of `rob` runs, the `rebind` waits.
            if let Some(i) = mine.iter().find(|i| i["kind"] == "rebind") {
                if step == MoveUncertain {
                    let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                        "outcome": {"kind": "uncertain"}});
                    self.ext(who, "driver.intent_report", &p);
                }
                if matches!(step, MoveDone | MoveByAnother) {
                    let p = json!({"swarm_id": SWARM, "member_id": "rob", "operation_id": "op-moved",
                        "intent_id": i["intent_id"], "binding": {"kind": "paseo", "handle": "moved"}});
                    self.ext(who, "session.bind", &p);
                }
            }
            if step == MoveLapsed {
                self.wait(400_000);
            }
            if step != MoveByAnother {
                self.attach("driver", false, 60);
            }
        }

        /// What becomes of a hidden `publish`. The driver comes with the echo for it.
        fn publish(&mut self, step: Step, hidden: bool) {
            if matches!(step, PublishWaits | PlanPublishWaits) {
                return;
            }
            self.attach("driver", true, 50);
            let mine = self.work("driver", true);
            if hidden {
                let i = mine.iter().find(|i| i["kind"] == "publish").unwrap();
                let done = matches!(step, PublishDone | PlanPublishDone);
                let outcome = if done {
                    json!({"kind": "done"})
                } else {
                    json!({"kind": "refused", "retryable": false, "reason": "x"})
                };
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": outcome});
                self.ext("driver", "driver.intent_report", &p);
            }
            self.work("driver", true);
            self.attach("driver", false, 60);
        }
    }

    /// The differences between two answers, each with its name and its place.
    #[derive(Default)]
    struct Found {
        all: Vec<(Name, String)>,
        /// From here on the worlds do different work, and later calls cannot be compared.
        apart: bool,
    }

    /// The rows of a list by `key`. Of rows with the same key the newest has number 0.
    fn by(rows: &Value, key: impl Fn(&Value) -> String) -> BTreeMap<(String, usize), &Value> {
        let mut rows: Vec<&Value> = rows.as_array().unwrap().iter().collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r["issued_at_ms"].as_u64()));
        let mut all = BTreeMap::new();
        for r in rows {
            let k = key(r);
            let n = all.keys().filter(|(of, _)| *of == k).count();
            all.insert((k, n), r);
        }
        all
    }

    impl Found {
        fn add(&mut self, name: &str, place: &str, a: &Value, b: &Value) {
            let values = format!("{a:.300} | {b:.300}");
            self.all.push(((name.to_owned(), place.to_owned()), values));
        }

        fn call(&mut self, a: &(String, Value, Vec<Value>), b: &(String, Value, Vec<Value>)) {
            assert_eq!(a.0, b.0);
            let place = a.0.as_str();
            let (x, y) = (reason(&a.1), reason(&b.1));
            if x != y {
                self.add(y.unwrap_or("works only here"), place, &a.1, &b.1);
                self.apart = true;
                return;
            }
            self.walk(("answer", place), &a.1, &b.1);
            if a.2 != b.2 {
                let told = |e: &[Value], state: bool| -> Vec<Value> {
                    let of = e.iter().filter(|e| e.is_object() == state);
                    of.cloned().collect()
                };
                for (state, name, at) in [(true, "state", "message.state"), (false, "hint", place)]
                {
                    let (x, y) = (told(&a.2, state), told(&b.2, state));
                    if x != y {
                        self.add(name, at, &json!(x), &json!(y));
                    }
                }
            }
        }

        /// Two lists whose rows are found by a key.
        fn rows(
            &mut self,
            at: (&str, &str),
            what: &str,
            a: &Value,
            b: &Value,
            key: impl Fn(&Value) -> String + Copy,
        ) {
            let (x, mut y) = (by(a, key), by(b, key));
            for (k, v) in x {
                match y.remove(&k) {
                    Some(w) => self.walk(at, v, w),
                    None => {
                        let what = v["kind"].as_str().unwrap_or(what);
                        self.add(&format!("missing {what}"), at.1, v, &Value::Null);
                    }
                }
            }
            for v in y.values() {
                let what = v["kind"].as_str().unwrap_or(what);
                self.add(&format!("extra {what}"), at.1, &Value::Null, v);
            }
        }

        fn walk(&mut self, at: (&str, &str), a: &Value, b: &Value) {
            let (field, place) = at;
            let place = if matches!(field, "as_of" | "message_id") {
                field
            } else {
                place
            };
            match (a, b) {
                _ if a == b => {}
                (Value::Array(x), Value::Array(_)) if field == "leases" => {
                    let key = |l: &Value| l["delivery_id"].to_string();
                    if by(a, key).keys().eq(by(b, key).keys()) {
                        self.rows(at, "lease", a, b, key);
                    } else {
                        self.add("leases", place, &json!(x), b);
                        self.apart = true;
                    }
                }
                (Value::Array(_), Value::Array(_)) if field == "intents" => {
                    let key = |i: &Value| {
                        i.as_str()
                            .map_or_else(|| i["intent_id"].to_string(), str::to_owned)
                    };
                    // Other work was leased, so the next calls are about other things.
                    self.apart |=
                        place == "driver.intents" && !by(a, key).keys().eq(by(b, key).keys());
                    self.rows(at, "intent", a, b, key);
                }
                (Value::Array(_), Value::Array(_)) if field == "members" => {
                    self.rows(at, "member", a, b, |m| m["member_id"].to_string());
                }
                (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
                    for (v, w) in x.iter().zip(y) {
                        self.walk(at, v, w);
                    }
                }
                (Value::Object(x), Value::Object(y)) => self.object(at.1, place, x, y, a, b),
                _ => {
                    self.add(field, place, a, b);
                }
            }
        }

        fn object(
            &mut self,
            method: &str,
            place: &str,
            x: &Map<String, Value>,
            y: &Map<String, Value>,
            a: &Value,
            b: &Value,
        ) {
            let mut skip: Vec<&str> = Vec::new();
            let states = (a["state"].as_str(), b["state"].as_str());
            if let (Some(s), Some(t)) = states {
                let settled = [
                    "settled_at_ms",
                    "lease_epoch",
                    "outcome_unknown",
                    "reason",
                    "decided_at_ms",
                ];
                let intent = x.contains_key("intent_id") && x.contains_key("kind");
                if s != t
                    || a["outcome_unknown"] != b["outcome_unknown"]
                    || a["reason"] != b["reason"]
                {
                    let name = match b["reason"].as_str() {
                        _ if !intent => "state",
                        Some(why) if a["reason"] != b["reason"] => why,
                        _ if t == "pending" => "pending",
                        _ => "state",
                    };
                    self.add(name, place, a, b);
                    skip.push("state");
                    skip.extend(settled);
                }
            }
            for k in x.keys().chain(y.keys().filter(|k| !x.contains_key(*k))) {
                // `look` counts the rows; they are compared where they stand.
                let counts = [
                    "queued",
                    "dispatching",
                    "uncertain",
                    "occupied",
                    "queued_in",
                    "queued_out",
                ];
                if skip.contains(&k.as_str())
                    || k == "intents" && a[k].is_object()
                    || k == "read_at_ms"
                {
                    continue;
                }
                let place = if k == "as_of" || k == "message_id" {
                    method
                } else {
                    place
                };
                if counts.contains(&k.as_str()) && a[k] != b[k] {
                    self.add("state", place, a, b);
                } else {
                    self.walk((k, place), &a[k], &b[k]);
                }
            }
        }
    }

    fn spec() -> String {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/EXT-PASEO.md");
        std::fs::read_to_string(file).unwrap()
    }

    /// The names and places of the table in EXT-PASEO §15.12.
    fn table(spec: &str) -> BTreeSet<Name> {
        let after = spec.split_once("**Named exceptions.**").unwrap().1;
        let rows = after.lines().skip_while(|l| !l.starts_with('|'));
        let mut all = BTreeSet::new();
        for row in rows.take_while(|l| l.starts_with('|')).skip(2) {
            let quoted = |cell: &str| -> Vec<String> {
                cell.split('`')
                    .skip(1)
                    .step_by(2)
                    .map(str::to_owned)
                    .collect()
            };
            let mut cells = row.split('|').skip(1);
            let name = quoted(cells.next().unwrap())[0].clone();
            for place in quoted(cells.next().unwrap()) {
                all.insert((name.clone(), place));
            }
        }
        all
    }

    /// The positions of the script at which a step makes sense.
    fn positions(step: Step) -> Vec<usize> {
        match step {
            MoveDone | MoveByAnother | MoveUncertain | MoveLapsed | MoveEnded => (1..=15).collect(),
            PlanPublishDone | PlanPublishFails | PlanPublishWaits => vec![7],
            MoveEndedUnderAnId => vec![13],
            // The member that it imports has to live.
            AwayAndBackWithImport => (4..=13).collect(),
            _ => (1..=17).collect(),
        }
    }

    fn interleaved<S: FixtureStore>(step: Step, wanted: fn(usize) -> bool) {
        let spec = spec();
        let table = table(&spec);
        let section = spec.split_once("**What a connection without the echo sees.**");
        let section = section.unwrap().1;
        let mut may = BTreeSet::new();
        for (sentence, steps, names) in SENTENCES {
            assert!(section.contains(sentence), "not in SPEC §15.12: {sentence}");
            if steps.contains(&step) {
                may.extend(
                    names
                        .iter()
                        .map(|(n, p)| ((*n).to_owned(), (*p).to_owned())),
                );
            }
        }
        for (name, places) in rows_of(step) {
            for place in places {
                let row = ((*name).to_owned(), (*place).to_owned());
                assert!(
                    table.contains(&row),
                    "not in the table of SPEC §15.12: {row:?}"
                );
                may.insert(row);
            }
        }
        let mut met = BTreeSet::new();
        let mut held = 0_usize;
        let mut not_named = BTreeMap::new();
        for at in positions(step).into_iter().filter(|at| wanted(*at)) {
            let mut worlds = [World::<S>::new(), World::<S>::new()];
            for (w, hidden) in worlds.iter_mut().zip([false, true]) {
                for n in 0..at {
                    w.script(n);
                }
                w.log.clear();
                w.inject(step, hidden);
            }
            let plan = matches!(step, PlanPublishDone | PlanPublishFails | PlanPublishWaits);
            let mut apart = false;
            for n in at.saturating_add(usize::from(plan))..=18 {
                let [a, b] = &mut worlds;
                let logs = (std::mem::take(&mut a.log), std::mem::take(&mut b.log));
                for (x, y) in logs.0.iter().zip(&logs.1) {
                    if apart {
                        break;
                    }
                    let mut found = Found::default();
                    found.call(x, y);
                    apart = found.apart;
                    for (name, values) in found.all {
                        if !may.contains(&name) {
                            let at = format!("{step:?} at {at}, before {n}: {values}");
                            not_named.entry(name.clone()).or_insert(at);
                        }
                        met.insert(name);
                    }
                }
                assert!(apart || logs.0.len() == logs.1.len());
                // Other sessions, other work: from here on only what is hidden is looked for.
                apart |= matches!(step, AwayAndBack | AwayAndBackWithImport);
                if n == 18 {
                    break;
                }
                for w in &mut worlds {
                    w.script(n);
                }
                // What holds `rob` shows only with the echo, and an operator with it ends it.
                if n == 16 && matches!(step, MoveUncertain | MoveLapsed) {
                    held = held.saturating_add(usize::from(way_out(&mut worlds[1])));
                }
            }
        }
        if matches!(step, MoveUncertain | MoveLapsed) {
            assert!(held > 0, "{step:?} never holds the member");
        }
        let show = |all: &BTreeMap<Name, String>| {
            let all = all.iter().map(|((n, p), v)| format!("{n} @ {p}: {v}"));
            all.collect::<Vec<_>>().join("\n")
        };
        assert!(not_named.is_empty(), "{step:?}:\n{}", show(&not_named));
        if positions(step).into_iter().all(wanted) {
            let idle: Vec<&Name> = may.difference(&met).collect();
            assert!(idle.is_empty(), "{step:?} never causes {idle:?}");
        }
    }

    /// Whether a hidden intent still holds `rob`. Then only an operator with the echo can end
    /// it, and `rob` is free again.
    fn way_out<S: FixtureStore>(w: &mut World<S>) -> bool {
        let all = w.ext("operator", "intent.list", &on());
        let mut all = all["intents"].as_array().unwrap().iter();
        let open = |i: &Value| i["state"] == "pending" || i["state"] == "uncertain";
        if !all.any(|i| i["origin"] == "placement" && open(i)) {
            return false;
        }
        let mut p = w.commit(&["lead", "alice", "bob", "rob", "carol"], "op-rob-again");
        p["plan"] = World::<S>::create("rob", "rk-rob-again");
        let (r, _) = w.ask("operator", false, "policy.commit", &p);
        assert_eq!(reason(&r), Some("member_busy"), "{r}");
        for n in 0..3 {
            let all = w.ext("operator", "intent.list", &on());
            w.end_open(&all, "rob", true, n);
        }
        let (r, _) = w.ask("operator", false, "policy.commit", &p);
        assert_eq!(reason(&r), None, "{r}");
        true
    }

    /// Every core method on a Swarm with hidden work. Without the echo, a repeat and a lookup
    /// show what they show with it, less what is hidden.
    fn used_on_hidden_work<S: FixtureStore>() {
        let mut w = World::<S>::new();
        w.echo = true;
        for n in 0..=7 {
            w.script(n);
        }
        let of = w.ext("operator", "paseo.swarm.mode.get", &on())["record"].clone();
        let moves: Vec<Value> = ["kid", "alice", "bob"]
            .iter()
            .map(|m| {
                json!({"member_id": m, "expected_session": w.session(m),
                    "replay_key": format!("rk-hidden-{m}")})
            })
            .collect();
        let p = json!({"swarm_id": SWARM, "operation_id": "op-move", "rebind": moves,
            "expected_placement_revision": of["placement_revision"],
            "placement": {"project_ref": "proj-9", "workspace_ref": "w"}});
        w.ext("operator", "paseo.placement.change", &p);
        // `kid`: it may have run. `alice`: it is done. `bob`: the operator ends it.
        for i in w.work("driver", true) {
            let member = i["member_id"].as_str().unwrap().to_owned();
            if member == "kid" {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "uncertain"}});
                w.ext("driver", "driver.intent_report", &p);
            }
            if member == "alice" {
                let p = json!({"swarm_id": SWARM, "member_id": member,
                    "operation_id": "op-moved", "intent_id": i["intent_id"],
                    "binding": {"kind": "paseo", "handle": "moved"}});
                w.ext("driver", "session.bind", &p);
            }
        }
        w.attach("driver", true, 3);
        let all = w.ext("operator", "intent.list", &on());
        w.end_open(&all, "bob", true, 0);
        let mut p = w.commit(&MEMBERS, "op-publish");
        p["policy"] = w.ext("operator", "policy.get", &on())["policy"].clone();
        p["publication"] = publication();
        w.ext("operator", "policy.commit", &p);
        for (member, op) in [("kid", "op-end-kid"), ("kid", "op-end-again")] {
            let p = json!({"swarm_id": SWARM, "scope": "one", "actor": w.session("lead"),
                "target_member_id": member, "operation_id": op});
            w.ask("driver", true, "member.terminate", &p);
        }
        for n in 8..=17 {
            w.script(n);
        }
        let p = json!({"swarm_id": SWARM, "parent": w.session("lead"), "member_id": "more",
            "binding_kind": "paseo", "pool": "p1", "grants": [], "request_digest": digest("aa"),
            "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
            "replay_key": "rk-more", "operation_id": "op-spawn-more"});
        let r = w.ext("driver", "member.spawn", &p);
        let p = json!({"swarm_id": SWARM, "proposal_id": r["proposal"]["proposal_id"],
            "operation_id": "op-no-more"});
        w.ext("operator", "member.reject", &p);
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": "op-release"});
        w.ext("operator", "member.release", &p);
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "credential": {},
            "expected_session": w.session("bob"), "operation_id": "op-open"});
        w.ext("operator", "session.open", &p);
        let p = json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "op-detach"});
        w.ext("driver", "driver.detach", &p);
        w.echo = false;

        let mut on_hidden = BTreeSet::new();
        let mut methods = BTreeSet::new();
        for (who, method, p) in std::mem::take(&mut w.used) {
            let all = w.h.service.store().all_intents(&w.h.swarm).unwrap();
            let is_hidden = |v: &Value| {
                let of = |i: &Intent| i.is_extension() && *v == json!(i.intent_id.to_string());
                all.iter().any(of)
            };
            let ask = json!({"method": method, "operation_id": p["operation_id"]});
            let mut whole = w.ext(&who, "operation.lookup", &ask);
            assert_eq!(whole["status"], "committed", "{method} {p}");
            let mut expected = whole["result"].take();
            let mut hidden = is_hidden(&p["intent_id"]) || p.get("publication").is_some();
            if let Some(ids) = expected.get_mut("intents").and_then(Value::as_array_mut) {
                let before = ids.len();
                ids.retain(|i| !is_hidden(i) && !is_hidden(&i["intent_id"]));
                hidden |= before != ids.len();
            }
            if let Some(o) = expected.as_object_mut() {
                hidden |= o.remove("mode_revision").is_some();
            }
            let (seen, _) = w.ask(&who, false, "operation.lookup", &ask);
            let (with, _) = w.ask(&who, true, &method, &p);
            let (again, _) = w.ask(&who, false, &method, &p);
            w.nothing_hidden(&method, &format!("{seen} {again}"));
            let resolved = method == "intent.resolve" && hidden;
            if resolved {
                let never = json!({"method": method, "operation_id": "op-never"});
                let (never, _) = w.ask(&who, false, "operation.lookup", &never);
                assert_eq!(seen, never);
            } else {
                whole["result"] = expected.clone();
                assert_eq!(seen["result"], whole, "{method} {p}");
            }
            let refused = match method.as_str() {
                "intent.resolve" if resolved => Some("approval_required"),
                "session.open" => Some("forbidden"),
                "policy.commit" if p.get("publication").is_some() => Some("invalid_params"),
                // An attachment that is over is over for both.
                _ => reason(&with),
            };
            assert_eq!(reason(&again), refused, "{method} {p}: {again}");
            if method == "driver.attach" {
                // Never a stored result (§14.2), so only the fields are those of the lookup.
                let fields = |v: &Value| -> Option<Vec<String>> {
                    Some(v.as_object()?.keys().cloned().collect())
                };
                let shown = fields(&again["result"]);
                assert!(shown.is_none() || shown == fields(&expected), "{again}");
            } else if refused.is_none() {
                assert_eq!(again["result"], expected, "{method} {p}");
            }
            if hidden {
                on_hidden.insert(method.clone());
            }
            methods.insert(method);
        }
        let expected = [
            "driver.attach",
            "intent.resolve",
            "member.terminate",
            "policy.commit",
            "session.bind",
        ];
        assert_eq!(on_hidden, expected.map(str::to_owned).into());
        // Neither is about work on a registered Swarm: one makes another Swarm, and the other
        // gives a session that is there another credential.
        methods.extend(["swarm.create", "session.credential.issue"].map(str::to_owned));
        assert_eq!(methods, with_operation_id());
    }

    /// Every core method whose params have an `operation_id`.
    fn with_operation_id() -> BTreeSet<String> {
        let mut all = BTreeSet::new();
        for schema in schemas() {
            for (k, v) in schema["$defs"].as_object().into_iter().flatten() {
                let name = k.split_once(".params").map(|(n, _)| n.to_owned());
                let named = v["properties"].get("operation_id").is_some();
                all.extend(name.filter(|n| named && !n.starts_with("paseo.")));
            }
        }
        all.remove("operation.lookup");
        all
    }

    /// On the memory store at every position. SQLite takes ten times as long, and gets some.
    fn some_positions(at: usize) -> bool {
        matches!(at, 4 | 7 | 9 | 13)
    }

    /// How a member gets another session.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Moved {
        /// A hidden `rebind`, done by the driver of the old session or by another one.
        Rebind,
        RebindByAnother,
        /// A switch away and back whose commit names another driver.
        SwitchToAnother,
    }

    /// Every call with which a driver acts for a session, with the current one of `member`.
    fn acts<S: FixtureStore>(w: &World<S>, member: &str) -> Vec<(&'static str, Value)> {
        let s = w.session(member);
        let to = if member == "lead" { "alice" } else { "lead" };
        // `lead` sent it to `rob`, so both have it in their history.
        let message = w.delivery(0)["message"]["message_id"].clone();
        vec![
            (
                "message.send",
                json!({"swarm_id": SWARM, "from": s, "to": to, "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "k-act"}),
            ),
            ("message.get", json!({"message_id": message, "viewer": s})),
            ("message.list", json!({"swarm_id": SWARM, "viewer": s})),
            (
                "member.spawn",
                json!({"swarm_id": SWARM, "parent": s, "member_id": "new",
                "binding_kind": "paseo", "pool": "p2", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rk-new", "operation_id": "op-act"}),
            ),
            (
                "member.terminate",
                json!({"swarm_id": SWARM, "scope": "one", "actor": s,
                "target_member_id": "kid", "operation_id": "op-act"}),
            ),
            (
                "capability.check",
                json!({"swarm_id": SWARM, "actor": s, "scope": to,
                "capability": "team.message", "purpose": "other"}),
            ),
            (
                "driver.availability",
                json!({"swarm_id": SWARM, "session": s, "report_id": "r",
                "state": "unavailable", "reason": "usage_limit", "retry_after_ms": 60_000}),
            ),
            (
                "driver.occupancy",
                json!({"sessions": [{"session": s, "state": "running"}]}),
            ),
            (
                "driver.reconcile",
                json!({"sessions": [{"session": s, "state": "running"}],
                "deliveries": []}),
            ),
            (
                "session.credential.issue",
                json!({"swarm_id": SWARM, "session": s}),
            ),
            (
                "session.credential.revoke",
                json!({"swarm_id": SWARM, "session": s}),
            ),
            (
                "session.end",
                json!({"swarm_id": SWARM, "session": s, "reason": "exited",
                "operation_id": "op-act"}),
            ),
            (
                "driver.detach",
                json!({"swarm_id": SWARM, "end_sessions": true,
                "operation_id": "op-act"}),
            ),
        ]
    }

    /// Two worlds with a member `kid`, both drivers attached, and a credential of `member` from
    /// before. In the second one `member` has got another session.
    fn moved<S: FixtureStore>(how: Moved, member: &str) -> [(World<S>, Caller); 2] {
        [false, true].map(|hidden| {
            let mut w = World::<S>::new();
            for n in 0..=3 {
                w.script(n);
            }
            w.work("driver", false);
            w.bind("rk-kid", "kid");
            let p = json!({"swarm_id": SWARM, "session": w.session(member)});
            let old = w.ext("driver", "session.credential.issue", &p)["credential_id"].clone();
            let swarm = SWARM.parse().unwrap();
            let old = Caller::session(old.as_str().unwrap().parse().unwrap(), swarm);
            let old = old.on(ConnectionId(2));
            let by = if how == Moved::Rebind {
                "driver"
            } else {
                "driver2"
            };
            if how == Moved::SwitchToAnother {
                let id = hidden.then(|| w.begin_native());
                w.wait(700_000);
                if let Some(id) = id {
                    let p = json!({"transition_id": id, "operation_id": "op-away"});
                    w.ext("operator", "paseo.swarm.mode.commit", &p);
                    w.back_to_kernel(&["kid"], DRV2);
                }
            } else {
                w.attach(by, true, 50);
                if hidden {
                    let of = w.ext("operator", "paseo.swarm.mode.get", &on())["record"].clone();
                    let p = json!({"swarm_id": SWARM, "operation_id": "op-move",
                        "expected_placement_revision": of["placement_revision"],
                        "placement": {"project_ref": "proj-9", "workspace_ref": "w"},
                        "rebind": [{"member_id": member, "expected_session": w.session(member),
                            "replay_key": "rk-hidden-move"}]});
                    w.ext("operator", "paseo.placement.change", &p);
                    let i = w.work(by, true)[0].clone();
                    let p = json!({"swarm_id": SWARM, "member_id": member,
                        "operation_id": "op-moved", "intent_id": i["intent_id"],
                        "binding": {"kind": "paseo", "handle": "moved"}});
                    w.ext(by, "session.bind", &p);
                }
            }
            w.attach("driver", false, 60);
            w.attach("driver2", false, 60);
            (w, old)
        })
    }

    /// Who may act for the session of a member after it got another one. Each call is made in
    /// worlds of its own. Those that the former driver loses are the places of `not_found`.
    fn acts_for_a_session<S: FixtureStore>(how: Moved, members: &[&str]) {
        let spec = spec();
        let places: BTreeSet<String> = table(&spec)
            .into_iter()
            .filter_map(|(name, place)| (name == "not_found").then_some(place))
            .collect();
        for sentence in [
            "the credentials of the old one stop working",
            "The new session belongs to the driver that completed the `rebind`, as a session that \
             a switch binds belongs to the driver that the commit names",
            "a call that names it gets `not_found`, `driver.reconcile` lists it in \
             `stale_sessions`, and `driver.occupancy` and `driver.detach` pass over it",
        ] {
            assert!(spec.contains(sentence), "not in SPEC §15.12: {sentence}");
        }
        let (mut lost, mut named) = (BTreeSet::new(), BTreeSet::new());
        for member in members {
            let [(twin, _), _] = moved::<S>(how, member);
            for (n, (method, p)) in acts(&twin, member).into_iter().enumerate() {
                if p.to_string()
                    .contains(twin.session(member)["session_id"].as_str().unwrap())
                {
                    named.insert(method.to_owned());
                }
                for who in ["driver", "driver2"] {
                    let [(mut a, old_a), (mut b, old_b)] = moved::<S>(how, member);
                    if n == 0 && who == "driver" {
                        let info = |w: &mut World<S>, c: &Caller| {
                            w.h.call(c, "session.info", &json!({})).result.is_ok()
                        };
                        assert!(info(&mut a, &old_a));
                        assert!(!info(&mut b, &old_b), "{how:?}: the old credential works");
                    }
                    let before = (occupied(&mut a), occupied(&mut b));
                    let x = a.say(who, method, &acts(&a, member)[n].1);
                    let y = b.say(who, method, &acts(&b, member)[n].1);
                    let case = format!("{how:?} {member} {who} {method}: {x} | {y}");
                    // The driver of the session in the first world, and in the second one.
                    let owner = if how == Moved::Rebind {
                        "driver"
                    } else {
                        "driver2"
                    };
                    let (was, is) = (who == "driver", who == owner);
                    let of = |v: &Value, m: &str| {
                        let all = v["result"]["ended_sessions"].as_array().unwrap();
                        all.iter().any(|e| e["member_id"] == m)
                    };
                    match method {
                        "driver.occupancy" => {
                            assert_eq!(x, json!({"result": {}}), "{case}");
                            assert_eq!(y, x, "{case}");
                            // Nothing else of the pool of `lead` is in use.
                            let more = |w: &mut World<S>, before: u64| occupied(w) > before;
                            let counts = (more(&mut a, before.0), more(&mut b, before.1));
                            assert!(
                                *member == "rob" || counts == (was, is),
                                "{case}: {counts:?}"
                            );
                        }
                        "driver.detach" => {
                            assert_eq!((of(&x, member), of(&y, member)), (was, is), "{case}");
                        }
                        "driver.reconcile" => {
                            let stale = |v: &Value| {
                                !v["result"]["stale_sessions"].as_array().unwrap().is_empty()
                            };
                            assert_eq!((stale(&x), stale(&y)), (!was, !is), "{case}");
                        }
                        _ => {
                            // `rob` may not spawn or terminate, whoever asks for him.
                            let none = Some("not_found");
                            let (x, y) = (reason(&x), reason(&y));
                            assert_eq!(x == none, !was, "{case}");
                            assert_eq!(y == none, !is, "{case}");
                            if was && is {
                                assert_eq!(x, y, "{case}");
                            }
                            if x.is_none() && y == none {
                                lost.insert(method.to_owned());
                            }
                        }
                    }
                }
            }
        }
        let expected = if how == Moved::Rebind {
            BTreeSet::new()
        } else {
            places
        };
        assert_eq!(lost, expected, "{how:?}: the places of `not_found`");
        // An operator's: these do not act for a session, whoever owns it.
        named.extend(
            [
                "member.reset",
                "policy.commit",
                "session.open",
                "swarm.create",
            ]
            .map(str::to_owned),
        );
        assert_eq!(named, with_a_session());
    }

    /// How many members of the pool of `lead` a driver has reported as at work.
    fn occupied<S: FixtureStore>(w: &mut World<S>) -> u64 {
        let all = w.say("operator", "swarm.status", &on());
        let mut pools = all["result"]["pools"].as_array().unwrap().iter();
        let of = pools.find(|p| p["pool"] == "p1").unwrap();
        of["occupied"].as_u64().unwrap()
    }

    /// Every core method whose params name a session.
    fn with_a_session() -> BTreeSet<String> {
        fn names(v: &Value, all: &BTreeMap<String, Value>, seen: &mut BTreeSet<String>) -> bool {
            match v {
                Value::Object(o) => o.iter().any(|(k, v)| {
                    let Some(of) = v.as_str().filter(|_| k == "$ref") else {
                        return names(v, all, seen);
                    };
                    let of = of.rsplit('/').next().unwrap().to_owned();
                    let next = all.get(&of);
                    of == "session_ref"
                        || seen.insert(of) && next.is_some_and(|v| names(v, all, seen))
                }),
                Value::Array(a) => a.iter().any(|v| names(v, all, seen)),
                _ => false,
            }
        }
        let mut all = BTreeMap::new();
        for schema in schemas() {
            for (k, v) in schema["$defs"].as_object().into_iter().flatten() {
                all.insert(k.clone(), v.clone());
            }
        }
        let params = all
            .iter()
            .filter(|(k, _)| k.contains(".params") && !k.starts_with("paseo."));
        let params = params.filter(|(_, v)| names(v, &all, &mut BTreeSet::new()));
        params
            .map(|(k, _)| k.split_once(".params").unwrap().0.to_owned())
            .collect()
    }

    fn schemas() -> Vec<Value> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/schema");
        let files = std::fs::read_dir(dir).unwrap();
        files
            .map(|f| serde_json::from_slice(&std::fs::read(f.unwrap().path()).unwrap()).unwrap())
            .collect()
    }

    macro_rules! each_step {
        ($($name:ident $step:ident)*) => {$(
            mod $name {
                #[test]
                fn memory() {
                    super::interleaved::<super::MemoryStore>(super::Step::$step, |_| true);
                }
                #[test]
                fn sqlite() {
                    super::interleaved::<super::SqliteStore>(super::Step::$step, super::some_positions);
                }
            }
        )*};
    }
    each_step!(
        move_done MoveDone
        move_by_another MoveByAnother
        move_uncertain MoveUncertain
        move_lapsed MoveLapsed
        move_ended MoveEnded
        move_ended_under_an_id MoveEndedUnderAnId
        publish_done PublishDone
        publish_fails PublishFails
        publish_waits PublishWaits
        plan_publish_done PlanPublishDone
        plan_publish_fails PlanPublishFails
        plan_publish_waits PlanPublishWaits
        drains Drains
        aborted Aborted
        away_and_back AwayAndBack
        away_and_back_with_import AwayAndBackWithImport
    );

    mod used_on_hidden_work {
        #[test]
        fn memory() {
            super::used_on_hidden_work::<super::MemoryStore>();
        }
        #[test]
        fn sqlite() {
            super::used_on_hidden_work::<super::SqliteStore>();
        }
    }

    mod acts_after_a_rebind {
        #[test]
        fn memory() {
            super::acts_for_a_session::<super::MemoryStore>(super::Moved::Rebind, &["rob", "lead"]);
        }
        #[test]
        fn sqlite() {
            super::acts_for_a_session::<super::SqliteStore>(super::Moved::Rebind, &["lead"]);
        }
    }

    mod acts_after_a_rebind_by_another {
        #[test]
        fn memory() {
            super::acts_for_a_session::<super::MemoryStore>(
                super::Moved::RebindByAnother,
                &["rob", "lead"],
            );
        }
        #[test]
        fn sqlite() {
            super::acts_for_a_session::<super::SqliteStore>(
                super::Moved::RebindByAnother,
                &["lead"],
            );
        }
    }

    mod acts_after_a_switch_to_another {
        #[test]
        fn memory() {
            super::acts_for_a_session::<super::MemoryStore>(
                super::Moved::SwitchToAnother,
                &["rob", "lead"],
            );
        }
        #[test]
        fn sqlite() {
            super::acts_for_a_session::<super::SqliteStore>(
                super::Moved::SwitchToAnother,
                &["lead"],
            );
        }
    }
}
