//! What a connection without the `ext.paseo` echo sees of the migration extension: nothing
//! beside the exceptions that SPEC §15.12 names (H1-6 part 3). Two Swarms differ only in
//! the history of the extension, and every core method and event is asked of both. The list
//! of exceptions is read from the SPEC, that of methods and events from the schemas. Both
//! store backends, without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::switch::HandbackPart;
    use swarm_kernel_core::ext_paseo::switch::SwitchStore;
    use swarm_kernel_core::ids::IntentId;
    use swarm_kernel_core::lineage::IntentState;
    use swarm_kernel_core::operator::gate_kind;
    use swarm_kernel_core::shown::EventPage;
    use swarm_kernel_core::traits::Clock;
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::PlacementWire;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::event::Event;
    use swarm_kernel_server::{Caller, OfflineCheck, OfflineRequest};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    /// The one method that shows the same with and without the echo: it gives the whole trail
    /// of the Swarm (`EXT-PASEO.md` §15.12). [`whole_trail`] says so; no other is let off.
    const WHOLE_TRAIL: &str = "audit.list";

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV2: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const MEMBERS: [&str; 4] = ["lead", "alice", "bob", "rob"];

    fn protocol() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol")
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

    /// A name with a place where it may differ: a field that holds it (`as_of`,
    /// `message_id`), or the method or event.
    type Used = BTreeSet<(String, String)>;

    fn used(set: &mut Used, name: &str, place: &str) {
        set.insert((name.to_owned(), place.to_owned()));
    }

    /// The table of exceptions in SPEC §15.12: a name, its places, the reason.
    fn exceptions() -> Used {
        let spec = std::fs::read_to_string(protocol().join("EXT-PASEO.md")).unwrap();
        let after = spec.split_once("**Named exceptions.**").unwrap().1;
        let table = after
            .lines()
            .skip_while(|l| !l.starts_with('|'))
            .take_while(|l| l.starts_with('|'));
        let mut all = Used::new();
        let mut names = BTreeSet::new();
        for row in table.skip(2) {
            let cells: Vec<&str> = row.split('|').map(str::trim).collect();
            assert_eq!(cells.len(), 5, "{row}");
            let quoted = |cell: &str| -> Vec<String> {
                let words = cell.split('`').skip(1).step_by(2);
                words.map(str::to_owned).collect()
            };
            let name = quoted(cells[1]);
            assert_eq!(format!("`{}`", name.join("")), cells[1], "not one name");
            assert!(names.insert(name[0].clone()), "two rows for {}", name[0]);
            let places = quoted(cells[2]);
            assert!(!places.is_empty(), "{row}");
            for place in places {
                assert!(all.insert((name[0].clone(), place)), "{row}");
            }
        }
        assert!(!all.is_empty());
        all
    }

    /// IDs by the order in which they appear, so that two worlds can be compared.
    #[derive(Default)]
    struct Names(BTreeMap<String, usize>);

    impl Names {
        fn text(&mut self, t: &str) -> String {
            let mut out = String::new();
            let mut word = String::new();
            for c in t.chars().chain([' ']) {
                if c.is_ascii_alphanumeric() || c == '_' {
                    word.push(c);
                    continue;
                }
                let id = word.split_once('_').filter(|(_, id)| {
                    id.len() >= 26 && !id.bytes().any(|b| b.is_ascii_lowercase() || b == b'_')
                });
                match id {
                    Some((kind, _)) => {
                        let next = self.0.len();
                        let n = *self.0.entry(word.clone()).or_insert(next);
                        out.push_str(&format!("<{kind} {n}>"));
                    }
                    None => out.push_str(&word),
                }
                word.clear();
                out.push(c);
            }
            out.pop();
            out
        }

        fn value(&mut self, v: &Value) -> Value {
            match v {
                Value::String(s) => Value::String(self.text(s)),
                Value::Array(a) => a.iter().map(|v| self.value(v)).collect(),
                Value::Object(o) => o
                    .iter()
                    .map(|(k, v)| {
                        let v = match k.as_str() {
                            // A cursor and a token are random; a digest covers random IDs.
                            "next_cursor"
                            | "members_next_cursor"
                            | "token"
                            | "params_digest"
                            | "proposal_digest" => json!("present"),
                            _ => self.value(v),
                        };
                        (k.clone(), v)
                    })
                    .collect(),
                other => other.clone(),
            }
        }
    }

    /// Where two answers differ.
    #[derive(Debug)]
    struct Difference {
        field: String,
        /// The object that holds the field when it is one that many answers share, else the
        /// method or the event.
        place: String,
        values: (Value, Value),
    }

    fn differences(at: (&str, &str), a: &Value, b: &Value, out: &mut Vec<Difference>) {
        let (field, place) = at;
        match (a, b) {
            (Value::Object(x), Value::Object(y)) if x.keys().eq(y.keys()) => {
                let place = match field {
                    "as_of" | "message_id" => field,
                    _ => x.get("event").and_then(Value::as_str).unwrap_or(place),
                };
                for (k, v) in x {
                    differences((k, place), v, &y[k], out);
                }
            }
            (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
                for (v, w) in x.iter().zip(y) {
                    differences(at, v, w, out);
                }
            }
            _ if a == b => {}
            _ => out.push(Difference {
                field: field.to_owned(),
                place: place.to_owned(),
                values: (a.clone(), b.clone()),
            }),
        }
    }

    /// Every intent ID in `text`, in whatever field it stands.
    fn intent_ids(text: &str) -> BTreeSet<IntentId> {
        let rest = text.match_indices("int_").map(|(at, _)| &text[at..]);
        rest.filter_map(|t| t.get(..30)?.parse().ok()).collect()
    }

    /// No answer without the echo names a field, a kind or a key of the extension.
    fn no_trace(name: &str, answer: &Value) {
        let text = answer.to_string();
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
            "proj-",
        ] {
            assert!(!text.contains(word), "{word} in {name}: {text}");
        }
    }

    /// The record of hidden work in a stored result never leaves the kernel.
    fn no_record(name: &str, text: &str) {
        assert!(!text.contains("\"ext_paseo\""), "{name}: {text}");
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
        names: Names,
        /// Every call without the echo: its name, and the answer with the events.
        log: Vec<(String, Value)>,
        answered: BTreeSet<String>,
        events: BTreeSet<&'static str>,
        /// The events after calls with the echo.
        heard: Vec<Event>,
        next: u32,
        approve: bool,
        /// Whether the calls of the script have the echo.
        echo: bool,
        /// Of the calls without the echo that worked, by method: how many there were, how
        /// many issued or changed hidden work, and how many came while such work was open.
        met: BTreeMap<String, [usize; 3]>,
    }

    impl<S: FixtureStore> World<S> {
        /// A `native` Swarm of the extension with its policy.
        fn native() -> Self {
            Self::of(&json!({"authority": {SWARM: {"authority": "native",
                "native_mode": "shadow", "mode_revision": 0}}}))
        }

        fn of(state: &Value) -> Self {
            let mut fixture = json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": policy(&MEMBERS),
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo", "availability"]},
                    "observer": {"kind": "observer", "id": OBS, "scopes": [SWARM],
                        "operator": OP, "capabilities": ["ext.paseo"]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]}},
                "passphrases": ["operator"],
                "grants": []
            });
            let all = fixture.as_object_mut().unwrap();
            all.extend(state.as_object().unwrap().clone());
            let h = authority_harness::<S>(&fixture).unwrap();
            Self {
                h,
                names: Names::default(),
                log: Vec::new(),
                answered: BTreeSet::new(),
                events: BTreeSet::new(),
                heard: Vec::new(),
                next: 0,
                approve: true,
                echo: false,
                met: BTreeMap::new(),
            }
        }

        /// The Swarm under kernel authority: after one switch, or with all that the
        /// extension can leave behind.
        fn new(history: bool) -> Self {
            let mut w = Self::native();
            let last = if history { 9 } else { 5 };
            if history {
                w.ext("paseo.shadow.window.open", &w.window());
                // With bound sessions and an imported member, so that every number that a
                // switch raises gets ahead of the other Swarm.
                w.import(3);
                w.back();
            }
            w.import(last);
            if history {
                let p = w.moved("proj-2", &[]);
                w.ext("paseo.placement.change", &p);
            }
            // The same commit, in one Swarm with the plan fields of the extension.
            let mut p = w.commit(&MEMBERS);
            if history {
                p["workspace"] = json!({"project_ref": "p", "binding_kind": "paseo", "replay_key": "rk-hidden-w"});
                p["publication"] = json!({"publication_digest": digest("cc"), "binding_kind": "paseo", "replay_key": "rk-hidden-p"});
            }
            w.ext("policy.commit", &p);
            if history {
                let p = w.moved("proj-3", &["rob"]);
                w.ext("paseo.placement.change", &p);
            }
            w
        }

        fn op_id(&mut self) -> String {
            self.next = self.next.wrapping_add(1);
            format!("op-{}", self.next)
        }

        fn who(&self, label: &str, extension: bool) -> Caller {
            let c = self.h.caller(label).unwrap();
            c.with_extension(extension).on(ConnectionId(1))
        }

        /// The hidden intents of the Swarm, and the state of each.
        fn hidden(&self) -> BTreeMap<IntentId, IntentState> {
            let all = self.h.service.store().all_intents(&self.h.swarm).unwrap();
            let hidden = all.iter().filter(|i| i.is_extension());
            hidden.map(|i| (i.intent_id, i.state)).collect()
        }

        /// Every call of these tests. Whatever the method is, a caller without the echo gets
        /// no ID of a hidden intent: not in the answer, and not in an event.
        fn ask(&mut self, c: &Caller, method: &str, p: &Value) -> Response {
            let before = self.hidden();
            let r = self.h.call(c, method, p);
            if !c.extension {
                let answer = r.result.as_ref().ok();
                let raw = String::from_utf8_lossy(&r.raw);
                let events = format!("{:?}", r.events);
                if method == WHOLE_TRAIL {
                    self.only_visible(method, p, &events);
                } else {
                    self.only_visible(method, p, &format!("{answer:?} {raw} {events}"));
                }
                if answer.is_some() {
                    let after = self.hidden();
                    let met = self.met.entry(method.to_owned()).or_default();
                    let open = after.values().any(|s| !s.is_terminal());
                    for (n, count) in [true, after != before, open].iter().zip(met) {
                        *count = count.saturating_add(usize::from(*n));
                    }
                }
            }
            r
        }

        /// Each intent ID in `seen` is that of a stored intent that is not hidden. The one
        /// that nobody stored is allowed only when the request named it.
        fn only_visible(&self, method: &str, p: &Value, seen: &str) {
            for id in intent_ids(seen) {
                match self.h.service.store().intent(&id).unwrap() {
                    Some(i) => assert!(
                        !i.is_extension(),
                        "{method} {p}: the ID of a hidden {} in {seen}",
                        i.kind
                    ),
                    None => assert!(
                        p.to_string().contains(&id.to_string()),
                        "{method} {p}: {id} is no stored intent in {seen}"
                    ),
                }
            }
        }

        /// A call with the echo, which has to work.
        fn ext(&mut self, method: &str, p: &Value) -> Value {
            let role = if method.starts_with("driver.") {
                "driver"
            } else {
                "operator"
            };
            let c = self.who(role, true);
            if role == "operator" && gate_kind(method).is_some() {
                self.h.approve(role, method, p).unwrap();
            }
            let r = self.ask(&c, method, p);
            let raw = r.raw.clone();
            no_record(method, &String::from_utf8_lossy(&raw));
            self.heard.extend(r.events);
            Value::Object(
                r.result.unwrap_or_else(|e| {
                    panic!("{method}: {e:?} {}", String::from_utf8_lossy(&raw))
                }),
            )
        }

        fn record(&mut self) -> Value {
            self.ext("paseo.swarm.mode.get", &json!({"swarm_id": SWARM}))["record"].clone()
        }

        fn window(&self) -> Value {
            json!({"swarm_id": SWARM, "observer": OBS, "operation_id": "op-window",
                "policy_revision": 1, "control_revision": 0, "mode_revision": 0,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true}})
        }

        fn moved(&mut self, project: &str, members: &[&str]) -> Value {
            let rebind: Vec<Value> = members
                .iter()
                .map(|m| {
                    json!({"member_id": m, "expected_session": self.h.session_of(m).unwrap(),
                        "replay_key": format!("rk-hidden-{m}")})
                })
                .collect();
            json!({"swarm_id": SWARM, "operation_id": format!("op-{project}"),
                "expected_placement_revision": self.record()["placement_revision"],
                "placement": {"project_ref": project, "workspace_ref": "w"}, "rebind": rebind})
        }

        fn commit(&mut self, members: &[&str]) -> Value {
            json!({"swarm_id": SWARM, "operation_id": self.op_id(), "digest": digest("dd"),
                "expected_revision": self.policy_revision(), "policy": policy(members), "plan": []})
        }

        fn policy_revision(&mut self) -> Value {
            let c = self.who("operator", true);
            let r = self.ask(&c, "policy.get", &json!({"swarm_id": SWARM}));
            r.result.unwrap()["revision"].clone()
        }

        fn begin(&mut self, extra: Value) -> Value {
            let r = self.record();
            let mut p = json!({"swarm_id": SWARM, "operation_id": self.op_id(),
                "expected_mode_revision": r["mode_revision"],
                "expected_policy_revision": self.policy_revision(),
                "expected_lineage_revision": self.lineage(),
                "expected_placement_revision": r["placement_revision"],
                "expected_driver_epoch": r["driver_epoch"], "drain_timeout_ms": 60_000,
                "host": {"control_revision": 1, "worker_ref": "w",
                    "barrier": {"closed_at_ms": self.h.clock.wall().0, "workers_quiesced": true}}});
            p.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            if p["to"] == "native" {
                // Members and drivers change both, so the request does not name them.
                let fields = p.as_object_mut().unwrap();
                fields.remove("expected_lineage_revision");
                fields.remove("expected_placement_revision");
                fields.remove("expected_driver_epoch");
            }
            self.ext("paseo.swarm.mode.begin", &p)["transition_id"].clone()
        }

        fn lineage(&mut self) -> Value {
            let record = self.h.service.store().authority(&self.h.swarm).unwrap();
            json!(record.unwrap().lineage_revision)
        }

        fn begin_kernel(&mut self, last_native_seq: u64) -> Value {
            self.begin_kernel_with(last_native_seq, &[])
        }

        /// `import`: the generated members that the switch takes over.
        fn begin_kernel_with(&mut self, last_native_seq: u64, import: &[&str]) -> Value {
            self.begin_kernel_for(last_native_seq, import, DRV)
        }

        /// `driver`: who gets the members.
        fn begin_kernel_for(
            &mut self,
            last_native_seq: u64,
            import: &[&str],
            driver: &str,
        ) -> Value {
            let now = self.ext("policy.get", &json!({"swarm_id": SWARM}))["policy"].clone();
            let mut now = now;
            let members = now["members"].as_array_mut().unwrap();
            members.retain(|m| m.get("parent_member_id").is_none());
            let wire: PolicyWire = serde_json::from_value(now).unwrap();
            self.begin(json!({"to": "kernel",
                "manifest_digest": manifest_digest(std::iter::empty()).unwrap().as_str(),
                "manifest_count": 0, "placement": {"project_ref": "p", "workspace_ref": "w"},
                "import": import, "parentless_generated": [],
                "resulting_policy_digest": wire.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [driver],
                "last_native_seq": last_native_seq}))
        }

        /// `native` to `kernel`, with a session of every member when `bound`.
        fn switch(&mut self, last_native_seq: u64, bound: bool) {
            let id = self.begin_kernel(last_native_seq);
            self.commit_kernel(&id, bound);
        }

        /// As [`Self::switch`], with a generated member that the switch imports.
        fn import(&mut self, last_native_seq: u64) {
            let mut p = self.commit(&MEMBERS);
            p.as_object_mut().unwrap().remove("plan");
            let all = p["policy"]["members"].as_array_mut().unwrap();
            all.push(
                json!({"member_id": "kit", "role_id": "worker", "pool": "p1",
                "parent_member_id": "lead"}),
            );
            self.ext("policy.commit", &p);
            let id = self.begin_kernel_with(last_native_seq, &["kit"]);
            self.commit_binding(&id, &[&MEMBERS[..], &["kit"]].concat());
        }

        fn commit_kernel(&mut self, id: &Value, bound: bool) {
            let members = if bound { &MEMBERS[..] } else { &[] };
            self.commit_binding(id, members);
        }

        fn commit_binding(&mut self, id: &Value, members: &[&str]) {
            self.commit_binding_for(id, members, DRV);
        }

        fn commit_binding_for(&mut self, id: &Value, members: &[&str], driver: &str) {
            let bindings: Vec<Value> = members
                .iter()
                .map(|m| {
                    json!({"member_id": m, "driver_id": driver,
                        "binding": {"kind": "paseo", "handle": m}})
                })
                .collect();
            let p =
                json!({"operation_id": self.op_id(), "transition_id": id, "bindings": bindings});
            self.ext("paseo.swarm.mode.commit", &p);
        }

        fn back(&mut self) {
            let id = self.begin(json!({"to": "native", "native_mode": "off"}));
            let p = json!({"operation_id": self.op_id(), "transition_id": id});
            self.ext("paseo.swarm.mode.commit", &p);
        }

        // ------------------------------------------------ without the echo

        fn note(&mut self, name: &str, r: Response) -> Value {
            let answer = match &r.result {
                Ok(result) => json!({"result": result}),
                Err(_) => serde_json::from_slice(&r.raw).unwrap_or_default(),
            };
            let answer = match answer.get("error") {
                Some(e) => json!({"error": e}),
                None => answer,
            };
            no_record(
                name,
                &format!("{answer} {}", String::from_utf8_lossy(&r.raw)),
            );
            let mut events = r.events;
            self.h.clock.advance(1_000);
            events.extend(self.h.tick().unwrap());
            // No event of the core names an intent, whoever hears it.
            assert_eq!(
                intent_ids(&format!("{events:?}")),
                BTreeSet::new(),
                "{name}"
            );
            for e in &events {
                self.events.insert(match e {
                    Event::DeliveryAvailable { .. } => "delivery.available",
                    Event::LifecycleAvailable { .. } => "lifecycle.available",
                    Event::MessageState { .. } => "message.state",
                    Event::InboxAvailable { .. } => "inbox.available",
                });
            }
            let events: Vec<Value> = events
                .iter()
                .map(|e| match e {
                    Event::MessageState {
                        swarm,
                        driver,
                        params,
                    } => json!({"event": "message.state", "params": params,
                        "to": format!("{swarm} {driver:?}")}),
                    other => json!(format!("{other:?}")),
                })
                .collect();
            let seen = json!({"answer": answer, "events": events, "closed": r.closed});
            if !self.echo {
                no_trace(name, &seen);
            }
            let seen = self.names.value(&seen);
            self.log.push((name.to_owned(), seen));
            answer
        }

        /// A call without the echo as `label`.
        fn call(&mut self, label: &str, method: &str, p: &Value) -> Value {
            let c = self.who(label, self.echo);
            self.call_as(&c, label, method, p)
        }

        fn call_as(&mut self, c: &Caller, label: &str, method: &str, p: &Value) -> Value {
            if label == "operator" && gate_kind(method).is_some() && self.approve {
                self.h.approve(label, method, p).unwrap();
            }
            let r = self.ask(c, method, p);
            if r.result.is_ok() {
                self.answered.insert(method.to_owned());
            }
            self.note(&format!("{label} {method} {p}"), r)
        }

        /// A call that has to work: its result.
        fn done(&mut self, label: &str, method: &str, p: &Value) -> Value {
            let r = self.call(label, method, p);
            assert!(r.get("result").is_some(), "{r}: {method} {p}");
            r["result"].clone()
        }

        fn session(&self, member: &str) -> Value {
            self.h.session_of(member).unwrap()
        }

        fn send(&mut self, from: &str, to: &str, key: &str) -> Value {
            let p = json!({"swarm_id": SWARM, "from": self.session(from), "to": to,
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
            self.done("driver", "message.send", &p)
        }

        fn attach(&mut self, generation: u64) -> Value {
            let p = json!({"swarm_id": SWARM, "worker_generation": generation,
                "binding_kinds": ["paseo"], "operation_id": self.op_id()});
            self.done("driver", "driver.attach", &p)
        }

        /// Params that spawn `member`: in pool `p2` at once, in `p1` after an approval.
        fn kid(&mut self, member: &str, pool: &str, key: &str) -> Value {
            json!({"swarm_id": SWARM, "parent": self.session("lead"),
                "member_id": member, "binding_kind": "paseo", "pool": pool, "grants": [],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": key, "operation_id": self.op_id()})
        }

        fn spawn(&mut self, member: &str) -> Value {
            let p = self.kid(member, "p1", &format!("rk-{member}"));
            self.done("driver", "member.spawn", &p)
        }

        /// A member that waits for an approval: the params of the approval.
        fn proposed(&mut self, key: &str) -> Value {
            let p = self.kid("late", "p1", key);
            self.done("driver", "member.spawn", &p);
            let all = self.done("operator", "member.proposals", &json!({"swarm_id": SWARM}));
            let shown = &all["proposals"][0];
            json!({"swarm_id": SWARM, "proposal_id": shown["proposal_id"],
                "proposal_digest": shown["proposal_digest"], "operation_id": self.op_id()})
        }

        /// The extension gives up its only open intent.
        fn settle_hidden(&mut self) {
            let c = self.who("operator", true);
            let all = self.ask(&c, "intent.list", &json!({"swarm_id": SWARM}));
            let all = all.result.unwrap()["intents"].clone();
            let hidden = all
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["kind"] == "rebind");
            let p = json!({"intent_id": hidden.unwrap()["intent_id"], "action": "abandon",
                "operation_id": self.op_id()});
            self.ext("intent.resolve", &p);
        }
    }

    const ON: &str = SWARM;

    /// Every core method with an answer, the same calls in both worlds.
    fn core_life<S: FixtureStore>(w: &mut World<S>) {
        let swarm = json!({"swarm_id": ON});
        for method in [
            "swarm.list",
            "swarm.status",
            "policy.get",
            "intent.list",
            "lineage.get",
        ] {
            let p = if method == "swarm.list" {
                json!({})
            } else {
                swarm.clone()
            };
            w.done("operator", method, &p);
        }
        w.attach(1);
        w.attach(2);
        w.done("driver", "swarm.status", &swarm);
        w.done("driver", "driver.intents", &swarm);

        // Messages.
        w.send("lead", "alice", "m1");
        w.send("lead", "bob", "m2");
        let leased = w.done("driver", "driver.lease", &json!({}));
        for (d, outcome) in leased["leases"]
            .as_array()
            .unwrap()
            .iter()
            .zip([json!({"kind": "handed_off"}), json!({"kind": "uncertain"})])
        {
            let p = json!({"delivery_id": d["delivery_id"], "lease_epoch": d["lease_epoch"],
                "outcome": outcome});
            w.done("driver", "driver.report", &p);
        }
        let second = &leased["leases"][1];
        let p = json!({"sessions": [], "deliveries": [{"delivery_id": second["delivery_id"],
            "lease_epoch": second["lease_epoch"], "evidence": "unknown"}]});
        w.done("driver", "driver.reconcile", &p);
        let p = json!({"swarm_id": ON, "delivery_id": second["delivery_id"], "action": "abandon",
            "operation_id": w.op_id()});
        w.done("operator", "delivery.resolve", &p);
        w.done(
            "operator",
            "message.list",
            &json!({"swarm_id": ON, "limit": 1}),
        );
        let viewer = w.session("alice");
        w.done(
            "driver",
            "message.list",
            &json!({"swarm_id": ON, "viewer": viewer}),
        );
        let message = leased["leases"][0]["message"]["message_id"].clone();
        w.done("operator", "message.get", &json!({"message_id": message}));
        let state = json!({"sessions": [{"session": viewer, "state": "running"}]});
        w.done("driver", "driver.occupancy", &state);
        let p = json!({"swarm_id": ON, "session": viewer, "report_id": "r1",
            "state": "unavailable", "reason": "usage_limit", "retry_after_ms": 60_000});
        w.done("driver", "driver.availability", &p);
        let p = json!({"swarm_id": ON, "member_id": "alice", "operation_id": w.op_id()});
        w.done("operator", "member.release", &p);
        let p = json!({"swarm_id": ON, "actor": viewer, "capability": "team.message",
            "scope": "bob", "purpose": "other"});
        w.done("driver", "capability.check", &p);
        w.done("operator", "swarm.status", &swarm);

        // The life of a spawned member.
        for member in ["kid", "kid2"] {
            w.spawn(member);
        }
        let all = w.done("operator", "member.proposals", &swarm);
        w.done(
            "operator",
            "member.proposals",
            &json!({"swarm_id": ON, "limit": 1}),
        );
        for p in all["proposals"].as_array().unwrap() {
            let mut answer = json!({"swarm_id": ON, "proposal_id": p["proposal_id"],
                "operation_id": w.op_id()});
            if p["member_id"] == "kid" {
                answer["proposal_digest"] = p["proposal_digest"].clone();
                w.done("operator", "member.approve", &answer);
            } else {
                w.done("operator", "member.reject", &answer);
            }
        }
        let create = w.done("driver", "driver.intents", &swarm)["intents"][0].clone();
        let bind = json!({"swarm_id": ON, "member_id": "kid", "operation_id": w.op_id(),
            "intent_id": create["intent_id"], "binding": {"kind": "paseo", "handle": "kid"}});
        w.done("driver", "session.bind", &bind);
        let p = json!({"intent_id": create["intent_id"], "lease_epoch": create["lease_epoch"],
            "outcome": {"kind": "done"}});
        w.call("driver", "driver.intent_report", &p);
        let p = json!({"swarm_id": ON, "member_id": "kid", "expected_session": w.session("kid"),
            "replay_key": "rk-reset", "operation_id": w.op_id()});
        w.done("operator", "member.reset", &p);
        let reset = w.done("driver", "driver.intents", &swarm)["intents"][0].clone();
        let p = json!({"intent_id": reset["intent_id"], "lease_epoch": reset["lease_epoch"],
            "outcome": {"kind": "uncertain"}});
        w.done("driver", "driver.intent_report", &p);
        let p = json!({"intent_id": reset["intent_id"], "action": "abandon",
            "operation_id": w.op_id()});
        w.done("operator", "intent.resolve", &p);
        w.done(
            "operator",
            "operation.lookup",
            &json!({"method": "intent.resolve", "operation_id": p["operation_id"]}),
        );
        w.done("operator", "lineage.get", &swarm);
        let mut p = json!({"swarm_id": ON, "limit": 1});
        while let Some(next) = w.done("operator", "intent.list", &p).get("next_cursor") {
            p["cursor"] = next.clone();
        }
        let p = json!({"swarm_id": ON, "scope": "one", "actor": w.session("lead"), "target_member_id": "kid",
            "operation_id": w.op_id()});
        w.done("driver", "member.terminate", &p);

        // A session principal, which never has the echo.
        let p = json!({"swarm_id": ON, "session": w.session("alice"), "operation_id": w.op_id()});
        let issued = w.done("operator", "session.credential.issue", &p);
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let alice = Caller::session(id, ON.parse().unwrap()).on(ConnectionId(2));
        w.call_as(&alice, "alice", "session.info", &json!({}));
        w.call_as(&alice, "alice", "session.members", &json!({}));
        w.call_as(&alice, "alice", "message.inbox", &json!({}));
        w.call_as(&alice, "alice", "message.list", &swarm);
        w.call_as(
            &alice,
            "alice",
            "message.ack",
            &json!({"message_ids": [message]}),
        );
        w.call_as(
            &alice,
            "alice",
            "message.send",
            &json!({"to": "lead", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": "a1"}),
        );
        w.call_as(
            &alice,
            "alice",
            "capability.check",
            &json!({"capability": "team.message", "scope": "bob", "purpose": "other"}),
        );
        let p = json!({"swarm_id": ON, "credential_id": issued["credential_id"]});
        w.done("driver", "session.credential.revoke", &p);

        // The policy with a plan.
        let mut p = w.commit(&["lead", "alice", "bob", "rob", "carol"]);
        p["plan"] = json!([{"action": "create", "member_id": "carol", "binding_kind": "paseo",
            "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
            "replay_key": "rk-carol"},
            {"action": "reset", "binding_kind": "paseo", "member_id": "alice", "expected_session": w.session("alice"),
            "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
            "replay_key": "rk-alice-2"}]);
        w.done("operator", "policy.commit", &p);
        w.done(
            "operator",
            "operation.lookup",
            &json!({"method": "policy.commit", "operation_id": p["operation_id"]}),
        );
        w.done("operator", "policy.commit", &p);
        w.done(
            "driver",
            "driver.intents",
            &json!({"swarm_id": ON, "max": 1}),
        );
        w.done("operator", "policy.get", &swarm);

        // Members whose session or generation is not the first one.
        let old = w.session("alice");
        let leased = w.done("driver", "driver.intents", &swarm);
        let leased = leased["intents"].as_array().unwrap();
        let reset = leased.iter().find(|i| i["member_id"] == "alice").unwrap();
        let p = json!({"swarm_id": ON, "member_id": "alice", "operation_id": w.op_id(),
            "intent_id": reset["intent_id"], "binding": {"kind": "paseo", "handle": "alice2"}});
        w.done("driver", "session.bind", &p);
        let p = json!({"sessions": [{"session": old, "state": "running"}], "deliveries": []});
        w.done("driver", "driver.reconcile", &p);
        let p = json!({"swarm_id": ON, "scope": "one", "actor": w.session("lead"),
            "target_member_id": "kit", "operation_id": w.op_id()});
        w.done("driver", "member.terminate", &p);
        w.done("driver", "driver.intents", &swarm);
        let p = w.kid("kid3", "p2", "rk-kid3");
        w.done("driver", "member.spawn", &p);
        w.done("operator", "intent.list", &swarm);
        w.done("operator", "approval.list", &swarm);
        w.done("operator", "audit.list", &swarm);
        w.done("operator", "credential.list", &swarm);

        // Sessions end, and one is opened for a member that only pulls.
        let p = json!({"swarm_id": ON, "session": w.session("bob"), "reason": "exited",
            "operation_id": w.op_id()});
        w.done("driver", "session.end", &p);
        let p = json!({"operation_id": w.op_id(), "policy": policy(&["lead"]),
            "registration": {"locator": "loc", "team_id": "team"}});
        let created = w.done("operator", "swarm.create", &p);
        let p = json!({"swarm_id": created["swarm_id"], "member_id": "lead",
            "expected_session": null, "credential": {}, "operation_id": w.op_id()});
        w.done("operator", "session.open", &p);
        w.done("operator", "swarm.list", &json!({"limit": 1}));
        w.done("operator", "swarm.list", &json!({}));
        let p = json!({"swarm_id": ON, "end_sessions": true, "operation_id": w.op_id()});
        w.done("driver", "driver.detach", &p);
        w.done("operator", "swarm.status", &swarm);
        w.done("operator", "message.list", &swarm);
    }

    /// The core methods whose results, in any version, can hold an intent ID.
    fn results_with_intents() -> BTreeSet<String> {
        fn holds(v: &Value) -> bool {
            match v {
                Value::Object(o) => {
                    let named = |r: &Value| r.as_str().is_some_and(|r| r.ends_with("/intent_id"));
                    // An intent on the wire is a definition of its own.
                    let whole = |r: &Value| r.as_str().is_some_and(|r| r.contains("$defs/intent"));
                    o.get("$ref").is_some_and(|r| named(r) || whole(r)) || o.values().any(holds)
                }
                Value::Array(a) => a.iter().any(holds),
                _ => false,
            }
        }
        let mut found = BTreeSet::new();
        for file in std::fs::read_dir(protocol().join("schema")).unwrap() {
            let schema: Value =
                serde_json::from_slice(&std::fs::read(file.unwrap().path()).unwrap()).unwrap();
            for (k, v) in schema["$defs"].as_object().cloned().unwrap_or_default() {
                let name = k.split_once(".result").map(|(n, _)| n.to_owned());
                found.extend(name.filter(|n| !n.starts_with("paseo.") && holds(&v)));
            }
        }
        found
    }

    /// The core methods and the events of the schemas.
    fn of_the_schemas() -> (BTreeSet<String>, BTreeSet<String>) {
        let (mut methods, mut events) = (BTreeSet::new(), BTreeSet::new());
        for file in std::fs::read_dir(protocol().join("schema")).unwrap() {
            let path = file.unwrap().path();
            let schema: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let names = schema["$defs"].as_object().cloned().unwrap_or_default();
            let names = names.keys().filter_map(|k| k.split_once(".params"));
            let names = names.map(|(name, _)| name.to_owned());
            if path.ends_with("events.json") {
                events.extend(names);
            } else if !path.ends_with("handshake.json") {
                methods.extend(names.filter(|n| !n.starts_with("paseo.")));
            }
        }
        (methods, events)
    }

    /// The session in the key of an archive that the kernel issued. After it stands the epoch.
    fn archive_key(v: &Value) -> Option<&str> {
        let (session, epoch) = v
            .as_str()?
            .strip_prefix("kernel-archive:")?
            .rsplit_once(':')?;
        epoch.parse::<u64>().ok().map(|_| session)
    }

    /// The core `placement` of a pair with the Workspace `w`.
    fn pair_digest(project: &str) -> Value {
        let pair = json!({"project_ref": project, "workspace_ref": "w"});
        let pair: PlacementWire = serde_json::from_value(pair).unwrap();
        json!(pair.digest().unwrap().as_str())
    }

    /// The fields in which two logs differ. Each has to be a named exception.
    fn compare<S: FixtureStore>(a: &World<S>, b: &World<S>, named: &Used) -> Used {
        assert_eq!(a.log.len(), b.log.len());
        let mut found = BTreeSet::new();
        let mut all = Used::new();
        for ((name, x), (_, y)) in a.log.iter().zip(&b.log) {
            let mut words = name.splitn(3, ' ').skip(1);
            let (method, p) = (words.next().unwrap(), words.next().unwrap());
            // A lookup gives the result of the method that it names.
            let p: Value = serde_json::from_str(p).unwrap();
            let method = p["method"].as_str().unwrap_or(method);
            // Two histories have two trails. What every connection gets of one: `whole_trail`.
            if method == WHOLE_TRAIL {
                for answer in [x, y] {
                    let entries = answer["answer"]["result"]["entries"].as_array();
                    assert!(entries.is_some_and(|e| !e.is_empty()), "{name}: {answer}");
                }
                continue;
            }
            let mut d = Vec::new();
            differences(("answer", method), x, y, &mut d);
            for d in d {
                // A placement is the digest of the pair of its world. A counter may have
                // another value, also as the end of a key. Nothing else differs.
                if d.field == "placement" {
                    assert_eq!(d.values.0, pair_digest("p"), "{name}");
                    let moved = ["proj-2", "proj-3"].map(pair_digest);
                    assert!(moved.contains(&d.values.1), "{name} {d:?}");
                } else {
                    let numbers = d.values.0.is_u64() && d.values.1.is_u64();
                    let keys = (archive_key(&d.values.0), archive_key(&d.values.1));
                    let keys = d.field == "replay_key" && keys.0.is_some() && keys.0 == keys.1;
                    assert!(numbers || keys, "{name} {d:?}");
                }
                let at = (d.field.clone(), d.place.clone());
                if !named.contains(&at) {
                    found.insert(format!("{at:?} {:?}", d.values));
                }
                all.insert(at);
            }
        }
        assert!(found.is_empty(), "{} not named: {found:#?}", found.len());
        all
    }

    /// `audit.list` leaves out nothing that is stored for the Swarm, and a connection without
    /// the echo gets the same entries as one with it. Gives the entries.
    fn whole_trail<S: FixtureStore>(w: &mut World<S>) -> Vec<Value> {
        let [without, with] = [false, true].map(|echo| {
            let c = w.who("operator", echo);
            let (mut all, mut p) = (Vec::new(), json!({"swarm_id": ON, "limit": 20}));
            loop {
                let r = w.ask(&c, WHOLE_TRAIL, &p).result.unwrap();
                all.extend(r["entries"].as_array().unwrap().iter().cloned());
                match r.get("next_cursor") {
                    Some(next) => p["cursor"] = next.clone(),
                    None => break all,
                }
            }
        });
        assert_eq!(without, with);
        let stored = w.h.service.store().event_page(&EventPage {
            swarm: Some(w.h.swarm),
            before: None,
            limit: usize::MAX,
            detail: None,
        });
        let stored: Vec<_> = (stored.unwrap().into_iter())
            .map(|e| (json!(e.kind), json!(e.detail)))
            .collect();
        let got: Vec<_> = (with.iter())
            .map(|e| (e["kind"].clone(), e["detail"].clone()))
            .collect();
        assert_eq!(got, stored);
        with
    }

    fn session_id(member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// An intent of the fixture. The key gives its ID.
    fn intent(key: &str, kind: &str, member: &str, extra: Value) -> Value {
        let id = intent_id(key);
        let mut i = json!({"intent_id": id, "kind": kind, "replay_key": format!("rk-{key}")});
        let fields = i.as_object_mut().unwrap();
        let origin = match kind {
            "rebind" => "placement",
            "reset" => "reset",
            _ => "apply",
        };
        fields.insert("origin".into(), json!(origin));
        if !matches!(kind, "publish" | "workspace") {
            fields.insert("member_id".into(), json!(member));
        }
        if matches!(kind, "create" | "reset") {
            fields.insert("launch_digest".into(), json!(digest("bb")));
            fields.insert("prompt_digest".into(), json!(digest("cc")));
        }
        if matches!(kind, "reset" | "rebind" | "archive") {
            fields.insert(
                "expected_session".into(),
                json!({"session_id": session_id(member), "epoch": 1}),
            );
        }
        fields.extend(extra.as_object().unwrap().clone());
        i
    }

    /// `key` as an ID: its bytes in two letters each, filled up in front.
    fn intent_id(key: &str) -> String {
        let hex: String = key
            .bytes()
            .rev()
            .take(12)
            .map(|b| format!("{b:02X}"))
            .collect();
        format!("int_{hex:0>26}")
    }

    fn reason(answer: &Value) -> &str {
        let e = &answer["error"];
        e["data"]["reason"]
            .as_str()
            .or(e["code"].as_str())
            .unwrap_or("none")
    }

    impl<S: FixtureStore> World<S> {
        fn reset(&mut self, member: &str, key: &str) -> Value {
            json!({"swarm_id": ON, "member_id": member, "expected_session": self.session(member),
                "replay_key": key, "operation_id": self.op_id()})
        }

        fn plan(&mut self, entry: Value) -> Value {
            let mut p = self.commit(&["lead", "alice", "bob", "rob", "carol"]);
            let create = json!({"action": "create", "member_id": "carol", "binding_kind": "paseo",
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rk-carol"});
            p["plan"] = json!([create]);
            if !entry.is_null() {
                p["plan"].as_array_mut().unwrap().push(entry);
            }
            p
        }

        fn reset_entry(&self, member: &str) -> Value {
            json!({"action": "reset", "member_id": member, "binding_kind": "paseo",
                "expected_session": self.session(member), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": "rk-again"})
        }

        /// A `kernel` Swarm with a session of every member and `intents`.
        fn seeded(intents: &[Value]) -> Self {
            Self::seeded_with(intents, &json!({}))
        }

        /// `extra`: further fields of the fixture.
        fn seeded_with(intents: &[Value], extra: &Value) -> Self {
            let sessions: Vec<Value> = MEMBERS
                .iter()
                .map(|m| {
                    json!({"session_id": session_id(m), "member_id": m, "driver_id": DRV,
                    "epoch": 1})
                })
                .collect();
            let launches: Vec<Value> = MEMBERS
                .iter()
                .map(|m| {
                    json!({"member_id": m, "binding_kind": "paseo", "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc")})
                })
                .collect();
            let mut fixture = json!({"sessions": sessions, "intents": intents,
                "launches": launches,
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}}});
            let extra = extra.as_object().unwrap().clone();
            fixture.as_object_mut().unwrap().extend(extra);
            Self::of(&fixture)
        }

        /// `rob` has open intents: a hidden `rebind`, or a `reset` of the core.
        fn occupied(hidden: bool, times: usize) -> Self {
            let kind = if hidden { "rebind" } else { "reset" };
            let all: Vec<Value> = (0..times)
                .map(|n| intent(&format!("same-{n}"), kind, "rob", json!({})))
                .collect();
            let mut w = Self::seeded(&all);
            w.attach(1);
            w
        }

        fn intents(&mut self) -> Vec<Value> {
            let all = self.done("operator", "intent.list", &json!({"swarm_id": ON}));
            all["intents"].as_array().unwrap().clone()
        }
    }

    /// The refusals that a hidden intent causes: the same answer as if a core intent did,
    /// and none once it is gone.
    fn refusals<S: FixtureStore>(set: &mut Used) {
        type Ask<S> = fn(&mut World<S>) -> (&'static str, &'static str, Value);
        const ALL: usize = 1_024;
        let cases: [(&str, usize, Ask<S>); 9] = [
            ("member_busy", 1, |w| {
                let entry = w.reset_entry("rob");
                ("operator", "policy.commit", w.plan(entry))
            }),
            ("replay_key_in_use", 1, |w| {
                let mut p = w.plan(Value::Null);
                p["plan"][0]["replay_key"] = json!("rk-same-0");
                ("operator", "policy.commit", p)
            }),
            ("replay_key_in_use", 1, |w| {
                ("operator", "member.reset", w.reset("alice", "rk-same-0"))
            }),
            ("replay_key_in_use", 1, |w| {
                ("driver", "member.spawn", w.kid("kid", "p2", "rk-same-0"))
            }),
            ("replay_key_in_use", 1, |w| {
                ("operator", "member.approve", w.proposed("rk-same-0"))
            }),
            ("busy", 8, |w| {
                ("operator", "member.reset", w.reset("rob", "rk-new"))
            }),
            ("busy", ALL, |w| {
                ("operator", "policy.commit", w.plan(Value::Null))
            }),
            ("busy", ALL, |w| {
                ("driver", "member.spawn", w.kid("kid", "p2", "rk-new"))
            }),
            ("busy", ALL, |w| {
                ("operator", "member.approve", w.proposed("rk-new"))
            }),
        ];
        for (why, times, ask) in cases {
            let answers = [false, true].map(|hidden| {
                let mut w = World::<S>::occupied(hidden, times);
                let (who, method, p) = ask(&mut w);
                let answer = w.call(who, method, &p);
                assert_eq!(reason(&answer), why, "{method} {hidden}: {answer}");
                used(set, why, method);
                if hidden && times == 1 {
                    w.settle_hidden();
                    w.done(who, method, &p);
                }
                answer
            });
            assert_eq!(answers[0], answers[1], "{why}");
        }
    }

    /// A `create` that waits for a hidden `publish`, and what becomes of it.
    fn waiting<S: FixtureStore>(set: &mut Used) {
        for fails in [true, false] {
            let mut w = World::<S>::new(false);
            w.attach(1);
            let mut p = w.plan(Value::Null);
            p["publication"] = json!({"publication_digest": digest("ee"), "binding_kind": "paseo", "replay_key": "rk-hidden"});
            w.ext("policy.commit", &p);
            let swarm = json!({"swarm_id": ON});
            assert_eq!(
                w.done("driver", "driver.intents", &swarm)["intents"],
                json!([])
            );
            let all = w.intents();
            assert_eq!(all.len(), 1, "{all:?}");
            assert_eq!(all[0]["state"], "pending");
            assert!(
                all[0].get("depends_on").is_none_or(|d| d == &json!([])),
                "{all:?}"
            );
            used(set, "pending", "intent.list");
            // The driver asked for work, and `swarm.status` still counts it as waiting.
            let status = w.done("operator", "swarm.status", &swarm);
            let counts = json!({"pending": 1, "dispatching": 0, "uncertain": 0});
            assert_eq!(status["intents"], counts);
            used(set, "pending", "swarm.status");

            w.heard.clear();
            let publish = w.ext("driver.intents", &swarm)["intents"][0].clone();
            assert_eq!(publish["kind"], "publish");
            let outcome = if fails {
                json!({"kind": "refused", "retryable": false, "reason": "no"})
            } else {
                json!({"kind": "done"})
            };
            w.ext(
                "driver.intent_report",
                &json!({"intent_id": publish["intent_id"],
                "lease_epoch": publish["lease_epoch"], "outcome": outcome}),
            );
            let all = w.intents();
            if fails {
                assert_eq!(
                    (&all[0]["state"], &all[0]["reason"]),
                    (&json!("cancelled"), &json!("dependency_failed"))
                );
                used(set, "dependency_failed", "intent.list");
            } else {
                // The driver without the echo hears of it now, and gets it.
                let hint = |e: &Event| matches!(e, Event::LifecycleAvailable { .. });
                assert!(w.heard.iter().any(hint), "{:?}", w.heard);
                let leased = w.done("driver", "driver.intents", &swarm);
                assert_eq!(leased["intents"][0]["intent_id"], all[0]["intent_id"]);
            }
        }
    }

    /// A `reset` that waited for a session which a hidden `rebind` replaces, and what a caller
    /// that still names that session gets.
    fn replaced<S: FixtureStore>(set: &mut Used) {
        let answers = [false, true].map(|moves| {
            let mut w = World::<S>::seeded(&[invisible("move", "rebind", json!({}))]);
            w.echo = true;
            w.attach(1);
            w.echo = false;
            let p = w.reset("rob", "rk-core");
            w.done("operator", "member.reset", &p);
            if moves {
                let all = w.ext("driver.intents", &json!({"swarm_id": ON}));
                let p = json!({"swarm_id": ON, "member_id": "rob", "operation_id": "op-bind",
                    "intent_id": all["intents"][0]["intent_id"],
                    "binding": {"kind": "paseo", "handle": "new"}});
                w.echo = true;
                w.done("driver", "session.bind", &p);
                w.echo = false;
            }
            let core = w.intents().remove(0);
            assert_eq!(core["replay_key"], "rk-core");
            let mut p = p;
            p["replay_key"] = json!("rk-again");
            p["operation_id"] = json!("op-again");
            let again = w.call("operator", "member.reset", &p);
            [
                core["state"].clone(),
                core.get("reason").cloned().unwrap_or_default(),
                json!(reason(&again)),
            ]
        });
        // Without the move the member has an open `reset`, and the session is the current one.
        assert_eq!(answers[0][..2], [json!("pending"), Value::Null]);
        assert_ne!(answers[0][2], "revision_mismatch");
        assert_eq!(answers[1], ["cancelled", "superseded", "revision_mismatch"]);
        // The `archive` of a removed member ends when the move takes over its agent.
        let mut w = World::<S>::seeded(&[invisible("move", "rebind", json!({}))]);
        w.echo = true;
        w.attach(1);
        w.echo = false;
        let moved = w.ext("driver.intents", &json!({"swarm_id": ON}));
        let moved = moved["intents"][0]["intent_id"].clone();
        let mut p = w.commit(&["lead", "alice", "rob"]);
        p["plan"] = json!([{"action": "archive", "member_id": "bob", "replay_key": "rk-bob",
            "expected_session": w.session("bob")}]);
        w.done("operator", "policy.commit", &p);
        let state = |w: &mut World<S>| {
            let all = w.intents();
            assert_eq!((all.len(), &all[0]["kind"]), (1, &json!("archive")));
            (all[0]["state"].clone(), all[0].get("reason").cloned())
        };
        assert_eq!(state(&mut w), (json!("pending"), None));
        let p = json!({"swarm_id": ON, "member_id": "rob", "operation_id": "op-bind",
            "intent_id": moved, "binding": {"kind": "paseo", "handle": "fixture-agent-bob"}});
        w.echo = true;
        w.done("driver", "session.bind", &p);
        w.echo = false;
        let superseded = Some(json!("superseded"));
        assert_eq!(state(&mut w), (json!("cancelled"), superseded));
        used(set, "superseded", "intent.list");
    }

    /// Core work that a switch refuses or ends.
    fn switched<S: FixtureStore>(set: &mut Used) {
        let mut w = World::<S>::new(false);
        w.attach(1);
        let p = w.plan(Value::Null);
        w.done("operator", "policy.commit", &p);
        let p = w.kid("kid", "p2", "rk-kid");
        w.done("driver", "member.spawn", &p);
        let approve = w.proposed("rk-late");
        // An intent that ended before the switch.
        let carol = |i: &&Value| i["member_id"] == "carol";
        let ended = w.intents().iter().find(carol).unwrap()["intent_id"].clone();
        let leased = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
        for i in leased["intents"].as_array().unwrap() {
            let refused = json!({"kind": "refused", "retryable": i["intent_id"] != ended,
                "reason": "no"});
            let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                "outcome": refused});
            w.done("driver", "driver.intent_report", &p);
        }
        let bind = json!({"swarm_id": ON, "member_id": "carol", "operation_id": w.op_id(),
            "intent_id": ended, "binding": {"kind": "paseo", "handle": "carol"}});

        let id = w.begin(json!({"to": "native", "native_mode": "off"}));
        // `done` checks that nothing names the open transition.
        assert!(w.record()["transition"].is_object());
        w.done("operator", "swarm.status", &json!({"swarm_id": ON}));
        let kid = w.kid("kid2", "p2", "rk-kid2");
        let message = json!({"swarm_id": ON, "from": w.session("lead"), "to": "alice",
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "late"});
        for (who, method, p) in [
            ("driver", "message.send", message),
            ("operator", "policy.commit", w.plan(Value::Null)),
            ("driver", "member.spawn", kid),
            ("operator", "member.approve", approve),
            ("operator", "member.reset", w.reset("alice", "rk-alice")),
            ("driver", "session.bind", bind),
        ] {
            let refused = w.call(who, method, &p);
            assert_eq!(
                reason(&refused),
                "transition_in_progress",
                "{method}: {refused}"
            );
            used(set, "transition_in_progress", method);
        }
        w.h.clock.advance(60_000);
        w.h.tick().unwrap();
        let p = json!({"operation_id": w.op_id(), "transition_id": id});
        w.ext("paseo.swarm.mode.commit", &p);
        let id = w.begin_kernel(9);
        let p = json!({"swarm_id": ON, "worker_generation": 2, "binding_kinds": ["paseo"],
            "operation_id": w.op_id()});
        let refused = w.call("driver", "driver.attach", &p);
        assert_eq!(reason(&refused), "transition_in_progress");
        used(set, "transition_in_progress", "driver.attach");
        w.commit_kernel(&id, true);
        let mut all = w.intents();
        all.retain(|i| i["intent_id"] != ended);
        assert!(
            all.iter().all(|i| i["reason"] == "switch_abandoned"),
            "{all:?}"
        );
        assert_eq!(all.len(), 1);
        used(set, "switch_abandoned", "intent.list");
        // It ended the spawned member too, and `lineage.get` lists living ones only.
        let lineage = w.done("operator", "lineage.get", &json!({"swarm_id": ON}));
        assert_eq!(lineage["members"], json!([]));
    }

    /// An offline downgrade ends the open work of the core, and the Swarm comes back.
    fn downgraded<S: FixtureStore>(set: &mut Used) {
        let mut w = World::<S>::new(false);
        let p = w.plan(Value::Null);
        w.done("operator", "policy.commit", &p);
        let r = w.record();
        let request = OfflineRequest {
            operator: OP.parse().unwrap(),
            params: serde_json::from_value(json!({"swarm_id": ON, "operation_id": "op-down",
                "native_mode": "off", "expected_mode_revision": r["mode_revision"],
                "expected_policy_revision": w.policy_revision(),
                "expected_lineage_revision": w.lineage(),
                "expected_placement_revision": r["placement_revision"],
                "expected_driver_epoch": r["driver_epoch"]}))
            .unwrap(),
            request_digest: [7; 32],
        };
        let epoch = match w.h.service.offline_check(&request).unwrap() {
            OfflineCheck::Proceed { operator_epoch } => operator_epoch,
            other => panic!("{other:?}"),
        };
        swarm_kernel_testkit::harness::offline_downgrade(&mut w.h.service, &request, epoch)
            .unwrap();
        w.switch(9, true);
        assert_eq!(w.intents()[0]["reason"], "downgraded");
        used(set, "downgraded", "intent.list");
    }

    /// An attach names no mode revision, so a switch and a return leave no trace in its answer.
    fn attach_tells_nothing<S: FixtureStore>() {
        let answers = [false, true].map(|history| {
            let mut w = World::<S>::new(history);
            let p = json!({"swarm_id": ON, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": w.op_id()});
            reason(&w.call("driver", "driver.attach", &p)).to_owned()
        });
        assert_eq!(answers, ["none", "none"]);
    }

    /// What a switch away from `kernel` does to the open deliveries and the waiting proposals:
    /// nothing as long as there is none, and an abort brings no proposal back.
    fn ended_by_a_switch<S: FixtureStore>(set: &mut Used) {
        let on = json!({"swarm_id": ON});
        for answer in ["member.approve", "member.reject"] {
            for way in ["none", "aborted", "switched"] {
                let mut w = World::<S>::new(false);
                w.attach(1);
                let p = json!({"swarm_id": ON, "session": w.session("alice"),
                    "operation_id": "op-cred"});
                let alice = w.done("operator", "session.credential.issue", &p);
                let p = json!({"swarm_id": ON, "session": w.session("rob"), "report_id": "r1",
                    "state": "unavailable", "reason": "usage_limit",
                    "retry_after_ms": 60_000_000});
                w.done("driver", "driver.availability", &p);
                let running = json!({"sessions": [{"session": w.session("lead"),
                    "state": "running"}]});
                w.done("driver", "driver.occupancy", &running);
                let leased = w.send("lead", "alice", "m-leased")["message_id"].clone();
                w.done("driver", "driver.lease", &json!({}));
                let queued = w.send("lead", "bob", "m-queued")["message_id"].clone();
                let mut p = w.proposed("rk-late");
                if answer == "member.reject" {
                    p.as_object_mut().unwrap().remove("proposal_digest");
                }
                if way != "none" {
                    w.heard.clear();
                    let id = w.begin(json!({"to": "native", "native_mode": "off"}));
                    if way == "aborted" {
                        let p = json!({"transition_id": id, "reason": "r",
                            "operation_id": "op-abort"});
                        w.ext("paseo.swarm.mode.abort", &p);
                    } else {
                        w.h.clock.advance(61_000);
                        w.h.tick().unwrap();
                        let p = json!({"transition_id": id, "operation_id": "op-back"});
                        w.ext("paseo.swarm.mode.commit", &p);
                        w.import(99);
                        w.attach(2);
                    }
                }
                let switched = way == "switched";
                let want = if switched {
                    [["uncertain", "expired"]; 2]
                } else {
                    [["dispatching", "queued"]; 2]
                };
                let list = w.done("operator", "message.list", &on)["messages"].clone();
                let got = [&leased, &queued].map(|id| {
                    let listed = list.as_array().unwrap().iter();
                    let listed = listed.clone().find(|m| &m["message_id"] == id).unwrap();
                    let p = json!({"message_id": id});
                    let one = w.done("operator", "message.get", &p);
                    // The one that was leased waits for a session that has ended.
                    let stranded = json!(switched && id == &leased);
                    [listed, &one["message"]].map(|m| {
                        let d = &m["delivery"];
                        assert_eq!(d["stranded"] == true, stranded, "{way}: {d}");
                        d["state"].clone()
                    })
                });
                for (n, [listed, one]) in got.iter().enumerate() {
                    assert_eq!([listed, one], [want[0][n], want[1][n]], "{way} {n}");
                }
                let told = w.heard.iter().filter_map(|e| match e {
                    Event::MessageState { params, .. } => Some(json!(params)["state"].clone()),
                    _ => None,
                });
                let told: BTreeSet<String> = told.map(|s| s.to_string()).collect();
                let stranded = w
                    .heard
                    .iter()
                    .any(|e| matches!(e, Event::MessageState { params, .. } if params.stranded));
                assert_eq!(stranded, switched, "{way}");
                let ends = ["\"expired\"", "\"uncertain\""].map(str::to_owned);
                assert_eq!(told == BTreeSet::from(ends), switched, "{way} {told:?}");
                // `swarm.status` counts the open ones, and says what is known of a member.
                let status = w.done("operator", "swarm.status", &on);
                let of = |member: &str| {
                    let all = status["members"].as_array().unwrap().iter();
                    all.clone().find(|m| m["member_id"] == member).unwrap()
                };
                assert_eq!(of("bob")["queued_in"], u64::from(!switched), "{status}");
                assert_eq!(of("rob").get("availability").is_none(), switched);
                assert_eq!(of("lead").get("occupancy").is_none(), switched);
                let id = alice["credential_id"].as_str().unwrap().parse().unwrap();
                let c = Caller::session(id, ON.parse().unwrap()).on(ConnectionId(2));
                let info = w.call_as(&c, "alice", "session.info", &json!({}));
                let ended = reason(&info) == "unauthenticated";
                assert_eq!(ended, switched, "{way}: {info}");

                let shown = w.done("operator", "member.proposals", &on);
                let now = &shown["proposals"][0]["state"];
                let closed = way != "none";
                assert_eq!(now, if closed { "superseded" } else { "pending" });
                let r = w.call("operator", answer, &p);
                let why = if closed { "proposal_closed" } else { "none" };
                assert_eq!(reason(&r), why, "{answer} {way}: {r}");
            }
            used(set, "proposal_closed", answer);
        }
        for place in [
            "message.list",
            "message.get",
            "message.state",
            "swarm.status",
            "member.proposals",
        ] {
            used(set, "state", place);
        }
        for place in ["message.list", "message.get", "message.state"] {
            used(set, "stranded", place);
        }
    }

    /// Alice read a message in her inbox. Without a switch the driver leases it next, and its
    /// state says enough. A switch ends it before, and `exposed` stands beside `expired`.
    fn read_before_a_switch<S: FixtureStore>(set: &mut Used) {
        for switched in [false, true] {
            let mut w = World::<S>::new(false);
            w.attach(1);
            let p = json!({"swarm_id": ON, "session": w.session("alice"),
                "operation_id": "op-cred"});
            let alice = w.done("operator", "session.credential.issue", &p);
            let sent = w.send("lead", "alice", "m-read")["message_id"].clone();
            let id = alice["credential_id"].as_str().unwrap().parse().unwrap();
            let c = Caller::session(id, ON.parse().unwrap()).on(ConnectionId(2));
            let inbox = w.call_as(&c, "alice", "message.inbox", &json!({}));
            assert_eq!(inbox["result"]["items"].as_array().map(Vec::len), Some(1));
            w.heard.clear();
            if switched {
                let id = w.begin(json!({"to": "native", "native_mode": "off"}));
                w.h.clock.advance(61_000);
                w.h.tick().unwrap();
                let p = json!({"transition_id": id, "operation_id": "op-back"});
                w.ext("paseo.swarm.mode.commit", &p);
                w.import(99);
                w.attach(2);
            }
            w.done("driver", "driver.lease", &json!({}));
            let want = if switched { "expired" } else { "dispatching" };
            let list = w.done("operator", "message.list", &json!({"swarm_id": ON}));
            let one = w.done("operator", "message.get", &json!({"message_id": sent}));
            for m in [&list["messages"][0], &one["message"]] {
                let d = &m["delivery"];
                assert_eq!(
                    (&d["state"], d["exposed"] == true),
                    (&json!(want), switched)
                );
            }
            let told = w
                .heard
                .iter()
                .any(|e| matches!(e, Event::MessageState { params, .. } if params.exposed));
            assert_eq!(told, switched);
        }
        for place in ["message.list", "message.get", "message.state"] {
            used(set, "exposed", place);
        }
    }

    /// The hidden `rebind` of `rob` is done, by `who`.
    fn moved_by<S: FixtureStore>(w: &mut World<S>, who: &str) {
        moved_to(w, who, "rob");
    }

    fn moved_to<S: FixtureStore>(w: &mut World<S>, who: &str, member: &str) {
        w.echo = true;
        let all = w.done(who, "driver.intents", &json!({"swarm_id": ON}));
        assert_eq!(all["intents"][0]["kind"], "rebind", "{all}");
        let p = json!({"swarm_id": ON, "member_id": member, "operation_id": "op-bind",
            "intent_id": all["intents"][0]["intent_id"],
            "binding": {"kind": "paseo", "handle": "new"}});
        w.done(who, "session.bind", &p);
        w.echo = false;
    }

    /// Two drivers with the echo, attached.
    fn with_two_drivers<S: FixtureStore>(intents: &[Value]) -> World<S> {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]})
        };
        let principals = json!({"operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                "capabilities": ["ext.paseo", "availability"]},
            "driver": driver(DRV), "driver2": driver(DRV2)});
        let mut w = World::<S>::seeded_with(intents, &json!({"principals": principals}));
        w.echo = true;
        w.attach(1);
        let p = json!({"swarm_id": ON, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "op-second"});
        w.done("driver2", "driver.attach", &p);
        w.echo = false;
        w
    }

    /// The core work that a done hidden `rebind` leaves, and the answers that follow from it.
    fn after_a_move<S: FixtureStore>(set: &mut Used) {
        let rebind = || invisible("move", "rebind", json!({}));
        // A delivery that may have been handed over does not follow the member.
        for who in ["nobody", "driver", "driver2"] {
            let mut w = with_two_drivers::<S>(&[rebind()]);
            w.send("lead", "rob", "m1");
            let l = w.done("driver", "driver.lease", &json!({}))["leases"][0].clone();
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "uncertain"}});
            w.done("driver", "driver.report", &p);
            if who != "nobody" {
                moved_by(&mut w, who);
            }
            // The old owner archives its agent, unless it took the new one itself.
            let all = listed(&mut w, false);
            let kinds: Vec<&Value> = all.iter().map(|i| &i["kind"]).collect();
            let archive = json!("archive");
            let want = if who == "driver2" {
                vec![&archive]
            } else {
                Vec::new()
            };
            assert_eq!(kinds, want, "{who}");
            if let [archive] = &all[..] {
                assert_eq!(archive["origin"], "superseded");
                let leased = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
                assert_eq!(leased["intents"][0]["intent_id"], archive["intent_id"]);
            }
            let p = json!({"swarm_id": ON, "delivery_id": l["delivery_id"], "action": "requeue",
                "accept_duplicate": true, "operation_id": "op-again"});
            let r = w.call("operator", "delivery.resolve", &p);
            let why = if who == "nobody" {
                "none"
            } else {
                "owner_changed"
            };
            assert_eq!(reason(&r), why, "{who}: {r}");
        }
        used(set, "owner_changed", "delivery.resolve");
        // The new session belongs to the driver that completed the move. A delivery that waits
        // and may have reached the old one becomes `uncertain`.
        for who in ["nobody", "driver", "driver2"] {
            let mut w = with_two_drivers::<S>(&[rebind()]);
            w.send("lead", "rob", "m1");
            let l = w.done("driver", "driver.lease", &json!({}))["leases"][0].clone();
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "uncertain"}});
            w.done("driver", "driver.report", &p);
            let p = json!({"swarm_id": ON, "delivery_id": l["delivery_id"], "action": "requeue",
                "accept_duplicate": true, "operation_id": "op-again"});
            w.done("operator", "delivery.resolve", &p);
            if who != "nobody" {
                moved_by(&mut w, who);
            }
            let p = json!({"message_id": l["message"]["message_id"]});
            let shown = w.done("operator", "message.get", &p);
            let want = if who == "nobody" {
                "queued"
            } else {
                "uncertain"
            };
            assert_eq!(
                shown["message"]["delivery"]["state"], want,
                "{who}: {shown}"
            );
            w.send("lead", "rob", "m2");
            let (owner, other) = if who == "driver2" {
                ("driver2", "driver")
            } else {
                ("driver", "driver2")
            };
            let mut leased = |d| w.done(d, "driver.lease", &json!({}))["leases"].clone();
            assert_eq!(leased(other), json!([]), "{who}");
            assert_eq!(leased(owner).as_array().unwrap().len(), 1, "{who}");
            let end = json!({"swarm_id": ON, "session": w.session("rob"), "reason": "exited",
                "operation_id": "op-end"});
            let r = w.call(other, "session.end", &end);
            assert_eq!(r["error"]["code"], "not_found", "{who}: {r}");
            w.done(owner, "session.end", &end);
        }
        // A `reset` that had started ends too, and its driver cleans up.
        let ran = json!({"state": "uncertain", "lease_epoch": 1, "driver_id": DRV});
        let mut w = World::<S>::seeded(&[intent("core", "reset", "rob", ran)]);
        w.echo = true;
        w.attach(1);
        let p = w.moved("proj-9", &["rob"]);
        w.ext("paseo.placement.change", &p);
        moved_by(&mut w, "driver");
        let mut all = listed(&mut w, false);
        all.sort_by_key(|i| i["kind"].to_string());
        let shown = |i: &Value| ["kind", "state", "origin"].map(|k| i[k].clone());
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!(shown(&all[0]), ["cleanup", "pending", "superseded"]);
        assert_eq!(shown(&all[1]), ["reset", "failed", "reset"]);
        assert_eq!(all[1]["reason"], "superseded");
        let leased = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
        assert_eq!(leased["intents"][0]["intent_id"], all[0]["intent_id"]);
        used(set, "superseded", "intent.list");
        // The driver learns that its session is the current one, whoever asks.
        let mut w = World::<S>::seeded(&[rebind()]);
        w.echo = true;
        w.attach(1);
        moved_by(&mut w, "driver");
        let bind = |id: &str, op: &str| {
            json!({"swarm_id": ON, "member_id": "rob", "operation_id": op,
                "intent_id": intent_id(id), "binding": {"kind": "paseo", "handle": "new"}})
        };
        let again = w.done("driver", "session.bind", &bind("move", "op-bind"));
        assert_eq!(again["session"], w.session("rob"));
        let ask = json!({"method": "session.bind", "operation_id": "op-bind"});
        let looked = w.done("driver", "operation.lookup", &ask);
        assert_eq!(looked["result"], again);
        // Under another operation the intent is one that never existed.
        let hidden = w.call("driver", "session.bind", &bind("move", "op-1"));
        let never = w.call("driver", "session.bind", &bind("never", "op-2"));
        assert_eq!((reason(&hidden), &hidden), ("intent_stale", &never));
    }

    /// Another driver than before owns the session of a member, after a hidden `rebind` that it
    /// completed or a switch whose commit named it. The former one acts for it no more.
    fn of_another_driver<S: FixtureStore>(set: &mut Used) {
        for (way, member) in [
            ("move", "rob"),
            ("move", "lead"),
            ("switch", "rob"),
            ("switch", "lead"),
        ] {
            for owner in ["nobody", "driver", "driver2"] {
                let intents: &[Value] = if way == "move" {
                    &[intent(
                        "move",
                        "rebind",
                        member,
                        json!({"replay_key": "rk-hidden-move"}),
                    )]
                } else {
                    &[]
                };
                let mut w = with_two_drivers::<S>(intents);
                let sent = w.send("bob", member, "m1")["message_id"].clone();
                let p = json!({"swarm_id": ON, "session": w.session(member),
                    "operation_id": "op-cred"});
                let own = w.done("operator", "session.credential.issue", &p);
                if owner != "nobody" && way == "move" {
                    moved_to(&mut w, owner, member);
                } else if owner != "nobody" {
                    let id = w.begin(json!({"to": "native", "native_mode": "off"}));
                    w.h.clock.advance(61_000);
                    w.h.tick().unwrap();
                    let p = json!({"transition_id": id, "operation_id": "op-back"});
                    w.ext("paseo.swarm.mode.commit", &p);
                    let to = if owner == "driver" { DRV } else { DRV2 };
                    let id = w.begin_kernel_for(99, &[], to);
                    w.commit_binding_for(&id, &MEMBERS, to);
                    w.attach(9);
                }
                let at = format!("{way} {member} {owner}");
                // The credential of the old session ends, whoever has the new one.
                let id = own["credential_id"].as_str().unwrap().parse().unwrap();
                let c = Caller::session(id, ON.parse().unwrap()).on(ConnectionId(2));
                let info = w.call_as(&c, member, "session.info", &json!({}));
                let ended = reason(&info) == "unauthenticated";
                assert_eq!(ended, owner != "nobody", "{at}: {info}");

                let s = w.session(member);
                let mut calls = vec![
                    (
                        "message.send",
                        json!({"swarm_id": ON, "from": s, "to": "bob",
                        "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "z"}),
                    ),
                    ("message.get", json!({"message_id": sent, "viewer": s})),
                    ("message.list", json!({"swarm_id": ON, "viewer": s})),
                    (
                        "capability.check",
                        json!({"swarm_id": ON, "actor": s,
                        "capability": "team.message", "scope": "bob", "purpose": "other"}),
                    ),
                    (
                        "driver.availability",
                        json!({"swarm_id": ON, "session": s,
                        "report_id": "r", "state": "unavailable", "reason": "usage_limit",
                        "retry_after_ms": 60_000}),
                    ),
                    (
                        "session.credential.issue",
                        json!({"swarm_id": ON, "session": s}),
                    ),
                    (
                        "session.credential.revoke",
                        json!({"swarm_id": ON, "session": s}),
                    ),
                ];
                if member == "lead" {
                    calls.push((
                        "member.spawn",
                        json!({"swarm_id": ON, "parent": s,
                        "member_id": "kid", "binding_kind": "paseo", "pool": "p2", "grants": [],
                        "request_digest": digest("aa"), "launch_digest": digest("bb"),
                        "prompt_digest": digest("cc"), "replay_key": "rk-kid",
                        "operation_id": "op-kid"}),
                    ));
                    calls.push((
                        "member.terminate",
                        json!({"swarm_id": ON, "scope": "one",
                        "actor": s, "target_member_id": "kid", "operation_id": "op-one"}),
                    ));
                }
                // What a driver says of a session that another one owns is no evidence.
                let running = json!([{"session": s, "state": "running"}]);
                let r = w.done(
                    "driver",
                    "driver.reconcile",
                    &json!({"sessions": running, "deliveries": []}),
                );
                let stale = if owner == "driver2" {
                    json!([s])
                } else {
                    json!([])
                };
                assert_eq!(r["stale_sessions"], stale, "{at}: {r}");
                w.done("driver", "driver.occupancy", &json!({"sessions": running}));
                let status = w.done("operator", "swarm.status", &json!({"swarm_id": ON}));
                let mut all = status["members"].as_array().unwrap().iter();
                let of = all.find(|m| m["member_id"] == member).unwrap();
                let id = if owner == "driver2" { DRV2 } else { DRV };
                assert_eq!(of["owner"], id, "{at}: {of}");
                used(set, "owner", "swarm.status");
                assert_eq!(
                    of.get("occupancy").is_none(),
                    owner == "driver2",
                    "{at}: {of}"
                );

                calls.push((
                    "session.end",
                    json!({"swarm_id": ON, "session": s,
                    "reason": "exited", "operation_id": "op-end"}),
                ));
                for (method, p) in &calls {
                    let r = w.call("driver", method, p);
                    let refused = r["error"]["code"] == "not_found";
                    assert_eq!(refused, owner == "driver2", "{at} {method}: {r}");
                    assert_eq!(r.get("result").is_none(), refused, "{at} {method}: {r}");
                    used(set, "not_found", method);
                }
                if owner == "driver2" {
                    let p = json!({"swarm_id": ON, "end_sessions": true, "operation_id": "op-off"});
                    w.done("driver", "driver.detach", &p);
                    assert_eq!(w.session(member), s, "{at}");
                }
            }
        }
    }

    /// A generated member that a switch imports has no launch, so nothing can start it again.
    fn without_a_launch<S: FixtureStore>(set: &mut Used) {
        for moved in [false, true] {
            let mut w = World::<S>::new(false);
            w.attach(1);
            let p = w.kid("kid", "p2", "rk-kid");
            w.done("driver", "member.spawn", &p);
            let all = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
            let p = json!({"swarm_id": ON, "member_id": "kid", "operation_id": "op-kid",
                "intent_id": all["intents"][0]["intent_id"],
                "binding": {"kind": "paseo", "handle": "kid"}});
            w.done("driver", "session.bind", &p);
            if moved {
                w.back();
                let mut p = w.commit(&MEMBERS);
                p.as_object_mut().unwrap().remove("plan");
                let kid = json!({"member_id": "kid", "role_id": "worker", "pool": "p1",
                    "parent_member_id": "lead"});
                p["policy"]["members"].as_array_mut().unwrap().push(kid);
                w.ext("policy.commit", &p);
                let id = w.begin_kernel_with(99, &["kid"]);
                w.commit_binding(&id, &[&MEMBERS[..], &["kid"]].concat());
                w.attach(2);
            }
            let p = w.reset("kid", "rk-again");
            let r = w.call("operator", "member.reset", &p);
            let why = if moved { "launch_unknown" } else { "none" };
            assert_eq!(reason(&r), why, "{r}");
        }
        used(set, "launch_unknown", "member.reset");
    }

    /// Core work whose time is over before it was leased: because a hidden `publish` came
    /// first, or because a switch drains.
    fn never_leased<S: FixtureStore>(set: &mut Used) {
        let on = json!({"swarm_id": ON});
        for hidden in [false, true] {
            let mut w = World::<S>::new(false);
            w.attach(1);
            let mut p = w.plan(Value::Null);
            if hidden {
                p["publication"] = json!({"publication_digest": digest("ee"), "binding_kind": "paseo", "replay_key": "rk-hidden"});
            }
            w.ext("policy.commit", &p);
            w.done("driver", "driver.intents", &on);
            w.h.clock.advance(901_000);
            w.h.tick().unwrap();
            let all = listed(&mut w, false);
            let shown = (all.len(), &all[0]["state"], all[0].get("reason"));
            let expired = json!("expired");
            let want = if hidden {
                (1, &json!("failed"), Some(&expired))
            } else {
                (1, &json!("uncertain"), None)
            };
            assert_eq!(shown, want);
        }
        used(set, "expired", "intent.list");
        for drains in [false, true] {
            let mut w = World::<S>::new(false);
            w.attach(1);
            if drains {
                w.begin(json!({"to": "native", "native_mode": "off"}));
            }
            let p = json!({"swarm_id": ON, "scope": "one", "actor": w.session("lead"),
                "target_member_id": "kit", "operation_id": "op-end"});
            w.done("driver", "member.terminate", &p);
            let leased = w.done("driver", "driver.intents", &on);
            let leased = leased["intents"].as_array().unwrap().len();
            assert_eq!(leased, usize::from(!drains));
            let state = if drains { "pending" } else { "dispatching" };
            let all = listed(&mut w, false);
            assert_eq!(
                (&all[0]["kind"], &all[0]["state"]),
                (&json!("archive"), &json!(state))
            );
            assert_eq!(w.done("operator", "swarm.status", &on)["intents"][state], 1);
        }
        used(set, "pending", "intent.list");
        used(set, "pending", "swarm.status");
    }

    /// An `operation_id` that ended a hidden intent is used up, and a lookup does not say so.
    fn used_operation<S: FixtureStore>(set: &mut Used) {
        for spent in [false, true] {
            let core = intent("core", "reset", "bob", json!({}));
            let mut w = World::<S>::seeded(&[invisible("move", "rebind", json!({})), core]);
            let end = |id: &str| json!({"intent_id": intent_id(id), "action": "abandon", "operation_id": "op-x"});
            if spent {
                w.ext("intent.resolve", &end("move"));
            }
            let ask = json!({"method": "intent.resolve", "operation_id": "op-x"});
            let looked = w.done("operator", "operation.lookup", &ask);
            assert_eq!(looked, json!({"status": "absent"}));
            let r = w.call("operator", "intent.resolve", &end("core"));
            let why = if spent { "operation_conflict" } else { "none" };
            assert_eq!(reason(&r), why, "{r}");
        }
        used(set, "operation_conflict", "intent.resolve");
    }

    /// Hidden work that may have run holds its member for good, and ends at the request of an
    /// operator with the echo.
    fn held_for_good<S: FixtureStore>(set: &mut Used) {
        for kind in ["rebind", "cleanup"] {
            let mut i = invisible(
                "move",
                kind,
                json!({"state": "uncertain", "lease_epoch": 1, "driver_id": DRV}),
            );
            i["origin"] = json!("placement");
            let mut w = World::<S>::seeded(&[i]);
            w.attach(1);
            for _ in 0..40 {
                w.h.clock.advance(86_400_000);
                w.h.tick().unwrap();
            }
            w.attach(2);
            let entry = w.reset_entry("rob");
            let p = w.plan(entry);
            let r = w.call("operator", "policy.commit", &p);
            assert_eq!(reason(&r), "member_busy", "{kind}: {r}");
            assert!(listed(&mut w, false).is_empty());
            let all = listed(&mut w, true);
            let end = json!({"intent_id": all[0]["intent_id"], "action": "abandon",
                "operation_id": "op-end"});
            w.ext("intent.resolve", &end);
            // An abandoned `rebind` leaves a `cleanup`, which holds the member too.
            for i in listed(&mut w, true) {
                if i["state"] == "pending" {
                    let mut end = end.clone();
                    end["intent_id"] = i["intent_id"].clone();
                    end["operation_id"] = json!("op-end-2");
                    w.ext("intent.resolve", &end);
                }
            }
            w.done("operator", "policy.commit", &p);
        }
        used(set, "member_busy", "policy.commit");
    }

    fn twins<S: FixtureStore>() {
        let named = exceptions();
        let (mut a, mut b) = (World::<S>::new(false), World::<S>::new(true));
        core_life(&mut a);
        core_life(&mut b);
        // Only the extension writes the mark of its cleanups, or core work would be hidden.
        let all = a.ext("intent.list", &json!({"swarm_id": ON}))["intents"].clone();
        let all = all.as_array().unwrap();
        assert!(!all.is_empty());
        assert!(all.iter().all(|i| i["origin"] != "placement"), "{all:#?}");
        let mut set = compare(&a, &b, &named);
        whole_trail(&mut a);
        let trail = whole_trail(&mut b);
        for kind in [
            "shadow.window.opened",
            "swarm.mode.begin",
            "swarm.mode.commit",
            "placement.change",
        ] {
            assert!(trail.iter().any(|e| e["kind"] == kind), "{kind}");
        }
        let (hidden, seen) = (b.hidden(), intent_ids(&json!(trail).to_string()));
        assert!(hidden.keys().any(|id| seen.contains(id)), "{seen:?}");
        let (methods, events) = of_the_schemas();
        for w in [&a, &b] {
            let refused: Vec<&(String, Value)> = w
                .log
                .iter()
                .filter(|(_, a)| a["answer"].get("error").is_some())
                .collect();
            assert_eq!(w.answered, methods, "{refused:#?}");
            assert_eq!(
                w.events
                    .iter()
                    .map(|e| (*e).to_owned())
                    .collect::<BTreeSet<String>>(),
                events
            );
        }
        refusals::<S>(&mut set);
        waiting::<S>(&mut set);
        replaced::<S>(&mut set);
        switched::<S>(&mut set);
        downgraded::<S>(&mut set);
        attach_tells_nothing::<S>();
        ended_by_a_switch::<S>(&mut set);
        read_before_a_switch::<S>(&mut set);
        after_a_move::<S>(&mut set);
        of_another_driver::<S>(&mut set);
        without_a_launch::<S>(&mut set);
        never_leased::<S>(&mut set);
        used_operation::<S>(&mut set);
        held_for_good::<S>(&mut set);
        let differ: Vec<_> = set.symmetric_difference(&named).collect();
        assert!(
            differ.is_empty(),
            "cases or table of SPEC §15.12: {differ:?}"
        );
    }

    fn invisible(key: &str, kind: &str, extra: Value) -> Value {
        let mut i = intent(key, kind, "rob", extra);
        i["replay_key"] = json!(format!("rk-hidden-{key}"));
        i
    }

    /// An ID of a hidden intent gets the answer of an ID that never existed, and nothing in
    /// the ledger changes.
    fn hidden_ids<S: FixtureStore>() {
        let leased = json!({"state": "dispatching", "lease_epoch": 1, "driver_id": DRV});
        let mut w = World::<S>::seeded(&[
            invisible("move", "rebind", json!({})),
            invisible(
                "gone",
                "rebind",
                json!({"state": "uncertain", "lease_epoch": 1}),
            ),
            invisible("busy", "publish", leased),
        ]);
        w.attach(1);
        let before = w.h.service.store().all_intents(&w.h.swarm).unwrap();
        let ids = ["move", "gone", "busy", "never"].map(intent_id);
        type Ask = fn(&str, &Value) -> (&'static str, &'static str, Value);
        let calls: [Ask; 5] = [
            |id, _| {
                (
                    "driver",
                    "driver.intent_report",
                    json!({"intent_id": id, "lease_epoch": 1,
                    "outcome": {"kind": "done"}}),
                )
            },
            |id, _| {
                (
                    "driver",
                    "session.bind",
                    json!({"swarm_id": ON, "member_id": "rob",
                    "operation_id": "op-bind", "intent_id": id,
                    "binding": {"kind": "paseo", "handle": "rob"}}),
                )
            },
            |id, _| {
                (
                    "driver",
                    "driver.reconcile",
                    json!({"sessions": [], "deliveries": [],
                    "intents": [{"intent_id": id, "lease_epoch": 1, "evidence": "done"}]}),
                )
            },
            |id, _| {
                (
                    "operator",
                    "intent.resolve",
                    json!({"intent_id": id, "action": "abandon",
                    "operation_id": "op-end"}),
                )
            },
            |id, _| {
                (
                    "operator",
                    "intent.resolve",
                    json!({"intent_id": id, "action": "retry",
                    "accept_duplicate": true, "operation_id": "op-again"}),
                )
            },
        ];
        for ask in calls {
            for approve in [false, true] {
                w.approve = approve;
                let answers = ids.clone().map(|id| {
                    let (who, method, p) = ask(&id, &Value::Null);
                    let r = w.call(who, method, &p);
                    // Two tries: the first may not leave something for the second.
                    assert_eq!(w.call(who, method, &p), r, "{method}");
                    let events = &w.log.last().unwrap().1["events"];
                    assert_eq!(events, &json!([]), "{method}");
                    (method, r.to_string().replace(&id, "ID"))
                });
                for a in &answers {
                    assert_eq!(a, &answers[3]);
                }
            }
        }
        assert_eq!(w.h.service.store().all_intents(&w.h.swarm).unwrap(), before);

        // An operator without a passphrase: the Swarm of the intent decides about the
        // approval, and only an intent that the caller sees names one.
        let mut open = World::<S>::seeded_with(
            &[invisible("move", "rebind", json!({}))],
            &json!({"passphrases": []}),
        );
        open.approve = false;
        let [hidden, unknown] = ["move", "never"].map(|id| {
            let id = intent_id(id);
            let p = json!({"intent_id": id, "action": "abandon", "operation_id": "op-end"});
            let r = open.call("operator", "intent.resolve", &p);
            (reason(&r).to_owned(), r.to_string().replace(&id, "ID"))
        });
        assert_eq!(hidden.0, "not_found");
        assert_eq!(hidden, unknown);

        // The approval of the refused call is still open, and works with the echo.
        let p = json!({"intent_id": ids[0], "action": "abandon", "operation_id": "op-end"});
        let c = w.who("operator", true);
        let r = w.ask(&c, "intent.resolve", &p);
        assert_eq!(r.result.unwrap()["state"], "failed");
        // Its result is stored, and does not show either.
        let c = w.call("operator", "intent.resolve", &p);
        assert_eq!(reason(&c), "approval_required");
    }

    /// `origin: restore` and the fields of the extension: only with the echo, and the stored
    /// intent stays as it is.
    fn origins<S: FixtureStore>() {
        let mut w = World::<S>::new(false);
        w.attach(1);
        let mut p = w.plan(Value::Null);
        p["workspace"] =
            json!({"project_ref": "p", "binding_kind": "paseo", "replay_key": "rk-hidden"});
        w.ext("policy.commit", &p);
        let swarm = json!({"swarm_id": ON});
        let of = |all: &Value| {
            let all = all["intents"].as_array().unwrap();
            let create = all.iter().find(|i| i["kind"] == "create").cloned();
            create.unwrap()
        };
        let whole = of(&w.ext("intent.list", &swarm));
        assert_eq!(whole["origin"], "restore");
        assert_eq!(whole["depends_on"].as_array().unwrap().len(), 1);
        let shown = of(&w.done("operator", "intent.list", &swarm));
        assert_eq!(shown["origin"], "apply");
        assert!(shown.get("depends_on").is_none_or(|d| d == &json!([])));
        let work = w.ext("driver.intents", &swarm)["intents"][0].clone();
        w.ext(
            "driver.intent_report",
            &json!({"intent_id": work["intent_id"],
            "lease_epoch": work["lease_epoch"], "outcome": {"kind": "done",
                "placement": {"project_ref": "p", "workspace_ref": "w"}}}),
        );
        assert_eq!(
            of(&w.done("driver", "driver.intents", &swarm))["origin"],
            "apply"
        );
        assert_eq!(of(&w.ext("intent.list", &swarm))["origin"], "restore");
    }

    fn page<S: FixtureStore>(w: &mut World<S>, echo: bool, p: &Value) -> (Vec<String>, Value) {
        let c = w.who("operator", echo);
        let r = w.ask(&c, "intent.list", p);
        let r = r.result.unwrap_or_else(|e| panic!("{p}: {e:?}"));
        let ids = r["intents"].as_array().unwrap().iter();
        let ids = ids
            .map(|i| i["intent_id"].as_str().unwrap().to_owned())
            .collect();
        (ids, r.get("next_cursor").cloned().unwrap_or(Value::Null))
    }

    /// `driver.intents`: a hidden intent takes no place, also when it is the older one. While
    /// a hidden `rebind` of a member runs, a core intent of that member waits.
    fn leases<S: FixtureStore>() {
        let mut w = World::<S>::seeded(&[
            invisible("old", "publish", json!({})),
            invisible("run", "rebind", json!({})),
            intent("rob", "reset", "rob", json!({})),
            intent("bob", "reset", "bob", json!({})),
            invisible(
                "new",
                "workspace",
                json!({"placement": {"project_ref": "p",
                "workspace_ref": "w"}}),
            ),
        ]);
        let ask = json!({"swarm_id": ON, "max": 1});
        w.attach(1);
        let run = w.ext("driver.intents", &json!({"swarm_id": ON, "max": 2}));
        let ids = |r: &Value| -> Vec<Value> {
            let all = r["intents"].as_array().unwrap().iter();
            all.map(|i| i["intent_id"].clone()).collect()
        };
        assert_eq!(
            ids(&w.done("driver", "driver.intents", &ask)),
            [json!(intent_id("bob"))]
        );
        assert_eq!(
            ids(&w.done("driver", "driver.intents", &ask)),
            [Value::Null; 0]
        );
        let run = run["intents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "rebind");
        let run = run.unwrap();
        w.ext(
            "driver.intent_report",
            &json!({"intent_id": run["intent_id"],
            "lease_epoch": run["lease_epoch"],
            "outcome": {"kind": "refused", "retryable": false, "reason": "no"}}),
        );
        assert_eq!(
            ids(&w.done("driver", "driver.intents", &ask)),
            [json!(intent_id("rob"))]
        );
    }

    /// The `cleanup` after a hidden `rebind` that may have run is hidden too, however the
    /// `rebind` ended: by its expiry, by the end of its session, by a refusal, or because
    /// the member got another session.
    fn cleanups<S: FixtureStore>() {
        let ran = json!({"state": "uncertain", "lease_epoch": 2, "driver_id": DRV});
        type End<S> = fn(&mut World<S>);
        let ends: [End<S>; 4] = [
            |w| w.h.clock.advance(24 * 60 * 60 * 1_000),
            |w| {
                let p = json!({"swarm_id": ON, "session": w.session("rob"), "reason": "exited",
                    "operation_id": w.op_id()});
                w.done("driver", "session.end", &p);
            },
            |w| {
                w.ext(
                    "driver.reconcile",
                    &json!({"sessions": [], "deliveries": [], "intents":
                    [{"intent_id": intent_id("move"), "lease_epoch": 2, "evidence": "refused"}]}),
                );
            },
            |w| {
                let p = json!({"swarm_id": ON, "member_id": "rob", "operation_id": w.op_id(),
                    "scope": "one", "actor": w.session("lead")});
                w.call("driver", "member.terminate", &p);
                let mut p = w.commit(&["lead", "alice", "bob"]);
                p["plan"] = json!([{"action": "archive", "member_id": "rob",
                    "expected_session": w.session("rob"), "replay_key": "rk-gone"}]);
                assert_eq!(
                    reason(&w.call("operator", "policy.commit", &p)),
                    "member_busy"
                );
                let p = json!({"intent_id": intent_id("move"), "action": "abandon",
                    "operation_id": w.op_id()});
                w.ext("intent.resolve", &p);
            },
        ];
        for (n, end) in ends.into_iter().enumerate() {
            let mut ran = ran.clone();
            if n == 0 {
                // Only a `pending` intent expires.
                ran["state"] = json!("pending");
                ran["outcome_unknown"] = json!(true);
            }
            // The same end of core work leaves core work.
            let mut w = World::<S>::seeded(&[intent("move", "reset", "rob", ran.clone())]);
            w.attach(1);
            end(&mut w);
            w.h.clock.advance(1_000);
            w.h.tick().unwrap();
            let all = w.intents();
            let cleanup = all.iter().find(|i| i["kind"] == "cleanup");
            assert_eq!(cleanup.is_none(), n == 3, "{n}: {all:?}");
            assert!(all.iter().all(|i| i["origin"] != "placement"), "{all:?}");

            let mut w = World::<S>::seeded(&[invisible("move", "rebind", ran)]);
            w.attach(1);
            end(&mut w);
            w.h.clock.advance(1_000);
            // One tick may end the `rebind`, and the next one tell of the `cleanup`.
            let mut told = w.h.tick().unwrap();
            told.extend(w.h.tick().unwrap());
            assert!(
                !format!("{told:?}").contains("extension: false"),
                "{told:?}"
            );
            let ask = json!({"swarm_id": ON});
            let shown = w.done("operator", "intent.list", &ask);
            let shown = shown["intents"].as_array().unwrap();
            assert!(
                shown.iter().all(|i| i["kind"] == "archive"),
                "{n}: {shown:?}"
            );
            let status = w.done("operator", "swarm.status", &ask);
            assert_eq!(status["intents"]["pending"], shown.len(), "{n}");
            let leased = w.done("driver", "driver.intents", &ask);
            assert!(!leased.to_string().contains("cleanup"), "{n}: {leased}");
            let whole = w.ext("intent.list", &ask);
            let whole = whole["intents"].as_array().unwrap();
            let Some(cleanup) = whole.iter().find(|i| i["kind"] == "cleanup") else {
                assert_eq!(n, 3, "an abandoned intent leaves no cleanup: {whole:?}");
                continue;
            };
            assert_eq!(cleanup["origin"], "placement");
            assert_eq!(cleanup["replay_key"], "rk-hidden-move");
            // By its ID it is an unknown one, and with the echo the driver does the work.
            let id = &cleanup["intent_id"];
            let p = json!({"intent_id": id, "lease_epoch": 1, "outcome": {"kind": "done"}});
            let r = w.call("driver", "driver.intent_report", &p);
            assert_eq!(reason(&r), "not_found", "{n}");
            let leased = w.ext("driver.intents", &ask);
            assert_eq!(&leased["intents"][0]["intent_id"], id, "{n}");
            w.ext("driver.intent_report", &p);
        }
    }

    /// `operation.lookup` names no intent: an operation on a hidden one is not there.
    fn lookups<S: FixtureStore>() {
        let mut w = World::<S>::seeded(&[
            invisible("move", "rebind", json!({})),
            intent("bob", "reset", "bob", json!({})),
        ]);
        for (key, hidden) in [("move", true), ("bob", false)] {
            let p = json!({"intent_id": intent_id(key), "action": "abandon",
                "operation_id": format!("op-{key}")});
            let answer = w.ext("intent.resolve", &p);
            assert_eq!(answer, json!({"state": "failed"}));
            let ask = json!({"method": "intent.resolve", "operation_id": p["operation_id"]});
            let whole = w.ext("operation.lookup", &ask);
            assert_eq!(whole["result"], answer);
            // The repeat is the whole result too, and the mark is in no answer.
            assert_eq!(w.ext("intent.resolve", &p), answer);
            let seen = w.done("operator", "operation.lookup", &ask);
            let never = json!({"method": "intent.resolve", "operation_id": "op-never"});
            let never = w.done("operator", "operation.lookup", &never);
            assert_eq!(seen == never, hidden, "{seen}");
            assert_eq!(seen == whole, !hidden, "{seen}");
        }
    }

    /// A hidden `cleanup` gives no hint to an attachment without the echo: not when it is
    /// issued while core work waits, and not when a core intent ends while it waits.
    fn hints_of_a_cleanup<S: FixtureStore>() {
        fn hints<S: FixtureStore>(w: &mut World<S>) -> usize {
            for _ in 0..2 {
                w.h.clock.advance(60_000);
                let told = w.h.tick().unwrap();
                w.heard.extend(told);
            }
            let hint = |e: &Event| matches!(e, Event::LifecycleAvailable { .. });
            std::mem::take(&mut w.heard)
                .iter()
                .filter(|e| hint(e))
                .count()
        }
        let ran = json!({"state": "uncertain", "lease_epoch": 2, "driver_id": DRV});
        for (kind, more) in [("rebind", 0), ("reset", 1)] {
            let mut w = World::<S>::seeded(&[
                intent("core", "reset", "bob", json!({})),
                intent("move", kind, "rob", ran.clone()),
            ]);
            w.attach(1);
            hints(&mut w);
            let p = json!({"sessions": [], "deliveries": [], "intents":
                [{"intent_id": intent_id("move"), "lease_epoch": 2, "evidence": "refused"}]});
            w.ext("driver.reconcile", &p);
            let all = w.ext("intent.list", &json!({"swarm_id": ON}));
            assert!(all.to_string().contains("cleanup"), "{all}");
            assert_eq!(hints(&mut w), more, "{kind} issued");

            let leased = w.done(
                "driver",
                "driver.intents",
                &json!({"swarm_id": ON, "max": 1}),
            );
            let core = &leased["intents"][0];
            assert_eq!(core["intent_id"], intent_id("core"), "{leased}");
            w.heard.clear();
            let p = json!({"intent_id": core["intent_id"], "lease_epoch": core["lease_epoch"],
                "outcome": {"kind": "refused", "retryable": false, "reason": "no"}});
            // `done` keeps the events for the comparison of two Swarms.
            let c = w.who("driver", false);
            let r = w.ask(&c, "driver.intent_report", &p);
            assert!(r.result.is_ok(), "{:?}", r.result);
            w.heard.extend(r.events);
            assert_eq!(hints(&mut w), more, "{kind} waits");
        }
    }

    /// A result whose record of hidden work was damaged is a damaged row for everyone. It is
    /// never answered without the filter, and the answer does not say what was hidden.
    #[test]
    fn a_damaged_record_answers_nothing() {
        let other = intent_id("other");
        for (method, of_the_other) in [
            ("member.terminate", "true"),
            ("intent.resolve", "[7]"),
            ("policy.commit", "true"),
        ] {
            let mut said = BTreeSet::new();
            let parent = if method == "policy.commit" {
                "rob"
            } else {
                "lead"
            };
            for damage in [
                "json_set(result, '$.ext_paseo', json('false'))".to_owned(),
                "json_set(result, '$.ext_paseo', json('[]'))".to_owned(),
                "json_set(result, '$.ext_paseo', json('[7]'))".to_owned(),
                format!("json_set(result, '$.ext_paseo', json('{of_the_other}'))"),
                "json_set(result, '$.ext_paseo', json('null'))".to_owned(),
                "json_set(result, '$.ext_paseo', 'x')".to_owned(),
                format!("json_set(result, '$.ext_paseo', json_array('{other}'))"),
                "replace(result, 'ext_paseo', 'ext_pasen')".to_owned(),
            ] {
                for echo in [false, true] {
                    let mut w = World::<SqliteStore>::seeded_with(
                        &[invisible(
                            "move",
                            "rebind",
                            json!({"state": "uncertain", "lease_epoch": 2, "driver_id": DRV,
                                "generation": 1, "member_id": "kid"}),
                        )],
                        &json!({"sessions": [{"session_id": session_id("lead"),
                                "member_id": "lead", "driver_id": DRV, "epoch": 1}],
                            "lineage": [{"member_id": "kid", "parent_member_id": parent,
                                "pool": "p2", "state": "admitted"}]}),
                    );
                    w.attach(1);
                    let p = if method == "intent.resolve" {
                        json!({"intent_id": intent_id("move"), "action": "abandon",
                            "operation_id": "op-end"})
                    } else if method == "policy.commit" {
                        let mut p = w.commit(&["lead", "alice", "bob"]);
                        p["operation_id"] = json!("op-end");
                        p
                    } else {
                        json!({"swarm_id": ON, "target_member_id": "kid",
                            "operation_id": "op-end", "scope": "remove"})
                    };
                    w.ext(method, &p);
                    let dir = w.h.service.store().dir().unwrap().to_owned();
                    let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
                    let sql = format!(
                        "UPDATE operations SET result = CAST({} AS BLOB) WHERE method = '{method}'",
                        damage.replace("result,", "CAST(result AS TEXT),")
                    );
                    let marked = "SELECT count(*) FROM operations WHERE CAST(result AS TEXT) GLOB '*ext_paseo*'";
                    let marked: u32 = db.query_row(marked, [], |r| r.get(0)).unwrap();
                    assert_eq!(marked, 1, "{method}");
                    assert_eq!(db.execute(&sql, []).unwrap(), 1);
                    w.echo = echo;
                    let ask = json!({"method": method, "operation_id": "op-end"});
                    let r = w.call("operator", "operation.lookup", &ask);
                    assert!(r.get("result").is_none(), "{damage}: {r}");
                    said.insert(r.to_string());
                    // Without the echo the hidden intent is refused before the repeat.
                    if echo || method != "intent.resolve" {
                        let r = w.call("operator", method, &p);
                        assert!(r.get("result").is_none(), "{damage}: {r}");
                        said.insert(r.to_string());
                    }
                }
            }
            assert_eq!(said.len(), 1, "{method}: {said:#?}");
        }
    }

    /// The stored result of a method that is read strictly answers nothing when it has a field
    /// that the method does not have: that can be the record under a damaged name.
    #[test]
    fn a_result_with_a_foreign_field_answers_nothing() {
        use swarm_kernel_proto::envelope::Method;
        use swarm_kernel_proto::ext_paseo::visible::shown_of_stored;

        let one = json!([{"member_id": "kid", "intent_id": intent_id("one")}]);
        for (method, whole) in [
            (
                "swarm.create",
                json!({"project_id": "proj_0123456789ABCDEFGHJKMNPQRS", "swarm_id": SWARM,
                    "policy_revision": 1, "lineage_revision": 0, "intents": one}),
            ),
            (
                "policy.commit",
                json!({"revision": 2, "policy_digest": digest("aa"), "lineage_revision": 0,
                    "intents": one}),
            ),
            (
                "member.terminate",
                json!({"terminated": [], "intents": [intent_id("one")], "lineage_revision": 1,
                    "policy_revision": 1, "unarchived_members": []}),
            ),
            ("intent.resolve", json!({"state": "done"})),
        ] {
            let whole = whole.as_object().unwrap().clone();
            let of = Method::parse(method).unwrap();
            for echo in [false, true] {
                let shown = shown_of_stored(of, whole.clone(), echo);
                assert_eq!(shown, Ok(Some(whole.clone())), "{method}");
                let mut foreign = whole.clone();
                foreign.insert("ext_pase".into(), json!([intent_id("one")]));
                assert!(shown_of_stored(of, foreign, echo).is_err(), "{method}");
            }
        }
    }

    /// A commit that removes a member, or the parent of one, whose hidden move may have run
    /// issues a hidden `cleanup`. Its ID is in no answer without the echo.
    fn committed<S: FixtureStore>() {
        for (whom, echo) in [("rob", false), ("rob", true), ("kid", false), ("kid", true)] {
            for hidden in [true, false] {
                let mut ran = json!({"state": "uncertain", "lease_epoch": 2, "driver_id": DRV,
                    "member_id": whom});
                if whom == "kid" {
                    ran["generation"] = json!(1);
                }
                let kind = if hidden { "rebind" } else { "reset" };
                let mut w = World::<S>::seeded_with(
                    &[invisible("move", kind, ran)],
                    &json!({"sessions": [{"session_id": session_id("lead"), "member_id": "lead",
                            "driver_id": DRV, "epoch": 1}],
                        "lineage": [{"member_id": "kid", "parent_member_id": "rob",
                            "pool": "p2", "state": "admitted"}]}),
                );
                w.attach(1);
                w.echo = echo;
                let p = w.commit(&["lead", "alice", "bob"]);
                let first = w.done("operator", "policy.commit", &p);
                let want = usize::from(!hidden || echo);
                assert_eq!(first["intents"].as_array().unwrap().len(), want, "{first}");
                assert_eq!(w.done("operator", "policy.commit", &p), first);
                let ask = json!({"method": "policy.commit", "operation_id": p["operation_id"]});
                let looked = w.done("operator", "operation.lookup", &ask);
                assert_eq!(looked["result"], first);
                // The answer names nothing that the same connection cannot list.
                let list = listed(&mut w, echo);
                for i in first["intents"].as_array().unwrap() {
                    assert!(list.iter().any(|l| l["intent_id"] == i["intent_id"]), "{i}");
                }
                // The other kind of connection gets its own answer to the same request.
                w.echo = !echo;
                let other = w.done("operator", "policy.commit", &p);
                let want = usize::from(!hidden || !echo);
                assert_eq!(other["intents"].as_array().unwrap().len(), want, "{other}");
                let looked = w.done("operator", "operation.lookup", &ask);
                assert_eq!(looked["result"], other);
            }
        }
    }

    /// The hand-back record of a downgrade after operations on hidden work: `ext` looks for
    /// the record of it in every answer, and here also in what is stored.
    fn handed_back<S: FixtureStore>() {
        let ran = json!({"state": "uncertain", "lease_epoch": 2, "driver_id": DRV});
        let mut of_kid = ran.clone();
        of_kid["generation"] = json!(1);
        of_kid["member_id"] = json!("kid");
        let mut w = World::<S>::seeded_with(
            &[
                invisible("move", "rebind", of_kid),
                invisible("publish", "publish", json!({})),
            ],
            &json!({"sessions": [{"session_id": session_id("lead"), "member_id": "lead",
                    "driver_id": DRV, "epoch": 1}],
                "lineage": [{"member_id": "kid", "parent_member_id": "lead",
                    "pool": "p2", "state": "admitted"}]}),
        );
        w.attach(1);
        let resolve = json!({"intent_id": intent_id("publish"), "action": "abandon",
            "operation_id": "op-resolve"});
        w.ext("intent.resolve", &resolve);
        let end = json!({"swarm_id": ON, "target_member_id": "kid", "scope": "remove",
            "operation_id": "op-end"});
        let end = w.ext("member.terminate", &end);
        assert_eq!(end["intents"].as_array().unwrap().len(), 1, "{end}");
        let id = w.begin(json!({"to": "native", "native_mode": "off"}));
        w.h.clock.advance(120_000);
        w.h.tick().unwrap();
        let p = json!({"operation_id": "op-back", "transition_id": id});
        let done = w.ext("paseo.swarm.mode.commit", &p);
        let mut p = json!({"swarm_id": ON, "handback_id": done["handback_id"]});
        for name in ["header", "policy"] {
            p["part"] = json!(name);
            w.ext("paseo.swarm.handback.get", &p);
        }
        for (name, part) in [
            ("lineage", HandbackPart::Lineage),
            ("intents", HandbackPart::Intents),
            ("deliveries", HandbackPart::Deliveries),
        ] {
            p["part"] = json!(name);
            let page = w.ext("paseo.swarm.handback.get", &p);
            let id = done["handback_id"].as_str().unwrap().parse().unwrap();
            let store = w.h.service.store();
            let stored = SwitchStore::handback_items(store, &id, part, 0, 100).unwrap();
            if name == "intents" {
                assert_eq!(stored.len(), 1, "{page}");
                assert_eq!(page["intents"][0]["intent_id"], end["intents"][0]);
            }
            for item in stored {
                no_record(name, &String::from_utf8_lossy(&item));
            }
        }
    }

    /// The `create` of a spawned and of an approved member has the placement of its issue.
    fn placement_of_the_spawned<S: FixtureStore>() {
        let mut w = World::<S>::new(false);
        w.attach(1);
        let p = w.kid("kid", "p2", "rk-kid");
        w.done("driver", "member.spawn", &p);
        let p = w.proposed("rk-late");
        w.done("operator", "member.approve", &p);
        for key in ["rk-kid", "rk-late"] {
            let all = listed(&mut w, false);
            let i = all.iter().find(|i| i["replay_key"] == key).unwrap();
            assert_eq!(i["placement"], pair_digest("p"), "{i}");
            let all = listed(&mut w, true);
            let i = all.iter().find(|i| i["replay_key"] == key).unwrap();
            assert_eq!(i["paseo_placement"]["project_ref"], "p", "{i}");
        }
    }

    /// `session.open` belongs to the authority `kernel`: on a Swarm that went back, its
    /// repeat is refused like that of every other member method.
    fn opened_before_a_downgrade<S: FixtureStore>() {
        let mut w = World::<S>::new(false);
        w.echo = true;
        let p = json!({"swarm_id": ON, "member_id": "bob", "credential": {},
            "expected_session": w.session("bob"), "operation_id": "op-open"});
        let first = w.done("operator", "session.open", &p);
        let again = w.done("operator", "session.open", &p);
        assert_eq!(again["session"], first["session"]);
        let id = w.begin(json!({"to": "native", "native_mode": "off"}));
        w.h.clock.advance(120_000);
        w.h.tick().unwrap();
        let back = json!({"operation_id": "op-back", "transition_id": id});
        w.ext("paseo.swarm.mode.commit", &back);
        let r = w.call("operator", "session.open", &p);
        assert_eq!(reason(&r), "not_kernel_authority", "{r}");
    }

    /// `session.open` takes a member from its driver, so no switch that drains lets it in. A
    /// repeat of one that was before the switch still gets its result, the refusal uses up its
    /// approval, and after an abort a new approval opens the session.
    fn opened_during_a_switch<S: FixtureStore>() {
        let mut w = World::<S>::new(false);
        w.echo = true;
        w.attach(1);
        let open = |w: &World<S>, member: &str, op: &str| {
            json!({"swarm_id": ON, "member_id": member, "credential": {},
                "expected_session": w.session(member), "operation_id": op})
        };
        let before = open(&w, "alice", "op-before");
        let first = w.done("operator", "session.open", &before);
        let id = w.begin(json!({"to": "native", "native_mode": "off"}));
        let again = w.done("operator", "session.open", &before);
        assert_eq!(again["session"], first["session"]);

        let p = open(&w, "bob", "op-late");
        let was = (w.session("bob"), listed(&mut w, true));
        let spent = |w: &World<S>| {
            let all = w.h.service.store().audit_details();
            all.iter()
                .filter(|(kind, _)| kind == "operator.grant.consumed")
                .count()
        };
        let grants = spent(&w);
        let r = w.call("operator", "session.open", &p);
        assert_eq!(reason(&r), "transition_in_progress", "{r}");
        assert_eq!(spent(&w), grants.checked_add(1).unwrap());
        assert_eq!((w.session("bob"), listed(&mut w, true)), was);
        // It comes before every other check on the state.
        let mut stale = p.clone();
        stale["expected_session"] = Value::Null;
        stale["operation_id"] = json!("op-stale");
        let r = w.call("operator", "session.open", &stale);
        assert_eq!(reason(&r), "transition_in_progress", "{r}");
        // Without the echo nothing says that a switch is open, and no approval is used up.
        w.echo = false;
        let grants = spent(&w);
        let r = w.call("operator", "session.open", &p);
        assert_eq!(reason(&r), "forbidden", "{r}");
        assert_eq!(spent(&w), grants);
        w.echo = true;

        let back = json!({"transition_id": id, "reason": "r", "operation_id": "op-abort"});
        w.ext("paseo.swarm.mode.abort", &back);
        w.approve = false;
        // The approval that the call without the echo left open is the new one.
        w.done("operator", "session.open", &p);
        w.approve = true;
        assert_ne!(w.session("bob"), was.0);

        // Toward `kernel` the Swarm is still `native`, and that is the answer.
        let id = w.begin(json!({"to": "native", "native_mode": "off"}));
        // The `archive` intents of the opened sessions are still to be done.
        w.h.clock.advance(61_000);
        w.h.tick().unwrap();
        let back = json!({"transition_id": id, "operation_id": "op-back"});
        w.ext("paseo.swarm.mode.commit", &back);
        w.begin_kernel(99);
        let mut p = p;
        p["operation_id"] = json!("op-native");
        let r = w.call("operator", "session.open", &p);
        assert_eq!(reason(&r), "not_kernel_authority", "{r}");
    }

    /// A pull-only session has no native object, and no driver could do the work. One entry
    /// for it refuses the whole change, as `member.reset` refuses this session.
    fn no_move_of_a_pull_only_session<S: FixtureStore>() {
        let mut w = World::<S>::new(false);
        w.echo = true;
        w.attach(1);
        let p = json!({"swarm_id": ON, "member_id": "rob", "operation_id": "op-open",
            "expected_session": w.session("rob")});
        w.done("operator", "session.open", &p);
        let was = (w.record(), listed(&mut w, true));
        for members in [&["rob"][..], &["bob", "rob"]] {
            let mut p = w.moved("proj-9", members);
            p["operation_id"] = json!(w.op_id());
            let r = w.call("operator", "paseo.placement.change", &p);
            assert_eq!(reason(&r), "kind_change_gated", "{r}");
            assert_eq!((w.record(), listed(&mut w, true)), was);
        }
        let p = w.reset("rob", "rk-again");
        let r = w.call("operator", "member.reset", &p);
        assert_eq!(reason(&r), "kind_change_gated", "{r}");
        let p = w.moved("proj-9", &["bob"]);
        w.done("operator", "paseo.placement.change", &p);
    }

    /// `member.terminate` lists the intents that it issued. The ID of a hidden one is not
    /// among them, in the answer, its repeat and the lookup, also when it is long gone.
    fn terminated<S: FixtureStore>() {
        let ran = json!({"state": "uncertain", "lease_epoch": 2, "driver_id": DRV,
            "generation": 1, "member_id": "kid"});
        for (hidden, echo) in [(true, false), (true, true), (false, false)] {
            let kind = if hidden { "rebind" } else { "reset" };
            let sessions = json!([{"session_id": session_id("lead"), "member_id": "lead",
                    "driver_id": DRV, "epoch": 1}]);
            let mut w = World::<S>::seeded_with(
                &[invisible("move", kind, ran.clone())],
                &json!({"sessions": sessions, "lineage": [{"member_id": "kid",
                    "parent_member_id": "lead", "pool": "p2", "state": "admitted"}]}),
            );
            w.attach(1);
            w.echo = echo;
            let p = json!({"swarm_id": ON, "target_member_id": "kid", "operation_id": "op-end",
                "scope": "one", "actor": w.session("lead")});
            let first = w.done("driver", "member.terminate", &p);
            let want = usize::from(!hidden || echo);
            assert_eq!(first["intents"].as_array().unwrap().len(), want, "{first}");
            assert_eq!(w.done("driver", "member.terminate", &p), first);
            let ask = json!({"method": "member.terminate", "operation_id": "op-end"});
            assert_eq!(w.done("driver", "operation.lookup", &ask)["result"], first);
            w.echo = true;
            let whole = w.done("driver", "operation.lookup", &ask)["result"].clone();
            assert_eq!(whole["intents"].as_array().unwrap().len(), 1, "{whole}");
            assert!(whole.get("ext_paseo").is_none(), "{whole}");
        }
    }

    /// `intent.list` in pages: hidden intents take no place, a position is one visible ID,
    /// and every ID that the caller cannot see is the same `invalid_params`.
    fn cursors<S: FixtureStore>() {
        // Newest last: core intents with hidden ones between and around them.
        let kinds = [
            "rebind", "reset", "rebind", "rebind", "reset", "reset", "rebind",
        ];
        let all: Vec<Value> = kinds
            .iter()
            .enumerate()
            .map(|(n, k)| match *k {
                "reset" => intent(&format!("n{n}"), k, "bob", json!({})),
                _ => invisible(&format!("n{n}"), k, json!({})),
            })
            .collect();
        let mut w = World::<S>::seeded(&all);
        let seen: Vec<String> = ["n5", "n4", "n1"].map(intent_id).to_vec();
        let every: Vec<String> = (0..7).rev().map(|n| intent_id(&format!("n{n}"))).collect();
        for (echo, want) in [(false, &seen), (true, &every)] {
            for limit in [1, 2, 3, 200] {
                let mut p = json!({"swarm_id": ON, "limit": limit});
                let mut got = Vec::new();
                loop {
                    let (ids, next) = page(&mut w, echo, &p);
                    let full = ids.len() == limit;
                    let last = ids.last().cloned().unwrap();
                    got.extend(ids);
                    if next.is_null() {
                        break;
                    }
                    assert!(full, "{limit}: a page with a next one is full");
                    // The position is the last ID that was shown, and no number.
                    let id: IntentId = last.parse().unwrap();
                    let position = id.as_u128().to_be_bytes();
                    assert_eq!(unbase64(next.as_str().unwrap())[8..], position);
                    p["cursor"] = next;
                }
                assert_eq!(&got, want, "echo {echo}, limit {limit}");
            }
        }

        // Positions that the caller cannot have.
        let ask = json!({"swarm_id": ON, "limit": 1});
        let (_, own) = page(&mut w, false, &ask);
        let tag = unbase64(own.as_str().unwrap())[..8].to_vec();
        let at = |id: &str| {
            let id: IntentId = id.parse().unwrap();
            let mut bytes = tag.clone();
            bytes.extend(id.as_u128().to_be_bytes());
            json!({"swarm_id": ON, "limit": 1, "cursor": base64(&bytes)})
        };
        assert_eq!(page(&mut w, false, &at(&seen[1])).0, [seen[2].clone()]);
        let (_, hidden) = page(&mut w, true, &ask);
        let mut wrong = vec![at(&intent_id("never")), at(&every[0]), at(&every[6])];
        wrong.push(json!({"swarm_id": ON, "limit": 1, "cursor": hidden}));
        // The form before: a number of eight bytes. And no position at all.
        for position in [&5_u64.to_be_bytes()[..], &[]] {
            let mut bytes = tag.clone();
            bytes.extend(position);
            wrong.push(json!({"swarm_id": ON, "limit": 1, "cursor": base64(&bytes)}));
        }
        let answers: Vec<Value> = wrong
            .iter()
            .map(|p| w.call("operator", "intent.list", p))
            .collect();
        for a in &answers {
            assert_eq!(reason(a), "invalid_params");
            assert_eq!(a, &answers[0]);
        }
    }

    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    fn unbase64(t: &str) -> Vec<u8> {
        let bits: String = t
            .bytes()
            .map(|b| format!("{:06b}", LETTERS.iter().position(|l| *l == b).unwrap()))
            .collect();
        let (whole, _) = bits.as_bytes().as_chunks::<8>();
        whole
            .iter()
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap())
            .collect()
    }

    fn base64(bytes: &[u8]) -> String {
        let mut bits: String = bytes.iter().map(|b| format!("{b:08b}")).collect();
        while !bits.len().is_multiple_of(6) {
            bits.push('0');
        }
        bits.as_bytes()
            .chunks(6)
            .map(|c| {
                let n = usize::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap();
                char::from(LETTERS[n])
            })
            .collect()
    }

    macro_rules! on_both_stores {
        ($($name:ident)*) => {$(
            mod $name {
                #[test]
                fn memory() {
                    super::$name::<super::MemoryStore>();
                }
                #[test]
                fn sqlite() {
                    super::$name::<super::SqliteStore>();
                }
            }
        )*};
    }

    /// Every stored result of a core operation, whichever connection asked for it: whole in
    /// the ledger, and without a trace of the extension for a caller without the echo.
    fn stored_results<S: FixtureStore>() {
        let mut looked = BTreeSet::new();
        for echo in [false, true] {
            let mut w = World::<S>::new(false);
            w.echo = echo;
            core_life(&mut w);
            w.echo = false;
            let calls: Vec<String> = w.log.iter().map(|(name, _)| name.clone()).collect();
            for call in calls {
                let mut words = call.splitn(3, ' ');
                let (who, method) = (words.next().unwrap(), words.next().unwrap());
                let p: Value = serde_json::from_str(words.next().unwrap()).unwrap();
                if method == "operation.lookup" || p.get("operation_id").is_none() {
                    continue;
                }
                let ask = json!({"method": method, "operation_id": p["operation_id"]});
                let shown = w.done(who, "operation.lookup", &ask);
                let c = w.who(who, true);
                let whole = w.ask(&c, "operation.lookup", &ask).result.unwrap();
                assert_eq!(whole["status"], "committed", "{method}");
                // The digest is that of the request as it was sent.
                let sent = request_digest_bytes(method, p.as_object().unwrap()).unwrap();
                let sent: String = sent.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(shown["params_digest"], json!(format!("sha256:{sent}")));
                let mut whole = Value::Object(whole);
                let revision = whole["result"]
                    .as_object_mut()
                    .unwrap()
                    .remove("mode_revision");
                assert_eq!(revision.is_some(), method == "driver.attach", "{method}");
                assert_eq!(whole, shown, "{method}");
                looked.insert(method.to_owned());
            }
        }
        // Every core method whose params have an `operation_id`.
        let mut with_id = BTreeSet::new();
        for file in std::fs::read_dir(protocol().join("schema")).unwrap() {
            let schema: Value =
                serde_json::from_slice(&std::fs::read(file.unwrap().path()).unwrap()).unwrap();
            for (k, v) in schema["$defs"].as_object().cloned().unwrap_or_default() {
                let name = k.split_once(".params").map(|(n, _)| n.to_owned());
                let named = v["properties"].get("operation_id").is_some();
                with_id.extend(name.filter(|n| named && !n.starts_with("paseo.")));
            }
        }
        with_id.remove("operation.lookup");
        assert_eq!(looked, with_id);
    }

    /// Extension data in a core method: `invalid_params` without the echo whatever the state
    /// is, and with it on a Swarm that the kernel made. A `paseo.*` operation is not found.
    fn extension_data<S: FixtureStore>() {
        let mut w = World::<S>::new(true);
        let created = json!({"operation_id": w.op_id(), "policy": policy(&["lead"]),
            "registration": {"locator": "loc", "team_id": "team"}});
        let created = w.done("operator", "swarm.create", &created)["swarm_id"].clone();
        let unknown = json!("swarm_7123456789ABCDEFGHJKMNPQRS");
        for field in ["workspace", "publication"] {
            let mut answers = Vec::new();
            for (echo, swarm) in [
                (false, json!(ON)),
                (false, created.clone()),
                (false, unknown.clone()),
                (true, created.clone()),
            ] {
                let mut p = w.commit(&MEMBERS);
                p["swarm_id"] = swarm;
                p[field] = match field {
                    "workspace" => {
                        json!({"project_ref": "p", "binding_kind": "paseo", "replay_key": "rk-hidden-n"})
                    }
                    _ => {
                        json!({"publication_digest": digest("cc"), "binding_kind": "paseo", "replay_key": "rk-hidden-n"})
                    }
                };
                w.echo = echo;
                let r = w.call("operator", "policy.commit", &p);
                w.echo = false;
                assert_eq!(reason(&r), "invalid_params", "{field} {echo}: {r}");
                if !echo {
                    answers.push(r);
                }
            }
            assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
        }
        let done = json!({"kind": "done", "placement": {"project_ref": "p", "workspace_ref": "w"}});
        let p = json!({"intent_id": intent_id("never"), "lease_epoch": 1, "outcome": done});
        assert_eq!(
            reason(&w.call("driver", "driver.intent_report", &p)),
            "invalid_params"
        );

        // On a created Swarm the echo does not help.
        let p = json!({"swarm_id": created, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": w.op_id()});
        w.ext("driver.attach", &p);
        let mut p = w.commit(&["lead"]);
        p["swarm_id"] = created.clone();
        p["expected_revision"] = json!(1);
        p["plan"] = json!([{"action": "create", "member_id": "lead", "binding_kind": "paseo",
            "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
            "replay_key": "rk-lead"}]);
        w.ext("policy.commit", &p);
        let leased = w.ext("driver.intents", &json!({"swarm_id": created}))["intents"][0].clone();
        let mut p = json!({"intent_id": leased["intent_id"], "lease_epoch": leased["lease_epoch"],
            "outcome": done});
        w.echo = true;
        let refused = w.call("driver", "driver.intent_report", &p);
        assert_eq!(reason(&refused), "invalid_params", "{refused}");
        let all = w.call("operator", "intent.list", &json!({"swarm_id": created}));
        assert_eq!(all["result"]["intents"][0]["state"], "dispatching", "{all}");
        // An intent that is not the caller's is not told apart from an unknown one.
        p["intent_id"] = json!(intent_id("never"));
        let refused = w.call("driver", "driver.intent_report", &p);
        assert_eq!(reason(&refused), "not_found");
        w.echo = false;

        for (method, id) in [
            ("paseo.placement.change", "op-proj-2"),
            ("paseo.shadow.window.open", "op-window"),
        ] {
            let ask = json!({"method": method, "operation_id": id});
            assert_eq!(
                w.done("operator", "operation.lookup", &ask),
                json!({"status": "absent"})
            );
            assert_eq!(w.ext("operation.lookup", &ask)["status"], "committed");
        }
    }

    /// A policy of format 2 with a generated member (`parent_member_id`) on a `native` Swarm,
    /// and the switch that takes the member over.
    fn generated_in_format_2<S: FixtureStore>() {
        let mut w = World::<S>::native();
        let mut p = w.commit(&MEMBERS);
        p.as_object_mut().unwrap().remove("plan");
        p["policy"]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": "kid",
            "role_id": "worker", "pool": "p1", "parent_member_id": "lead"}));
        assert_eq!(
            reason(&w.call("operator", "policy.commit", &p)),
            "not_kernel_authority"
        );
        w.ext("policy.commit", &p);
        let ask = json!({"swarm_id": ON});
        assert_eq!(
            reason(&w.call("operator", "policy.get", &ask)),
            "not_kernel_authority"
        );
        let whole = w.ext("policy.get", &ask);
        assert_eq!(whole["policy"]["members"][4]["parent_member_id"], "lead");
        let id = w.begin_kernel_with(5, &["kid"]);
        w.commit_kernel(&id, true);
        w.attach(1);
        let lineage = w.done("operator", "lineage.get", &ask);
        assert_eq!(lineage["members"][0]["member_id"], "kid");
        assert_eq!(lineage["members"][0]["parent_member_id"], "lead");
    }

    /// Work that a drain held back: the driver hears of it after an abort, with and
    /// without the echo.
    fn after_an_abort<S: FixtureStore>() {
        for (work, echo) in [(false, false), (true, false), (true, true)] {
            let mut w = World::<S>::new(false);
            w.echo = echo;
            w.attach(1);
            let id = w.begin(json!({"to": "native", "native_mode": "off"}));
            if work {
                // An `archive`, which the end of a member issues also during a drain.
                let old = w.session("alice");
                let mut i = intent("late", "archive", "alice", json!({}));
                i["expected_session"] = old;
                w.h.seed_intents(&json!({"intents": [i]})).unwrap();
            }
            w.h.clock.advance(1_000);
            let quiet = w.h.tick().unwrap();
            assert!(quiet.is_empty(), "{quiet:?}");
            w.heard.clear();
            let p = json!({"transition_id": id, "reason": "r", "operation_id": "op-abort"});
            w.ext("paseo.swarm.mode.abort", &p);
            w.h.clock.advance(1_000);
            let mut events = std::mem::take(&mut w.heard);
            events.extend(w.h.tick().unwrap());
            let hint = |e: &Event| matches!(e, Event::LifecycleAvailable { .. });
            assert_eq!(events.iter().any(hint), work, "{echo} {events:?}");
        }
    }

    // ---------------------------------------------------------------- the verifier's rows

    /// The open and ended intents as a caller with or without the echo gets them.
    fn listed<S: FixtureStore>(w: &mut World<S>, echo: bool) -> Vec<Value> {
        let c = w.who("operator", echo);
        let r = w.ask(&c, "intent.list", &json!({"swarm_id": ON}));
        r.result.unwrap()["intents"].as_array().unwrap().clone()
    }

    /// A `rebind` that may have run leaves a `cleanup`, whichever way it ends. That is work
    /// of the extension: without the echo no answer, number or event tells of it, and its ID
    /// is an unknown one. The same end of a core `reset` stays visible.
    fn cleanup_of_the_hidden<S: FixtureStore>() {
        for (kind, way) in ["rebind", "reset"]
            .iter()
            .flat_map(|k| ["ended", "bound", "expired", "resolved"].map(|w| (*k, w)))
        {
            let hidden = kind == "rebind";
            let state = if way == "expired" {
                json!({"state": "pending", "outcome_unknown": true, "lease_epoch": 1,
                    "driver_id": DRV})
            } else {
                json!({"state": "uncertain", "lease_epoch": 1, "driver_id": DRV})
            };
            let mut w = World::<S>::seeded(&[invisible("move", kind, state)]);
            w.echo = true;
            w.attach(1);
            w.echo = !hidden;
            w.log.clear();
            match way {
                "ended" => {
                    let p = json!({"swarm_id": ON, "session": w.session("rob"),
                        "reason": "exited", "operation_id": "op-end"});
                    w.done("driver", "session.end", &p);
                }
                "bound" if hidden => {
                    let p = w.reset("rob", "rk-new");
                    w.done("operator", "member.reset", &p);
                    let all = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
                    let p = json!({"swarm_id": ON, "member_id": "rob", "operation_id": "op-bind",
                        "intent_id": all["intents"][0]["intent_id"],
                        "binding": {"kind": "paseo", "handle": "new"}});
                    w.done("driver", "session.bind", &p);
                }
                "expired" => w.h.clock.advance(86_400_000),
                // A core `reset` cannot be asked for while another one is open.
                _ => {
                    let p = json!({"intent_id": intent_id("move"), "action": "abandon",
                        "operation_id": "op-abandon"});
                    w.ext("intent.resolve", &p);
                }
            }
            w.h.tick().unwrap();
            let left = |i: &&Value| i["kind"] == "cleanup";
            let name = format!("{kind} {way}");
            let whole = listed(&mut w, true);
            let Some(cleanup) = whole.iter().find(left).cloned() else {
                assert!(
                    way == "resolved" || way == "bound" && !hidden,
                    "{name}: {whole:?}"
                );
                continue;
            };
            assert_eq!(cleanup["replay_key"], "rk-hidden-move", "{name}");
            let origin = if hidden { "placement" } else { "superseded" };
            assert_eq!(cleanup["origin"], origin, "{name}");
            let seen = listed(&mut w, false);
            assert_eq!(seen.iter().any(|i| left(&i)), !hidden, "{name}: {seen:?}");
            if !hidden {
                continue;
            }

            // Its ID is that of an unknown intent, and every number leaves it out.
            w.echo = false;
            let status = w.done("operator", "swarm.status", &json!({"swarm_id": ON}));
            assert_eq!(status["intents"]["pending"], 0, "{name}");
            let id = cleanup["intent_id"].as_str().unwrap().to_owned();
            let answers = [id.clone(), intent_id("never")].map(|id| {
                let binding = json!({"kind": "paseo", "handle": "rob"});
                [
                    (
                        "operator",
                        "intent.resolve",
                        json!({"intent_id": id, "action": "abandon",
                        "operation_id": "op-a"}),
                    ),
                    (
                        "driver",
                        "driver.intent_report",
                        json!({"intent_id": id,
                        "lease_epoch": 1, "outcome": {"kind": "done"}}),
                    ),
                    (
                        "driver",
                        "session.bind",
                        json!({"swarm_id": ON, "member_id": "rob",
                        "operation_id": "op-b", "intent_id": id, "binding": binding}),
                    ),
                    (
                        "driver",
                        "driver.reconcile",
                        json!({"sessions": [], "deliveries": [],
                        "intents": [{"intent_id": id, "lease_epoch": 1, "evidence": "done"}]}),
                    ),
                ]
                .map(|(who, method, p)| w.call(who, method, &p).to_string().replace(&id, "ID"))
            });
            assert_eq!(answers[0], answers[1], "{name}");

            // It goes to the driver with the echo, and to no other attachment.
            for (generation, echo) in [(2, false), (3, true)] {
                w.echo = echo;
                w.attach(generation);
                let got = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
                let got = got["intents"].as_array().unwrap().clone();
                assert_eq!(
                    got.iter().any(|i| i["intent_id"] == json!(id)),
                    echo,
                    "{name}"
                );
            }
        }
    }

    /// In a drain a bind that names a hidden intent is refused as one that names no intent.
    fn hidden_bind_in_a_drain<S: FixtureStore>() {
        let leased = json!({"state": "dispatching", "lease_epoch": 1, "driver_id": DRV});
        for state in [
            json!({}),
            leased,
            json!({"state": "failed", "lease_epoch": 1}),
        ] {
            let mut w = World::<S>::seeded(&[invisible("move", "rebind", state)]);
            w.attach(1);
            w.begin(json!({"to": "native", "native_mode": "off"}));
            let answers = ["move", "never"].map(|id| {
                let p = json!({"swarm_id": ON, "member_id": "rob", "operation_id": "op-bind",
                    "intent_id": intent_id(id), "binding": {"kind": "paseo", "handle": "rob"}});
                w.call("driver", "session.bind", &p)
            });
            assert_eq!(reason(&answers[1]), "intent_stale");
            assert_eq!(answers[0], answers[1]);
        }
    }

    /// A Swarm that the kernel made, with one intent: its ID, and the intent.
    fn created<S: FixtureStore>(w: &mut World<S>) -> (Value, Value) {
        let p = json!({"operation_id": w.op_id(), "policy": policy(&["lead"]),
            "registration": {"locator": "loc", "team_id": "team"},
            "plan": [{"action": "create", "member_id": "lead", "binding_kind": "paseo",
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rk-c"}]});
        let swarm = w.done("operator", "swarm.create", &p)["swarm_id"].clone();
        let all = w.done("operator", "intent.list", &json!({"swarm_id": swarm}));
        (swarm, all["intents"][0].clone())
    }

    /// The position of a page is an intent of the Swarm that is asked for: a visible intent
    /// of another Swarm of the same operator is no better than an unknown one.
    fn cursor_of_another_swarm<S: FixtureStore>() {
        let mut w = World::<S>::seeded(&[
            intent("one", "reset", "bob", json!({})),
            intent("two", "reset", "bob", json!({})),
        ]);
        let (_, other) = created(&mut w);
        let ask = json!({"swarm_id": ON, "limit": 1});
        for echo in [false, true] {
            let (_, own) = page(&mut w, echo, &ask);
            let tag = unbase64(own.as_str().unwrap())[..8].to_vec();
            let c = w.who("operator", echo);
            let answers = [other["intent_id"].as_str().unwrap(), &intent_id("never")].map(|id| {
                let id: IntentId = id.parse().unwrap();
                let mut bytes = tag.clone();
                bytes.extend(id.as_u128().to_be_bytes());
                let p = json!({"swarm_id": ON, "limit": 1, "cursor": base64(&bytes)});
                let r = w.ask(&c, "intent.list", &p);
                let raw: Value = serde_json::from_slice(&r.raw).unwrap();
                raw["error"].clone()
            });
            assert_eq!(answers[0], answers[1], "echo {echo}");
            assert_eq!(answers[0]["code"], "invalid_params");
        }
    }

    /// A report with a `placement` for an intent of a Swarm that the kernel made is
    /// `invalid_params` with the echo too, whatever the lease and the attachment are.
    fn placement_on_a_created_swarm<S: FixtureStore>() {
        let mut w = World::<S>::new(false);
        let (swarm, i) = created(&mut w);
        let c = w.who("driver", true);
        let done = json!({"kind": "done", "placement": {"project_ref": "p", "workspace_ref": "w"}});
        let steps = [
            ("not attached", None),
            (
                "attached",
                Some((
                    "driver.attach",
                    json!({"swarm_id": swarm, "worker_generation": 1,
                        "binding_kinds": ["paseo"], "operation_id": "op-att"}),
                )),
            ),
            (
                "leased",
                Some(("driver.intents", json!({"swarm_id": swarm}))),
            ),
        ];
        for (state, step) in steps {
            if let Some((method, p)) = step {
                w.ask(&c, method, &p).result.unwrap();
            }
            for epoch in [1, 7] {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": epoch, "outcome": done});
                let r = w.ask(&c, "driver.intent_report", &p);
                let raw = String::from_utf8_lossy(&r.raw).into_owned();
                assert!(
                    raw.contains("invalid_params"),
                    "{state}, epoch {epoch}: {raw}"
                );
            }
        }
    }

    /// The stored answer of an operation on a hidden intent is nobody's without the echo.
    fn lookup_of_a_hidden_resolve<S: FixtureStore>() {
        let mut w = World::<S>::seeded(&[invisible("move", "rebind", json!({}))]);
        let p = json!({"intent_id": intent_id("move"), "action": "abandon",
            "operation_id": "op-end"});
        w.ext("intent.resolve", &p);
        let [made, never] = ["op-end", "op-never"].map(|id| {
            let ask = json!({"method": "intent.resolve", "operation_id": id});
            w.call("operator", "operation.lookup", &ask)
        });
        assert_eq!(made, never);
        let ask = json!({"method": "intent.resolve", "operation_id": "op-end"});
        assert_eq!(w.ext("operation.lookup", &ask)["status"], "committed");
    }

    /// An intent that others waited for can be gone by retention. Nobody can tell any more
    /// whether it was the extension's, so only a caller with the echo gets its ID.
    fn dependency_that_is_gone<S: FixtureStore>() {
        let waits = json!({"depends_on": [intent_id("gone")]});
        let mut w = World::<S>::seeded(&[intent("late", "reset", "bob", waits)]);
        assert_eq!(
            listed(&mut w, true)[0]["depends_on"],
            json!([intent_id("gone")])
        );
        let seen = listed(&mut w, false);
        let named = seen[0].get("depends_on");
        assert!(named.is_none_or(|d| *d == json!([])), "{seen:?}");
    }

    /// The kernel tells an attachment without the echo of new work once. While that work
    /// waits, the extension's own work gives no second hint: it would tell when it happens.
    fn no_hint_for_the_hidden<S: FixtureStore>() {
        let hints = |events: &[Event]| {
            let hint = |e: &&Event| matches!(e, Event::LifecycleAvailable { .. });
            events.iter().filter(hint).count()
        };
        for hidden in [true, false] {
            let kind = if hidden { "rebind" } else { "reset" };
            let mut w = World::<S>::seeded(&[
                intent("core", "reset", "bob", json!({})),
                invisible(
                    "move",
                    kind,
                    json!({"state": "uncertain", "lease_epoch": 1}),
                ),
            ]);
            w.attach(1);
            for _ in 0..3 {
                w.h.clock.advance(60_000);
                w.h.tick().unwrap();
            }
            // Pending again: work for whoever sees it.
            let p = json!({"intent_id": intent_id("move"), "action": "retry",
                "accept_duplicate": true, "operation_id": "op-again"});
            let c = w.who("operator", true);
            w.h.approve("operator", "intent.resolve", &p).unwrap();
            let r = w.ask(&c, "intent.resolve", &p);
            assert!(r.result.is_ok(), "{:?}", r.result);
            let mut heard = hints(&r.events);
            w.h.clock.advance(60_000);
            heard = heard.saturating_add(hints(&w.h.tick().unwrap()));
            assert_eq!(heard, usize::from(!hidden), "{kind}");
        }
    }

    /// The other ways to a `cleanup` of a hidden `rebind`: a refusal after an earlier lease,
    /// and the end of a generated member, whose answer lists the intents that it issued.
    fn cleanup_in_other_ways<S: FixtureStore>() {
        let leased = json!({"state": "pending", "outcome_unknown": true, "lease_epoch": 1,
            "driver_id": DRV});
        let mut w = World::<S>::seeded(&[invisible("move", "rebind", leased)]);
        w.echo = true;
        w.attach(1);
        w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
        w.echo = false;
        let p = json!({"intent_id": intent_id("move"), "lease_epoch": 2,
            "outcome": {"kind": "refused", "retryable": false, "reason": "x"}});
        w.ext("driver.intent_report", &p);
        only_with_the_echo(&mut w, "refused", "rk-hidden-move");

        for scope in ["remove", "stop_all"] {
            let mut answers = Vec::new();
            for hidden in [false, true] {
                let mut w = World::<S>::new(false);
                w.echo = true;
                w.attach(1);
                let p = w.kid("kid", "p2", "rk-kid");
                w.done("driver", "member.spawn", &p);
                let all = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
                let p = json!({"swarm_id": ON, "member_id": "kid", "operation_id": "op-bind",
                    "intent_id": all["intents"][0]["intent_id"],
                    "binding": {"kind": "paseo", "handle": "kid"}});
                w.done("driver", "session.bind", &p);
                if hidden {
                    let p = w.moved("proj-kid", &["kid"]);
                    w.ext("paseo.placement.change", &p);
                    let all = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
                    let i = &all["intents"][0];
                    assert_eq!(i["kind"], "rebind");
                    let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                        "outcome": {"kind": "uncertain"}});
                    w.done("driver", "driver.intent_report", &p);
                }
                w.echo = false;
                let mut p = json!({"swarm_id": ON, "scope": scope, "operation_id": "op-stop"});
                if scope == "remove" {
                    p["target_member_id"] = json!("kid");
                }
                let first = w.done("operator", "member.terminate", &p);
                let again = w.done("operator", "member.terminate", &p);
                let ask = json!({"method": "member.terminate", "operation_id": "op-stop"});
                let stored = w.done("operator", "operation.lookup", &ask);
                let count = |v: &Value| v["intents"].as_array().unwrap().len();
                answers.push([count(&first), count(&again), count(&stored["result"])]);
                if hidden {
                    only_with_the_echo(&mut w, scope, "rk-hidden-kid");
                    let whole = w.ext("operation.lookup", &ask);
                    let one_more = count(&first).saturating_add(1);
                    assert_eq!(count(&whole["result"]), one_more, "{scope}");
                }
            }
            assert_eq!(answers[0], answers[1], "{scope}: the ID of a hidden intent");
        }
    }

    /// The `cleanup` of the only hidden intent is there with the echo, and only then.
    fn only_with_the_echo<S: FixtureStore>(w: &mut World<S>, name: &str, key: &str) {
        let left = |i: &Value| i["kind"] == "cleanup";
        let whole = listed(w, true);
        let cleanup = whole.iter().find(|i| left(i));
        assert!(cleanup.is_some(), "{name}: {whole:?}");
        assert!(!listed(w, false).iter().any(left), "{name}: {whole:?}");
        assert_eq!(cleanup.unwrap()["origin"], "placement", "{name}");
        assert_eq!(cleanup.unwrap()["replay_key"], key, "{name}");
    }

    /// A hidden move that is done gives its member another session. Core work that waited
    /// for the old one ends as after every other replacement, without a word of the move,
    /// and the same request with the session of now is accepted.
    fn finished_move<S: FixtureStore>() {
        let mut w = World::<S>::seeded(&[invisible("move", "rebind", json!({}))]);
        w.echo = true;
        w.attach(1);
        w.echo = false;
        let p = w.reset("rob", "rk-core");
        w.done("operator", "member.reset", &p);
        let state = |w: &mut World<S>| {
            let all = listed(w, false);
            assert_eq!(all[0]["replay_key"], "rk-core");
            (all[0]["state"].clone(), all[0].get("reason").cloned())
        };
        assert_eq!(state(&mut w), (json!("pending"), None));
        w.echo = true;
        let all = w.done("driver", "driver.intents", &json!({"swarm_id": ON}));
        let all = all["intents"].as_array().unwrap();
        assert_eq!((all.len(), &all[0]["kind"]), (1, &json!("rebind")));
        let p = json!({"swarm_id": ON, "member_id": "rob", "operation_id": "op-bind",
            "intent_id": all[0]["intent_id"], "binding": {"kind": "paseo", "handle": "new"}});
        w.done("driver", "session.bind", &p);
        w.echo = false;
        assert_eq!(
            state(&mut w),
            (json!("cancelled"), Some(json!("superseded")))
        );
        assert_eq!(listed(&mut w, false).len(), 1);
        let p = w.reset("rob", "rk-next");
        w.done("operator", "member.reset", &p);
    }

    /// Every core method whose result can hold an intent ID, while a hidden `rebind` that may
    /// have run is open: the call, its repeat and its lookup. [`World::ask`] looks at the IDs.
    /// The list comes from the schemas, so a method that is new there fails until it is here.
    fn no_answer_names_the_hidden<S: FixtureStore>() {
        let mut met: BTreeMap<String, [usize; 3]> = BTreeMap::new();
        for end in ["terminate", "remove the parent", "remove the member"] {
            let mut ran = json!({"state": "uncertain", "lease_epoch": 2, "driver_id": DRV});
            if end == "remove the member" {
                ran["member_id"] = json!("rob");
            } else {
                ran["member_id"] = json!("kid");
                ran["generation"] = json!(1);
            }
            let sessions = ["lead", "bob"].map(|m| {
                json!({"session_id": session_id(m), "member_id": m, "driver_id": DRV, "epoch": 1})
            });
            let mut w = World::<S>::seeded_with(
                &[invisible("move", "rebind", ran)],
                &json!({"sessions": sessions, "lineage": [{"member_id": "kid",
                    "parent_member_id": "rob", "pool": "p2", "state": "admitted"}]}),
            );
            w.attach(1);
            let on = json!({"swarm_id": ON});
            w.done("operator", "intent.list", &on);
            w.done("driver", "driver.intents", &on);
            let mut calls = vec![("operator", "member.reset", w.reset("bob", "rk-bob"))];
            calls.push(("driver", "member.spawn", w.kid("new", "p2", "rk-new")));
            calls.push(("operator", "member.approve", w.proposed("rk-late")));
            if end == "terminate" {
                let p = json!({"swarm_id": ON, "scope": "remove", "target_member_id": "kid",
                    "operation_id": "op-end"});
                calls.push(("operator", "member.terminate", p));
            } else {
                calls.push(("operator", "policy.commit", Value::Null));
            }
            let made = json!({"operation_id": "op-made", "policy": policy(&["lead"]),
                "registration": {"locator": end, "team_id": "team"}, "plan": []});
            calls.push(("operator", "swarm.create", made));
            for (who, method, mut p) in calls {
                if p.is_null() {
                    p = w.commit(&["lead", "alice", "bob"]);
                }
                let first = w.done(who, method, &p);
                assert_eq!(w.done(who, method, &p), first, "{method}");
                let ask = json!({"method": method, "operation_id": p["operation_id"]});
                let stored = w.done(who, "operation.lookup", &ask);
                assert_eq!(stored["result"], first, "{method}");
            }
            let left = w.ext("intent.list", &on);
            let left = left["intents"].as_array().unwrap();
            let cleanup = left.iter().find(|i| i["kind"] == "cleanup");
            assert_eq!(cleanup.unwrap()["origin"], "placement", "{end}");
            for (method, n) in &w.met {
                let all = met.entry(method.clone()).or_default();
                for (all, n) in all.iter_mut().zip(n) {
                    *all = all.saturating_add(*n);
                }
            }
        }
        // None of them only passed because there was nothing to hide.
        for method in results_with_intents() {
            let [calls, issued, open] = met.get(&method).copied().unwrap_or_default();
            assert!(
                calls > 0 && open > 0,
                "{method} never met hidden work: {met:?}"
            );
            let ends = ["member.terminate", "policy.commit"].contains(&method.as_str());
            assert_eq!(issued > 0, ends, "{method}: {met:?}");
        }
    }

    on_both_stores!(twins leases cleanups lookups hidden_ids origins cursors stored_results extension_data
        generated_in_format_2 after_an_abort hints_of_a_cleanup terminated
        cleanup_of_the_hidden hidden_bind_in_a_drain cursor_of_another_swarm
        placement_on_a_created_swarm lookup_of_a_hidden_resolve dependency_that_is_gone
        no_hint_for_the_hidden cleanup_in_other_ways finished_move handed_back committed
        no_answer_names_the_hidden
        placement_of_the_spawned opened_before_a_downgrade opened_during_a_switch
        no_move_of_a_pull_only_session);
}
