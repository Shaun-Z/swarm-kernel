//! LEAKED-TOKEN-2, VTEST: random histories of a Swarm with an honest driver B and a driver A
//! whose token leaks (SPEC §12.2 "A leaked token"). Nothing here reads what the ledger
//! stores about the origin of a member. The test only remembers the history: who really
//! asked, and when an operator really started a new agent. At each rotation everything of A
//! and below its members ends or waits for a human, and nothing else changes.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Map, Value, json};
    use swarm_kernel_core::credential::{CredentialState, Leaked};
    use swarm_kernel_core::ids::{MemberId, SwarmId};
    use swarm_kernel_core::operator::{Acceptance, SeenSession};
    use swarm_kernel_core::traits::Clock;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::session_rows::EVERY_SESSION;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DAY: u64 = 86_400_000;
    const DRAIN: u64 = 60_000;

    fn digest(b: &str) -> String {
        format!("sha256:{}", b.repeat(32))
    }

    fn text(v: &Value) -> String {
        v.as_str().expect("text").to_owned()
    }

    fn swarm() -> SwarmId {
        SWARM.parse().expect("swarm")
    }

    fn member(name: &str) -> MemberId {
        name.parse().expect("member")
    }

    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let n = u64::try_from(n.max(1)).expect("small");
            usize::try_from(z.checked_rem(n).expect("not 0")).expect("small")
        }

        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }

        fn of<T: Clone>(&mut self, all: &[T]) -> Option<T> {
            let at = self.below(all.len());
            all.get(at).cloned()
        }
    }

    /// What really happened to a member ID.
    #[derive(Clone, Copy, Debug, Default)]
    struct Past {
        /// A, or an agent that was there because of A, asked for the member.
        of_a: bool,
        /// Some driver asked for the member. Otherwise the ledger does not note a new agent.
        asked: bool,
        /// How much mail there was when an operator started a new agent for it.
        new_agent: Option<usize>,
    }

    impl Past {
        /// Whether the agent that has the ID now is there because of A.
        fn guilty(self) -> bool {
            self.of_a && self.new_agent.is_none()
        }
    }

    #[derive(Clone, Debug)]
    struct Mail {
        id: String,
        from: String,
        /// A vouched for the sender.
        by_a: bool,
        /// A had it, so what became of it is A's word.
        touched: bool,
    }

    /// A session credential, and who issued it.
    #[derive(Clone, Debug)]
    struct Issued {
        id: String,
        of: String,
        by: &'static str,
    }

    #[derive(Clone, Debug)]
    struct Asked {
        id: String,
        digest: Value,
        name: String,
        of_a: bool,
    }

    #[derive(Clone, Debug)]
    struct Session {
        id: String,
        epoch: u64,
        of_a: bool,
        /// It is an operator's, without a driver.
        pulls: bool,
        suspended: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Seen {
        sessions: BTreeMap<String, (String, u64, bool)>,
        mail: BTreeMap<String, (String, bool)>,
        lineage: BTreeMap<String, String>,
        proposals: BTreeMap<String, String>,
        intents: BTreeMap<String, (String, String, String)>,
        /// Whether each credential is live, and whether it works.
        credentials: BTreeMap<String, (bool, bool)>,
    }

    struct World<S: FixtureStore> {
        h: Option<Harness<S>>,
        dice: Dice,
        ops: u64,
        names: u64,
        connections: u64,
        /// Whether A asks for members at all.
        asks: bool,
        kernel: bool,
        configured: BTreeSet<String>,
        /// The generated members of the policy of a `native` time, with their parents.
        host: BTreeMap<String, String>,
        past: BTreeMap<String, Past>,
        parents: BTreeMap<String, String>,
        mail: Vec<Mail>,
        proposals: Vec<Asked>,
        issued: Vec<Issued>,
        /// Work that A ever leased.
        touched: BTreeSet<String>,
        /// Work that a driver has and did not finish.
        held: Vec<(&'static str, Value)>,
        did: BTreeMap<&'static str, u64>,
        trace: Vec<String>,
        /// Whether more than the test says can happen: only in a random history.
        random: bool,
        /// A is revoked. A leak of its token then only ends what is left.
        gone: bool,
        /// The highest number that an attachment ever got.
        attached: u64,
    }

    impl<S: FixtureStore + 'static> World<S> {
        fn new(seed: u64, asks: bool) -> Self {
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "ext.paseo"]})
            };
            let session = |n: u8, member: &str, driver: &str| {
                json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                    "member_id": member, "driver_id": driver, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("first-{member}")}})
            };
            let base = ["lead", "bob", "carol"];
            let configured: BTreeSet<String> = base.map(str::to_owned).into();
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(&configured, &BTreeMap::new()),
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo"]},
                    "a": driver(DRV_A), "b": driver(DRV_B)},
                "sessions": [session(0, "lead", DRV_A), session(2, "bob", DRV_B),
                    session(3, "carol", DRV_B)],
                "grants": []
            }))
            .expect("harness");
            let mut w = Self {
                h: Some(h),
                dice: Dice(seed),
                ops: 0,
                names: 0,
                connections: 0,
                asks,
                kernel: true,
                past: base.map(|m| (m.to_owned(), Past::default())).into(),
                configured,
                host: BTreeMap::new(),
                parents: BTreeMap::new(),
                mail: Vec::new(),
                proposals: Vec::new(),
                issued: Vec::new(),
                touched: BTreeSet::new(),
                held: Vec::new(),
                did: BTreeMap::new(),
                trace: Vec::new(),
                random: false,
                gone: false,
                attached: 0,
            };
            w.attach();
            w
        }

        fn h(&mut self) -> &mut Harness<S> {
            self.h.as_mut().expect("harness")
        }

        fn store(&self) -> &S {
            self.h.as_ref().expect("harness").service.store()
        }

        fn note(&mut self, what: &'static str, how: &str) {
            let n = self.did.entry(what).or_default();
            *n = n.saturating_add(1);
            self.trace.push(format!("{what} {how}"));
        }

        fn op(&mut self) -> String {
            self.ops = self.ops.saturating_add(1);
            format!("op-{}", self.ops)
        }

        fn ask(&mut self, who: &str, m: &str, p: &Value) -> Result<Map<String, Value>, String> {
            let n = self.connections.saturating_mul(2);
            let n = if who == "a" { n } else { n.saturating_add(1) };
            let c = self.h().caller(who).expect("caller");
            let c = c.on(ConnectionId(n.saturating_add(1)));
            let r = self.h().call(&c, m, p);
            r.ok()
                .cloned()
                .ok_or_else(|| String::from_utf8_lossy(&r.raw).into_owned())
        }

        #[track_caller]
        fn done(&mut self, who: &str, m: &str, p: &Value) -> Map<String, Value> {
            match self.ask(who, m, p) {
                Ok(r) => r,
                Err(e) => panic!("{who} {m} {p}: {e}\n{:#?}", self.trace),
            }
        }

        fn gated(&mut self, m: &str, p: &Value) -> Result<Map<String, Value>, String> {
            self.h().approve("operator", m, p).expect("grant");
            self.ask("operator", m, p)
        }

        /// Those that have a token.
        fn drivers(&self) -> &'static [&'static str] {
            if self.gone { &["b"] } else { &["a", "b"] }
        }

        /// A plain revocation of A. All that it set in motion goes on.
        fn revoke(&mut self) {
            let who = self.h().principal_ref("a").expect("principal");
            let before = self.seen();
            let mine: BTreeSet<String> = before
                .sessions
                .keys()
                .filter(|m| self.session(m).is_some_and(|s| s.of_a))
                .cloned()
                .collect();
            let done = self.h().service.revoke_principal(&who);
            done.expect("revoke");
            self.gone = true;
            self.held.retain(|(who, _)| *who == "b");
            self.note("revoke", "");
            let after = self.seen();
            for (m, s) in &before.sessions {
                let want = (!mine.contains(m)).then_some(s);
                assert_eq!(after.sessions.get(m), want, "{m}\n{:#?}", self.trace);
            }
            assert_eq!(before.lineage, after.lineage, "{:#?}", self.trace);
            assert_eq!(before.proposals, after.proposals, "{:#?}", self.trace);
        }

        /// The rotation of the leaked token or, once A is revoked, the rest of it.
        fn end_what_a_left(&mut self, token: [u8; 32]) -> Leaked {
            let who = self.h().principal_ref("a").expect("principal");
            let forms = swarm_kernel_testkit::fakes::forms();
            let now = self.h().clock.wall();
            let gone = self.gone;
            let store = self.h().service.store_mut();
            let done = if gone {
                store.end_leaked(&who, now, &forms)
            } else {
                store.rotate_leaked(&who, token, now, &forms)
            };
            if gone {
                self.note("leak after the revocation", "");
            }
            done.expect("end").expect("stored")
        }

        fn attach(&mut self) {
            self.connections = self.connections.saturating_add(1);
            self.held.clear();
            for who in self.drivers() {
                let p = json!({"swarm_id": SWARM, "worker_generation": self.connections,
                    "binding_kinds": ["paseo"], "operation_id": self.op()});
                let got = self.done(who, "driver.attach", &p);
                let epoch = got["driver_epoch"].as_u64().expect("a number");
                assert!(epoch > self.attached, "{epoch}\n{:#?}", self.trace);
                self.attached = epoch;
            }
            self.nobody_is_above_the_swarm();
        }

        // -------------------------------------------------------- what is there

        fn session(&self, name: &str) -> Option<Session> {
            let s = self.store().current_session(&swarm(), &member(name));
            let s = s.expect("read")?;
            Some(Session {
                id: s.session_id.to_string(),
                epoch: s.epoch.get(),
                of_a: s.owner.driver().is_some_and(|d| d.to_string() == DRV_A),
                pulls: s.owner.driver().is_none(),
                suspended: s.suspended.is_some(),
            })
        }

        fn lineage(&self, name: &str) -> Option<String> {
            let m = self.store().latest_lineage(&swarm(), &member(name));
            Some(m.expect("read")?.state.as_str().to_owned())
        }

        /// The names whose generation has not ended.
        fn generated(&self) -> Vec<String> {
            let live = |n: &&String| self.lineage(n).is_some_and(|s| s != "terminated");
            self.past.keys().filter(live).cloned().collect()
        }

        /// The members that are there now, configured or generated.
        fn all(&self) -> Vec<String> {
            let mut all: BTreeSet<String> = self.configured.clone();
            all.extend(self.generated());
            all.into_iter().collect()
        }

        fn running(&self) -> Vec<(String, Session)> {
            let all = self.all().into_iter();
            all.filter_map(|n| self.session(&n).map(|s| (n, s)))
                .collect()
        }

        /// The live generated members that have to end, because one above them has ended and
        /// the policy does not name it, nor them.
        fn left_behind(&self) -> BTreeSet<String> {
            let mut live: BTreeSet<String> = self.generated().into_iter().collect();
            live.retain(|m| !self.configured.contains(m));
            let mut there = &live | &self.configured;
            loop {
                let gone = |m: &&String| !there.contains(&self.parents[*m]);
                let more: Vec<String> = live
                    .iter()
                    .filter(|m| there.contains(*m))
                    .filter(gone)
                    .cloned()
                    .collect();
                if more.is_empty() {
                    return live.into_iter().filter(|m| !there.contains(m)).collect();
                }
                for m in more {
                    there.remove(&m);
                }
            }
        }

        /// After a tick, a start and every request nobody lives below one that has ended.
        #[track_caller]
        fn nobody_left_behind(&self) {
            let left = self.left_behind();
            assert!(
                !self.kernel || left.is_empty(),
                "{left:?} left behind\n{:#?}",
                self.trace
            );
        }

        fn past(&self, name: &str) -> Past {
            self.past.get(name).copied().expect("known")
        }

        fn seen(&mut self) -> Seen {
            let names: Vec<String> = self.past.keys().cloned().collect();
            let mut sessions = BTreeMap::new();
            let mut lineage = BTreeMap::new();
            for n in &names {
                if let Some(s) = self.session(n) {
                    sessions.insert(n.clone(), (s.id, s.epoch, s.suspended));
                }
                if let Some(s) = self.lineage(n) {
                    lineage.insert(n.clone(), s);
                }
            }
            let mut mail = BTreeMap::new();
            for m in &self.mail {
                let d = self.store().delivery(&m.id.parse().expect("id"));
                if let Some(d) = d.expect("read") {
                    let state = d.status.state.as_str().to_owned();
                    mail.insert(m.id.clone(), (state, d.withdrawn));
                }
            }
            let mut proposals = BTreeMap::new();
            for p in &self.proposals {
                let r = self.store().proposal(&p.id.parse().expect("id"));
                if let Some(r) = r.expect("read") {
                    proposals.insert(p.id.clone(), r.state.as_str().to_owned());
                }
            }
            let mut credentials = BTreeMap::new();
            for c in self.issued.clone() {
                let id = c.id.parse().expect("id");
                if let Some(is) = self.store().credential(&id).expect("read") {
                    let works = self.h().service.credential_usable(&swarm(), &id);
                    credentials.insert(c.id, (is.state == CredentialState::Live, works));
                }
            }
            let mut intents = BTreeMap::new();
            if self.kernel {
                let mut cursor = Value::Null;
                loop {
                    let mut p = json!({"swarm_id": SWARM, "limit": 100});
                    if !cursor.is_null() {
                        p["cursor"] = cursor;
                    }
                    let r = self.done("operator", "intent.list", &p);
                    for i in r["intents"].as_array().expect("list") {
                        let name = i["member_id"].as_str().unwrap_or_default().to_owned();
                        let kind = text(&i["kind"]);
                        intents.insert(text(&i["intent_id"]), (kind, name, text(&i["state"])));
                    }
                    cursor = r.get("next_cursor").cloned().unwrap_or_default();
                    if cursor.is_null() {
                        break;
                    }
                }
            }
            Seen {
                sessions,
                mail,
                lineage,
                proposals,
                intents,
                credentials,
            }
        }

        // -------------------------------------------------------- what they do

        fn spawn(&mut self) {
            let asks = self.asks;
            let mut from = self.running();
            from.retain(|(_, s)| !s.suspended && (asks || !s.of_a));
            let Some((parent, _)) = self.dice.of(&from) else {
                return;
            };
            self.names = self.names.saturating_add(1);
            let name = format!("m{}", self.names);
            let provider = if self.dice.one_in(3) {
                "other"
            } else {
                "codex"
            };
            self.spawn_below(&parent, &name, provider);
        }

        /// The agent of `parent` asks its driver for `name`. A pool that the policy does not
        /// allow makes a proposal.
        fn spawn_below(&mut self, parent: &str, name: &str, provider: &str) {
            let s = self.session(parent).expect("a session");
            let who = if s.of_a { "a" } else { "b" };
            let p = json!({"swarm_id": SWARM,
                "parent": {"session_id": s.id, "epoch": s.epoch}, "member_id": name,
                "binding_kind": "paseo", "pool": provider, "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{name}"),
                "operation_id": self.op()});
            let Ok(r) = self.ask(who, "member.spawn", &p) else {
                return;
            };
            // Who really asked: the driver, or whoever started the agent that asked it.
            let of_a = s.of_a || self.past(parent).guilty();
            self.parents.insert(name.to_owned(), parent.to_owned());
            if r["outcome"] == "admitted" {
                let past = Past {
                    of_a,
                    asked: true,
                    new_agent: None,
                };
                self.past.insert(name.to_owned(), past);
                self.note("spawn", &format!("{name} below {parent} at {who}"));
                return;
            }
            let id = text(&r["proposal"]["proposal_id"]);
            if let Some(known) = self.proposals.iter_mut().find(|p| p.id == id) {
                // Another one asked for the same before.
                known.of_a |= of_a;
            } else {
                self.proposals.push(Asked {
                    id,
                    digest: r["proposal"]["proposal_digest"].clone(),
                    name: name.to_owned(),
                    of_a,
                });
            }
            self.note("propose", &format!("{name} below {parent} at {who}"));
        }

        fn decide(&mut self, approve: bool) {
            let open: Vec<Asked> = self
                .proposals
                .iter()
                .filter(|p| {
                    let r = self.store().proposal(&p.id.parse().expect("id"));
                    r.expect("read")
                        .is_some_and(|r| r.state.as_str() == "pending")
                })
                .cloned()
                .collect();
            if let Some(asked) = self.dice.of(&open) {
                self.decide_on(&asked, approve);
            }
        }

        fn decide_on(&mut self, asked: &Asked, approve: bool) {
            let mut p = json!({"swarm_id": SWARM, "proposal_id": asked.id,
                "operation_id": self.op()});
            if !approve {
                if self.ask("operator", "member.reject", &p).is_ok() {
                    self.note("reject", &asked.name);
                }
                return;
            }
            p["proposal_digest"] = asked.digest.clone();
            if self.gated("member.approve", &p).is_ok() {
                let past = Past {
                    of_a: asked.of_a,
                    asked: true,
                    new_agent: None,
                };
                self.past.insert(asked.name.clone(), past);
                self.note("approve", &asked.name);
            }
        }

        /// Commits the configured members `next`, with a `create` for each of `creates`.
        fn commit(&mut self, next: &BTreeSet<String>, creates: &[String]) -> bool {
            let mut plan = Vec::new();
            for m in self.configured.difference(next) {
                if let Some(s) = self.session(m) {
                    plan.push(json!({"action": "archive", "member_id": m,
                        "replay_key": format!("end-{m}-{}", self.ops),
                        "expected_session": {"session_id": s.id, "epoch": s.epoch}}));
                }
            }
            for m in creates {
                plan.push(
                    json!({"action": "create", "binding_kind": "paseo", "member_id": m,
                    "replay_key": format!("new-{m}-{}", self.ops),
                    "launch_digest": digest("ee"), "prompt_digest": digest("ee")}),
                );
            }
            let mut p = json!({"swarm_id": SWARM, "digest": digest("dd"),
                "policy": policy(next, &self.host), "operation_id": self.op()});
            if self.kernel {
                p["plan"] = json!(plan);
            }
            let now = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            p["expected_revision"] = now["revision"].clone();
            if let Err(e) = self.gated("policy.commit", &p) {
                self.trace.push(format!("refused commit {next:?} {e}"));
                return false;
            }
            for m in next {
                self.past.entry(m.clone()).or_default();
            }
            let mail = self.mail.len();
            for m in creates {
                let p = self.past.get_mut(m).expect("known");
                if p.asked {
                    p.new_agent.get_or_insert(mail);
                }
            }
            self.configured.clone_from(next);
            true
        }

        fn adopt(&mut self) {
            let mut live = self.generated();
            live.retain(|m| !self.configured.contains(m));
            if let Some(m) = self.dice.of(&live) {
                let mut next = self.configured.clone();
                next.insert(m.clone());
                if self.commit(&next, &[]) {
                    self.note("adopt", &m);
                }
            }
        }

        /// The operator adds somebody new.
        fn configure(&mut self) {
            self.names = self.names.saturating_add(1);
            let m = format!("c{}", self.names);
            let mut next = self.configured.clone();
            next.insert(m.clone());
            if self.commit(&next, std::slice::from_ref(&m)) {
                self.note("configure", &m);
            }
        }

        fn remove(&mut self) {
            let mut there: Vec<String> = self.configured.iter().cloned().collect();
            // The policy keeps its orchestrator, and carol, who gets mail.
            there.retain(|m| m != "lead" && m != "carol");
            if let Some(m) = self.dice.of(&there) {
                let mut next = self.configured.clone();
                next.remove(&m);
                if self.commit(&next, &[]) {
                    self.note("remove", &m);
                }
            }
        }

        /// The operator brings an ended member back, with its new agent or without.
        fn bring_back(&mut self) {
            let all = self.all();
            let mut over: Vec<String> = self.past.keys().cloned().collect();
            over.retain(|m| !all.contains(m));
            if let Some(m) = self.dice.of(&over) {
                let mut next = self.configured.clone();
                next.insert(m.clone());
                let creates: &[String] = if self.dice.one_in(3) {
                    &[]
                } else {
                    std::slice::from_ref(&m)
                };
                if self.commit(&next, creates) {
                    self.note("bring back", &format!("{m} creates {creates:?}"));
                }
            }
        }

        /// The operator starts an agent for a configured member that has none.
        fn create(&mut self) {
            let mut idle: Vec<String> = self.configured.iter().cloned().collect();
            idle.retain(|m| self.session(m).is_none());
            if let Some(m) = self.dice.of(&idle) {
                let next = self.configured.clone();
                if self.commit(&next, std::slice::from_ref(&m)) {
                    self.note("create", &m);
                }
            }
        }

        fn end_session(&mut self) {
            let there = self.running();
            if let Some((m, _)) = self.dice.of(&there) {
                self.end_session_of(&m);
            }
        }

        fn end_session_of(&mut self, m: &str) {
            let s = self.session(m).expect("a session");
            let who = if s.of_a { "a" } else { "b" };
            let p = json!({"swarm_id": SWARM, "session": {"session_id": s.id, "epoch": s.epoch},
                "reason": "lost", "operation_id": self.op()});
            if self.ask(who, "session.end", &p).is_ok() {
                self.note("session ends", m);
            }
        }

        /// The operator has an agent replaced, with the launch that the member had.
        fn reset(&mut self) {
            let there = self.running();
            let Some((m, s)) = self.dice.of(&there) else {
                return;
            };
            let p = json!({"swarm_id": SWARM, "member_id": m, "expected_session":
                {"session_id": s.id, "epoch": s.epoch}, "replay_key": format!("again-{}", self.ops),
                "operation_id": self.op()});
            if self.ask("operator", "member.reset", &p).is_ok() {
                self.note("reset", &m);
            }
        }

        fn terminate(&mut self) {
            let mut live = self.generated();
            live.retain(|m| !self.configured.contains(m));
            if let Some(m) = self.dice.of(&live) {
                let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": m,
                    "operation_id": self.op()});
                if self.ask("operator", "member.terminate", &p).is_ok() {
                    self.note("terminate", &m);
                }
            }
        }

        fn stop_all(&mut self) {
            let p = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": self.op()});
            if self.ask("operator", "member.terminate", &p).is_ok() {
                self.note("stop all", "");
            }
        }

        /// The drivers take work and finish some of it. A takes little that is not its own.
        fn work(&mut self) {
            for who in self.drivers().iter().copied() {
                if who == "a" && !self.dice.one_in(4) {
                    continue;
                }
                let got = self.done(who, "driver.intents", &json!({"swarm_id": SWARM}));
                for i in got["intents"].as_array().expect("intents") {
                    if who == "a" {
                        self.touched.insert(text(&i["intent_id"]));
                    }
                    self.held.push((who, i.clone()));
                }
            }
            for (who, i) in std::mem::take(&mut self.held) {
                if self.dice.one_in(6) {
                    self.held.push((who, i));
                    continue;
                }
                if matches!(i["kind"].as_str(), Some("create" | "reset")) {
                    let name = text(&i["member_id"]);
                    let p = json!({"swarm_id": SWARM, "member_id": name,
                        "intent_id": i["intent_id"],
                        "binding": {"kind": "paseo", "handle": text(&i["intent_id"])},
                        "operation_id": self.op()});
                    if self.ask(who, "session.bind", &p).is_ok() {
                        self.note("bind", &format!("{name} at {who}"));
                    }
                } else {
                    let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                        "outcome": {"kind": "done"}});
                    // It can have ended meanwhile.
                    let _ = self.ask(who, "driver.intent_report", &p);
                }
            }
        }

        fn send(&mut self) {
            let from = self.running();
            let to = self.all();
            let (Some((from, s)), Some(to)) = (self.dice.of(&from), self.dice.of(&to)) else {
                return;
            };
            let who = if s.of_a { "a" } else { "b" };
            let p = json!({"swarm_id": SWARM,
                "from": {"session_id": s.id, "epoch": s.epoch}, "to": to, "thread_id": "t",
                "summary": "s", "body": "x", "idempotency_key": self.op()});
            if let Ok(r) = self.ask(who, "message.send", &p) {
                self.mail.push(Mail {
                    id: text(&r["delivery_id"]),
                    from: from.clone(),
                    by_a: s.of_a,
                    touched: false,
                });
                self.note("send", &format!("{from} to {to}"));
            }
        }

        /// A driver issues a credential for its session, or an operator does for any.
        fn issue(&mut self) {
            let from = self.running();
            let Some((name, s)) = self.dice.of(&from) else {
                return;
            };
            let owner = if s.of_a { "a" } else { "b" };
            let by = if self.dice.one_in(3) {
                "operator"
            } else {
                owner
            };
            let ttl = if self.dice.one_in(2) { 60_000 } else { 7 * DAY };
            let mut p = json!({"swarm_id": SWARM, "ttl_ms": ttl,
                "session": {"session_id": s.id, "epoch": s.epoch}});
            let by = if s.pulls { "operator" } else { by };
            let done = if by == "operator" {
                p["operation_id"] = json!(self.op());
                self.gated("session.credential.issue", &p)
            } else {
                self.ask(by, "session.credential.issue", &p)
            };
            if let Ok(r) = done {
                let id = text(&r["credential_id"]);
                self.issued.push(Issued {
                    id,
                    of: name.clone(),
                    by,
                });
                let how = match (by, self.past(&name).of_a) {
                    ("a", _) => "a issues",
                    ("b", true) => "b issues for a member of a",
                    ("b", false) => "b issues",
                    _ => "an operator issues",
                };
                self.note(how, &name);
            }
        }

        /// An operator opens a session that no driver wakes, for whoever is there.
        fn open(&mut self) {
            let Some(name) = self.dice.of(&self.all()) else {
                return;
            };
            let now = self.session(&name);
            let at = now.map(|s| json!({"session_id": s.id, "epoch": s.epoch}));
            let p = json!({"swarm_id": SWARM, "member_id": name, "expected_session": at,
                "credential": {"ttl_ms": 7 * DAY}, "operation_id": self.op()});
            if let Ok(r) = self.gated("session.open", &p) {
                let id = text(&r["credential_id"]);
                let by = "operator";
                self.issued.push(Issued {
                    id,
                    of: name.clone(),
                    by,
                });
                self.note("an operator opens", &name);
            } else {
                self.note("open refused", &name);
            }
        }

        fn send_to(&mut self, from: &str, to: &str) {
            let s = self.session(from).expect("a session");
            let who = if s.of_a { "a" } else { "b" };
            let p = json!({"swarm_id": SWARM,
                "from": {"session_id": s.id, "epoch": s.epoch}, "to": to, "thread_id": "t",
                "summary": "s", "body": "x", "idempotency_key": self.op()});
            let r = self.done(who, "message.send", &p);
            self.mail.push(Mail {
                id: text(&r["delivery_id"]),
                from: from.to_owned(),
                by_a: s.of_a,
                touched: false,
            });
        }

        fn deliver_as(&mut self, who: &str, how: &str) {
            let l = self.done(who, "driver.lease", &json!({"max": 1}))["leases"][0].clone();
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": how}});
            self.done(who, "driver.report", &p);
        }

        fn deliver(&mut self) {
            for who in self.drivers().iter().copied() {
                let got = self.done(who, "driver.lease", &json!({"max": 16}));
                for l in got["leases"].as_array().expect("leases") {
                    let id = text(&l["delivery_id"]);
                    if who == "a"
                        && let Some(m) = self.mail.iter_mut().find(|m| m.id == id)
                    {
                        m.touched = true;
                    }
                    let how = match self.dice.below(8) {
                        0 => continue,
                        1 => "uncertain",
                        _ => "handed_off",
                    };
                    let p = json!({"delivery_id": id, "lease_epoch": l["lease_epoch"],
                        "outcome": {"kind": how}});
                    self.done(who, "driver.report", &p);
                    self.note("deliver", how);
                }
            }
        }

        fn pass(&mut self, ms: u64) {
            self.h().clock.advance(ms);
            for _ in 0..3 {
                self.h().tick().expect("tick");
                self.h().clock.advance(3_600_000);
            }
            self.h().tick().expect("tick");
            self.nobody_left_behind();
        }

        fn restart(&mut self) {
            let notes = self.start();
            assert!(notes.is_empty(), "{notes:?}\n{:#?}", self.trace);
            if self.kernel {
                self.attach();
            }
            self.nobody_left_behind();
        }

        // -------------------------------------------------------- damage and its repair

        /// The ledger as a file, when there is one.
        fn file(&self) -> Option<rusqlite::Connection> {
            let store = (self.store() as &dyn std::any::Any).downcast_ref::<SqliteStore>()?;
            let dir = store.dir().expect("a directory");
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
            db.execute_batch("PRAGMA foreign_keys = 0").expect("sql");
            Some(db)
        }

        /// No row names a later attachment than the Swarm counted.
        fn nobody_is_above_the_swarm(&self) {
            let Some(db) = self.file() else { return };
            let above: i64 = db
                .query_row(
                    "SELECT count(*) FROM swarm_authority AS s, (
                         SELECT swarm_id, attach_epoch AS e FROM grants
                         UNION ALL SELECT swarm, holder_attach_epoch FROM deliveries
                         UNION ALL SELECT swarm_id, lease_attach_epoch FROM intents) AS r
                     WHERE r.swarm_id = s.swarm_id AND r.e > s.driver_epoch",
                    [],
                    |r| r.get(0),
                )
                .expect("read");
            assert_eq!(above, 0, "{:#?}", self.trace);
        }

        /// What the start finds wrong with the ledger. It also says which open work it ended.
        fn start(&mut self) -> Vec<String> {
            let h = self.h.take().expect("harness").restart().expect("restart");
            self.h = Some(h);
            let notes = self.h().service.take_notes();
            let notes = notes.iter().map(|n| format!("{n:?}"));
            notes
                .filter(|n| !n.contains("settled what earlier ends had passed over"))
                .collect()
        }

        /// The access of a driver is lost and put back as SPEC §15.11 says.
        fn lose_a_grant(&mut self) {
            // The dice fall the same way without a file.
            let who = self.dice.of(self.drivers()).expect("a driver");
            let Some(db) = self.file() else {
                return self.restart();
            };
            let id = if who == "a" { DRV_A } else { DRV_B };
            let sql = "DELETE FROM grants WHERE principal = ?1 AND swarm_id = ?2";
            assert_eq!(db.execute(sql, [id, SWARM]), Ok(1));
            let sql = "INSERT INTO grants (principal, swarm_id, attach_epoch, worker_generation,
                           kinds) VALUES (?1, ?2, 0, 0, '')";
            assert_eq!(db.execute(sql, [id, SWARM]), Ok(1));
            let notes = self.start();
            assert!(notes.is_empty(), "{notes:?}\n{:#?}", self.trace);
            self.note("grant put back", who);
            self.attach();
        }

        /// The record of a used ID is lost and written again as SPEC §15.11 says. From then on
        /// every driver counts as the one that asked for each generated member.
        fn lose_a_record(&mut self) {
            let known: Vec<String> = self.past.keys().cloned().collect();
            let known: Vec<String> = known
                .into_iter()
                .filter(|m| self.lineage(m).is_some())
                .collect();
            let Some(lost) = self.dice.of(&known) else {
                return;
            };
            let Some(db) = self.file() else {
                return self.restart();
            };
            let sql = "DELETE FROM used_members WHERE swarm_id = ?1 AND member_id = ?2";
            assert_eq!(db.execute(sql, [SWARM, &lost]), Ok(1));
            assert!(!self.start().is_empty(), "{lost}\n{:#?}", self.trace);
            db.execute_batch(&format!(
                "INSERT INTO used_members (swarm_id, member_id, asked_by, restored, last_epoch)
                 VALUES ('{SWARM}', '{lost}',
                     (SELECT json_group_array(principal_id) FROM (SELECT principal_id FROM principals
                         WHERE kind = 'driver' ORDER BY principal_id)), NULL,
                     (SELECT coalesce(max(epoch), 0) FROM {EVERY_SESSION}
                         WHERE swarm_id = '{SWARM}' AND member = '{lost}'));
                 UPDATE used_members SET asked_by =
                     (SELECT json_group_array(principal_id) FROM (SELECT principal_id FROM principals
                         WHERE kind = 'driver' ORDER BY principal_id))
                 WHERE swarm_id = '{SWARM}'
                     AND member_id IN (SELECT member_id FROM lineage WHERE swarm_id = '{SWARM}');
                 UPDATE proposals SET asked_by =
                     (SELECT json_group_array(principal_id) FROM (SELECT principal_id FROM principals
                         WHERE kind = 'driver' ORDER BY principal_id))
                 WHERE swarm_id = '{SWARM}' AND state = 'pending'"
            ))
            .expect("the repair");
            let notes = self.start();
            assert!(notes.is_empty(), "{notes:?}\n{:#?}", self.trace);
            for m in &known {
                let past = self.past.get_mut(m).expect("known");
                past.of_a = true;
                past.asked = true;
                if *m == lost {
                    past.new_agent = None;
                }
            }
            for p in &mut self.proposals {
                p.of_a = true;
            }
            self.note("record written again", &lost);
            self.attach();
        }

        // -------------------------------------------------------- the switch

        fn hand_back(&mut self) {
            let mode = self.done(
                "operator",
                "paseo.swarm.mode.get",
                &json!({"swarm_id": SWARM}),
            );
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "to": "native",
                "native_mode": "off", "expected_mode_revision": mode["record"]["mode_revision"],
                "expected_policy_revision": mode["policy_revision"], "drain_timeout_ms": DRAIN,
                "host": {"control_revision": 7, "worker_ref": "worker-1",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
            let begun = self.gated("paseo.swarm.mode.begin", &p);
            let begun = begun.unwrap_or_else(|e| panic!("begin {e}"));
            if self.random && self.dice.one_in(3) {
                self.note("leak in drain", "");
                self.leak_raw();
            }
            self.h().clock.advance(DRAIN.saturating_add(1));
            // At random also neither: the commit is the first to look at it.
            if self.random && self.dice.one_in(3) {
                self.restart();
            } else if !self.random || self.dice.one_in(2) {
                self.h().tick().expect("tick");
            }
            let live = self.generated();
            let p = json!({"operation_id": self.op(), "transition_id": begun["transition_id"]});
            let r = self.done("operator", "paseo.swarm.mode.commit", &p);
            let last = self.done(
                "operator",
                "paseo.swarm.mode.get",
                &json!({"swarm_id": SWARM}),
            );
            let p = json!({"swarm_id": SWARM, "consumer_operation_id": self.op(),
                "handback_id": last["last_handback"]["handback_id"],
                "handback_digest": r["handback_digest"]});
            self.done("operator", "paseo.swarm.handback.consume", &p);
            self.kernel = false;
            self.held.clear();
            // The host goes on with the generated members, or lets some of them go.
            let mut host = BTreeMap::new();
            for m in live {
                if self.configured.contains(&m) || self.dice.one_in(5) {
                    continue;
                }
                if let Some(p) = self.parents.get(&m) {
                    host.insert(m, p.clone());
                }
            }
            self.host = host;
            self.host_commits();
            self.note("hand back", "");
        }

        /// The host commits its policy, with members that it spawned below others.
        fn host_commits(&mut self) {
            for _ in 0..self.dice.below(3) {
                let mut there: Vec<String> = self.configured.iter().cloned().collect();
                there.extend(self.host.keys().cloned());
                let parent = self.dice.of(&there).expect("somebody");
                self.names = self.names.saturating_add(1);
                // Before or after its parent in the order of the names.
                let order = if self.dice.one_in(2) { "a" } else { "z" };
                let name = format!("{order}{}", self.names);
                self.host.insert(name, parent);
            }
            if self.random {
                self.host_moves();
            }
            // Without a parent that is there, or too deep, nobody can import it.
            loop {
                let host = self.host.clone();
                let depth = |m: &String| {
                    let mut at = m;
                    let mut n = 0_u8;
                    while let Some(p) = host.get(at) {
                        n = n.saturating_add(1);
                        at = p;
                        if n > 3 {
                            break;
                        }
                    }
                    (n, self.configured.contains(at))
                };
                let keep: BTreeSet<String> = host
                    .keys()
                    .filter(|m| matches!(depth(m), (0..=3, true)))
                    .cloned()
                    .collect();
                self.host.retain(|m, _| keep.contains(m));
                if self.host == host {
                    break;
                }
            }
            let next = self.configured.clone();
            assert!(self.commit(&next, &[]), "{:#?}", self.trace);
            // Whose they are, from the top down: the host has them for the agent above, in
            // addition to whoever asked before.
            let mut left: Vec<String> = self.host.keys().cloned().collect();
            let mut seen = self.configured.clone();
            while !left.is_empty() {
                let below = |m: &String| seen.contains(&self.host[m]);
                let at = left.iter().position(below).expect("a chain");
                let m = left.remove(at);
                let parent = self.host[&m].clone();
                let above = self.past(&parent);
                let before = self.parents.insert(m.clone(), parent.clone());
                if self.past.contains_key(&m) {
                    if before.as_ref() != Some(&parent) {
                        self.note("host moves", &format!("{m} below {parent}"));
                    }
                } else {
                    self.note("host spawns", &format!("{m} below {parent}"));
                }
                let was = self.past.entry(m.clone()).or_default();
                let guilty = was.guilty();
                was.of_a |= above.guilty();
                was.asked |= above.asked && above.new_agent.is_none();
                if !guilty && was.guilty() && before.is_some() {
                    self.note("gets the drivers of its parent", &m);
                }
                seen.insert(m);
            }
        }

        /// The host puts members that had their ID before below others: its own, those of the
        /// policy, and those that have ended. Some get a place of their own.
        fn host_moves(&mut self) {
            for _ in 0..self.dice.below(4) {
                let mut names: Vec<String> = self.past.keys().cloned().collect();
                names.retain(|m| m != "lead" && m != "carol");
                let mut there: Vec<String> = self.configured.iter().cloned().collect();
                there.extend(self.host.keys().cloned());
                let Some(m) = self.dice.of(&names) else {
                    return;
                };
                there.retain(|p| *p != m);
                if self.dice.one_in(4) {
                    self.host.remove(&m);
                    self.note("host lifts", &m);
                    self.configured.insert(m);
                } else {
                    let parent = self.dice.of(&there).expect("lead is there");
                    self.configured.remove(&m);
                    self.host.insert(m, parent);
                }
            }
        }

        fn switch(&mut self) {
            self.switch_without(None);
        }

        /// The switch names no session for `unbound`, or for anybody.
        fn switch_without(&mut self, unbound: Option<&str>) {
            let ask = json!({"swarm_id": SWARM});
            let mode = self.done("operator", "paseo.swarm.mode.get", &ask);
            let import: Vec<String> = self.host.keys().cloned().collect();
            let without = policy(&self.configured, &BTreeMap::new());
            let without: PolicyWire = serde_json::from_value(without).expect("policy");
            let none: [(&str, _); 0] = [];
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "to": "kernel",
                "expected_mode_revision": mode["record"]["mode_revision"],
                "expected_policy_revision": mode["policy_revision"],
                "expected_lineage_revision": mode["lineage_revision"],
                "expected_placement_revision": mode["record"]["placement_revision"],
                "expected_driver_epoch": mode["record"]["driver_epoch"],
                "drain_timeout_ms": DRAIN,
                "host": {"control_revision": 7, "worker_ref": "worker-1",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
                "manifest_digest": manifest_digest(none).expect("digest").as_str(),
                "manifest_count": 0,
                "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
                "import": import, "parentless_generated": [],
                "resulting_policy_digest": without.digest().expect("digest").as_str(),
                "confirmed_differences": [],
                "drivers": if self.gone { json!([DRV_B]) } else { json!([DRV_A, DRV_B]) },
                "last_native_seq": 0});
            let begun = self.gated("paseo.swarm.mode.begin", &p);
            let begun = begun.unwrap_or_else(|e| panic!("begin {e}\n{:#?}", self.trace));
            let mut bindings = Vec::new();
            let there: Vec<String> = self.configured.iter().cloned().chain(import).collect();
            for m in there {
                let out = match unbound {
                    Some(who) => who == m,
                    None => m != "lead" && m != "carol" && self.dice.one_in(3),
                };
                if out {
                    continue;
                }
                let of_a = m == "lead" || (m != "carol" && self.dice.one_in(8));
                let of_a = of_a && !self.gone;
                bindings.push(json!({"member_id": m,
                    "driver_id": if of_a { DRV_A } else { DRV_B },
                    "binding": {"kind": "paseo",
                        "handle": format!("switched-{m}-{}", self.ops)}}));
            }
            let p = json!({"operation_id": self.op(), "transition_id": begun["transition_id"],
                "bindings": bindings});
            self.done("operator", "paseo.swarm.mode.commit", &p);
            self.kernel = true;
            self.host.clear();
            self.attach();
            self.note("switch", "");
            // The start compares those that the switch brought with their parents.
            if self.random && self.dice.one_in(2) {
                self.restart();
            }
        }

        // -------------------------------------------------------- the rotation

        fn leak_raw(&mut self) {
            let before = self.seen();
            let owners: BTreeMap<String, bool> = self
                .past
                .keys()
                .filter_map(|m| self.session(m).map(|s| (m.clone(), s.of_a)))
                .collect();
            self.end_what_a_left([252; 32]);
            let after = self.seen();
            let ends = self.left_behind();
            let wrong = self.judge(&before, &after, &owners, &ends);
            assert!(wrong.is_empty(), "drain {wrong:#?}\n{:#?}", self.trace);
            self.attach();
        }

        fn leak(&mut self) {
            let before = self.seen();
            let owners: BTreeMap<String, bool> = self
                .past
                .keys()
                .filter_map(|m| self.session(m).map(|s| (m.clone(), s.of_a)))
                .collect();
            let token =
                [u8::try_from(self.ops.checked_rem(251).expect("not 0")).expect("small"); 32];
            let done = self.end_what_a_left(token);
            let after = self.seen();
            let ends = self.left_behind();
            let mut wrong = self.judge(&before, &after, &owners, &ends);
            wrong.extend(told(&done, &before, &after));
            let listed = done.ends_with_parent.iter().map(|(_, m)| m.to_string());
            if self.kernel && listed.collect::<BTreeSet<_>>() != ends {
                let listed = &done.ends_with_parent;
                wrong.push(format!(
                    "the output lists {listed:?}, below an ended one are {ends:?}"
                ));
            }
            if !self.asks && !done.spawned.is_empty() {
                wrong.push(format!("spawned {:?}", done.spawned));
            }
            assert!(
                wrong.is_empty(),
                "{wrong:#?}\n{:#?}\n{:#?}",
                self.trace,
                self.past
            );
            self.note("leak", "");
            if self.kernel {
                if self.random && self.dice.one_in(2) {
                    self.between(&ends);
                } else {
                    self.settle(&ends);
                    self.attach();
                }
            }
            self.accept(&BTreeSet::new());
        }

        /// The members below one that the rotation ended: they act no more, and the next tick or start ends exactly them. When an operator starts a new
        /// agent for the one above before that, they stay and wait for a human.
        fn settle(&mut self, ends: &BTreeSet<String>) {
            self.accept(ends);
            let above: BTreeSet<String> = ends.iter().map(|m| self.parents[m].clone()).collect();
            let above: Vec<String> = above.into_iter().filter(|m| !ends.contains(m)).collect();
            let back = if self.dice.one_in(3) {
                self.dice.of(&above)
            } else {
                None
            };
            if let Some(m) = &back {
                let mut next = self.configured.clone();
                next.insert(m.clone());
                if self.commit(&next, std::slice::from_ref(m)) {
                    self.note("back in time", m);
                }
            }
            let want = self.left_behind();
            let live = self.generated();
            if self.dice.one_in(2) {
                self.restart();
            } else {
                self.h().tick().expect("tick");
            }
            for m in live {
                let over = self.lineage(&m).is_none_or(|s| s == "terminated");
                assert_eq!(
                    over,
                    want.contains(&m),
                    "{m} of {want:?}\n{:#?}",
                    self.trace
                );
                if over {
                    self.note("ends with its parent", &m);
                    assert!(self.session(&m).is_none(), "{m} has a session");
                }
            }
            self.nobody_left_behind();
        }

        /// Requests between the rotation and the next pass.
        fn between(&mut self, ends: &BTreeSet<String>) {
            self.attach();
            let n0 = self.mail.len();
            for _ in 0..self.dice.below(8) {
                match self.dice.below(12) {
                    0 | 1 => self.spawn(),
                    2 => self.decide(true),
                    3 => self.adopt(),
                    4 => self.remove(),
                    5 => self.bring_back(),
                    6 => self.create(),
                    7 => self.work(),
                    8 => self.send(),
                    9 => self.deliver(),
                    10 => self.reset(),
                    _ => {
                        let all = BTreeSet::new();
                        self.try_accept(&all);
                    }
                }
                let left = self.left_behind();
                for m in &left {
                    if ends.contains(m) {
                        assert!(
                            self.session(m).is_none_or(|s| s.suspended),
                            "{m} acts\n{:#?}",
                            self.trace
                        );
                    }
                }
            }
            for m in &self.mail[n0..] {
                if ends.contains(&m.from)
                    && !self.configured.contains(&m.from)
                    && self.left_behind().contains(&m.from)
                {
                    panic!("{} sent\n{:#?}", m.from, self.trace);
                }
            }
            if !ends.is_empty() {
                self.note("between", &format!("{ends:?}"));
            }
            let want = self.left_behind();
            let live = self.generated();
            if self.dice.one_in(2) {
                self.restart();
            } else {
                self.h().tick().expect("tick");
                self.attach();
            }
            for m in live {
                let over = self.lineage(&m).is_none_or(|s| s == "terminated");
                assert_eq!(
                    over,
                    want.contains(&m),
                    "{m} of {want:?}\n{:#?}",
                    self.trace
                );
            }
            self.nobody_left_behind();
        }

        fn try_accept(&mut self, not: &BTreeSet<String>) {
            let names: Vec<String> = self
                .past
                .keys()
                .filter(|m| !not.contains(*m))
                .cloned()
                .collect();
            for m in names {
                if let Some(w) = self.waits(&m) {
                    let left = self.left_behind().contains(&m);
                    if let Some(sq) =
                        (self.store() as &dyn std::any::Any).downcast_ref::<SqliteStore>()
                    {
                        let o = sq
                            .show_origins(&swarm(), &swarm_kernel_testkit::fakes::forms())
                            .expect("o");
                        let shown = o.get(&member(&m)).is_some_and(|o| o.ends_with_parent);
                        assert_eq!(shown, left, "list {m}\n{:#?}", self.trace);
                        self.note("listed", &m);
                    }
                    if left {
                        continue;
                    }
                    assert!(self.accepts(&[w]));
                    self.note("accept early", &m);
                }
            }
        }

        /// Everything in which the rotation did not do what the history asks for.
        fn judge(
            &self,
            before: &Seen,
            after: &Seen,
            owners: &BTreeMap<String, bool>,
            ends: &BTreeSet<String>,
        ) -> Vec<String> {
            let mut wrong = Vec::new();
            for (m, (id, epoch, _)) in &before.sessions {
                let waits = owners[m] || self.past(m).guilty() || ends.contains(m);
                let want = Some((id.clone(), *epoch, waits));
                if after.sessions.get(m).cloned() != want {
                    let got = after.sessions.get(m);
                    wrong.push(format!("session of {m}: {got:?}, not {want:?}"));
                }
            }
            for (n, m) in self.mail.iter().enumerate() {
                let Some(was) = before.mail.get(&m.id) else {
                    continue;
                };
                let is = &after.mail[&m.id];
                let past = self.past(&m.from);
                // Mail from before the new agent is the old one's.
                let old = past.of_a && past.new_agent.is_none_or(|at| n < at);
                if m.by_a || old {
                    let reaches =
                        matches!((is.0.as_str(), is.1), ("queued", _) | ("handed_off", false));
                    if reaches {
                        wrong.push(format!("mail {n} of {} stays {is:?}", m.from));
                    }
                } else if was != is && !(m.touched && was.0 == "dispatching") {
                    wrong.push(format!("mail {n} of {}: {was:?} to {is:?}", m.from));
                }
            }
            for c in &self.issued {
                let Some((was, worked)) = before.credentials.get(&c.id).copied() else {
                    continue;
                };
                // What ends or waits takes its credentials with it, whoever issued them.
                let waits = after.sessions.get(&c.of).is_none_or(|s| s.2);
                let live = was && c.by != "a" && !waits;
                let is = after.credentials.get(&c.id).copied();
                if is != Some((live, live && worked)) {
                    let by = c.by;
                    wrong.push(format!(
                        "credential of {} by {by}: {was} {worked} to {is:?}",
                        c.of
                    ));
                }
            }
            for (m, was) in &before.lineage {
                // One that had a start is only without a session; it cannot act.
                let idle = was == "admitted" && !before.sessions.contains_key(m);
                let ends = self.past(m).guilty() && idle;
                let is = &after.lineage[m];
                let want = if ends { "terminated" } else { was.as_str() };
                if self.kernel && is != want {
                    wrong.push(format!("generation of {m}: {was} to {is}, not {want}"));
                }
            }
            for p in &self.proposals {
                let Some(was) = before.proposals.get(&p.id) else {
                    continue;
                };
                let want = if was == "pending" && p.of_a {
                    "rejected"
                } else {
                    was.as_str()
                };
                let is = &after.proposals[&p.id];
                if is != want {
                    wrong.push(format!("proposal of {}: {was} to {is}, not {want}", p.name));
                }
            }
            for (id, (kind, m, was)) in &before.intents {
                let is = &after.intents[id].2;
                let open = matches!(was.as_str(), "pending" | "dispatching" | "uncertain");
                if !open || self.touched.contains(id) {
                    continue;
                }
                let starts = matches!(kind.as_str(), "create" | "reset");
                if starts && self.past(m).guilty() {
                    if is == was {
                        wrong.push(format!("{kind} of {m} stays {is}"));
                    }
                } else if is != was {
                    wrong.push(format!("{kind} of {m}: {was} to {is}"));
                }
            }
            wrong
        }

        /// The suspended session of `m`, as a human sees it.
        fn waits(&self, m: &str) -> Option<SeenSession> {
            let s = self.store().current_session(&swarm(), &member(m));
            let s = s.expect("read")?;
            Some(SeenSession {
                member: member(m),
                session: s.session_id,
                epoch: s.epoch,
                suspended: s.suspended?,
            })
        }

        fn accepts(&mut self, waits: &[SeenSession]) -> bool {
            let now = self.h().clock.wall();
            let op = OP.parse().expect("operator");
            let store = self.h().service.store_mut();
            let done =
                swarm_kernel_testkit::harness::accept_sessions(store, &op, 1, &swarm(), waits, now);
            matches!(done, Ok(Acceptance::Done { .. }))
        }

        /// A human looks at the suspended sessions and accepts all of them but `not`.
        fn accept(&mut self, not: &BTreeSet<String>) {
            let names = self.past.keys().filter(|m| !not.contains(*m));
            let waits: Vec<SeenSession> = names.filter_map(|m| self.waits(m)).collect();
            assert!(
                waits.is_empty() || self.accepts(&waits),
                "{:#?}",
                self.trace
            );
        }

        fn step(&mut self) {
            if !self.kernel {
                match self.dice.below(6) {
                    0 | 1 => self.host_commits(),
                    2 => self.pass(40 * DAY),
                    3 => self.leak(),
                    _ => self.switch(),
                }
                return;
            }
            match self.dice.below(74) {
                0..=11 => self.spawn(),
                12..=15 => self.decide(true),
                16 => self.decide(false),
                17..=20 => self.adopt(),
                21 => self.configure(),
                22..=24 => self.remove(),
                25..=27 => self.bring_back(),
                28..=30 => self.create(),
                31 | 32 => self.end_session(),
                33 | 34 => self.terminate(),
                35 => self.stop_all(),
                36..=46 => self.work(),
                47..=50 => self.send(),
                51 | 52 => self.deliver(),
                53 => self.pass(40 * DAY),
                54 => self.pass(60_000),
                55 => self.restart(),
                56 => self.hand_back(),
                57 => self.configure(),
                58 | 59 => self.reset(),
                60 => self.deliver(),
                61..=66 => self.issue(),
                67 => self.open(),
                68 => self.lose_a_grant(),
                69 if self.asks && self.dice.one_in(3) => self.lose_a_record(),
                69 => self.restart(),
                _ => self.leak(),
            }
        }
    }

    /// Where the output does not say what the ledger shows.
    fn told(done: &Leaked, before: &Seen, after: &Seen) -> Vec<String> {
        let n = |of: usize| u64::try_from(of).expect("small");
        let suspended = after.sessions.values().filter(|s| s.2);
        let became = |now: &str, a: &BTreeMap<String, String>, b: &BTreeMap<String, String>| {
            let changed = b.iter().filter(|(id, is)| *is == now && a[*id] != now);
            n(changed.count())
        };
        let mail = |is: fn(&(String, bool)) -> bool| {
            let changed = after.mail.iter();
            n(changed
                .filter(|(id, m)| is(m) && !is(&before.mail[*id]))
                .count())
        };
        let total = &done.total;
        let all = [
            ("sessions", total.sessions_suspended, n(suspended.count())),
            (
                "proposals",
                total.proposals_rejected,
                became("rejected", &before.proposals, &after.proposals),
            ),
            (
                "members",
                total.members_terminated,
                became("terminated", &before.lineage, &after.lineage),
            ),
            ("ended", total.messages_ended, mail(|m| m.0 == "expired")),
            ("withdrawn", total.messages_withdrawn, mail(|m| m.1)),
        ];
        all.into_iter()
            .filter(|(_, told, is)| told != is)
            .map(|(what, told, is)| format!("{what}: the output says {told}, the ledger {is}"))
            .collect()
    }

    fn policy(configured: &BTreeSet<String>, host: &BTreeMap<String, String>) -> Value {
        let mut members: BTreeMap<&String, Value> = BTreeMap::new();
        for m in configured {
            members.insert(m, json!({"member_id": m, "role_id": "w", "pool": "codex"}));
        }
        for (m, parent) in host {
            members.insert(
                m,
                json!({"member_id": m, "role_id": "w", "pool": "codex",
                    "parent_member_id": parent}),
            );
        }
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"},
                {"capability": "swarm.spawn"}]}],
            "spawn_policy": {"auto_approve": true, "max_generated_members": 32,
                "max_depth": 3, "allowed_pools": ["codex"], "out_of_policy": "propose"},
            "members": members.into_values().collect::<Vec<_>>(),
            "concurrency": {"pools": {"codex": 32}, "expiry_minutes": 30}})
    }

    /// How many histories one test runs; more with `WALKS`, from the seed `SEED`.
    fn seeds() -> std::ops::Range<u64> {
        let of = |name: &str| std::env::var(name).ok().and_then(|v| v.parse().ok());
        let first = of("SEED").unwrap_or(1);
        first..first.saturating_add(of("WALKS").unwrap_or(40))
    }

    fn walk<S: FixtureStore + 'static>(asks: bool) {
        let mut did: BTreeMap<&str, u64> = BTreeMap::new();
        let mut on_disk = false;
        for seed in seeds() {
            let mut w = World::<S>::new(seed, asks);
            w.trace.push(format!("seed {seed}"));
            on_disk = w.file().is_some();
            w.random = true;
            // In half of the histories A is revoked, and what it left goes on for a while.
            let end = w.dice.below(160);
            for n in 0..80 {
                if n == end {
                    w.revoke();
                }
                w.step();
            }
            if !w.kernel {
                w.switch();
            }
            w.leak();
            for (what, n) in w.did {
                let all = did.entry(what).or_default();
                *all = all.saturating_add(n);
            }
        }
        println!("{did:?}");
        if seeds().count() < 40 {
            return;
        }
        // A walk that never gets there shows nothing.
        let all = [
            "a issues",
            "adopt",
            "an operator issues",
            "an operator opens",
            "approve",
            "b issues",
            "bind",
            "bring back",
            "configure",
            "create",
            "deliver",
            "hand back",
            "host lifts",
            "host moves",
            "host spawns",
            "leak",
            "leak after the revocation",
            "propose",
            "reject",
            "remove",
            "reset",
            "revoke",
            "send",
            "session ends",
            "spawn",
            "stop all",
            "switch",
            "terminate",
        ];
        for what in all {
            assert!(did.contains_key(what), "no {what}");
        }
        let grows = did.contains_key("gets the drivers of its parent");
        assert!(asks || !grows, "{did:?}");
        // It is rare, so only the usual histories have to have it.
        assert!(grows || !asks || seeds().start != 1, "{did:?}");
        for (what, wanted) in [
            ("grant put back", on_disk),
            ("record written again", on_disk && asks),
        ] {
            assert_eq!(did.contains_key(what), wanted, "{what} {did:?}");
        }
        let theirs = did.contains_key("b issues for a member of a");
        assert_eq!(theirs, asks, "{did:?}");
    }

    /// A asks for nobody: a rotation of its token changes only what is its own.
    #[test]
    fn a_leak_of_a_driver_that_asked_for_nobody_touches_nobody_else() {
        walk::<SqliteStore>(false);
    }

    #[test]
    fn a_leak_of_a_driver_that_asked_for_nobody_touches_nobody_else_in_memory() {
        walk::<MemoryStore>(false);
    }

    /// A asks for members too: everything below them ends or waits, and nothing else.
    #[test]
    fn a_leak_reaches_exactly_what_the_driver_brought() {
        walk::<SqliteStore>(true);
    }

    #[test]
    fn a_leak_reaches_exactly_what_the_driver_brought_in_memory() {
        walk::<MemoryStore>(true);
    }

    impl<S: FixtureStore + 'static> World<S> {
        /// Every open work is done by `who`.
        fn all_work(&mut self, who: &'static str) {
            let got = self.done(who, "driver.intents", &json!({"swarm_id": SWARM}));
            for i in got["intents"].as_array().expect("intents") {
                if who == "a" {
                    self.touched.insert(text(&i["intent_id"]));
                }
                if matches!(i["kind"].as_str(), Some("create" | "reset")) {
                    let p = json!({"swarm_id": SWARM, "member_id": i["member_id"],
                        "intent_id": i["intent_id"],
                        "binding": {"kind": "paseo", "handle": text(&i["intent_id"])},
                        "operation_id": self.op()});
                    self.done(who, "session.bind", &p);
                } else {
                    let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                        "outcome": {"kind": "done"}});
                    self.done(who, "driver.intent_report", &p);
                }
            }
        }

        /// A asked for `kid`, which runs at B, and the policy adopts it.
        fn with_kid() -> Self {
            let mut w = Self::new(1, true);
            w.spawn_below("lead", "kid", "codex");
            w.all_work("b");
            let mut next = w.configured.clone();
            next.insert("kid".to_owned());
            assert!(w.commit(&next, &[]));
            w
        }

        /// The agent of `m` goes, and an operator starts a new one, which B runs.
        fn new_agent(&mut self, m: &str) {
            self.end_session_of(m);
            let next = self.configured.clone();
            assert!(self.commit(&next, &[m.to_owned()]));
            self.all_work("b");
            assert!(self.session(m).is_some_and(|s| !s.of_a));
        }

        fn state_of(&mut self, n: usize) -> String {
            let id = self.proposals[n].id.clone();
            self.seen().proposals[&id].clone()
        }

        fn approve(&mut self, n: usize) {
            let asked = self.proposals[n].clone();
            self.decide_on(&asked, true);
            assert_eq!(self.state_of(n), "approved");
            self.all_work("b");
            assert!(self.session(&asked.name).is_some());
        }
    }

    /// What the earlier agent of `kid` asked for stays the holder's, although `kid` has a new
    /// agent: it ends while it is pending, and also after a human approved it. The new agent
    /// can ask for the same, and that is nobody's but B's. `leak` compares each time.
    fn old_and_new_agent<S: FixtureStore + 'static>() {
        let mut w = World::<S>::with_kid();
        w.spawn_below("kid", "early", "other");
        w.spawn_below("kid", "sub", "other");
        w.new_agent("kid");
        w.approve(0);
        assert!(w.past("early").guilty() && !w.past("kid").guilty());
        w.leak();
        assert_eq!(w.state_of(1), "rejected");
        // The same member again, asked for by the new agent. The old answer does not matter.
        w.spawn_below("kid", "sub", "other");
        assert_ne!(w.proposals[1].id, w.proposals[2].id);
        w.leak();
        assert_eq!(w.state_of(2), "pending");
        w.approve(2);
        assert!(!w.past("sub").guilty());
        w.leak();
        w.restart();
        w.leak();
    }

    /// Both asked for the same proposal, one after the other: it ends. B asks again, and what
    /// a human approves then is not the holder's.
    fn both_asked<S: FixtureStore + 'static>() {
        let mut w = World::<S>::new(1, true);
        w.spawn_below("lead", "sub", "other");
        // An operator starts a new agent for lead, at B.
        w.new_agent("lead");
        w.spawn_below("lead", "sub", "other");
        assert_eq!(w.proposals.len(), 1, "the same proposal");
        w.leak();
        assert_eq!(w.state_of(0), "rejected");
        w.spawn_below("lead", "sub", "other");
        assert_eq!(w.proposals.len(), 2);
        w.approve(1);
        w.leak();
        assert!(!w.past("sub").guilty());
    }

    /// A switch brings `up` without a session and `down` below it with one. `up` never starts
    /// and ends: so does `down`, and its Swarm is served after every later start, however
    /// long ago that was.
    fn ends_with_its_parent<S: FixtureStore + 'static>(before_the_prune: bool) {
        let mut w = World::<S>::new(1, false);
        w.hand_back();
        w.host = [("up", "lead"), ("down", "up")]
            .map(|(m, p)| (m.to_owned(), p.to_owned()))
            .into();
        let next = w.configured.clone();
        assert!(w.commit(&next, &[]));
        w.switch_without(Some("up"));
        assert!(w.session("down").is_some());
        w.pass(16 * 60_000);
        let ended = |w: &World<S>| ["up", "down"].map(|m| w.lineage(m));
        let now = ended(&w);
        if before_the_prune {
            w.restart();
            assert_eq!(
                ended(&w),
                now,
                "a start ends what the end of its parent left"
            );
        }
        w.pass(40 * DAY);
        w.restart();
        assert_eq!(
            now,
            ["terminated", "terminated"].map(|s| Some(s.to_owned()))
        );
    }

    #[test]
    fn a_member_below_one_that_never_started_ends_with_it() {
        ends_with_its_parent::<SqliteStore>(true);
        ends_with_its_parent::<MemoryStore>(true);
    }

    #[test]
    fn a_member_below_one_that_never_started_is_no_damage() {
        ends_with_its_parent::<SqliteStore>(false);
        ends_with_its_parent::<MemoryStore>(false);
    }

    /// What comes after the rotation that ended `up`, which has no session.
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        Tick,
        Start,
        /// An operator starts a new agent for `up` first.
        Back,
    }

    /// A asked for the first of `names`, and the host spawned the second below it and the third
    /// below that. The switch names a session for the lower two only.
    fn below_what_the_rotation_ends<S: FixtureStore + 'static>(then: Then, names: [&str; 3]) {
        let [up, down, last] = names;
        let mut w = World::<S>::new(1, true);
        w.spawn_below("lead", up, "codex");
        w.hand_back();
        w.host = [(up, "lead"), (down, up), (last, down)]
            .map(|(m, p)| (m.to_owned(), p.to_owned()))
            .into();
        for (m, p) in w.host.clone() {
            let past = w.past(up);
            w.past.insert(m.clone(), past);
            w.parents.insert(m, p);
        }
        let next = w.configured.clone();
        assert!(w.commit(&next, &[]));
        w.switch_without(Some(up));
        let mut lower = [down, last].map(str::to_owned);
        lower.sort();
        assert!(lower.iter().all(|m| w.session(m).is_some()));
        let who = w.h().principal_ref("a").expect("principal");
        let now = w.h().clock.wall();
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = w.h().service.store_mut();
        let done = store.rotate_leaked(&who, [1; 32], now, &forms);
        let done = done.expect("rotate").expect("stored");
        let listed = done.ends_with_parent.iter().map(|(_, m)| m.to_string());
        assert_eq!(listed.collect::<Vec<_>>(), lower);
        assert_eq!(w.lineage(up).as_deref(), Some("terminated"));
        // Until the kernel ends them they are there and can do nothing.
        w.attach();
        for m in &lower {
            let s = w.session(m).expect("a session");
            assert!(s.suspended && w.lineage(m).as_deref() == Some("active"));
            let who = if s.of_a { "a" } else { "b" };
            let from = json!({"session_id": s.id, "epoch": s.epoch});
            let send = json!({"swarm_id": SWARM, "from": from, "to": "carol", "thread_id": "t",
                "summary": "s", "body": "x", "idempotency_key": w.op()});
            w.ask(who, "message.send", &send).expect_err("sent");
            let spawn = json!({"swarm_id": SWARM, "parent": from, "member_id": format!("of-{m}"),
                "binding_kind": "paseo", "pool": "codex", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": format!("rk-{m}"), "operation_id": w.op()});
            w.ask(who, "member.spawn", &spawn).expect_err("spawned");
        }
        if then == Then::Back {
            let mut next = w.configured.clone();
            next.insert(up.to_owned());
            assert!(w.commit(&next, &[up.to_owned()]));
        }
        if then == Then::Start {
            w.restart();
        } else {
            w.h().tick().expect("tick");
        }
        let state = if then == Then::Back {
            "active"
        } else {
            "terminated"
        };
        for m in &lower {
            assert_eq!(w.lineage(m).as_deref(), Some(state), "{m}");
        }
        w.nobody_left_behind();
        if then == Then::Back {
            // They wait for a human, and what the human accepted stays.
            assert!(
                lower
                    .iter()
                    .all(|m| w.session(m).is_some_and(|s| s.suspended))
            );
            w.accept(&BTreeSet::new());
            w.pass(40 * DAY);
            w.restart();
            assert!(
                lower
                    .iter()
                    .all(|m| w.session(m).is_some_and(|s| !s.suspended))
            );
        }
    }

    #[test]
    fn whoever_stands_below_what_the_rotation_ends_goes_with_it() {
        for then in [Then::Tick, Then::Start, Then::Back] {
            // Also when no name comes after that of its parent.
            for names in [
                ["up", "down", "last"],
                ["n3", "n2", "n1"],
                ["n1", "n2", "n3"],
            ] {
                below_what_the_rotation_ends::<SqliteStore>(then, names);
                below_what_the_rotation_ends::<MemoryStore>(then, names);
            }
        }
    }

    impl<S: FixtureStore + 'static> World<S> {
        /// The host has these generated members, each below the one named beside it.
        fn hosts(&mut self, all: &[(&str, &str)]) {
            for (m, p) in all {
                self.host.insert((*m).to_owned(), (*p).to_owned());
                self.parents.insert((*m).to_owned(), (*p).to_owned());
                self.past.entry((*m).to_owned()).or_default();
            }
            let next = self.configured.clone();
            assert!(self.commit(&next, &[]), "{:?}", self.trace);
        }
    }

    impl World<SqliteStore> {
        fn db(&self) -> rusqlite::Connection {
            let dir = self.store().dir().expect("a directory");
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
            db.execute_batch("PRAGMA foreign_keys = 0").expect("sql");
            db
        }
    }

    /// In a `native` Swarm the host decides who lives. The rotation tells nobody there that the
    /// kernel is about to end them.
    fn nobody_ends_with_a_parent_in_a_native_swarm<S: FixtureStore + 'static>() {
        let mut w = World::<S>::new(1, true);
        w.spawn_below("lead", "up", "codex");
        w.hand_back();
        w.host.clear();
        w.hosts(&[("up", "lead"), ("down", "up")]);
        w.switch_without(Some("up"));
        w.hand_back();
        // The policy of the host names them no more; the rows are as they were.
        w.host.clear();
        w.hosts(&[]);
        let who = w.h().principal_ref("a").expect("principal");
        let now = w.h().clock.wall();
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = w.h().service.store_mut();
        let done = store.rotate_leaked(&who, [1; 32], now, &forms);
        let done = done.expect("rotate").expect("stored");
        assert_eq!(w.lineage("up").as_deref(), Some("terminated"));
        assert_eq!(w.lineage("down").as_deref(), Some("active"));
        assert_eq!(done.ends_with_parent, []);
        w.h().tick().expect("tick");
        assert_eq!(w.lineage("down").as_deref(), Some("active"));
    }

    #[test]
    fn a_native_swarm_has_nobody_that_ends_with_its_parent() {
        nobody_ends_with_a_parent_in_a_native_swarm::<SqliteStore>();
        nobody_ends_with_a_parent_in_a_native_swarm::<MemoryStore>();
    }

    /// A driver had leased a message and an intent, and one of each was finished. Then its grant
    /// is lost and put back as SPEC §15.11 says. The next attachment gets a number that no row
    /// has, and what was leased before is no more its own than after a plain restart.
    #[test]
    fn a_grant_put_back_revives_no_lease() {
        let after = |lost: bool| -> [String; 3] {
            let mut w = World::<SqliteStore>::with_kid();
            w.send_to("carol", "bob");
            w.deliver_as("b", "handed_off");
            w.send_to("carol", "bob");
            let delivery = w.done("b", "driver.lease", &json!({"max": 1}))["leases"][0].clone();
            w.spawn_below("carol", "late", "codex");
            let got = w.done("b", "driver.intents", &json!({"swarm_id": SWARM}));
            let intent = got["intents"][0].clone();
            let above = w.attached;
            let db = w.db();
            if lost {
                let sql = "DELETE FROM grants WHERE principal = ?1 AND swarm_id = ?2";
                assert_eq!(db.execute(sql, [DRV_B, SWARM]), Ok(1));
                assert!(!w.start().is_empty(), "open leases without a grant");
                let sql = "INSERT INTO grants (principal, swarm_id, attach_epoch,
                               worker_generation, kinds) VALUES (?1, ?2, 0, 0, '')";
                assert_eq!(db.execute(sql, [DRV_B, SWARM]), Ok(1));
            }
            assert_eq!(w.start(), [""; 0]);
            w.attach();
            assert!(w.attached > above);
            let report = json!({"delivery_id": delivery["delivery_id"],
                "lease_epoch": delivery["lease_epoch"], "outcome": {"kind": "handed_off"}});
            let first = w.ask("b", "driver.report", &report);
            let done = json!({"intent_id": intent["intent_id"],
                "lease_epoch": intent["lease_epoch"], "outcome": {"kind": "uncertain"}});
            let second = w.ask("b", "driver.intent_report", &done);
            let mail = w.seen().mail.into_values();
            let mut mail: Vec<_> = mail.map(|m| format!("{m:?}")).collect();
            mail.sort();
            [
                format!("{:?}", first.is_ok()),
                format!("{:?}", second.is_ok()),
                mail.join(" "),
            ]
        };
        assert_eq!(after(true), after(false));
    }

    /// Nothing is damaged here. `kid` ended long ago, so retention deleted its generation, and
    /// the operator took its ID into the policy again. `sub` was spawned below it and is in the
    /// policy too, so it goes on when `kid` leaves. Nobody knows `kid` as a parent any more, and
    /// that is no reason to stop the Swarm.
    fn an_adopted_member_outlives_its_parent<S: FixtureStore + 'static>(restarts: bool) {
        let mut w = World::<S>::with_kid();
        let kid = BTreeSet::from(["kid".to_owned()]);
        let mut without = w.configured.clone();
        without.remove("kid");
        assert!(w.commit(&without, &[]));
        w.all_work("b");
        w.pass(40 * DAY);
        assert_eq!(w.lineage("kid"), None);
        let with = &without | &kid;
        assert!(w.commit(&with, &["kid".to_owned()]));
        w.all_work("b");
        w.spawn_below("kid", "sub", "codex");
        w.all_work("b");
        let sub = BTreeSet::from(["sub".to_owned()]);
        assert!(w.commit(&(&with | &sub), &[]));
        assert!(w.commit(&(&without | &sub), &[]), "{:#?}", w.trace);
        w.all_work("b");
        if restarts {
            w.restart();
        } else {
            w.pass(60_000);
        }
        assert_eq!(w.lineage("sub").as_deref(), Some("active"));
        assert!(w.session("sub").is_some_and(|s| !s.suspended));
        w.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
    }

    #[test]
    fn an_adopted_member_outlives_its_parent_sqlite_start() {
        an_adopted_member_outlives_its_parent::<SqliteStore>(true);
    }

    #[test]
    fn an_adopted_member_outlives_its_parent_sqlite_pass() {
        an_adopted_member_outlives_its_parent::<SqliteStore>(false);
    }

    #[test]
    fn an_adopted_member_outlives_its_parent_memory() {
        an_adopted_member_outlives_its_parent::<MemoryStore>(false);
    }

    /// `x` had two generations, the policy has taken it over, and `y` below it lives. Retention
    /// keeps the last generation of `x` only.
    #[test]
    fn retention_keeps_one_generation_of_a_parent() {
        let mut w = World::<SqliteStore>::new(1, true);
        w.spawn_below("lead", "x", "codex");
        w.hand_back();
        w.host.clear();
        w.hosts(&[("x", "lead")]);
        w.switch_without(Some(""));
        let mut next = w.configured.clone();
        next.insert("x".to_owned());
        assert!(w.commit(&next, &[]));
        w.hand_back();
        w.host.clear();
        w.hosts(&[("y", "x")]);
        w.switch_without(Some(""));
        let rows = |w: &World<SqliteStore>| -> String {
            let sql = "SELECT group_concat(member_id || generation || state, ' ')
                FROM (SELECT * FROM lineage ORDER BY member_id, generation)";
            w.db().query_row(sql, [], |r| r.get(0)).expect("rows")
        };
        assert_eq!(rows(&w), "x1terminated x2terminated y1active");
        w.pass(40 * DAY);
        w.pass(40 * DAY);
        assert_eq!(rows(&w), "x2terminated y1active");
        w.restart();
        assert_eq!(w.lineage("y").as_deref(), Some("active"));
    }

    /// The row of an ID cannot be read, and a running kernel has not read it: nobody can say who
    /// asked for a member below it, so none is spawned there, and the host cannot bring one
    /// there with a policy.
    #[test]
    fn an_unreadable_row_of_a_parent_says_nothing() {
        for native in [false, true] {
            let mut w = World::<SqliteStore>::new(1, true);
            w.spawn_below("lead", "kid", "codex");
            w.all_work("b");
            if native {
                w.hand_back();
            }
            let sql = "UPDATE used_members SET asked_by = '[' WHERE swarm_id = ?1
                AND member_id = 'kid'";
            assert_eq!(w.db().execute(sql, [SWARM]), Ok(1));
            if !native {
                w.spawn_below("kid", "below", "codex");
            } else {
                w.host = [("kid", "lead"), ("below", "kid")]
                    .map(|(m, p)| (m.to_owned(), p.to_owned()))
                    .into();
                let next = w.configured.clone();
                assert!(!w.commit(&next, &[]));
                assert!(w.trace.last().expect("why").contains("corrupt_store"));
            }
            let sql = "SELECT count(*) FROM used_members WHERE member_id = 'below'";
            assert_eq!(w.db().query_row(sql, [], |r| r.get(0)), Ok(0));
        }
    }

    #[test]
    fn a_new_agent_clears_nothing_that_the_old_one_asked_for() {
        old_and_new_agent::<SqliteStore>();
        old_and_new_agent::<MemoryStore>();
    }

    #[test]
    fn what_both_asked_for_ends_and_can_be_asked_for_again() {
        both_asked::<SqliteStore>();
        both_asked::<MemoryStore>();
    }

    /// How the token of A ends in [`one_end`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum End {
        RotateThenRevoke,
        /// The two halves of `principal revoke --leaked`, and what comes between them.
        Halves,
        HalvesAndPass,
        HalvesAndStart,
    }

    /// What is there, by name: IDs are random.
    fn plain<S: FixtureStore + 'static>(w: &mut World<S>) -> Vec<String> {
        let seen = w.seen();
        let mut rows: Vec<String> = Vec::new();
        for (m, (_, epoch, suspended)) in &seen.sessions {
            rows.push(format!("session {m} {epoch} suspended {suspended}"));
        }
        for (n, m) in w.mail.iter().enumerate() {
            rows.push(format!("mail {n} of {} {:?}", m.from, seen.mail.get(&m.id)));
        }
        for (m, state) in &seen.lineage {
            rows.push(format!("generation {m} {state}"));
        }
        for (n, p) in w.proposals.iter().enumerate() {
            // A pass between the halves can close it first, for another reason.
            let closed = seen.proposals.get(&p.id).map(|s| s != "pending");
            rows.push(format!("proposal {n} of {} closed {closed:?}", p.name));
        }
        for (n, c) in w.issued.iter().enumerate() {
            let is = seen.credentials.get(&c.id);
            rows.push(format!("credential {n} of {} by {} {is:?}", c.of, c.by));
        }
        for m in w.past.keys() {
            let used = w.store().used_row(&swarm(), &member(m)).expect("read");
            rows.push(format!("who asked for {m}: {used:?}"));
        }
        for (kind, m, state) in seen.intents.values() {
            rows.push(format!("{kind} {m} {state}"));
        }
        rows.sort();
        rows
    }

    /// The history of `seed` with this end: what is there before the end, and after it and the
    /// next passes.
    fn one_end<S: FixtureStore + 'static>(seed: u64, end: End) -> [Vec<String>; 2] {
        let mut w = World::<S>::new(seed, true);
        w.trace.push(format!("seed {seed} {end:?}"));
        w.random = true;
        for _ in 0..w.dice.below(50).saturating_add(20) {
            w.step();
        }
        let before = plain(&mut w);
        if end == End::RotateThenRevoke {
            w.end_what_a_left([251; 32]);
        }
        w.revoke();
        match end {
            End::RotateThenRevoke | End::Halves => {}
            End::HalvesAndPass => drop(w.h().tick().expect("tick")),
            End::HalvesAndStart => w.restart(),
        }
        if end != End::RotateThenRevoke {
            w.end_what_a_left([0; 32]);
        }
        w.h().tick().expect("tick");
        w.restart();
        w.h().tick().expect("tick");
        [before, plain(&mut w)]
    }

    /// Without a model of what has to end: the same random history ends once with
    /// `principal rotate --leaked` and then `principal revoke`, and once with each way through
    /// `principal revoke --leaked`. All leave the same. (From `verifier-critical`.)
    fn all_ways_end_the_same<S: FixtureStore + 'static>() {
        let mut ended = 0_u64;
        // Four histories for each seed, so fewer seeds.
        for seed in seeds().step_by(4) {
            let want = one_end::<S>(seed, End::RotateThenRevoke);
            ended = ended.saturating_add(u64::from(want[0] != want[1]));
            for end in [End::Halves, End::HalvesAndPass, End::HalvesAndStart] {
                let got = one_end::<S>(seed, end);
                assert_eq!(got[0], want[0], "seed {seed} {end:?}: another history");
                assert_eq!(got[1], want[1], "seed {seed} {end:?}");
            }
        }
        assert!(ended > 0, "nothing to end");
    }

    #[test]
    fn every_way_to_end_a_leaked_token_leaves_the_same_sqlite() {
        all_ways_end_the_same::<SqliteStore>();
    }

    #[test]
    fn every_way_to_end_a_leaked_token_leaves_the_same_memory() {
        all_ways_end_the_same::<MemoryStore>();
    }

    /// A switch brought `sub` with the drivers of `kid` above it. A list that has lost one of
    /// them would keep `sub` out of a leak, so the start finds it. (From `verifier-critical`.)
    #[test]
    fn the_start_compares_a_member_that_a_switch_brought_with_its_parent() {
        for (list, sound) in [
            (format!("[\"{DRV_A}\",\"{DRV_B}\"]"), true),
            (format!("[\"{DRV_B}\"]"), false),
            ("[]".to_owned(), false),
        ] {
            let mut w = World::<SqliteStore>::new(1, true);
            w.spawn_below("lead", "kid", "codex");
            w.all_work("b");
            w.spawn_below("kid", "sub", "codex");
            w.all_work("b");
            w.hand_back();
            w.host.clear();
            w.hosts(&[("kid", "lead"), ("sub", "kid")]);
            w.switch_without(Some("nobody"));
            let dir = w.store().dir().expect("dir").to_owned();
            let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).expect("open");
            let sql = "UPDATE used_members SET asked_by = ?1 WHERE member_id = 'sub'";
            assert_eq!(db.execute(sql, [&list]).expect("update"), 1);
            drop(db);
            let h = w.h.take().expect("harness").restart().expect("restart");
            assert_eq!(h.service.is_served(&swarm()), sound, "{list}");
        }
    }

    /// Two Swarms have members with the same names. What the host of one moves changes nobody in
    /// the other.
    fn a_move_stays_in_its_swarm<S: FixtureStore + 'static>() {
        let mut w = World::<S>::new(1, true);
        w.spawn_below("lead", "kid", "codex");
        let names = ["lead", "kid", "own"];
        let members = names.map(|m| json!({"member_id": m, "role_id": "w", "pool": "p"}));
        let p = json!({"operation_id": w.op(),
            "registration": {"locator": "loc-2", "team_id": "team-2", "title": "T",
                "placement": "proj-2"},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": []}], "members": members,
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30}},
            "plan": []});
        let made = w.gated("swarm.create", &p).expect("create");
        let other: SwarmId = text(&made["swarm_id"]).parse().expect("id");
        w.hand_back();
        for parent in ["bob", "kid"] {
            w.host = [("kid", "lead"), ("own", parent)]
                .map(|(m, p)| (m.to_owned(), p.to_owned()))
                .into();
            let next = w.configured.clone();
            assert!(w.commit(&next, &[]));
        }
        let asked = |of: &SwarmId, m: &str| {
            let row = w.store().used_row(of, &member(m)).expect("read");
            let list = row.expect("a row").asked_by.expect("a list");
            list.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(asked(&swarm(), "own"), [DRV_A]);
        assert_eq!(asked(&swarm(), "kid"), [DRV_A]);
        for m in names {
            assert!(asked(&other, m).is_empty(), "{m}");
        }
    }

    #[test]
    fn a_move_of_the_host_stays_in_its_swarm() {
        a_move_stays_in_its_swarm::<SqliteStore>();
        a_move_stays_in_its_swarm::<MemoryStore>();
    }

    /// Every history has members below one that the rotation ends; then random requests.
    fn between_leak_and_pass<S: FixtureStore + 'static>() {
        let mut did: BTreeMap<&str, u64> = BTreeMap::new();
        for seed in seeds() {
            let mut w = World::<S>::new(seed, true);
            w.trace.push(format!("seed {seed}"));
            w.random = true;
            w.spawn_below("lead", "up", "codex");
            w.spawn_below("lead", "side", "codex");
            if w.dice.one_in(2) {
                w.all_work("b");
            }
            w.hand_back();
            w.host = [
                ("up", "lead"),
                ("down", "up"),
                ("last", "down"),
                ("other", "up"),
            ]
            .map(|(m, p)| (m.to_owned(), p.to_owned()))
            .into();
            for (m, p) in w.host.clone() {
                // The host can have given it a place of its own.
                w.configured.remove(&m);
                w.parents.insert(m.clone(), p);
                w.past.entry(m).or_insert(Past {
                    of_a: true,
                    asked: true,
                    new_agent: None,
                });
            }
            let next = w.configured.clone();
            assert!(w.commit(&next, &[]));
            w.switch_without(Some("up"));
            for _ in 0..w.dice.below(6) {
                match w.dice.below(6) {
                    0 => w.spawn(),
                    1 => w.send(),
                    2 => w.adopt(),
                    3 => w.reset(),
                    4 => w.work(),
                    _ => w.configure(),
                }
            }
            for _ in 0..4 {
                w.leak();
                for _ in 0..3 {
                    w.step();
                }
                if !w.kernel {
                    w.switch();
                }
            }
            for (what, n) in w.did {
                let all = did.entry(what).or_default();
                *all = all.saturating_add(n);
            }
        }
        for what in ["leak in drain", "between", "listed", "accept early"] {
            // Only the SQLite store lists who ends with its parent.
            let sqlite = std::any::type_name::<S>().contains("SqliteStore");
            let wanted = sqlite || what != "listed";
            assert!(!wanted || did.contains_key(what), "{what}: {did:?}");
        }
    }
    #[test]
    fn requests_between_a_leak_and_the_next_pass_sqlite() {
        between_leak_and_pass::<SqliteStore>();
    }
    #[test]
    fn requests_between_a_leak_and_the_next_pass_memory() {
        between_leak_and_pass::<MemoryStore>();
    }
}
