//! H1-GROWTH-3 (verifier): a timer pass that looks only at some of the Swarms one by one does
//! what a pass that looks at every Swarm does (SPEC §15.11 allows a delay only for damage that
//! no write announces).
//!
//! Two kernels get the same requests, clock and faults. Before each pass of the second one
//! another process commits a change without an effect, so that this pass looks at every Swarm.
//! After each pass both ledgers and all events are the same.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{Actor, Clock as _, PrincipalStore as _};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore as _;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    /// More than have their turn in every pass. Requests concern only the first ones.
    const SWARMS: usize = 24;
    const USED: u64 = 6;

    fn ids() -> Vec<String> {
        let others = (1..SWARMS).map(|i| format!("swarm_00{i:024}"));
        others.chain([SWARM.to_owned()]).collect()
    }

    /// `lead` and `bob` of each Swarm have a session. Generated members need an approval in
    /// every other Swarm.
    fn world() -> Prepared {
        let ids = ids();
        let mut sessions = Vec::new();
        for (n, swarm) in ids.iter().enumerate() {
            for (m, member) in ["lead", "bob"].into_iter().enumerate() {
                sessions.push(json!({"session_id": session(n, m), "member_id": member,
                    "swarm_id": swarm, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{member}-{n}")}}));
            }
        }
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let authority: serde_json::Map<_, _> =
            ids.iter().map(|id| (id.clone(), kernel.clone())).collect();
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "w", "pool": "p"},
                    {"member_id": "bob", "role_id": "w", "pool": "p"}],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 2,
                    "max_depth": 2, "allowed_pools": ["p"], "out_of_policy": "propose"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": ids,
                    "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": ids, "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": authority,
            "sessions": sessions
        }))
        .unwrap();
        let sql = format!(
            "INSERT INTO policies SELECT s.swarm_id, p.revision, p.digest, p.policy_digest,
                 p.policy, p.committed_at, p.committed_by
             FROM swarms s JOIN policies p ON p.swarm_id = '{SWARM}'
             WHERE s.swarm_id != '{SWARM}'"
        );
        assert_eq!(ledger(&h).execute(&sql, []).unwrap(), SWARMS - 1);
        h.service.store_mut().seed_switches().unwrap();
        h.prepared().unwrap()
    }

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 10 + member)
    }

    fn ledger(h: &H) -> Connection {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        Connection::open(file).unwrap()
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % n
        }
    }

    /// One of the two kernels.
    struct Side {
        h: H,
        /// Every pass looks at every Swarm.
        all: bool,
        other: Connection,
        steps: Arc<AtomicU64>,
    }

    impl Side {
        fn new(ready: &Prepared, all: bool) -> Self {
            let mut h = ready.copy().unwrap();
            // A copy has random numbers of its own. These two have the same.
            let dir = h.service.store().dir().unwrap().to_owned();
            let mut store = SqliteStore::open(&dir, h.faults.clone()).unwrap();
            store.act_as(Actor::Kernel);
            let random = Arc::new(SeededRandom::new(1));
            h.service = (h.service).copy_over(store, h.clock.clone(), random, h.faults.clone());
            let steps = h.service.store_mut().count_steps().unwrap();
            let mut side = Self {
                other: ledger(&h),
                h,
                all,
                steps,
            };
            for (n, swarm) in ids().iter().enumerate() {
                let p = json!({"swarm_id": swarm, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("att{n}")});
                assert!(side.call("driver", "driver.attach", &p).1.is_ok());
            }
            side
        }

        /// The bytes of the answer, its result and its events.
        fn call(&mut self, who: &str, method: &str, p: &Value) -> (String, Result<Value, String>) {
            let mut c = self.h.caller(who).unwrap().on(ConnectionId(1));
            c.extension = who == "operator";
            if method == "member.approve" {
                self.h.approve(who, method, p).unwrap();
            }
            let r = self.h.call(&c, method, p);
            let said = format!("{} {:?}", String::from_utf8_lossy(&r.raw), r.events);
            let result = match r.ok() {
                Some(result) => Ok(Value::Object(result.clone())),
                None => Err(r.code().unwrap().to_owned()),
            };
            (said, result)
        }

        /// How long it is to the first deadline of a kind.
        fn next_deadline(&self, r: &mut Random) -> Option<u64> {
            let sql = [
                "SELECT min(expires_at) FROM deliveries WHERE state = 'queued' AND expires_at > ?1",
                "SELECT min(expires_at) FROM intents WHERE state IN ('pending', 'dispatching')
                     AND expires_at > ?1",
                "SELECT min(admitted_at + 900000) FROM lineage WHERE state = 'admitted'
                     AND admitted_at + 900000 > ?1",
                "SELECT min(expires_at) FROM proposals WHERE state = 'pending' AND expires_at > ?1",
            ][r.below(4) as usize];
            let now = i64::try_from(self.h.clock.wall().0).unwrap();
            let at: Option<i64> = self.other.query_row(sql, [now], |r| r.get(0)).unwrap();
            at.map(|at| u64::try_from(at - now).unwrap())
        }

        /// The events of a pass, and its steps.
        fn pass(&mut self) -> (String, u64) {
            if self.all {
                // SQLite writes nothing when a row gets the value that it has.
                let sql = "INSERT INTO meta (key, value) VALUES ('verifier', '1')
                    ON CONFLICT (key) DO UPDATE SET value = value + 1";
                assert_eq!(self.other.execute(sql, []).unwrap(), 1);
            }
            self.steps.store(0, Ordering::Relaxed);
            let events = self.h.tick().unwrap();
            let notes = self.h.take_notes();
            let steps = self.steps.load(Ordering::Relaxed);
            (format!("{events:?} {notes:?}"), steps)
        }
    }

    /// What the test knows from the answers.
    #[derive(Default)]
    struct Known {
        sessions: BTreeMap<(usize, String), String>,
        proposals: Vec<(usize, Value, Value)>,
        intents: Vec<(usize, Value)>,
        leases: Vec<Value>,
    }

    /// One request. `None` when there is nothing to ask for.
    fn request(
        r: &mut Random,
        known: &mut Known,
        op: usize,
    ) -> Option<(&'static str, String, Value)> {
        let ids = ids();
        let n = r.below(USED) as usize;
        let swarm = &ids[n];
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let lead = json!({"session_id": session(n, 0), "epoch": 1});
        let id = format!("o{op}");
        let some = |r: &mut Random, len: usize| (len > 0).then(|| r.below(len as u64) as usize);
        let (who, method, p) = match r.below(14) {
            0 | 1 => {
                let to = ["bob", "g0", "g1"][r.below(3) as usize];
                let p = json!({"swarm_id": swarm, "from": lead, "to": to, "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": id});
                ("driver", "message.send", p)
            }
            2..=4 => {
                // Below `g0` sometimes, so that an end reaches a member below.
                let below = known.sessions.get(&(n, "g0".to_owned()));
                let parent = match below {
                    Some(s) if r.below(2) == 0 => json!({"session_id": s, "epoch": 1}),
                    _ => lead,
                };
                let member = format!("g{}", r.below(5));
                let p = json!({"swarm_id": swarm, "parent": parent, "member_id": member,
                    "binding_kind": "paseo", "pool": "p", "grants": [], "replay_key": id,
                    "request_digest": digest("a"), "launch_digest": digest("b"),
                    "prompt_digest": digest("c"), "operation_id": id});
                ("driver", "member.spawn", p)
            }
            5 | 12 | 13 => ("driver", "driver.intents", json!({"swarm_id": swarm})),
            6 | 7 => {
                let i = some(r, known.intents.len())?;
                let (n, intent) = known.intents.swap_remove(i);
                let member = intent["member_id"].clone();
                if intent["kind"] == "create" && r.below(4) > 0 {
                    let handle = format!("h{op}");
                    let p = json!({"swarm_id": ids[n], "member_id": member, "operation_id": id,
                        "intent_id": intent["intent_id"],
                        "binding": {"kind": "paseo", "handle": handle}});
                    ("driver", "session.bind", p)
                } else {
                    let evidence = ["done", "refused", "unknown"][r.below(3) as usize];
                    let entry = json!({"intent_id": intent["intent_id"],
                        "lease_epoch": intent["lease_epoch"], "evidence": evidence});
                    let p = json!({"sessions": [], "deliveries": [], "intents": [entry]});
                    ("driver", "driver.reconcile", p)
                }
            }
            8 => {
                let p = json!({"swarm_id": swarm, "scope": "one",
                    "target_member_id": format!("g{}", r.below(3)), "actor": lead,
                    "operation_id": id});
                ("driver", "member.terminate", p)
            }
            9 => {
                let i = some(r, known.proposals.len())?;
                let (n, proposal, digest) = known.proposals.swap_remove(i);
                let mut p =
                    json!({"swarm_id": ids[n], "proposal_id": proposal, "operation_id": id});
                if r.below(2) == 0 {
                    ("operator", "member.reject", p)
                } else {
                    p["proposal_digest"] = digest;
                    ("operator", "member.approve", p)
                }
            }
            10 => ("driver", "driver.lease", json!({"max": 3})),
            _ => {
                let i = some(r, known.leases.len())?;
                let l = known.leases.swap_remove(i);
                let kind = ["handed_off", "not_attempted"][r.below(2) as usize];
                let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                    "outcome": {"kind": kind}});
                ("driver", "driver.report", p)
            }
        };
        Some((method, who.to_owned(), p))
    }

    fn learn(known: &mut Known, method: &str, p: &Value, result: &Value) {
        let swarm = |v: &Value| ids().iter().position(|id| v["swarm_id"] == **id);
        match method {
            "member.spawn" if result.get("proposal").is_some() => {
                let id = result["proposal"]["proposal_id"].clone();
                let digest = result["proposal"]["proposal_digest"].clone();
                known.proposals.push((swarm(p).unwrap(), id, digest));
            }
            "driver.intents" => {
                for i in result["intents"].as_array().into_iter().flatten() {
                    known.intents.push((swarm(p).unwrap(), i.clone()));
                }
            }
            "session.bind" => {
                if let Some(s) = result["session_id"].as_str() {
                    let member = p["member_id"].as_str().unwrap().to_owned();
                    known
                        .sessions
                        .insert((swarm(p).unwrap(), member), s.to_owned());
                }
            }
            "driver.lease" => {
                let leases = result["leases"].as_array().into_iter().flatten();
                known.leases.extend(leases.cloned());
            }
            _ => {}
        }
    }

    /// The methods that were answered with a result, and how many changes the passes made.
    fn run(ready: &Prepared, seed: u64) -> (BTreeMap<String, u32>, u32, bool) {
        let mut r = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut sides = [Side::new(ready, false), Side::new(ready, true)];
        let (mut known, mut done) = (Known::default(), BTreeMap::new());
        let (mut changes, mut spared) = (0, false);
        for op in 0..160 {
            let asked = request(&mut r, &mut known, op);
            if let Some((method, who, p)) = asked {
                let [one, two] = [0, 1].map(|i| sides[i].call(&who, method, &p));
                assert_eq!(one.0, two.0, "seed {seed}, {op}: {method} {p}");
                if let Ok(result) = one.1 {
                    learn(&mut known, method, &p, &result);
                    *done.entry(method.to_owned()).or_insert(0) += 1;
                }
            }
            // Sometimes a member ends in the ledger, by a command of the operator.
            if r.below(12) == 0 {
                let sql = format!(
                    "UPDATE lineage SET state = 'terminated', terminated_at = {NOW},
                         terminated_reason = 'terminated', terminated_by = 'operator'
                     WHERE member_id = 'g0' AND state = 'active' AND swarm_id = '{}'",
                    ids()[r.below(USED) as usize]
                );
                for side in &sides {
                    side.other.execute(&sql, []).unwrap();
                }
            }
            if r.below(10) == 0 {
                let times = r.below(3) as u32 + 1;
                for side in &mut sides {
                    side.h.faults.arm(points::LIFECYCLE, times);
                }
            }
            let mut steps: Vec<u64> = (0..r.below(3))
                .map(|_| match r.below(40) {
                    0 => 31 * MINUTE,
                    1 => 6 * MINUTE,
                    2 | 3 => MINUTE,
                    n => 100 * (n % 3),
                })
                .collect();
            // Or to just before a deadline, and then on in small steps: a pass after a long time
            // looks at every Swarm in any case.
            if r.below(14) == 0
                && let Some(ms) = sides[1].next_deadline(&mut r)
            {
                steps = vec![ms.saturating_sub(150), 100, 100, 100, 100];
            }
            for ms in steps {
                let before = sides[1].h.service.store().snapshot_text();
                let [one, two] = [0, 1].map(|i| {
                    sides[i].h.clock.advance(ms);
                    sides[i].pass()
                });
                let [a, b] = [0, 1].map(|i| sides[i].h.service.store().snapshot_text());
                assert_eq!(a, b, "seed {seed}, {op}: the ledgers");
                assert_eq!(one.0, two.0, "seed {seed}, {op}: the events");
                changes += u32::from(b != before);
                spared |= one.1 < two.1;
            }
            for side in &mut sides {
                side.h.faults.disarm(points::LIFECYCLE);
            }
        }
        (done, changes, spared)
    }

    #[test]
    fn a_pass_does_what_a_look_at_every_swarm_does() {
        let ready = world();
        let seeds = std::env::var("SEEDS").map_or(16, |s| s.parse().unwrap());
        let next = AtomicU64::new(1);
        let all = std::sync::Mutex::new((BTreeMap::new(), 0, 0));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    loop {
                        let seed = next.fetch_add(1, Ordering::Relaxed);
                        if seed > seeds {
                            break;
                        }
                        let (done, changes, spared) = run(&ready, seed);
                        let mut all = all.lock().unwrap();
                        for (method, n) in done {
                            *all.0.entry(method).or_insert(0) += n;
                        }
                        all.1 += changes;
                        all.2 += u64::from(spared);
                    }
                });
            }
        });
        let (done, changes, spared) = all.into_inner().unwrap();
        println!("{done:?}, {changes} passes with a change, {spared} spared a look");
        // Controls: every request was answered, the passes did something, and one kernel looked
        // at fewer Swarms than the other.
        assert_eq!(done.len(), 10, "{done:?}");
        assert!(u64::from(changes) > seeds * 2, "{changes}");
        assert_eq!(spared, seeds);
    }
}
