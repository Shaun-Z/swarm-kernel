//! What `driver.lease` selects (SPEC §7.1), and what it costs. The selection looks at each
//! message once. Beside it runs the one that looks at everything again after each lease, over
//! random Swarms: leases, lost ones, their order and the log have to be the same.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{MemberId, SwarmId};
    use swarm_kernel_core::traits::{OutboxStore as _, PolicyRecord, policy_digest};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    const DRIVERS: [(&str, &str, u64); 2] = [
        ("driver_a", "drv_0123456789ABCDEFGHJKMNPQRS", 1),
        ("driver_b", "drv_1123456789ABCDEFGHJKMNPQRS", 2),
    ];
    const CONFIGURED: [&str; 4] = ["a", "b", "c", "d"];
    /// Each below the one before it, or below one that is configured.
    const GENERATED: [&str; 4] = ["k1", "k2", "k3", "k4"];
    const POOLS: [Option<&str>; 3] = [Some("one"), Some("two"), None];

    /// SplitMix64, so that every run makes the same Swarms.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let of = u64::try_from(n).unwrap();
            usize::try_from((z ^ (z >> 31)).checked_rem(of).unwrap()).unwrap()
        }

        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }

        fn of<'a, T>(&mut self, all: &'a [T]) -> &'a T {
            &all[self.below(all.len())]
        }
    }

    /// The members of both Swarms.
    fn everybody() -> Vec<(&'static str, &'static str, String)> {
        (CONFIGURED.iter().chain(&GENERATED).map(|m| (SWARM, *m)))
            .chain((CONFIGURED.iter().chain(&GENERATED)).map(|m| (OTHER, *m)))
            .enumerate()
            .map(|(n, (swarm, m))| {
                let n = char::from(b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[n]);
                (swarm, m, format!("sess_0{n}23456789ABCDEFGHJKMNPQRS"))
            })
            .collect()
    }

    fn grants(rng: &mut Rng) -> Value {
        match rng.below(8) {
            0 => json!([]),
            1 => json!([{"capability": "team.message", "scope": ["a", "k1", "k3"]}]),
            _ => json!([{"capability": "team.message", "scope": "*"}]),
        }
    }

    fn policy(rng: &mut Rng) -> Value {
        let kept = |m: &&str| *m != "d";
        let all = !rng.one_in(6);
        let members: Vec<Value> = (CONFIGURED.iter().filter(|m| all || kept(m)))
            .map(|m| {
                let mut row = json!({"member_id": m, "role_id": format!("r{}", rng.below(3))});
                if let Some(pool) = rng.of(&POOLS) {
                    row["pool"] = json!(pool);
                }
                row
            })
            .collect();
        let roles = [0, 1, 2].map(|n| json!({"role_id": format!("r{n}"), "grants": grants(rng)}));
        json!({"format": 2, "members": members, "roles": roles,
            "concurrency": {"pools": {"one": 1 + rng.below(2), "two": 1 + rng.below(4)},
                "expiry_minutes": 30}})
    }

    /// They have the same names in both Swarms, and other rights and pools.
    fn generated(rng: &mut Rng, swarm: &str) -> Vec<Value> {
        let mut above = (*rng.of(&CONFIGURED), 0);
        GENERATED
            .iter()
            .map(|m| {
                if rng.one_in(3) {
                    above = (*rng.of(&CONFIGURED), 0);
                }
                let mut row = json!({"swarm_id": swarm, "member_id": m,
                    "parent_member_id": above.0, "depth": above.1 + 1, "state": "active",
                    "activated_epoch": 1, "grants": grants(rng)});
                if let Some(pool) = rng.of(&POOLS) {
                    row["pool"] = json!(pool);
                }
                above = (m, above.1 + 1);
                row
            })
            .collect()
    }

    fn fixture(rng: &mut Rng) -> Value {
        let mut lineage = generated(rng, SWARM);
        lineage.extend(generated(rng, OTHER));
        let sessions: Vec<Value> = everybody()
            .iter()
            .map(|(swarm, m, id)| {
                let driver = DRIVERS[usize::from(rng.one_in(5))].1;
                json!({"swarm_id": swarm, "session_id": id, "member_id": m,
                    "driver_id": driver, "epoch": 1})
            })
            .collect();
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM, OTHER], "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability"]})
        };
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(rng),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER]},
                "driver_a": driver(DRIVERS[0].1),
                "driver_b": driver(DRIVERS[1].1)},
            "authority": {SWARM: kernel, OTHER: kernel},
            "sessions": sessions,
            "lineage": lineage
        })
    }

    struct Run<S: FixtureStore> {
        h: Harness<S>,
        /// Open leases: the driver, the delivery and its epoch.
        leases: Vec<(&'static str, Value, Value)>,
        n: usize,
        /// The kernel is started again on the way.
        restarts: bool,
        /// The second driver declares another kind than its sessions have.
        other_kind: bool,
    }

    impl<S: FixtureStore> Run<S> {
        fn new(rng: &mut Rng) -> Self {
            let mut this = Self {
                h: authority_harness::<S>(&fixture(rng)).unwrap(),
                leases: vec![],
                n: 0,
                restarts: rng.one_in(3),
                other_kind: rng.one_in(3),
            };
            this.commit(OTHER, 1, policy(rng));
            this.attach();
            this
        }

        fn call(&mut self, who: &str, method: &str, p: &Value) -> Response {
            let on = DRIVERS.iter().find(|d| d.0 == who).unwrap().2;
            let c = self.h.caller(who).unwrap().on(ConnectionId(on));
            self.h.call(&c, method, p)
        }

        fn next(&mut self) -> usize {
            self.n += 1;
            self.n
        }

        fn attach(&mut self) {
            self.h.service.selection_test.compare = true;
            for swarm in [SWARM, OTHER] {
                for (who, ..) in DRIVERS {
                    let n = self.next();
                    let other = self.other_kind && who == DRIVERS[1].0;
                    let kind = if other { "other" } else { "paseo" };
                    let p = json!({"swarm_id": swarm, "worker_generation": n,
                        "binding_kinds": [kind], "operation_id": format!("attach-{n}")});
                    let r = self.call(who, "driver.attach", &p);
                    assert!(r.ok().is_some(), "{r:?}");
                }
            }
        }

        fn commit(&mut self, swarm: &str, revision: u64, policy: Value) {
            let policy = serde_json::to_vec(&policy).unwrap();
            let record = PolicyRecord {
                swarm: swarm.parse().unwrap(),
                revision,
                digest: format!("sha256:{:064}", 0),
                policy_digest: policy_digest(&policy),
                policy,
                committed_at: swarm_kernel_core::traits::WallMs(NOW),
            };
            self.h.service.store_mut().seed_policy(record).unwrap();
        }

        /// The driver of the current session, if the member has one.
        fn owner(&self, swarm: &str, member: &str) -> Option<&'static str> {
            let s = (self.h.service.store())
                .current_session(&swarm.parse().unwrap(), &MemberId::parse(member).unwrap())
                .unwrap()?;
            let id = s.owner.driver()?.to_string();
            DRIVERS.iter().find(|d| d.1 == id).map(|d| d.0)
        }

        fn send(&mut self, rng: &mut Rng) {
            let all = everybody();
            let (swarm, from, id) = rng.of(&all);
            let to = rng.of(&all).1;
            let Some(who) = self.owner(swarm, from) else {
                return;
            };
            let long = if rng.one_in(5) { 3_000 } else { 1 };
            let p = json!({"swarm_id": swarm, "from": {"session_id": id, "epoch": 1}, "to": to,
                "thread_id": format!("t{}", rng.below(3)), "summary": "s", "body": "b".repeat(long),
                "idempotency_key": format!("k{}", self.next())});
            // Some may not write to each other, and some are gone.
            let _ = self.call(who, "message.send", &p);
        }

        fn lease(&mut self, rng: &mut Rng) {
            let who = DRIVERS[usize::from(rng.one_in(4))].0;
            let r = self.call(who, "driver.lease", &json!({"max": 1 + rng.below(8)}));
            let leases = r.ok().unwrap_or_else(|| panic!("{r:?}"))["leases"].clone();
            for l in leases.as_array().unwrap() {
                let (id, epoch) = (l["delivery_id"].clone(), l["lease_epoch"].clone());
                assert!(!id.is_null() && !epoch.is_null(), "{l}");
                self.leases.push((who, id, epoch));
            }
        }

        fn report(&mut self, rng: &mut Rng) {
            if self.leases.is_empty() {
                return;
            }
            let (who, id, epoch) = self.leases.remove(rng.below(self.leases.len()));
            let outcome = match rng.below(6) {
                0 | 1 => json!({"kind": "refused", "retryable": true}),
                2 => json!({"kind": "refused", "retryable": false}),
                3 => json!({"kind": "uncertain"}),
                _ => json!({"kind": "handed_off"}),
            };
            let p = json!({"delivery_id": id, "lease_epoch": epoch, "outcome": outcome});
            let _ = self.call(who, "driver.report", &p);
        }

        /// Something else that a selection depends on.
        fn change(&mut self, rng: &mut Rng) {
            let all = everybody();
            let (swarm, member, id) = rng.of(&all);
            let session = json!({"session_id": id, "epoch": 1});
            let n = self.next();
            match rng.below(9) {
                0 => {
                    let p = policy(rng);
                    let of: SwarmId = swarm.parse().unwrap();
                    let old = self.h.service.store().policy(&of).unwrap().unwrap();
                    self.commit(swarm, old.revision + 1, p);
                }
                1..=3 => {
                    if let Some(who) = self.owner(swarm, member) {
                        let state = rng.of(&[
                            "idle",
                            "idle",
                            "running",
                            "awaiting_permission",
                            "initializing",
                        ]);
                        let p = json!({"sessions": [{"session": session, "state": state}]});
                        let _ = self.call(who, "driver.occupancy", &p);
                    }
                }
                4 => {
                    if let Some(who) = self.owner(swarm, member) {
                        let p = json!({"swarm_id": swarm, "session": session, "state": "unavailable",
                            "report_id": format!("turn-{n}"), "reason": "overloaded",
                            "retry_after_ms": 60_000});
                        let _ = self.call(who, "driver.availability", &p);
                    }
                }
                // Written without its event, which the check at a start would refuse.
                5 if !self.restarts => {
                    let key = (swarm.parse().unwrap(), MemberId::parse(member).unwrap());
                    let store = self.h.service.store_mut();
                    if let Some(mut s) = store.current_session(&key.0, &key.1).unwrap()
                        && s.ended.is_none()
                    {
                        s.suspended = if s.suspended.is_some() { None } else { Some(1) };
                        FixtureStore::seed_session(store, s).unwrap();
                    }
                }
                6 if rng.one_in(3) => {
                    if let Some(who) = self.owner(swarm, member) {
                        let p = json!({"swarm_id": swarm, "session": session, "reason": "exited",
                            "operation_id": format!("end-{n}")});
                        let _ = self.call(who, "session.end", &p);
                    }
                }
                7 => self.h.clock.advance(MINUTE * (1 + rng.below(12) as u64)),
                _ => {
                    self.h.tick().unwrap();
                }
            }
        }
    }

    /// What was met over many Swarms, and how many selections were compared.
    fn walk<S: FixtureStore>(seed: u64, swarms: usize) -> (BTreeMap<&'static str, u64>, u64) {
        let mut rng = Rng(seed);
        let mut met = BTreeMap::new();
        let mut compared = 0;
        let mut add = |h: &Harness<S>| {
            for (what, n) in &h.service.selection_test.met {
                *met.entry(*what).or_default() += n;
            }
            compared += h.service.selection_test.compared;
        };
        for _ in 0..swarms {
            let mut run = Run::<S>::new(&mut rng);
            for step in 0..60 {
                match rng.below(10) {
                    0..=4 => (0..4).for_each(|_| run.send(&mut rng)),
                    5 | 6 => run.lease(&mut rng),
                    7 => run.report(&mut rng),
                    _ => run.change(&mut rng),
                }
                // A kernel whose frames are smaller than when the messages came.
                if step == 40 && run.restarts {
                    add(&run.h);
                    run.h = run.h.restart_with(|c| c.max_frame = 2_000).unwrap();
                    run.attach();
                }
            }
            add(&run.h);
        }
        println!("{compared} compared, met {met:?}");
        (met, compared)
    }

    fn proves((met, compared): (BTreeMap<&'static str, u64>, u64)) {
        assert!(compared > 300, "{compared}");
        for what in [
            "leased",
            "a second sender's",
            "another swarm's",
            "no session",
            "another driver",
            "another kind",
            "no slot",
            "no slot after a lease",
            "cannot work",
            "one probe",
            "waits",
            "lost",
            "too large",
        ] {
            assert!(met.get(what).is_some_and(|n| *n >= 5), "{what}: {met:?}");
        }
    }

    #[test]
    fn it_selects_what_the_old_selection_did_memory() {
        proves(walk::<MemoryStore>(7, 150));
    }

    #[test]
    fn it_selects_what_the_old_selection_did_sqlite() {
        proves(walk::<SqliteStore>(11, 60));
    }

    const WIDE: usize = 512;

    fn wide(n: usize) -> String {
        format!("m{n:04}")
    }

    fn wide_session(n: usize) -> String {
        let d = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let (a, b) = (char::from(d[n / 32]), char::from(d[n % 32]));
        format!("sess_0{a}{b}3456789ABCDEFGHJKMNPQRS")
    }

    /// The largest Swarm: half of the members are generated ones. The first half of the
    /// configured members, with the parent of all generated ones, is in the role `r0`.
    fn wide_policy(first: &Value) -> Value {
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        let members: Vec<Value> = (0..WIDE / 2)
            .map(|n| json!({"member_id": wide(n), "role_id": if n < 128 { "r0" } else { "r1" }}))
            .collect();
        json!({"format": 2, "members": members, "roles": [
                {"role_id": "r0", "grants": first}, {"role_id": "r1", "grants": any}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}})
    }

    /// `messages` wait, spread over all members, no two of the same pair.
    fn wide_run(messages: usize) -> Run<MemoryStore> {
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        let mut f = fixture(&mut Rng(1));
        f["policy"] = wide_policy(&any);
        f["lineage"] = (WIDE / 2..WIDE)
            .map(|n| {
                json!({"member_id": wide(n), "parent_member_id": wide(1), "depth": 1,
                "state": "active", "activated_epoch": 1, "grants": any})
            })
            .collect();
        f["sessions"] = (0..WIDE)
            .map(|n| {
                json!({"swarm_id": SWARM, "session_id": wide_session(n), "member_id": wide(n),
                "driver_id": DRIVERS[0].1, "epoch": 1})
            })
            .collect();
        let mut run = Run {
            h: authority_harness::<MemoryStore>(&f).unwrap(),
            leases: vec![],
            n: 0,
            restarts: false,
            other_kind: false,
        };
        run.commit(OTHER, 1, wide_policy(&any));
        run.attach();
        for i in 0..messages {
            let (from, to) = (i % WIDE, (i + 1 + i / WIDE) % WIDE);
            let p = json!({"swarm_id": SWARM, "to": wide(to), "thread_id": "t", "summary": "s",
                "from": {"session_id": wide_session(from), "epoch": 1}, "body": "b",
                "idempotency_key": format!("k{i}")});
            let r = run.call(DRIVERS[0].0, "message.send", &p);
            assert!(r.ok().is_some(), "{r:?}");
        }
        run
    }

    /// The work of one `driver.lease` for 64 messages: how often a sender was asked about, and how
    /// often the members were copied for that. And how many messages ended without a lease.
    fn work(run: &mut Run<MemoryStore>) -> (u64, u64, u64) {
        let queued = |run: &Run<MemoryStore>| {
            let open = [DeliveryState::Queued];
            let swarm = SWARM.parse().unwrap();
            (run.h
                .service
                .store()
                .deliveries_open(&swarm, &open)
                .unwrap())
            .len() as u64
        };
        let before = queued(run);
        run.h.service.selection_test.compare = false;
        run.h.service.selection_test.take_work();
        let r = run.call(DRIVERS[0].0, "driver.lease", &json!({"max": 64}));
        assert_eq!(r.ok().unwrap()["leases"].as_array().unwrap().len(), 64);
        let (asked, copied) = run.h.service.selection_test.take_work();
        (asked, copied, before - queued(run) - 64)
    }

    /// A lease looks at a message once, and again only when it gives it out. So the largest Swarm
    /// needs no more work for 64 leases than one question for each recipient, two for each lease,
    /// and one for each message that is lost.
    #[test]
    fn the_work_does_not_grow_with_the_square() {
        let all = WIDE as u64;
        for messages in [WIDE, 1_000] {
            let mut run = wide_run(messages);
            let (asked, copied, lost) = work(&mut run);
            assert_eq!(lost, 0);
            assert!(asked <= all + 2 * 64, "{messages}: {asked}");
            assert!(copied <= 4, "{messages}: {copied}");
        }
        // Half of the senders, and more, may not write any more.
        let mut run = wide_run(1_000);
        run.commit(SWARM, 2, wide_policy(&json!([])));
        let (asked, copied, lost) = work(&mut run);
        assert!(lost > 200, "{lost}");
        assert!(asked <= all + 2 * 64 + lost, "{asked}, {lost} lost");
        assert!(copied <= 4, "{copied}, {lost} lost");
        println!("{asked} questions, {copied} copies, {lost} lost");
    }
}
