//! H1-7 part 2, by the verifier: what the kernel does not do for a `native` Swarm, and how
//! every lease from before a restart ends (SPEC §7.1, §14.2). Without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use swarm_kernel_core::authority::Authority;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_core::traits::{PrincipalStore as _, WallMs};
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::ClientRole;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    /// A Swarm that this kernel does not have.
    const OTHER: &str = "swarm_7123456789ABCDEFGHJKMNPQRS";

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MEMBERS: [(&str, &str, &str); 4] = [
        ("lead", "sess_0123456789ABCDEFGHJKMNPQRS", DRV_A),
        ("alice", "sess_1123456789ABCDEFGHJKMNPQRS", DRV_A),
        ("bob", "sess_2123456789ABCDEFGHJKMNPQRS", DRV_B),
        ("carol", "sess_3123456789ABCDEFGHJKMNPQRS", DRV_B),
    ];

    /// A leases without `idempotent_deliver`, B with it.
    struct World<S: FixtureStore> {
        h: Harness<S>,
        ops: u32,
        /// The connection of each driver; a new one after a restart.
        at: u64,
    }

    impl<S: FixtureStore> World<S> {
        fn new() -> Self {
            let member = |(m, _, _)| json!({"member_id": m, "role_id": "boss", "pool": "p"});
            let session =
                |(m, s, d)| json!({"session_id": s, "member_id": m, "driver_id": d, "epoch": 1});
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "boss",
                        "grants": [{"capability": "team.message", "scope": "*"}]}],
                    "members": MEMBERS.map(member),
                    "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo"]},
                    "a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]},
                    "b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle", "availability",
                            "idempotent_deliver"]}},
                "sessions": MEMBERS.map(session),
            }))
            .expect("harness");
            let mut w = Self { h, ops: 0, at: 1 };
            w.attach("a");
            w.attach("b");
            w
        }

        fn op(&mut self) -> String {
            self.ops = self.ops.saturating_add(1);
            format!("op-{}", self.ops)
        }

        fn who(&self, who: &str) -> Caller {
            let n = self
                .at
                .saturating_mul(2)
                .saturating_add(u64::from(who == "b"));
            self.h.caller(who).expect("caller").on(ConnectionId(n))
        }

        fn ask(&mut self, who: &str, m: &str, p: &Value) -> Response {
            let c = self.who(who);
            self.h.call(&c, m, p)
        }

        fn attach(&mut self, who: &str) -> Response {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": self.op()});
            self.ask(who, "driver.attach", &p)
        }

        fn send(&mut self, from: usize, to: usize) -> Response {
            let (Some((_, s, d)), Some((to, _, _))) = (MEMBERS.get(from), MEMBERS.get(to)) else {
                panic!("member")
            };
            let p = json!({"swarm_id": SWARM, "from": {"session_id": s, "epoch": 1}, "to": to,
                "thread_id": "t", "summary": "s", "body": "x", "idempotency_key": self.op()});
            self.ask(if *d == DRV_A { "a" } else { "b" }, "message.send", &p)
        }

        fn lease(&mut self, who: &str, max: u64) -> Vec<(String, u64)> {
            let r = self.ask(who, "driver.lease", &json!({"max": max}));
            let Some(r) = r.ok() else { return Vec::new() };
            let all = r["leases"].as_array().expect("leases").iter();
            all.map(|l| {
                let id = l["delivery_id"].as_str().expect("id").to_owned();
                (id, l["lease_epoch"].as_u64().expect("epoch"))
            })
            .collect()
        }

        fn state(&self, id: &str) -> (DeliveryState, bool) {
            let id: DeliveryId = id.parse().expect("id");
            let s = self.h.status(&id).expect("stored");
            (s.state, s.outcome_unknown)
        }

        fn restart(mut self) -> Self {
            self.h = self.h.restart().expect("restart");
            self.at = self.at.saturating_add(1);
            self
        }
    }

    fn error(r: &Response) -> (String, String) {
        let v: Value = serde_json::from_slice(&r.raw).expect("json");
        let get = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        (get(&v["error"]["code"]), get(&v["error"]["data"]["reason"]))
    }

    // ------------------------------------------------------------ a `native` Swarm

    /// What a driver may ask, on a Swarm that the host has. `None`: answers without a refusal,
    /// and gives nothing.
    fn requests(
        w: &mut World<impl FixtureStore>,
        dispatched: &str,
        queued: &str,
    ) -> Vec<(&'static str, Value, Option<&'static str>)> {
        const NOT: Option<&str> = Some("not_kernel_authority");
        let alice = json!({"session_id": MEMBERS[1].1, "epoch": 1});
        let digest = format!("sha256:{}", "aa".repeat(32));
        let intent = "int_7123456789ABCDEFGHJKMNPQRS";
        let sw = json!(SWARM);
        vec![
            (
                "session.bind",
                json!({"swarm_id": sw, "member_id": "alice",
                "binding": {"kind": "paseo", "handle": "x"}, "operation_id": w.op()}),
                NOT,
            ),
            (
                "message.send",
                json!({"swarm_id": sw, "from": alice, "to": "bob", "thread_id": "t",
                "summary": "s", "body": "x", "idempotency_key": w.op()}),
                NOT,
            ),
            (
                "message.list",
                json!({"swarm_id": sw, "viewer": alice}),
                NOT,
            ),
            (
                "message.get",
                json!({"message_id": {"swarm_id": sw, "origin_node": w.h.node.to_string(),
                "origin_seq": 1}, "viewer": alice}),
                NOT,
            ),
            ("driver.lease", json!({"max": 16}), None),
            (
                "driver.report",
                json!({"delivery_id": dispatched, "lease_epoch": 1,
                "outcome": {"kind": "handed_off"}}),
                NOT,
            ),
            (
                "driver.report",
                json!({"delivery_id": queued, "lease_epoch": 1,
                "outcome": {"kind": "handed_off"}}),
                None,
            ),
            (
                "driver.reconcile",
                json!({"sessions": [{"session": alice, "state": "running"}], "deliveries": [
                {"delivery_id": dispatched, "lease_epoch": 1, "evidence": "handed_off"}]}),
                None,
            ),
            (
                "driver.occupancy",
                json!({"sessions": [{"session": alice, "state": "running"}]}),
                None,
            ),
            (
                "driver.availability",
                json!({"swarm_id": sw, "session": alice,
                "state": "unavailable", "reason": "signed_out", "report_id": w.op()}),
                NOT,
            ),
            (
                "driver.attach",
                json!({"swarm_id": sw, "worker_generation": 9,
                "binding_kinds": ["paseo"], "operation_id": w.op()}),
                NOT,
            ),
            (
                "driver.detach",
                json!({"swarm_id": sw, "end_sessions": true, "operation_id": w.op()}),
                NOT,
            ),
            ("driver.intents", json!({"swarm_id": sw}), NOT),
            (
                "driver.intent_report",
                json!({"intent_id": intent, "lease_epoch": 1,
                "outcome": {"kind": "done"}}),
                None,
            ),
            (
                "member.spawn",
                json!({"swarm_id": sw, "parent": alice, "member_id": "kid",
                "binding_kind": "paseo", "pool": "p", "grants": [], "request_digest": digest, "launch_digest": digest,
                "prompt_digest": digest, "replay_key": "k", "operation_id": w.op()}),
                NOT,
            ),
            (
                "member.terminate",
                json!({"swarm_id": sw, "scope": "one", "actor": alice,
                "target_member_id": "bob", "operation_id": w.op()}),
                NOT,
            ),
            (
                "capability.check",
                json!({"swarm_id": sw, "actor": alice,
                "capability": "web.search", "purpose": "p"}),
                NOT,
            ),
            (
                "session.end",
                json!({"swarm_id": sw, "session": alice, "reason": "lost",
                "operation_id": w.op()}),
                NOT,
            ),
            (
                "session.credential.issue",
                json!({"swarm_id": sw, "session": alice}),
                NOT,
            ),
            (
                "session.credential.revoke",
                json!({"swarm_id": sw,
                "credential_id": "cred_0123456789ABCDEFGHJKMNPQRS"}),
                None,
            ),
            (
                "operation.lookup",
                json!({"method": "session.bind", "operation_id": "none"}),
                None,
            ),
            // Which Swarms it has, and nothing else (SPEC §14.2).
            ("swarm.list", json!({}), None),
            ("swarm.status", json!({"swarm_id": sw}), None),
            ("lineage.get", json!({"swarm_id": sw}), None),
            ("intent.list", json!({"swarm_id": sw}), None),
            ("member.proposals", json!({"swarm_id": sw}), None),
        ]
    }

    fn a_native_swarm_gives_a_driver_nothing<S: FixtureStore>() {
        let (mut seen, mut wrong) = (BTreeSet::new(), Vec::new());
        // At its next start a Swarm with revision 0 and these rows is a damaged one.
        for (revision, restarts) in [(0, false), (3, false), (3, true)] {
            let case = format!("mode_revision {revision} restarts {restarts}");
            let mut w = World::<S>::new();
            assert!(w.send(1, 2).ok().is_some() && w.send(0, 1).ok().is_some());
            let sent = w.lease("a", 1);
            assert!(w.send(2, 0).ok().is_some());
            let before = w.h.service.store().swarms().expect("read").len();
            let mut native =
                w.h.service
                    .store()
                    .authority(&w.h.swarm)
                    .expect("read")
                    .expect("row");
            native.authority = Authority::Native;
            native.ext.mode_revision = revision;
            FixtureStore::seed_authority(w.h.service.store_mut(), native).expect("seed");
            if restarts {
                w = w.restart();
            }
            let dispatched = sent[0].0.clone();
            let open = |w: &World<S>| {
                let all = [DeliveryState::Queued, DeliveryState::Dispatching];
                let all =
                    w.h.service
                        .store()
                        .deliveries_open(&w.h.swarm, &all)
                        .expect("read");
                let mut all: Vec<_> = all
                    .iter()
                    .map(|d| format!("{} {:?} {}", d.delivery_id, d.status, d.lease_epoch))
                    .collect();
                all.sort();
                all
            };
            let queued = open(&w);
            let queued = queued.iter().find(|d| d.contains("Queued")).expect("one");
            let queued = queued.split(' ').next().expect("id").to_owned();
            let (rows, audit) = (open(&w), w.h.service.store().audit_len());
            for who in ["a", "b"] {
                for (m, p, want) in requests(&mut w, &dispatched, &queued) {
                    seen.insert(m);
                    let r = w.ask(who, m, &p);
                    let got = error(&r);
                    println!(
                        "{case} {who} {m}: {got:?} {}",
                        String::from_utf8_lossy(&r.raw)
                    );
                    assert_ne!(got.0, "invalid_params", "{case} {who} {m}");
                    // B never had that lease, and is not told that it exists.
                    let hidden = who == "b" && m == "driver.report";
                    if let Some(reason) = want.filter(|_| !hidden)
                        && got != ("conflict".into(), reason.into())
                    {
                        wrong.push(format!("{case} {who} {m}: {got:?}"));
                    }
                    if let Some(l) = r.ok().and_then(|r| r.get("leases")) {
                        assert_eq!(l, &json!([]), "{case} {who}");
                    }
                    assert_eq!(open(&w), rows, "{case} {who} {m}");
                }
            }
            assert_eq!(w.h.service.store().audit_len(), audit, "{case}");
            assert_eq!(w.h.service.store().swarms().expect("read").len(), before);
            // The lease from before ends with the first pass after a restart, else with its
            // time: here the ledger changed beside the kernel. Nothing leases it again.
            if !restarts {
                w.h.clock.advance(121_000);
            }
            w.h.tick().expect("tick");
            assert_eq!(
                w.state(&dispatched),
                (DeliveryState::Uncertain, true),
                "{case}"
            );
            assert!(
                w.lease("a", 16).is_empty() && w.lease("b", 16).is_empty(),
                "{case}"
            );
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        // No method of a driver is left out.
        let all = Method::ALL
            .iter()
            .filter(|m| m.allowed(ClientRole::Driver) && !m.is_extension());
        let missing: Vec<_> = all
            .map(|m| m.as_str())
            .filter(|m| !seen.contains(m))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn a_native_swarm_gives_a_driver_nothing_sqlite() {
        a_native_swarm_gives_a_driver_nothing::<SqliteStore>();
    }

    #[test]
    fn a_native_swarm_gives_a_driver_nothing_memory() {
        a_native_swarm_gives_a_driver_nothing::<MemoryStore>();
    }

    // ------------------------------------------------------------ restarts

    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.checked_rem(n).unwrap_or(0)
        }

        fn index(&mut self, n: usize) -> usize {
            usize::try_from(self.below(n as u64)).expect("small")
        }
    }

    /// What the test knows of one delivery: every lease, whose it was, and in which life of
    /// the kernel and of the attachment it was given.
    #[derive(Default)]
    struct Known {
        leases: Vec<(&'static str, u64, u64)>,
    }

    /// Random histories of two drivers with restarts, lost connections and writes that fail.
    /// After a pass without a fault no lease is left from before; a lease from before is never
    /// taken by a report; and what is leased again says that its outcome is unknown.
    fn no_lease_outlives_its_attachment<S: FixtureStore>() {
        let of = |name: &str| -> Option<u64> { std::env::var(name).ok()?.parse().ok() };
        let first = of("SEED").unwrap_or(1);
        let mut did: BTreeMap<&str, u64> = BTreeMap::new();
        for seed in first..first.saturating_add(of("WALKS").unwrap_or(25)) {
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut w = World::<S>::new();
            let mut known: BTreeMap<String, Known> = BTreeMap::new();
            // The current life of each attachment; 0 is none.
            let (mut life, mut lives) = (BTreeMap::from([("a", 1_u64), ("b", 1)]), 1_u64);
            for step in 0..60 {
                let who = if dice.below(2) == 0 { "a" } else { "b" };
                let case = format!("seed {seed} step {step} {who}");
                let faulty = dice.below(6) == 0;
                if faulty {
                    let at = [points::APPLY, points::APPLY_AFTER_CAS, points::APPLY_COMMIT];
                    let n = u32::try_from(dice.below(3))
                        .expect("small")
                        .saturating_add(1);
                    w.h.faults.arm(at[dice.index(3)], n);
                }
                let mut count = |what| {
                    let n: &mut u64 = did.entry(what).or_default();
                    *n = n.saturating_add(1);
                };
                match dice.below(12) {
                    0..=2 => {
                        let (from, to) = (dice.index(4), dice.index(4));
                        if from != to {
                            w.send(from, to);
                        }
                    }
                    3..=5 => {
                        let had: BTreeMap<String, (DeliveryState, bool)> =
                            known.keys().map(|id| (id.clone(), w.state(id))).collect();
                        for (id, epoch) in w.lease(who, dice.below(4).saturating_add(1)) {
                            let k = known.entry(id.clone()).or_default();
                            assert_ne!(life[who], 0, "{case}: leased without an attachment");
                            if !k.leases.is_empty() {
                                assert_eq!(had[&id], (DeliveryState::Queued, true), "{case} {id}");
                                count("leased again");
                            }
                            assert!(k.leases.iter().all(|l| l.1 < epoch), "{case} {id}");
                            k.leases.push((who, epoch, life[who]));
                            count("leased");
                        }
                    }
                    6 | 7 => {
                        // Any lease that was ever given, by any driver.
                        let all: Vec<_> = known
                            .iter()
                            .flat_map(|(id, k)| k.leases.iter().map(move |l| (id.clone(), *l)))
                            .collect();
                        if all.is_empty() {
                            continue;
                        }
                        let (id, (owner, epoch, of_life)) = all[dice.index(all.len())].clone();
                        let kind = ["handed_off", "uncertain"][dice.index(2)];
                        let mut outcome = json!({"kind": kind});
                        if kind == "uncertain" {
                            outcome["reason"] = json!("turn_canceled");
                        }
                        let before = w.state(&id);
                        let p =
                            json!({"delivery_id": id, "lease_epoch": epoch, "outcome": outcome});
                        let r = w.ask(who, "driver.report", &p);
                        let current = owner == who && of_life == life[who] && life[who] != 0;
                        if !current {
                            assert!(r.ok().is_none(), "{case} {id}: {r:?}");
                            assert_eq!(w.state(&id), before, "{case} {id}");
                            count("late report refused");
                        } else if r.ok().is_some() {
                            count("report taken");
                        }
                    }
                    8 => {
                        let had = life[who];
                        if had != 0 && dice.below(2) == 0 {
                            let c = w.who(who).connection.expect("connection");
                            w.h.service.connection_closed(c);
                            life.insert(who, 0);
                            count("connection lost");
                        } else if w.attach(who).ok().is_some() {
                            lives = u64::saturating_add(lives, 1);
                            life.insert(who, lives);
                            count(if had == 0 {
                                "attached"
                            } else {
                                "attached over itself"
                            });
                        }
                    }
                    9 => {
                        w = w.restart();
                        life = BTreeMap::from([("a", 0), ("b", 0)]);
                        count("restart");
                    }
                    10 => {
                        w.h.clock.advance(dice.below(150_000));
                    }
                    _ => {
                        let _ = w.h.tick();
                    }
                }
                for p in [points::APPLY, points::APPLY_AFTER_CAS, points::APPLY_COMMIT] {
                    w.h.faults.disarm(p);
                }
                if dice.below(3) == 0 {
                    w.h.tick().expect("tick");
                    for (id, k) in &known {
                        let (state, unknown) = w.state(id);
                        let last = k.leases.last().expect("a lease");
                        if state == DeliveryState::Dispatching {
                            let current = last.2 != 0 && last.2 == life[last.0];
                            assert!(current, "{case} {id}: {last:?} {life:?}");
                            count("lease goes on");
                        }
                        if last.2 != life[last.0] && state == DeliveryState::Queued {
                            assert!(unknown && last.0 == "b", "{case} {id}: {last:?}");
                            count("back in the queue");
                        }
                        if state == DeliveryState::Uncertain {
                            assert!(unknown, "{case} {id}");
                            count("uncertain");
                        }
                    }
                }
            }
        }
        println!("{did:?}");
        for what in [
            "leased again",
            "late report refused",
            "report taken",
            "connection lost",
            "attached",
            "attached over itself",
            "restart",
            "lease goes on",
            "back in the queue",
            "uncertain",
        ] {
            assert!(did.get(what).is_some_and(|n| *n > 3), "{what}: {did:?}");
        }
    }

    #[test]
    fn no_lease_outlives_its_attachment_sqlite() {
        no_lease_outlives_its_attachment::<SqliteStore>();
    }

    #[test]
    fn no_lease_outlives_its_attachment_memory() {
        no_lease_outlives_its_attachment::<MemoryStore>();
    }

    // ------------------------------------------------------------ damaged leases

    /// The table refuses such a row, so it can only come from a repair by hand or a disk. It keeps
    /// no principal alive: a leak ends, and a revocation too (SPEC §12.2).
    #[test]
    fn a_damaged_lease_stops_no_revocation() {
        for damage in [
            "holder_driver_epoch = NULL",
            "holder_attach_epoch = NULL",
            "holder_driver_epoch = NULL, holder_attach_epoch = NULL",
            "holder = NULL",
            "holder = NULL, holder_driver_epoch = NULL, holder_attach_epoch = NULL",
            "lease_open = 0",
            "lease_open = 0, holder = NULL, holder_driver_epoch = NULL, holder_attach_epoch = NULL",
        ] {
            for who in ["a", "b"] {
                for leaked in [true, false] {
                    let case = format!("{damage} {who} leaked {leaked}");
                    let mut w = World::<SqliteStore>::new();
                    // One of each: sent by A and held by B, and the other way.
                    assert!(w.send(1, 2).ok().is_some() && w.send(3, 0).ok().is_some());
                    let (a, b) = (w.lease("a", 4), w.lease("b", 4));
                    assert_eq!((a.len(), b.len()), (1, 1));
                    let file =
                        w.h.service
                            .store()
                            .dir()
                            .expect("dir")
                            .join("ledger.sqlite3");
                    let db = rusqlite::Connection::open(file).expect("open");
                    let sql = format!("UPDATE deliveries SET {damage} WHERE state = 'dispatching'");
                    assert!(db.execute(&sql, []).is_err(), "the table takes {case}");
                    db.execute_batch("PRAGMA ignore_check_constraints = 1")
                        .expect("pragma");
                    assert_eq!(db.execute(&sql, []), Ok(2), "{case}");
                    let id = w.h.principal_ref(who).expect("principal");
                    if leaked {
                        let forms = swarm_kernel_testkit::fakes::forms();
                        let store = w.h.service.store_mut();
                        let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms);
                        assert!(done.is_ok_and(|d| d.is_some()), "{case}");
                    } else {
                        assert!(w.h.service.revoke_principal(&id).is_ok(), "{case}");
                    }
                    let revoked: i64 = db
                        .query_row(
                            "SELECT count(*) FROM principals WHERE principal_id = ?1 AND
                             (revoked = 1 OR token_hash = ?2)",
                            rusqlite::params![if who == "a" { DRV_A } else { DRV_B }, [9_u8; 32]],
                            |r| r.get(0),
                        )
                        .expect("read");
                    assert_eq!(revoked, 1, "{case}");
                    // The start names the damage and serves nothing of this Swarm.
                    let rest: i64 = db
                        .query_row(
                            "SELECT count(*) FROM deliveries WHERE state = 'dispatching'",
                            [],
                            |r| r.get(0),
                        )
                        .expect("read");
                    let w = w.restart();
                    let served = w.h.service.is_served(&w.h.swarm);
                    println!("{case}: dispatching left {rest} served {served}");
                    assert!(!served || rest == 0, "{case}");
                }
            }
        }
    }

    // ------------------------------------------------------------ `viewer`

    /// `viewer` from anybody but a driver is a mistake in the request, whatever the Swarm.
    #[test]
    fn only_a_driver_sends_a_viewer() {
        let alice = json!({"session_id": MEMBERS[1].1, "epoch": 1});
        for state in ["kernel", "native", "damaged"] {
            let mut w = World::<SqliteStore>::new();
            let p = json!({"swarm_id": SWARM, "session": alice});
            let r = w.ask("a", "session.credential.issue", &p);
            let cred = r.ok().expect("issued")["credential_id"]
                .as_str()
                .expect("id")
                .to_owned();
            let mut session = Caller::session(cred.parse().expect("id"), w.h.swarm);
            session.member = None;
            let file =
                w.h.service
                    .store()
                    .dir()
                    .expect("dir")
                    .join("ledger.sqlite3");
            let db = rusqlite::Connection::open(file).expect("open");
            db.execute_batch("PRAGMA ignore_check_constraints = 1")
                .expect("pragma");
            match state {
                "native" => drop(db.execute("UPDATE swarm_authority SET authority = 'native'", [])),
                "damaged" => drop(db.execute("UPDATE swarm_authority SET authority = 'x'", [])),
                _ => {}
            }
            let op = w.h.caller("operator").expect("caller").on(ConnectionId(77));
            let op_gets = match state {
                "damaged" => "corrupt_store",
                _ => "invalid_params",
            };
            // The credential of a session counts only while the kernel has the Swarm.
            let session_gets = match state {
                "kernel" => "invalid_params",
                _ => "unauthenticated",
            };
            let session = session.on(ConnectionId(78));
            for (who, c, expected) in [
                ("operator", op, op_gets),
                ("session", session, session_gets),
            ] {
                let id = |swarm: &str| {
                    json!({"swarm_id": swarm, "origin_node": w.h.node.to_string(),
                        "origin_seq": 1})
                };
                let get = json!({"message_id": id(SWARM), "viewer": alice});
                let elsewhere = json!({"message_id": id(OTHER), "viewer": alice});
                let list = json!({"swarm_id": SWARM, "viewer": alice});
                let list_elsewhere = json!({"swarm_id": OTHER, "viewer": alice});
                for (m, p) in [("message.list", &list), ("message.get", &get)] {
                    let r = w.h.call(&c, m, p);
                    assert_eq!(error(&r).0, expected, "{state} {who} {m}");
                }
                // The shape comes before every look at the Swarm (SPEC §15.3): the answer
                // says nothing about a Swarm that is not the caller's.
                let expected = match (who, state) {
                    ("session", "native" | "damaged") => "unauthenticated",
                    _ => "invalid_params",
                };
                for (m, p) in [
                    ("message.list", &list_elsewhere),
                    ("message.get", &elsewhere),
                ] {
                    let r = w.h.call(&c, m, p);
                    assert_eq!(error(&r).0, expected, "{state} {who} {m} elsewhere");
                }
            }
        }
    }
}
