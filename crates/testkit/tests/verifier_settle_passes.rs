//! By the verifier (H1-LIMITS part 2b): connections close, Swarms are settled in steps, the timer
//! runs in slices, requests come and the disk fails, in any order and with time going on at every
//! look at the clock. Checked is what must hold in each of these orders, not a second run.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::traits::{Actor, Clock, MonoMs, PrincipalStore as _, WallMs};
    use swarm_kernel_proto::envelope::{Method, parse_params};
    use swarm_kernel_server::Event;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::pass::Next;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    /// Both serve every Swarm. The first one has the members up to `m3`.
    const DRIVERS: [&str; 2] = [
        "drv_0123456789ABCDEFGHJKMNPQRS",
        "drv_1123456789ABCDEFGHJKMNPQRS",
    ];
    const SWARMS: [&str; 3] = [
        SWARM,
        "swarm_00000000000000000000000001",
        "swarm_7123456789ABCDEFGHJKMNPQRS",
    ];
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;
    const MEMBERS: usize = 7;
    const STEPS: usize = 220;

    fn session(swarm: usize, member: usize) -> String {
        format!("sess_00{:024}", swarm * 10 + member)
    }

    fn driver_of(member: usize) -> usize {
        usize::from(member > 3)
    }

    fn world() -> H {
        let digest = &format!("sha256:{}", "b".repeat(64));
        let (mut sessions, mut intents) = (Vec::new(), Vec::new());
        for (n, swarm) in SWARMS.iter().enumerate() {
            for m in 0..MEMBERS {
                sessions.push(
                    json!({"session_id": session(n, m), "member_id": format!("m{m}"),
                    "swarm_id": swarm, "driver_id": DRIVERS[driver_of(m)], "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("{m}-{n}")}}),
                );
            }
            for i in 0..4 {
                intents.push(
                    json!({"intent_id": format!("int_0{n}{i:024}"), "kind": "create",
                    "swarm_id": swarm, "member_id": format!("n{i}"), "state": "pending",
                    "origin": "apply", "replay_key": format!("new-{i}"),
                    "expires_at_ms": NOW + (20 + 10 * i) * MINUTE,
                    "launch_digest": digest, "prompt_digest": digest}),
                );
            }
        }
        let names = (0..MEMBERS).map(|m| format!("m{m}"));
        let members: Vec<Value> = names
            .chain((0..4).map(|i| format!("n{i}")))
            .map(|m| json!({"member_id": m, "role_id": "w", "pool": "p"}))
            .collect();
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": SWARMS, "operator": OP,
                "capabilities": ["ack", "lifecycle", "availability"]})
        };
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let authority: serde_json::Map<_, _> = (SWARMS.iter())
            .map(|s| ((*s).to_owned(), kernel.clone()))
            .collect();
        let h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "m0",
                "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members, "concurrency": {"pools": {"p": 64}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": SWARMS},
                "0": driver(DRIVERS[0]), "1": driver(DRIVERS[1])},
            "authority": authority, "intents": intents, "sessions": sessions
        }))
        .expect("harness");
        for swarm in &SWARMS[1..] {
            let sql = "INSERT INTO policies SELECT ?1, revision, digest, policy_digest, policy,
                    committed_at, committed_by FROM policies WHERE swarm_id = ?2";
            assert_eq!(ledger(&h).execute(sql, [*swarm, SWARM]), Ok(1));
        }
        h
    }

    fn ledger(h: &H) -> Connection {
        let dir = h.service.store().dir().expect("dir");
        Connection::open(dir.join("ledger.sqlite3")).expect("open")
    }

    fn rows(db: &Connection, sql: &str) -> Vec<Vec<String>> {
        let mut stmt = db.prepare(sql).expect("sql");
        let width = stmt.column_count();
        let cell = |r: &rusqlite::Row<'_>, i| -> rusqlite::Result<String> {
            Ok(match r.get_ref(i)? {
                rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                other => format!("{other:?}"),
            })
        };
        stmt.query_map([], |r| (0..width).map(|i| cell(r, i)).collect())
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("row")
    }

    /// Everything that a pass could change in `swarm`.
    fn image(db: &Connection, swarm: &str) -> Vec<Vec<Vec<String>>> {
        [
            ("deliveries", "swarm", "delivery_id"),
            ("availability", "swarm_id", "member_id"),
            ("intents", "swarm_id", "intent_id"),
            ("sessions", "swarm_id", "session_id"),
            ("audit", "swarm", "id"),
        ]
        .iter()
        .map(|(table, of, by)| {
            let sql = format!("SELECT * FROM {table} WHERE {of} = '{swarm}' ORDER BY {by}");
            rows(db, &sql)
        })
        .collect()
    }

    /// Time goes on at some of the looks at it, so that slices and steps end anywhere.
    struct Goes(Arc<ManualClock>, AtomicU64);

    impl Clock for Goes {
        fn wall(&self) -> WallMs {
            self.0.wall()
        }
        fn monotonic(&self) -> MonoMs {
            let n = self.1.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
            let n = (n ^ (n >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            if (n >> 33).is_multiple_of(6) {
                self.0.advance(25);
            }
            self.0.monotonic()
        }
    }

    /// What the test knows by itself.
    #[derive(Default)]
    struct Seen {
        /// The connection of each driver, and the Swarms where it is attached.
        connection: [u64; 2],
        attached: BTreeSet<(usize, usize)>,
        /// The states of each delivery as they were committed, with the number of the action.
        states: BTreeMap<String, Vec<(String, usize)>>,
        /// How many of these were told, and for each Swarm the action of the last one.
        told: BTreeMap<String, usize>,
        last: BTreeMap<String, usize>,
        /// What happened how often, so that the run says what it has covered.
        count: BTreeMap<&'static str, usize>,
    }

    impl Seen {
        fn did(&mut self, what: &'static str) {
            *self.count.entry(what).or_default() += 1;
        }

        /// The changes that `action` committed, and then its events: each change is told once, in
        /// the order of the changes of its Swarm.
        fn after(&mut self, db: &Connection, action: usize, events: &[Event], lost: bool) {
            let sql = "SELECT delivery_id, state FROM deliveries ORDER BY admission_order";
            for row in rows(db, sql) {
                let [id, state] = &row[..] else { panic!("two") };
                let states = self.states.entry(id.clone()).or_default();
                if states.last().is_none_or(|(s, _)| s != state) {
                    states.push((state.clone(), action));
                }
            }
            for event in events {
                let Event::MessageState { swarm, params, .. } = event else {
                    continue;
                };
                let p = serde_json::to_value(params).expect("json");
                let id = p["delivery_id"].as_str().expect("id").to_owned();
                let n = self.told.entry(id.clone()).or_default();
                let known = self.states[&id].get(*n);
                let (state, when) = known.unwrap_or_else(|| panic!("{action}: told twice {p}"));
                assert_eq!(p["state"], json!(state), "{action}: {p}");
                *n += 1;
                let last = self.last.entry(swarm.to_string()).or_default();
                assert!(*last <= *when, "{action}: {p} comes after a later change");
                *last = *when;
            }
            if !lost {
                return;
            }
            for (id, states) in &self.states {
                assert_eq!(self.told.get(id), Some(&states.len()), "{id} {states:?}");
            }
        }

        /// The leases of `swarm`, or of all, whose driver is not attached any more.
        fn orphans(&self, db: &Connection, swarm: Option<usize>) -> Vec<Vec<String>> {
            let sql =
                "SELECT swarm, holder, delivery_id FROM deliveries WHERE state = 'dispatching'
                 UNION ALL SELECT swarm_id, lease_driver, intent_id FROM intents
                     WHERE state = 'dispatching'";
            let mut all = rows(db, sql);
            all.retain(|r| {
                let n = SWARMS.iter().position(|s| *s == r[0]).expect("swarm");
                let d = DRIVERS
                    .iter()
                    .position(|d| r[1].contains(d))
                    .expect("driver");
                swarm.is_none_or(|s| s == n) && !self.attached.contains(&(d, n))
            });
            all
        }
    }

    fn is_open(h: &H, n: usize) -> bool {
        let id: SwarmId = SWARMS[n].parse().expect("id");
        h.service.is_unsettled(&id)
    }

    /// One slice of the timer. It leaves out what is not settled, in the ledger and in its events.
    fn slice(h: &mut H, db: &Connection, seen: &mut Seen) -> (Vec<Event>, Next) {
        let open: Vec<usize> = (0..SWARMS.len()).filter(|n| is_open(h, *n)).collect();
        let image = |n: &usize| image(db, SWARMS[*n]);
        let before: Vec<_> = open.iter().map(image).collect();
        let (events, next) = h.service.slice();
        assert_eq!(open.iter().map(image).collect::<Vec<_>>(), before);
        let names: BTreeSet<&str> = open.iter().map(|n| SWARMS[*n]).collect();
        for e in &events {
            if let Event::MessageState { swarm, .. } | Event::InboxAvailable { swarm, .. } = e {
                assert!(!names.contains(swarm.to_string().as_str()), "{e:?}");
            }
        }
        if !open.is_empty() {
            seen.did("slices beside an open Swarm");
            if !events.is_empty() {
                seen.did("of them with events");
            }
        }
        (events, next)
    }

    /// A request as the engine runs it: only when it has to wait for nothing.
    fn ask(
        h: &mut H,
        who: &str,
        connection: u64,
        method: &str,
        p: &Value,
    ) -> Option<(Option<Value>, Vec<Event>)> {
        let caller = h.caller(who).expect("caller").on(ConnectionId(connection));
        let parsed = p.as_object().expect("object").clone();
        let parsed = parse_params(Method::parse(method).expect("method"), parsed).expect("params");
        if !h.service.waits_for(&caller, &parsed, true).is_empty() {
            return None;
        }
        let r = h.call(&caller, method, p);
        Some((r.result.ok().map(Value::Object), r.events))
    }

    #[allow(clippy::too_many_lines)]
    fn history(ready: &Prepared, seed: u64) -> BTreeMap<&'static str, usize> {
        let mut h: H = ready.copy().expect("copy");
        let dir = h.service.store().dir().expect("dir").to_owned();
        let mut store = SqliteStore::open(&dir, h.faults.clone()).expect("open");
        store.act_as(Actor::Kernel);
        let clock = Arc::new(Goes(h.clock.clone(), AtomicU64::new(seed)));
        h.service = (h.service).copy_over(
            store,
            clock,
            Arc::new(SeededRandom::new(1)),
            h.faults.clone(),
        );
        let db = ledger(&h);
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut pick = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from((state >> 16) % u64::try_from(n).expect("n")).expect("small")
        };
        let mut seen = Seen {
            connection: [1, 2],
            ..Seen::default()
        };
        let mut connections = 2;
        for step in 0..STEPS {
            let (n, d) = (pick(SWARMS.len()), pick(2));
            let own = seen.connection[d];
            let who = &d.to_string();
            let mut events = Vec::new();
            match pick(48) {
                0 | 1 => {
                    // Often the disk fails just then.
                    if pick(4) == 0 {
                        h.faults
                            .arm(points::APPLY, u32::try_from(1 + pick(12)).expect("small"));
                        seen.did("faults");
                    }
                    h.service.connection_ended(ConnectionId(own));
                    seen.attached.retain(|(of, _)| *of != d);
                    connections += 1;
                    seen.connection[d] = connections;
                    seen.did("closed");
                }
                2..=8 => {
                    if h.service.is_settling() {
                        events = h.service.settle_some();
                        seen.did("steps");
                    }
                }
                9..=19 => events = slice(&mut h, &db, &mut seen).0,
                20 | 21 => {
                    let ms = [500, 1_000, 10_000, 60_000, 121_000, 6 * MINUTE][pick(6)];
                    h.clock.advance(ms);
                }
                22 => {
                    // The next writes fail, or none does any more.
                    if pick(3) == 0 {
                        h.faults
                            .arm(points::APPLY, u32::try_from(1 + pick(6)).expect("small"));
                        seen.did("faults");
                    } else {
                        h.faults.disarm(points::APPLY);
                    }
                }
                23..=27 => {
                    for (n, swarm) in SWARMS.iter().enumerate() {
                        let p = json!({"swarm_id": swarm, "worker_generation": 1,
                            "binding_kinds": ["paseo"], "operation_id": format!("att{step}-{n}")});
                        if seen.attached.contains(&(d, n)) {
                            continue;
                        }
                        if let Some((done, more)) = ask(&mut h, who, own, "driver.attach", &p) {
                            events.extend(more);
                            if done.is_some() {
                                seen.attached.insert((d, n));
                            }
                        }
                    }
                }
                28..=35 => {
                    for i in 0..4 {
                        let (from, to) = ([0, 4][d], pick(MEMBERS));
                        let p = json!({"swarm_id": SWARMS[n], "thread_id": "t", "summary": "s",
                            "from": {"session_id": session(n, from), "epoch": 1}, "body": "x",
                            "to": format!("m{to}"), "idempotency_key": format!("k{step}-{i}")});
                        if from != to
                            && let Some((_, more)) = ask(&mut h, who, own, "message.send", &p)
                        {
                            events.extend(more);
                        }
                    }
                }
                36..=40 => {
                    let p = json!({"max": 4 + pick(12)});
                    if let Some((done, more)) = ask(&mut h, who, own, "driver.lease", &p) {
                        events = more;
                        if done
                            .is_some_and(|l| l["leases"].as_array().is_some_and(|l| !l.is_empty()))
                        {
                            seen.did("leases");
                        }
                    }
                    let p = json!({"swarm_id": SWARMS[n], "max": 2});
                    if let Some((_, more)) = ask(&mut h, who, own, "driver.intents", &p) {
                        events.extend(more);
                    }
                }
                41 | 42 => {
                    let m = [1 + pick(3), 4 + pick(3)][d];
                    let p = json!({"swarm_id": SWARMS[n], "report_id": format!("r{step}"),
                        "session": {"session_id": session(n, m), "epoch": 1},
                        "state": "unavailable", "reason": "overloaded",
                        "retry_after_ms": MINUTE});
                    if let Some((done, more)) = ask(&mut h, who, own, "driver.availability", &p) {
                        events = more;
                        if done.is_some() {
                            seen.did("waits");
                        }
                    }
                }
                _ => {
                    let p = json!({"swarm_id": SWARMS[n]});
                    match ask(&mut h, "operator", 1_000, "swarm.status", &p) {
                        None => seen.did("requests that wait"),
                        Some((done, more)) => {
                            events = more;
                            if done.is_some() {
                                // Nobody sees a lease that has ended with its connection.
                                assert_eq!(seen.orphans(&db, Some(n)), Vec::<Vec<String>>::new());
                                seen.did("status");
                            } else {
                                seen.did("kept errors");
                            }
                        }
                    }
                }
            }
            seen.after(&db, step, &events, false);
        }
        // The disk works. After the pause and two passes nothing that is over is left.
        h.faults.disarm(points::APPLY);
        for wait in [1_000, 31 * MINUTE] {
            h.clock.advance(wait);
            let mut ended = 0;
            for _ in 0..4_000 {
                let mut events = h.service.settle_some();
                let (more, next) = slice(&mut h, &db, &mut seen);
                events.extend(more);
                seen.after(&db, STEPS, &events, false);
                ended = if next == Next::Later {
                    ended + 1
                } else {
                    ended
                };
                if ended == 4 {
                    break;
                }
            }
            assert_eq!(ended, 4, "the passes do not end");
            assert!(!h.service.is_settling());
            assert_eq!(seen.orphans(&db, None), Vec::<Vec<String>>::new());
            // Time goes on during the last pass, so this is about what was over well before.
            let over = h.clock.wall().0 - 20_000;
            for sql in [
                format!("SELECT * FROM deliveries WHERE state = 'queued' AND expires_at < {over}"),
                format!("SELECT * FROM availability WHERE wait_end < {over}"),
                format!("SELECT * FROM intents WHERE state = 'pending' AND expires_at < {over}"),
            ] {
                assert_eq!(rows(&db, &sql), Vec::<Vec<String>>::new(), "{sql}");
            }
        }
        seen.after(&db, STEPS, &[], true);
        // An undivided pass finds nothing more, and each end is in the audit once.
        let left = |db: &Connection| SWARMS.map(|s| image(db, s));
        let before = left(&db);
        h.tick().expect("pass");
        assert_eq!(left(&db), before);
        let sql = "SELECT delivery_id, kind, detail, count(*) FROM audit
             WHERE delivery_id IS NOT NULL GROUP BY 1, 2, 3 HAVING count(*) > 1";
        for twice in rows(&db, sql) {
            *seen.count.entry("audit lines twice").or_default() += 1;
            if std::env::var_os("SHOW").is_some() {
                println!("TWICE {twice:?}");
            }
        }
        seen.count
    }

    /// SPEC §14.2: what the timer tries in vain counts for the requests too. Nobody gets an answer
    /// that shows a lease of a driver that is gone.
    #[test]
    fn a_failed_try_of_the_timer_keeps_requests_waiting() {
        let mut h = world();
        let db = ledger(&h);
        for (n, swarm) in SWARMS.iter().enumerate() {
            let p = json!({"swarm_id": swarm, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("a{n}")});
            ask(&mut h, "0", 1, "driver.attach", &p).expect("attached");
            let p = json!({"swarm_id": swarm, "thread_id": "t", "summary": "s", "body": "x",
                "from": {"session_id": session(n, 0), "epoch": 1}, "to": "m1",
                "idempotency_key": "k"});
            ask(&mut h, "0", 1, "message.send", &p).expect("sent");
        }
        ask(&mut h, "0", 1, "driver.lease", &json!({"max": 64})).expect("leased");
        let open = "SELECT delivery_id FROM deliveries WHERE state = 'dispatching'";
        assert_eq!(rows(&db, open).len(), 3);
        h.faults.arm(points::APPLY, u32::MAX);
        h.service.connection_ended(ConnectionId(1));
        while h.service.is_settling() {
            h.service.settle_some();
        }
        for tries in 0..4 {
            // The lease is not over by itself. Only the timer tries, and it fails.
            h.clock.advance(1_000);
            while h.service.slice().1 == Next::GoOn {}
            for swarm in SWARMS {
                let p = json!({"swarm_id": swarm});
                let answer = ask(&mut h, "operator", 9, "swarm.status", &p);
                assert_eq!(answer.expect("it waits for nothing").0, None, "{tries}");
            }
            assert_eq!(rows(&db, open).len(), 3, "{tries}");
        }
        h.faults.disarm(points::APPLY);
        h.clock.advance(1_000);
        while h.service.slice().1 == Next::GoOn {}
        assert_eq!(rows(&db, open).len(), 0);
        for swarm in SWARMS {
            let answer = ask(
                &mut h,
                "operator",
                9,
                "swarm.status",
                &json!({"swarm_id": swarm}),
            );
            assert!(answer.expect("it waits for nothing").0.is_some());
        }
    }

    /// Each look is a slice of its own while `1` is set.
    struct Cuts(Arc<ManualClock>, AtomicU64);

    impl Clock for Cuts {
        fn wall(&self) -> WallMs {
            self.0.wall()
        }
        fn monotonic(&self) -> MonoMs {
            self.0.advance(self.1.load(Ordering::Relaxed));
            self.0.monotonic()
        }
    }

    /// Every lease is over, and every deadline too, when the first driver goes away. It has leases
    /// in two Swarms, and the second driver in all three, so the pass has work in the first one
    /// meanwhile. The two are settled after `cut` slices of a pass, or at once without a cut.
    /// `None` when the pass has fewer slices.
    fn settled_after(ready: &Prepared, cut: Option<usize>) -> Option<Vec<Vec<String>>> {
        let mut h: H = ready.copy().expect("copy");
        let dir = h.service.store().dir().expect("dir").to_owned();
        let mut store = SqliteStore::open(&dir, h.faults.clone()).expect("open");
        store.act_as(Actor::Kernel);
        let clock = Arc::new(Cuts(h.clock.clone(), AtomicU64::new(0)));
        let random = Arc::new(SeededRandom::new(1));
        h.service = (h.service).copy_over(store, clock.clone(), random, h.faults.clone());
        let db = ledger(&h);
        let done = |h: &mut H, d: usize, method: &str, p: &Value| {
            let caller = h.caller(&d.to_string()).expect("caller");
            let caller = caller.on(ConnectionId(1 + u64::try_from(d).expect("small")));
            let r = h.call(&caller, method, p);
            r.ok().cloned().unwrap_or_else(|| panic!("{method} {r:?}"))
        };
        for d in 0..2 {
            for (n, swarm) in SWARMS.iter().enumerate().skip(1 - d) {
                let p = json!({"swarm_id": swarm, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("a{d}-{n}")});
                done(&mut h, d, "driver.attach", &p);
            }
        }
        for (n, swarm) in SWARMS.iter().enumerate() {
            for to in [1, 2, 3, 5, 6] {
                let p = json!({"swarm_id": swarm, "thread_id": "t", "summary": "s", "body": "x",
                    "from": {"session_id": session(n, 4), "epoch": 1}, "to": format!("m{to}"),
                    "idempotency_key": format!("k{to}")});
                done(&mut h, 1, "message.send", &p);
            }
        }
        h.clock.advance(30 * MINUTE - 1_000);
        for d in 0..2 {
            let leases = done(&mut h, d, "driver.lease", &json!({"max": 64}));
            assert_eq!(leases["leases"].as_array().map(Vec::len), Some(6), "{d}");
            for swarm in &SWARMS[1 - d..] {
                let p = json!({"swarm_id": swarm, "max": 2});
                done(&mut h, d, "driver.intents", &p);
            }
        }
        // Every lease and every deadline is over.
        h.clock.advance(10 * MINUTE);
        h.service.connection_ended(ConnectionId(1));
        if let Some(cut) = cut {
            clock.1.store(25, Ordering::Relaxed);
            for _ in 0..cut {
                if h.service.slice().1 != Next::GoOn {
                    return None;
                }
            }
            clock.1.store(0, Ordering::Relaxed);
            while h.service.is_settling() {
                h.service.settle_some();
            }
            while h.service.slice().1 == Next::GoOn {}
        }
        for _ in 0..3 {
            h.tick().expect("pass");
        }
        let states = "SELECT swarm, delivery_id, state, outcome_unknown FROM deliveries
             UNION ALL SELECT swarm_id, intent_id, state, reason FROM intents ORDER BY 1, 2";
        let audit = "SELECT swarm, delivery_id, kind, detail FROM audit ORDER BY 1, 2, 3, 4";
        let mut left = rows(&db, states);
        left.extend(rows(&db, audit));
        Some(left)
    }

    /// SPEC §7.1, §14.2: a lease ends before the deadline of its message. A Swarm that is settled
    /// in the middle of a pass takes no part in the rest of it: the leases of another driver there
    /// were left out, and the deadlines would come before them.
    #[test]
    fn a_swarm_that_is_settled_in_a_pass_waits_for_the_next_one() {
        let ready = world().prepared().expect("prepared");
        let want = settled_after(&ready, None);
        let lapsed = |r: &&Vec<String>| r[2] == "delivery.lapsed";
        assert_eq!(want.iter().flatten().filter(lapsed).count(), 12);
        let mut cuts = 0;
        while let Some(left) = settled_after(&ready, Some(cuts)) {
            assert_eq!(Some(left), want, "{cuts} slices");
            cuts += 1;
        }
        assert!(cuts > 3, "{cuts}");
    }

    /// A driver principal is revoked while the leases of another connection wait in a Swarm where
    /// it is attached: a pass leaves that Swarm out entirely, so the attachment there ends with the
    /// next pass, and only once.
    #[test]
    fn a_revoked_driver_keeps_an_attachment_in_an_open_swarm_until_the_next_pass() {
        let mut h = world();
        for (who, connection) in [("0", 1), ("1", 2)] {
            let p = json!({"swarm_id": SWARMS[0], "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": who});
            ask(&mut h, who, connection, "driver.attach", &p).expect("attached");
        }
        // By another process: this kernel only finds it in the ledger.
        let sql = "UPDATE principals SET revoked = 1, token_hash = NULL WHERE principal_id = ?1";
        assert_eq!(ledger(&h).execute(sql, [DRIVERS[1]]), Ok(1));
        h.service.connection_ended(ConnectionId(1));
        let _ = h.take_notes();
        let pass = |h: &mut H| {
            while h.service.slice().1 == Next::GoOn {}
            let notes = h.service.take_notes();
            (notes.iter())
                .filter(|n| n.contains("its attachments end"))
                .count()
        };
        for _ in 0..3 {
            assert_eq!(pass(&mut h), 0, "in a Swarm that waits");
            assert!(is_open(&h, 0));
        }
        while h.service.is_settling() {
            let _ = h.service.settle_some();
        }
        assert_eq!([pass(&mut h), pass(&mut h)], [1, 0]);
    }

    fn histories(seeds: std::ops::Range<u64>) {
        let ready = world().prepared().expect("prepared");
        let first = std::env::var("SEED").map_or(0, |s| s.parse().expect("seed"));
        let mut all = BTreeMap::<&'static str, usize>::new();
        for seed in seeds {
            println!("seed {}", first + seed);
            for (what, n) in history(&ready, first + seed) {
                *all.entry(what).or_default() += n;
            }
        }
        println!("COVERED {all:?}");
        for what in [
            "closed",
            "steps",
            "leases",
            "waits",
            "faults",
            "status",
            "kept errors",
            "requests that wait",
            "of them with events",
        ] {
            assert!(all.contains_key(what), "{what} {all:?}");
        }
    }

    #[test]
    fn whatever_comes_between_two_steps_1() {
        histories(1..26);
    }

    #[test]
    fn whatever_comes_between_two_steps_2() {
        histories(26..51);
    }
}
