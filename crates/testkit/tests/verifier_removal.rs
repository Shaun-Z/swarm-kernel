//! H1-REREAD-FIX part A, tests of the verifier (SPEC §8, §15.4 "Removal and termination"): a
//! policy commit that removes members settles their open deliveries in its transaction, by the
//! rule of a termination. On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState as S;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock, DeliveryRecord, WallMs};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV2: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// The commit removes bob and carol, and with bob his child kid. It adopts gem, a child
    /// of lead, and leaves gen, another one, alone.
    const ALL: [&str; 7] = ["lead", "alice", "bob", "carol", "kid", "gem", "gen"];
    const BEFORE: [&str; 4] = ["lead", "alice", "bob", "carol"];
    const AFTER: [&str; 3] = ["lead", "alice", "gem"];
    const GONE: [&str; 3] = ["bob", "carol", "kid"];

    /// Each state that a delivery can have, with and without `outcome_unknown`.
    const STATES: [(&str, bool); 9] = [
        ("queued", false),
        ("queued", true),
        ("dispatching", false),
        ("dispatching", true),
        ("uncertain", true),
        ("handed_off", false),
        ("consumed", false),
        ("failed", false),
        ("expired", false),
    ];

    fn session(member: &str) -> Value {
        let n = ALL.iter().position(|m| *m == member).unwrap();
        json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"), "epoch": 1})
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy(created: bool, members: &[&str]) -> Value {
        let pool = if created { "pool" } else { "provider" };
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "boss", pool: "codex"}))
            .collect();
        let (format, limits, allowed) = if created {
            (2, "pools", "allowed_pools")
        } else {
            (1, "per_provider", "allowed_providers")
        };
        json!({"format": format, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {limits: {"codex": 9}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                allowed: ["codex"]}})
    }

    type Row = (&'static str, &'static str, &'static str, bool);

    /// Every ordered pair of members with every state.
    fn everything() -> Vec<Row> {
        let mut rows = Vec::new();
        for from in ALL {
            for to in ALL.into_iter().filter(|to| *to != from) {
                rows.extend(STATES.map(|(state, unknown)| (from, to, state, unknown)));
            }
        }
        rows
    }

    fn id(n: usize) -> String {
        format!("dlv_{n:026}")
    }

    fn harness<St: FixtureStore>(created: bool, rows: &[Row]) -> Harness<St> {
        let mut messages = Vec::new();
        let mut deliveries = Vec::new();
        for (n, (from, to, state, unknown)) in (1..).zip(rows) {
            let m = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n});
            messages.push(
                json!({"message_id": m, "from_member_id": from, "to_member_id": to,
                "thread_id": "t", "summary": "s", "body": format!("body {n}"),
                "admitted_at_utc_ms": NOW}),
            );
            let leased = *state != "queued" || *unknown;
            let open = ["dispatching", "uncertain"].contains(state);
            let mut d = json!({"delivery_id": id(n), "message_id": m, "state": state,
                "outcome_unknown": unknown, "lease_epoch": u8::from(leased),
                "lease_open": open,
                "expires_at_utc_ms": NOW + 1_800_000});
            if leased {
                d["lease_holder"] = json!("driver");
                d["driver_epoch"] = json!(1);
            }
            deliveries.push(d);
        }
        let sessions: Vec<Value> = ALL
            .iter()
            .map(|m| {
                json!({"session_id": session(m)["session_id"], "member_id": m,
                    "driver_id": DRV, "epoch": 1})
            })
            .collect();
        let child = |member: &str, parent: &str| {
            json!({"member_id": member, "parent_member_id": parent, "provider": "codex",
                "depth": 1, "state": "active", "admitted_at_ms": NOW,
                "grants": [{"capability": "team.message", "scope": "*"}]})
        };
        let mut authority = json!({"authority": "kernel", "native_mode": "off"});
        if created {
            authority["origin"] = json!("created");
        } else {
            authority["mode_revision"] = json!(1);
        }
        let caps = json!(["ack", "lifecycle", "availability"]);
        let mut h = authority_harness::<St>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(created, &BEFORE),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["availability"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": caps},
                "second": {"kind": "driver", "id": DRV2, "scopes": [SWARM], "operator": OP,
                    "capabilities": caps}},
            "authority": {SWARM: authority},
            "sessions": sessions,
            "lineage": [child("kid", "bob"), child("gem", "lead"), child("gen", "lead")],
            "messages": messages, "deliveries": deliveries, "grants": []}))
        .unwrap();
        for who in ["driver", "second"] {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{who}")});
            ok(&call(&mut h, who, "driver.attach", &p));
        }
        h
    }

    fn call<St: FixtureStore>(h: &mut Harness<St>, who: &str, method: &str, p: &Value) -> Response {
        let on = if who == "second" { 2 } else { 1 };
        let c = h.caller(who).unwrap().on(ConnectionId(on));
        // The lifecycle methods have their 0.3 form until H1-7.
        let old = ["member.spawn", "session.bind"].contains(&method);
        let version = if old { "0.3" } else { "0.4" };
        h.call_at(&c, version.parse().unwrap(), method, p)
    }

    fn ok(r: &Response) -> Value {
        Value::Object(
            r.ok()
                .unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(&r.raw)))
                .clone(),
        )
    }

    /// `p` by the operator, with the terminal approval that it needs.
    fn approved<St: FixtureStore>(h: &mut Harness<St>, n: u8, method: &str, p: &Value) -> Response {
        let digest =
            swarm_kernel_proto::canonical::request_digest_bytes(method, p.as_object().unwrap())
                .unwrap();
        let at = h.clock.wall();
        let grant = Grant {
            grant_id: GrantId::from_bytes([n; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.into(),
            swarm: Some(h.swarm),
            operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
            request_digest: Some(digest),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: at,
            expires_at: WallMs(at.0.wrapping_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
        call(h, "operator", method, p)
    }

    /// An `archive` for each configured member that `next` removes.
    fn plan(next: &Value) -> Vec<Value> {
        let stay = next["members"].as_array().unwrap();
        BEFORE
            .iter()
            .filter(|m| !stay.iter().any(|s| s["member_id"] == **m))
            .map(|m| {
                json!({"action": "archive", "member_id": m, "replay_key": format!("rk-{m}"),
                    "expected_session": session(m)})
            })
            .collect()
    }

    fn commit<St: FixtureStore>(
        h: &mut Harness<St>,
        n: u8,
        revision: u64,
        policy: &Value,
    ) -> Response {
        let p = json!({"swarm_id": SWARM, "expected_revision": revision, "digest": digest("ab"),
            "policy": policy, "plan": plan(policy), "operation_id": format!("commit-{n}")});
        approved(h, n, "policy.commit", &p)
    }

    fn ledger<St: FixtureStore>(h: &Harness<St>) -> BTreeMap<String, DeliveryRecord> {
        let all = h.service.store().deliveries_in(&h.swarm, &S::ALL).unwrap();
        all.into_iter()
            .map(|d| (d.delivery_id.to_string(), d))
            .collect()
    }

    /// The deliveries that sent a `message.state`, once for each event.
    fn changed(events: &[Event]) -> Vec<String> {
        let mut all: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                Event::MessageState { params, .. } => {
                    let p = serde_json::to_value(params).unwrap();
                    let n = p["message_id"]["origin_seq"].as_u64().unwrap();
                    Some(id(usize::try_from(n).unwrap()))
                }
                _ => None,
            })
            .collect();
        all.sort();
        all
    }

    fn audited<St: FixtureStore>(h: &Harness<St>) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (kind, detail) in h.service.store().audit_details() {
            for word in detail.split_whitespace().filter(|w| w.starts_with("dlv_")) {
                out.entry(word.to_owned()).or_default().push(kind.clone());
            }
        }
        out
    }

    /// What each delivery is after the commit, from the rule alone.
    fn expected(row: Row, was: &DeliveryRecord) -> (S, bool, bool) {
        let (from, to, _, _) = row;
        let (state, unknown) = (was.status.state, was.status.outcome_unknown);
        let settled = GONE.contains(&from) || GONE.contains(&to);
        let (state, unknown) = match state {
            S::Queued if settled && !unknown => (S::Expired, false),
            S::Queued | S::Dispatching if settled => (S::Uncertain, true),
            _ => (state, unknown),
        };
        // The session of each member that goes ends in the commit, so what it may have got
        // is stranded.
        (state, unknown, GONE.contains(&to) && state == S::Uncertain)
    }

    fn all_pairs<St: FixtureStore>(created: bool) {
        let rows = everything();
        let mut h = harness::<St>(created, &rows);
        let was = ledger(&h);
        let noted = audited(&h);
        let r = commit(&mut h, 1, 1, &policy(created, &AFTER));
        ok(&r);
        let is = ledger(&h);
        let notes = audited(&h);
        let mut touched = Vec::new();
        for (n, row) in (1..).zip(&rows) {
            let n = id(n);
            let (was, is) = (&was[&n], &is[&n]);
            let got = (
                is.status.state,
                is.status.outcome_unknown,
                is.domain.stranded,
            );
            assert_eq!(got, expected(*row, was), "{row:?}");
            let new = notes.get(&n).map_or(0, Vec::len) > noted.get(&n).map_or(0, Vec::len);
            if was.status == is.status && was.domain == is.domain {
                assert_eq!(format!("{was:?}"), format!("{is:?}"), "{row:?}");
                assert!(!new, "{row:?}: {notes:?}");
            } else {
                assert!(new, "{row:?} changed without an audit event");
                touched.push(n);
            }
        }
        assert!(touched.len() > 100, "{}", touched.len());
        assert_eq!(changed(&r.events), touched, "one message.state each");
        // Who has a delivery that went from `queued` to `uncertain` is told to look again.
        let again: BTreeSet<String> = touched
            .iter()
            .filter(|n| was[*n].status.state == S::Queued && is[*n].status.state == S::Uncertain)
            .map(|n| is[n].recipient.to_string())
            .collect();
        let mut hints: Vec<String> = r
            .events
            .iter()
            .filter_map(|e| match e {
                Event::InboxAvailable { member, .. } => Some(member.to_string()),
                _ => None,
            })
            .collect();
        hints.sort();
        assert_eq!(
            hints,
            again.into_iter().collect::<Vec<_>>(),
            "inbox.available"
        );

        // What a termination does with kid's deliveries, the removal does with bob's.
        let of = |who: &str, sent: bool| -> Vec<String> {
            (1..)
                .zip(&rows)
                .filter(|(_, (from, to, _, _))| {
                    let (me, peer) = if sent { (from, to) } else { (to, from) };
                    *me == who && *peer == "alice"
                })
                .map(|(n, _)| {
                    let d = &is[&id(n)];
                    format!(
                        "{:?} {} {} {:?} {}",
                        d.status, d.lease_open, d.lease_epoch, d.expires_at, d.domain.stranded
                    )
                })
                .collect()
        };
        assert_eq!(of("bob", true), of("kid", true));
        assert_eq!(of("bob", false), of("kid", false));

        // The same request again gives the same answer and changes nothing.
        let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("ab"),
            "policy": policy(created, &AFTER), "plan": plan(&policy(created, &AFTER)),
            "operation_id": "commit-1"});
        let again = call(&mut h, "operator", "policy.commit", &p);
        assert_eq!(ok(&again), ok(&r));
        assert!(changed(&again.events).is_empty());
        assert_eq!(format!("{:?}", ledger(&h)), format!("{is:?}"));
    }

    #[test]
    fn a_removal_settles_every_open_delivery_sqlite() {
        all_pairs::<SqliteStore>(true);
        all_pairs::<SqliteStore>(false);
    }

    #[test]
    fn a_removal_settles_every_open_delivery_memory() {
        all_pairs::<MemoryStore>(true);
        all_pairs::<MemoryStore>(false);
    }

    /// Bob's messages from and to a member that stays, and to his child.
    fn few() -> Vec<Row> {
        let mut rows = Vec::new();
        for (from, to) in [
            ("alice", "bob"),
            ("bob", "alice"),
            ("bob", "kid"),
            ("kid", "bob"),
        ] {
            for (state, unknown) in STATES.into_iter().take(4) {
                rows.push((from, to, state, unknown));
            }
        }
        rows
    }

    /// A commit that fails, at any point of its transaction or by its revision, changes no
    /// delivery and says nothing. Tried again, it settles them all.
    fn failures<St: FixtureStore>() -> usize {
        let next = policy(true, &AFTER);
        let mut h = harness::<St>(true, &few());
        let was = format!("{:?}", ledger(&h));
        let r = commit(&mut h, 7, 2, &next);
        assert!(r.ok().is_none(), "{r:?}");
        assert!(changed(&r.events).is_empty());
        assert_eq!(format!("{:?}", ledger(&h)), was);

        let all: BTreeSet<&'static str> = points::LIFECYCLE_WRITE_POINTS
            .into_iter()
            .chain(points::WRITE_POINTS)
            .chain(points::OPERATOR_WRITE_POINTS)
            .collect();
        let mut h = harness::<St>(true, &few());
        let hits: Vec<u64> = all.iter().map(|p| h.faults.hits(p)).collect();
        ok(&commit(&mut h, 1, 1, &next));
        for ((n, row), was) in (1..)
            .zip(&few())
            .zip(ledger(&harness::<St>(true, &few())).values())
        {
            let is = &ledger(&h)[&id(n)];
            let got = (
                is.status.state,
                is.status.outcome_unknown,
                is.domain.stranded,
            );
            assert_eq!(got, expected(*row, was), "{row:?}");
        }
        let done = format!("{:?}", ledger(&h));
        let hit: Vec<&'static str> = all
            .iter()
            .zip(hits)
            .filter(|(p, n)| h.faults.hits(p) > *n)
            .map(|(p, _)| *p)
            .collect();
        let mut failed = 0_usize;
        for point in hit {
            let mut h = harness::<St>(true, &few());
            // The grant is seeded before the fault, so that the call itself meets it.
            h.faults.arm(point, 1);
            let r = commit(&mut h, 1, 1, &next);
            h.faults.disarm(point);
            if r.ok().is_some() {
                continue;
            }
            failed = failed.saturating_add(1);
            assert!(changed(&r.events).is_empty(), "{point}: {:?}", r.events);
            assert_eq!(format!("{:?}", ledger(&h)), was, "{point}");
            ok(&commit(&mut h, 2, 1, &next));
            assert_eq!(format!("{:?}", ledger(&h)), done, "after {point}");
        }
        failed
    }

    #[test]
    fn a_commit_that_fails_settles_nothing() {
        let (memory, sqlite) = (failures::<MemoryStore>(), failures::<SqliteStore>());
        assert!(memory >= 1 && sqlite >= 4, "{memory} {sqlite}");
    }

    fn bodies(v: &Value) -> Vec<String> {
        let list = ["leases", "messages", "items"]
            .iter()
            .find_map(|k| v[*k].as_array())
            .unwrap_or_else(|| panic!("{v}"));
        list.iter()
            .map(|m| {
                let body = if m["body"].is_null() {
                    &m["message"]["body"]
                } else {
                    &m["body"]
                };
                body.as_str().unwrap().to_owned()
            })
            .collect()
    }

    /// Bob is removed, and lead spawns another member with his ID, which the second driver
    /// binds. No old message is pushed to the new bob, and none that the old bob sent goes
    /// out as his; not at once, not after a late report, not after the timer.
    fn comes_back<St: FixtureStore>() {
        let rows: Vec<Row> = [("lead", "bob"), ("bob", "lead"), ("bob", "alice")]
            .into_iter()
            .flat_map(|(from, to)| STATES.map(|(state, unknown)| (from, to, state, unknown)))
            .collect();
        let mut h = harness::<St>(true, &rows);
        ok(&commit(
            &mut h,
            1,
            1,
            &policy(true, &["lead", "alice", "carol"]),
        ));
        let p = json!({"swarm_id": SWARM, "parent": session("lead"), "member_id": "bob",
            "provider": "codex", "grants": [{"capability": "team.message", "scope": "*"}],
            "request_digest": digest("aa"), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "replay_key": "rk", "operation_id": "spawn"});
        // The ID names the same member for good (MEMBER-ID): only the operator brings it back.
        let r = call(&mut h, "driver", "member.spawn", &p);
        let e: Value = serde_json::from_slice(&r.raw).unwrap();
        assert_eq!(e["error"]["data"]["reason"], "member_exists", "{e}");
        // Until the old session is archived the member is busy.
        let i = ok(&call(
            &mut h,
            "driver",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        ));
        for i in i["intents"].as_array().unwrap() {
            let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                "outcome": {"kind": "done"}});
            ok(&call(&mut h, "driver", "driver.intent_report", &p));
        }
        let p = json!({"swarm_id": SWARM, "expected_revision": 2, "digest": digest("ab"),
            "policy": policy(true, &["lead", "alice", "bob", "carol"]),
            "plan": [{"action": "create", "member_id": "bob", "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": "rk"}],
            "operation_id": "back"});
        ok(&approved(&mut h, 2, "policy.commit", &p));
        let i = ok(&call(
            &mut h,
            "second",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        ));
        let create = i["intents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "create")
            .unwrap_or_else(|| panic!("{i}"));
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": "bind",
            "binding": {"kind": "paseo", "agent_id": "new-bob"}, "intent_id": create["intent_id"]});
        let new = ok(&call(&mut h, "second", "session.bind", &p))["session"].clone();
        let idle = |h: &mut Harness<St>| {
            let all: Vec<Value> = [session("lead"), session("alice")]
                .into_iter()
                .map(|s| json!({"state": "idle", "session": s}))
                .collect();
            call(h, "driver", "driver.occupancy", &json!({"sessions": all}));
            let p = json!({"sessions": [{"state": "idle", "session": new}]});
            call(h, "second", "driver.occupancy", &p);
        };
        let nothing = |h: &mut Harness<St>, when: &str| {
            idle(h);
            for who in ["driver", "second"] {
                let l = ok(&call(h, who, "driver.lease", &json!({"max": 16})));
                assert_eq!(bodies(&l), [""; 0], "{who} {when}");
            }
        };
        nothing(&mut h, "after the bind");
        // The driver of the old session says that its handoffs had no effect.
        for (n, (_, _, state, _)) in (1..).zip(&rows) {
            if ["dispatching", "uncertain"].contains(state) {
                let p = json!({"delivery_id": id(n), "lease_epoch": 1,
                    "outcome": {"kind": "refused", "retryable": true, "reason": "r"}});
                call(&mut h, "driver", "driver.report", &p);
            }
        }
        nothing(&mut h, "after late reports");
        h.clock.advance(60_000);
        h.tick().unwrap();
        nothing(&mut h, "after the timer");

        // The new bob gets what is sent to him now, and only that.
        let p = json!({"swarm_id": SWARM, "from": session("lead"), "to": "bob",
            "thread_id": "t", "summary": "s", "body": "new", "idempotency_key": "new"});
        ok(&call(&mut h, "driver", "message.send", &p));
        let l = ok(&call(&mut h, "second", "driver.lease", &json!({"max": 16})));
        assert_eq!(bodies(&l), ["new"]);
    }

    /// The availability of `member`, as its driver reports it.
    fn report<St: FixtureStore>(h: &mut Harness<St>, member: &str, state: &str, id: &str) {
        let mut p = json!({"swarm_id": SWARM, "session": session(member), "state": state,
            "report_id": id});
        if state == "unavailable" {
            p["reason"] = json!("usage_limit");
        }
        ok(&call(h, "driver", "driver.availability", &p));
    }

    fn idle<St: FixtureStore>(h: &mut Harness<St>, member: &str) {
        let p = json!({"sessions": [{"state": "idle", "session": session(member)}]});
        ok(&call(h, "driver", "driver.occupancy", &p));
    }

    fn lease<St: FixtureStore>(h: &mut Harness<St>) -> Vec<String> {
        bodies(&ok(&call(h, "driver", "driver.lease", &json!({"max": 16}))))
    }

    /// Bob is `unavailable`, so his messages are held and their time stands still. His
    /// removal releases that time and settles the same messages, in one commit.
    fn held<St: FixtureStore>() {
        let rows: Vec<Row> = vec![
            ("lead", "bob", "queued", false),
            ("alice", "bob", "queued", true),
            ("kid", "bob", "queued", false),
            ("lead", "kid", "queued", false),
        ];
        let mut h = harness::<St>(true, &rows);
        report(&mut h, "bob", "unavailable", "r1");
        report(&mut h, "kid", "unavailable", "r2");
        h.clock.advance(60_000);
        h.tick().unwrap();
        let was = ledger(&h);
        assert!(
            was.values()
                .all(|d| d.status.state == S::Queued && d.hold.is_some())
        );
        ok(&commit(&mut h, 1, 1, &policy(true, &AFTER)));
        let is = ledger(&h);
        for (n, row) in (1..).zip(&rows) {
            let (was, is) = (&was[&id(n)], &is[&id(n)]);
            let got = (
                is.status.state,
                is.status.outcome_unknown,
                is.domain.stranded,
            );
            assert_eq!(got, expected(*row, was), "{row:?}");
        }
        h.clock.advance(3_600_000);
        h.tick().unwrap();
        let end = ledger(&h);
        assert_eq!(
            end[&id(2)].status.state,
            S::Expired,
            "stranded, at its deadline"
        );
    }

    #[test]
    fn a_removal_settles_held_messages_sqlite() {
        held::<SqliteStore>();
    }

    #[test]
    fn a_removal_settles_held_messages_memory() {
        held::<MemoryStore>();
    }

    /// Alice is `probing`, and the one message that tries her out is bob's. After his removal
    /// her next `idle` closes the probe, and she gets the next message.
    fn probe<St: FixtureStore>() {
        let rows: Vec<Row> = vec![
            ("bob", "alice", "queued", false),
            ("bob", "alice", "queued", false),
            ("lead", "alice", "queued", false),
        ];
        let mut h = harness::<St>(true, &rows);
        idle(&mut h, "alice");
        report(&mut h, "alice", "unavailable", "r1");
        assert_eq!(lease(&mut h), [""; 0]);
        let p = json!({"swarm_id": SWARM, "member_id": "alice", "operation_id": "release"});
        ok(&call(&mut h, "operator", "member.release", &p));
        assert_eq!(lease(&mut h), ["body 1"]);
        ok(&commit(&mut h, 1, 1, &policy(true, &AFTER)));
        let state = |h: &Harness<St>, n| ledger(h)[&id(n)].status.state;
        assert_eq!(state(&h, 1), S::Uncertain);
        assert_eq!(state(&h, 2), S::Expired);
        assert_eq!(lease(&mut h), [""; 0], "the probe is still open");
        idle(&mut h, "alice");
        assert_eq!(lease(&mut h), ["body 3"]);
    }

    #[test]
    fn a_removed_sender_leaves_no_probe_open_sqlite() {
        probe::<SqliteStore>();
    }

    #[test]
    fn a_removed_sender_leaves_no_probe_open_memory() {
        probe::<MemoryStore>();
    }

    /// An adopted member keeps its deliveries; removed by a later policy, it loses them like
    /// any other. One that a later policy brings back gets nothing old.
    fn two_commits<St: FixtureStore>() {
        let rows: Vec<Row> = STATES[..4]
            .iter()
            .flat_map(|(s, u)| [("lead", "gem", *s, *u), ("gem", "lead", *s, *u)])
            .collect();
        let mut h = harness::<St>(true, &rows);
        let was = ledger(&h);
        let all = [&BEFORE[..], &["gem"]].concat();
        let r = commit(&mut h, 1, 1, &policy(true, &all));
        ok(&r);
        assert!(changed(&r.events).is_empty());
        assert_eq!(format!("{:?}", ledger(&h)), format!("{was:?}"));

        let archive = json!([{"action": "archive", "member_id": "gem", "replay_key": "rk-gem",
            "expected_session": session("gem")}]);
        let p = json!({"swarm_id": SWARM, "expected_revision": 2, "digest": digest("ab"),
            "policy": policy(true, &BEFORE), "plan": archive, "operation_id": "again"});
        let r = approved(&mut h, 2, "policy.commit", &p);
        ok(&r);
        let gone = ledger(&h);
        for (n, (_, _, state, unknown)) in (1..).zip(&rows) {
            let want = match (*state, *unknown) {
                ("queued", false) => (S::Expired, false),
                _ => (S::Uncertain, true),
            };
            let got = gone[&id(n)].status;
            assert_eq!(
                (got.state, got.outcome_unknown),
                want,
                "{n} {state} {unknown}"
            );
        }
        assert_eq!(changed(&r.events).len(), rows.len());

        ok(&commit(&mut h, 3, 3, &policy(true, &all)));
        let l = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 16})));
        assert_eq!(bodies(&l), [""; 0]);
        assert_eq!(format!("{:?}", ledger(&h)), format!("{gone:?}"));
    }

    #[test]
    fn an_adopted_member_loses_its_deliveries_with_its_place_sqlite() {
        two_commits::<SqliteStore>();
    }

    #[test]
    fn an_adopted_member_loses_its_deliveries_with_its_place_memory() {
        two_commits::<MemoryStore>();
    }

    #[test]
    fn a_member_that_comes_back_is_pushed_no_old_message_sqlite() {
        comes_back::<SqliteStore>();
    }

    #[test]
    fn a_member_that_comes_back_is_pushed_no_old_message_memory() {
        comes_back::<MemoryStore>();
    }
}
